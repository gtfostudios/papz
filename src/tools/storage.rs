//! Playwright-compatible storage state export & restore tools (`storage` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/storage.ts`.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Context};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StorageStateFile {
    #[serde(default)]
    cookies: Vec<StorageCookie>,
    #[serde(default)]
    origins: Vec<OriginState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StorageCookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    #[serde(default = "default_expires")]
    expires: f64,
    #[serde(default)]
    http_only: bool,
    #[serde(default)]
    secure: bool,
    #[serde(default = "default_same_site")]
    same_site: String,
}

fn default_expires() -> f64 {
    -1.0
}

fn default_same_site() -> String {
    "Lax".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OriginState {
    origin: String,
    #[serde(default)]
    local_storage: Vec<NameValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NameValue {
    name: String,
    value: String,
}

pub static BROWSER_STORAGE_STATE: ToolDef = ToolDef {
    name: "browser_storage_state",
    capability: "storage",
    description: "Save storage state (cookies and localStorage) to a JSON file for later reuse.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "filename": {
                    "type": "string",
                    "description": "Optional file path to save the storage state JSON to."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_save_storage_state,
};

pub static BROWSER_SET_STORAGE_STATE: ToolDef = ToolDef {
    name: "browser_set_storage_state",
    capability: "storage",
    description: "Restore storage state (cookies and localStorage) from a JSON file, clearing existing state first.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "filename": {
                    "type": "string",
                    "description": "Path to the storage state JSON file to restore."
                }
            },
            "required": ["filename"],
            "additionalProperties": false
        })
    },
    handler: handle_set_storage_state,
};

fn handle_save_storage_state(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let filename = args.get("filename").and_then(Value::as_str);
        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let timeout = cfg.action_timeout;

        // 1. Collect all cookies from Chromium.
        let cookies_res = cdp
            .call(Some(&sid), "Network.getAllCookies", json!({}), timeout)
            .await?;
        let cookies: Vec<StorageCookie> = cookies_res
            .get("cookies")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();

        // 2. Collect localStorage from the active tab's origin (when on http/https).
        let ls_res = cdp
            .call(
                Some(&sid),
                "Runtime.evaluate",
                json!({
                    "expression": "(() => { \
                        try { \
                            if (!location.origin || location.origin === 'null') return null; \
                            const items = []; \
                            for (let i = 0; i < localStorage.length; i++) { \
                                const k = localStorage.key(i); \
                                if (k !== null) items.push({ name: k, value: localStorage.getItem(k) ?? '' }); \
                            } \
                            items.sort((a, b) => a.name.localeCompare(b.name)); \
                            return { origin: location.origin, localStorage: items }; \
                        } catch (_) { return null; } \
                    })()",
                    "returnByValue": true
                }),
                timeout,
            )
            .await?;

        let mut origins: Vec<OriginState> = Vec::new();
        if let Some(val) = ls_res.pointer("/result/value").filter(|v| !v.is_null()) {
            if let Ok(origin_state) = serde_json::from_value::<OriginState>(val.clone()) {
                if !origin_state.local_storage.is_empty() {
                    origins.push(origin_state);
                }
            }
        }

        let state = StorageStateFile { cookies, origins };
        let serialized = serde_json::to_string_pretty(&state)?;
        let out_path =
            BrowserContextManager::resolve_output_path(&cfg, filename, "storage-state", "json")?;
        if let Some(parent) = out_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        tokio::fs::write(&out_path, serialized.as_bytes())
            .await
            .with_context(|| format!("failed to write {}", out_path.display()))?;
        crate::security::set_private_file_permissions(&out_path);

        let mut resp = ToolResponse::new();
        resp.add_result(format!("- [Storage state]({})", out_path.display()));
        Ok(resp.to_mcp_result())
    })
}

/// Restore cookies and origin `localStorage` from a Playwright-format storage state JSON file.
/// Enforces `resolve_safe_read_path` sandboxing (including dangling-symlink confinement) and
/// registers a `Page.addScriptToEvaluateOnNewDocument` hook so saved origins hydrate automatically
/// on subsequent navigations (used by both `browser_set_storage_state` and `contextOptions.storageState`).
pub async fn apply_storage_state_file(
    cdp: &Arc<crate::cdp::CdpClient>,
    sid: &str,
    cfg: &crate::config::ResolvedConfig,
    filename: &str,
) -> anyhow::Result<()> {
    let timeout = cfg.action_timeout;
    let path = crate::security::resolve_safe_read_path(cfg, filename)?;
    let raw = tokio::fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read storage state {}", path.display()))?;
    let state: StorageStateFile = serde_json::from_str(&raw)
        .with_context(|| format!("invalid storage state JSON in {}", path.display()))?;

    // 1. Clear existing cookies and restore saved cookies.
    cdp.call(
        Some(sid),
        "Network.clearBrowserCookies",
        json!({}),
        timeout,
    )
    .await?;
    for c in &state.cookies {
        let mut params = json!({
            "name": c.name,
            "value": c.value,
            "domain": c.domain,
            "path": c.path,
            "httpOnly": c.http_only,
            "secure": c.secure,
            "sameSite": c.same_site,
        });
        if c.expires > 0.0 {
            if let Some(obj) = params.as_object_mut() {
                obj.insert("expires".to_string(), json!(c.expires));
            }
        }
        let _ = cdp
            .call(Some(sid), "Network.setCookie", params, timeout)
            .await;
    }

    // 2. Hydrate saved origin localStorage now and on future document loads.
    let origins_lit = serde_json::to_string(&state.origins)?;
    let hydrate_expr = format!(
        "(() => {{ \
            try {{ \
                if (location.origin && location.origin !== 'null') {{ \
                    localStorage.clear(); \
                    const origins = {origins_lit}; \
                    const hit = origins.find(o => o.origin === location.origin); \
                    if (hit) {{ \
                        for (const item of hit.localStorage || []) {{ \
                            localStorage.setItem(item.name, item.value); \
                        }} \
                    }} \
                }} \
            }} catch (_) {{}} \
            return true; \
        }})()"
    );
    if !state.origins.is_empty() {
        let _ = cdp
            .call(
                Some(sid),
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": hydrate_expr }),
                timeout,
            )
            .await;
    }
    let _ = cdp
        .call(
            Some(sid),
            "Runtime.evaluate",
            json!({ "expression": hydrate_expr, "returnByValue": true }),
            timeout,
        )
        .await;

    Ok(())
}

fn handle_set_storage_state(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let filename = args
            .get("filename")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: filename"))?;

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        apply_storage_state_file(&cdp, &sid, &cfg, filename).await?;

        let mut resp = ToolResponse::new();
        resp.add_result(format!("Storage state restored from {filename}"));
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_storage_state_json() {
        let raw = r#"{
          "cookies": [{"name":"sid","value":"abc","domain":"example.com","path":"/","expires":-1,"httpOnly":true,"secure":true,"sameSite":"Lax"}],
          "origins": [{"origin":"https://example.com","localStorage":[{"name":"theme","value":"dark"}]}]
        }"#;
        let parsed: StorageStateFile = serde_json::from_str(raw).expect("parse");
        assert_eq!(parsed.cookies.len(), 1);
        assert_eq!(parsed.cookies[0].name, "sid");
        assert_eq!(parsed.origins[0].local_storage[0].value, "dark");
    }
}
