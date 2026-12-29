//! File upload (`Page.fileChooserOpened` + `DOM.setFileInputFiles`) and synthetic drag-drop tools.
//! Mirrors upstream `packages/playwright-core/src/tools/backend/files.ts`.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::snapshot_engine::{
    capture_snapshot_yaml, extract_target_arg, resolve_actionable_box, SnapshotOptions,
};
use crate::tools::snapshot::sync_tab_state;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Context};
use base64::Engine as _;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

pub static BROWSER_FILE_UPLOAD: ToolDef = ToolDef {
    name: "browser_file_upload",
    capability: "core",
    description:
        "Upload one or multiple files to an active file chooser dialog (omit paths to cancel).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Absolute paths to files to upload. Omit to cancel the file chooser."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_file_upload,
};

pub static BROWSER_DROP: ToolDef = ToolDef {
    name: "browser_drop",
    capability: "core",
    description:
        "Drop local files and/or MIME-typed data onto an element as a synthetic DragEvent.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": { "type": "string", "description": "Human-readable element description." },
                "ref": { "type": "string", "description": "Exact target element reference from browser_snapshot." },
                "target": { "type": "string", "description": "Exact target element reference or unique CSS selector." },
                "paths": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Absolute paths to local files to drop onto the element."
                },
                "data": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Map of MIME type -> string value (e.g. {\"text/plain\": \"hello\"})."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_drop,
};

fn guess_mime(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("pdf") => "application/pdf",
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("html" | "htm") => "text/html",
        Some("txt" | "md" | "log") => "text/plain",
        _ => "application/octet-stream",
    }
}

fn handle_file_upload(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let paths: Option<Vec<String>> = args.get("paths").and_then(Value::as_array).map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        });

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let chooser = {
            let tabs = { ctx.lock().await.shared_tabs.clone() };
            let mut st = tabs.lock().await;
            st.current_mut().and_then(|t| t.pending_file_chooser.take())
        };

        let Some(fc) = chooser else {
            let mut resp = ToolResponse::new();
            resp.add_error("No file chooser visible");
            return Ok(resp.to_mcp_result());
        };

        if let Some(ref file_paths) = paths {
            let mut safe_paths = Vec::with_capacity(file_paths.len());
            for p in file_paths {
                match crate::security::resolve_safe_read_path(&cfg, p) {
                    Ok(canon) => safe_paths.push(canon.to_string_lossy().to_string()),
                    Err(e) => {
                        let mut resp = ToolResponse::new();
                        resp.add_error(e.to_string());
                        return Ok(resp.to_mcp_result());
                    }
                }
            }
            cdp.call(
                Some(&sid),
                "DOM.setFileInputFiles",
                json!({
                    "files": safe_paths,
                    "backendNodeId": fc.backend_node_id
                }),
                cfg.action_timeout,
            )
            .await?;
        }

        tokio::time::sleep(Duration::from_millis(40)).await;
        let (headers, modal) = sync_tab_state(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.add_result(match paths {
            Some(ref p) => format!("Uploaded {} file(s)", p.len()),
            None => "Cancelled file chooser".to_string(),
        });
        resp.set_tabs(headers);
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else if let Ok(yaml) =
            capture_snapshot_yaml(&cdp, &sid, &SnapshotOptions::default(), cfg.action_timeout).await
        {
            resp.set_snapshot(yaml);
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_drop(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let target = extract_target_arg(&args)
            .ok_or_else(|| anyhow!("missing required parameter: ref (or target)"))?
            .to_string();
        let paths: Vec<String> = args
            .get("paths")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let data_map = args.get("data").and_then(Value::as_object).cloned();

        if paths.is_empty() && data_map.as_ref().is_none_or(|m| m.is_empty()) {
            return Err(anyhow!(
                "At least one of \"paths\" or \"data\" must be provided."
            ));
        }

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;

        // 1. Validate sandbox & size limit, then read local files into base64 descriptors.
        let mut file_specs: Vec<Value> = Vec::with_capacity(paths.len());
        for p in &paths {
            let safe_path = match crate::security::resolve_safe_read_path(&cfg, p) {
                Ok(c) => c,
                Err(e) => {
                    let mut resp = ToolResponse::new();
                    resp.add_error(e.to_string());
                    return Ok(resp.to_mcp_result());
                }
            };
            let meta = tokio::fs::metadata(&safe_path)
                .await
                .with_context(|| format!("failed to stat drop file {}", safe_path.display()))?;
            if meta.len() > crate::security::MAX_READ_FILE_BYTES {
                let mut resp = ToolResponse::new();
                resp.add_error(format!(
                    "Drop file '{}' exceeds 50 MiB size limit ({} bytes)",
                    safe_path.display(),
                    meta.len()
                ));
                return Ok(resp.to_mcp_result());
            }
            let bytes = tokio::fs::read(&safe_path)
                .await
                .with_context(|| format!("failed to read drop file {}", safe_path.display()))?;
            let name = safe_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string();
            let mime = guess_mime(&safe_path);
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            file_specs.push(json!({ "name": name, "mime": mime, "b64": b64 }));
        }

        if let Err(e) = resolve_actionable_box(&cdp, &sid, &target, false, cfg.action_timeout).await
        {
            let mut resp = ToolResponse::new();
            resp.add_error(e.to_string());
            return Ok(resp.to_mcp_result());
        }

        let target_lit = serde_json::to_string(&target)?;
        let files_lit = serde_json::to_string(&file_specs)?;
        let data_lit = serde_json::to_string(&data_map.unwrap_or_default())?;

        let expr = format!(
            "(() => {{ \
                const t = {target_lit}; \
                const refs = window.__cdpMcpRefs; \
                const el = (refs && refs.get(t)) || (() => {{ try {{ return document.querySelector(t); }} catch (_) {{ return null; }} }})(); \
                if (!el || !el.isConnected) return {{ err: 'Element not found: ' + t }}; \
                const dt = new DataTransfer(); \
                for (const [k, v] of Object.entries({data_lit})) {{ dt.setData(k, String(v)); }} \
                for (const f of {files_lit}) {{ \
                    const bin = atob(f.b64); \
                    const arr = new Uint8Array(bin.length); \
                    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i); \
                    dt.items.add(new File([arr], f.name, {{ type: f.mime }})); \
                }} \
                for (const type of ['dragenter', 'dragover', 'drop']) {{ \
                    el.dispatchEvent(new DragEvent(type, {{ bubbles: true, cancelable: true, dataTransfer: dt }})); \
                }} \
                return {{ ok: true }}; \
            }})()"
        );

        let res = cdp
            .call(
                Some(&sid),
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                cfg.action_timeout,
            )
            .await?;
        if let Some(err) = res.pointer("/result/value/err").and_then(Value::as_str) {
            let mut resp = ToolResponse::new();
            resp.add_error(err.to_string());
            return Ok(resp.to_mcp_result());
        }

        tokio::time::sleep(Duration::from_millis(40)).await;
        let (headers, modal) = sync_tab_state(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.add_result("Dropped payload onto target");
        resp.set_tabs(headers);
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else if let Ok(yaml) =
            capture_snapshot_yaml(&cdp, &sid, &SnapshotOptions::default(), cfg.action_timeout).await
        {
            resp.set_snapshot(yaml);
        }
        Ok(resp.to_mcp_result())
    })
}
