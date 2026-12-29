//! CSS media feature emulation tool (`core` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/emulation.ts`.

use crate::context::BrowserContextManager;
#[cfg(test)]
use crate::context::MediaEmulationState;
use crate::engine::{EngineCapabilities, MediaEmulationRequest};
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::anyhow;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_EMULATE_MEDIA: ToolDef = ToolDef {
    name: "browser_emulate_media",
    capability: "core",
    description: "Emulate CSS media features (colorScheme, reducedMotion, forcedColors, contrast, media). Omitted parameters stay unchanged; null clears an override.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "colorScheme": {
                    "type": ["string", "null"],
                    "enum": ["light", "dark", null],
                    "description": "Emulates prefers-color-scheme."
                },
                "reducedMotion": {
                    "type": ["string", "null"],
                    "enum": ["reduce", "no-preference", null],
                    "description": "Emulates prefers-reduced-motion."
                },
                "forcedColors": {
                    "type": ["string", "null"],
                    "enum": ["active", "none", null],
                    "description": "Emulates forced-colors."
                },
                "contrast": {
                    "type": ["string", "null"],
                    "enum": ["more", "no-preference", null],
                    "description": "Emulates prefers-contrast."
                },
                "media": {
                    "type": ["string", "null"],
                    "enum": ["screen", "print", null],
                    "description": "Emulates CSS media type."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_emulate_media,
};

fn update_opt_field(
    args: &Value,
    key: &str,
    slot: &mut Option<String>,
    allowed: &[&str],
) -> anyhow::Result<bool> {
    let Some(val) = args.get(key) else {
        return Ok(false);
    };
    if val.is_null() {
        *slot = None;
        return Ok(true);
    }
    let s = val
        .as_str()
        .ok_or_else(|| anyhow!("invalid value for {key}"))?;
    if !allowed.contains(&s) {
        return Err(anyhow!("unsupported value '{s}' for {key}"));
    }
    *slot = Some(s.to_string());
    Ok(true)
}

#[cfg(test)]
fn build_cdp_media_params(state: &MediaEmulationState) -> Value {
    let mut features: Vec<Value> = Vec::new();
    if let Some(ref v) = state.color_scheme {
        features.push(json!({ "name": "prefers-color-scheme", "value": v }));
    }
    if let Some(ref v) = state.reduced_motion {
        features.push(json!({ "name": "prefers-reduced-motion", "value": v }));
    }
    if let Some(ref v) = state.forced_colors {
        features.push(json!({ "name": "forced-colors", "value": v }));
    }
    if let Some(ref v) = state.contrast {
        features.push(json!({ "name": "prefers-contrast", "value": v }));
    }
    json!({
        "media": state.media.as_deref().unwrap_or(""),
        "features": features,
    })
}

fn handle_emulate_media(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        EngineCapabilities::require(
            engine.capabilities().emulate_media,
            "media emulation",
            engine.kind(),
        )?;

        let (changed, state_snapshot) = {
            let tabs = { ctx.lock().await.shared_tabs.clone() };
            let mut st = tabs.lock().await;
            let tab = st
                .current_mut()
                .ok_or_else(|| anyhow!("no active browser tab"))?;
            let mut any = false;
            any |= update_opt_field(
                &args,
                "colorScheme",
                &mut tab.media_emulation.color_scheme,
                &["light", "dark"],
            )?;
            any |= update_opt_field(
                &args,
                "reducedMotion",
                &mut tab.media_emulation.reduced_motion,
                &["reduce", "no-preference"],
            )?;
            any |= update_opt_field(
                &args,
                "forcedColors",
                &mut tab.media_emulation.forced_colors,
                &["active", "none"],
            )?;
            any |= update_opt_field(
                &args,
                "contrast",
                &mut tab.media_emulation.contrast,
                &["more", "no-preference"],
            )?;
            any |= update_opt_field(
                &args,
                "media",
                &mut tab.media_emulation.media,
                &["screen", "print"],
            )?;
            (any, tab.media_emulation.clone())
        };

        let mut resp = ToolResponse::new();
        if !changed {
            resp.add_error("Specify at least one media feature to emulate.");
            return Ok(resp.to_mcp_result());
        }

        engine
            .emulate_media(
                &sid,
                MediaEmulationRequest {
                    media: state_snapshot.media,
                    color_scheme: state_snapshot.color_scheme,
                    reduced_motion: state_snapshot.reduced_motion,
                    forced_colors: state_snapshot.forced_colors,
                    contrast: state_snapshot.contrast,
                },
                cfg.action_timeout,
            )
            .await?;

        resp.add_result("Updated media emulation");
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_cdp_media_features_and_clears_nulls() {
        let mut st = MediaEmulationState::default();
        assert!(update_opt_field(
            &json!({"colorScheme": "dark"}),
            "colorScheme",
            &mut st.color_scheme,
            &["light", "dark"]
        )
        .expect("dark"));
        assert!(update_opt_field(
            &json!({"reducedMotion": "reduce"}),
            "reducedMotion",
            &mut st.reduced_motion,
            &["reduce", "no-preference"]
        )
        .expect("reduce"));
        let p = build_cdp_media_params(&st);
        assert_eq!(p["features"].as_array().map(Vec::len), Some(2));
        assert!(update_opt_field(
            &json!({"colorScheme": null}),
            "colorScheme",
            &mut st.color_scheme,
            &["light", "dark"]
        )
        .expect("clear"));
        assert!(st.color_scheme.is_none());
    }
}
