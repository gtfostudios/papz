//! Screenshot capture tool (`core` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/screenshot.ts`.

use crate::context::BrowserContextManager;
use crate::engine::{ScreenshotClip, ScreenshotRequest};
use crate::response::ToolResponse;
use crate::snapshot_engine::{extract_target_arg, resolve_actionable_box_engine};
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_TAKE_SCREENSHOT: ToolDef = ToolDef {
    name: "browser_take_screenshot",
    capability: "core",
    description: "Take a screenshot of the current page (viewport or fullPage).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": {
                    "type": "string",
                    "description": "Human-readable element description for element screenshots."
                },
                "ref": {
                    "type": "string",
                    "description": "Optional element ref from browser_snapshot to screenshot."
                },
                "target": {
                    "type": "string",
                    "description": "Optional element ref or CSS selector to screenshot."
                },
                "type": {
                    "type": "string",
                    "enum": ["png", "jpeg", "webp"],
                    "description": "Image format for the screenshot. Inferred from filename extension if unset, else png."
                },
                "filename": {
                    "type": "string",
                    "description": "Optional file path to save the screenshot to."
                },
                "fullPage": {
                    "type": "boolean",
                    "description": "When true, captures the full scrollable page beyond the viewport."
                },
                "omitBackground": {
                    "type": "boolean",
                    "description": "When true, hides default white background for transparent png/webp captures."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_screenshot,
};

fn infer_format(
    explicit: Option<&str>,
    filename: Option<&str>,
) -> Result<(&'static str, &'static str)> {
    if let Some(t) = explicit {
        return match t {
            "png" => Ok(("png", "image/png")),
            "jpeg" => Ok(("jpeg", "image/jpeg")),
            "webp" => Ok(("webp", "image/webp")),
            other => Err(anyhow!("unsupported screenshot type: {other}")),
        };
    }
    if let Some(ext) = filename
        .and_then(|f| Path::new(f).extension())
        .and_then(|e| e.to_str())
    {
        match ext.to_ascii_lowercase().as_str() {
            "jpg" | "jpeg" => return Ok(("jpeg", "image/jpeg")),
            "webp" => return Ok(("webp", "image/webp")),
            "png" => return Ok(("png", "image/png")),
            _ => {}
        }
    }
    Ok(("png", "image/png"))
}

fn handle_screenshot(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let filename = args.get("filename").and_then(Value::as_str);
        let explicit_type = args.get("type").and_then(Value::as_str);
        let full_page = args
            .get("fullPage")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let omit_bg = args
            .get("omitBackground")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let (format, mime_type) = infer_format(explicit_type, filename)?;

        let target_arg = extract_target_arg(&args);
        let element_label = args.get("element").and_then(Value::as_str);
        if full_page && target_arg.is_some() {
            let mut resp = ToolResponse::new();
            resp.add_error("fullPage cannot be used with element screenshots.");
            return Ok(resp.to_mcp_result());
        }

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let timeout = cfg.action_timeout;

        let clip_box = if let Some(target) = target_arg {
            match resolve_actionable_box_engine(engine.as_ref(), &sid, target, false, timeout).await
            {
                Ok(b) => Some(b),
                Err(e) => {
                    let mut resp = ToolResponse::new();
                    resp.add_error(e.to_string());
                    return Ok(resp.to_mcp_result());
                }
            }
        } else {
            None
        };

        let bytes = engine
            .capture_screenshot(
                &sid,
                ScreenshotRequest {
                    format: format.to_string(),
                    quality: (format == "jpeg" || format == "webp").then_some(90),
                    full_page,
                    omit_background: omit_bg,
                    clip: clip_box.map(|b| ScreenshotClip {
                        x: b.x,
                        y: b.y,
                        width: b.width,
                        height: b.height,
                        scale: 1.0,
                    }),
                },
                timeout,
            )
            .await?;

        // 3. Persist file and return Markdown link (+ inline image block when filename omitted).
        let prefix = if clip_box.is_some() {
            "element"
        } else {
            "page"
        };
        let out_path = BrowserContextManager::resolve_output_path(&cfg, filename, prefix, format)?;
        if let Some(parent) = out_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        tokio::fs::write(&out_path, &bytes)
            .await
            .with_context(|| format!("failed to write screenshot {}", out_path.display()))?;

        let label = if clip_box.is_some() {
            format!("Screenshot of {}", element_label.unwrap_or("element"))
        } else if full_page {
            "Screenshot of full page".to_string()
        } else {
            "Screenshot of viewport".to_string()
        };
        let mut resp = ToolResponse::new();
        resp.add_result(format!("- [{label}]({})", out_path.display()));
        if filename.is_none() {
            resp.add_image(bytes, mime_type);
        }
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_screenshot_format_from_type_or_extension() {
        assert_eq!(
            infer_format(None, None).expect("default"),
            ("png", "image/png")
        );
        assert_eq!(
            infer_format(None, Some("/tmp/out.jpg")).expect("jpg"),
            ("jpeg", "image/jpeg")
        );
        assert_eq!(
            infer_format(None, Some("shot.WEBP")).expect("webp"),
            ("webp", "image/webp")
        );
        assert_eq!(
            infer_format(Some("jpeg"), Some("shot.png")).expect("explicit wins"),
            ("jpeg", "image/jpeg")
        );
        assert!(infer_format(Some("bmp"), None).is_err());
    }
}
