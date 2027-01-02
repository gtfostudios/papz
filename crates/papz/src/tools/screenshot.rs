//! Screenshot capture tool (`core` capability).
//! Implements the MCP screenshot capture tool contract.

use crate::context::BrowserContextManager;
use crate::engine::{ScreenshotClip, ScreenshotRequest};
use crate::response::ToolResponse;
use crate::snapshot_engine::{extract_target_arg, resolve_actionable_box_engine};
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Context, Result};
use papz_paint::vision::{build_observation_from_encoded, DamageRect, ObservationPreset};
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
                },
                "preset": {
                    "type": "string",
                    "enum": ["overview", "agent", "dirty_crop", "dual", "native"],
                    "description": "Optional token-budgeted lossless WebP vision preset: overview (768px/258 tok), agent (1280px/516 tok), dirty_crop (1:1 paintDamageSince ROI), dual (GUI-Geass 768px overview + 1:1 dirty crop = 516 tok), or native."
                },
                "sinceSeq": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Optional DOM mutationSeq from a prior observation; enables zero-token unchanged short-circuit and paintDamageSince dirty_crop/dual ROI extraction."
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
        let preset = match args.get("preset").and_then(Value::as_str) {
            Some(raw) => match ObservationPreset::parse(raw) {
                Some(p) => Some(p),
                None => {
                    let mut resp = ToolResponse::new();
                    resp.add_error(format!(
                        "unsupported screenshot preset '{raw}' (expected overview, agent, dirty_crop, dual, or native)"
                    ));
                    return Ok(resp.to_mcp_result());
                }
            },
            None => None,
        };
        let since_seq = args.get("sinceSeq").and_then(Value::as_u64);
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

        // 2. When a vision preset is requested, query paintDamageSince for zero-token
        //    unchanged short-circuit and exact dirty_crop/dual ROI extraction.
        let mut dirty_rects: Vec<DamageRect> = Vec::new();
        let mut current_seq: Option<u64> = None;
        if let Some(p) = preset {
            if let Some(seq) = since_seq {
                if let Ok(dmg) = engine.paint_damage_since(&sid, seq, None, timeout).await {
                    current_seq = dmg.get("currentSeq").and_then(Value::as_u64);
                    let has_damage = dmg
                        .get("hasDamage")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    if !has_damage {
                        let mut resp = ToolResponse::new();
                        resp.add_result(format!(
                            "- Unchanged since mutationSeq={seq} (currentSeq={}, preset={}, 0 vision tokens).",
                            current_seq.unwrap_or(seq),
                            p.as_str()
                        ));
                        return Ok(resp.to_mcp_result());
                    }
                    if let Some(r) = dmg.get("boundingRect").and_then(Value::as_object) {
                        let x = r.get("x").and_then(Value::as_f64).unwrap_or(0.0).max(0.0) as u32;
                        let y = r.get("y").and_then(Value::as_f64).unwrap_or(0.0).max(0.0) as u32;
                        let w = r
                            .get("width")
                            .and_then(Value::as_f64)
                            .unwrap_or(0.0)
                            .max(0.0)
                            .ceil() as u32;
                        let h = r
                            .get("height")
                            .and_then(Value::as_f64)
                            .unwrap_or(0.0)
                            .max(0.0)
                            .ceil() as u32;
                        if w > 0 && h > 0 {
                            dirty_rects.push(DamageRect::new(x, y, w, h));
                        }
                    }
                }
            } else if let Ok(st) = engine.page_state(&sid, timeout).await {
                current_seq = st.get("mutationSeq").and_then(Value::as_u64);
            }
        }

        let capture_fmt = if preset.is_some() { "png" } else { format };
        let bytes = engine
            .capture_screenshot(
                &sid,
                ScreenshotRequest {
                    format: capture_fmt.to_string(),
                    quality: (capture_fmt == "jpeg" || capture_fmt == "webp").then_some(90),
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

        // 3. Token-budgeted lossless WebP vision preset path (overview/agent/dirty_crop/dual/native).
        if let Some(p) = preset {
            if let Some(bundle) = build_observation_from_encoded(&bytes, &dirty_rects, p) {
                let mut resp = ToolResponse::new();
                let seq_note = current_seq
                    .map(|s| format!(" currentSeq={s}"))
                    .unwrap_or_default();
                resp.add_result(format!(
                    "- Vision observation preset={} surface={}x{} images={} est_gemini_tokens={}{seq_note}",
                    bundle.preset.as_str(),
                    bundle.surface_width,
                    bundle.surface_height,
                    bundle.images.len(),
                    bundle.total_est_gemini_tokens
                ));
                for (idx, img) in bundle.images.iter().enumerate() {
                    let prefix = format!("page-{}", img.role);
                    let target_name = if idx == 0 { filename } else { None };
                    let out_path =
                        BrowserContextManager::resolve_output_path(&cfg, target_name, &prefix, "webp")?;
                    if let Some(parent) = out_path.parent() {
                        tokio::fs::create_dir_all(parent)
                            .await
                            .with_context(|| format!("failed to create {}", parent.display()))?;
                    }
                    tokio::fs::write(&out_path, &img.bytes)
                        .await
                        .with_context(|| format!("failed to write screenshot {}", out_path.display()))?;
                    resp.add_result(format!(
                        "- [{} ({}x{}, {} B, {} tok, {})]({})",
                        img.role,
                        img.width,
                        img.height,
                        img.bytes.len(),
                        img.est_gemini_tokens,
                        img.coord_hint.format_one_line(),
                        out_path.display()
                    ));
                    if filename.is_none() {
                        resp.add_image(img.bytes.clone(), img.mime_type);
                    }
                }
                return Ok(resp.to_mcp_result());
            }
        }

        // 4. Default path: persist file and return Markdown link (+ inline image block when filename omitted).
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
