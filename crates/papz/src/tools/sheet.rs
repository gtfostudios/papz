//! Contact-sheet & 3-up SSIM visual-diff MCP tool (`core` capability).
//! Composes local image files (PNG/JPEG/WebP), multi-viewport/multi-URL live captures,
//! or 3-up Baseline | Current | 8x8 SSIM regression strips in-process via `papz-paint`.

use crate::context::BrowserContextManager;
use crate::engine::ScreenshotRequest;
use crate::response::ToolResponse;
use crate::security::{resolve_safe_read_path, MAX_READ_FILE_BYTES};
use crate::tools::navigate::navigate_current_tab;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Context, Result};
use papz_paint::{
    compare_image_ssim_heatmap, compose_image_sheet, parse_hex_color, PngSheetInput,
    SheetCaptionPos, SheetFit, SheetOptions,
};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const MAX_IMAGE_TILES: usize = 36;
const MAX_CAPTURE_TILES: usize = 24;
const MAX_WAIT_MS: u64 = 5_000;

pub static BROWSER_CONTACT_SHEET: ToolDef = ToolDef {
    name: "browser_contact_sheet",
    capability: "core",
    description: "Compose image paths (PNG/JPEG/WebP), multi-viewport/multi-URL live captures, or a 3-up Baseline|Current|8x8 SSIM regression strip into a labeled PNG contact sheet.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "images": {
                    "type": "array",
                    "description": "Local image paths (PNG/JPEG/WebP) as '<path>', '<path>:<label>[:#rrggbb]', or { path, label?, labelColor? } objects.",
                    "items": {
                        "oneOf": [
                            { "type": "string" },
                            {
                                "type": "object",
                                "properties": {
                                    "path": { "type": "string" },
                                    "label": { "type": "string" },
                                    "labelColor": { "type": "string" }
                                },
                                "required": ["path"],
                                "additionalProperties": false
                            }
                        ]
                    }
                },
                "captures": {
                    "type": "array",
                    "description": "Capture multiple viewports and/or URLs into a labeled contact sheet.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "url": { "type": "string", "description": "Optional URL to navigate to before capturing." },
                            "width": { "type": "integer", "description": "Optional viewport width (64..=16384)." },
                            "height": { "type": "integer", "description": "Optional viewport height (64..=16384)." },
                            "label": { "type": "string", "description": "Optional tile caption label." },
                            "labelColor": { "type": "string", "description": "Optional caption hex color (#rrggbb)." },
                            "fullPage": { "type": "boolean", "description": "Capture full scrollable page when true." },
                            "waitMs": { "type": "integer", "description": "Optional settle delay in ms (0..=5000)." }
                        },
                        "additionalProperties": false
                    }
                },
                "diff": {
                    "type": "object",
                    "description": "Build a 3-up Baseline | Current | 8x8 SSIM thermal heatmap strip. Omit 'current' to capture the active page live.",
                    "properties": {
                        "baseline": { "type": "string", "description": "Path to baseline image (PNG/JPEG/WebP)." },
                        "current": { "type": "string", "description": "Optional path to current image (PNG/JPEG/WebP); omit to capture active tab." },
                        "baselineLabel": { "type": "string", "description": "Optional label for baseline tile (default: 'Baseline')." },
                        "currentLabel": { "type": "string", "description": "Optional label for current tile (default: 'Current')." },
                        "threshold": { "type": "number", "description": "SSIM pass threshold in 0.0..=1.0 (default: 0.985)." }
                    },
                    "required": ["baseline"],
                    "additionalProperties": false
                },
                "filename": {
                    "type": "string",
                    "description": "Optional output PNG path inside the allowed workspace/output/temp directory."
                },
                "layout": {
                    "type": "string",
                    "enum": ["grid", "row", "col"],
                    "description": "Shorthand grid arrangement ('row' = single horizontal strip, 'col' = single vertical stack)."
                },
                "columns": {
                    "type": "integer",
                    "description": "Explicit grid column count (0 = auto; defaults to 3 for diff mode)."
                },
                "cellWidth": {
                    "type": "integer",
                    "description": "Target content width per tile in px (0 = auto; defaults to 640 for diff mode)."
                },
                "cellHeight": {
                    "type": "integer",
                    "description": "Target content height per tile in px (0 = auto)."
                },
                "fit": {
                    "type": "string",
                    "enum": ["contain", "cover", "stretch"],
                    "description": "Tile scaling fit mode (default: contain)."
                },
                "gap": { "type": "integer", "description": "Pixel gutter between tiles (default: 16)." },
                "border": { "type": "integer", "description": "Outer sheet border in px (default: 20)." },
                "bg": { "type": "string", "description": "Sheet background hex color (default: #09090b)." },
                "cellBg": { "type": "string", "description": "Tile backdrop hex color (default: #111114)." },
                "captionBg": { "type": "string", "description": "Caption bar background hex color." },
                "captionFg": { "type": "string", "description": "Default caption text hex color." },
                "captionHeight": { "type": "integer", "description": "Caption bar height in px (0 disables captions)." },
                "captionPos": {
                    "type": "string",
                    "enum": ["top", "bottom"],
                    "description": "Caption placement ('top' or 'bottom')."
                },
                "fontSize": { "type": "number", "description": "Caption font size in px (default: 16)." },
                "title": { "type": "string", "description": "Optional sheet header title." },
                "noCaptions": { "type": "boolean", "description": "Disable caption bars when true." },
                "noTileBorder": { "type": "boolean", "description": "Disable 1px tile card borders when true." },
                "inlineImage": {
                    "type": "boolean",
                    "description": "Include inline base64 PNG image block in MCP result (defaults to true when filename is omitted)."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_contact_sheet,
};

struct OwnedTile {
    bytes: Vec<u8>,
    label: Option<String>,
    label_color: Option<[u8; 4]>,
}

struct ImageSpec {
    path: String,
    label: Option<String>,
    label_color: Option<[u8; 4]>,
}

struct CaptureSpec {
    url: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    label: Option<String>,
    label_color: Option<[u8; 4]>,
    full_page: bool,
    wait_ms: u64,
}

fn parse_inline_tile_spec(raw: &str, default_fg: [u8; 4]) -> ImageSpec {
    // Support `<path>:<label>[:#rrggbb]` while preserving Windows drive letters (`C:\...`).
    let search_from = if raw.len() >= 2 && raw.as_bytes()[1] == b':' {
        2
    } else {
        0
    };
    let Some(rel_colon) = raw[search_from..].find(':') else {
        return ImageSpec {
            path: raw.to_string(),
            label: None,
            label_color: None,
        };
    };
    let colon_idx = search_from + rel_colon;
    let path = raw[..colon_idx].to_string();
    let rest = &raw[colon_idx + 1..];
    if let Some((label, color_hex)) = rest.rsplit_once(':') {
        let trimmed = color_hex.trim();
        if trimmed.starts_with('#') && matches!(trimmed.len(), 4 | 7 | 9) {
            return ImageSpec {
                path,
                label: (!label.is_empty()).then(|| label.to_string()),
                label_color: Some(parse_hex_color(trimmed, default_fg)),
            };
        }
    }
    ImageSpec {
        path,
        label: (!rest.is_empty()).then(|| rest.to_string()),
        label_color: None,
    }
}

fn parse_sheet_options(args: &Value, tile_count: usize, is_diff: bool) -> Result<SheetOptions> {
    let fit_raw = args.get("fit").and_then(Value::as_str).unwrap_or("contain");
    let fit = SheetFit::parse(fit_raw)
        .ok_or_else(|| anyhow!("invalid fit '{fit_raw}' (expected contain|cover|stretch)"))?;

    let caption_pos_raw = args
        .get("captionPos")
        .and_then(Value::as_str)
        .unwrap_or("top");
    let caption_pos = SheetCaptionPos::parse(caption_pos_raw)
        .ok_or_else(|| anyhow!("invalid captionPos '{caption_pos_raw}' (expected top|bottom)"))?;

    let layout = args.get("layout").and_then(Value::as_str);
    let explicit_cols = args
        .get("columns")
        .and_then(Value::as_u64)
        .map(|v| v.min(64) as u32);
    let columns = match layout {
        Some("row") => tile_count as u32,
        Some("col") => 1,
        Some("grid") | None => explicit_cols.unwrap_or(if is_diff { 3 } else { 0 }),
        Some(other) => {
            return Err(anyhow!(
                "invalid layout '{other}' (expected grid|row|col)"
            ))
        }
    };

    let no_captions = args
        .get("noCaptions")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let default_opts = SheetOptions::default();

    let mut opts = SheetOptions {
        columns,
        cell_width: args
            .get("cellWidth")
            .and_then(Value::as_u64)
            .map(|v| v.min(8_192) as u32)
            .unwrap_or(if is_diff { 640 } else { 0 }),
        cell_height: args
            .get("cellHeight")
            .and_then(Value::as_u64)
            .map(|v| v.min(8_192) as u32)
            .unwrap_or(0),
        fit,
        gap: args
            .get("gap")
            .and_then(Value::as_u64)
            .map(|v| v.min(512) as u32)
            .unwrap_or(default_opts.gap),
        border: args
            .get("border")
            .and_then(Value::as_u64)
            .map(|v| v.min(512) as u32)
            .unwrap_or(default_opts.border),
        caption_height: if no_captions {
            0
        } else {
            args.get("captionHeight")
                .and_then(Value::as_u64)
                .map(|v| v.min(256) as u32)
                .unwrap_or(default_opts.caption_height)
        },
        caption_font_size: args
            .get("fontSize")
            .and_then(Value::as_f64)
            .map(|v| (v as f32).clamp(8.0, 96.0))
            .unwrap_or(default_opts.caption_font_size),
        caption_pos,
        title: args
            .get("title")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        ..default_opts
    };

    if let Some(hex) = args.get("bg").and_then(Value::as_str) {
        opts.background = parse_hex_color(hex, opts.background);
    }
    if let Some(hex) = args.get("cellBg").and_then(Value::as_str) {
        opts.cell_bg = parse_hex_color(hex, opts.cell_bg);
    }
    if let Some(hex) = args.get("captionBg").and_then(Value::as_str) {
        opts.caption_bg = parse_hex_color(hex, opts.caption_bg);
    }
    if let Some(hex) = args.get("captionFg").and_then(Value::as_str) {
        opts.caption_fg = parse_hex_color(hex, opts.caption_fg);
    }
    if args
        .get("noTileBorder")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        opts.tile_border_color = None;
    }

    Ok(opts)
}

async fn read_sandboxed_image(
    cfg: &crate::config::ResolvedConfig,
    raw_path: &str,
) -> Result<(std::path::PathBuf, Vec<u8>)> {
    let canonical = resolve_safe_read_path(cfg, raw_path)?;
    let meta = tokio::fs::metadata(&canonical)
        .await
        .with_context(|| format!("failed to stat image {}", canonical.display()))?;
    if meta.len() > MAX_READ_FILE_BYTES {
        return Err(anyhow!(
            "image '{}' ({} bytes) exceeds {} byte limit",
            canonical.display(),
            meta.len(),
            MAX_READ_FILE_BYTES
        ));
    }
    let bytes = tokio::fs::read(&canonical)
        .await
        .with_context(|| format!("failed to read image {}", canonical.display()))?;
    Ok((canonical, bytes))
}

fn default_label_from_path(path: &Path) -> Option<String> {
    path.file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn handle_contact_sheet(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let has_images = args.get("images").is_some();
        let has_captures = args.get("captures").is_some();
        let has_diff = args.get("diff").is_some();
        let mode_count = usize::from(has_images) + usize::from(has_captures) + usize::from(has_diff);
        if mode_count != 1 {
            return Err(anyhow!(
                "browser_contact_sheet requires exactly one of 'images', 'captures', or 'diff'"
            ));
        }

        let filename = args.get("filename").and_then(Value::as_str);
        let inline_image = args
            .get("inlineImage")
            .and_then(Value::as_bool)
            .unwrap_or(filename.is_none());

        let cfg = { ctx.lock().await.config.clone() };
        let default_fg = args
            .get("captionFg")
            .and_then(Value::as_str)
            .map(|h| parse_hex_color(h, SheetOptions::default().caption_fg))
            .unwrap_or(SheetOptions::default().caption_fg);

        let mut owned_tiles: Vec<OwnedTile> = Vec::new();
        let mut ssim_summary: Option<String> = None;

        // 1. Gather tiles according to mode (images | captures | diff).
        if has_images {
            let arr = args
                .get("images")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("'images' must be an array"))?;
            if arr.is_empty() {
                return Err(anyhow!("'images' must contain at least one image path"));
            }
            if arr.len() > MAX_IMAGE_TILES {
                return Err(anyhow!(
                    "'images' supports at most {MAX_IMAGE_TILES} tiles (got {})",
                    arr.len()
                ));
            }
            for item in arr {
                let spec = if let Some(s) = item.as_str() {
                    parse_inline_tile_spec(s, default_fg)
                } else if let Some(obj) = item.as_object() {
                    let path = obj
                        .get("path")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow!("each image object requires a string 'path'"))?
                        .to_string();
                    let label = obj
                        .get("label")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    let label_color = obj
                        .get("labelColor")
                        .and_then(Value::as_str)
                        .map(|h| parse_hex_color(h, default_fg));
                    ImageSpec {
                        path,
                        label,
                        label_color,
                    }
                } else {
                    return Err(anyhow!(
                        "each entry in 'images' must be a path string or {{ path, label?, labelColor? }} object"
                    ));
                };
                let (canon, bytes) = read_sandboxed_image(&cfg, &spec.path).await?;
                let label = spec.label.or_else(|| default_label_from_path(&canon));
                owned_tiles.push(OwnedTile {
                    bytes,
                    label,
                    label_color: spec.label_color,
                });
            }
        } else if has_captures {
            let arr = args
                .get("captures")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("'captures' must be an array"))?;
            if arr.is_empty() {
                return Err(anyhow!("'captures' must contain at least one capture spec"));
            }
            if arr.len() > MAX_CAPTURE_TILES {
                return Err(anyhow!(
                    "'captures' supports at most {MAX_CAPTURE_TILES} tiles (got {})",
                    arr.len()
                ));
            }
            let mut specs = Vec::with_capacity(arr.len());
            for item in arr {
                let obj = item
                    .as_object()
                    .ok_or_else(|| anyhow!("each entry in 'captures' must be an object"))?;
                let width = obj
                    .get("width")
                    .and_then(Value::as_u64)
                    .map(|v| v.clamp(64, 16_384) as u32);
                let height = obj
                    .get("height")
                    .and_then(Value::as_u64)
                    .map(|v| v.clamp(64, 16_384) as u32);
                specs.push(CaptureSpec {
                    url: obj.get("url").and_then(Value::as_str).map(ToOwned::to_owned),
                    width,
                    height,
                    label: obj
                        .get("label")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    label_color: obj
                        .get("labelColor")
                        .and_then(Value::as_str)
                        .map(|h| parse_hex_color(h, default_fg)),
                    full_page: obj
                        .get("fullPage")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    wait_ms: obj
                        .get("waitMs")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        .min(MAX_WAIT_MS),
                });
            }

            let orig_vp = cfg.viewport;
            let mut resized = false;
            let (engine, sid, live_cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
            let timeout = live_cfg.action_timeout;

            for cap in specs {
                let target_w = cap.width.unwrap_or(orig_vp.width);
                let target_h = cap.height.unwrap_or(orig_vp.height);
                if cap.width.is_some() || cap.height.is_some() {
                    engine
                        .set_viewport(&sid, target_w, target_h, timeout)
                        .await?;
                    resized = true;
                }
                if let Some(ref url) = cap.url {
                    if let Some(nav_err) = navigate_current_tab(url, &ctx).await? {
                        if resized {
                            let _ = engine
                                .set_viewport(&sid, orig_vp.width, orig_vp.height, timeout)
                                .await;
                        }
                        return Err(anyhow!("{nav_err}"));
                    }
                }
                if cap.wait_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(cap.wait_ms)).await;
                }
                let bytes = engine
                    .capture_screenshot(
                        &sid,
                        ScreenshotRequest {
                            format: "png".to_string(),
                            quality: None,
                            full_page: cap.full_page,
                            omit_background: false,
                            clip: None,
                        },
                        timeout,
                    )
                    .await?;
                let label = cap.label.or_else(|| {
                    Some(match cap.url {
                        Some(ref u) => format!("{u} ({target_w}x{target_h})"),
                        None => format!("{target_w}x{target_h}"),
                    })
                });
                owned_tiles.push(OwnedTile {
                    bytes,
                    label,
                    label_color: cap.label_color,
                });
            }

            if resized {
                let _ = engine
                    .set_viewport(&sid, orig_vp.width, orig_vp.height, timeout)
                    .await;
            }
        } else {
            let diff_obj = args
                .get("diff")
                .and_then(Value::as_object)
                .ok_or_else(|| anyhow!("'diff' must be an object"))?;
            let baseline_path = diff_obj
                .get("baseline")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("'diff.baseline' path is required"))?;
            let (_, base_bytes) = read_sandboxed_image(&cfg, baseline_path).await?;
            let cur_bytes = if let Some(cur_path) = diff_obj.get("current").and_then(Value::as_str)
            {
                read_sandboxed_image(&cfg, cur_path).await?.1
            } else {
                let (engine, sid, live_cfg) =
                    BrowserContextManager::active_engine_shared(&ctx).await?;
                engine
                    .capture_screenshot(
                        &sid,
                        ScreenshotRequest {
                            format: "png".to_string(),
                            quality: None,
                            full_page: false,
                            omit_background: false,
                            clip: None,
                        },
                        live_cfg.action_timeout,
                    )
                    .await?
            };

            let threshold = diff_obj
                .get("threshold")
                .and_then(Value::as_f64)
                .unwrap_or(0.985)
                .clamp(0.0, 1.0);
            let ssim = compare_image_ssim_heatmap(&base_bytes, &cur_bytes)
                .ok_or_else(|| anyhow!("failed to decode baseline/current images for SSIM diff"))?;
            let passed = ssim.mean_ssim >= threshold;
            let status_color = if passed {
                [52, 211, 153, 255]
            } else {
                [248, 113, 113, 255]
            };
            let base_label = diff_obj
                .get("baselineLabel")
                .and_then(Value::as_str)
                .unwrap_or("Baseline")
                .to_string();
            let cur_label = diff_obj
                .get("currentLabel")
                .and_then(Value::as_str)
                .unwrap_or("Current")
                .to_string();
            let heat_label = format!("8x8 SSIM {:.4}", ssim.mean_ssim);

            ssim_summary = Some(format!(
                "SSIM: {:.4} (min block {:.4}, changed {}/{} blocks, threshold {:.4}, {})",
                ssim.mean_ssim,
                ssim.min_block_ssim,
                ssim.changed_blocks,
                ssim.total_blocks,
                threshold,
                if passed { "PASS" } else { "DIFF" }
            ));

            owned_tiles.push(OwnedTile {
                bytes: base_bytes,
                label: Some(base_label),
                label_color: Some([161, 161, 170, 255]),
            });
            owned_tiles.push(OwnedTile {
                bytes: cur_bytes,
                label: Some(cur_label),
                label_color: Some(status_color),
            });
            owned_tiles.push(OwnedTile {
                bytes: ssim.heatmap_png,
                label: Some(heat_label),
                label_color: Some([251, 191, 36, 255]),
            });
        }

        // 2. Compose contact sheet in-process via `papz-paint` and persist inside path jail.
        let opts = parse_sheet_options(&args, owned_tiles.len(), has_diff)?;
        let inputs: Vec<PngSheetInput<'_>> = owned_tiles
            .iter()
            .map(|t| PngSheetInput {
                png_bytes: t.bytes.as_slice(),
                label: t.label.as_deref(),
                label_color: t.label_color,
            })
            .collect();
        let (out_w, out_h, png_bytes) = compose_image_sheet(&inputs, &opts)
            .map_err(|e| anyhow!("failed to compose contact sheet: {e}"))?;

        let out_path = BrowserContextManager::resolve_output_path(&cfg, filename, "sheet", "png")?;
        if let Some(parent) = out_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        tokio::fs::write(&out_path, &png_bytes)
            .await
            .with_context(|| format!("failed to write contact sheet {}", out_path.display()))?;

        // 3. Emit concise MCP response + optional inline PNG block.
        let mut resp = ToolResponse::new();
        let mut summary = format!(
            "- [Contact sheet ({} tiles, {}x{})]({})",
            owned_tiles.len(),
            out_w,
            out_h,
            out_path.display()
        );
        if let Some(ref ssim_line) = ssim_summary {
            summary.push('\n');
            summary.push_str(ssim_line);
        }
        resp.add_result(summary);
        if inline_image {
            resp.add_image(png_bytes, "image/png");
        }
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_tile_specs_with_optional_label_and_hex_color() {
        let fg = [228, 228, 231, 255];
        let a = parse_inline_tile_spec("/tmp/a.png", fg);
        assert_eq!(a.path, "/tmp/a.png");
        assert_eq!(a.label, None);
        assert_eq!(a.label_color, None);

        let b = parse_inline_tile_spec("/tmp/a.png:Before:#34d399", fg);
        assert_eq!(b.path, "/tmp/a.png");
        assert_eq!(b.label.as_deref(), Some("Before"));
        assert_eq!(b.label_color, Some([52, 211, 153, 255]));

        let win = parse_inline_tile_spec(r"C:\shots\home.png:Home", fg);
        assert_eq!(win.path, r"C:\shots\home.png");
        assert_eq!(win.label.as_deref(), Some("Home"));
    }

    #[test]
    fn parses_sheet_options_layout_and_diff_defaults() {
        let diff_opts = parse_sheet_options(&json!({}), 3, true).expect("diff defaults");
        assert_eq!(diff_opts.columns, 3);
        assert_eq!(diff_opts.cell_width, 640);

        let row_opts = parse_sheet_options(&json!({"layout": "row", "fit": "cover"}), 4, false)
            .expect("row opts");
        assert_eq!(row_opts.columns, 4);
        assert_eq!(row_opts.fit, SheetFit::Cover);

        let col_opts =
            parse_sheet_options(&json!({"layout": "col", "noCaptions": true}), 4, false)
                .expect("col opts");
        assert_eq!(col_opts.columns, 1);
        assert_eq!(col_opts.caption_height, 0);
    }
}
