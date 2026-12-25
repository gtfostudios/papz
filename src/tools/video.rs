//! Screencast video recording, chapter cards, and action callout overlays (`devtools` capability).
//! Improved over upstream `video.ts`: streams CDP `Page.screencastFrame` JPEG frames straight into
//! native `ffmpeg` (`libx264` MP4 / `libvpx-vp9` WebM), auto-pads odd dimensions for `yuv420p`,
//! guarantees playable output even on static pages, and provides live DOM action callouts.

use crate::context::{ActiveVideo, BrowserContextManager};
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Context};
use base64::Engine as _;
use serde_json::{json, Value};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;

pub static BROWSER_START_VIDEO: ToolDef = ToolDef {
    name: "browser_start_video",
    capability: "devtools",
    description: "Start headless video recording of the active tab via CDP screencast + ffmpeg (.mp4 H.264 or .webm VP9).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "filename": {
                    "type": "string",
                    "description": "Output video filename (.mp4 or .webm). Defaults to outputDir/video-<ts>.mp4."
                },
                "size": {
                    "type": "object",
                    "properties": {
                        "width": { "type": "integer", "minimum": 64 },
                        "height": { "type": "integer", "minimum": 64 }
                    },
                    "required": ["width", "height"],
                    "description": "Optional max video dimensions."
                },
                "fps": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 60,
                    "description": "Output video frame rate (defaults to 25)."
                },
                "cursor": {
                    "type": "boolean",
                    "description": "Render an animated cursor overlay on pointer movements and clicks."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_start_video,
};

pub static BROWSER_STOP_VIDEO: ToolDef = ToolDef {
    name: "browser_stop_video",
    capability: "devtools",
    description:
        "Stop video recording, finalize the encoded MP4/WebM file, and return its path and stats.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_stop_video,
};

pub static BROWSER_VIDEO_CHAPTER: ToolDef = ToolDef {
    name: "browser_video_chapter",
    capability: "devtools",
    description: "Display a full-screen blurred chapter title card in the page for the active video recording.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "title": { "type": "string", "description": "Chapter title text." },
                "description": { "type": "string", "description": "Optional chapter subtitle/description." },
                "duration": {
                    "type": "integer",
                    "minimum": 100,
                    "maximum": 10000,
                    "description": "Duration in milliseconds to display the chapter card (defaults to 1200)."
                }
            },
            "required": ["title"],
            "additionalProperties": false
        })
    },
    handler: handle_video_chapter,
};

pub static BROWSER_VIDEO_SHOW_ACTIONS: ToolDef = ToolDef {
    name: "browser_video_show_actions",
    capability: "devtools",
    description: "Enable live visual callouts, click-point ripples, and element outlines for subsequent actions during video recording.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "duration": {
                    "type": "integer",
                    "minimum": 100,
                    "maximum": 10000,
                    "description": "How long each action callout stays visible in milliseconds (defaults to 500)."
                },
                "position": {
                    "type": "string",
                    "enum": ["top-left", "top", "top-right", "bottom-left", "bottom", "bottom-right"],
                    "description": "Badge corner position (defaults to top-right)."
                },
                "cursor": {
                    "type": "string",
                    "enum": ["none", "pointer"],
                    "description": "Cursor decoration style (defaults to pointer)."
                },
                "style": {
                    "type": "object",
                    "properties": {
                        "point": { "type": "string" },
                        "highlight": { "type": "string" },
                        "title": { "type": "string" }
                    },
                    "additionalProperties": false
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_video_show_actions,
};

pub static BROWSER_VIDEO_HIDE_ACTIONS: ToolDef = ToolDef {
    name: "browser_video_hide_actions",
    capability: "devtools",
    description: "Disable live action callout overlays.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_video_hide_actions,
};

/// Format an output path as an `ffmpeg` `file:` target safely across Unix and Windows
/// (strips Windows `\\?\` verbatim prefixes and normalizes backslashes to forward slashes).
pub fn format_ffmpeg_file_url(output_path: &Path) -> String {
    let clean = crate::security::strip_windows_verbatim_prefix(output_path);
    let raw = clean.to_string_lossy();
    let normalized = if raw.contains('\\') {
        raw.replace('\\', "/")
    } else {
        raw.into_owned()
    };
    format!("file:{normalized}")
}

/// Build deterministic `ffmpeg` arguments for MP4 (H.264) or WebM (VP9) image2pipe input.
pub fn build_ffmpeg_args(output_path: &Path, fps: u32) -> Vec<String> {
    let is_webm = output_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("webm"));

    let mut args = vec![
        "-y".to_string(),
        "-loglevel".to_string(),
        "error".to_string(),
        "-f".to_string(),
        "image2pipe".to_string(),
        "-vcodec".to_string(),
        "mjpeg".to_string(),
        "-r".to_string(),
        fps.to_string(),
        "-i".to_string(),
        "-".to_string(),
        "-vf".to_string(),
        "scale=trunc(iw/2)*2:trunc(ih/2)*2".to_string(),
    ];

    if is_webm {
        args.extend([
            "-c:v".to_string(),
            "libvpx-vp9".to_string(),
            "-deadline".to_string(),
            "realtime".to_string(),
            "-cpu-used".to_string(),
            "6".to_string(),
            "-b:v".to_string(),
            "0".to_string(),
            "-crf".to_string(),
            "34".to_string(),
        ]);
    } else {
        args.extend([
            "-c:v".to_string(),
            "libx264".to_string(),
            "-preset".to_string(),
            "ultrafast".to_string(),
            "-crf".to_string(),
            "26".to_string(),
            "-pix_fmt".to_string(),
            "yuv420p".to_string(),
            "-movflags".to_string(),
            "+faststart".to_string(),
        ]);
    }

    // Prefix `file:` so ffmpeg never interprets output paths as CLI options or network protocols.
    args.push(format_ffmpeg_file_url(output_path));
    args
}

async fn install_cursor_overlay(cdp: &crate::cdp::CdpClient, sid: &str, timeout: Duration) {
    let expr = r#"(() => {
        if (window.__cdpMcpCursor) return;
        const dot = document.createElement('div');
        dot.id = '__cdpMcpCursor';
        dot.setAttribute('aria-hidden', 'true');
        dot.style.cssText = 'position:fixed;left:-32px;top:-32px;width:16px;height:16px;margin:-8px 0 0 -8px;border-radius:50%;background:rgba(239,68,68,0.85);border:2px solid #fff;box-shadow:0 2px 6px rgba(0,0,0,0.4);pointer-events:none;z-index:2147483647;transition:left 80ms linear,top 80ms linear,transform 80ms ease;';
        (document.body || document.documentElement).appendChild(dot);
        const onMove = (e) => { dot.style.left = e.clientX + 'px'; dot.style.top = e.clientY + 'px'; };
        const onDown = () => { dot.style.transform = 'scale(1.45)'; };
        const onUp = () => { dot.style.transform = 'scale(1)'; };
        window.addEventListener('mousemove', onMove, true);
        window.addEventListener('mousedown', onDown, true);
        window.addEventListener('mouseup', onUp, true);
        window.__cdpMcpCursor = { dot, onMove, onDown, onUp };
    })()"#;
    let _ = cdp
        .call(
            Some(sid),
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            timeout,
        )
        .await;
}

fn handle_start_video(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let (cdp, sid, cfg) = {
            let mut mgr = ctx.lock().await;
            if mgr.active_video.is_some() {
                let mut resp = ToolResponse::new();
                resp.add_error("Video recording is already active; call browser_stop_video first.");
                return Ok(resp.to_mcp_result());
            }
            let cfg = mgr.config.clone();
            let (cdp, sid) = mgr.active_session().await?;
            (cdp, sid, cfg)
        };

        let fps = args
            .get("fps")
            .and_then(Value::as_u64)
            .map(|f| f.clamp(1, 60) as u32)
            .unwrap_or(25);
        let cursor = args.get("cursor").and_then(Value::as_bool).unwrap_or(false);
        let max_w = args
            .pointer("/size/width")
            .and_then(Value::as_u64)
            .map(|w| w.clamp(64, 3840) as u32)
            .unwrap_or(cfg.viewport.width);
        let max_h = args
            .pointer("/size/height")
            .and_then(Value::as_u64)
            .map(|h| h.clamp(64, 2160) as u32)
            .unwrap_or(cfg.viewport.height);

        let output_path = BrowserContextManager::resolve_output_path(
            &cfg,
            args.get("filename").and_then(Value::as_str),
            "video",
            "mp4",
        )?;
        if let Some(parent) = output_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }

        // 1. Spawn ffmpeg receiving MJPEG frames over stdin (`kill_on_drop` prevents orphans).
        let ff_args = build_ffmpeg_args(&output_path, fps);
        let mut cmd = Command::new("ffmpeg");
        cmd.args(&ff_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            cmd.creation_flags(0x0800_0000);
        }
        let mut child = cmd
            .spawn()
            .context("failed to spawn ffmpeg — ensure ffmpeg is installed in PATH")?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("failed to capture ffmpeg stdin"))?;

        // 2. Subscribe to CDP screencast events BEFORE calling `Page.startScreencast`.
        let mut events = cdp.subscribe();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<Option<Vec<u8>>>();
        let frames = Arc::new(AtomicUsize::new(0));
        let frames_task = Arc::clone(&frames);
        let cdp_task = Arc::clone(&cdp);
        let sid_task = sid.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    stop_res = &mut stop_rx => {
                        if let Ok(Some(fallback_jpeg)) = stop_res {
                            if stdin.write_all(&fallback_jpeg).await.is_ok() {
                                frames_task.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        break;
                    }
                    ev_res = events.recv() => {
                        match ev_res {
                            Ok(ev) if ev.method == "Page.screencastFrame"
                                && ev.session_id.as_deref() == Some(sid_task.as_str()) =>
                            {
                                if let Some(ack_id) = ev.params.get("sessionId").and_then(Value::as_i64) {
                                    let _ = cdp_task
                                        .call(
                                            Some(&sid_task),
                                            "Page.screencastFrameAck",
                                            json!({ "sessionId": ack_id }),
                                            Duration::from_secs(2),
                                        )
                                        .await;
                                }
                                if let Some(b64) = ev.params.get("data").and_then(Value::as_str) {
                                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
                                        if stdin.write_all(&bytes).await.is_ok() {
                                            frames_task.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }

            let _ = stdin.shutdown().await;
            drop(stdin);

            let out = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
                .await
                .map_err(|_| anyhow!("ffmpeg timed out finalizing video"))??;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                return Err(anyhow!(
                    "ffmpeg exited with status {}: {}",
                    out.status,
                    err.trim()
                ));
            }
            Ok(())
        });

        // 3. Optional cursor overlay + start CDP screencast stream.
        if cursor {
            install_cursor_overlay(&cdp, &sid, cfg.action_timeout).await;
        }
        cdp.call(
            Some(&sid),
            "Page.startScreencast",
            json!({
                "format": "jpeg",
                "quality": 80,
                "maxWidth": max_w,
                "maxHeight": max_h,
                "everyNthFrame": 1
            }),
            cfg.action_timeout,
        )
        .await?;

        {
            let mut mgr = ctx.lock().await;
            mgr.active_video = Some(ActiveVideo {
                session_id: sid,
                output_path: output_path.clone(),
                started_at: Instant::now(),
                frames,
                stop_tx: Some(stop_tx),
                task,
            });
        }

        let mut resp = ToolResponse::new();
        resp.add_result(format!(
            "Video recording started ({max_w}x{max_h} @ {fps}fps) -> {}",
            output_path.display()
        ));
        Ok(resp.to_mcp_result())
    })
}

fn handle_stop_video(_args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let (cdp, cfg, mut vid) = {
            let mut mgr = ctx.lock().await;
            let Some(vid) = mgr.active_video.take() else {
                let mut resp = ToolResponse::new();
                resp.add_result("No videos were recorded.");
                return Ok(resp.to_mcp_result());
            };
            let cdp = mgr.ensure_ready().await?;
            let cfg = mgr.config.clone();
            (cdp, cfg, vid)
        };

        let _ = cdp
            .call(
                Some(&vid.session_id),
                "Page.stopScreencast",
                json!({}),
                cfg.action_timeout,
            )
            .await;

        // Guarantee at least 1 frame even if the page stayed completely static during recording.
        let fallback_jpeg = if vid.frames.load(Ordering::Relaxed) == 0 {
            cdp.call(
                Some(&vid.session_id),
                "Page.captureScreenshot",
                json!({ "format": "jpeg", "quality": 80 }),
                cfg.action_timeout,
            )
            .await
            .ok()
            .and_then(|v| {
                v.get("data")
                    .and_then(Value::as_str)
                    .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
            })
        } else {
            None
        };

        if let Some(tx) = vid.stop_tx.take() {
            let _ = tx.send(fallback_jpeg);
        }

        let join_res = vid.task.await.context("video recorder task panicked")?;
        if let Err(e) = join_res {
            let mut resp = ToolResponse::new();
            resp.add_error(format!("Video finalization failed: {e}"));
            return Ok(resp.to_mcp_result());
        }

        let elapsed_ms = vid.started_at.elapsed().as_millis();
        let frame_count = vid.frames.load(Ordering::Relaxed);
        let size_kb = tokio::fs::metadata(&vid.output_path)
            .await
            .map(|m| m.len() as f64 / 1024.0)
            .unwrap_or(0.0);

        let mut resp = ToolResponse::new();
        resp.add_result(format!(
            "Video recording saved ({elapsed_ms} ms, {frame_count} frame(s), {size_kb:.1} KiB).\n- [Video]({})",
            vid.output_path.display()
        ));
        Ok(resp.to_mcp_result())
    })
}

fn handle_video_chapter(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let title = args
            .get("title")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("missing required string parameter: title"))?
            .to_string();
        let description = args
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let duration_ms = args
            .get("duration")
            .and_then(Value::as_u64)
            .map(|d| d.clamp(100, 10_000))
            .unwrap_or(1_200);

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let payload =
            serde_json::to_string(&json!({ "title": title, "description": description }))?;

        let show_expr = format!(
            "((p) => {{ \
                const old = document.getElementById('__cdpMcpChapterCard'); \
                if (old) old.remove(); \
                const card = document.createElement('div'); \
                card.id = '__cdpMcpChapterCard'; \
                card.setAttribute('aria-hidden', 'true'); \
                card.style.cssText = 'position:fixed;inset:0;z-index:2147483647;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;background:rgba(15,23,42,0.82);backdrop-filter:blur(8px);color:#f8fafc;font-family:system-ui,sans-serif;text-align:center;padding:32px;pointer-events:none;'; \
                const h = document.createElement('div'); \
                h.textContent = p.title; \
                h.style.cssText = 'font-size:36px;font-weight:700;letter-spacing:-0.02em;'; \
                card.appendChild(h); \
                if (p.description) {{ \
                    const sub = document.createElement('div'); \
                    sub.textContent = p.description; \
                    sub.style.cssText = 'font-size:18px;color:#cbd5e1;max-width:640px;'; \
                    card.appendChild(sub); \
                }} \
                (document.body || document.documentElement).appendChild(card); \
                return true; \
            }})({payload})"
        );

        cdp.call(
            Some(&sid),
            "Runtime.evaluate",
            json!({ "expression": show_expr, "returnByValue": true }),
            cfg.action_timeout,
        )
        .await?;

        tokio::time::sleep(Duration::from_millis(duration_ms)).await;

        let _ = cdp
            .call(
                Some(&sid),
                "Runtime.evaluate",
                json!({
                    "expression": "(() => { const c = document.getElementById('__cdpMcpChapterCard'); if (c) c.remove(); })()",
                    "returnByValue": true
                }),
                cfg.action_timeout,
            )
            .await;

        let mut resp = ToolResponse::new();
        resp.add_result(format!("Chapter '{title}' added ({duration_ms}ms)."));
        Ok(resp.to_mcp_result())
    })
}

fn handle_video_show_actions(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let duration_ms = args
            .get("duration")
            .and_then(Value::as_u64)
            .map(|d| d.clamp(100, 10_000))
            .unwrap_or(500);
        let position = args
            .get("position")
            .and_then(Value::as_str)
            .unwrap_or("top-right");
        let cursor = args
            .get("cursor")
            .and_then(Value::as_str)
            .unwrap_or("pointer");
        let point_css = args
            .pointer("/style/point")
            .and_then(Value::as_str)
            .unwrap_or("");
        let highlight_css = args
            .pointer("/style/highlight")
            .and_then(Value::as_str)
            .unwrap_or("");
        let title_css = args
            .pointer("/style/title")
            .and_then(Value::as_str)
            .unwrap_or("");

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let payload = serde_json::to_string(&json!({
            "duration": duration_ms,
            "position": position,
            "cursor": cursor,
            "pointCss": point_css,
            "highlightCss": highlight_css,
            "titleCss": title_css,
        }))?;

        let expr = format!(
            "((opts) => {{ \
                if (window.__cdpMcpActionOverlay && window.__cdpMcpActionOverlay.teardown) {{ \
                    window.__cdpMcpActionOverlay.teardown(); \
                }} \
                const posMap = {{ \
                    'top-left': 'top:12px;left:12px;', \
                    'top': 'top:12px;left:50%;transform:translateX(-50%);', \
                    'top-right': 'top:12px;right:12px;', \
                    'bottom-left': 'bottom:12px;left:12px;', \
                    'bottom': 'bottom:12px;left:50%;transform:translateX(-50%);', \
                    'bottom-right': 'bottom:12px;right:12px;' \
                }}; \
                const root = document.createElement('div'); \
                root.id = '__cdpMcpActionLayer'; \
                root.setAttribute('aria-hidden', 'true'); \
                root.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483646;'; \
                const banner = document.createElement('div'); \
                banner.style.cssText = 'position:fixed;' + (posMap[opts.position] || posMap['top-right']) \
                    + 'padding:6px 12px;border-radius:8px;background:rgba(15,23,42,0.9);color:#f8fafc;' \
                    + 'font:600 13px/18px ui-monospace,SFMono-Regular,monospace;opacity:0;transition:opacity 120ms;' \
                    + (opts.titleCss || ''); \
                root.appendChild(banner); \
                (document.body || document.documentElement).appendChild(root); \
                let timer = null; \
                const flash = (label, el, x, y) => {{ \
                    banner.textContent = label; \
                    banner.style.opacity = '1'; \
                    clearTimeout(timer); \
                    timer = setTimeout(() => {{ banner.style.opacity = '0'; }}, opts.duration); \
                    if (opts.cursor !== 'none' && typeof x === 'number' && typeof y === 'number') {{ \
                        const dot = document.createElement('div'); \
                        dot.style.cssText = 'position:fixed;left:' + x + 'px;top:' + y + 'px;width:18px;height:18px;margin:-9px 0 0 -9px;border-radius:50%;background:rgba(239,68,68,0.55);border:2px solid #ef4444;pointer-events:none;' + (opts.pointCss || ''); \
                        root.appendChild(dot); \
                        setTimeout(() => dot.remove(), opts.duration); \
                    }} \
                    if (el && el.getBoundingClientRect) {{ \
                        const r = el.getBoundingClientRect(); \
                        const box = document.createElement('div'); \
                        box.style.cssText = 'position:fixed;left:' + r.left + 'px;top:' + r.top + 'px;width:' + r.width + 'px;height:' + r.height + 'px;border:2px solid #38bdf8;border-radius:4px;pointer-events:none;' + (opts.highlightCss || ''); \
                        root.appendChild(box); \
                        setTimeout(() => box.remove(), opts.duration); \
                    }} \
                }}; \
                const onClick = (e) => flash('click ' + (e.target.tagName || '').toLowerCase(), e.target, e.clientX, e.clientY); \
                const onInput = (e) => flash('input ' + (e.target.name || e.target.id || e.target.tagName || '').toLowerCase(), e.target); \
                const onKey = (e) => flash('key ' + e.key, e.target); \
                window.addEventListener('click', onClick, true); \
                window.addEventListener('input', onInput, true); \
                window.addEventListener('keydown', onKey, true); \
                window.__cdpMcpActionOverlay = {{ \
                    teardown: () => {{ \
                        window.removeEventListener('click', onClick, true); \
                        window.removeEventListener('input', onInput, true); \
                        window.removeEventListener('keydown', onKey, true); \
                        root.remove(); \
                    }} \
                }}; \
                return true; \
            }})({payload})"
        );

        cdp.call(
            Some(&sid),
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            cfg.action_timeout,
        )
        .await?;

        let mut resp = ToolResponse::new();
        resp.add_result("Action annotations enabled.");
        Ok(resp.to_mcp_result())
    })
}

fn handle_video_hide_actions(
    _args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let _ = cdp
            .call(
                Some(&sid),
                "Runtime.evaluate",
                json!({
                    "expression": "(() => { if (window.__cdpMcpActionOverlay && window.__cdpMcpActionOverlay.teardown) { window.__cdpMcpActionOverlay.teardown(); delete window.__cdpMcpActionOverlay; } })()",
                    "returnByValue": true
                }),
                cfg.action_timeout,
            )
            .await;

        let mut resp = ToolResponse::new();
        resp.add_result("Action annotations disabled.");
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn selects_h264_for_mp4_and_vp9_for_webm() {
        let mp4 = build_ffmpeg_args(&PathBuf::from("/tmp/demo.mp4"), 25);
        assert!(mp4.iter().any(|a| a == "libx264"));
        assert!(mp4.iter().any(|a| a == "+faststart"));

        let webm = build_ffmpeg_args(&PathBuf::from("/tmp/demo.webm"), 15);
        assert!(webm.iter().any(|a| a == "libvpx-vp9"));
        assert!(webm.iter().any(|a| a == "15"));

        assert_eq!(
            format_ffmpeg_file_url(Path::new(r"\\?\C:\Users\alice\Temp\demo.mp4")),
            "file:C:/Users/alice/Temp/demo.mp4"
        );
    }
}
