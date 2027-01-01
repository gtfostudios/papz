//! Native Rust CLI QA subcommands (`shot`, `visual-regression`, `a11y`, `responsive-audit`, `doctor`).
//! Generic by default (configurable via `config/papz-qa.toml`, `papz-qa.toml`, or `--qa-config`)
//! running on the built-in zero-copy Rust browser by default (or external Chromium/Firefox/WebKit/Servo).

use crate::ai_render::{
    format_ai_error, render_a11y_ai, render_doctor_ai, render_pair_ai, render_responsive_audit_ai,
    render_shot_ai, render_visual_regression_ai, A11yAiIssue, A11yAiRoute, DoctorAiData,
    DoctorEngineRow, PairAiData, ResponsiveAiCheck, ShotAiData, VisualAiRow,
};
use crate::browser::BrowserProcess;
use crate::cdp::CdpClient;
use crate::config::ResolvedConfig;
use anyhow::{anyhow, Context, Result};
use clap::{Args, Subcommand};
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const QA_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36";

/// Optional per-project QA configuration auto-loaded from `config/papz-qa.toml`,
/// `papz-qa.toml`, `config/papz.toml`, `papz.toml`, or `--qa-config <PATH>`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct QaProjectConfig {
    #[serde(alias = "baseUrl")]
    pub base_url: Option<String>,
    #[serde(alias = "hostResolverRules")]
    pub host_resolver_rules: Option<String>,
    #[serde(alias = "defaultUser")]
    pub default_user: Option<String>,
    #[serde(alias = "rulesPath")]
    pub rules_path: Option<String>,
    #[serde(alias = "sessionInitCmd")]
    pub session_init_cmd: Vec<String>,
    #[serde(alias = "sessionMintCmd")]
    pub session_mint_cmd: Vec<String>,
    #[serde(alias = "sessionMintAdminArg")]
    pub session_mint_admin_arg: Option<String>,
    #[serde(alias = "sessionRevokeCmd")]
    pub session_revoke_cmd: Vec<String>,
    #[serde(alias = "visualRoutes")]
    pub visual_routes: Vec<RouteEntry>,
    #[serde(alias = "a11yRoutes")]
    pub a11y_routes: Vec<RouteEntry>,
    pub routes: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct QaConfigEnvelope {
    pub qa: Option<QaProjectConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RouteEntry {
    pub path: String,
    pub label: Option<String>,
}

impl QaProjectConfig {
    pub fn load(root: &Path, explicit: Option<&PathBuf>) -> Self {
        let candidates: Vec<PathBuf> = if let Some(p) = explicit {
            vec![p.clone()]
        } else {
            vec![
                root.join("config/papz-qa.toml"),
                root.join("papz-qa.toml"),
                root.join("config/papz.toml"),
                root.join("papz.toml"),
            ]
        };
        for path in candidates {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                if let Ok(env) = toml::from_str::<QaConfigEnvelope>(&raw) {
                    if let Some(mut qa) = env.qa {
                        qa.promote_simple_routes();
                        return qa;
                    }
                }
                if let Ok(mut parsed) = toml::from_str::<Self>(&raw) {
                    parsed.promote_simple_routes();
                    return parsed;
                }
            }
        }
        Self::default()
    }

    fn promote_simple_routes(&mut self) {
        if !self.routes.is_empty() {
            if self.visual_routes.is_empty() {
                self.visual_routes = self
                    .routes
                    .iter()
                    .map(|p| RouteEntry {
                        path: p.clone(),
                        label: Some(p.clone()),
                    })
                    .collect();
            }
            if self.a11y_routes.is_empty() {
                self.a11y_routes = self
                    .routes
                    .iter()
                    .map(|p| RouteEntry {
                        path: p.clone(),
                        label: Some(p.clone()),
                    })
                    .collect();
            }
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum QaCommand {
    /// Capture a single (optionally authenticated) screenshot.
    Shot(ShotArgs),
    /// Compose PNG screenshots into a labeled contact sheet or before/after strip (in-process, zero ImageMagick).
    Sheet(SheetArgs),
    /// Run multi-viewport visual regression screenshots + horizontal overflow check.
    VisualRegression(VisualRegressionArgs),
    /// Run WCAG ARIA & screen-reader accessibility audit.
    A11y(A11yArgs),
    /// Run multi-viewport responsive, table, toolbar, chrome-budget & modal audit.
    ResponsiveAudit(ResponsiveAuditArgs),
    /// Diagnose browser discovery (Builtin default, Chromium, Firefox, WebKit, Servo), QuickJS/relay status, ffmpeg codecs, and live handshake latency.
    Doctor(DoctorArgs),
    /// Run the authenticated loopback WebSocket relay for the companion MV3 browser extension.
    Relay(RelayArgs),
    /// Mint a fresh 10-minute one-time Crockford Base32 pairing code for the browser extension.
    Pair(PairArgs),
    /// Expose `--browser builtin` over a loopback HTTP + WebSocket Chrome DevTools Protocol server.
    ServeCdp(crate::cdp_server::ServeCdpArgs),
}

#[derive(Debug, Args)]
pub struct RelayArgs {
    /// Loopback TCP port on 127.0.0.1 (auto-steps +1..+10 if busy; default 19222).
    #[arg(long, default_value_t = 19222)]
    pub port: u16,
    /// Directory for relay credentials & pairing state (`0600`).
    #[arg(long)]
    pub relay_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct PairArgs {
    /// Directory for relay credentials & pairing state (`0600`).
    #[arg(long)]
    pub relay_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Emit machine-readable JSON health report.
    #[arg(long)]
    pub json: bool,
    /// Skip live browser launch test (check binary discovery & ffmpeg only).
    #[arg(long)]
    pub no_launch: bool,
}

#[derive(Debug, Args)]
pub struct ShotArgs {
    /// Target URL to capture (defaults to config baseUrl or $PAPZ_BASE_URL or http://localhost:3000/).
    pub url: Option<String>,
    /// Output PNG path (defaults to `<temp_dir>/screenshot.png`).
    pub output: Option<PathBuf>,
    #[arg(long, default_value_t = 1280)]
    pub width: u32,
    #[arg(long, default_value_t = 900)]
    pub height: u32,
    #[arg(long, default_value_t = 500)]
    pub wait_ms: u64,
    #[arg(long)]
    pub full_page: bool,
    #[arg(long)]
    pub no_auth: bool,
    #[arg(long)]
    pub base_url: Option<String>,
    #[arg(long)]
    pub root: Option<PathBuf>,
    #[arg(long)]
    pub qa_config: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SheetArgs {
    /// Input PNGs as `<path>` or `<path>:<label>[:#rrggbb]`.
    #[arg(required = true)]
    pub inputs: Vec<String>,
    /// Output PNG path.
    #[arg(short = 'o', long)]
    pub output: PathBuf,
    /// Columns (`0` = auto, `1` = vertical stack).
    #[arg(long, default_value_t = 0)]
    pub cols: u32,
    /// Arrange all tiles in one horizontal strip (`cols = inputs.len()`).
    #[arg(long)]
    pub row: bool,
    /// Arrange all tiles in one vertical stack (`cols = 1`).
    #[arg(long)]
    pub col: bool,
    /// Target content width per tile (`0` = auto).
    #[arg(long, default_value_t = 0)]
    pub cell_width: u32,
    /// Target content height per tile (`0` = auto).
    #[arg(long, default_value_t = 0)]
    pub cell_height: u32,
    /// Scaling fit mode (`contain`, `cover`, or `stretch`).
    #[arg(long, default_value = "contain")]
    pub fit: String,
    /// Pixel gutter between tiles.
    #[arg(long, default_value_t = 16)]
    pub gap: u32,
    /// Outer sheet border in pixels.
    #[arg(long, default_value_t = 20)]
    pub border: u32,
    /// Sheet background hex color (`#09090b`).
    #[arg(long)]
    pub bg: Option<String>,
    /// Tile backdrop hex color (`#111114`).
    #[arg(long)]
    pub cell_bg: Option<String>,
    /// Caption bar background hex color.
    #[arg(long)]
    pub caption_bg: Option<String>,
    /// Default caption text hex color.
    #[arg(long)]
    pub caption_fg: Option<String>,
    /// Caption bar height in pixels (`0` disables captions).
    #[arg(long, default_value_t = 38)]
    pub caption_height: u32,
    /// Caption bar placement (`top` or `bottom`).
    #[arg(long, default_value = "top")]
    pub caption_pos: String,
    /// Caption font size in pixels.
    #[arg(long, default_value_t = 16.0)]
    pub font_size: f32,
    /// Optional sheet header title.
    #[arg(long)]
    pub title: Option<String>,
    /// Disable caption bars.
    #[arg(long)]
    pub no_captions: bool,
    /// Disable 1px tile frame borders.
    #[arg(long)]
    pub no_tile_border: bool,
    /// Positional labels paired with `inputs` (alternative to `path:label:#color`).
    #[arg(long = "label")]
    pub labels: Vec<String>,
    /// Positional hex label colors paired with `inputs`.
    #[arg(long = "label-color")]
    pub label_colors: Vec<String>,
}

#[derive(Debug, Args)]
pub struct VisualRegressionArgs {
    /// Optional explicit routes (overrides visualRoutes from papz-qa.toml).
    pub routes: Vec<String>,
    #[arg(long)]
    pub base_url: Option<String>,
    #[arg(long)]
    pub out_dir: Option<PathBuf>,
    /// Optional baseline PNG directory for `8x8` SSIM heatmap & HTML visual diff reporting.
    #[arg(long)]
    pub baseline_dir: Option<PathBuf>,
    /// Write or refresh baseline PNG snapshots (`--baseline-dir` or `<out_dir>/baseline`).
    #[arg(long)]
    pub update_baseline: bool,
    /// Emit labeled PNG contact sheets (`visual_sheet.png` + per-diff 3-up Baseline/Current/SSIM strips).
    #[arg(long)]
    pub sheet: bool,
    /// Minimum `8x8` structural similarity score (`0.0..=1.0`) required to pass baseline comparison.
    #[arg(long, default_value_t = 0.985)]
    pub ssim_threshold: f64,
    #[arg(long, default_value_t = 4)]
    pub concurrency: usize,
    #[arg(long)]
    pub no_auth: bool,
    #[arg(long)]
    pub root: Option<PathBuf>,
    #[arg(long)]
    pub qa_config: Option<PathBuf>,
    /// Maximum rows per table in `--ai` mode (default: 25; `0` = all).
    #[arg(long)]
    pub top: Option<usize>,
}

#[derive(Debug, Args)]
pub struct A11yArgs {
    /// Optional explicit routes (overrides a11yRoutes from papz-qa.json).
    pub routes: Vec<String>,
    #[arg(long)]
    pub base_url: Option<String>,
    #[arg(long, default_value_t = 4)]
    pub concurrency: usize,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub no_auth: bool,
    #[arg(long)]
    pub root: Option<PathBuf>,
    #[arg(long)]
    pub qa_config: Option<PathBuf>,
    /// Maximum rows per table in `--ai` mode (default: 25; `0` = all).
    #[arg(long)]
    pub top: Option<usize>,
}

#[derive(Debug, Args)]
pub struct ResponsiveAuditArgs {
    /// One or more route paths starting with `/` (defaults to `/`).
    pub routes: Vec<String>,
    /// Local QA username for project `sessionMintCmd` (overrides `defaultUser` in config).
    #[arg(long)]
    pub user: Option<String>,
    /// Append `sessionMintAdminArg` when minting a QA session.
    #[arg(long)]
    pub allow_admin: bool,
    /// Audit all viewports instead of only the `core` tier.
    #[arg(long)]
    pub all_viewports: bool,
    /// Comma-separated subset of viewport names (e.g. phone,chromebook,tablet).
    #[arg(long)]
    pub viewports: Option<String>,
    /// Save PNG screenshots (defaults to `<temp_dir>/papz` when passed without a path).
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub screenshots: Option<PathBuf>,
    /// Click a CSS selector after page load and verify any opened `<dialog open>` fits the viewport.
    #[arg(long)]
    pub open_click: Option<String>,
    /// Comma-separated browser engines for multi-engine parity sweeps (e.g. `chromium,firefox` or `chromium,firefox,webkit`).
    #[arg(long)]
    pub browsers: Option<String>,
    /// Emit machine-readable JSON instead of the human scorecard.
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub base_url: Option<String>,
    #[arg(long)]
    pub root: Option<PathBuf>,
    #[arg(long)]
    pub qa_config: Option<PathBuf>,
    /// Maximum rows per table in `--ai` mode (default: 25; `0` = all).
    #[arg(long)]
    pub top: Option<usize>,
}

/// Dispatch a QA CLI subcommand and return the Unix exit code (`0` = pass, `1` = audit issues, `2` = CLI/session error).
pub async fn run_qa_command(cmd: QaCommand, base_cfg: ResolvedConfig) -> Result<i32> {
    run_qa_command_with_ai(cmd, base_cfg, false).await
}

/// Dispatch a QA CLI subcommand with optional `--ai` compact rendering.
pub async fn run_qa_command_with_ai(
    cmd: QaCommand,
    base_cfg: ResolvedConfig,
    ai: bool,
) -> Result<i32> {
    match cmd {
        QaCommand::Shot(args) => run_shot(args, base_cfg, ai).await,
        QaCommand::Sheet(args) => run_sheet(args, ai).await,
        QaCommand::VisualRegression(args) => run_visual_regression(args, base_cfg, ai).await,
        QaCommand::A11y(args) => run_a11y(args, base_cfg, ai).await,
        QaCommand::ResponsiveAudit(args) => run_responsive_audit(args, base_cfg, ai).await,
        QaCommand::Doctor(args) => run_doctor(args, base_cfg, ai).await,
        QaCommand::Relay(args) => run_relay_command(args, base_cfg).await,
        QaCommand::Pair(args) => run_pair_command(args, base_cfg, ai).await,
        QaCommand::ServeCdp(args) => {
            crate::cdp_server::run_serve_cdp_cli(args, base_cfg).await?;
            Ok(0)
        }
    }
}

#[cfg(feature = "relay")]
async fn run_relay_command(args: RelayArgs, base_cfg: ResolvedConfig) -> Result<i32> {
    let relay_dir = args
        .relay_dir
        .or(base_cfg.relay_dir)
        .unwrap_or_else(crate::relay::default_relay_dir);
    let bound = crate::relay::BoundRelay::bind(crate::relay::RelayOptions {
        port: args.port,
        relay_dir,
        allow_test_origin: false,
    })
    .await?;

    println!("papz relay v{}", env!("CARGO_PKG_VERSION"));
    println!("  Extension WS : ws://{}/extension", bound.addr);
    println!(
        "  MCP Client WS: ws://{}/cdp (Bearer auth required)",
        bound.addr
    );
    println!("  State Dir    : {}", bound.relay_dir.display());
    println!(
        "  Pairing Code : {} (one-time, valid 10m; run `papz pair` to rotate)",
        bound.initial_pairing_code
    );
    println!("  Press Ctrl-C to stop.");

    tokio::select! {
        res = bound.serve() => {
            res?;
        }
        _ = tokio::signal::ctrl_c() => {
            eprintln!("papz relay shutting down.");
        }
    }
    Ok(0)
}

#[cfg(not(feature = "relay"))]
async fn run_relay_command(_args: RelayArgs, _base_cfg: ResolvedConfig) -> Result<i32> {
    Err(anyhow!(
        "papz was compiled without the 'relay' feature (rebuild with --features relay)"
    ))
}

#[cfg(feature = "relay")]
async fn run_pair_command(args: PairArgs, base_cfg: ResolvedConfig, ai: bool) -> Result<i32> {
    let relay_dir = args
        .relay_dir
        .or(base_cfg.relay_dir)
        .unwrap_or_else(crate::relay::default_relay_dir);
    let (code, port, ttl) = crate::relay::mint_pairing_code(&relay_dir)?;
    if ai {
        print!(
            "{}",
            render_pair_ai(&PairAiData {
                code,
                port,
                ttl_secs: ttl,
            })
        );
    } else {
        println!("Pairing Code : {code}");
        println!("Relay URL    : ws://127.0.0.1:{port}/extension");
        println!(
            "Expires In   : {}m (one-time use, 5-attempt lockout)",
            ttl / 60
        );
    }
    Ok(0)
}

#[cfg(not(feature = "relay"))]
async fn run_pair_command(_args: PairArgs, _base_cfg: ResolvedConfig, _ai: bool) -> Result<i32> {
    Err(anyhow!(
        "papz was compiled without the 'relay' feature (rebuild with --features relay)"
    ))
}

fn resolve_base_url(flag: Option<&str>, project: &QaProjectConfig) -> String {
    let raw = flag
        .map(ToOwned::to_owned)
        .or_else(|| std::env::var("PAPZ_BASE_URL").ok())
        .or_else(|| project.base_url.clone())
        .unwrap_or_else(|| "http://localhost:3000".to_string());
    raw.trim_end_matches('/').to_string()
}

fn resolve_root(flag: Option<&PathBuf>) -> PathBuf {
    flag.cloned()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Extract hostname from `http(s)://host[:port]/...` for CDP `Network.setCookie`.
pub fn extract_cookie_domain(base_url: &str) -> String {
    let after_scheme = base_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(base_url);
    let host_port = after_scheme.split('/').next().unwrap_or("localhost");
    host_port
        .split(':')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("localhost")
        .to_string()
}

/// Normalize a URL or route path for redirect comparisons (`/login/` -> `/login`, empty -> `/`).
pub fn extract_url_pathname(url_str: &str) -> String {
    let rest = url_str
        .split_once("://")
        .map(|(_, r)| r.find('/').map(|i| &r[i..]).unwrap_or("/"))
        .unwrap_or(url_str);
    let path_only = rest.split(['?', '#']).next().unwrap_or("/");
    let trimmed = path_only.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Slugify a route path into a safe filename stem (`/admin/vpn` -> `admin-vpn`, `/` -> `root`).
pub fn slug_route(route: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in route.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "root".to_string()
    } else {
        trimmed.to_string()
    }
}

fn build_qa_config(mut cfg: ResolvedConfig, host_rules: Option<&str>) -> ResolvedConfig {
    cfg.headless = true;
    cfg.ignore_https_errors = true;
    if cfg.user_agent.is_none() {
        cfg.user_agent = Some(QA_USER_AGENT.to_string());
    }
    if let Some(rules) = host_rules.filter(|s| !s.trim().is_empty()) {
        if !cfg
            .launch_args
            .iter()
            .any(|a| a.starts_with("--host-resolver-rules="))
        {
            cfg.launch_args
                .push(format!("--host-resolver-rules={rules}"));
        }
    }
    if !cfg.launch_args.iter().any(|a| a == "--disable-gpu") {
        cfg.launch_args.push("--disable-gpu".to_string());
    }
    cfg
}

fn run_session_init_cmd(root: &Path, project: &QaProjectConfig) -> Option<String> {
    let (prog, rest) = project.session_init_cmd.split_first()?;
    let mut cmd = StdCommand::new(prog);
    cmd.current_dir(root).args(rest);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let sid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sid.is_empty() {
        None
    } else {
        Some(sid)
    }
}

struct QaSessionGuard {
    root: PathBuf,
    revoke_cmd: Vec<String>,
    sid: Option<String>,
}

impl Drop for QaSessionGuard {
    fn drop(&mut self) {
        if let (Some(ref sid), Some((prog, rest))) = (&self.sid, self.revoke_cmd.split_first()) {
            let args: Vec<String> = rest.iter().map(|a| a.replace("{sid}", sid)).collect();
            let _ = StdCommand::new(prog)
                .current_dir(&self.root)
                .args(&args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

struct TabHandle {
    target_id: String,
    session_id: String,
}

/// Multi-engine QA helper wrapping a live `BrowserProcess` (Chromium CDP, Firefox BiDi, or WebKit WebDriver).
struct QaEngineSession {
    kind: crate::engine::BrowserKind,
    cdp: Option<Arc<CdpClient>>,
    bidi: Option<Arc<crate::bidi::BidiClient>>,
    webdriver: Option<Arc<crate::webdriver::WebDriverClient>>,
    engine: Arc<dyn crate::engine::BrowserEngine>,
    ctx_id: Option<String>,
}

impl QaEngineSession {
    async fn init(proc: &BrowserProcess, timeout: Duration) -> Self {
        let kind = proc.engine.kind();
        let ctx_id = if let Some(ref cdp) = proc.cdp {
            cdp.call(None, "Target.createBrowserContext", json!({}), timeout)
                .await
                .ok()
                .and_then(|v| {
                    v.get("browserContextId")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
        } else if let Some(ref bidi) = proc.bidi {
            bidi.call("browser.createUserContext", json!({}), timeout)
                .await
                .ok()
                .and_then(|v| {
                    v.get("userContext")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
        } else {
            None
        };

        Self {
            kind,
            cdp: proc.cdp.clone(),
            bidi: proc.bidi.clone(),
            webdriver: proc.webdriver.clone(),
            engine: proc.engine(),
            ctx_id,
        }
    }

    /// Classic W3C WebDriver uses a single active window pointer, so run tabs serially on WebKit.
    fn is_serial(&self) -> bool {
        self.webdriver.is_some()
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_tab(
        &self,
        width: u32,
        height: u32,
        is_mobile: bool,
        cookie_domain: &str,
        session_id: Option<&str>,
        timeout: Duration,
    ) -> Result<TabHandle> {
        if let Some(ref cdp) = self.cdp {
            return open_qa_tab(
                cdp,
                self.ctx_id.as_deref(),
                width,
                height,
                is_mobile,
                cookie_domain,
                session_id,
                timeout,
            )
            .await;
        }
        if let Some(ref bidi) = self.bidi {
            let mut params = json!({ "type": "tab" });
            if let (Some(ref uc), Some(obj)) = (&self.ctx_id, params.as_object_mut()) {
                obj.insert("userContext".to_string(), json!(uc));
            }
            let created = bidi.call("browsingContext.create", params, timeout).await?;
            let ctx = created
                .get("context")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("browsingContext.create returned no context"))?
                .to_string();
            let _ = self.engine.set_viewport(&ctx, width, height, timeout).await;
            if let Some(phpsessid) = session_id {
                let mut cookie_val = json!({
                    "name": "PHPSESSID",
                    "value": phpsessid,
                    "domain": cookie_domain,
                    "path": "/"
                });
                if let (Some(ref uc), Some(obj)) = (&self.ctx_id, cookie_val.as_object_mut()) {
                    obj.insert("userContext".to_string(), json!(uc));
                }
                let _ = self.engine.set_cookie(&ctx, cookie_val, timeout).await;
            }
            return Ok(TabHandle {
                target_id: ctx.clone(),
                session_id: ctx,
            });
        }
        if let Some(fut) = self.engine.create_engine_tab(width, height, timeout) {
            let handle = fut.await?;
            if let Some(phpsessid) = session_id {
                let _ = self
                    .engine
                    .set_cookie(
                        &handle,
                        json!({
                            "name": "PHPSESSID",
                            "value": phpsessid,
                            "domain": cookie_domain,
                            "path": "/"
                        }),
                        timeout,
                    )
                    .await;
            }
            return Ok(TabHandle {
                target_id: handle.clone(),
                session_id: handle,
            });
        }
        if let Some(ref wd) = self.webdriver {
            let handle = wd.current_window_handle(timeout).await?;
            let _ = self
                .engine
                .set_viewport(&handle, width, height, timeout)
                .await;
            return Ok(TabHandle {
                target_id: handle.clone(),
                session_id: handle,
            });
        }
        Err(anyhow!("unsupported QA browser transport"))
    }

    async fn navigate_and_collect(
        &self,
        sid: &str,
        url: &str,
        timeout: Duration,
        settle_ms: u64,
    ) -> Result<NavCapture> {
        if let Some(ref cdp) = self.cdp {
            return navigate_and_collect(cdp, sid, url, timeout, settle_ms).await;
        }
        let mut bidi_rx = self.bidi.as_ref().map(|b| b.subscribe());
        let nav = self.engine.navigate(sid, url, timeout).await?;
        if let Some(err) = nav.error_text {
            return Err(anyhow!("navigation failed: {err}"));
        }
        if settle_ms > 0 {
            tokio::time::sleep(Duration::from_millis(settle_ms)).await;
        }
        let mut console_errors = Vec::new();
        let mut bad_responses = Vec::new();
        let telem = self.engine.drain_telemetry(sid);
        for (lvl, txt) in telem.console {
            if lvl.eq_ignore_ascii_case("error") && !txt.is_empty() {
                console_errors.push(txt);
            }
        }
        for rec in telem.network {
            if rec.status >= 400 && !rec.url.contains("favicon.ico") {
                bad_responses.push(format!("{} {}", rec.status, rec.url));
            }
        }
        if let Some(ref mut rx) = bidi_rx {
            while let Ok(ev) = rx.try_recv() {
                let ctx_match = ev
                    .params
                    .get("context")
                    .and_then(Value::as_str)
                    .or_else(|| ev.params.pointer("/source/context").and_then(Value::as_str))
                    == Some(sid);
                if !ctx_match {
                    continue;
                }
                match ev.method.as_str() {
                    "log.entryAdded"
                        if ev.params.get("level").and_then(Value::as_str) == Some("error") =>
                    {
                        if let Some(txt) = ev.params.get("text").and_then(Value::as_str) {
                            if !txt.is_empty() {
                                console_errors.push(txt.to_string());
                            }
                        }
                    }
                    "network.responseCompleted" => {
                        let status = ev
                            .params
                            .pointer("/response/status")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let rurl = ev
                            .params
                            .pointer("/request/url")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if status >= 400 && !rurl.contains("favicon.ico") {
                            bad_responses.push(format!("{status} {rurl}"));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(NavCapture {
            console_errors,
            bad_responses,
        })
    }

    async fn eval_value(&self, sid: &str, expr: &str, timeout: Duration) -> Result<Value> {
        let out = self.engine.evaluate(sid, expr, false, timeout).await?;
        if let Some(exc) = out.exception {
            return Err(anyhow!("JS exception: {exc}"));
        }
        Ok(out.value.unwrap_or(Value::Null))
    }

    async fn save_png(
        &self,
        sid: &str,
        out_path: &Path,
        full_page: bool,
        timeout: Duration,
    ) -> Result<()> {
        if let Some(parent) = out_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let bytes = self
            .engine
            .capture_screenshot(
                sid,
                crate::engine::ScreenshotRequest {
                    format: "png".to_string(),
                    quality: None,
                    full_page,
                    omit_background: false,
                    clip: None,
                },
                timeout,
            )
            .await?;
        tokio::fs::write(out_path, &bytes)
            .await
            .with_context(|| format!("failed to write {}", out_path.display()))?;
        Ok(())
    }

    async fn close_tab(&self, tab: TabHandle, timeout: Duration) {
        let sid = tab.session_id.clone();
        if let Some(fut) = self.engine.close_engine_tab(&sid, timeout) {
            let _ = fut.await;
            return;
        }
        if let Some(ref cdp) = self.cdp {
            close_qa_tab(cdp, tab, timeout).await;
        } else if let Some(ref bidi) = self.bidi {
            let _ = bidi
                .call(
                    "browsingContext.close",
                    json!({ "context": tab.target_id }),
                    timeout,
                )
                .await;
        }
    }
}

fn parse_browser_list(
    csv: Option<&str>,
    default_kind: crate::engine::BrowserKind,
) -> Result<Vec<crate::engine::BrowserKind>> {
    let Some(raw) = csv.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(vec![default_kind]);
    };
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let kind: crate::engine::BrowserKind = trimmed.parse()?;
        if !out.contains(&kind) {
            out.push(kind);
        }
    }
    if out.is_empty() {
        out.push(default_kind);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn open_qa_tab(
    cdp: &CdpClient,
    browser_ctx_id: Option<&str>,
    width: u32,
    height: u32,
    is_mobile: bool,
    cookie_domain: &str,
    session_id: Option<&str>,
    timeout: Duration,
) -> Result<TabHandle> {
    let mut create = json!({ "url": "about:blank" });
    if let Some(cid) = browser_ctx_id {
        if let Some(obj) = create.as_object_mut() {
            obj.insert("browserContextId".to_string(), json!(cid));
        }
    }
    let created = cdp
        .call(None, "Target.createTarget", create, timeout)
        .await?;
    let target_id = created
        .get("targetId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("Target.createTarget returned no targetId"))?
        .to_string();
    let attached = cdp
        .call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
            timeout,
        )
        .await?;
    let sid = attached
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("Target.attachToTarget returned no sessionId"))?
        .to_string();

    for domain in [
        "Page.enable",
        "Runtime.enable",
        "Network.enable",
        "Log.enable",
    ] {
        let _ = cdp.call(Some(&sid), domain, json!({}), timeout).await;
    }
    let _ = cdp
        .call(
            Some(&sid),
            "Security.setIgnoreCertificateErrors",
            json!({ "ignore": true }),
            timeout,
        )
        .await;
    let _ = cdp
        .call(
            Some(&sid),
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": width,
                "height": height,
                "deviceScaleFactor": 1,
                "mobile": is_mobile
            }),
            timeout,
        )
        .await;
    let _ = cdp
        .call(
            Some(&sid),
            "Network.setUserAgentOverride",
            json!({ "userAgent": QA_USER_AGENT }),
            timeout,
        )
        .await;

    if let Some(phpsessid) = session_id {
        let _ = cdp
            .call(
                Some(&sid),
                "Network.setCookie",
                json!({
                    "name": "PHPSESSID",
                    "value": phpsessid,
                    "domain": cookie_domain,
                    "path": "/"
                }),
                timeout,
            )
            .await;
    }

    Ok(TabHandle {
        target_id,
        session_id: sid,
    })
}

struct NavCapture {
    console_errors: Vec<String>,
    bad_responses: Vec<String>,
}

/// Navigate a tab to `url`, wait for `loadEventFired` + network idle (inflight <= 2 for 200ms),
/// and collect console errors & HTTP >=400 responses along the way.
async fn navigate_and_collect(
    cdp: &CdpClient,
    sid: &str,
    url: &str,
    timeout: Duration,
    settle_ms: u64,
) -> Result<NavCapture> {
    let mut events = cdp.subscribe();
    let nav_res = cdp
        .call(Some(sid), "Page.navigate", json!({ "url": url }), timeout)
        .await?;
    if let Some(err_text) = nav_res.get("errorText").and_then(Value::as_str) {
        return Err(anyhow!("navigation failed: {err_text}"));
    }

    let deadline = Instant::now() + timeout;
    let mut loaded = false;
    let mut inflight: HashSet<String> = HashSet::new();
    let mut idle_since: Option<Instant> = None;
    let mut console_errors = Vec::new();
    let mut bad_responses = Vec::new();

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if loaded && inflight.len() <= 2 {
            let since = *idle_since.get_or_insert(now);
            if since.elapsed() >= Duration::from_millis(200) {
                break;
            }
        } else {
            idle_since = None;
        }

        let wait_step = Duration::from_millis(60).min(deadline.saturating_duration_since(now));
        match tokio::time::timeout(wait_step, events.recv()).await {
            Ok(Ok(ev)) if ev.session_id.as_deref() == Some(sid) => match ev.method.as_str() {
                "Page.loadEventFired" => {
                    loaded = true;
                }
                "Network.requestWillBeSent" => {
                    if let Some(id) = ev.params.get("requestId").and_then(Value::as_str) {
                        inflight.insert(id.to_string());
                    }
                }
                "Network.loadingFinished" | "Network.loadingFailed" => {
                    if let Some(id) = ev.params.get("requestId").and_then(Value::as_str) {
                        inflight.remove(id);
                    }
                }
                "Network.responseReceived" => {
                    let status = ev
                        .params
                        .pointer("/response/status")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let rurl = ev
                        .params
                        .pointer("/response/url")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if status >= 400 && !rurl.contains("favicon.ico") {
                        bad_responses.push(format!("{status} {rurl}"));
                    }
                }
                "Runtime.consoleAPICalled" => {
                    if ev.params.get("type").and_then(Value::as_str) == Some("error") {
                        let txt = ev
                            .params
                            .get("args")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|a| {
                                        a.get("value").and_then(Value::as_str).or_else(|| {
                                            a.get("description").and_then(Value::as_str)
                                        })
                                    })
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            })
                            .unwrap_or_default();
                        if !txt.is_empty() {
                            console_errors.push(txt);
                        }
                    }
                }
                "Runtime.exceptionThrown" => {
                    let txt = ev
                        .params
                        .pointer("/exceptionDetails/exception/description")
                        .or_else(|| ev.params.pointer("/exceptionDetails/text"))
                        .and_then(Value::as_str)
                        .unwrap_or("Uncaught exception");
                    console_errors.push(txt.to_string());
                }
                _ => {}
            },
            Ok(Ok(_)) => {}
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
            Err(_) => {}
        }
    }

    if settle_ms > 0 {
        tokio::time::sleep(Duration::from_millis(settle_ms)).await;
    }
    Ok(NavCapture {
        console_errors,
        bad_responses,
    })
}

async fn close_qa_tab(cdp: &CdpClient, tab: TabHandle, timeout: Duration) {
    let _ = cdp
        .call(
            None,
            "Target.closeTarget",
            json!({ "targetId": tab.target_id }),
            timeout,
        )
        .await;
}

// =============================================================================
// 1. `papz shot` (replaces bin/capture_screenshot.js)
// =============================================================================

async fn run_shot(args: ShotArgs, base_cfg: ResolvedConfig, ai: bool) -> Result<i32> {
    let root = resolve_root(args.root.as_ref());
    let project = QaProjectConfig::load(&root, args.qa_config.as_ref());
    let base_url = resolve_base_url(args.base_url.as_deref(), &project);
    let url = args.url.unwrap_or_else(|| format!("{base_url}/"));
    let output_path = args
        .output
        .unwrap_or_else(|| std::env::temp_dir().join("screenshot.png"));
    let session_id = if args.no_auth {
        None
    } else {
        run_session_init_cmd(&root, &project)
    };
    let cookie_domain = extract_cookie_domain(&url);

    let qa_cfg = build_qa_config(base_cfg, project.host_resolver_rules.as_deref());
    let proc = BrowserProcess::launch(&qa_cfg).await?;
    let timeout = Duration::from_secs(20);
    let session = QaEngineSession::init(&proc, timeout).await;

    let tab = session
        .open_tab(
            args.width,
            args.height,
            false,
            &cookie_domain,
            session_id.as_deref(),
            timeout,
        )
        .await?;

    let res = async {
        let _ = session
            .navigate_and_collect(&tab.session_id, &url, timeout, args.wait_ms)
            .await?;
        session
            .save_png(&tab.session_id, &output_path, args.full_page, timeout)
            .await
    }
    .await;

    session.close_tab(tab, timeout).await;
    proc.shutdown().await;
    res?;

    if ai {
        let bytes = tokio::fs::metadata(&output_path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        print!(
            "{}",
            render_shot_ai(&ShotAiData {
                url,
                width: args.width,
                height: args.height,
                full_page: args.full_page,
                bytes,
                out_path: output_path.display().to_string(),
            })
        );
    } else {
        println!(
            "Authenticated screenshot successfully saved to: {}",
            output_path.display()
        );
    }
    Ok(0)
}

// =============================================================================
// 2. `papz visual-regression`
// =============================================================================

const VISUAL_VIEWPORTS: &[(&str, u32, u32, bool)] = &[
    ("mobile", 375, 812, true),
    ("tablet", 768, 1024, false),
    ("desktop", 1440, 900, false),
];

struct VisualRow {
    route_label: String,
    viewport: String,
    file_path: Option<PathBuf>,
    overflow: String,
    overflow_ai: &'static str,
    ssim_label: String,
    ssim_pct: Option<f64>,
    errors: usize,
    status: &'static str,
    diff_entry: Option<papz_paint::VisualDiffHtmlEntry>,
}

/// Parses `<path>[:label[:#rrggbb]]` while preserving Windows drive prefixes like `C:\...`.
fn parse_sheet_tile_spec(raw: &str) -> (String, Option<String>, Option<[u8; 4]>) {
    let search_start = if raw.len() >= 2
        && raw.as_bytes()[0].is_ascii_alphabetic()
        && raw.as_bytes()[1] == b':'
    {
        2
    } else {
        0
    };
    let Some(rel_colon) = raw[search_start..].find(':') else {
        return (raw.to_string(), None, None);
    };
    let colon_idx = search_start + rel_colon;
    let path = raw[..colon_idx].to_string();
    let rest = &raw[colon_idx + 1..];
    if rest.is_empty() {
        return (path, None, None);
    }
    if let Some(last_colon) = rest.rfind(':') {
        let maybe_hex = rest[last_colon + 1..].trim();
        if maybe_hex.starts_with('#')
            && matches!(maybe_hex.len(), 4 | 7 | 9)
            && maybe_hex[1..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            let label = rest[..last_colon].trim();
            let color = papz_paint::parse_hex_color(maybe_hex, [228, 228, 231, 255]);
            return (
                path,
                if label.is_empty() {
                    None
                } else {
                    Some(label.to_string())
                },
                Some(color),
            );
        }
    }
    (path, Some(rest.to_string()), None)
}

async fn run_sheet(args: SheetArgs, ai: bool) -> Result<i32> {
    let Some(fit) = papz_paint::SheetFit::parse(&args.fit) else {
        eprintln!("error: invalid --fit '{}' (expected contain|cover|stretch)", args.fit);
        return Ok(2);
    };
    let Some(caption_pos) = papz_paint::SheetCaptionPos::parse(&args.caption_pos) else {
        eprintln!(
            "error: invalid --caption-pos '{}' (expected top|bottom)",
            args.caption_pos
        );
        return Ok(2);
    };

    let mut opts = papz_paint::SheetOptions {
        columns: if args.row {
            args.inputs.len() as u32
        } else if args.col {
            1
        } else {
            args.cols
        },
        cell_width: args.cell_width,
        cell_height: args.cell_height,
        fit,
        gap: args.gap,
        border: args.border,
        caption_height: if args.no_captions {
            0
        } else {
            args.caption_height
        },
        caption_font_size: args.font_size,
        caption_pos,
        title: args.title.clone(),
        ..papz_paint::SheetOptions::default()
    };
    if let Some(ref hex) = args.bg {
        opts.background = papz_paint::parse_hex_color(hex, opts.background);
    }
    if let Some(ref hex) = args.cell_bg {
        opts.cell_bg = papz_paint::parse_hex_color(hex, opts.cell_bg);
    }
    if let Some(ref hex) = args.caption_bg {
        opts.caption_bg = papz_paint::parse_hex_color(hex, opts.caption_bg);
    }
    if let Some(ref hex) = args.caption_fg {
        opts.caption_fg = papz_paint::parse_hex_color(hex, opts.caption_fg);
    }
    if args.no_tile_border {
        opts.tile_border_color = None;
    }

    let mut specs: Vec<(String, Option<String>, Option<[u8; 4]>)> = args
        .inputs
        .iter()
        .map(|s| parse_sheet_tile_spec(s))
        .collect();
    for (idx, (_, label, color)) in specs.iter_mut().enumerate() {
        if label.is_none() {
            if let Some(l) = args.labels.get(idx) {
                *label = Some(l.clone());
            }
        }
        if color.is_none() {
            if let Some(hex) = args.label_colors.get(idx) {
                *color = Some(papz_paint::parse_hex_color(hex, opts.caption_fg));
            }
        }
    }

    let mut raw_pngs: Vec<Vec<u8>> = Vec::with_capacity(specs.len());
    for (path, _, _) in &specs {
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("failed to read PNG '{path}'"))?;
        raw_pngs.push(bytes);
    }
    let inputs: Vec<papz_paint::PngSheetInput<'_>> = raw_pngs
        .iter()
        .zip(specs.iter())
        .map(|(bytes, (_, label, color))| papz_paint::PngSheetInput {
            png_bytes: bytes.as_slice(),
            label: label.as_deref(),
            label_color: *color,
        })
        .collect();

    let (w, h, png) = match papz_paint::compose_png_sheet(&inputs, &opts) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("error: {err}");
            return Ok(2);
        }
    };
    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }
    tokio::fs::write(&args.output, &png).await?;
    if ai {
        println!(
            "SHEET ok path={} tiles={} size={}x{} bytes={}",
            args.output.display(),
            inputs.len(),
            w,
            h,
            png.len()
        );
    } else {
        println!(
            "Sheet saved: {} ({} tiles, {}x{}, {} bytes)",
            args.output.display(),
            inputs.len(),
            w,
            h,
            png.len()
        );
    }
    Ok(0)
}

async fn run_visual_regression(
    args: VisualRegressionArgs,
    base_cfg: ResolvedConfig,
    ai: bool,
) -> Result<i32> {
    let root = resolve_root(args.root.as_ref());
    let project = QaProjectConfig::load(&root, args.qa_config.as_ref());
    let base_url = resolve_base_url(args.base_url.as_deref(), &project);
    let out_dir = args
        .out_dir
        .unwrap_or_else(|| root.join("reports/screenshots"));
    tokio::fs::create_dir_all(&out_dir).await?;
    let baseline_dir = args.baseline_dir.clone().or_else(|| {
        let candidate = out_dir.join("baseline");
        (args.update_baseline || candidate.is_dir()).then_some(candidate)
    });
    if args.update_baseline {
        if let Some(ref bdir) = baseline_dir {
            tokio::fs::create_dir_all(bdir).await?;
        }
    }
    let ssim_threshold = args.ssim_threshold.clamp(0.0, 1.0);
    let update_baseline = args.update_baseline;

    let routes: Vec<(String, String)> = if !args.routes.is_empty() {
        args.routes.iter().map(|r| (r.clone(), r.clone())).collect()
    } else if !project.visual_routes.is_empty() {
        project
            .visual_routes
            .iter()
            .map(|r| {
                (
                    r.path.clone(),
                    r.label.clone().unwrap_or_else(|| r.path.clone()),
                )
            })
            .collect()
    } else {
        vec![("/".to_string(), "Home".to_string())]
    };

    let session_id = if args.no_auth {
        None
    } else {
        run_session_init_cmd(&root, &project)
    };
    let cookie_domain = extract_cookie_domain(&base_url);

    if !ai {
        println!("=====================================================");
        println!("📸 Multi-Viewport Visual Snapshot Runner (papz)");
        println!("=====================================================\n");
    }

    let qa_cfg = build_qa_config(base_cfg, project.host_resolver_rules.as_deref());
    let proc = BrowserProcess::launch(&qa_cfg).await?;
    let timeout = Duration::from_secs(12);
    let session = Arc::new(QaEngineSession::init(&proc, timeout).await);
    let max_conc = if session.is_serial() {
        1
    } else {
        args.concurrency.clamp(1, 16)
    };
    let sem = Arc::new(Semaphore::new(max_conc));
    let mut futs = Vec::new();
    for (route_path, route_label) in &routes {
        for &(vp_name, vp_w, vp_h, is_mob) in VISUAL_VIEWPORTS {
            let sess = Arc::clone(&session);
            let sem_c = Arc::clone(&sem);
            let sid_cookie = session_id.clone();
            let domain = cookie_domain.clone();
            let page_url = format!("{base_url}{route_path}");
            let safe_slug = {
                let s = route_path.trim_start_matches('/').replace('/', "_");
                if s.is_empty() {
                    "root".to_string()
                } else {
                    s
                }
            };
            let file_name = format!("{safe_slug}_{vp_name}.png");
            let diff_name = format!("{safe_slug}_{vp_name}_diff.png");
            let file_path = out_dir.join(&file_name);
            let diff_path = out_dir.join(&diff_name);
            let base_dir_c = baseline_dir.clone();
            let out_dir_c = out_dir.clone();
            let r_label = route_label.clone();
            let v_name = vp_name.to_string();

            futs.push(async move {
                let _permit = sem_c.acquire_owned().await.ok();
                let tab = match sess
                    .open_tab(vp_w, vp_h, is_mob, &domain, sid_cookie.as_deref(), timeout)
                    .await
                {
                    Ok(t) => t,
                    Err(_) => {
                        return VisualRow {
                            route_label: r_label,
                            viewport: v_name,
                            file_path: None,
                            overflow: "ERROR".to_string(),
                            overflow_ai: "error",
                            ssim_label: "ERR".to_string(),
                            ssim_pct: None,
                            errors: 1,
                            status: "FAIL",
                            diff_entry: None,
                        };
                    }
                };

                let row = match sess
                    .navigate_and_collect(&tab.session_id, &page_url, timeout, 150)
                    .await
                {
                    Ok(cap) => {
                        let has_overflow = sess
                            .eval_value(
                                &tab.session_id,
                                &format!("document.documentElement.scrollWidth > {vp_w}"),
                                timeout,
                            )
                            .await
                            .ok()
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let _ = sess
                            .save_png(&tab.session_id, &file_path, false, timeout)
                            .await;

                        let mut ssim_ok = true;
                        let mut ssim_label = "n/a".to_string();
                        let mut ssim_pct = None;
                        let mut diff_entry = None;

                        if let Some(ref bdir) = base_dir_c {
                            let base_file = bdir.join(&file_name);
                            if update_baseline {
                                if let Ok(cur_bytes) = tokio::fs::read(&file_path).await {
                                    let _ = tokio::fs::write(&base_file, &cur_bytes).await;
                                    ssim_label = "SAVED".to_string();
                                }
                            } else if let (Ok(base_bytes), Ok(cur_bytes)) = (
                                tokio::fs::read(&base_file).await,
                                tokio::fs::read(&file_path).await,
                            ) {
                                if let Some(diff) =
                                    papz_paint::compare_png_ssim_heatmap(&base_bytes, &cur_bytes)
                                {
                                    let _ = tokio::fs::write(&diff_path, &diff.heatmap_png).await;
                                    ssim_ok = diff.mean_ssim >= ssim_threshold;
                                    ssim_label = format!("{:.4}", diff.mean_ssim);
                                    ssim_pct = Some(diff.mean_ssim * 100.0);
                                    let base_rel = base_file
                                        .strip_prefix(&out_dir_c)
                                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                                        .unwrap_or_else(|_| {
                                            base_file.to_string_lossy().into_owned()
                                        });
                                    diff_entry = Some(papz_paint::VisualDiffHtmlEntry {
                                        route_label: r_label.clone(),
                                        viewport: v_name.clone(),
                                        mean_ssim: diff.mean_ssim,
                                        changed_blocks: diff.changed_blocks,
                                        total_blocks: diff.total_blocks,
                                        passed: ssim_ok && !has_overflow,
                                        baseline_rel: base_rel,
                                        current_rel: file_name,
                                        heatmap_rel: diff_name,
                                    });
                                } else {
                                    ssim_label = "DECODE_ERR".to_string();
                                    ssim_ok = false;
                                }
                            } else {
                                ssim_label = "NO_BASE".to_string();
                            }
                        }

                        let passed = !has_overflow && cap.console_errors.is_empty() && ssim_ok;
                        VisualRow {
                            route_label: r_label,
                            viewport: v_name,
                            file_path: Some(file_path),
                            overflow: if has_overflow {
                                "⚠️ LEAK".to_string()
                            } else {
                                "✅ OK".to_string()
                            },
                            overflow_ai: if has_overflow { "leak" } else { "ok" },
                            ssim_label,
                            ssim_pct,
                            errors: cap.console_errors.len(),
                            status: if passed {
                                "PASS"
                            } else if !ssim_ok {
                                "FAIL"
                            } else {
                                "WARN"
                            },
                            diff_entry,
                        }
                    }
                    Err(_) => VisualRow {
                        route_label: r_label,
                        viewport: v_name,
                        file_path: None,
                        overflow: "ERROR".to_string(),
                        overflow_ai: "error",
                        ssim_label: "ERR".to_string(),
                        ssim_pct: None,
                        errors: 1,
                        status: "FAIL",
                        diff_entry: None,
                    },
                };

                sess.close_tab(tab, timeout).await;
                row
            });
        }
    }

    let results = join_all(futs).await;
    proc.shutdown().await;

    let diff_cards: Vec<papz_paint::VisualDiffHtmlEntry> = results
        .iter()
        .filter_map(|r| r.diff_entry.clone())
        .collect();
    if !diff_cards.is_empty() {
        let report_html = papz_paint::render_visual_regression_html(&diff_cards, ssim_threshold);
        let report_path = out_dir.join("visual-regression-report.html");
        let _ = tokio::fs::write(&report_path, report_html).await;
    }

    if args.sheet {
        // 1. Emit per-diff 3-up horizontal strips: Baseline | Current | 8x8 SSIM Heatmap.
        for card in &diff_cards {
            let base_path = out_dir.join(&card.baseline_rel);
            let cur_path = out_dir.join(&card.current_rel);
            let heat_path = out_dir.join(&card.heatmap_rel);
            if let (Ok(base_png), Ok(cur_png), Ok(heat_png)) = (
                tokio::fs::read(&base_path).await,
                tokio::fs::read(&cur_path).await,
                tokio::fs::read(&heat_path).await,
            ) {
                let ssim_caption = format!("8x8 SSIM {:.4}", card.mean_ssim);
                let status_color = if card.passed {
                    [52, 211, 153, 255]
                } else {
                    [248, 113, 113, 255]
                };
                let strip_inputs = [
                    papz_paint::PngSheetInput {
                        png_bytes: &base_png,
                        label: Some("Baseline"),
                        label_color: Some([161, 161, 170, 255]),
                    },
                    papz_paint::PngSheetInput {
                        png_bytes: &cur_png,
                        label: Some("Current"),
                        label_color: Some(status_color),
                    },
                    papz_paint::PngSheetInput {
                        png_bytes: &heat_png,
                        label: Some(&ssim_caption),
                        label_color: Some([251, 191, 36, 255]),
                    },
                ];
                let strip_opts = papz_paint::SheetOptions {
                    columns: 3,
                    cell_width: 640,
                    title: Some(format!("{} ({})", card.route_label, card.viewport)),
                    ..papz_paint::SheetOptions::default()
                };
                if let Ok((_, _, png)) = papz_paint::compose_png_sheet(&strip_inputs, &strip_opts) {
                    let stem = card
                        .current_rel
                        .strip_suffix(".png")
                        .unwrap_or(&card.current_rel);
                    let strip_path = out_dir.join(format!("{stem}_sheet.png"));
                    let _ = tokio::fs::write(&strip_path, &png).await;
                }
            }
        }

        // 2. Emit overview grid sheet across all captured viewports/routes.
        let mut overview_data: Vec<(Vec<u8>, String, [u8; 4])> = Vec::new();
        for r in &results {
            if let Some(ref p) = r.file_path {
                if let Ok(bytes) = tokio::fs::read(p).await {
                    let label = format!("{} ({}) - {}", r.route_label, r.viewport, r.status);
                    let color = match r.status {
                        "PASS" => [52, 211, 153, 255],
                        "WARN" => [251, 191, 36, 255],
                        _ => [248, 113, 113, 255],
                    };
                    overview_data.push((bytes, label, color));
                }
            }
        }
        if !overview_data.is_empty() {
            let tiles: Vec<papz_paint::PngSheetInput<'_>> = overview_data
                .iter()
                .map(|(bytes, label, color)| papz_paint::PngSheetInput {
                    png_bytes: bytes.as_slice(),
                    label: Some(label.as_str()),
                    label_color: Some(*color),
                })
                .collect();
            let overview_opts = papz_paint::SheetOptions {
                cell_width: 640,
                title: Some(format!("Visual Regression ({} captures)", tiles.len())),
                ..papz_paint::SheetOptions::default()
            };
            if let Ok((_, _, png)) = papz_paint::compose_png_sheet(&tiles, &overview_opts) {
                let sheet_path = out_dir.join("visual_sheet.png");
                let _ = tokio::fs::write(&sheet_path, &png).await;
            }
        }
    }

    let total_issues = results.iter().filter(|r| r.status != "PASS").count();
    if ai {
        let ai_rows: Vec<VisualAiRow> = results
            .iter()
            .map(|r| VisualAiRow {
                route: r.route_label.clone(),
                viewport: r.viewport.clone(),
                overflow: r.overflow_ai,
                ssim_pct: r.ssim_pct,
                ssim_state: r.ssim_label.clone(),
                errors: r.errors,
                status: r.status,
            })
            .collect();
        print!(
            "{}",
            render_visual_regression_ai(
                &out_dir.display().to_string(),
                ssim_threshold,
                &ai_rows,
                args.top,
            )
        );
        return Ok(if total_issues == 0 { 0 } else { 1 });
    }

    println!(
        "{:<25} | {:<10} | {:<12} | {:<10} | {:<6} | Status",
        "Route", "Viewport", "Scroll Fit", "8x8 SSIM", "Errors"
    );
    println!("{}", "-".repeat(82));
    for r in &results {
        let icon = match r.status {
            "PASS" => "✅ PASS",
            "WARN" => "⚠️ WARN",
            _ => "❌ FAIL",
        };
        println!(
            "{:<25} | {:<10} | {:<12} | {:<10} | {:<6} | {icon}",
            r.route_label, r.viewport, r.overflow, r.ssim_label, r.errors
        );
    }
    println!();
    if total_issues == 0 {
        println!(
            "✅ All {} visual viewport tests passed with 0 horizontal overflow leaks!",
            results.len()
        );
        println!("📁 Visual snapshots archived in {}", out_dir.display());
        Ok(0)
    } else {
        println!(
            "⚠️  Completed with {total_issues} warning(s). Check screenshots in {}",
            out_dir.display()
        );
        Ok(1)
    }
}

// =============================================================================
// 3. `papz a11y`
// =============================================================================

const A11Y_AUDIT_JS: &str = r#"(() => {
    const issues = [];
    const buttons = document.querySelectorAll('button:not([aria-hidden="true"])');
    buttons.forEach((btn, idx) => {
        const text = (btn.textContent || '').trim();
        const ariaLabel = btn.getAttribute('aria-label');
        const ariaLabelledBy = btn.getAttribute('aria-labelledby');
        const title = btn.getAttribute('title');
        if (!text && !ariaLabel && !ariaLabelledBy && !title) {
            issues.push({
                type: 'BUTTON_NO_NAME',
                element: '<button class="' + String(btn.className || '').slice(0, 30) + '...">',
                message: 'Button at index ' + idx + ' has no accessible name (missing text, aria-label, or title).'
            });
        }
    });
    const inputs = document.querySelectorAll('input:not([type="hidden"]):not([aria-hidden="true"]), textarea:not([aria-hidden="true"]), select:not([aria-hidden="true"])');
    inputs.forEach((input, idx) => {
        const id = input.id;
        const ariaLabel = input.getAttribute('aria-label');
        const ariaLabelledBy = input.getAttribute('aria-labelledby');
        const placeholder = input.getAttribute('placeholder');
        const title = input.getAttribute('title');
        const hasLabel = id ? !!document.querySelector('label[for="' + CSS.escape(id) + '"]') : false;
        const isInsideLabel = !!input.closest('label');
        if (!hasLabel && !isInsideLabel && !ariaLabel && !ariaLabelledBy && !placeholder && !title) {
            issues.push({
                type: 'INPUT_NO_LABEL',
                element: '<' + input.tagName.toLowerCase() + ' name="' + (input.name || '') + '" id="' + (id || '') + '">',
                message: 'Form input at index ' + idx + ' has no associated label or aria-label.'
            });
        }
    });
    const tabs = document.querySelectorAll('[role="tab"]');
    tabs.forEach((tab, idx) => {
        if (!tab.closest('[role="tablist"]')) {
            issues.push({
                type: 'ORPHAN_TAB',
                element: '<' + tab.tagName.toLowerCase() + ' role="tab">',
                message: 'Tab element at index ' + idx + ' is not within a container with role="tablist".'
            });
        }
    });
    const images = document.querySelectorAll('img');
    images.forEach((img, idx) => {
        if (!img.hasAttribute('alt')) {
            issues.push({
                type: 'IMG_NO_ALT',
                element: '<img src="' + String(img.src || '').slice(0, 30) + '...">',
                message: 'Image at index ' + idx + ' is missing an alt attribute.'
            });
        }
    });
    return issues;
})()"#;

#[derive(Debug, Serialize, Deserialize)]
struct A11yIssue {
    #[serde(rename = "type")]
    kind: String,
    element: String,
    message: String,
}

#[derive(Debug, Serialize)]
struct A11yRouteResult {
    route: String,
    issues_count: usize,
    issues: Vec<A11yIssue>,
    status: &'static str,
}

async fn run_a11y(args: A11yArgs, base_cfg: ResolvedConfig, ai: bool) -> Result<i32> {
    if args.json && ai {
        return Err(anyhow!(
            "--ai and --json cannot be combined (pass either --ai or --json)"
        ));
    }
    let root = resolve_root(args.root.as_ref());
    let project = QaProjectConfig::load(&root, args.qa_config.as_ref());
    let base_url = resolve_base_url(args.base_url.as_deref(), &project);
    let session_id = if args.no_auth {
        None
    } else {
        run_session_init_cmd(&root, &project)
    };
    let cookie_domain = extract_cookie_domain(&base_url);

    let routes: Vec<(String, String)> = if !args.routes.is_empty() {
        args.routes.iter().map(|r| (r.clone(), r.clone())).collect()
    } else if !project.a11y_routes.is_empty() {
        project
            .a11y_routes
            .iter()
            .map(|r| {
                (
                    r.path.clone(),
                    r.label.clone().unwrap_or_else(|| r.path.clone()),
                )
            })
            .collect()
    } else {
        vec![("/".to_string(), "Home".to_string())]
    };

    if !args.json && !ai {
        println!("=====================================================");
        println!("♿ Headless ARIA & Screen Reader Auditor (papz)");
        println!("=====================================================\n");
    }

    let qa_cfg = build_qa_config(base_cfg, project.host_resolver_rules.as_deref());
    let proc = BrowserProcess::launch(&qa_cfg).await?;
    let timeout = Duration::from_secs(12);
    let session = Arc::new(QaEngineSession::init(&proc, timeout).await);
    let max_conc = if session.is_serial() {
        1
    } else {
        args.concurrency.clamp(1, 16)
    };
    let sem = Arc::new(Semaphore::new(max_conc));
    let mut futs = Vec::new();
    for (route_path, route_label) in routes {
        let sess = Arc::clone(&session);
        let sem_c = Arc::clone(&sem);
        let sid_cookie = session_id.clone();
        let domain = cookie_domain.clone();
        let page_url = format!("{base_url}{route_path}");

        futs.push(async move {
            let _permit = sem_c.acquire_owned().await.ok();
            let tab = match sess
                .open_tab(1280, 900, false, &domain, sid_cookie.as_deref(), timeout)
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    return A11yRouteResult {
                        route: route_label,
                        issues_count: 1,
                        issues: vec![A11yIssue {
                            kind: "PAGE_ERROR".to_string(),
                            element: String::new(),
                            message: e.to_string(),
                        }],
                        status: "FAIL",
                    };
                }
            };

            let res = match sess
                .navigate_and_collect(&tab.session_id, &page_url, timeout, 120)
                .await
            {
                Ok(_) => match sess
                    .eval_value(&tab.session_id, A11Y_AUDIT_JS, timeout)
                    .await
                {
                    Ok(val) => {
                        let issues: Vec<A11yIssue> =
                            serde_json::from_value(val).unwrap_or_default();
                        let count = issues.len();
                        A11yRouteResult {
                            route: route_label,
                            issues_count: count,
                            issues,
                            status: if count == 0 { "PASS" } else { "WARN" },
                        }
                    }
                    Err(e) => A11yRouteResult {
                        route: route_label,
                        issues_count: 1,
                        issues: vec![A11yIssue {
                            kind: "PAGE_ERROR".to_string(),
                            element: String::new(),
                            message: e.to_string(),
                        }],
                        status: "FAIL",
                    },
                },
                Err(e) => A11yRouteResult {
                    route: route_label,
                    issues_count: 1,
                    issues: vec![A11yIssue {
                        kind: "PAGE_ERROR".to_string(),
                        element: String::new(),
                        message: e.to_string(),
                    }],
                    status: "FAIL",
                },
            };

            sess.close_tab(tab, timeout).await;
            res
        });
    }

    let results = join_all(futs).await;
    proc.shutdown().await;

    let total_violations: usize = results.iter().map(|r| r.issues_count).sum();

    if ai {
        let ai_routes: Vec<A11yAiRoute> = results
            .iter()
            .map(|r| A11yAiRoute {
                route: r.route.clone(),
                status: r.status,
                issues_count: r.issues_count,
            })
            .collect();
        let mut ai_issues = Vec::with_capacity(total_violations);
        for r in &results {
            for issue in &r.issues {
                ai_issues.push(A11yAiIssue {
                    route: r.route.clone(),
                    kind: issue.kind.clone(),
                    element: issue.element.clone(),
                    message: issue.message.clone(),
                });
            }
        }
        print!(
            "{}",
            render_a11y_ai(&base_url, &ai_routes, &ai_issues, args.top)
        );
        return Ok(if total_violations == 0 { 0 } else { 1 });
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&results)?);
        return Ok(if total_violations == 0 { 0 } else { 1 });
    }

    println!(
        "{:<28} | {:<10} | WCAG ARIA Status",
        "Route / View", "Issues"
    );
    println!("{}", "-".repeat(60));
    for r in &results {
        let icon = match r.status {
            "PASS" => "✅ PASS".to_string(),
            "WARN" => format!("⚠️ {} WARN", r.issues_count),
            _ => "❌ FAIL".to_string(),
        };
        println!("{:<28} | {:<10} | {icon}", r.route, r.issues_count);
    }
    println!();
    if total_violations == 0 {
        println!("✅ 100% of tested routes passed WCAG ARIA accessibility checks!");
        Ok(0)
    } else {
        println!("⚠️  Found {total_violations} accessibility warning(s):");
        for r in &results {
            if !r.issues.is_empty() {
                println!("\n  In {}:", r.route);
                for issue in &r.issues {
                    println!("    • [{}] {}", issue.kind, issue.message);
                }
            }
        }
        Ok(1)
    }
}

// =============================================================================
// 4. `papz responsive-audit` (replaces bin/audit_module_responsive.js)
// =============================================================================

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ViewportSpec {
    name: String,
    width: u32,
    height: u32,
    #[serde(default = "default_min_tap")]
    min_tap_target_px: u32,
    #[serde(default = "default_tier")]
    tier: String,
    #[serde(default = "default_chrome_ratio")]
    max_chrome_ratio: f64,
}

fn default_min_tap() -> u32 {
    32
}
fn default_tier() -> String {
    "core".to_string()
}
fn default_chrome_ratio() -> f64 {
    0.40
}

fn default_viewports() -> Vec<ViewportSpec> {
    vec![
        ViewportSpec {
            name: "phone".into(),
            width: 390,
            height: 844,
            min_tap_target_px: 44,
            tier: "core".into(),
            max_chrome_ratio: 0.40,
        },
        ViewportSpec {
            name: "chromebook".into(),
            width: 1280,
            height: 720,
            min_tap_target_px: 32,
            tier: "core".into(),
            max_chrome_ratio: 0.40,
        },
        ViewportSpec {
            name: "desktop_lg".into(),
            width: 1920,
            height: 1080,
            min_tap_target_px: 32,
            tier: "core".into(),
            max_chrome_ratio: 0.40,
        },
        ViewportSpec {
            name: "tablet".into(),
            width: 768,
            height: 1024,
            min_tap_target_px: 40,
            tier: "extended".into(),
            max_chrome_ratio: 0.40,
        },
        ViewportSpec {
            name: "tablet_land".into(),
            width: 1024,
            height: 768,
            min_tap_target_px: 40,
            tier: "extended".into(),
            max_chrome_ratio: 0.42,
        },
        ViewportSpec {
            name: "desktop".into(),
            width: 1440,
            height: 900,
            min_tap_target_px: 32,
            tier: "extended".into(),
            max_chrome_ratio: 0.40,
        },
    ]
}

fn load_viewports(root: &Path, project: &QaProjectConfig) -> Vec<ViewportSpec> {
    let rel = project
        .rules_path
        .as_deref()
        .unwrap_or("config/ui-audit-rules.json");
    let rules_path = root.join(rel);
    if let Ok(raw) = std::fs::read_to_string(&rules_path) {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if let Some(arr) = val.get("viewports") {
                if let Ok(vps) = serde_json::from_value::<Vec<ViewportSpec>>(arr.clone()) {
                    if !vps.is_empty() {
                        return vps;
                    }
                }
            }
        }
    }
    default_viewports()
}

const RESPONSIVE_METRICS_FN_JS: &str = r#"(minTap, vpHeight, maxChromeRatio) => {
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const overflowPx = Math.max(0, document.documentElement.scrollWidth - vw);

  const isVisible = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) return false;
    const st = window.getComputedStyle(el);
    return st.visibility !== 'hidden' && st.display !== 'none' && parseFloat(st.opacity || '1') > 0.05;
  };

  const header = document.querySelector('[data-module-header], main > header, header');
  const headerHeight = header ? Math.round(header.getBoundingClientRect().height) : 0;

  const shortLabel = (el) =>
    (el.getAttribute('aria-label') || el.getAttribute('title') || el.textContent || el.tagName)
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 32);

  const smallTargets = [];
  if (minTap >= 40) {
    for (const el of document.querySelectorAll('button, a[href], input:not([type="hidden"]), select')) {
      if (!isVisible(el)) continue;
      const r = el.getBoundingClientRect();
      if (r.height < minTap && r.width < minTap) {
        smallTargets.push(shortLabel(el) + ' (' + Math.round(r.width) + 'x' + Math.round(r.height) + ')');
      }
    }
  }

  const wrappedButtons = [];
  const toolbarBtns = document.querySelectorAll(
    'header button, header a, [data-module-header] button, [data-module-header] a, [role="toolbar"] button, .ui-button-group button, [data-button-group] button'
  );
  for (const el of toolbarBtns) {
    if (!isVisible(el)) continue;
    const text = (el.textContent || '').trim();
    if (!text) continue;
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    let node;
    const lineTops = new Set();
    while ((node = walker.nextNode())) {
      if (!node.nodeValue || !node.nodeValue.trim()) continue;
      const range = document.createRange();
      range.selectNodeContents(node);
      for (const rect of range.getClientRects()) {
        if (rect.width > 1 && rect.height > 1) {
          lineTops.add(Math.round(rect.top / 4));
        }
      }
    }
    if (lineTops.size > 1) {
      wrappedButtons.push(shortLabel(el) + ' (' + lineTops.size + ' lines)');
    }
  }

  const clippedToolbars = [];
  const groups = document.querySelectorAll(
    '.ui-button-group, [data-button-group], [role="toolbar"], [data-module-header]'
  );
  for (const g of groups) {
    if (!isVisible(g)) continue;
    const gr = g.getBoundingClientRect();
    const selfClipped = g.scrollWidth > g.clientWidth + 2;
    const inScroller = !!g.closest('.overflow-x-auto, .overflow-auto');
    const rightClipped = !inScroller && gr.right > vw + 1;
    if (selfClipped || rightClipped) {
      clippedToolbars.push(
        (shortLabel(g).slice(0, 20) || 'toolbar') + ' (scrollW ' + g.scrollWidth + '>' + g.clientWidth + ', right ' + Math.round(gr.right) + '/' + vw + ')'
      );
    }
  }

  const tableOverflows = [];
  const tableAlignIssues = [];
  for (const scroller of document.querySelectorAll('.overflow-x-auto, .overflow-auto')) {
    if (!isVisible(scroller)) continue;
    const tbl = scroller.querySelector('table');
    if (!tbl) continue;
    const diff = Math.round(scroller.scrollWidth - scroller.clientWidth);
    if (diff > 2) {
      const label = (scroller.getAttribute('aria-label') || 'table').slice(0, 24);
      tableOverflows.push(label + ' +' + diff + 'px (' + scroller.scrollWidth + '>' + scroller.clientWidth + ')');
    }

    const ths = Array.from(tbl.querySelectorAll('thead th'));
    const firstRow = tbl.querySelector('tbody tr');
    const tds = firstRow ? Array.from(firstRow.querySelectorAll('th, td')) : [];
    ths.forEach((th, idx) => {
      if (!isVisible(th)) return;
      const title = (th.textContent || '').replace(/\s+/g, ' ').trim();
      const thAlign = window.getComputedStyle(th).textAlign;
      if (/^actions$/i.test(title) && thAlign === 'right') {
        tableAlignIssues.push('Actions header is text-right (should be center)');
      }
      const td = tds[idx];
      if (!td || !isVisible(td)) return;
      const contentEl = td.querySelector('.ui-button-group, [data-button-group], button, a');
      if (/^actions$/i.test(title) && contentEl) {
        const tdRect = td.getBoundingClientRect();
        const padL = parseFloat(window.getComputedStyle(td).paddingLeft) || 0;
        const padR = parseFloat(window.getComputedStyle(td).paddingRight) || 0;
        const innerCenter = tdRect.left + padL + (tdRect.width - padL - padR) / 2;
        const target = contentEl.closest('.ui-button-group, [data-button-group]') || contentEl;
        const cRect = target.getBoundingClientRect();
        const cCenter = cRect.left + cRect.width / 2;
        const thRect = th.getBoundingClientRect();
        const thCenter = thRect.left + padL + (thRect.width - padL - padR) / 2;
        if (Math.abs(cCenter - innerCenter) > 10 || Math.abs(cCenter - thCenter) > 10) {
          tableAlignIssues.push('Actions drift ' + Math.round(cCenter - thCenter) + 'px');
        }
      }
    });
  }

  const crampedEdge = [];
  for (const el of document.querySelectorAll('main button, main a[href], [data-module-header] button')) {
    if (!isVisible(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.width >= vw - 8) continue;
    const scroller = el.closest('.overflow-x-auto, .overflow-auto');
    if (scroller && scroller.scrollWidth > scroller.clientWidth + 2) continue;
    if (r.right <= 0 || r.left >= vw) continue;
    if (r.left < 4 || r.right > vw - 4) {
      crampedEdge.push(shortLabel(el) + ' (x:' + Math.round(r.left) + '..' + Math.round(r.right) + '/' + vw + ')');
    }
  }

  let chromeHeight = headerHeight;
  let chromeRatio = 0;
  if (vpHeight <= 800) {
    const statStrip = document.querySelector('[data-stat-strip], main .grid');
    if (statStrip && isVisible(statStrip)) {
      const sr = statStrip.getBoundingClientRect();
      if (sr.top < vh * 0.6 && sr.height < 260) chromeHeight += Math.round(sr.height);
    }
    const tabList = document.querySelector('[role="tablist"]');
    if (tabList && isVisible(tabList)) {
      const tr = tabList.getBoundingClientRect();
      if (tr.top < vh * 0.7 && tr.height < 120) chromeHeight += Math.round(tr.height);
    }
    chromeRatio = Number((chromeHeight / vh).toFixed(2));
  }

  return {
    overflowPx,
    headerHeight,
    smallTargetCount: smallTargets.length,
    smallTargetSample: smallTargets.slice(0, 3),
    wrappedButtonCount: wrappedButtons.length,
    wrappedButtonSample: wrappedButtons.slice(0, 3),
    clippedToolbarCount: clippedToolbars.length,
    clippedToolbarSample: clippedToolbars.slice(0, 3),
    tableOverflowCount: tableOverflows.length,
    tableOverflowSample: tableOverflows.slice(0, 3),
    tableAlignIssueCount: tableAlignIssues.length,
    tableAlignIssueSample: tableAlignIssues.slice(0, 3),
    crampedEdgeCount: crampedEdge.length,
    crampedEdgeSample: crampedEdge.slice(0, 3),
    chromeHeight,
    chromeRatio,
    maxChromeRatio: maxChromeRatio || 0.4,
    actualUrl: location.href
  };
}"#;

const MODAL_CHECK_JS: &str = r#"(() => {
  const dlg = document.querySelector('dialog[open]');
  if (!dlg) return { open: false };
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const dr = dlg.getBoundingClientRect();
  const footerBtns = Array.from(dlg.querySelectorAll('button')).filter((b) => {
    const r = b.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  });
  const offscreenBtns = footerBtns
    .filter((b) => {
      const r = b.getBoundingClientRect();
      return r.bottom > vh + 1 || r.right > vw + 1 || r.left < -1;
    })
    .map((b) => (b.textContent || b.getAttribute('aria-label') || 'btn').trim().slice(0, 24));
  return {
    open: true,
    width: Math.round(dr.width),
    height: Math.round(dr.height),
    top: Math.round(dr.top),
    bottom: Math.round(dr.bottom),
    right: Math.round(dr.right),
    vw,
    vh,
    overflowsX: dr.right > vw + 1 || dr.left < -1,
    overflowsY: dr.bottom > vh + 1 || dr.top < -1,
    offscreenBtns
  };
})()"#;

fn sample_join(val: &Value, key: &str) -> String {
    val.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
async fn audit_single_viewport(
    session: Arc<QaEngineSession>,
    multi_engine: bool,
    base_url: String,
    cookie_domain: String,
    session_id: Option<String>,
    route: String,
    vp: ViewportSpec,
    screenshot_dir: Option<PathBuf>,
    open_click: Option<String>,
) -> Value {
    let timeout = Duration::from_secs(20);
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut screenshots: Vec<String> = Vec::new();
    let mut metrics_val: Value = Value::Null;
    let mut modal_val: Option<Value> = None;

    let tab = match session
        .open_tab(
            vp.width,
            vp.height,
            vp.width <= 480,
            &cookie_domain,
            session_id.as_deref(),
            timeout,
        )
        .await
    {
        Ok(t) => t,
        Err(e) => {
            errors.push(format!("ERROR {e}"));
            return json!({
                "browser": session.kind.as_str(),
                "viewport": vp.name,
                "width": vp.width,
                "height": vp.height,
                "errors": errors,
                "warnings": warnings,
                "metrics": Value::Null,
                "screenshots": screenshots,
            });
        }
    };

    let page_url = format!("{base_url}{route}");
    match session
        .navigate_and_collect(&tab.session_id, &page_url, timeout, 150)
        .await
    {
        Ok(cap) => {
            let eval_expr = format!(
                "({RESPONSIVE_METRICS_FN_JS})({}, {}, {})",
                vp.min_tap_target_px, vp.height, vp.max_chrome_ratio
            );
            match session
                .eval_value(&tab.session_id, &eval_expr, timeout)
                .await
            {
                Ok(m) => {
                    if m.is_object() {
                        let expected_path = extract_url_pathname(&page_url);
                        let actual_url = m
                            .get("actualUrl")
                            .and_then(Value::as_str)
                            .unwrap_or(&page_url);
                        let actual_path = extract_url_pathname(actual_url);
                        if actual_path != expected_path {
                            errors.push(format!(
                                "redirected {expected_path} -> {actual_path} (check session privileges)"
                            ));
                        }

                        let overflow_px = m.get("overflowPx").and_then(Value::as_u64).unwrap_or(0);
                        if overflow_px > 1 {
                            errors.push(format!("OVERFLOW +{overflow_px}px"));
                        }
                        if !cap.console_errors.is_empty() {
                            let first: String = cap.console_errors[0].chars().take(60).collect();
                            errors.push(format!(
                                "{} console err ({first})",
                                cap.console_errors.len()
                            ));
                        }
                        if !cap.bad_responses.is_empty() {
                            errors.push(format!(
                                "{} HTTP>=400 ({})",
                                cap.bad_responses.len(),
                                cap.bad_responses[0]
                            ));
                        }
                        if m.get("clippedToolbarCount")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            > 0
                        {
                            errors.push(format!(
                                "clipped toolbar ({})",
                                sample_join(&m, "clippedToolbarSample")
                            ));
                        }
                        if m.get("tableOverflowCount")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            > 0
                        {
                            let msg = format!(
                                "table h-scroll ({})",
                                sample_join(&m, "tableOverflowSample")
                            );
                            if vp.width >= 1024 {
                                errors.push(msg);
                            } else {
                                warnings.push(msg);
                            }
                        }
                        if m.get("tableAlignIssueCount")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            > 0
                        {
                            warnings.push(format!(
                                "table align ({})",
                                sample_join(&m, "tableAlignIssueSample")
                            ));
                        }
                        let header_h = m.get("headerHeight").and_then(Value::as_u64).unwrap_or(0);
                        if header_h > 110 && vp.width >= 768 {
                            warnings.push(format!("tall header {header_h}px"));
                        }
                        let small_cnt = m
                            .get("smallTargetCount")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        if small_cnt > 0 {
                            warnings.push(format!(
                                "{small_cnt} tap<{}px ({})",
                                vp.min_tap_target_px,
                                sample_join(&m, "smallTargetSample")
                            ));
                        }
                        if m.get("wrappedButtonCount")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            > 0
                        {
                            warnings.push(format!(
                                "wrapped btn ({})",
                                sample_join(&m, "wrappedButtonSample")
                            ));
                        }
                        if m.get("crampedEdgeCount")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            > 0
                        {
                            warnings.push(format!(
                                "edge-cramped btn ({})",
                                sample_join(&m, "crampedEdgeSample")
                            ));
                        }
                        let chrome_ratio =
                            m.get("chromeRatio").and_then(Value::as_f64).unwrap_or(0.0);
                        let max_ratio = m
                            .get("maxChromeRatio")
                            .and_then(Value::as_f64)
                            .unwrap_or(0.4);
                        let chrome_h = m.get("chromeHeight").and_then(Value::as_u64).unwrap_or(0);
                        if vp.height <= 800 && chrome_ratio > max_ratio {
                            warnings.push(format!(
                                "chrome {}% of {}px ({chrome_h}px)",
                                (chrome_ratio * 100.0).round() as u64,
                                vp.height
                            ));
                        }

                        metrics_val = m;
                    }
                }
                Err(e) => errors.push(format!("ERROR {e}")),
            }

            if let Some(ref dir) = screenshot_dir {
                let prefix = if multi_engine {
                    format!("audit-{}-{}", session.kind.as_str(), slug_route(&route))
                } else {
                    format!("audit-{}", slug_route(&route))
                };
                let png_path = dir.join(format!("{prefix}-{}.png", vp.name));
                if session
                    .save_png(&tab.session_id, &png_path, false, timeout)
                    .await
                    .is_ok()
                {
                    screenshots.push(png_path.to_string_lossy().to_string());
                }
            }

            if let Some(ref sel) = open_click {
                let sel_lit = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".to_string());
                let click_expr = format!(
                    "(() => {{ const el = document.querySelector({sel_lit}); if (!el) return false; el.click(); return true; }})()"
                );
                let clicked = session
                    .eval_value(&tab.session_id, &click_expr, timeout)
                    .await
                    .ok()
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !clicked {
                    warnings.push(format!("--open-click not found: {sel}"));
                } else {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    if let Ok(mc) = session
                        .eval_value(&tab.session_id, MODAL_CHECK_JS, timeout)
                        .await
                    {
                        if mc.is_object() {
                            if mc.get("open").and_then(Value::as_bool) != Some(true) {
                                warnings.push("modal did not open after click".to_string());
                            } else {
                                if mc.get("overflowsX").and_then(Value::as_bool) == Some(true)
                                    || mc.get("overflowsY").and_then(Value::as_bool) == Some(true)
                                {
                                    errors.push(format!(
                                        "modal clips viewport ({}x{} in {}x{})",
                                        mc.get("width").and_then(Value::as_u64).unwrap_or(0),
                                        mc.get("height").and_then(Value::as_u64).unwrap_or(0),
                                        mc.get("vw").and_then(Value::as_u64).unwrap_or(0),
                                        mc.get("vh").and_then(Value::as_u64).unwrap_or(0),
                                    ));
                                }
                                let off = sample_join(&mc, "offscreenBtns");
                                if !off.is_empty() {
                                    errors.push(format!("modal offscreen btn ({off})"));
                                }
                                if let Some(ref dir) = screenshot_dir {
                                    let mpng = dir.join(format!(
                                        "audit-{}-{}-{}-modal.png",
                                        session.kind.as_str(),
                                        slug_route(&route),
                                        vp.name
                                    ));
                                    if session
                                        .save_png(&tab.session_id, &mpng, false, timeout)
                                        .await
                                        .is_ok()
                                    {
                                        screenshots.push(mpng.to_string_lossy().to_string());
                                    }
                                }
                            }
                            modal_val = Some(mc);
                        }
                    }
                }
            }
        }
        Err(e) => errors.push(format!("ERROR {e}")),
    }

    session.close_tab(tab, timeout).await;

    let mut obj = json!({
        "browser": session.kind.as_str(),
        "viewport": vp.name,
        "width": vp.width,
        "height": vp.height,
        "errors": errors,
        "warnings": warnings,
        "metrics": metrics_val,
        "screenshots": screenshots,
    });
    if let (Some(mc), Some(map)) = (modal_val, obj.as_object_mut()) {
        map.insert("modal".to_string(), mc);
    }
    obj
}

async fn run_responsive_audit(
    args: ResponsiveAuditArgs,
    base_cfg: ResolvedConfig,
    ai: bool,
) -> Result<i32> {
    if args.json && ai {
        return Err(anyhow!(
            "--ai and --json cannot be combined (pass either --ai or --json)"
        ));
    }
    let root = resolve_root(args.root.as_ref());
    let project = QaProjectConfig::load(&root, args.qa_config.as_ref());
    let base_url = resolve_base_url(args.base_url.as_deref(), &project);
    let cookie_domain = extract_cookie_domain(&base_url);
    let all_viewports = load_viewports(&root, &project);

    let routes: Vec<String> = if args.routes.is_empty() {
        vec!["/".to_string()]
    } else {
        args.routes.clone()
    };

    let viewports: Vec<ViewportSpec> = if let Some(ref csv) = args.viewports {
        let wanted: HashSet<&str> = csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let filtered: Vec<ViewportSpec> = all_viewports
            .into_iter()
            .filter(|vp| wanted.contains(vp.name.as_str()))
            .collect();
        if filtered.is_empty() {
            if ai {
                eprintln!(
                    "{}",
                    format_ai_error(
                        &format!("No matching viewports found for --viewports={csv}"),
                        None
                    )
                );
            } else {
                eprintln!("No matching viewports found for --viewports={csv}");
            }
            return Ok(2);
        }
        filtered
    } else if args.all_viewports {
        all_viewports
    } else {
        let core: Vec<ViewportSpec> = all_viewports
            .iter()
            .filter(|vp| vp.tier == "core")
            .cloned()
            .collect();
        if core.is_empty() {
            all_viewports
        } else {
            core
        }
    };

    let screenshots_dir = args.screenshots.map(|p| {
        if p.as_os_str().is_empty() {
            std::env::temp_dir().join("papz")
        } else {
            p
        }
    });
    if let Some(ref dir) = screenshots_dir {
        tokio::fs::create_dir_all(dir).await?;
    }

    let qa_user_explicit = args.user.is_some();
    let qa_user = args
        .user
        .or_else(|| project.default_user.clone())
        .unwrap_or_else(|| "qa_bot".to_string());
    if let Err(e) = crate::security::validate_qa_username(&qa_user) {
        if ai {
            eprintln!("{}", format_ai_error(&e.to_string(), None));
        } else {
            eprintln!("{e}");
        }
        return Ok(2);
    }

    let mut session_guard = QaSessionGuard {
        root: root.clone(),
        revoke_cmd: project.session_revoke_cmd.clone(),
        sid: None,
    };
    if let Some((prog, rest)) = project.session_mint_cmd.split_first() {
        let mut cmd = StdCommand::new(prog);
        cmd.current_dir(&root);
        for arg in rest {
            cmd.arg(arg.replace("{user}", &qa_user));
        }
        if args.allow_admin {
            if let Some(ref admin_arg) = project.session_mint_admin_arg {
                cmd.arg(admin_arg);
            }
        }
        match cmd.output() {
            Ok(out) if out.status.success() => {
                let sid = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !sid.is_empty() {
                    session_guard.sid = Some(sid);
                }
            }
            Ok(out) => {
                if qa_user_explicit || args.allow_admin {
                    let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let msg = format!("Failed to mint QA session for '{qa_user}': {detail}");
                    if ai {
                        eprintln!("{}", format_ai_error(&msg, None));
                    } else {
                        eprintln!("{msg}");
                    }
                    return Ok(2);
                }
            }
            Err(e) => {
                if qa_user_explicit || args.allow_admin {
                    let msg = format!("Failed to mint QA session for '{qa_user}': {e}");
                    if ai {
                        eprintln!("{}", format_ai_error(&msg, None));
                    } else {
                        eprintln!("{msg}");
                    }
                    return Ok(2);
                }
            }
        }
    }

    let engines = parse_browser_list(args.browsers.as_deref(), base_cfg.browser)?;
    let multi_engine = engines.len() > 1;
    let timeout = Duration::from_secs(15);

    let mut report_routes = Vec::new();
    let mut ai_checks = Vec::new();
    let mut total_errors = 0usize;
    let user_label = if session_guard.sid.is_some() {
        qa_user.as_str()
    } else {
        "anonymous"
    };

    for engine_kind in &engines {
        let mut engine_cfg = base_cfg.clone();
        engine_cfg.browser = *engine_kind;
        let qa_cfg = build_qa_config(engine_cfg, project.host_resolver_rules.as_deref());
        let proc = BrowserProcess::launch(&qa_cfg).await?;
        let session = Arc::new(QaEngineSession::init(&proc, timeout).await);

        for route in &routes {
            if !args.json && !ai {
                println!(
                    "\n=== {route} (engine: {}/{}, session: {user_label}, viewports: {}) ===",
                    engine_kind.as_str(),
                    engine_kind.protocol_name(),
                    viewports.len()
                );
            }
            let results = if session.is_serial() {
                let mut out = Vec::with_capacity(viewports.len());
                for vp in &viewports {
                    out.push(
                        audit_single_viewport(
                            Arc::clone(&session),
                            multi_engine,
                            base_url.clone(),
                            cookie_domain.clone(),
                            session_guard.sid.clone(),
                            route.clone(),
                            vp.clone(),
                            screenshots_dir.clone(),
                            args.open_click.clone(),
                        )
                        .await,
                    );
                }
                out
            } else {
                let futs = viewports.iter().cloned().map(|vp| {
                    audit_single_viewport(
                        Arc::clone(&session),
                        multi_engine,
                        base_url.clone(),
                        cookie_domain.clone(),
                        session_guard.sid.clone(),
                        route.clone(),
                        vp,
                        screenshots_dir.clone(),
                        args.open_click.clone(),
                    )
                });
                join_all(futs).await
            };

            for r in &results {
                let errs = r
                    .get("errors")
                    .and_then(Value::as_array)
                    .map(|a| a.as_slice())
                    .unwrap_or(&[]);
                let warns = r
                    .get("warnings")
                    .and_then(Value::as_array)
                    .map(|a| a.as_slice())
                    .unwrap_or(&[]);
                total_errors += errs.len();

                if ai {
                    let mut parts = Vec::new();
                    for e in errs.iter().filter_map(Value::as_str) {
                        parts.push(format!("ERR:{e}"));
                    }
                    for w in warns.iter().filter_map(Value::as_str) {
                        parts.push(format!("WARN:{w}"));
                    }
                    let metrics = r.get("metrics");
                    let overflow_px = metrics
                        .and_then(|m| m.get("overflowPx"))
                        .and_then(Value::as_u64);
                    let chrome_pct = metrics
                        .and_then(|m| m.get("chromeRatio"))
                        .and_then(Value::as_f64)
                        .map(|v| v * 100.0);
                    let status = if !errs.is_empty() {
                        "FAIL"
                    } else if !warns.is_empty() {
                        "WARN"
                    } else {
                        "PASS"
                    };
                    ai_checks.push(ResponsiveAiCheck {
                        engine: engine_kind.as_str().to_string(),
                        route: route.clone(),
                        viewport: r
                            .get("viewport")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        width: r.get("width").and_then(Value::as_u64).unwrap_or(0),
                        height: r.get("height").and_then(Value::as_u64).unwrap_or(0),
                        overflow_px,
                        chrome_pct,
                        errors: errs.len(),
                        warnings: warns.len(),
                        status,
                        detail: parts.join("; "),
                    });
                } else if !args.json {
                    let mut parts = Vec::new();
                    for e in errs.iter().filter_map(Value::as_str) {
                        parts.push(format!("ERR:{e}"));
                    }
                    for w in warns.iter().filter_map(Value::as_str) {
                        parts.push(format!("WARN:{w}"));
                    }
                    let status = if parts.is_empty() {
                        "PASS".to_string()
                    } else {
                        parts.join(" | ")
                    };
                    let vp_name = r.get("viewport").and_then(Value::as_str).unwrap_or("");
                    let w = r.get("width").and_then(Value::as_u64).unwrap_or(0);
                    let h = r.get("height").and_then(Value::as_u64).unwrap_or(0);
                    let size_str = format!("{w}x{h}");
                    println!("  [{:<11} {:<9}] {status}", vp_name, size_str);
                }
            }
            report_routes.push(json!({
                "browser": engine_kind.as_str(),
                "protocol": engine_kind.protocol_name(),
                "route": route,
                "results": results
            }));
        }

        proc.shutdown().await;
    }
    drop(session_guard);

    if ai {
        print!(
            "{}",
            render_responsive_audit_ai(
                &base_url,
                user_label,
                engines.len(),
                routes.len(),
                &ai_checks,
                args.top,
            )
        );
    } else if args.json {
        let report = json!({
            "baseUrl": base_url,
            "browsers": engines.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            "user": user_label,
            "viewports": viewports.iter().map(|v| format!("{}:{}x{}", v.name, v.width, v.height)).collect::<Vec<_>>(),
            "routes": report_routes,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
    }

    Ok(if total_errors > 0 { 1 } else { 0 })
}

// =============================================================================
// 5. `papz doctor` (fleet health & live CDP self-test)
// =============================================================================

fn read_self_rss_mb() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<f64>().ok())
                    {
                        return Some((kb / 1024.0 * 100.0).round() / 100.0);
                    }
                }
            }
        }
    }
    None
}

async fn run_doctor(args: DoctorArgs, base_cfg: ResolvedConfig, ai: bool) -> Result<i32> {
    if args.json && ai {
        return Err(anyhow!(
            "--ai and --json cannot be combined (pass either --ai or --json)"
        ));
    }
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let version = env!("CARGO_PKG_VERSION");
    let rss_mb = read_self_rss_mb();

    let chromium_path = base_cfg
        .chromium_path
        .as_ref()
        .map(|p| p.to_string_lossy().to_string());
    let chromium_version = base_cfg.chromium_path.as_ref().and_then(|p| {
        StdCommand::new(p)
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    });
    let firefox_path = base_cfg
        .firefox_path
        .as_ref()
        .map(|p| p.to_string_lossy().to_string());
    let firefox_version = base_cfg.firefox_path.as_ref().and_then(|p| {
        StdCommand::new(p)
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    });
    let webkit_path = base_cfg
        .webkit_path
        .as_ref()
        .map(|p| p.to_string_lossy().to_string());
    let webkit_version = base_cfg.webkit_path.as_ref().and_then(|p| {
        StdCommand::new(p)
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    });
    let servo_path = base_cfg
        .servo_path
        .as_ref()
        .map(|p| p.to_string_lossy().to_string());
    let servo_version = base_cfg.servo_path.as_ref().and_then(|p| {
        let mut cmd = StdCommand::new(p);
        if let Some(parent) = p.parent() {
            cmd.current_dir(parent);
        }
        cmd.arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                s.strip_prefix("Version: ").unwrap_or(&s).to_string()
            })
            .filter(|s| !s.is_empty())
    });

    let ffmpeg_encoders = StdCommand::new("ffmpeg")
        .args(["-hide_banner", "-encoders"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string());
    let ffmpeg_ok = ffmpeg_encoders.is_some();
    let has_h264 = ffmpeg_encoders
        .as_deref()
        .is_some_and(|s| s.contains("libx264"));
    let has_vp9 = ffmpeg_encoders
        .as_deref()
        .is_some_and(|s| s.contains("libvpx-vp9"));

    let quickjs_enabled = cfg!(feature = "quickjs");
    let relay_enabled = cfg!(feature = "relay");
    #[cfg(feature = "relay")]
    let (relay_port, relay_profiles, relay_listening) = {
        let dir = base_cfg
            .relay_dir
            .clone()
            .unwrap_or_else(crate::relay::default_relay_dir);
        let state_path = dir.join("relay-state.json");
        let parsed = std::fs::read_to_string(&state_path)
            .ok()
            .and_then(|s| serde_json::from_str::<crate::relay::RelayStateFile>(&s).ok());
        let port = parsed
            .as_ref()
            .map(|s| s.port)
            .unwrap_or(crate::relay::DEFAULT_RELAY_PORT);
        let profiles = parsed.as_ref().map(|s| s.profiles.len()).unwrap_or(0);
        let listening = tokio::time::timeout(
            Duration::from_millis(150),
            tokio::net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .is_ok_and(|r| r.is_ok());
        (Some(port), profiles, listening)
    };
    #[cfg(not(feature = "relay"))]
    let (relay_port, relay_profiles, relay_listening): (Option<u16>, usize, bool) =
        (None, 0, false);

    let policy_read_only = base_cfg.read_only;
    let policy_allow_eval = base_cfg.read_only_allow_eval;
    let policy_allowed_domains = base_cfg.allowed_domains.clone();
    let policy_attached = base_cfg.is_attached();

    let mut live_launch_ms: Option<u128> = None;
    let mut live_error: Option<String> = None;
    let browser_kind = base_cfg.browser;
    let selected_bin_present = match browser_kind {
        crate::engine::BrowserKind::Builtin => cfg!(feature = "builtin"),
        crate::engine::BrowserKind::Chromium => base_cfg.chromium_path.is_some(),
        crate::engine::BrowserKind::Firefox => base_cfg.firefox_path.is_some(),
        crate::engine::BrowserKind::WebKit => base_cfg.webkit_path.is_some(),
        crate::engine::BrowserKind::Servo => base_cfg.servo_path.is_some(),
    };
    if !args.no_launch && selected_bin_present {
        let t0 = Instant::now();
        let qa_cfg = build_qa_config(base_cfg, None);
        match BrowserProcess::launch(&qa_cfg).await {
            Ok(proc) => {
                let ver_res = proc.engine().browser_version(Duration::from_secs(5)).await;
                proc.shutdown().await;
                match ver_res {
                    Ok(_) => live_launch_ms = Some(t0.elapsed().as_millis()),
                    Err(e) => live_error = Some(e.to_string()),
                }
            }
            Err(e) => live_error = Some(e.to_string()),
        }
    }

    let ok = selected_bin_present && live_error.is_none();
    let report = json!({
        "ok": ok,
        "version": version,
        "os": os,
        "arch": arch,
        "engine": {
            "browser": browser_kind.as_str(),
            "protocol": browser_kind.protocol_name(),
        },
        "features": {
            "builtin": cfg!(feature = "builtin"),
            "quickjs": quickjs_enabled,
            "relay": relay_enabled,
        },
        "relay": {
            "enabled": relay_enabled,
            "port": relay_port,
            "listening": relay_listening,
            "pairedProfiles": relay_profiles,
        },
        "policy": {
            "attached": policy_attached,
            "readOnly": policy_read_only,
            "readOnlyAllowEval": policy_allow_eval,
            "allowedDomains": policy_allowed_domains,
        },
        "idleRssMb": rss_mb,
        "chromium": {
            "path": chromium_path,
            "version": chromium_version,
        },
        "firefox": {
            "path": firefox_path,
            "version": firefox_version,
        },
        "webkit": {
            "path": webkit_path,
            "version": webkit_version,
        },
        "servo": {
            "path": servo_path,
            "version": servo_version,
        },
        "ffmpeg": {
            "available": ffmpeg_ok,
            "h264": has_h264,
            "vp9": has_vp9,
        },
        "liveHandshakeMs": live_launch_ms,
        "liveCdpHandshakeMs": live_launch_ms,
        "liveError": live_error,
    });

    if ai {
        let engines = vec![
            DoctorEngineRow {
                engine: "builtin",
                status: if cfg!(feature = "builtin") {
                    "ok"
                } else {
                    "disabled"
                },
                version: cfg!(feature = "builtin").then(|| version.to_string()),
                path: cfg!(feature = "builtin").then(|| "builtin".to_string()),
            },
            DoctorEngineRow {
                engine: "chromium",
                status: if chromium_path.is_some() {
                    "ok"
                } else {
                    "missing"
                },
                version: chromium_version,
                path: chromium_path,
            },
            DoctorEngineRow {
                engine: "firefox",
                status: if firefox_path.is_some() {
                    "ok"
                } else {
                    "missing"
                },
                version: firefox_version,
                path: firefox_path,
            },
            DoctorEngineRow {
                engine: "webkit",
                status: if webkit_path.is_some() {
                    "ok"
                } else {
                    "missing"
                },
                version: webkit_version,
                path: webkit_path,
            },
            DoctorEngineRow {
                engine: "servo",
                status: if servo_path.is_some() {
                    "ok"
                } else {
                    "missing"
                },
                version: servo_version,
                path: servo_path,
            },
        ];
        print!(
            "{}",
            render_doctor_ai(&DoctorAiData {
                ok,
                version: version.to_string(),
                os: os.to_string(),
                arch: arch.to_string(),
                browser: browser_kind.as_str().to_string(),
                protocol: browser_kind.protocol_name().to_string(),
                rss_mib: rss_mb,
                handshake_ms: live_launch_ms,
                quickjs_enabled,
                relay_enabled,
                relay_listening,
                relay_port,
                relay_profiles,
                ffmpeg_ok,
                has_h264,
                has_vp9,
                read_only: policy_read_only,
                attached: policy_attached,
                live_error: live_error.clone(),
                engines,
            })
        );
    } else if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let rss_label = rss_mb
            .map(|mb| format!("{mb:.2} MB"))
            .unwrap_or_else(|| "n/a".to_string());
        println!(
            "papz v{version} ({os}/{arch}, engine={}/{}) — idle RSS: {rss_label}",
            browser_kind.as_str(),
            browser_kind.protocol_name()
        );
        if cfg!(feature = "builtin") {
            println!("  [OK]   Builtin:  v{version} (in-process zero-copy Rust, default)");
        } else {
            println!("  [INFO] Builtin:  disabled at compile time (--no-default-features)");
        }
        match (&chromium_path, &chromium_version) {
            (Some(p), Some(v)) => println!("  [OK]   Chromium: {v} ({p})"),
            (Some(p), None) => println!("  [OK]   Chromium: {p}"),
            (None, _) if browser_kind == crate::engine::BrowserKind::Chromium => {
                println!("  [WARN] Chromium: not found (install Chromium / chrome-headless-shell or set PAPZ_CHROMIUM)")
            }
            (None, _) => {
                println!("  [INFO] Chromium: not found (optional; install Chromium / chrome-headless-shell or set PAPZ_CHROMIUM)")
            }
        }
        match (&firefox_path, &firefox_version) {
            (Some(p), Some(v)) => println!("  [OK]   Firefox:  {v} ({p})"),
            (Some(p), None) => println!("  [OK]   Firefox:  {p}"),
            (None, _) => println!(
                "  [INFO] Firefox:  not found (optional; install Firefox or set PAPZ_FIREFOX)"
            ),
        }
        match (&webkit_path, &webkit_version) {
            (Some(p), Some(v)) => println!("  [OK]   WebKit:   {v} ({p})"),
            (Some(p), None) => println!("  [OK]   WebKit:   {p}"),
            (None, _) => println!(
                "  [INFO] WebKit:   not found (optional; install WebKitWebDriver/WPEWebDriver, use safaridriver on macOS, or set PAPZ_WEBKIT)"
            ),
        }
        match (&servo_path, &servo_version) {
            (Some(p), Some(v)) => println!("  [OK]   Servo:    {v} ({p})"),
            (Some(p), None) => println!("  [OK]   Servo:    {p}"),
            (None, _) => println!(
                "  [INFO] Servo:    not found (optional; install servoshell into ~/.cache/papz/servo-* or set PAPZ_SERVO)"
            ),
        }
        if quickjs_enabled {
            println!("  [OK]   QuickJS:  enabled (32 MiB heap cap, 512 KiB stack, interrupt timeout; --caps script)");
        } else {
            println!("  [INFO] QuickJS:  disabled at compile time (--no-default-features)");
        }
        if relay_enabled {
            let port_num = relay_port.unwrap_or(19222);
            if relay_listening {
                println!(
                    "  [OK]   Relay:    listening on 127.0.0.1:{port_num} ({relay_profiles} paired profile(s))"
                );
            } else {
                println!(
                    "  [INFO] Relay:    stopped on 127.0.0.1:{port_num} ({relay_profiles} paired profile(s); start via `papz relay`)"
                );
            }
        } else {
            println!("  [INFO] Relay:    disabled at compile time (--no-default-features)");
        }
        if ffmpeg_ok {
            println!("  [OK]   ffmpeg:   available (h264={has_h264}, vp9={has_vp9})");
        } else {
            println!("  [WARN] ffmpeg:   not found (video recording disabled)");
        }
        if let Some(ms) = live_launch_ms {
            println!(
                "  [OK]   Live {} launch + handshake + shutdown: {ms} ms",
                browser_kind.protocol_name()
            );
        } else if let Some(ref err) = live_error {
            println!(
                "  [FAIL] Live {} handshake failed: {err}",
                browser_kind.protocol_name()
            );
        }
    }

    Ok(if live_error.is_some() { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_cookie_domains_and_url_pathnames() {
        assert_eq!(
            extract_cookie_domain("http://app.local:8080/foo"),
            "app.local"
        );
        assert_eq!(extract_cookie_domain("https://example.com/"), "example.com");
        assert_eq!(
            extract_url_pathname("http://app.local/admin/vpn/?tab=1#top"),
            "/admin/vpn"
        );
        assert_eq!(extract_url_pathname("http://app.local/"), "/");
        assert_eq!(slug_route("/admin/vpn"), "admin-vpn");
        assert_eq!(slug_route("/"), "root");
    }

    #[test]
    fn parses_generic_qa_project_config() {
        let raw = r#"{
            "baseUrl": "http://app.local",
            "hostResolverRules": "MAP app.local 127.0.0.1",
            "visualRoutes": [{"path": "/login", "label": "Login"}],
            "a11yRoutes": [{"path": "/"}]
        }"#;
        let parsed: QaProjectConfig = serde_json::from_str(raw).expect("parse qa config");
        assert_eq!(parsed.base_url.as_deref(), Some("http://app.local"));
        assert_eq!(parsed.visual_routes.len(), 1);
        assert_eq!(parsed.a11y_routes.len(), 1);
    }

    #[test]
    fn parses_multi_engine_browser_lists() {
        use crate::engine::BrowserKind;
        assert_eq!(
            parse_browser_list(
                Some("chromium,firefox,webkit,firefox"),
                BrowserKind::Chromium
            )
            .expect("csv"),
            vec![
                BrowserKind::Chromium,
                BrowserKind::Firefox,
                BrowserKind::WebKit
            ]
        );
        assert_eq!(
            parse_browser_list(None, BrowserKind::Firefox).expect("default"),
            vec![BrowserKind::Firefox]
        );
        assert!(parse_browser_list(Some("chromium,bogus"), BrowserKind::Chromium).is_err());
    }
}
