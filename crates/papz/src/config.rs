//! CLI flags and validated TOML v1.1 configuration loader (`papz.toml`).
//! Resolves 4-tier precedence: CLI flags > `PAPZ_*` env > TOML v1.1 config > compiled-in defaults.

use crate::engine::BrowserKind;
use anyhow::{bail, Context, Result};
use clap::Parser;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(
    name = "papz",
    version,
    about = "Fast Rust browser MCP server (89 tools; Builtin default, Chromium, Firefox, WebKit, Servo) & headless QA CLI"
)]
pub struct CliArgs {
    /// Path to TOML v1.1 browser/MCP configuration file (`papz.toml`).
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Comma-separated optional capability groups (e.g. "storage,pdf,vision", or "code-only").
    #[arg(long)]
    pub caps: Option<String>,

    /// MCP tool exposure mode: `classic` (default, drop-in @playwright/mcp schemas) or `code`
    /// (2-tool Code Mode: `browser_api_search` + `browser_run_code`, ~90% fewer turn-1 tokens; overrides PAPZ_MODE).
    #[arg(long)]
    pub mode: Option<String>,

    /// Target browser engine (`builtin` [default], `chromium`, `firefox`, `webkit`, `servo`; overrides config & PAPZ_BROWSER).
    #[arg(long, global = true)]
    pub browser: Option<String>,

    /// Explicit path to Chromium / Chrome binary (selects `chromium` engine unless `--browser` is set; overrides auto-discovery and PAPZ_CHROMIUM).
    #[arg(long)]
    pub chromium: Option<PathBuf>,

    /// Explicit path to Firefox binary (selects `firefox` engine unless `--browser` is set; overrides auto-discovery and PAPZ_FIREFOX).
    #[arg(long)]
    pub firefox: Option<PathBuf>,

    /// Explicit path to WebKit WebDriver binary (`WebKitWebDriver`, `WPEWebDriver`, or `safaridriver`; selects `webkit` engine unless `--browser` is set; overrides PAPZ_WEBKIT).
    #[arg(long)]
    pub webkit: Option<PathBuf>,

    /// Explicit path to Servo browser binary (`servoshell` / `servo`; selects `servo` engine unless `--browser` is set; overrides PAPZ_SERVO).
    #[arg(long)]
    pub servo: Option<PathBuf>,

    /// Attach to an existing Chromium/Chrome/Edge CDP endpoint (`http://127.0.0.1:9222` or `ws://...`; overrides PAPZ_CDP_URL).
    #[arg(long)]
    pub cdp_url: Option<String>,

    /// Attach to an existing Firefox W3C WebDriver BiDi endpoint (`ws://127.0.0.1:<port>`; overrides PAPZ_BIDI_URL).
    #[arg(long)]
    pub bidi_url: Option<String>,

    /// Connect to a local authenticated `papz relay` (`--relay` uses state file port, or pass `ws://127.0.0.1:19222`; overrides PAPZ_RELAY).
    #[arg(long, num_args = 0..=1, default_missing_value = "auto")]
    pub relay: Option<String>,

    /// Custom directory for `papz relay` credentials & pairing state (default `~/.config/papz/relay`; overrides PAPZ_RELAY_DIR).
    #[arg(long)]
    pub relay_dir: Option<PathBuf>,

    /// Strict read-only mode: blocks all mutating input/cookie/storage/route tools and JS eval (overrides PAPZ_READ_ONLY).
    #[arg(long)]
    pub read_only: bool,

    /// Permit `browser_evaluate` while `--read-only` is active (explicit opt-in; default false).
    #[arg(long)]
    pub read_only_allow_eval: bool,

    /// Comma-separated allowed domain patterns (e.g. `x.com,*.x.com,localhost`; overrides PAPZ_ALLOW_DOMAINS).
    #[arg(long)]
    pub allow_domains: Option<String>,

    /// Output directory for screenshots/snapshots (overrides `output_dir` in `papz.toml`).
    #[arg(long)]
    pub output_dir: Option<PathBuf>,

    /// Allow reading/writing files outside output_dir, workspace cwd, and system temp dir.
    #[arg(long)]
    pub allow_unrestricted_file_access: bool,

    /// Allow navigating to local `file://` URLs (blocked by default to prevent file exfiltration).
    #[arg(long)]
    pub allow_file_urls: bool,

    /// Path to a saved Playwright-format storage state JSON file to load on session startup
    /// (overrides `storage_state` in `papz.toml`, `PAPZ_STORAGE_STATE`, and `PLAYWRIGHT_MCP_STORAGE_STATE`).
    #[arg(long)]
    pub storage_state: Option<PathBuf>,

    /// Disable the OS sandbox (`--no-sandbox` for Chromium and `[security] sandbox = "off"` for `--browser builtin`).
    #[arg(long)]
    pub no_sandbox: bool,

    /// Include visually camouflaged or zero-opacity DOM nodes in `browser_snapshot` (disables default OWASP LLM01 filter for QA).
    #[arg(long)]
    pub include_hidden: bool,

    /// Disable Same-Origin Policy / CORS checks in `--browser builtin` (equivalent to `[security] enforce_cors = false`).
    #[arg(long)]
    pub disable_web_security: bool,

    /// Isolate tabs by origin in `--browser builtin` (per-origin cookie jars, HTTP caches, and strict worker isolation).
    #[arg(long)]
    pub isolate_origins: bool,

    /// Outbound SOCKS5h proxy URL for `--browser builtin` (`socks5h://[user:pass@]host[:port]`; overrides PAPZ_PROXY & `[browser] proxy`).
    #[arg(long, global = true)]
    pub proxy: Option<String>,

    /// Emit token-lean AI-compact output (`@papz` header + schema-once TSV tables, zero ANSI) on QA CLI subcommands.
    #[arg(long, global = true)]
    pub ai: bool,

    /// Optional CLI QA subcommand (omit to run the MCP stdio server).
    #[command(subcommand)]
    pub command: Option<crate::qa::QaCommand>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TomlConfigFile {
    pub mode: Option<String>,
    pub capabilities: Vec<String>,
    pub output_dir: Option<PathBuf>,
    pub save_trace: Option<bool>,
    pub storage_state: Option<PathBuf>,
    pub browser: TomlBrowserSection,
    pub builtin: BuiltinSettings,
    pub security: TomlSecuritySection,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TomlBrowserSection {
    #[serde(alias = "browser_name")]
    pub engine: Option<String>,
    pub headless: Option<bool>,
    pub isolated: Option<bool>,
    pub executable_path: Option<PathBuf>,
    pub args: Vec<String>,
    pub cdp_url: Option<String>,
    pub bidi_url: Option<String>,
    pub relay_url: Option<String>,
    pub viewport: Option<Viewport>,
    pub ignore_https_errors: Option<bool>,
    pub user_agent: Option<String>,
    pub proxy: Option<String>,
    pub navigation_timeout_ms: Option<u64>,
    pub action_timeout_ms: Option<u64>,
    pub idle_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct BuiltinSettings {
    pub arena_cap_mib: usize,
    pub max_dom_nodes: u32,
    pub max_dom_depth: u16,
    pub js_heap_cap_mib: usize,
    pub js_stack_cap_kib: usize,
    pub js_timeout_ms: u64,
    pub http_cache_ram_mib: usize,
    pub http_max_response_bytes: usize,
    pub enable_http2: bool,
    pub enable_shared_dictionaries: bool,
    pub block_ads_and_trackers: bool,
    pub park_idle_tab_secs: u64,
    pub storage_snapshot_path: Option<PathBuf>,
}

impl Default for BuiltinSettings {
    fn default() -> Self {
        Self {
            arena_cap_mib: 64,
            max_dom_nodes: 500_000,
            max_dom_depth: 256,
            js_heap_cap_mib: 32,
            js_stack_cap_kib: 512,
            js_timeout_ms: 15_000,
            http_cache_ram_mib: 16,
            http_max_response_bytes: 16_777_216,
            enable_http2: true,
            enable_shared_dictionaries: true,
            block_ads_and_trackers: true,
            park_idle_tab_secs: 30,
            storage_snapshot_path: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxMode {
    #[default]
    Auto,
    Strict,
    Off,
}

impl SandboxMode {
    pub fn from_config_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "true" | "1" => Ok(Self::Auto),
            "strict" | "required" => Ok(Self::Strict),
            "off" | "none" | "false" | "0" => Ok(Self::Off),
            other => bail!(
                "unsupported security.sandbox mode '{other}' (expected 'auto', 'strict', or 'off')"
            ),
        }
    }
}

const fn default_true() -> bool {
    true
}

fn default_sandbox_str() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct TomlSecuritySection {
    pub read_only: bool,
    pub read_only_allow_eval: bool,
    pub allow_domains: Vec<String>,
    pub allow_file_urls: bool,
    pub allow_unrestricted_file_access: bool,
    pub block_private_networks: bool,
    #[serde(default = "default_sandbox_str")]
    pub sandbox: String,
    pub allow_tcp_ports: Vec<u16>,
    #[serde(default = "default_true")]
    pub filter_hidden_prompt_injection: bool,
    #[serde(default = "default_true")]
    pub enforce_cors: bool,
    pub isolate_origins: bool,
    pub code_mode_max_output_bytes: Option<usize>,
}

impl Default for TomlSecuritySection {
    fn default() -> Self {
        Self {
            read_only: false,
            read_only_allow_eval: false,
            allow_domains: Vec::new(),
            allow_file_urls: false,
            allow_unrestricted_file_access: false,
            block_private_networks: false,
            sandbox: default_sandbox_str(),
            allow_tcp_ports: Vec::new(),
            filter_hidden_prompt_injection: true,
            enforce_cors: true,
            isolate_origins: false,
            code_mode_max_output_bytes: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq)]
pub struct Viewport {
    pub width: u32,
    pub height: u32,
    #[serde(default = "default_scale_factor")]
    pub device_scale_factor: f32,
}

const fn default_scale_factor() -> f32 {
    1.0
}

impl Eq for Viewport {}

impl Default for Viewport {
    fn default() -> Self {
        Self {
            width: 1280,
            height: 900,
            device_scale_factor: 1.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub browser: BrowserKind,
    pub chromium_path: Option<PathBuf>,
    pub firefox_path: Option<PathBuf>,
    pub webkit_path: Option<PathBuf>,
    pub servo_path: Option<PathBuf>,
    pub cdp_url: Option<String>,
    pub bidi_url: Option<String>,
    pub relay_url: Option<String>,
    pub relay_dir: Option<PathBuf>,
    pub headless: bool,
    pub isolated: bool,
    pub launch_args: Vec<String>,
    pub viewport: Viewport,
    pub ignore_https_errors: bool,
    pub user_agent: Option<String>,
    pub proxy: Option<String>,
    pub storage_state: Option<PathBuf>,
    pub output_dir: PathBuf,
    pub action_timeout: Duration,
    pub navigation_timeout: Duration,
    pub idle_timeout: Duration,
    pub capabilities: HashSet<String>,
    pub code_mode: bool,
    pub allow_unrestricted_file_access: bool,
    pub allow_file_urls: bool,
    pub read_only: bool,
    pub read_only_allow_eval: bool,
    pub allowed_domains: Vec<String>,
    pub block_private_networks: bool,
    pub sandbox: SandboxMode,
    pub allow_tcp_ports: Vec<u16>,
    pub filter_hidden_prompt_injection: bool,
    pub enforce_cors: bool,
    pub isolate_origins: bool,
    pub builtin: BuiltinSettings,
}

impl Default for ResolvedConfig {
    fn default() -> Self {
        let mut capabilities = HashSet::new();
        for cap in ["core", "core-navigation", "core-input", "core-tabs"] {
            capabilities.insert(cap.to_string());
        }
        let chromium_path = discover_chromium(true);
        let default_browser = if cfg!(feature = "builtin") {
            BrowserKind::Builtin
        } else {
            BrowserKind::Chromium
        };
        Self {
            browser: default_browser,
            chromium_path,
            firefox_path: discover_firefox(),
            webkit_path: discover_webkit(),
            servo_path: discover_servo(),
            cdp_url: None,
            bidi_url: None,
            relay_url: None,
            relay_dir: None,
            headless: true,
            isolated: true,
            launch_args: vec!["--disable-gpu".to_string()],
            viewport: Viewport::default(),
            ignore_https_errors: true,
            user_agent: None,
            proxy: None,
            storage_state: None,
            output_dir: std::env::temp_dir().join("papz"),
            action_timeout: Duration::from_millis(10_000),
            navigation_timeout: Duration::from_millis(30_000),
            idle_timeout: Duration::from_millis(300_000),
            capabilities,
            code_mode: false,
            allow_unrestricted_file_access: false,
            allow_file_urls: false,
            read_only: false,
            read_only_allow_eval: false,
            allowed_domains: Vec::new(),
            block_private_networks: false,
            sandbox: SandboxMode::Auto,
            allow_tcp_ports: Vec::new(),
            filter_hidden_prompt_injection: true,
            enforce_cors: true,
            isolate_origins: false,
            builtin: BuiltinSettings::default(),
        }
    }
}

impl TomlConfigFile {
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let parsed: Self = toml::from_str(raw).context("invalid TOML v1.1 configuration")?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(vp) = self.browser.viewport {
            if !(64..=16_384).contains(&vp.width) || !(64..=16_384).contains(&vp.height) {
                bail!("browser.viewport dimensions must be within 64..=16384 px");
            }
            if !vp.device_scale_factor.is_finite()
                || !(0.25..=4.0).contains(&vp.device_scale_factor)
            {
                bail!("browser.viewport.device_scale_factor must be within 0.25..=4.0");
            }
        }
        if self
            .browser
            .navigation_timeout_ms
            .is_some_and(|ms| !(100..=300_000).contains(&ms))
        {
            bail!("browser.navigation_timeout_ms must be within 100..=300_000 ms");
        }
        if self
            .browser
            .action_timeout_ms
            .is_some_and(|ms| !(50..=120_000).contains(&ms))
        {
            bail!("browser.action_timeout_ms must be within 50..=120_000 ms");
        }
        if !(4..=512).contains(&self.builtin.arena_cap_mib) {
            bail!("builtin.arena_cap_mib must be within 4..=512 MiB");
        }
        if !(2..=256).contains(&self.builtin.js_heap_cap_mib) {
            bail!("builtin.js_heap_cap_mib must be within 2..=256 MiB");
        }
        if !(128..=4096).contains(&self.builtin.js_stack_cap_kib) {
            bail!("builtin.js_stack_cap_kib must be within 128..=4096 KiB");
        }
        if self.builtin.http_max_response_bytes < 4_096 {
            bail!("builtin.http_max_response_bytes must be at least 4096 bytes");
        }
        if let Some(ref proxy_raw) = self.browser.proxy {
            let trimmed = proxy_raw.trim_matches(' ');
            if !trimmed.is_empty() {
                papz_wire::Socks5hProxy::parse(proxy_raw)
                    .map_err(|e| anyhow::anyhow!("invalid browser.proxy: {e}"))?;
            }
        }
        let _ = SandboxMode::from_config_str(&self.security.sandbox)?;
        Ok(())
    }
}

fn discover_default_toml_path() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from("papz.toml")];
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            candidates.push(Path::new(&xdg).join("papz").join("config.toml"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            candidates.push(
                Path::new(&home)
                    .join(".config")
                    .join("papz")
                    .join("config.toml"),
            );
        }
    }
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            candidates.push(Path::new(&appdata).join("papz").join("config.toml"));
        }
    }
    candidates.push(PathBuf::from("/etc/papz/config.toml"));
    candidates.into_iter().find(|p| p.is_file())
}

impl ResolvedConfig {
    /// Load and merge CLI arguments, environment variables, and TOML v1.1 config (`papz.toml`).
    pub fn from_cli(args: &CliArgs) -> Result<Self> {
        let config_path = args.config.clone().or_else(discover_default_toml_path);
        let raw = if let Some(ref path) = config_path {
            let txt = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read config file {}", path.display()))?;
            TomlConfigFile::from_toml_str(&txt)
                .with_context(|| format!("failed to parse TOML config {}", path.display()))?
        } else {
            TomlConfigFile::default()
        };

        let base_defaults = Self::default();
        // 1. Apply browser & launch options.
        // Precedence: `--browser` > explicit engine binary CLI flag (`--chromium`/`--firefox`/`--webkit`/`--servo`)
        // > `PAPZ_BROWSER` env > `[browser] engine` in `papz.toml` > compiled-in default (`builtin`).
        let explicit_cli_browser = args
            .browser
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                if args.chromium.is_some() {
                    Some("chromium".to_string())
                } else if args.firefox.is_some() {
                    Some("firefox".to_string())
                } else if args.webkit.is_some() {
                    Some("webkit".to_string())
                } else if args.servo.is_some() {
                    Some("servo".to_string())
                } else {
                    None
                }
            });
        let browser_name = explicit_cli_browser
            .or_else(|| {
                std::env::var("PAPZ_BROWSER")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                raw.browser
                    .engine
                    .clone()
                    .filter(|s| !s.trim().is_empty())
            });
        let browser = match browser_name {
            Some(ref name) => name.parse::<BrowserKind>()?,
            None => base_defaults.browser,
        };
        let mut cfg = Self {
            browser,
            headless: raw.browser.headless.unwrap_or(true),
            isolated: raw.browser.isolated.unwrap_or(true),
            builtin: raw.builtin.clone(),
            block_private_networks: raw.security.block_private_networks,
            sandbox: SandboxMode::from_config_str(&raw.security.sandbox)?,
            allow_tcp_ports: raw.security.allow_tcp_ports.clone(),
            filter_hidden_prompt_injection: !args.include_hidden
                && raw.security.filter_hidden_prompt_injection,
            enforce_cors: !args.disable_web_security && raw.security.enforce_cors,
            isolate_origins: args.isolate_origins || raw.security.isolate_origins,
            ..base_defaults
        };
        if !raw.browser.args.is_empty() {
            cfg.launch_args = raw.browser.args;
        }
        let env_sandbox_off = std::env::var("PLAYWRIGHT_MCP_SANDBOX")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0"))
            || std::env::var("PAPZ_SANDBOX").ok().is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "off" | "false" | "0"
                )
            });
        if args.no_sandbox || env_sandbox_off {
            cfg.sandbox = SandboxMode::Off;
            if !cfg.launch_args.iter().any(|a| a == "--no-sandbox") {
                cfg.launch_args.push("--no-sandbox".to_string());
            }
        }
        cfg.chromium_path = args
            .chromium
            .clone()
            .or_else(|| {
                (cfg.browser == BrowserKind::Chromium)
                    .then(|| raw.browser.executable_path.clone())
                    .flatten()
            })
            .or_else(|| discover_chromium(cfg.headless));
        cfg.firefox_path = args
            .firefox
            .clone()
            .or_else(|| {
                (cfg.browser == BrowserKind::Firefox)
                    .then(|| raw.browser.executable_path.clone())
                    .flatten()
            })
            .or_else(discover_firefox);
        cfg.webkit_path = args
            .webkit
            .clone()
            .or_else(|| {
                (cfg.browser == BrowserKind::WebKit)
                    .then(|| raw.browser.executable_path.clone())
                    .flatten()
            })
            .or_else(discover_webkit);
        cfg.servo_path = args
            .servo
            .clone()
            .or_else(|| {
                (cfg.browser == BrowserKind::Servo)
                    .then(|| raw.browser.executable_path.clone())
                    .flatten()
            })
            .or_else(discover_servo);

        // 2. Apply context options.
        if let Some(vp) = raw.browser.viewport {
            cfg.viewport = vp;
        }
        if let Some(ignore) = raw.browser.ignore_https_errors {
            cfg.ignore_https_errors = ignore;
        }
        cfg.user_agent = raw.browser.user_agent;
        cfg.proxy = args
            .proxy
            .clone()
            .or_else(|| std::env::var("PAPZ_PROXY").ok())
            .or(raw.browser.proxy)
            .filter(|s| !s.trim_matches(' ').is_empty());
        if let Some(ref proxy_raw) = cfg.proxy {
            papz_wire::Socks5hProxy::parse(proxy_raw)
                .map_err(|e| anyhow::anyhow!("invalid --proxy / PAPZ_PROXY / browser.proxy: {e}"))?;
        }
        cfg.storage_state = args
            .storage_state
            .clone()
            .or_else(|| {
                std::env::var("PAPZ_STORAGE_STATE")
                    .ok()
                    .or_else(|| std::env::var("PLAYWRIGHT_MCP_STORAGE_STATE").ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            })
            .or(raw.storage_state);

        // 3. Apply output_dir & timeouts.
        if let Some(out) = args.output_dir.clone().or(raw.output_dir) {
            cfg.output_dir = out;
        }
        if let Some(ms) = raw.browser.action_timeout_ms {
            cfg.action_timeout = Duration::from_millis(ms);
        }
        if let Some(ms) = raw.browser.navigation_timeout_ms {
            cfg.navigation_timeout = Duration::from_millis(ms);
        }
        if let Some(ms) = raw.browser.idle_timeout_ms {
            cfg.idle_timeout = Duration::from_millis(ms);
        }

        // 4. Merge capability flags from TOML + CLI `--caps` and apply `--mode code`.
        let mut saw_code_only_cap = false;
        for cap in raw.capabilities {
            let trimmed = cap.trim();
            if trimmed.eq_ignore_ascii_case("code-only") {
                saw_code_only_cap = true;
            } else if !trimmed.is_empty() {
                cfg.capabilities.insert(trimmed.to_string());
            }
        }
        if let Some(ref caps_csv) = args.caps {
            for cap in caps_csv.split(',') {
                let trimmed = cap.trim();
                if trimmed.eq_ignore_ascii_case("code-only") {
                    saw_code_only_cap = true;
                } else if !trimmed.is_empty() {
                    cfg.capabilities.insert(trimmed.to_string());
                }
            }
        }
        let resolved_mode = args
            .mode
            .clone()
            .or_else(|| std::env::var("PAPZ_MODE").ok())
            .or_else(|| raw.mode.clone())
            .unwrap_or_else(|| "classic".to_string());
        match resolved_mode.trim().to_ascii_lowercase().as_str() {
            "" | "classic" => {}
            "code" | "code-mode" | "codemode" => {
                cfg.code_mode = true;
            }
            other => {
                bail!("unsupported --mode '{other}' (expected 'classic' or 'code')");
            }
        }
        if saw_code_only_cap {
            cfg.code_mode = true;
        }
        if cfg.code_mode {
            cfg.capabilities.clear();
            cfg.capabilities.insert("script".to_string());
            cfg.capabilities.insert("code-mode".to_string());
        }
        cfg.allow_unrestricted_file_access =
            args.allow_unrestricted_file_access || raw.security.allow_unrestricted_file_access;
        cfg.allow_file_urls = args.allow_file_urls || raw.security.allow_file_urls;

        // 5. Direct attach endpoints (`--cdp-url` / `--bidi-url`) & security guardrails.
        cfg.cdp_url = args
            .cdp_url
            .clone()
            .or_else(|| std::env::var("PAPZ_CDP_URL").ok())
            .or(raw.browser.cdp_url)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        cfg.bidi_url = args
            .bidi_url
            .clone()
            .or_else(|| std::env::var("PAPZ_BIDI_URL").ok())
            .or(raw.browser.bidi_url)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        cfg.relay_url = args
            .relay
            .clone()
            .or_else(|| std::env::var("PAPZ_RELAY").ok())
            .or(raw.browser.relay_url)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        cfg.relay_dir = args.relay_dir.clone().or_else(|| {
            std::env::var("PAPZ_RELAY_DIR")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });
        if cfg.relay_url.is_some() || cfg.cdp_url.is_some() {
            cfg.browser = BrowserKind::Chromium;
            if raw.browser.isolated.is_none() {
                cfg.isolated = false;
            }
        } else if cfg.bidi_url.is_some() {
            cfg.browser = BrowserKind::Firefox;
            if raw.browser.isolated.is_none() {
                cfg.isolated = false;
            }
        }

        cfg.read_only = args.read_only || env_truthy("PAPZ_READ_ONLY") || raw.security.read_only;
        cfg.read_only_allow_eval = args.read_only_allow_eval
            || env_truthy("PAPZ_READ_ONLY_ALLOW_EVAL")
            || raw.security.read_only_allow_eval;
        for dom in &raw.security.allow_domains {
            let d = dom.trim().to_ascii_lowercase();
            if !d.is_empty() && !cfg.allowed_domains.contains(&d) {
                cfg.allowed_domains.push(d);
            }
        }
        if let Some(csv) = args
            .allow_domains
            .clone()
            .or_else(|| std::env::var("PAPZ_ALLOW_DOMAINS").ok())
        {
            cfg.allowed_domains.clear();
            for raw_dom in csv.split(',') {
                let d = raw_dom.trim().to_ascii_lowercase();
                if !d.is_empty() && !cfg.allowed_domains.contains(&d) {
                    cfg.allowed_domains.push(d);
                }
            }
        }

        Ok(cfg)
    }

    pub fn is_attached(&self) -> bool {
        self.cdp_url.is_some() || self.bidi_url.is_some() || self.relay_url.is_some()
    }

    pub fn has_capability(&self, cap: &str) -> bool {
        self.capabilities.contains(cap)
    }
}

fn env_truthy(key: &str) -> bool {
    std::env::var(key).is_ok_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Return OS-native user cache root directories for browser binary discovery
/// (Linux: `$XDG_CACHE_HOME` / `~/.cache`; macOS: `~/Library/Caches` + `~/.cache`;
/// Windows: `%LOCALAPPDATA%` + `%USERPROFILE%\.cache`).
pub fn user_cache_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !roots.contains(&p) {
            roots.push(p);
        }
    };

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            push_unique(Path::new(&home).join("Library/Caches"));
        }
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
            push_unique(PathBuf::from(xdg));
        }
        if let Ok(home) = std::env::var("HOME") {
            push_unique(Path::new(&home).join(".cache"));
        }
    }

    #[cfg(windows)]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            push_unique(PathBuf::from(local_app_data));
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            push_unique(Path::new(&profile).join("AppData").join("Local"));
            push_unique(Path::new(&profile).join(".cache"));
        }
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
            push_unique(PathBuf::from(xdg));
        }
        if let Ok(home) = std::env::var("HOME") {
            push_unique(Path::new(&home).join(".cache"));
        }
    }

    roots
}

/// Build the ordered list of browser cache directories under `cache_roots`.
/// Prioritizes `<root>/papz` first, then scans 1-level sibling cache directories so
/// pre-installed revisioned browser caches are discovered automatically across OSes.
pub fn browser_cache_search_dirs_in(cache_roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    };

    for root in cache_roots {
        push_unique(root.join("papz"));
    }
    for root in cache_roots {
        if let Ok(entries) = std::fs::read_dir(root) {
            let mut extra: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_dir() && p.file_name().is_some_and(|n| n != "papz"))
                .collect();
            extra.sort();
            for p in extra {
                push_unique(p);
            }
        }
    }
    dirs
}

/// Search `PATH` for the first matching executable filename (cross-platform `split_paths`).
pub fn find_executable_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn chromium_headless_shell_rel_paths() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &[
            "chrome-headless-shell-mac-arm64/chrome-headless-shell",
            "chrome-headless-shell-mac-x64/chrome-headless-shell",
            "chrome-mac/headless_shell",
        ]
    }
    #[cfg(windows)]
    {
        &[
            "chrome-headless-shell-win64/chrome-headless-shell.exe",
            "chrome-headless-shell-win32/chrome-headless-shell.exe",
            "chrome-win/headless_shell.exe",
        ]
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        &[
            "chrome-headless-shell-linux64/chrome-headless-shell",
            "chrome-headless-shell-linux-arm64/chrome-headless-shell",
            "chrome-linux/headless_shell",
        ]
    }
}

fn chromium_full_rel_paths() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &[
            "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
        ]
    }
    #[cfg(windows)]
    {
        &["chrome-win64/chrome.exe", "chrome-win/chrome.exe"]
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        &[
            "chrome-linux64/chrome",
            "chrome-linux-arm64/chrome",
            "chrome-linux/chrome",
        ]
    }
}

fn system_chromium_candidates() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let app_suffixes = [
            "Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
            "Applications/Chromium.app/Contents/MacOS/Chromium",
            "Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ];
        let mut out: Vec<PathBuf> = app_suffixes
            .iter()
            .map(|s| Path::new("/").join(s))
            .collect();
        if let Ok(home) = std::env::var("HOME") {
            let home_path = Path::new(&home);
            for s in app_suffixes {
                out.push(home_path.join(s));
            }
        }
        out
    }

    #[cfg(windows)]
    {
        let mut bases: Vec<PathBuf> = Vec::new();
        for key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Ok(val) = std::env::var(key) {
                if !val.trim().is_empty() {
                    let p = PathBuf::from(val);
                    if !bases.contains(&p) {
                        bases.push(p);
                    }
                }
            }
        }
        let rels = [
            "Google\\Chrome\\Application\\chrome.exe",
            "Microsoft\\Edge\\Application\\msedge.exe",
            "Chromium\\Application\\chrome.exe",
            "BraveSoftware\\Brave-Browser\\Application\\brave.exe",
        ];
        let mut out = Vec::new();
        for rel in rels {
            for base in &bases {
                out.push(base.join(rel));
            }
        }
        out
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        [
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/google-chrome-stable",
            "/usr/bin/google-chrome",
            "/snap/bin/chromium",
            "/usr/bin/microsoft-edge-stable",
            "/usr/bin/brave-browser",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect()
    }
}

/// Auto-discover a local Chromium / Chrome / Edge executable across Linux, macOS, and Windows.
/// When `prefer_headless_shell` is true, prefers lightweight `chrome-headless-shell`
/// (faster launch, lower child RAM) before falling back to full Chromium or system browsers.
pub fn discover_chromium(prefer_headless_shell: bool) -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("PAPZ_CHROMIUM") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Some(p);
        }
    }

    // 1. Check OS-native user cache roots (`papz/` first, then sibling browser caches).
    let cache_roots = user_cache_roots();
    let cache_dirs = browser_cache_search_dirs_in(&cache_roots);

    if prefer_headless_shell {
        let shell_rels = chromium_headless_shell_rel_paths();
        for dir in &cache_dirs {
            if let Some(found) =
                find_cached_browser_binary(dir, "chromium_headless_shell-", shell_rels)
            {
                return Some(found);
            }
        }
    }
    let full_rels = chromium_full_rel_paths();
    for dir in &cache_dirs {
        if let Some(found) = find_cached_browser_binary(dir, "chromium-", full_rels) {
            return Some(found);
        }
    }

    // 2. Fallback to standard OS-specific system install locations.
    for candidate in system_chromium_candidates() {
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    // 3. Final fallback: search PATH for standard browser binaries.
    #[cfg(windows)]
    let path_names = &[
        "chrome-headless-shell.exe",
        "chrome.exe",
        "msedge.exe",
        "chromium.exe",
    ];
    #[cfg(not(windows))]
    let path_names = &[
        "chrome-headless-shell",
        "chromium",
        "chromium-browser",
        "google-chrome-stable",
        "google-chrome",
        "microsoft-edge",
    ];
    find_executable_in_path(path_names)
}

fn firefox_cache_rel_paths() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &[
            "firefox/Firefox.app/Contents/MacOS/firefox",
            "firefox/Nightly.app/Contents/MacOS/firefox",
        ]
    }
    #[cfg(windows)]
    {
        &["firefox/firefox.exe"]
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        &[
            "firefox/firefox",
            "firefox-linux-arm64/firefox",
            "firefox-linux64/firefox",
        ]
    }
}

fn system_firefox_candidates() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let app_suffixes = [
            "Applications/Firefox.app/Contents/MacOS/firefox",
            "Applications/Firefox Developer Edition.app/Contents/MacOS/firefox",
            "Applications/Firefox Nightly.app/Contents/MacOS/firefox",
        ];
        let mut out: Vec<PathBuf> = app_suffixes
            .iter()
            .map(|s| Path::new("/").join(s))
            .collect();
        if let Ok(home) = std::env::var("HOME") {
            let home_path = Path::new(&home);
            for s in app_suffixes {
                out.push(home_path.join(s));
            }
        }
        out
    }

    #[cfg(windows)]
    {
        let mut bases: Vec<PathBuf> = Vec::new();
        for key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Ok(val) = std::env::var(key) {
                if !val.trim().is_empty() {
                    let p = PathBuf::from(val);
                    if !bases.contains(&p) {
                        bases.push(p);
                    }
                }
            }
        }
        let rels = [
            "Mozilla Firefox\\firefox.exe",
            "Firefox Developer Edition\\firefox.exe",
            "Firefox Nightly\\firefox.exe",
        ];
        let mut out = Vec::new();
        for rel in rels {
            for base in &bases {
                out.push(base.join(rel));
            }
        }
        out
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        [
            "/usr/bin/firefox-esr",
            "/usr/local/bin/firefox",
            "/opt/firefox/firefox",
            "/usr/bin/firefox",
            "/snap/bin/firefox",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect()
    }
}

/// Auto-discover a local stock Firefox executable across Linux, macOS, and Windows.
/// Prioritizes `PAPZ_FIREFOX`, then OS-native cache dirs (`~/.cache/papz/firefox-*`),
/// then system installs and `PATH`.
pub fn discover_firefox() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("PAPZ_FIREFOX") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Some(p);
        }
    }

    let cache_roots = user_cache_roots();
    let cache_dirs = browser_cache_search_dirs_in(&cache_roots);
    let rels = firefox_cache_rel_paths();
    for dir in &cache_dirs {
        if let Some(found) = find_cached_browser_binary(dir, "firefox-", rels) {
            return Some(found);
        }
    }

    for candidate in system_firefox_candidates() {
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    #[cfg(windows)]
    let path_names = &["firefox.exe"];
    #[cfg(not(windows))]
    let path_names = &["firefox-esr", "firefox"];
    find_executable_in_path(path_names)
}

/// Auto-discover a local WebKit W3C WebDriver daemon across Linux (`WebKitWebDriver` / `WPEWebDriver`),
/// macOS (`/usr/bin/safaridriver`), and Windows (`PAPZ_WEBKIT` / `PATH`).
pub fn discover_webkit() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("PAPZ_WEBKIT") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Some(p);
        }
    }

    let cache_roots = user_cache_roots();
    let cache_dirs = browser_cache_search_dirs_in(&cache_roots);
    #[cfg(windows)]
    let cache_rels = &["WebKitWebDriver.exe", "bin/WebKitWebDriver.exe"];
    #[cfg(not(windows))]
    let cache_rels = &["WebKitWebDriver", "WPEWebDriver", "bin/WebKitWebDriver"];
    for dir in &cache_dirs {
        if let Some(found) = find_cached_browser_binary(dir, "webkit-", cache_rels) {
            return Some(found);
        }
    }

    #[cfg(target_os = "macos")]
    let sys_candidates = ["/usr/bin/safaridriver"];
    #[cfg(windows)]
    let sys_candidates: [&str; 0] = [];
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let sys_candidates = [
        "/usr/bin/WebKitWebDriver",
        "/usr/bin/WPEWebDriver",
        "/usr/local/bin/WebKitWebDriver",
        "/usr/local/bin/WPEWebDriver",
    ];
    for candidate in sys_candidates {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }

    #[cfg(windows)]
    let path_names = &["WebKitWebDriver.exe"];
    #[cfg(target_os = "macos")]
    let path_names = &["safaridriver", "WebKitWebDriver"];
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let path_names = &["WebKitWebDriver", "WPEWebDriver"];
    find_executable_in_path(path_names)
}

/// Auto-discover a local Rust-native Servo (`servoshell` / `servo`) executable across
/// Linux, macOS, and Windows (`PAPZ_SERVO`, `~/.cache/papz/servo-*`, system paths, `PATH`).
pub fn discover_servo() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("PAPZ_SERVO") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Some(p);
        }
    }

    let cache_roots = user_cache_roots();
    let cache_dirs = browser_cache_search_dirs_in(&cache_roots);
    #[cfg(windows)]
    let cache_rels = &[
        "servo/servoshell.exe",
        "servo/servo.exe",
        "servoshell.exe",
        "servo.exe",
    ];
    #[cfg(not(windows))]
    let cache_rels = &["servo/servoshell", "servo/servo", "servoshell", "servo"];
    for dir in &cache_dirs {
        if let Some(found) = find_cached_browser_binary(dir, "servo-", cache_rels) {
            return Some(found);
        }
    }

    #[cfg(target_os = "macos")]
    let sys_candidates = [
        "/Applications/Servo.app/Contents/MacOS/servoshell",
        "/Applications/Servo.app/Contents/MacOS/servo",
        "/usr/local/bin/servoshell",
        "/usr/local/bin/servo",
    ];
    #[cfg(windows)]
    let sys_candidates: [&str; 0] = [];
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let sys_candidates = [
        "/usr/local/bin/servoshell",
        "/usr/local/bin/servo",
        "/usr/bin/servoshell",
        "/usr/bin/servo",
        "/opt/servo/servoshell",
        "/opt/servo/servo",
    ];
    for candidate in sys_candidates {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }

    #[cfg(windows)]
    let path_names = &["servoshell.exe", "servo.exe"];
    #[cfg(not(windows))]
    let path_names = &["servoshell", "servo"];
    find_executable_in_path(path_names)
}

pub fn find_cached_browser_binary(
    cache_dir: &Path,
    prefix: &str,
    rel_paths: &[&str],
) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(cache_dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(prefix))
        })
        .collect();
    // Reverse sort so higher revision numbers (e.g. 1255) win over older ones.
    dirs.sort();
    dirs.reverse();

    for dir in dirs {
        for rel in rel_paths {
            let p = dir.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_toml_v1_1_config_and_validates_bounds() {
        let out_dir = std::env::temp_dir().join("test-papz-toml-out");
        let out_dir_str = out_dir.to_string_lossy().replace('\\', "/");
        let mut f = tempfile::NamedTempFile::new().expect("temp file");
        writeln!(
            f,
            r#"
output_dir = "{out_dir_str}"
storage_state = "auth-state.json"

[browser]
engine = "builtin"
headless = true
isolated = true
args = ["--disable-gpu", "--host-resolver-rules=MAP app.local 127.0.0.1"]
viewport = {{ width = 1440, height = 900, device_scale_factor = 1.0 }}
ignore_https_errors = true
action_timeout_ms = 5_000
navigation_timeout_ms = 15_000
idle_timeout_ms = 60_000

[builtin]
arena_cap_mib = 48
js_heap_cap_mib = 16

[security]
allow_domains = ["example.com", "*.example.com"]
block_private_networks = true
"#
        )
        .expect("write toml config");

        let cli = CliArgs {
            config: Some(f.path().to_path_buf()),
            caps: Some("storage,pdf".to_string()),
            mode: None,
            browser: None,
            chromium: None,
            firefox: None,
            webkit: None,
            servo: None,
            cdp_url: None,
            bidi_url: None,
            relay: None,
            relay_dir: None,
            read_only: false,
            read_only_allow_eval: false,
            allow_domains: None,
            output_dir: None,
            allow_unrestricted_file_access: false,
            allow_file_urls: false,
            storage_state: None,
            no_sandbox: false,
            include_hidden: false,
            disable_web_security: false,
            isolate_origins: false,
            proxy: None,
            ai: false,
            command: None,
        };
        let cfg = ResolvedConfig::from_cli(&cli).expect("parse toml config");
        assert_eq!(cfg.browser, BrowserKind::Builtin);
        assert!(cfg.headless);
        assert!(cfg.isolated);
        assert_eq!(cfg.builtin.arena_cap_mib, 48);
        assert_eq!(cfg.builtin.js_heap_cap_mib, 16);
        assert!(cfg.block_private_networks);
        assert_eq!(cfg.allowed_domains, vec!["example.com", "*.example.com"]);
        assert_eq!(cfg.storage_state, Some(PathBuf::from("auth-state.json")));
        assert_eq!(
            cfg.viewport,
            Viewport {
                width: 1440,
                height: 900,
                device_scale_factor: 1.0
            }
        );
        assert_eq!(cfg.output_dir, out_dir);
        assert_eq!(cfg.action_timeout, Duration::from_secs(5));
        assert_eq!(cfg.navigation_timeout, Duration::from_secs(15));
        assert_eq!(cfg.idle_timeout, Duration::from_secs(60));
        assert_eq!(cfg.launch_args.len(), 2);
        assert!(cfg.has_capability("core"));
        assert!(cfg.has_capability("storage"));
        assert!(cfg.has_capability("pdf"));
        assert!(!cfg.has_capability("vision"));

        // Verify `--no-sandbox` and `--storage-state` CLI overrides.
        let mut cli_override = cli;
        cli_override.no_sandbox = true;
        cli_override.storage_state = Some(PathBuf::from("override-state.json"));
        let cfg2 = ResolvedConfig::from_cli(&cli_override).expect("parse config override");
        assert!(cfg2.launch_args.iter().any(|a| a == "--no-sandbox"));
        assert_eq!(
            cfg2.storage_state,
            Some(PathBuf::from("override-state.json"))
        );

        // Verify shipped `config/papz.example.toml` parses and validates cleanly.
        let example_toml = include_str!("../../../config/papz.example.toml");
        TomlConfigFile::from_toml_str(example_toml).expect("valid papz.example.toml");

        // Verify invalid bounds fail fast in `.validate()`.
        assert!(TomlConfigFile::from_toml_str("[builtin]\narena_cap_mib = 9999\n").is_err());

        // Verify `[browser] proxy` TOML parsing, `--proxy` CLI override, and strict `socks5h://` validation.
        let toml_with_proxy = TomlConfigFile::from_toml_str(
            "[browser]\nproxy = \"socks5h://127.0.0.1:9050\"\n",
        )
        .expect("valid socks5h proxy in TOML");
        assert_eq!(
            toml_with_proxy.browser.proxy.as_deref(),
            Some("socks5h://127.0.0.1:9050")
        );
        assert!(
            TomlConfigFile::from_toml_str("[browser]\nproxy = \"socks5://127.0.0.1:9050\"\n")
                .is_err()
        );
        assert!(
            TomlConfigFile::from_toml_str("[browser]\nproxy = \"http://127.0.0.1:8080\"\n")
                .is_err()
        );
        let cli_proxy =
            CliArgs::parse_from(["papz", "--proxy", "socks5h://user:pass@127.0.0.1:1080"]);
        let cfg_proxy = ResolvedConfig::from_cli(&cli_proxy).expect("valid --proxy CLI flag");
        assert_eq!(
            cfg_proxy.proxy.as_deref(),
            Some("socks5h://user:pass@127.0.0.1:1080")
        );
        let cli_bad_proxy = CliArgs::parse_from(["papz", "--proxy", "socks5://127.0.0.1:1080"]);
        assert!(ResolvedConfig::from_cli(&cli_bad_proxy).is_err());
    }

    #[test]
    fn resolves_code_mode_profile_and_rejects_unknown_mode() {
        let cli_code = CliArgs::parse_from(["papz", "--mode", "code"]);
        let cfg_code = ResolvedConfig::from_cli(&cli_code).expect("code mode");
        assert!(cfg_code.code_mode);
        assert!(cfg_code.has_capability("script"));
        assert!(!cfg_code.has_capability("core"));
        let reg_code = crate::tools::ToolRegistry::for_config(&cfg_code);
        assert_eq!(reg_code.list_schemas().len(), 2);

        let cli_cap = CliArgs::parse_from(["papz", "--caps", "code-only"]);
        let cfg_cap = ResolvedConfig::from_cli(&cli_cap).expect("code-only cap");
        assert!(cfg_cap.code_mode);
        assert_eq!(
            crate::tools::ToolRegistry::for_config(&cfg_cap)
                .list_schemas()
                .len(),
            2
        );

        let cli_bad = CliArgs::parse_from(["papz", "--mode", "bogus"]);
        assert!(ResolvedConfig::from_cli(&cli_bad).is_err());
    }

    #[test]
    fn prioritizes_papz_cache_and_newest_revision() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().to_path_buf();
        let own = root.join("papz").join("chromium-1300").join("bin");
        let sibling = root.join("other-cache").join("chromium-1200").join("bin");
        std::fs::create_dir_all(&own).expect("mkdir own");
        std::fs::create_dir_all(&sibling).expect("mkdir sibling");
        std::fs::write(own.join("chrome"), b"v1300").expect("write own");
        std::fs::write(sibling.join("chrome"), b"v1200").expect("write sibling");

        let dirs = browser_cache_search_dirs_in(&[root]);
        assert_eq!(dirs[0], tmp.path().join("papz"));
        let found = dirs
            .iter()
            .find_map(|d| find_cached_browser_binary(d, "chromium-", &["bin/chrome"]));
        assert_eq!(found, Some(own.join("chrome")));
    }

    #[test]
    fn defaults_to_builtin_and_honors_explicit_engine_overrides() {
        let empty_cfg = tempfile::NamedTempFile::new().expect("empty toml");
        let cfg_arg = empty_cfg.path().to_string_lossy().to_string();

        #[cfg(feature = "builtin")]
        assert_eq!(ResolvedConfig::default().browser, BrowserKind::Builtin);

        let cli_default = CliArgs::parse_from(["papz", "--config", &cfg_arg]);
        let cfg_default = ResolvedConfig::from_cli(&cli_default).expect("default cli");
        if std::env::var("PAPZ_BROWSER")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
        {
            #[cfg(feature = "builtin")]
            assert_eq!(cfg_default.browser, BrowserKind::Builtin);
        }

        // Explicit `--browser` selects external engines cleanly.
        for (flag, expected) in [
            ("builtin", BrowserKind::Builtin),
            ("chromium", BrowserKind::Chromium),
            ("firefox", BrowserKind::Firefox),
            ("webkit", BrowserKind::WebKit),
            ("servo", BrowserKind::Servo),
        ] {
            let cli = CliArgs::parse_from(["papz", "--config", &cfg_arg, "--browser", flag]);
            let cfg = ResolvedConfig::from_cli(&cli).expect("explicit --browser");
            assert_eq!(cfg.browser, expected);
        }

        // Explicit binary path flags select their corresponding engine unless `--browser` is set.
        for (flag, expected) in [
            ("--chromium", BrowserKind::Chromium),
            ("--firefox", BrowserKind::Firefox),
            ("--webkit", BrowserKind::WebKit),
            ("--servo", BrowserKind::Servo),
        ] {
            let cli = CliArgs::parse_from(["papz", "--config", &cfg_arg, flag, "/opt/browser"]);
            let cfg = ResolvedConfig::from_cli(&cli).expect("explicit binary flag");
            assert_eq!(cfg.browser, expected);
        }

        // Explicit `--browser builtin` still wins even when `--chromium` path is also supplied.
        let cli_both = CliArgs::parse_from([
            "papz",
            "--config",
            &cfg_arg,
            "--browser",
            "builtin",
            "--chromium",
            "/opt/chromium",
        ]);
        let cfg_both = ResolvedConfig::from_cli(&cli_both).expect("explicit --browser wins");
        assert_eq!(cfg_both.browser, BrowserKind::Builtin);

        // Attach endpoints select their required external protocol engines.
        let cli_cdp = CliArgs::parse_from([
            "papz",
            "--config",
            &cfg_arg,
            "--cdp-url",
            "http://127.0.0.1:9222",
        ]);
        assert_eq!(
            ResolvedConfig::from_cli(&cli_cdp).expect("cdp").browser,
            BrowserKind::Chromium
        );
        let cli_relay = CliArgs::parse_from(["papz", "--config", &cfg_arg, "--relay"]);
        assert_eq!(
            ResolvedConfig::from_cli(&cli_relay).expect("relay").browser,
            BrowserKind::Chromium
        );
        let cli_bidi = CliArgs::parse_from([
            "papz",
            "--config",
            &cfg_arg,
            "--bidi-url",
            "ws://127.0.0.1:9222",
        ]);
        assert_eq!(
            ResolvedConfig::from_cli(&cli_bidi).expect("bidi").browser,
            BrowserKind::Firefox
        );

        // TOML `[browser] engine = "chromium"` overrides default, and CLI `--browser builtin` overrides TOML.
        let mut toml_cr = tempfile::NamedTempFile::new().expect("toml chromium");
        writeln!(toml_cr, "[browser]\nengine = \"chromium\"\n").expect("write toml");
        let toml_cr_arg = toml_cr.path().to_string_lossy().to_string();
        if std::env::var("PAPZ_BROWSER")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
        {
            let cli_toml = CliArgs::parse_from(["papz", "--config", &toml_cr_arg]);
            assert_eq!(
                ResolvedConfig::from_cli(&cli_toml).expect("toml cr").browser,
                BrowserKind::Chromium
            );
        }
        let cli_override =
            CliArgs::parse_from(["papz", "--config", &toml_cr_arg, "--browser", "builtin"]);
        assert_eq!(
            ResolvedConfig::from_cli(&cli_override)
                .expect("cli override")
                .browser,
            BrowserKind::Builtin
        );
    }
}
