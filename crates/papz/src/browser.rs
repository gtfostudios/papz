//! Lazy headless browser launcher (Chromium CDP & Firefox W3C WebDriver BiDi)
//! with isolated `0700` temp profiles and strict teardown.

use crate::bidi::{extract_bidi_ws_url, BidiClient, FirefoxBidiEngine};
use crate::cdp::CdpClient;
use crate::config::ResolvedConfig;
use crate::engine::{BrowserEngine, BrowserKind, CdpEngine};
use crate::webdriver::{parse_http_response, WebDriverClient, WebKitEngine};
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

const BROWSER_START_TIMEOUT: Duration = Duration::from_secs(20);

pub struct BrowserProcess {
    pub cdp: Option<Arc<CdpClient>>,
    pub bidi: Option<Arc<BidiClient>>,
    pub webdriver: Option<Arc<WebDriverClient>>,
    pub engine: Arc<dyn BrowserEngine>,
    pub ws_url: String,
    /// True when attached to a pre-existing user browser (`--cdp-url` / `--bidi-url`).
    /// Invariant: shutdown MUST disconnect cleanly without closing or killing the user's browser.
    pub attached: bool,
    child: Option<Child>,
    stderr_drain: Option<JoinHandle<()>>,
    _profile_dir: Option<TempDir>,
}

impl BrowserProcess {
    /// Launch a fresh headless browser OR attach non-destructively to an existing browser
    /// when `--relay`, `--cdp-url`, or `--bidi-url` is configured.
    pub async fn launch(cfg: &ResolvedConfig) -> Result<Self> {
        if let Some(ref relay_url) = cfg.relay_url {
            #[cfg(feature = "relay")]
            {
                let relay_dir = cfg
                    .relay_dir
                    .clone()
                    .unwrap_or_else(crate::relay::default_relay_dir);
                return Self::attach_relay(&relay_dir, Some(relay_url.as_str())).await;
            }
            #[cfg(not(feature = "relay"))]
            {
                let _ = relay_url;
                return Err(anyhow!(
                    "papz was compiled without the 'relay' feature (rebuild with --features relay)"
                ));
            }
        }
        if let Some(ref cdp_url) = cfg.cdp_url {
            return Self::attach_cdp(cdp_url).await;
        }
        if let Some(ref bidi_url) = cfg.bidi_url {
            return Self::attach_bidi(bidi_url, cfg.ignore_https_errors).await;
        }
        match cfg.browser {
            BrowserKind::Builtin => Self::launch_builtin(cfg),
            BrowserKind::Chromium => Self::launch_chromium(cfg).await,
            BrowserKind::Firefox => Self::launch_firefox(cfg).await,
            BrowserKind::WebKit => Self::launch_webkit(cfg).await,
            BrowserKind::Servo => Self::launch_servo(cfg).await,
        }
    }

    /// Instantiate the in-process zero-copy Rust browser engine (`--browser builtin`) with zero child processes.
    fn launch_builtin(cfg: &ResolvedConfig) -> Result<Self> {
        #[cfg(feature = "builtin")]
        {
            let wire_cfg = papz_wire::WireClientConfig {
                user_agent: cfg.user_agent.clone().unwrap_or_else(|| {
                    "Mozilla/5.0 (X11; Linux x86_64) papz-builtin/0.2".to_string()
                }),
                max_response_bytes: cfg.builtin.http_max_response_bytes,
                cache_ram_bytes: cfg.builtin.http_cache_ram_mib * 1024 * 1024,
                block_private_networks: cfg.block_private_networks,
                block_ads_and_trackers: cfg.builtin.block_ads_and_trackers,
                enforce_cors: cfg.enforce_cors,
                proxy_url: cfg.proxy.clone(),
            };
            let b_cfg = papz_builtin::BuiltinConfig {
                viewport_width: cfg.viewport.width,
                viewport_height: cfg.viewport.height,
                max_dom_nodes: cfg.builtin.max_dom_nodes,
                js_heap_cap_bytes: cfg.builtin.js_heap_cap_mib * 1024 * 1024,
                js_stack_cap_bytes: cfg.builtin.js_stack_cap_kib * 1024,
                js_timeout: Duration::from_millis(cfg.builtin.js_timeout_ms),
                idle_park_after_secs: cfg.builtin.park_idle_tab_secs,
                filter_hidden_prompt_injection: cfg.filter_hidden_prompt_injection,
                isolate_origins: cfg.isolate_origins,
                storage_snapshot_path: cfg.builtin.storage_snapshot_path.clone(),
                wire: wire_cfg,
            };
            let engine: Arc<dyn BrowserEngine> = Arc::new(crate::engine::BuiltinEngine::new(b_cfg));
            Ok(Self {
                cdp: None,
                bidi: None,
                webdriver: None,
                engine,
                ws_url: "builtin://in-process".to_string(),
                attached: false,
                child: None,
                stderr_drain: None,
                _profile_dir: None,
            })
        }
        #[cfg(not(feature = "builtin"))]
        {
            let _ = cfg;
            Err(anyhow!(
                "papz was compiled without the 'builtin' feature (rebuild with --features builtin)"
            ))
        }
    }

    /// Attach non-destructively to a local authenticated `papz relay` endpoint using
    /// the Bearer token stored in `relay-state.json` (`0600`).
    #[cfg(feature = "relay")]
    pub async fn attach_relay(
        relay_dir: &std::path::Path,
        explicit_url: Option<&str>,
    ) -> Result<Self> {
        let (ws_url, bearer_token) =
            crate::relay::resolve_relay_client_connection(relay_dir, explicit_url)?;
        let cdp = CdpClient::connect_with_bearer(&ws_url, Some(&bearer_token)).await?;
        let engine: Arc<dyn BrowserEngine> = Arc::new(CdpEngine::new(Arc::clone(&cdp)));
        Ok(Self {
            cdp: Some(cdp),
            bidi: None,
            webdriver: None,
            engine,
            ws_url,
            attached: true,
            child: None,
            stderr_drain: None,
            _profile_dir: None,
        })
    }

    /// Attach non-destructively to a running Chromium/Chrome/Edge CDP endpoint
    /// (`http://127.0.0.1:9222` or direct `ws://...`).
    pub async fn attach_cdp(endpoint: &str) -> Result<Self> {
        let ws_url = resolve_cdp_ws_url(endpoint, BROWSER_START_TIMEOUT).await?;
        let cdp = CdpClient::connect(&ws_url).await?;
        let engine: Arc<dyn BrowserEngine> = Arc::new(CdpEngine::new(Arc::clone(&cdp)));
        Ok(Self {
            cdp: Some(cdp),
            bidi: None,
            webdriver: None,
            engine,
            ws_url,
            attached: true,
            child: None,
            stderr_drain: None,
            _profile_dir: None,
        })
    }

    /// Attach non-destructively to a running Firefox W3C WebDriver BiDi endpoint (`ws://127.0.0.1:<port>`).
    pub async fn attach_bidi(ws_base_url: &str, ignore_https_errors: bool) -> Result<Self> {
        let bidi = BidiClient::connect(ws_base_url).await?;
        let session_res = bidi
            .call(
                "session.new",
                json!({
                    "capabilities": {
                        "alwaysMatch": {
                            "acceptInsecureCerts": ignore_https_errors
                        }
                    }
                }),
                BROWSER_START_TIMEOUT,
            )
            .await
            .context("attached Firefox BiDi session.new handshake failed")?;

        let b_name = session_res
            .pointer("/capabilities/browserName")
            .and_then(Value::as_str)
            .unwrap_or("firefox");
        let b_ver = session_res
            .pointer("/capabilities/browserVersion")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let version_str = format!("{b_name}/{b_ver}");

        let _ = bidi
            .call(
                "session.subscribe",
                json!({
                    "events": [
                        "log.entryAdded",
                        "network.beforeRequestSent",
                        "network.responseCompleted",
                        "network.fetchError",
                        "browsingContext.userPromptOpened",
                        "browsingContext.userPromptClosed",
                        "browsingContext.domContentLoaded",
                        "browsingContext.load"
                    ]
                }),
                Duration::from_secs(5),
            )
            .await;

        let engine: Arc<dyn BrowserEngine> =
            Arc::new(FirefoxBidiEngine::new(Arc::clone(&bidi), version_str));
        Ok(Self {
            cdp: None,
            bidi: Some(bidi),
            webdriver: None,
            engine,
            ws_url: ws_base_url.to_string(),
            attached: true,
            child: None,
            stderr_drain: None,
            _profile_dir: None,
        })
    }

    async fn launch_chromium(cfg: &ResolvedConfig) -> Result<Self> {
        let bin = cfg.chromium_path.as_ref().ok_or_else(|| {
            anyhow!(
                "no Chromium binary found; install Chromium / chrome-headless-shell or pass --chromium / PAPZ_CHROMIUM"
            )
        })?;

        let profile_dir = tempfile::Builder::new()
            .prefix("papz-profile-")
            .tempdir()
            .context("failed to create isolated Chromium temp profile")?;
        crate::security::set_private_dir_permissions(profile_dir.path());

        // 1. Build clean, isolated Chromium arguments.
        let mut cmd = Command::new(bin);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            // CREATE_NO_WINDOW prevents flashing an empty console window on Windows.
            cmd.creation_flags(0x0800_0000);
        }

        // `chrome-headless-shell` is natively headless and rejects `--headless=new`.
        let is_headless_shell = bin
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.to_ascii_lowercase())
            .is_some_and(|n| n.contains("headless-shell") || n.contains("headless_shell"));
        if cfg.headless && !is_headless_shell {
            cmd.arg("--headless=new");
        }
        cmd.arg("--remote-debugging-port=0")
            .arg("--remote-debugging-address=127.0.0.1")
            .arg(format!("--user-data-dir={}", profile_dir.path().display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-background-networking")
            .arg("--disable-component-update")
            .arg("--disable-default-apps")
            .arg("--disable-sync")
            .arg("--metrics-recording-only")
            .arg("--mute-audio");

        if cfg.ignore_https_errors {
            cmd.arg("--ignore-certificate-errors");
        }
        if let Some(ref ua) = cfg.user_agent {
            cmd.arg(format!("--user-agent={ua}"));
        }
        for arg in &cfg.launch_args {
            cmd.arg(arg);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn Chromium at {}", bin.display()))?;

        // 2. Read stderr until Chromium advertises `DevTools listening on ws://...`.
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("failed to capture Chromium stderr"))?;
        let mut reader = BufReader::new(stderr).lines();

        let ws_url = tokio::time::timeout(BROWSER_START_TIMEOUT, async {
            let mut recent_stderr = Vec::new();
            while let Some(line) = reader.next_line().await? {
                if let Some(url) = extract_devtools_ws_url(&line) {
                    return Ok::<String, anyhow::Error>(url);
                }
                if recent_stderr.len() < 12 {
                    recent_stderr.push(line);
                }
            }
            Err(anyhow!(
                "Chromium exited before advertising DevTools endpoint: {}",
                recent_stderr.join(" | ")
            ))
        })
        .await
        .map_err(|_| anyhow!("timed out waiting for Chromium DevTools endpoint"))??;

        let stderr_drain =
            tokio::spawn(async move { while let Ok(Some(_)) = reader.next_line().await {} });

        // 3. Connect CDP WebSocket and wrap in `CdpEngine`.
        let cdp = CdpClient::connect(&ws_url).await?;
        let engine: Arc<dyn BrowserEngine> = Arc::new(CdpEngine::new(Arc::clone(&cdp)));

        Ok(Self {
            cdp: Some(cdp),
            bidi: None,
            webdriver: None,
            engine,
            ws_url,
            attached: false,
            child: Some(child),
            stderr_drain: Some(stderr_drain),
            _profile_dir: Some(profile_dir),
        })
    }

    async fn launch_firefox(cfg: &ResolvedConfig) -> Result<Self> {
        let bin = cfg.firefox_path.as_ref().ok_or_else(|| {
            anyhow!("no Firefox binary found; install Firefox or pass --firefox / PAPZ_FIREFOX")
        })?;

        let profile_dir = tempfile::Builder::new()
            .prefix("papz-ff-profile-")
            .tempdir()
            .context("failed to create isolated Firefox temp profile")?;
        crate::security::set_private_dir_permissions(profile_dir.path());

        // 1. Write minimal automation preferences to keep headless Firefox quiet & deterministic.
        let mut prefs = String::from(
            "user_pref(\"browser.shell.checkDefaultBrowser\", false);\n\
             user_pref(\"browser.startup.homepage\", \"about:blank\");\n\
             user_pref(\"browser.startup.page\", 0);\n\
             user_pref(\"browser.sessionstore.resume_from_crash\", false);\n\
             user_pref(\"datareporting.policy.dataSubmissionEnabled\", false);\n\
             user_pref(\"toolkit.telemetry.enabled\", false);\n\
             user_pref(\"app.update.auto\", false);\n\
             user_pref(\"app.update.enabled\", false);\n\
             user_pref(\"media.volume_scale\", \"0.0\");\n\
             user_pref(\"dom.disable_open_during_load\", false);\n",
        );
        if let Some(ref ua) = cfg.user_agent {
            let escaped = serde_json::to_string(ua).unwrap_or_else(|_| "\"\"".to_string());
            prefs.push_str(&format!(
                "user_pref(\"general.useragent.override\", {escaped});\n"
            ));
        }
        if cfg
            .launch_args
            .iter()
            .any(|a| a.starts_with("--host-resolver-rules=") && a.contains("127.0.0.1"))
        {
            // Mirror Chromium's `--host-resolver-rules=MAP <host> 127.0.0.1` for local QA fixtures.
            prefs.push_str("user_pref(\"network.dns.forceResolve\", \"127.0.0.1\");\n");
        }
        std::fs::write(profile_dir.path().join("user.js"), prefs)
            .context("failed to write Firefox user.js preferences")?;

        // 2. Spawn stock Firefox with native W3C WebDriver BiDi enabled.
        let mut cmd = Command::new(bin);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .env("MOZ_CRASHREPORTER_DISABLE", "1")
            .env("MOZ_NO_REMOTE", "1")
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            cmd.creation_flags(0x0800_0000);
        }
        if cfg.headless {
            cmd.arg("--headless");
        }
        cmd.arg("--no-remote")
            .arg("--profile")
            .arg(profile_dir.path())
            .arg("--remote-debugging-port=0");

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn Firefox at {}", bin.display()))?;

        // 3. Read stderr until Firefox advertises `WebDriver BiDi listening on ws://...`.
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("failed to capture Firefox stderr"))?;
        let mut reader = BufReader::new(stderr).lines();

        let ws_url = tokio::time::timeout(BROWSER_START_TIMEOUT, async {
            let mut recent_stderr = Vec::new();
            while let Some(line) = reader.next_line().await? {
                if let Some(url) = extract_bidi_ws_url(&line) {
                    return Ok::<String, anyhow::Error>(url);
                }
                if recent_stderr.len() < 12 {
                    recent_stderr.push(line);
                }
            }
            Err(anyhow!(
                "Firefox exited before advertising WebDriver BiDi endpoint: {}",
                recent_stderr.join(" | ")
            ))
        })
        .await
        .map_err(|_| anyhow!("timed out waiting for Firefox WebDriver BiDi endpoint"))??;

        let stderr_drain =
            tokio::spawn(async move { while let Ok(Some(_)) = reader.next_line().await {} });

        // 4. Connect BiDi WebSocket, start session, and subscribe to core events.
        let bidi = BidiClient::connect(&ws_url).await?;
        let session_res = bidi
            .call(
                "session.new",
                json!({
                    "capabilities": {
                        "alwaysMatch": {
                            "acceptInsecureCerts": cfg.ignore_https_errors
                        }
                    }
                }),
                BROWSER_START_TIMEOUT,
            )
            .await
            .context("Firefox BiDi session.new handshake failed")?;

        let b_name = session_res
            .pointer("/capabilities/browserName")
            .and_then(Value::as_str)
            .unwrap_or("firefox");
        let b_ver = session_res
            .pointer("/capabilities/browserVersion")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let version_str = format!("{b_name}/{b_ver}");

        let _ = bidi
            .call(
                "session.subscribe",
                json!({
                    "events": [
                        "log.entryAdded",
                        "network.beforeRequestSent",
                        "network.responseCompleted",
                        "network.fetchError",
                        "browsingContext.userPromptOpened",
                        "browsingContext.userPromptClosed",
                        "browsingContext.domContentLoaded",
                        "browsingContext.load"
                    ]
                }),
                Duration::from_secs(5),
            )
            .await;

        let engine: Arc<dyn BrowserEngine> =
            Arc::new(FirefoxBidiEngine::new(Arc::clone(&bidi), version_str));

        Ok(Self {
            cdp: None,
            bidi: Some(bidi),
            webdriver: None,
            engine,
            ws_url,
            attached: false,
            child: Some(child),
            stderr_drain: Some(stderr_drain),
            _profile_dir: Some(profile_dir),
        })
    }

    async fn launch_webkit(cfg: &ResolvedConfig) -> Result<Self> {
        let bin = cfg.webkit_path.as_ref().ok_or_else(|| {
            anyhow!(
                "no WebKit WebDriver binary found; install WebKitWebDriver / WPEWebDriver (Linux), use safaridriver (macOS), or pass --webkit / PAPZ_WEBKIT"
            )
        })?;

        let profile_dir = tempfile::Builder::new()
            .prefix("papz-wk-profile-")
            .tempdir()
            .context("failed to create isolated WebKit temp profile")?;
        crate::security::set_private_dir_permissions(profile_dir.path());

        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")
                .context("failed to reserve ephemeral localhost port for WebKit WebDriver")?;
            listener.local_addr()?.port()
        };

        let is_safari = bin
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.to_ascii_lowercase().contains("safaridriver"));

        let mut cmd = Command::new(bin);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            cmd.creation_flags(0x0800_0000);
        }
        if is_safari {
            cmd.arg("-p").arg(port.to_string());
        } else {
            cmd.arg(format!("--port={port}"));
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn WebKit WebDriver at {}", bin.display()))?;

        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("failed to capture WebKit WebDriver stderr"))?;
        let mut reader = BufReader::new(stderr).lines();
        let stderr_drain =
            tokio::spawn(async move { while let Ok(Some(_)) = reader.next_line().await {} });

        let wd = WebDriverClient::new(port);
        wd.wait_until_ready(BROWSER_START_TIMEOUT).await?;

        let caps = json!({
            "alwaysMatch": {
                "acceptInsecureCerts": cfg.ignore_https_errors
            }
        });
        let (_sid, version_str) = wd
            .new_session(caps, BROWSER_START_TIMEOUT)
            .await
            .context("WebKit WebDriver POST /session failed")?;
        let engine: Arc<dyn BrowserEngine> =
            Arc::new(WebKitEngine::new(Arc::clone(&wd), version_str));

        Ok(Self {
            cdp: None,
            bidi: None,
            webdriver: Some(wd),
            engine,
            ws_url: format!("http://127.0.0.1:{port}"),
            attached: false,
            child: Some(child),
            stderr_drain: Some(stderr_drain),
            _profile_dir: Some(profile_dir),
        })
    }

    /// Launch Rust-native Servo (`servoshell --headless --webdriver=<port>`) and connect via
    /// our zero-dependency pure-Tokio W3C WebDriver HTTP/1.1 client.
    async fn launch_servo(cfg: &ResolvedConfig) -> Result<Self> {
        let bin = cfg.servo_path.as_ref().ok_or_else(|| {
            anyhow!(
                "no Servo binary found; download servoshell into ~/.cache/papz/servo-<ver>/servo/servoshell or pass --servo / PAPZ_SERVO"
            )
        })?;

        let profile_dir = tempfile::Builder::new()
            .prefix("papz-servo-profile-")
            .tempdir()
            .context("failed to create isolated Servo temp profile")?;
        crate::security::set_private_dir_permissions(profile_dir.path());

        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0")
                .context("failed to reserve ephemeral localhost port for Servo WebDriver")?;
            listener.local_addr()?.port()
        };

        let mut cmd = Command::new(bin);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Servo locates its sibling `resources/` folder relative to its executable directory.
        if let Some(parent) = bin.parent() {
            cmd.current_dir(parent);
        }
        #[cfg(windows)]
        {
            cmd.creation_flags(0x0800_0000);
        }
        if cfg.headless {
            cmd.arg("--headless");
        }
        cmd.arg(format!("--webdriver={port}"))
            .arg(format!(
                "--window-size={}x{}",
                cfg.viewport.width, cfg.viewport.height
            ))
            .arg(format!("--config-dir={}", profile_dir.path().display()));
        if cfg.ignore_https_errors {
            cmd.arg("--ignore-certificate-errors");
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn Servo at {}", bin.display()))?;

        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("failed to capture Servo stderr"))?;
        let mut reader = BufReader::new(stderr).lines();
        let stderr_drain =
            tokio::spawn(async move { while let Ok(Some(_)) = reader.next_line().await {} });

        let wd = WebDriverClient::new(port);
        wd.wait_until_ready(BROWSER_START_TIMEOUT).await?;

        // Servo handles TLS bypass via `--ignore-certificate-errors` and rejects
        // `acceptInsecureCerts: true` in W3C alwaysMatch capabilities.
        let (_sid, raw_version) = wd
            .new_session(json!({}), BROWSER_START_TIMEOUT)
            .await
            .context("Servo WebDriver POST /session failed")?;
        let version_str = if raw_version.ends_with("/0.0.1") {
            "servo/0.9.0".to_string()
        } else {
            raw_version
        };
        let engine: Arc<dyn BrowserEngine> =
            Arc::new(WebKitEngine::new_servo(Arc::clone(&wd), version_str));

        Ok(Self {
            cdp: None,
            bidi: None,
            webdriver: Some(wd),
            engine,
            ws_url: format!("http://127.0.0.1:{port}"),
            attached: false,
            child: Some(child),
            stderr_drain: Some(stderr_drain),
            _profile_dir: Some(profile_dir),
        })
    }

    pub fn engine(&self) -> Arc<dyn BrowserEngine> {
        Arc::clone(&self.engine)
    }

    pub fn cdp_client(&self) -> Result<Arc<CdpClient>> {
        self.cdp.clone().ok_or_else(|| {
            anyhow!(
                "CDP client unavailable on '{}' engine ({})",
                self.engine.kind(),
                self.engine.protocol_name()
            )
        })
    }

    pub fn bidi_client(&self) -> Option<Arc<BidiClient>> {
        self.bidi.clone()
    }

    pub fn webdriver_client(&self) -> Option<Arc<WebDriverClient>> {
        self.webdriver.clone()
    }

    /// Returns true if the browser process is still alive (always true for external attached targets).
    pub fn is_alive(&mut self) -> bool {
        match self.child {
            Some(ref mut c) => matches!(c.try_wait(), Ok(None)),
            None => true,
        }
    }

    /// Gracefully shut down a spawned browser, OR disconnect non-destructively when attached
    /// to an external user browser (`self.attached == true`).
    pub async fn shutdown(mut self) {
        if self.attached {
            // Non-destructive detach: drop clients without closing or killing the user's browser.
            if let Some(drain) = self.stderr_drain.take() {
                drain.abort();
            }
            return;
        }

        if let Some(ref cdp) = self.cdp {
            let _ = cdp
                .call(None, "Browser.close", json!({}), Duration::from_secs(2))
                .await;
        } else if let Some(ref bidi) = self.bidi {
            let _ = bidi
                .call("session.end", json!({}), Duration::from_secs(2))
                .await;
        } else if let Some(ref wd) = self.webdriver {
            wd.delete_session(Duration::from_secs(2)).await;
        }

        if let Some(mut child) = self.child.take() {
            let exited = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            if !matches!(exited, Ok(Ok(_))) {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
        if let Some(drain) = self.stderr_drain.take() {
            drain.abort();
        }
    }
}

/// Resolve a `--cdp-url` (`ws://...`, `wss://...`, or `http://host:port` via `/json/version`)
/// into a DevTools browser WebSocket URL without adding external HTTP client crates.
pub async fn resolve_cdp_ws_url(endpoint: &str, timeout: Duration) -> Result<String> {
    let trimmed = endpoint.trim();
    if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
        return Ok(trimmed.to_string());
    }
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        anyhow!("unsupported --cdp-url '{trimmed}' (expected ws://, wss://, or http://host:port)")
    })?;
    let host_port = rest.split('/').next().unwrap_or("").trim();
    if host_port.is_empty() {
        return Err(anyhow!("invalid --cdp-url '{trimmed}': missing host:port"));
    }

    let req = format!(
        "GET /json/version HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    let body = tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(host_port)
            .await
            .with_context(|| format!("failed to connect to CDP HTTP endpoint {host_port}"))?;
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        // Read incrementally until Content-Length is satisfied or EOF; Chromium's DevTools
        // HTTP server often keeps the TCP socket open after sending Content-Length.
        let mut raw = Vec::with_capacity(2048);
        let mut buf = [0u8; 2048];
        let mut expected_total: Option<usize> = None;
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if expected_total.is_none() {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header_end = pos + 4;
                    let headers = String::from_utf8_lossy(&raw[..pos]);
                    for line in headers.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                if let Ok(len) = v.trim().parse::<usize>() {
                                    expected_total = Some(header_end + len);
                                }
                            }
                        }
                    }
                }
            }
            if let Some(total) = expected_total {
                if raw.len() >= total {
                    break;
                }
            }
        }
        let (status, body) = parse_http_response(&raw)?;
        if !(200..300).contains(&status) {
            return Err(anyhow!("GET {trimmed}/json/version returned HTTP {status}"));
        }
        Ok::<Vec<u8>, anyhow::Error>(body)
    })
    .await
    .map_err(|_| anyhow!("timed out fetching {trimmed}/json/version"))??;

    let parsed: Value = serde_json::from_slice(&body)
        .with_context(|| format!("invalid JSON from {trimmed}/json/version"))?;
    parsed
        .get("webSocketDebuggerUrl")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow!("{trimmed}/json/version missing webSocketDebuggerUrl"))
}

pub fn extract_devtools_ws_url(line: &str) -> Option<String> {
    const MARKER: &str = "DevTools listening on ";
    let idx = line.find(MARKER)?;
    let url = line[idx + MARKER.len()..].trim();
    if url.starts_with("ws://") || url.starts_with("wss://") {
        Some(url.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_devtools_url_from_chromium_stderr() {
        let line = "DevTools listening on ws://127.0.0.1:41235/devtools/browser/abc-123";
        assert_eq!(
            extract_devtools_ws_url(line).as_deref(),
            Some("ws://127.0.0.1:41235/devtools/browser/abc-123")
        );
        assert!(extract_devtools_ws_url("[INFO] unrelated stderr line").is_none());
    }
}
