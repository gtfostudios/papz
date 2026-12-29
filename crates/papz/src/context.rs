//! Browser context, multi-tab CDP session manager, and bounded event buffers.
//! Contract: lazy-launches Chromium on first use and auto-closes after `config.idle_timeout`.

use crate::bidi::BidiEvent;
use crate::browser::BrowserProcess;
use crate::cdp::{CdpClient, CdpEvent};
use crate::config::ResolvedConfig;
use crate::engine::BrowserEngine;
use anyhow::{anyhow, Result};
use base64::Engine as _;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

const MAX_CONSOLE_ENTRIES: usize = 500;
const MAX_NETWORK_ENTRIES: usize = 500;

#[derive(Debug, Clone)]
pub struct ConsoleEntry {
    pub level: String,
    pub text: String,
    pub url: Option<String>,
    pub line: Option<u64>,
    pub nav_generation: u64,
}

#[derive(Debug, Clone)]
pub struct NetworkEntry {
    pub index: usize,
    pub request_id: String,
    pub method: String,
    pub url: String,
    pub resource_type: String,
    pub status: Option<u64>,
    pub status_text: Option<String>,
    pub failed_error: Option<String>,
    pub mime_type: Option<String>,
    pub request_headers: Vec<(String, String)>,
    pub post_data: Option<String>,
    pub response_headers: Vec<(String, String)>,
    pub nav_generation: u64,
}

#[derive(Debug, Clone)]
pub struct PendingDialog {
    pub dialog_type: String,
    pub message: String,
    pub default_prompt: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PendingFileChooser {
    pub backend_node_id: i64,
    pub mode: String,
}

#[derive(Debug, Clone, Default)]
pub struct MediaEmulationState {
    pub media: Option<String>,
    pub color_scheme: Option<String>,
    pub reduced_motion: Option<String>,
    pub forced_colors: Option<String>,
    pub contrast: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RouteRule {
    pub pattern: String,
    pub matcher: Regex,
    pub resource_type: Option<String>,
    pub abort: Option<String>,
    pub status: Option<u16>,
    pub body: Option<String>,
    pub body_file: Option<PathBuf>,
    pub content_type: Option<String>,
    pub add_headers: Vec<(String, String)>,
    pub remove_headers: Vec<String>,
    pub allow_origin: Option<String>,
    pub hits: usize,
}

#[derive(Debug, Clone)]
pub struct ActiveTrace {
    pub started_at: Instant,
    pub output_path: PathBuf,
    pub start_network_index: usize,
}

pub struct ActiveVideo {
    pub session_id: String,
    pub output_path: PathBuf,
    pub started_at: Instant,
    pub frames: Arc<AtomicUsize>,
    pub stop_tx: Option<tokio::sync::oneshot::Sender<Option<Vec<u8>>>>,
    pub task: JoinHandle<Result<()>>,
}

#[derive(Debug, Clone)]
pub struct TabHeader {
    pub index: usize,
    pub url: String,
    pub title: String,
    pub current: bool,
}

#[derive(Debug)]
pub struct TabState {
    pub target_id: String,
    pub session_id: String,
    pub url: String,
    pub title: String,
    pub nav_generation: u64,
    pub next_request_index: usize,
    pub console: VecDeque<ConsoleEntry>,
    pub network: VecDeque<NetworkEntry>,
    pub pending_dialog: Option<PendingDialog>,
    pub pending_file_chooser: Option<PendingFileChooser>,
    pub media_emulation: MediaEmulationState,
    pub mouse_pos: (f64, f64),
    pub last_snapshot_yaml: Option<String>,
    pub child_sessions: Vec<(String, String)>,
    pub crashed: bool,
}

impl TabState {
    fn new(target_id: String, session_id: String) -> Self {
        Self {
            target_id,
            session_id,
            url: "about:blank".to_string(),
            title: String::new(),
            nav_generation: 0,
            next_request_index: 1,
            console: VecDeque::with_capacity(64),
            network: VecDeque::with_capacity(64),
            pending_dialog: None,
            pending_file_chooser: None,
            media_emulation: MediaEmulationState::default(),
            mouse_pos: (0.0, 0.0),
            last_snapshot_yaml: None,
            child_sessions: Vec::new(),
            crashed: false,
        }
    }

    pub fn push_console(&mut self, entry: ConsoleEntry) {
        if self.console.len() >= MAX_CONSOLE_ENTRIES {
            self.console.pop_front();
        }
        self.console.push_back(entry);
    }

    pub fn push_network(&mut self, entry: NetworkEntry) {
        if self.network.len() >= MAX_NETWORK_ENTRIES {
            self.network.pop_front();
        }
        self.network.push_back(entry);
    }
}

/// Shared tab collection updated concurrently by the CDP event pump and tool handlers.
#[derive(Debug, Default)]
pub struct SharedTabs {
    pub tabs: Vec<TabState>,
    pub current_index: usize,
}

impl SharedTabs {
    pub fn current(&self) -> Option<&TabState> {
        self.tabs.get(self.current_index)
    }

    pub fn current_mut(&mut self) -> Option<&mut TabState> {
        self.tabs.get_mut(self.current_index)
    }

    pub fn by_session_mut(&mut self, session_id: &str) -> Option<&mut TabState> {
        self.tabs.iter_mut().find(|t| t.session_id == session_id)
    }

    pub fn headers(&self) -> Vec<TabHeader> {
        self.tabs
            .iter()
            .enumerate()
            .map(|(i, t)| TabHeader {
                index: i,
                url: t.url.clone(),
                title: t.title.clone(),
                current: i == self.current_index,
            })
            .collect()
    }
}

pub struct BrowserContextManager {
    pub config: ResolvedConfig,
    browser: Option<BrowserProcess>,
    browser_context_id: Option<String>,
    isolated_contexts: std::collections::HashMap<String, String>,
    pub shared_tabs: Arc<Mutex<SharedTabs>>,
    pub routes: Arc<Mutex<Vec<RouteRule>>>,
    pub offline: bool,
    pub active_trace: Option<ActiveTrace>,
    pub active_video: Option<ActiveVideo>,
    pub recording_active: bool,
    pub recording_format: String,
    pub script_state: Arc<Mutex<Value>>,
    event_pump: Option<JoinHandle<()>>,
    last_activity: Option<Instant>,
}

struct DetachedBrowser {
    pump: Option<JoinHandle<()>>,
    proc: BrowserProcess,
    tabs: Arc<Mutex<SharedTabs>>,
}

impl BrowserContextManager {
    pub fn new(config: ResolvedConfig) -> Self {
        Self {
            config,
            browser: None,
            browser_context_id: None,
            isolated_contexts: std::collections::HashMap::new(),
            shared_tabs: Arc::new(Mutex::new(SharedTabs::default())),
            routes: Arc::new(Mutex::new(Vec::new())),
            offline: false,
            active_trace: None,
            active_video: None,
            recording_active: false,
            recording_format: "typescript".to_string(),
            script_state: Arc::new(Mutex::new(json!({}))),
            event_pump: None,
            last_activity: None,
        }
    }

    pub fn touch(&mut self) {
        self.last_activity = Some(Instant::now());
    }

    pub fn is_browser_running(&self) -> bool {
        self.browser.is_some()
    }

    /// Ensure the configured browser engine (Chromium CDP or Firefox BiDi) is running,
    /// an isolated context exists, and at least one tab is attached.
    pub async fn ensure_ready_engine(&mut self) -> Result<Arc<dyn BrowserEngine>> {
        self.touch();

        if let Some(ref mut b) = self.browser {
            if b.is_alive() {
                return Ok(b.engine());
            }
            // Browser process died unexpectedly — tear down stale state and relaunch cleanly.
            self.close_browser().await;
        }

        // 1. Launch browser (Chromium CDP or Firefox BiDi).
        let proc = BrowserProcess::launch(&self.config).await?;
        let engine = proc.engine();
        let timeout = self.config.action_timeout;

        let (ctx_id, pump) = if let Some(cdp) = proc.cdp.clone() {
            // 2a. Chromium CDP path: isolated incognito context + CDP event pump.
            let ctx_id = if self.config.isolated {
                let res = cdp
                    .call(None, "Target.createBrowserContext", json!({}), timeout)
                    .await?;
                res.get("browserContextId")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            } else {
                None
            };

            let pump_tabs = Arc::clone(&self.shared_tabs);
            let pump_routes = Arc::clone(&self.routes);
            let pump_cdp = Arc::clone(&cdp);
            let mut rx = cdp.subscribe();
            let pump = tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(ev) => {
                            if ev.method == "Fetch.requestPaused" {
                                let cdp_c = Arc::clone(&pump_cdp);
                                let routes_c = Arc::clone(&pump_routes);
                                tokio::spawn(async move {
                                    handle_fetch_paused(cdp_c, routes_c, ev).await;
                                });
                            } else {
                                apply_cdp_event(&pump_tabs, ev).await;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            (ctx_id, Some(pump))
        } else if let Some(bidi) = proc.bidi.clone() {
            // 2b. Firefox W3C WebDriver BiDi path: isolated userContext + BiDi event pump.
            let ctx_id = if self.config.isolated {
                bidi.call("browser.createUserContext", json!({}), timeout)
                    .await
                    .ok()
                    .and_then(|res| {
                        res.get("userContext")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
            } else {
                None
            };

            let pump_tabs = Arc::clone(&self.shared_tabs);
            let mut rx = bidi.subscribe();
            let pump = tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(ev) => apply_bidi_event(&pump_tabs, ev).await,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            (ctx_id, Some(pump))
        } else if proc.webdriver.is_some()
            || proc.engine.kind() == crate::engine::BrowserKind::Builtin
        {
            // 2c. Stateless / in-process engine path (`WebKit`/`Servo` WebDriver or `Builtin` zero-copy Rust).
            (None, None)
        } else {
            return Err(anyhow!("launched browser has no supported transport"));
        };

        self.browser = Some(proc);
        self.browser_context_id = ctx_id;
        self.event_pump = pump;

        // 4. When connected to `papz relay`, adopt any pre-shared user tabs immediately
        //    so agents can inspect already-logged-in tabs; otherwise open `about:blank`.
        if self.config.relay_url.is_some() {
            if !self.adopt_relay_shared_tabs().await? {
                self.create_tab("about:blank").await?;
            }
        } else {
            self.create_tab("about:blank").await?;
        }

        // 5. Hydrate startup `storage_state` (`--storage-state` / `papz.toml`) across any BrowserEngine.
        if let Some(ref state_path) = self.config.storage_state {
            let sid_opt = {
                let st = self.shared_tabs.lock().await;
                st.tabs.get(st.current_index).map(|t| t.session_id.clone())
            };
            if let Some(sid) = sid_opt {
                let path_str = state_path.to_string_lossy().to_string();
                crate::tools::storage::apply_storage_state_file(
                    engine.as_ref(),
                    &sid,
                    &self.config,
                    &path_str,
                )
                .await?;
            }
        }

        Ok(engine)
    }

    /// Discover tabs already shared by the user via the browser extension on `papz relay`.
    /// Returns `true` if one or more shared tabs were adopted.
    async fn adopt_relay_shared_tabs(&mut self) -> Result<bool> {
        let Some(cdp) = self.browser.as_ref().and_then(|b| b.cdp.clone()) else {
            return Ok(false);
        };
        let timeout = self.config.action_timeout;
        let targets = cdp
            .call(None, "Target.getTargets", json!({}), timeout)
            .await?;
        let Some(infos) = targets.get("targetInfos").and_then(Value::as_array) else {
            return Ok(false);
        };

        let mut adopted = 0usize;
        for info in infos {
            if info.get("type").and_then(Value::as_str) != Some("page") {
                continue;
            }
            let Some(target_id) = info.get("targetId").and_then(Value::as_str) else {
                continue;
            };
            let attached = cdp
                .call(
                    None,
                    "Target.attachToTarget",
                    json!({ "targetId": target_id, "flatten": true }),
                    timeout,
                )
                .await?;
            let Some(session_id) = attached.get("sessionId").and_then(Value::as_str) else {
                continue;
            };
            let mut tab = TabState::new(target_id.to_string(), session_id.to_string());
            if let Some(url) = info.get("url").and_then(Value::as_str) {
                if !url.is_empty() {
                    tab.url = url.to_string();
                }
            }
            if let Some(title) = info.get("title").and_then(Value::as_str) {
                tab.title = title.to_string();
            }
            {
                let mut st = self.shared_tabs.lock().await;
                st.tabs.push(tab);
                if adopted == 0 {
                    st.current_index = 0;
                }
            }
            for method in [
                "Page.enable",
                "Runtime.enable",
                "Network.enable",
                "Log.enable",
            ] {
                let _ = cdp.call(Some(session_id), method, json!({}), timeout).await;
            }
            adopted += 1;
        }
        Ok(adopted > 0)
    }

    /// Ensure Chromium CDP is running (errors clearly if another engine is active).
    pub async fn ensure_ready(&mut self) -> Result<Arc<CdpClient>> {
        let engine = self.ensure_ready_engine().await?;
        engine.as_cdp().cloned().ok_or_else(|| {
            anyhow!(
                "This operation requires Chromium CDP (active engine: '{}')",
                engine.kind()
            )
        })
    }

    /// Create a new tab inside our default or named isolated browser context,
    /// attach a flat CDP session, and enable core domains.
    pub async fn create_tab(&mut self, initial_url: &str) -> Result<String> {
        self.create_tab_in_context(initial_url, None).await
    }

    pub async fn create_tab_in_context(
        &mut self,
        initial_url: &str,
        isolated_name: Option<&str>,
    ) -> Result<String> {
        let (cdp_opt, bidi_opt, wd_opt, engine_arc) = self
            .browser
            .as_ref()
            .map(|b| {
                (
                    b.cdp.clone(),
                    b.bidi.clone(),
                    b.webdriver.clone(),
                    b.engine(),
                )
            })
            .ok_or_else(|| anyhow!("browser is not running"))?;
        let timeout = self.config.action_timeout;

        if let Some(fut) = engine_arc.create_engine_tab(
            self.config.viewport.width,
            self.config.viewport.height,
            timeout,
        ) {
            let handle = fut.await?;
            {
                let mut st = self.shared_tabs.lock().await;
                st.tabs.push(TabState::new(handle.clone(), handle.clone()));
                st.current_index = st.tabs.len().saturating_sub(1);
            }
            if !initial_url.is_empty() && initial_url != "about:blank" {
                let _ = engine_arc
                    .navigate(&handle, initial_url, self.config.navigation_timeout)
                    .await;
                let _ = self.sync_active_tab_metadata().await;
            }
            return Ok(handle);
        }

        if let Some(wd) = wd_opt {
            // WebKit W3C WebDriver tab creation (reuses initial window handle for tab #0).
            let existing_tabs = self.shared_tabs.lock().await.tabs.len();
            let handle = if existing_tabs == 0 {
                wd.current_window_handle(timeout).await?
            } else {
                let h = wd.create_window(timeout).await?;
                let _ = wd.switch_to_window(&h, timeout).await;
                h
            };

            {
                let mut st = self.shared_tabs.lock().await;
                st.tabs.push(TabState::new(handle.clone(), handle.clone()));
                st.current_index = st.tabs.len().saturating_sub(1);
            }

            let vp = self.config.viewport;
            let _ = engine_arc
                .set_viewport(&handle, vp.width, vp.height, timeout)
                .await;
            if !initial_url.is_empty() && initial_url != "about:blank" {
                let _ = engine_arc
                    .navigate(&handle, initial_url, self.config.navigation_timeout)
                    .await;
            }
            return Ok(handle);
        }

        if let Some(bidi) = bidi_opt {
            // Firefox WebDriver BiDi tab creation.
            let target_ctx_id = match isolated_name.filter(|n| !n.is_empty() && *n != "default") {
                Some(name) => {
                    if let Some(existing) = self.isolated_contexts.get(name) {
                        Some(existing.clone())
                    } else {
                        let res = bidi
                            .call("browser.createUserContext", json!({}), timeout)
                            .await?;
                        let id = res
                            .get("userContext")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned);
                        if let Some(ref created_id) = id {
                            self.isolated_contexts
                                .insert(name.to_string(), created_id.clone());
                        }
                        id
                    }
                }
                None => self.browser_context_id.clone(),
            };

            let mut params = json!({ "type": "tab" });
            if let (Some(ref uc), Some(obj)) = (target_ctx_id, params.as_object_mut()) {
                obj.insert("userContext".to_string(), Value::String(uc.clone()));
            }
            let created = bidi.call("browsingContext.create", params, timeout).await?;
            let ctx_handle = created
                .get("context")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("browsingContext.create returned no context id"))?
                .to_string();

            {
                let mut st = self.shared_tabs.lock().await;
                st.tabs
                    .push(TabState::new(ctx_handle.clone(), ctx_handle.clone()));
                st.current_index = st.tabs.len().saturating_sub(1);
            }

            let vp = self.config.viewport;
            let _ = bidi
                .call(
                    "browsingContext.setViewport",
                    json!({
                        "context": ctx_handle,
                        "viewport": { "width": vp.width, "height": vp.height },
                        "devicePixelRatio": 1.0
                    }),
                    timeout,
                )
                .await;

            if !initial_url.is_empty() && initial_url != "about:blank" {
                let _ = bidi
                    .call(
                        "browsingContext.navigate",
                        json!({
                            "context": ctx_handle,
                            "url": initial_url,
                            "wait": "complete"
                        }),
                        self.config.navigation_timeout,
                    )
                    .await;
            }
            return Ok(ctx_handle);
        }

        let cdp = cdp_opt.ok_or_else(|| anyhow!("Chromium CDP client not available"))?;

        let target_ctx_id = match isolated_name.filter(|n| !n.is_empty() && *n != "default") {
            Some(name) => {
                if let Some(existing) = self.isolated_contexts.get(name) {
                    Some(existing.clone())
                } else {
                    let res = cdp
                        .call(None, "Target.createBrowserContext", json!({}), timeout)
                        .await?;
                    let id = res
                        .get("browserContextId")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    if let Some(ref created_id) = id {
                        self.isolated_contexts
                            .insert(name.to_string(), created_id.clone());
                    }
                    id
                }
            }
            None => self.browser_context_id.clone(),
        };

        let mut create_params = json!({ "url": initial_url });
        if let Some(ref ctx_id) = target_ctx_id {
            if let Some(obj) = create_params.as_object_mut() {
                obj.insert(
                    "browserContextId".to_string(),
                    Value::String(ctx_id.clone()),
                );
            }
        }

        let created = cdp
            .call(None, "Target.createTarget", create_params, timeout)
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
        let session_id = attached
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Target.attachToTarget returned no sessionId"))?
            .to_string();

        // Register tab before enabling domains so early events are captured.
        {
            let mut st = self.shared_tabs.lock().await;
            st.tabs.push(TabState::new(target_id, session_id.clone()));
            st.current_index = st.tabs.len().saturating_sub(1);
        }

        // Enable core CDP domains + file chooser interception + viewport + cert override.
        let sid = Some(session_id.as_str());
        for domain in [
            "Page.enable",
            "Runtime.enable",
            "Network.enable",
            "DOM.enable",
            "Log.enable",
            "Inspector.enable",
        ] {
            let _ = cdp.call(sid, domain, json!({}), timeout).await;
        }
        // Auto-attach flat CDP sessions to cross-origin iframes (OOPIFs) for snapshot & eval visibility.
        let _ = cdp
            .call(
                sid,
                "Target.setAutoAttach",
                json!({
                    "autoAttach": true,
                    "waitForDebuggerOnStart": false,
                    "flatten": true
                }),
                timeout,
            )
            .await;
        let _ = cdp
            .call(
                sid,
                "Page.setInterceptFileChooserDialog",
                json!({ "enabled": true }),
                timeout,
            )
            .await;
        if self.config.ignore_https_errors {
            let _ = cdp
                .call(
                    sid,
                    "Security.setIgnoreCertificateErrors",
                    json!({ "ignore": true }),
                    timeout,
                )
                .await;
        }
        let vp = self.config.viewport;
        let _ = cdp
            .call(
                sid,
                "Emulation.setDeviceMetricsOverride",
                json!({
                    "width": vp.width,
                    "height": vp.height,
                    "deviceScaleFactor": 1,
                    "mobile": false
                }),
                timeout,
            )
            .await;

        if self.offline {
            let _ = cdp
                .call(
                    sid,
                    "Network.emulateNetworkConditions",
                    json!({
                        "offline": true,
                        "latency": 0,
                        "downloadThroughput": -1,
                        "uploadThroughput": -1
                    }),
                    timeout,
                )
                .await;
        }
        if !self.routes.lock().await.is_empty() {
            let _ = cdp
                .call(
                    sid,
                    "Fetch.enable",
                    json!({ "patterns": [{ "urlPattern": "*" }] }),
                    timeout,
                )
                .await;
        }
        Ok(session_id)
    }

    /// Enable or disable CDP `Fetch` interception on every open tab based on whether routes exist.
    pub async fn sync_fetch_interception_shared(mgr: &Arc<Mutex<Self>>) {
        let (cdp, routes_arc, tabs_arc, timeout) = {
            let this = mgr.lock().await;
            let Some(ref proc) = this.browser else {
                return;
            };
            let Some(cdp) = proc.cdp.clone() else {
                return;
            };
            (
                cdp,
                Arc::clone(&this.routes),
                Arc::clone(&this.shared_tabs),
                this.config.action_timeout,
            )
        };
        let has_routes = { !routes_arc.lock().await.is_empty() };
        let sids: Vec<String> = {
            tabs_arc
                .lock()
                .await
                .tabs
                .iter()
                .map(|t| t.session_id.clone())
                .collect()
        };

        for sid in sids {
            if has_routes {
                let _ = cdp
                    .call(
                        Some(&sid),
                        "Fetch.enable",
                        json!({ "patterns": [{ "urlPattern": "*" }] }),
                        timeout,
                    )
                    .await;
            } else {
                let _ = cdp
                    .call(Some(&sid), "Fetch.disable", json!({}), timeout)
                    .await;
            }
        }
    }

    /// Apply online/offline network emulation to all open tabs and remember for future tabs.
    pub async fn set_offline_shared(mgr: &Arc<Mutex<Self>>, offline: bool) -> Result<()> {
        {
            let mut this = mgr.lock().await;
            this.offline = offline;
        }
        let engine = Self::ensure_ready_engine_shared(mgr).await?;
        let (tabs_arc, timeout) = {
            let this = mgr.lock().await;
            (Arc::clone(&this.shared_tabs), this.config.action_timeout)
        };
        let sids: Vec<String> = {
            tabs_arc
                .lock()
                .await
                .tabs
                .iter()
                .map(|t| t.session_id.clone())
                .collect()
        };
        for sid in sids {
            engine.set_offline(&sid, offline, timeout).await?;
        }
        Ok(())
    }

    /// Select tab by 0-based index and activate it in the active browser engine.
    pub async fn select_tab(&mut self, index: usize) -> Result<()> {
        let _engine = self.ensure_ready_engine().await?;
        let target_id = {
            let mut st = self.shared_tabs.lock().await;
            if index >= st.tabs.len() {
                return Err(anyhow!(
                    "Tab index {index} out of range ({} open tab(s))",
                    st.tabs.len()
                ));
            }
            st.current_index = index;
            st.tabs[index].target_id.clone()
        };
        if let Some(ref proc) = self.browser {
            if let Some(ref cdp) = proc.cdp {
                let _ = cdp
                    .call(
                        None,
                        "Target.activateTarget",
                        json!({ "targetId": target_id }),
                        self.config.action_timeout,
                    )
                    .await;
            } else if let Some(ref bidi) = proc.bidi {
                let _ = bidi
                    .call(
                        "browsingContext.activate",
                        json!({ "context": target_id }),
                        self.config.action_timeout,
                    )
                    .await;
            } else if let Some(ref wd) = proc.webdriver {
                let _ = wd
                    .switch_to_window(&target_id, self.config.action_timeout)
                    .await;
            }
        }
        Ok(())
    }

    /// Close a tab by 0-based index (or current tab if `None`).
    pub async fn close_tab(&mut self, index: Option<usize>) -> Result<()> {
        let Some(ref proc) = self.browser else {
            return Ok(());
        };
        let cdp_opt = proc.cdp.clone();
        let bidi_opt = proc.bidi.clone();
        let wd_opt = proc.webdriver.clone();
        let engine_arc = proc.engine();
        let removed_target = {
            let mut st = self.shared_tabs.lock().await;
            if st.tabs.is_empty() {
                return Ok(());
            }
            let idx = index.unwrap_or(st.current_index);
            if idx >= st.tabs.len() {
                return Err(anyhow!(
                    "Tab index {idx} out of range ({} open tab(s))",
                    st.tabs.len()
                ));
            }
            let removed = st.tabs.remove(idx);
            if st.tabs.is_empty() {
                st.current_index = 0;
            } else if st.current_index >= st.tabs.len() {
                st.current_index = st.tabs.len() - 1;
            }
            Some(removed.target_id)
        };
        if let Some(tid) = removed_target {
            if let Some(fut) = engine_arc.close_engine_tab(&tid, self.config.action_timeout) {
                let _ = fut.await;
            } else if let Some(cdp) = cdp_opt {
                let _ = cdp
                    .call(
                        None,
                        "Target.closeTarget",
                        json!({ "targetId": tid }),
                        self.config.action_timeout,
                    )
                    .await;
            } else if let Some(bidi) = bidi_opt {
                let _ = bidi
                    .call(
                        "browsingContext.close",
                        json!({ "context": tid }),
                        self.config.action_timeout,
                    )
                    .await;
            } else if let Some(wd) = wd_opt {
                let _ = wd.close_window(&tid, self.config.action_timeout).await;
            }
        }
        Ok(())
    }

    /// Return the active tab's protocol-agnostic `BrowserEngine` + tab handle.
    pub async fn active_engine(&mut self) -> Result<(Arc<dyn BrowserEngine>, String)> {
        let engine = self.ensure_ready_engine().await?;
        let current_state = {
            let st = self.shared_tabs.lock().await;
            st.current().map(|t| (t.session_id.clone(), t.crashed))
        };
        let sid = match current_state {
            Some((s, false)) => s,
            Some((_, true)) => {
                let _ = self.close_tab(None).await;
                self.create_tab("about:blank").await?
            }
            None => self.create_tab("about:blank").await?,
        };
        Ok((engine, sid))
    }

    /// Return the active tab's CDP `session_id` (launching browser lazily or healing a crashed tab).
    pub async fn active_session(&mut self) -> Result<(Arc<CdpClient>, String)> {
        let (engine, sid) = self.active_engine().await?;
        let cdp = engine.as_cdp().cloned().ok_or_else(|| {
            anyhow!(
                "This tool requires Chromium CDP (active engine: '{}')",
                engine.kind()
            )
        })?;
        Ok((cdp, sid))
    }

    /// Ensures the browser engine is running while dropping the `mgr` lock before every `.await`.
    pub async fn ensure_ready_engine_shared(
        mgr: &Arc<Mutex<Self>>,
    ) -> Result<Arc<dyn BrowserEngine>> {
        let (stale, cfg, shared_tabs, routes) = {
            let mut this = mgr.lock().await;
            this.touch();
            if let Some(ref mut b) = this.browser {
                if b.is_alive() {
                    return Ok(b.engine());
                }
            }
            (
                this.detach_browser_state(),
                this.config.clone(),
                Arc::clone(&this.shared_tabs),
                Arc::clone(&this.routes),
            )
        };
        if let Some(detached) = stale {
            Self::finish_shutdown(detached).await;
        }

        let proc = BrowserProcess::launch(&cfg).await?;
        let engine = proc.engine();
        let timeout = cfg.action_timeout;

        let (ctx_id, pump) = if let Some(cdp) = proc.cdp.clone() {
            let ctx_id = if cfg.isolated {
                let res = cdp
                    .call(None, "Target.createBrowserContext", json!({}), timeout)
                    .await?;
                res.get("browserContextId")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            } else {
                None
            };
            let pump_tabs = Arc::clone(&shared_tabs);
            let pump_routes = Arc::clone(&routes);
            let pump_cdp = Arc::clone(&cdp);
            let mut rx = cdp.subscribe();
            let pump = tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(ev) => {
                            if ev.method == "Fetch.requestPaused" {
                                let cdp_c = Arc::clone(&pump_cdp);
                                let routes_c = Arc::clone(&pump_routes);
                                tokio::spawn(async move {
                                    handle_fetch_paused(cdp_c, routes_c, ev).await;
                                });
                            } else {
                                apply_cdp_event(&pump_tabs, ev).await;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            (ctx_id, Some(pump))
        } else if let Some(bidi) = proc.bidi.clone() {
            let ctx_id = if cfg.isolated {
                bidi.call("browser.createUserContext", json!({}), timeout)
                    .await
                    .ok()
                    .and_then(|res| {
                        res.get("userContext")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
            } else {
                None
            };
            let pump_tabs = Arc::clone(&shared_tabs);
            let mut rx = bidi.subscribe();
            let pump = tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(ev) => apply_bidi_event(&pump_tabs, ev).await,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            (ctx_id, Some(pump))
        } else if proc.webdriver.is_some()
            || proc.engine.kind() == crate::engine::BrowserKind::Builtin
        {
            (None, None)
        } else {
            return Err(anyhow!("launched browser has no supported transport"));
        };

        let cdp_for_relay = proc.cdp.clone();
        {
            let mut this = mgr.lock().await;
            if let Some(ref mut existing) = this.browser {
                if existing.is_alive() {
                    if let Some(p) = pump {
                        p.abort();
                    }
                    return Ok(existing.engine());
                }
            }
            this.browser = Some(proc);
            this.browser_context_id = ctx_id;
            this.event_pump = pump;
        }

        let mut adopted_any = false;
        if cfg.relay_url.is_some() {
            if let Some(cdp) = cdp_for_relay {
                adopted_any = Self::adopt_relay_tabs_unlocked(&cdp, &shared_tabs, timeout).await?;
            }
        }
        if !adopted_any {
            Self::create_tab_in_context_shared(mgr, "about:blank", None).await?;
        }

        if let Some(ref state_path) = cfg.storage_state {
            let sid_opt = {
                let st = shared_tabs.lock().await;
                st.tabs.get(st.current_index).map(|t| t.session_id.clone())
            };
            if let Some(sid) = sid_opt {
                let path_str = state_path.to_string_lossy().to_string();
                crate::tools::storage::apply_storage_state_file(
                    engine.as_ref(),
                    &sid,
                    &cfg,
                    &path_str,
                )
                .await?;
            }
        }
        Ok(engine)
    }

    async fn adopt_relay_tabs_unlocked(
        cdp: &Arc<CdpClient>,
        shared_tabs: &Arc<Mutex<SharedTabs>>,
        timeout: Duration,
    ) -> Result<bool> {
        let targets = cdp
            .call(None, "Target.getTargets", json!({}), timeout)
            .await?;
        let Some(infos) = targets.get("targetInfos").and_then(Value::as_array) else {
            return Ok(false);
        };
        let mut adopted = 0usize;
        for info in infos {
            if info.get("type").and_then(Value::as_str) != Some("page") {
                continue;
            }
            let Some(target_id) = info.get("targetId").and_then(Value::as_str) else {
                continue;
            };
            let attached = cdp
                .call(
                    None,
                    "Target.attachToTarget",
                    json!({ "targetId": target_id, "flatten": true }),
                    timeout,
                )
                .await?;
            let Some(session_id) = attached.get("sessionId").and_then(Value::as_str) else {
                continue;
            };
            let mut tab = TabState::new(target_id.to_string(), session_id.to_string());
            if let Some(url) = info.get("url").and_then(Value::as_str) {
                if !url.is_empty() {
                    tab.url = url.to_string();
                }
            }
            if let Some(title) = info.get("title").and_then(Value::as_str) {
                tab.title = title.to_string();
            }
            {
                let mut st = shared_tabs.lock().await;
                st.tabs.push(tab);
                if adopted == 0 {
                    st.current_index = 0;
                }
            }
            for method in [
                "Page.enable",
                "Runtime.enable",
                "Network.enable",
                "Log.enable",
            ] {
                let _ = cdp.call(Some(session_id), method, json!({}), timeout).await;
            }
            adopted += 1;
        }
        Ok(adopted > 0)
    }

    pub async fn ensure_ready_shared(mgr: &Arc<Mutex<Self>>) -> Result<Arc<CdpClient>> {
        let engine = Self::ensure_ready_engine_shared(mgr).await?;
        engine.as_cdp().cloned().ok_or_else(|| {
            anyhow!(
                "This operation requires Chromium CDP (active engine: '{}')",
                engine.kind()
            )
        })
    }

    pub async fn create_tab_in_context_shared(
        mgr: &Arc<Mutex<Self>>,
        initial_url: &str,
        isolated_name: Option<&str>,
    ) -> Result<String> {
        let (
            cdp_opt,
            bidi_opt,
            wd_opt,
            engine_arc,
            cfg,
            shared_tabs,
            routes_arc,
            offline,
            existing_iso,
            default_ctx,
        ) = {
            let this = mgr.lock().await;
            let b = this
                .browser
                .as_ref()
                .ok_or_else(|| anyhow!("browser is not running"))?;
            let iso_key = isolated_name.filter(|n| !n.is_empty() && *n != "default");
            let existing = iso_key.and_then(|k| this.isolated_contexts.get(k).cloned());
            (
                b.cdp.clone(),
                b.bidi.clone(),
                b.webdriver.clone(),
                b.engine(),
                this.config.clone(),
                Arc::clone(&this.shared_tabs),
                Arc::clone(&this.routes),
                this.offline,
                existing,
                this.browser_context_id.clone(),
            )
        };
        let timeout = cfg.action_timeout;

        if let Some(fut) =
            engine_arc.create_engine_tab(cfg.viewport.width, cfg.viewport.height, timeout)
        {
            let handle = fut.await?;
            {
                let mut st = shared_tabs.lock().await;
                st.tabs.push(TabState::new(handle.clone(), handle.clone()));
                st.current_index = st.tabs.len().saturating_sub(1);
            }
            if !initial_url.is_empty() && initial_url != "about:blank" {
                let _ = engine_arc
                    .navigate(&handle, initial_url, cfg.navigation_timeout)
                    .await;
                Self::flush_engine_telemetry_shared(mgr).await;
            }
            return Ok(handle);
        }

        if let Some(wd) = wd_opt {
            let existing_tabs = { shared_tabs.lock().await.tabs.len() };
            let handle = if existing_tabs == 0 {
                wd.current_window_handle(timeout).await?
            } else {
                let h = wd.create_window(timeout).await?;
                let _ = wd.switch_to_window(&h, timeout).await;
                h
            };
            {
                let mut st = shared_tabs.lock().await;
                st.tabs.push(TabState::new(handle.clone(), handle.clone()));
                st.current_index = st.tabs.len().saturating_sub(1);
            }
            let vp = cfg.viewport;
            let _ = engine_arc
                .set_viewport(&handle, vp.width, vp.height, timeout)
                .await;
            if !initial_url.is_empty() && initial_url != "about:blank" {
                let _ = engine_arc
                    .navigate(&handle, initial_url, cfg.navigation_timeout)
                    .await;
            }
            return Ok(handle);
        }

        if let Some(bidi) = bidi_opt {
            let target_ctx_id = match isolated_name.filter(|n| !n.is_empty() && *n != "default") {
                Some(name) => {
                    if let Some(existing) = existing_iso {
                        Some(existing)
                    } else {
                        let res = bidi
                            .call("browser.createUserContext", json!({}), timeout)
                            .await?;
                        let id = res
                            .get("userContext")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned);
                        if let Some(ref created_id) = id {
                            mgr.lock()
                                .await
                                .isolated_contexts
                                .insert(name.to_string(), created_id.clone());
                        }
                        id
                    }
                }
                None => default_ctx,
            };
            let mut params = json!({ "type": "tab" });
            if let (Some(ref uc), Some(obj)) = (target_ctx_id, params.as_object_mut()) {
                obj.insert("userContext".to_string(), Value::String(uc.clone()));
            }
            let created = bidi.call("browsingContext.create", params, timeout).await?;
            let ctx_handle = created
                .get("context")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("browsingContext.create returned no context id"))?
                .to_string();
            {
                let mut st = shared_tabs.lock().await;
                st.tabs
                    .push(TabState::new(ctx_handle.clone(), ctx_handle.clone()));
                st.current_index = st.tabs.len().saturating_sub(1);
            }
            let vp = cfg.viewport;
            let _ = bidi
                .call(
                    "browsingContext.setViewport",
                    json!({
                        "context": ctx_handle,
                        "viewport": { "width": vp.width, "height": vp.height },
                        "devicePixelRatio": 1.0
                    }),
                    timeout,
                )
                .await;
            if !initial_url.is_empty() && initial_url != "about:blank" {
                let _ = bidi
                    .call(
                        "browsingContext.navigate",
                        json!({
                            "context": ctx_handle,
                            "url": initial_url,
                            "wait": "complete"
                        }),
                        cfg.navigation_timeout,
                    )
                    .await;
            }
            return Ok(ctx_handle);
        }

        let cdp = cdp_opt.ok_or_else(|| anyhow!("Chromium CDP client not available"))?;
        let target_ctx_id = match isolated_name.filter(|n| !n.is_empty() && *n != "default") {
            Some(name) => {
                if let Some(existing) = existing_iso {
                    Some(existing)
                } else {
                    let res = cdp
                        .call(None, "Target.createBrowserContext", json!({}), timeout)
                        .await?;
                    let id = res
                        .get("browserContextId")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    if let Some(ref created_id) = id {
                        mgr.lock()
                            .await
                            .isolated_contexts
                            .insert(name.to_string(), created_id.clone());
                    }
                    id
                }
            }
            None => default_ctx,
        };

        let mut create_params = json!({ "url": initial_url });
        if let Some(ref ctx_id) = target_ctx_id {
            if let Some(obj) = create_params.as_object_mut() {
                obj.insert(
                    "browserContextId".to_string(),
                    Value::String(ctx_id.clone()),
                );
            }
        }
        let created = cdp
            .call(None, "Target.createTarget", create_params, timeout)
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
        let session_id = attached
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Target.attachToTarget returned no sessionId"))?
            .to_string();

        {
            let mut st = shared_tabs.lock().await;
            st.tabs.push(TabState::new(target_id, session_id.clone()));
            st.current_index = st.tabs.len().saturating_sub(1);
        }

        let sid = Some(session_id.as_str());
        for domain in [
            "Page.enable",
            "Runtime.enable",
            "Network.enable",
            "DOM.enable",
            "Log.enable",
            "Inspector.enable",
        ] {
            let _ = cdp.call(sid, domain, json!({}), timeout).await;
        }
        let _ = cdp
            .call(
                sid,
                "Target.setAutoAttach",
                json!({
                    "autoAttach": true,
                    "waitForDebuggerOnStart": false,
                    "flatten": true
                }),
                timeout,
            )
            .await;
        let _ = cdp
            .call(
                sid,
                "Page.setInterceptFileChooserDialog",
                json!({ "enabled": true }),
                timeout,
            )
            .await;
        if cfg.ignore_https_errors {
            let _ = cdp
                .call(
                    sid,
                    "Security.setIgnoreCertificateErrors",
                    json!({ "ignore": true }),
                    timeout,
                )
                .await;
        }
        let vp = cfg.viewport;
        let _ = cdp
            .call(
                sid,
                "Emulation.setDeviceMetricsOverride",
                json!({
                    "width": vp.width,
                    "height": vp.height,
                    "deviceScaleFactor": 1,
                    "mobile": false
                }),
                timeout,
            )
            .await;
        if offline {
            let _ = cdp
                .call(
                    sid,
                    "Network.emulateNetworkConditions",
                    json!({
                        "offline": true,
                        "latency": 0,
                        "downloadThroughput": -1,
                        "uploadThroughput": -1
                    }),
                    timeout,
                )
                .await;
        }
        let has_routes = { !routes_arc.lock().await.is_empty() };
        if has_routes {
            let _ = cdp
                .call(
                    sid,
                    "Fetch.enable",
                    json!({ "patterns": [{ "urlPattern": "*" }] }),
                    timeout,
                )
                .await;
        }
        Ok(session_id)
    }

    pub async fn select_tab_shared(mgr: &Arc<Mutex<Self>>, index: usize) -> Result<()> {
        let _ = Self::ensure_ready_engine_shared(mgr).await?;
        let (shared_tabs, cdp_opt, bidi_opt, wd_opt, timeout) = {
            let this = mgr.lock().await;
            let (c, b, w) = match this.browser {
                Some(ref p) => (p.cdp.clone(), p.bidi.clone(), p.webdriver.clone()),
                None => (None, None, None),
            };
            (
                Arc::clone(&this.shared_tabs),
                c,
                b,
                w,
                this.config.action_timeout,
            )
        };
        let target_id = {
            let mut st = shared_tabs.lock().await;
            if index >= st.tabs.len() {
                return Err(anyhow!(
                    "Tab index {index} out of range ({} open tab(s))",
                    st.tabs.len()
                ));
            }
            st.current_index = index;
            st.tabs[index].target_id.clone()
        };
        if let Some(cdp) = cdp_opt {
            let _ = cdp
                .call(
                    None,
                    "Target.activateTarget",
                    json!({ "targetId": target_id }),
                    timeout,
                )
                .await;
        } else if let Some(bidi) = bidi_opt {
            let _ = bidi
                .call(
                    "browsingContext.activate",
                    json!({ "context": target_id }),
                    timeout,
                )
                .await;
        } else if let Some(wd) = wd_opt {
            let _ = wd.switch_to_window(&target_id, timeout).await;
        }
        Ok(())
    }

    pub async fn close_tab_shared(mgr: &Arc<Mutex<Self>>, index: Option<usize>) -> Result<()> {
        let (cdp_opt, bidi_opt, wd_opt, engine_arc, shared_tabs, timeout) = {
            let this = mgr.lock().await;
            let Some(ref proc) = this.browser else {
                return Ok(());
            };
            (
                proc.cdp.clone(),
                proc.bidi.clone(),
                proc.webdriver.clone(),
                proc.engine(),
                Arc::clone(&this.shared_tabs),
                this.config.action_timeout,
            )
        };
        let removed_target = {
            let mut st = shared_tabs.lock().await;
            if st.tabs.is_empty() {
                return Ok(());
            }
            let idx = index.unwrap_or(st.current_index);
            if idx >= st.tabs.len() {
                return Err(anyhow!(
                    "Tab index {idx} out of range ({} open tab(s))",
                    st.tabs.len()
                ));
            }
            let removed = st.tabs.remove(idx);
            if st.tabs.is_empty() {
                st.current_index = 0;
            } else if st.current_index >= st.tabs.len() {
                st.current_index = st.tabs.len() - 1;
            }
            Some(removed.target_id)
        };
        if let Some(tid) = removed_target {
            if let Some(fut) = engine_arc.close_engine_tab(&tid, timeout) {
                let _ = fut.await;
            } else if let Some(cdp) = cdp_opt {
                let _ = cdp
                    .call(
                        None,
                        "Target.closeTarget",
                        json!({ "targetId": tid }),
                        timeout,
                    )
                    .await;
            } else if let Some(bidi) = bidi_opt {
                let _ = bidi
                    .call("browsingContext.close", json!({ "context": tid }), timeout)
                    .await;
            } else if let Some(wd) = wd_opt {
                let _ = wd.close_window(&tid, timeout).await;
            }
        }
        Ok(())
    }

    /// Acquire `(engine, tab_id, config_snapshot)` through an `Arc<Mutex<Self>>` without holding
    /// the outer mutex across `.await`.
    pub async fn active_engine_shared(
        mgr: &Arc<Mutex<Self>>,
    ) -> Result<(Arc<dyn BrowserEngine>, String, ResolvedConfig)> {
        let engine = Self::ensure_ready_engine_shared(mgr).await?;
        let (shared_tabs, cfg) = {
            let this = mgr.lock().await;
            (Arc::clone(&this.shared_tabs), this.config.clone())
        };
        let current_state = {
            let st = shared_tabs.lock().await;
            st.current().map(|t| (t.session_id.clone(), t.crashed))
        };
        let sid = match current_state {
            Some((s, false)) => s,
            Some((_, true)) => {
                let _ = Self::close_tab_shared(mgr, None).await;
                Self::create_tab_in_context_shared(mgr, "about:blank", None).await?
            }
            None => Self::create_tab_in_context_shared(mgr, "about:blank", None).await?,
        };
        Ok((engine, sid, cfg))
    }

    /// Acquire `(cdp, session_id, config_snapshot)` through an `Arc<Mutex<Self>>` without holding
    /// the outer mutex across `.await`.
    pub async fn active_session_shared(
        mgr: &Arc<Mutex<Self>>,
    ) -> Result<(Arc<CdpClient>, String, ResolvedConfig)> {
        let (engine, sid, cfg) = Self::active_engine_shared(mgr).await?;
        let cdp = engine.as_cdp().cloned().ok_or_else(|| {
            anyhow!(
                "This tool requires Chromium CDP (active engine: '{}')",
                engine.kind()
            )
        })?;
        Ok((cdp, sid, cfg))
    }

    /// Increment the active tab's navigation generation (for `all: false` filtering).
    pub async fn bump_nav_generation_shared(mgr: &Arc<Mutex<Self>>) {
        let tabs = { mgr.lock().await.shared_tabs.clone() };
        let mut st = tabs.lock().await;
        if let Some(tab) = st.current_mut() {
            tab.nav_generation = tab.nav_generation.saturating_add(1);
        }
    }

    /// Read the active tab's last known mouse coordinates (defaults to `(0.0, 0.0)`).
    pub async fn mouse_pos_shared(mgr: &Arc<Mutex<Self>>) -> (f64, f64) {
        let tabs = { mgr.lock().await.shared_tabs.clone() };
        let st = tabs.lock().await;
        st.current().map(|t| t.mouse_pos).unwrap_or((0.0, 0.0))
    }

    /// Update the active tab's tracked mouse coordinates for stateful `mouse_down`/`up`/`wheel`.
    pub async fn set_mouse_pos_shared(mgr: &Arc<Mutex<Self>>, x: f64, y: f64) {
        let tabs = { mgr.lock().await.shared_tabs.clone() };
        let mut st = tabs.lock().await;
        if let Some(tab) = st.current_mut() {
            tab.mouse_pos = (x, y);
        }
    }

    /// Replace the active tab's last snapshot YAML and return the previous one (for diff mode).
    pub async fn swap_last_snapshot_shared(
        mgr: &Arc<Mutex<Self>>,
        next_yaml: String,
    ) -> Option<String> {
        let tabs = { mgr.lock().await.shared_tabs.clone() };
        let mut st = tabs.lock().await;
        st.current_mut()
            .and_then(|t| t.last_snapshot_yaml.replace(next_yaml))
    }

    /// Clone the active tab's auto-attached OOPIF child sessions `(session_id, url)`.
    pub async fn child_sessions_shared(mgr: &Arc<Mutex<Self>>) -> Vec<(String, String)> {
        let tabs = { mgr.lock().await.shared_tabs.clone() };
        let st = tabs.lock().await;
        st.current()
            .map(|t| t.child_sessions.clone())
            .unwrap_or_default()
    }

    /// Resolve a sandboxed output file path (enforces outputDir/cwd/temp containment + symlink check).
    pub fn resolve_output_path(
        cfg: &ResolvedConfig,
        suggested: Option<&str>,
        prefix: &str,
        ext: &str,
    ) -> Result<std::path::PathBuf> {
        crate::security::resolve_safe_output_path(cfg, suggested, prefix, ext)
    }

    /// Refresh current tab's URL and title from the live page via `BrowserEngine`.
    pub async fn sync_active_tab_metadata(&mut self) -> Result<()> {
        let Some(ref proc) = self.browser else {
            return Ok(());
        };
        let engine = proc.engine();
        Self::sync_tab_metadata_inner(&engine, &self.shared_tabs, self.config.action_timeout).await;
        Ok(())
    }

    /// Flushes any pending in-process engine telemetry (`Builtin` console & network records)
    /// into `TabState`, dropping the outer `mgr` lock before any `.await`.
    pub async fn flush_engine_telemetry_shared(mgr: &Arc<Mutex<Self>>) {
        let (engine, shared_tabs, action_timeout) = {
            let this = mgr.lock().await;
            let Some(ref proc) = this.browser else {
                return;
            };
            (
                proc.engine(),
                Arc::clone(&this.shared_tabs),
                this.config.action_timeout,
            )
        };
        Self::sync_tab_metadata_inner(&engine, &shared_tabs, action_timeout).await;
    }

    async fn sync_tab_metadata_inner(
        engine: &Arc<dyn BrowserEngine>,
        shared_tabs: &Arc<Mutex<SharedTabs>>,
        action_timeout: Duration,
    ) {
        let sid = {
            let st = shared_tabs.lock().await;
            st.current().map(|t| t.session_id.clone())
        };
        let Some(sid) = sid else {
            return;
        };

        let meta_opt = engine.get_tab_metadata(&sid, action_timeout).await.ok();
        let telem = engine.drain_telemetry(&sid);
        if meta_opt.is_none() && telem.console.is_empty() && telem.network.is_empty() {
            return;
        }

        let mut st = shared_tabs.lock().await;
        if let Some(tab) = st.by_session_mut(&sid) {
            if let Some(meta) = meta_opt {
                if !meta.url.is_empty() {
                    tab.url = meta.url;
                }
                tab.title = meta.title;
            }
            let nav_gen = tab.nav_generation;
            for (level, text) in telem.console {
                tab.push_console(ConsoleEntry {
                    level,
                    text,
                    url: Some(tab.url.clone()),
                    line: None,
                    nav_generation: nav_gen,
                });
            }
            for rec in telem.network {
                let idx = tab.next_request_index;
                tab.next_request_index = tab.next_request_index.saturating_add(1);
                let res_type = if rec.content_type.contains("html") {
                    "Document"
                } else if rec.content_type.contains("css") {
                    "Stylesheet"
                } else if rec.content_type.contains("javascript") {
                    "Script"
                } else if rec.content_type.contains("image") {
                    "Image"
                } else {
                    "Fetch"
                };
                tab.push_network(NetworkEntry {
                    index: idx,
                    request_id: format!("builtin-{idx}"),
                    method: rec.method,
                    url: rec.url,
                    resource_type: res_type.to_string(),
                    status: Some(u64::from(rec.status)),
                    status_text: Some(rec.status_text),
                    failed_error: None,
                    mime_type: Some(rec.content_type.clone()),
                    request_headers: vec![("x-protocol".into(), rec.protocol)],
                    post_data: None,
                    response_headers: vec![
                        ("content-type".into(), rec.content_type),
                        ("content-length".into(), rec.decoded_bytes.to_string()),
                    ],
                    nav_generation: nav_gen,
                });
            }
        }
    }

    /// Shared helper to shut down Chromium when idle without exposing a guard across `.await`.
    pub async fn close_if_idle_shared(mgr: &Arc<Mutex<Self>>) {
        let to_shutdown = {
            let mut this = mgr.lock().await;
            let should_close = this.browser.is_some()
                && !this.config.idle_timeout.is_zero()
                && this
                    .last_activity
                    .is_some_and(|last| last.elapsed() >= this.config.idle_timeout);
            if should_close {
                this.detach_browser_state()
            } else {
                None
            }
        };
        if let Some(detached) = to_shutdown {
            Self::finish_shutdown(detached).await;
        }
    }

    /// Shared helper to tear down Chromium cleanly without holding the manager mutex during exit wait.
    pub async fn close_browser_shared(mgr: &Arc<Mutex<Self>>) {
        let to_shutdown = {
            let mut this = mgr.lock().await;
            this.detach_browser_state()
        };
        if let Some(detached) = to_shutdown {
            Self::finish_shutdown(detached).await;
        }
    }

    fn detach_browser_state(&mut self) -> Option<DetachedBrowser> {
        let proc = self.browser.take()?;
        let pump = self.event_pump.take();
        self.browser_context_id = None;
        self.isolated_contexts.clear();
        self.active_trace = None;
        self.recording_active = false;
        if let Some(mut vid) = self.active_video.take() {
            if let Some(tx) = vid.stop_tx.take() {
                let _ = tx.send(None);
            }
            vid.task.abort();
        }
        self.last_activity = None;
        Some(DetachedBrowser {
            pump,
            proc,
            tabs: Arc::clone(&self.shared_tabs),
        })
    }

    async fn finish_shutdown(detached: DetachedBrowser) {
        if let Some(p) = detached.pump {
            p.abort();
        }
        // In attached mode, close only tabs opened by papz so the user's pre-existing
        // browser window and tabs remain completely untouched.
        if detached.proc.attached {
            let owned_targets: Vec<String> = {
                let st = detached.tabs.lock().await;
                st.tabs.iter().map(|t| t.target_id.clone()).collect()
            };
            let close_timeout = Duration::from_secs(2);
            for tid in owned_targets {
                if let Some(ref cdp) = detached.proc.cdp {
                    let _ = cdp
                        .call(
                            None,
                            "Target.closeTarget",
                            json!({ "targetId": tid }),
                            close_timeout,
                        )
                        .await;
                } else if let Some(ref bidi) = detached.proc.bidi {
                    let _ = bidi
                        .call(
                            "browsingContext.close",
                            json!({ "context": tid }),
                            close_timeout,
                        )
                        .await;
                }
            }
        }
        detached.proc.shutdown().await;
        let mut st = detached.tabs.lock().await;
        st.tabs.clear();
        st.current_index = 0;
    }

    /// Tear down Chromium, abort event pump, and clear tab state.
    pub async fn close_browser(&mut self) {
        if let Some(detached) = self.detach_browser_state() {
            Self::finish_shutdown(detached).await;
        }
    }
}

async fn apply_cdp_event(shared_tabs: &Arc<Mutex<SharedTabs>>, ev: CdpEvent) {
    let Some(ref sid) = ev.session_id else {
        return;
    };
    let mut st = shared_tabs.lock().await;
    let Some(tab) = st.by_session_mut(sid) else {
        return;
    };

    match ev.method.as_str() {
        "Page.frameNavigated" => {
            // Only track top-level frame navigations (no `parentId`).
            let frame = &ev.params["frame"];
            if frame.get("parentId").is_none() {
                if let Some(url) = frame.get("url").and_then(Value::as_str) {
                    tab.url = url.to_string();
                }
            }
        }
        "Runtime.consoleAPICalled" => {
            let level = ev
                .params
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("log")
                .to_string();
            let text = ev
                .params
                .get("args")
                .and_then(Value::as_array)
                .map(|args| {
                    args.iter()
                        .map(|a| {
                            a.get("value")
                                .map(|v| match v {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                })
                                .or_else(|| {
                                    a.get("description")
                                        .and_then(Value::as_str)
                                        .map(ToOwned::to_owned)
                                })
                                .unwrap_or_else(|| "[object]".to_string())
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            let call_frame = ev.params.pointer("/stackTrace/callFrames/0");
            let url = call_frame
                .and_then(|f| f.get("url"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let line = call_frame
                .and_then(|f| f.get("lineNumber"))
                .and_then(Value::as_u64);
            let nav_gen = tab.nav_generation;
            tab.push_console(ConsoleEntry {
                level,
                text,
                url,
                line,
                nav_generation: nav_gen,
            });
        }
        "Log.entryAdded" => {
            let entry = &ev.params["entry"];
            let level = entry
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("info")
                .to_string();
            let text = entry
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let url = entry
                .get("url")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let line = entry.get("lineNumber").and_then(Value::as_u64);
            let nav_gen = tab.nav_generation;
            tab.push_console(ConsoleEntry {
                level,
                text,
                url,
                line,
                nav_generation: nav_gen,
            });
        }
        "Network.requestWillBeSent" => {
            let req_id = ev
                .params
                .get("requestId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let method = ev
                .params
                .pointer("/request/method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_string();
            let url = ev
                .params
                .pointer("/request/url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let resource_type = ev
                .params
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("Other")
                .to_string();
            let request_headers = extract_headers_map(ev.params.pointer("/request/headers"));
            let post_data = ev
                .params
                .pointer("/request/postData")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            if !req_id.is_empty() {
                let index = tab.next_request_index;
                tab.next_request_index = tab.next_request_index.saturating_add(1);
                let nav_gen = tab.nav_generation;
                tab.push_network(NetworkEntry {
                    index,
                    request_id: req_id,
                    method,
                    url,
                    resource_type,
                    status: None,
                    status_text: None,
                    failed_error: None,
                    mime_type: None,
                    request_headers,
                    post_data,
                    response_headers: Vec::new(),
                    nav_generation: nav_gen,
                });
            }
        }
        "Network.responseReceived" => {
            if let Some(req_id) = ev.params.get("requestId").and_then(Value::as_str) {
                let status = ev
                    .params
                    .pointer("/response/status")
                    .and_then(Value::as_u64);
                let status_text = ev
                    .params
                    .pointer("/response/statusText")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let mime_type = ev
                    .params
                    .pointer("/response/mimeType")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let response_headers = extract_headers_map(ev.params.pointer("/response/headers"));
                if let Some(entry) = tab
                    .network
                    .iter_mut()
                    .rev()
                    .find(|n| n.request_id == req_id)
                {
                    entry.status = status;
                    entry.status_text = status_text;
                    entry.mime_type = mime_type;
                    entry.response_headers = response_headers;
                }
            }
        }
        "Network.loadingFailed" => {
            if let Some(req_id) = ev.params.get("requestId").and_then(Value::as_str) {
                let err_text = ev
                    .params
                    .get("errorText")
                    .and_then(Value::as_str)
                    .unwrap_or("failed")
                    .to_string();
                if let Some(entry) = tab
                    .network
                    .iter_mut()
                    .rev()
                    .find(|n| n.request_id == req_id)
                {
                    entry.failed_error = Some(err_text);
                }
            }
        }
        "Page.javascriptDialogOpening" => {
            tab.pending_dialog = Some(PendingDialog {
                dialog_type: ev
                    .params
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("alert")
                    .to_string(),
                message: ev
                    .params
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                default_prompt: ev
                    .params
                    .get("defaultPrompt")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            });
        }
        "Page.javascriptDialogClosed" => {
            tab.pending_dialog = None;
        }
        "Page.fileChooserOpened" => {
            if let Some(backend_node_id) = ev.params.get("backendNodeId").and_then(Value::as_i64) {
                let mode = ev
                    .params
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("selectSingle")
                    .to_string();
                tab.pending_file_chooser = Some(PendingFileChooser {
                    backend_node_id,
                    mode,
                });
            }
        }
        "Inspector.targetCrashed" => {
            tab.crashed = true;
        }
        "Target.attachedToTarget" => {
            let kind = ev
                .params
                .pointer("/targetInfo/type")
                .and_then(Value::as_str)
                .unwrap_or("");
            if kind == "iframe" {
                if let Some(child_sid) = ev.params.get("sessionId").and_then(Value::as_str) {
                    let url = ev
                        .params
                        .pointer("/targetInfo/url")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    tab.child_sessions.retain(|(s, _)| s != child_sid);
                    tab.child_sessions.push((child_sid.to_string(), url));
                }
            }
        }
        "Target.detachedFromTarget" => {
            if let Some(child_sid) = ev.params.get("sessionId").and_then(Value::as_str) {
                tab.child_sessions.retain(|(s, _)| s != child_sid);
            }
        }
        _ => {}
    }
}

fn extract_headers_map(val: Option<&Value>) -> Vec<(String, String)> {
    let Some(obj) = val.and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut pairs: Vec<(String, String)> = obj
        .iter()
        .map(|(k, v)| {
            let s = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            (k.clone(), s)
        })
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs
}

async fn handle_fetch_paused(
    cdp: Arc<CdpClient>,
    routes: Arc<Mutex<Vec<RouteRule>>>,
    ev: CdpEvent,
) {
    let Some(sid) = ev.session_id.as_deref() else {
        return;
    };
    let Some(req_id) = ev.params.get("requestId").and_then(Value::as_str) else {
        return;
    };
    let url = ev
        .params
        .pointer("/request/url")
        .and_then(Value::as_str)
        .unwrap_or("");
    let res_type = ev
        .params
        .get("resourceType")
        .and_then(Value::as_str)
        .unwrap_or("Other");
    let timeout = Duration::from_secs(5);

    // Match LIFO (most recently added route wins, compatible with upstream MCP semantics).
    let matched_rule = {
        let mut guard = routes.lock().await;
        let mut hit: Option<RouteRule> = None;
        for rule in guard.iter_mut().rev() {
            if let Some(ref want_type) = rule.resource_type {
                if !want_type.eq_ignore_ascii_case(res_type) {
                    continue;
                }
            }
            if rule.matcher.is_match(url) {
                rule.hits = rule.hits.saturating_add(1);
                hit = Some(rule.clone());
                break;
            }
        }
        hit
    };

    let Some(rule) = matched_rule else {
        let _ = cdp
            .call(
                Some(sid),
                "Fetch.continueRequest",
                json!({ "requestId": req_id }),
                timeout,
            )
            .await;
        return;
    };

    // 1. Abort route.
    if let Some(ref reason) = rule.abort {
        let _ = cdp
            .call(
                Some(sid),
                "Fetch.failRequest",
                json!({ "requestId": req_id, "errorReason": reason }),
                timeout,
            )
            .await;
        return;
    }

    // 2. Fulfill mocked response when status, body, or body_file is specified.
    if rule.status.is_some() || rule.body.is_some() || rule.body_file.is_some() {
        let raw_bytes: Vec<u8> = if let Some(ref path) = rule.body_file {
            tokio::fs::read(path).await.unwrap_or_default()
        } else {
            rule.body.clone().unwrap_or_default().into_bytes()
        };

        let mut resp_headers: Vec<Value> = Vec::new();
        let mut has_ct = false;
        for (k, v) in &rule.add_headers {
            if k.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            }
            resp_headers.push(json!({ "name": k, "value": v }));
        }
        if !has_ct {
            if let Some(ref ct) = rule.content_type {
                resp_headers.push(json!({ "name": "content-type", "value": ct }));
            }
        }
        if let Some(ref origin) = rule.allow_origin {
            resp_headers.push(json!({ "name": "access-control-allow-origin", "value": origin }));
        }

        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw_bytes);
        let _ = cdp
            .call(
                Some(sid),
                "Fetch.fulfillRequest",
                json!({
                    "requestId": req_id,
                    "responseCode": rule.status.unwrap_or(200),
                    "responseHeaders": resp_headers,
                    "body": b64,
                }),
                timeout,
            )
            .await;
        return;
    }

    // 3. Header-modifying passthrough route.
    let mut headers = extract_headers_map(ev.params.pointer("/request/headers"));
    for rem in &rule.remove_headers {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(rem));
    }
    for (k, v) in &rule.add_headers {
        headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
        headers.push((k.clone(), v.clone()));
    }
    let header_entries: Vec<Value> = headers
        .into_iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect();
    let _ = cdp
        .call(
            Some(sid),
            "Fetch.continueRequest",
            json!({
                "requestId": req_id,
                "headers": header_entries,
            }),
            timeout,
        )
        .await;
}

/// Apply an inbound Firefox W3C WebDriver BiDi event onto our shared tab ring buffers.
async fn apply_bidi_event(tabs: &Arc<Mutex<SharedTabs>>, ev: BidiEvent) {
    let ctx_id = ev
        .params
        .get("context")
        .and_then(Value::as_str)
        .or_else(|| ev.params.pointer("/source/context").and_then(Value::as_str));

    let mut st = tabs.lock().await;
    let tab = match ctx_id.and_then(|id| st.by_session_mut(id)) {
        Some(t) => t,
        None => match st.current_mut() {
            Some(t) => t,
            None => return,
        },
    };

    match ev.method.as_str() {
        "log.entryAdded" => {
            let level = ev
                .params
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("info")
                .to_string();
            let text = ev
                .params
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let nav_gen = tab.nav_generation;
            tab.push_console(ConsoleEntry {
                level,
                text,
                url: None,
                line: None,
                nav_generation: nav_gen,
            });
        }
        "network.beforeRequestSent" => {
            let req_id = ev
                .params
                .pointer("/request/request")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let method = ev
                .params
                .pointer("/request/method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_string();
            let url = ev
                .params
                .pointer("/request/url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if !req_id.is_empty() && !url.is_empty() {
                let nav_gen = tab.nav_generation;
                let idx = tab.next_request_index;
                tab.next_request_index = tab.next_request_index.saturating_add(1);
                tab.push_network(NetworkEntry {
                    index: idx,
                    request_id: req_id,
                    method,
                    url,
                    resource_type: "Other".to_string(),
                    status: None,
                    status_text: None,
                    failed_error: None,
                    mime_type: None,
                    request_headers: Vec::new(),
                    post_data: None,
                    response_headers: Vec::new(),
                    nav_generation: nav_gen,
                });
            }
        }
        "network.responseCompleted" => {
            let req_id = ev
                .params
                .pointer("/request/request")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(entry) = tab
                .network
                .iter_mut()
                .rev()
                .find(|e| e.request_id == req_id)
            {
                entry.status = ev
                    .params
                    .pointer("/response/status")
                    .and_then(Value::as_u64);
                entry.status_text = ev
                    .params
                    .pointer("/response/statusText")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                entry.mime_type = ev
                    .params
                    .pointer("/response/mimeType")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
            }
        }
        "network.fetchError" => {
            let req_id = ev
                .params
                .pointer("/request/request")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(entry) = tab
                .network
                .iter_mut()
                .rev()
                .find(|e| e.request_id == req_id)
            {
                entry.failed_error = ev
                    .params
                    .get("errorText")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
            }
        }
        "browsingContext.userPromptOpened" => {
            tab.pending_dialog = Some(PendingDialog {
                dialog_type: ev
                    .params
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("alert")
                    .to_string(),
                message: ev
                    .params
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                default_prompt: ev
                    .params
                    .get("defaultValue")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            });
        }
        "browsingContext.userPromptClosed" => {
            tab.pending_dialog = None;
        }
        "browsingContext.domContentLoaded" | "browsingContext.load" => {
            if let Some(url) = ev.params.get("url").and_then(Value::as_str) {
                tab.url = url.to_string();
            }
        }
        _ => {}
    }
}
