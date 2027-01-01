//! Shared CDP server state, target/session registries, and JSON-RPC error types.
//! Ownership: held behind `Arc` across all HTTP/WebSocket connections in `cdp_server`.

#![forbid(unsafe_code)]

use crate::config::ResolvedConfig;
use crate::engine::BrowserEngine;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};

/// JSON-RPC / CDP protocol error returned to a WebSocket client.
#[derive(Debug, Clone)]
pub struct CdpError {
    pub code: i64,
    pub message: String,
}

impl CdpError {
    pub fn method_not_found(method: &str) -> Self {
        Self {
            code: -32601,
            message: format!("'{method}' wasn't found"),
        }
    }

    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self {
            code: -32602,
            message: msg.into(),
        }
    }

    pub fn server_error(msg: impl Into<String>) -> Self {
        Self {
            code: -32000,
            message: msg.into(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "code": self.code,
            "message": self.message,
        })
    }
}

/// Live page target tracked by the CDP server.
#[derive(Debug, Clone)]
pub struct TargetRecord {
    pub target_id: String,
    pub frame_id: String,
    pub loader_id: String,
    pub browser_context_id: Option<String>,
    pub url: String,
    pub title: String,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub device_scale_factor: f64,
    pub mobile: bool,
}

impl TargetRecord {
    pub fn to_target_info(&self, attached: bool) -> Value {
        let mut info = json!({
            "targetId": self.target_id,
            "type": "page",
            "title": self.title,
            "url": self.url,
            "attached": attached,
            "canAccessOpener": false,
        });
        if let (Some(ref ctx_id), Some(obj)) = (&self.browser_context_id, info.as_object_mut()) {
            obj.insert("browserContextId".to_string(), json!(ctx_id));
        }
        info
    }
}

/// Registry of open page targets and synthetic browser contexts.
#[derive(Debug, Default)]
pub struct TargetRegistry {
    pub targets: Vec<TargetRecord>,
    pub browser_contexts: HashSet<String>,
}

impl TargetRegistry {
    pub fn get(&self, target_id: &str) -> Option<&TargetRecord> {
        self.targets.iter().find(|t| t.target_id == target_id)
    }

    pub fn get_mut(&mut self, target_id: &str) -> Option<&mut TargetRecord> {
        self.targets.iter_mut().find(|t| t.target_id == target_id)
    }

    pub fn first_target_id(&self) -> Option<String> {
        self.targets.first().map(|t| t.target_id.clone())
    }

    pub fn remove(&mut self, target_id: &str) -> Option<TargetRecord> {
        let idx = self.targets.iter().position(|t| t.target_id == target_id)?;
        Some(self.targets.remove(idx))
    }
}

/// Process-wide shared state for a bound `papz serve-cdp` instance.
pub struct CdpServerState {
    pub bind_addr: SocketAddr,
    pub browser_id: String,
    pub user_agent: String,
    pub auth_token: Option<String>,
    pub config: ResolvedConfig,
    pub engine: Arc<dyn BrowserEngine>,
    pub registry: Mutex<TargetRegistry>,
    next_seq: AtomicU64,
}

impl CdpServerState {
    pub fn new(
        bind_addr: SocketAddr,
        browser_id: String,
        auth_token: Option<String>,
        config: ResolvedConfig,
        engine: Arc<dyn BrowserEngine>,
    ) -> Self {
        let user_agent = config.user_agent.clone().unwrap_or_else(|| {
            format!(
                "Mozilla/5.0 (X11; Linux x86_64) papz-builtin/{}",
                env!("CARGO_PKG_VERSION")
            )
        });
        Self {
            bind_addr,
            browser_id,
            user_agent,
            auth_token,
            config,
            engine,
            registry: Mutex::new(TargetRegistry::default()),
            next_seq: AtomicU64::new(1),
        }
    }

    pub fn next_id(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Create a new page target backed by `self.engine` and register it in `self.registry`.
    pub async fn create_page_target(
        &self,
        initial_url: Option<&str>,
        browser_context_id: Option<String>,
    ) -> Result<TargetRecord, CdpError> {
        let w = self.config.viewport.width;
        let h = self.config.viewport.height;
        let timeout = self.config.action_timeout;

        let target_id = if let Some(fut) = self.engine.create_engine_tab(w, h, timeout) {
            fut.await
                .map_err(|e| CdpError::server_error(format!("create_engine_tab failed: {e}")))?
        } else {
            return Err(CdpError::server_error(
                "active browser engine does not support in-process tab creation",
            ));
        };

        let seq = self.next_id();
        let frame_id = format!("frame-{seq}");
        let loader_id = format!("loader-{seq}-1");

        let mut url = "about:blank".to_string();
        let mut title = String::new();
        if let Some(raw_url) = initial_url
            .map(str::trim)
            .filter(|u| !u.is_empty() && !u.eq_ignore_ascii_case("about:blank"))
        {
            crate::security::validate_navigation_url(raw_url, self.config.allow_file_urls)
                .map_err(|e| CdpError::invalid_params(e.to_string()))?;
            crate::security::validate_domain_allowlist(raw_url, &self.config.allowed_domains)
                .map_err(|e| CdpError::invalid_params(e.to_string()))?;
            let nav = self
                .engine
                .navigate(&target_id, raw_url, self.config.navigation_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            if let Some(err_txt) = nav.error_text {
                return Err(CdpError::server_error(err_txt));
            }
            if let Ok(meta) = self.engine.get_tab_metadata(&target_id, timeout).await {
                url = meta.url;
                title = meta.title;
            } else {
                url = raw_url.to_string();
            }
        }

        let record = TargetRecord {
            target_id,
            frame_id,
            loader_id,
            browser_context_id,
            url,
            title,
            viewport_width: w,
            viewport_height: h,
            device_scale_factor: f64::from(self.config.viewport.device_scale_factor),
            mobile: false,
        };
        self.registry.lock().await.targets.push(record.clone());
        Ok(record)
    }

    /// Refresh `(url, title)` metadata from the engine for a single target without holding the lock across `.await`.
    pub async fn refresh_target_metadata(&self, target_id: &str) -> Option<TargetRecord> {
        let meta = self
            .engine
            .get_tab_metadata(target_id, self.config.action_timeout)
            .await
            .ok()?;
        let mut reg = self.registry.lock().await;
        let rec = reg.get_mut(target_id)?;
        rec.url = meta.url;
        rec.title = meta.title;
        Some(rec.clone())
    }

    /// Refresh `(url, title)` metadata for all registered page targets.
    pub async fn snapshot_all_targets(&self) -> Vec<TargetRecord> {
        let ids: Vec<String> = {
            self.registry
                .lock()
                .await
                .targets
                .iter()
                .map(|t| t.target_id.clone())
                .collect()
        };
        let mut refreshed = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(rec) = self.refresh_target_metadata(&id).await {
                refreshed.push(rec);
            }
        }
        refreshed
    }
}

/// Per-WebSocket-connection CDP session & domain-enablement state.
pub struct ClientConnection {
    pub out_tx: mpsc::Sender<String>,
    /// Page target pinned when the client connected to `/devtools/page/<targetId>`.
    pub page_target_id: Option<String>,
    /// `sessionId -> targetId` for flattened `Target.attachToTarget` sessions.
    pub sessions: HashMap<String, String>,
    pub auto_attach: bool,
    pub flatten: bool,
    pub discover_targets: bool,
    /// Set of `(session_key, domain_name)` pairs enabled via `<Domain>.enable`.
    pub enabled_domains: HashSet<(String, String)>,
}

impl ClientConnection {
    pub fn new(out_tx: mpsc::Sender<String>, page_target_id: Option<String>) -> Self {
        Self {
            out_tx,
            page_target_id,
            sessions: HashMap::new(),
            auto_attach: false,
            flatten: true,
            discover_targets: false,
            enabled_domains: HashSet::new(),
        }
    }

    pub fn session_key(session_id: Option<&str>) -> String {
        session_id.unwrap_or("").to_string()
    }

    pub fn set_domain_enabled(&mut self, session_id: Option<&str>, domain: &str, enabled: bool) {
        let key = (Self::session_key(session_id), domain.to_string());
        if enabled {
            self.enabled_domains.insert(key);
        } else {
            self.enabled_domains.remove(&key);
        }
    }

    pub fn is_domain_enabled(&self, session_id: Option<&str>, domain: &str) -> bool {
        let key = (Self::session_key(session_id), domain.to_string());
        self.enabled_domains.contains(&key)
    }

    /// Emit an unsolicited CDP event frame to this WebSocket client.
    pub async fn emit(&self, session_id: Option<&str>, method: &str, params: Value) {
        let mut msg = json!({
            "method": method,
            "params": params,
        });
        if let (Some(sid), Some(obj)) = (session_id, msg.as_object_mut()) {
            obj.insert("sessionId".to_string(), Value::String(sid.to_string()));
        }
        let _ = self.out_tx.send(msg.to_string()).await;
    }

    /// Resolve which `targetId` a CDP command acts on, checking `sessionId`, pinned page target,
    /// and finally the first open page target.
    pub async fn resolve_target_id(
        &self,
        state: &CdpServerState,
        session_id: Option<&str>,
    ) -> Result<String, CdpError> {
        if let Some(sid) = session_id {
            let tid = self
                .sessions
                .get(sid)
                .cloned()
                .ok_or_else(|| CdpError::server_error(format!("Session with id '{sid}' not found")))?;
            let exists = state.registry.lock().await.get(&tid).is_some();
            if exists {
                return Ok(tid);
            }
            return Err(CdpError::server_error(format!(
                "Target '{tid}' for session '{sid}' no longer exists"
            )));
        }
        if let Some(ref pinned) = self.page_target_id {
            let exists = state.registry.lock().await.get(pinned).is_some();
            if exists {
                return Ok(pinned.clone());
            }
            return Err(CdpError::server_error(format!(
                "Pinned page target '{pinned}' no longer exists"
            )));
        }
        state
            .registry
            .lock()
            .await
            .first_target_id()
            .ok_or_else(|| CdpError::server_error("No open page target"))
    }
}
