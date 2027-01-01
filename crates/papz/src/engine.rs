//! Protocol-agnostic multi-engine browser automation trait (`BrowserEngine`) and
//! `CdpEngine` backend for Chromium.
//!
//! Designed so all core MCP tools, ARIA snapshots, and QA subcommands operate against
//! one clean async trait (`Arc<dyn BrowserEngine>`) with zero Chromium performance
//! overhead, allowing Firefox (W3C WebDriver BiDi), WebKit (Inspector Protocol), and
//! future Rust-native Linux engines (Servo) to plug in without duplicating tool logic.

use crate::cdp::CdpClient;
use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use serde_json::{json, Value};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

/// Object-safe async return type for `BrowserEngine` methods (zero external macro crates).
pub type EngineFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Supported and planned browser engine backends selectable via `--browser` / `PAPZ_BROWSER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BrowserKind {
    #[default]
    Builtin,
    Chromium,
    Firefox,
    WebKit,
    Servo,
}

impl BrowserKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Chromium => "chromium",
            Self::Firefox => "firefox",
            Self::WebKit => "webkit",
            Self::Servo => "servo",
        }
    }

    pub const fn protocol_name(self) -> &'static str {
        match self {
            Self::Builtin => "In-Process Zero-Copy Rust",
            Self::Chromium => "CDP",
            Self::Firefox => "WebDriver BiDi",
            Self::WebKit => "W3C WebDriver",
            Self::Servo => "W3C WebDriver",
        }
    }
}

impl fmt::Display for BrowserKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BrowserKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "builtin" | "native" | "internal" | "rust" => Ok(Self::Builtin),
            "chromium" | "chrome" | "edge" | "msedge" | "brave" => Ok(Self::Chromium),
            "firefox" | "ff" | "gecko" => Ok(Self::Firefox),
            "webkit" | "safari" | "wpe" => Ok(Self::WebKit),
            "servo" => Ok(Self::Servo),
            other => Err(anyhow!(
                "unsupported browser engine '{other}' (expected: builtin, chromium, firefox, webkit, or servo)"
            )),
        }
    }
}

/// Declares optional engine-specific protocol features so unsupported operations fail
/// with a clear, actionable message rather than cryptic protocol errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineCapabilities {
    pub pdf: bool,
    pub tracing: bool,
    pub screencast_video: bool,
    pub network_intercept: bool,
    pub oopif_auto_attach: bool,
    pub debugger: bool,
    pub emulate_media: bool,
}

impl EngineCapabilities {
    pub const fn for_kind(kind: BrowserKind) -> Self {
        match kind {
            BrowserKind::Builtin => Self {
                pdf: true,
                tracing: false,
                screencast_video: false,
                network_intercept: false,
                oopif_auto_attach: false,
                debugger: false,
                emulate_media: true,
            },
            BrowserKind::Chromium => Self {
                pdf: true,
                tracing: true,
                screencast_video: true,
                network_intercept: true,
                oopif_auto_attach: true,
                debugger: true,
                emulate_media: true,
            },
            BrowserKind::Firefox => Self {
                pdf: true,
                tracing: false,
                screencast_video: false,
                network_intercept: true,
                oopif_auto_attach: false,
                debugger: false,
                emulate_media: true,
            },
            BrowserKind::WebKit => Self {
                pdf: false,
                tracing: false,
                screencast_video: false,
                network_intercept: false,
                oopif_auto_attach: false,
                debugger: false,
                emulate_media: false,
            },
            BrowserKind::Servo => Self {
                pdf: false,
                tracing: false,
                screencast_video: false,
                network_intercept: false,
                oopif_auto_attach: false,
                debugger: false,
                emulate_media: false,
            },
        }
    }

    pub fn require(supported: bool, feature: &str, engine: BrowserKind) -> Result<()> {
        if supported {
            Ok(())
        } else {
            Err(anyhow!(
                "Feature '{feature}' is not supported by the '{engine}' engine ({}); use --browser chromium for full support",
                engine.protocol_name()
            ))
        }
    }
}

/// Normalized result of evaluating JavaScript inside a browser tab.
#[derive(Debug, Clone)]
pub struct EvalOutcome {
    pub value: Option<Value>,
    pub undefined: bool,
    pub description: Option<String>,
    pub exception: Option<String>,
}

/// Clip rectangle for element or region screenshots.
#[derive(Debug, Clone, Copy)]
pub struct ScreenshotClip {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub scale: f64,
}

/// Protocol-agnostic screenshot request.
#[derive(Debug, Clone)]
pub struct ScreenshotRequest {
    pub format: String,
    pub quality: Option<u8>,
    pub full_page: bool,
    pub omit_background: bool,
    pub clip: Option<ScreenshotClip>,
}

/// Protocol-agnostic CSS media feature emulation parameters.
#[derive(Debug, Clone, Default)]
pub struct MediaEmulationRequest {
    pub media: Option<String>,
    pub color_scheme: Option<String>,
    pub reduced_motion: Option<String>,
    pub forced_colors: Option<String>,
    pub contrast: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseEventType {
    Moved,
    Pressed,
    Released,
    Wheel,
}

#[derive(Debug, Clone)]
pub struct MouseEvent {
    pub kind: MouseEventType,
    pub x: f64,
    pub y: f64,
    pub button: Option<String>,
    pub buttons: Option<u32>,
    pub click_count: Option<u32>,
    pub modifiers: u32,
    pub delta_x: Option<f64>,
    pub delta_y: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEventType {
    RawKeyDown,
    KeyDown,
    KeyUp,
    Char,
}

#[derive(Debug, Clone)]
pub struct KeyEvent {
    pub kind: KeyEventType,
    pub key: String,
    pub code: String,
    pub text: Option<String>,
    pub modifiers: u32,
    pub windows_vk: u32,
}

#[derive(Debug, Clone)]
pub struct NavigateResult {
    pub error_text: Option<String>,
    pub is_document_load: bool,
}

#[derive(Debug, Clone)]
pub struct TabMetadata {
    pub url: String,
    pub title: String,
}

/// Engine-captured HTTP/wire exchange record drained into `TabState::network`.
#[derive(Debug, Clone)]
pub struct EngineNetworkRecord {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub status_text: String,
    pub content_type: String,
    pub protocol: String,
    pub decoded_bytes: usize,
}

/// Console & network telemetry drained from in-process engines (`Builtin`) without CDP WebSocket pumps.
#[derive(Debug, Clone, Default)]
pub struct EngineTelemetry {
    pub console: Vec<(String, String)>,
    pub network: Vec<EngineNetworkRecord>,
}

/// Default and maximum node counts returned by `browser_query_ax` / `page.queryAx`.
pub const DEFAULT_QUERY_AX_LIMIT: usize = 50;
pub const MAX_QUERY_AX_LIMIT: usize = 500;

/// Protocol-agnostic filter criteria for targeted ARIA / accessibility tree queries.
#[derive(Debug, Clone)]
pub struct EngineAxQueryFilter {
    pub role: Option<String>,
    pub name: Option<String>,
    pub exact_name: bool,
    pub checked: Option<bool>,
    pub disabled: Option<bool>,
    pub expanded: Option<bool>,
    pub selected: Option<bool>,
    pub focused: Option<bool>,
    pub limit: usize,
    pub include_hidden: bool,
}

impl Default for EngineAxQueryFilter {
    fn default() -> Self {
        Self {
            role: None,
            name: None,
            exact_name: false,
            checked: None,
            disabled: None,
            expanded: None,
            selected: None,
            focused: None,
            limit: DEFAULT_QUERY_AX_LIMIT,
            include_hidden: false,
        }
    }
}

/// Protocol-agnostic async browser engine interface shared across MCP tools and QA CLI.
pub trait BrowserEngine: Send + Sync {
    fn kind(&self) -> BrowserKind;

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities::for_kind(self.kind())
    }

    fn protocol_name(&self) -> &'static str {
        self.kind().protocol_name()
    }

    /// Optional escape hatch for Chromium-only CDP features (`Tracing`, `Screencast`, `Debugger`, `Fetch`).
    fn as_cdp(&self) -> Option<&Arc<CdpClient>> {
        None
    }

    fn browser_version(&self, timeout: Duration) -> EngineFuture<'_, String>;

    fn navigate<'a>(
        &'a self,
        tab: &'a str,
        url: &'a str,
        timeout: Duration,
    ) -> EngineFuture<'a, NavigateResult>;

    fn navigate_back<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, bool>;

    fn navigate_forward<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, bool>;

    fn reload<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, ()>;

    fn evaluate<'a>(
        &'a self,
        tab: &'a str,
        expression: &'a str,
        await_promise: bool,
        timeout: Duration,
    ) -> EngineFuture<'a, EvalOutcome>;

    fn capture_screenshot<'a>(
        &'a self,
        tab: &'a str,
        req: ScreenshotRequest,
        timeout: Duration,
    ) -> EngineFuture<'a, Vec<u8>>;

    fn set_viewport<'a>(
        &'a self,
        tab: &'a str,
        width: u32,
        height: u32,
        timeout: Duration,
    ) -> EngineFuture<'a, ()>;

    fn emulate_media<'a>(
        &'a self,
        tab: &'a str,
        req: MediaEmulationRequest,
        timeout: Duration,
    ) -> EngineFuture<'a, ()>;

    fn dispatch_mouse<'a>(
        &'a self,
        tab: &'a str,
        ev: MouseEvent,
        timeout: Duration,
    ) -> EngineFuture<'a, ()>;

    fn dispatch_key<'a>(
        &'a self,
        tab: &'a str,
        ev: KeyEvent,
        timeout: Duration,
    ) -> EngineFuture<'a, ()>;

    fn insert_text<'a>(
        &'a self,
        tab: &'a str,
        text: &'a str,
        timeout: Duration,
    ) -> EngineFuture<'a, ()>;

    fn handle_dialog<'a>(
        &'a self,
        tab: &'a str,
        accept: bool,
        prompt_text: Option<&'a str>,
        timeout: Duration,
    ) -> EngineFuture<'a, ()>;

    fn get_cookies<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, Vec<Value>>;

    fn set_cookie<'a>(
        &'a self,
        tab: &'a str,
        cookie: Value,
        timeout: Duration,
    ) -> EngineFuture<'a, bool>;

    fn delete_cookies<'a>(
        &'a self,
        tab: &'a str,
        name: &'a str,
        domain: Option<&'a str>,
        path: Option<&'a str>,
        timeout: Duration,
    ) -> EngineFuture<'a, ()>;

    fn clear_cookies<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, ()>;

    fn set_offline<'a>(
        &'a self,
        tab: &'a str,
        offline: bool,
        timeout: Duration,
    ) -> EngineFuture<'a, ()>;

    fn print_to_pdf<'a>(
        &'a self,
        tab: &'a str,
        print_background: bool,
        prefer_css_page_size: bool,
        timeout: Duration,
    ) -> EngineFuture<'a, Vec<u8>>;

    fn get_tab_metadata<'a>(
        &'a self,
        tab: &'a str,
        timeout: Duration,
    ) -> EngineFuture<'a, TabMetadata>;

    /// Optional engine-managed tab creation for in-process engines (`Builtin`) without CDP/BiDi sockets.
    fn create_engine_tab<'a>(
        &'a self,
        _width: u32,
        _height: u32,
        _timeout: Duration,
    ) -> Option<EngineFuture<'a, String>> {
        None
    }

    /// Optional engine-managed tab teardown for in-process engines (`Builtin`).
    fn close_engine_tab<'a>(
        &'a self,
        _tab: &'a str,
        _timeout: Duration,
    ) -> Option<EngineFuture<'a, ()>> {
        None
    }

    /// Zero-JSON direct Rust ARIA YAML snapshot fast path (`Builtin` Arena DOM).
    fn native_snapshot_yaml<'a>(
        &'a self,
        _tab: &'a str,
        _target: Option<&'a str>,
        _max_depth: Option<usize>,
        _boxes: bool,
        _preserve_refs: bool,
        _include_hidden: bool,
    ) -> Option<EngineFuture<'a, String>> {
        None
    }

    /// Zero-JS Stage-2 bounding-box fast path (`Builtin` layout boxes).
    fn native_actionable_box<'a>(
        &'a self,
        _tab: &'a str,
        _target: &'a str,
        _require_enabled: bool,
    ) -> Option<EngineFuture<'a, (f64, f64, f64, f64)>> {
        None
    }

    /// Drains accumulated console and network telemetry from in-process engines (`Builtin`).
    fn drain_telemetry(&self, _tab: &str) -> EngineTelemetry {
        EngineTelemetry::default()
    }

    /// Return lightweight tab state `{ url, title, mutationSeq, scrollX, scrollY }`.
    /// Uses O(1) native state on `BuiltinEngine` and a lazy `MutationObserver` tracker on external engines.
    fn page_state<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, Value> {
        Box::pin(async move {
            let eval = self
                .evaluate(tab, EXTERNAL_PAGE_STATE_JS, false, timeout)
                .await?;
            if let Some(exc) = eval.exception {
                return Err(anyhow!("page_state evaluation failed: {exc}"));
            }
            Ok(eval.value.unwrap_or_else(|| {
                json!({
                    "url": "",
                    "title": "",
                    "mutationSeq": 0,
                    "scrollX": 0.0,
                    "scrollY": 0.0
                })
            }))
        })
    }

    /// Return DOM nodes and bounding rect mutated strictly after `since_seq`, optionally excluding
    /// `exclude_node_id` and its descendants.
    fn paint_damage_since<'a>(
        &'a self,
        tab: &'a str,
        since_seq: u64,
        exclude_node_id: Option<u32>,
        timeout: Duration,
    ) -> EngineFuture<'a, Value> {
        Box::pin(async move {
            let ex_lit = match exclude_node_id {
                Some(id) => id.to_string(),
                None => "null".to_string(),
            };
            let expr = format!("({EXTERNAL_PAINT_DAMAGE_JS})({since_seq}, {ex_lit})");
            let eval = self.evaluate(tab, &expr, false, timeout).await?;
            if let Some(exc) = eval.exception {
                return Err(anyhow!("paint_damage_since evaluation failed: {exc}"));
            }
            Ok(eval.value.unwrap_or_else(|| {
                json!({
                    "sinceSeq": since_seq,
                    "currentSeq": since_seq,
                    "hasDamage": false,
                    "fullDamage": false,
                    "damagedNodes": [],
                    "boundingRect": null
                })
            }))
        })
    }

    /// Execute a targeted ARIA / accessibility tree query returning compact OWASP LLM01 framed
    /// node descriptors (`ref`, `nodeId`, `role`, `name`, `value`, `tag`, `states`, `bounds`).
    fn query_ax<'a>(
        &'a self,
        tab: &'a str,
        filter: &'a EngineAxQueryFilter,
        timeout: Duration,
    ) -> EngineFuture<'a, Value> {
        Box::pin(async move {
            let filter_json = serde_json::to_string(&json!({
                "role": filter.role,
                "name": filter.name,
                "exact": filter.exact_name,
                "checked": filter.checked,
                "disabled": filter.disabled,
                "expanded": filter.expanded,
                "selected": filter.selected,
                "focused": filter.focused,
                "limit": filter.limit.clamp(1, MAX_QUERY_AX_LIMIT),
                "includeHidden": filter.include_hidden,
            }))?;
            let expr = format!("({EXTERNAL_QUERY_AX_JS})({filter_json})");
            let eval = self.evaluate(tab, &expr, false, timeout).await?;
            if let Some(exc) = eval.exception {
                return Err(anyhow!("query_ax evaluation failed: {exc}"));
            }
            let raw = eval.value.unwrap_or_else(|| json!({ "nodes": [] }));
            Ok(crate::tools::ax_query::normalize_js_ax_nodes(&raw, filter))
        })
    }
}

const EXTERNAL_QUERY_AX_JS: &str = r#"((f) => {
    const norm = (s) => String(s || '').replace(/\s+/g, ' ').trim();
    const roleOf = (el) => {
        const exp = (el.getAttribute('role') || '').trim().toLowerCase();
        if (exp) return exp;
        const tag = el.tagName.toLowerCase();
        if (tag === 'a' && el.hasAttribute('href')) return 'link';
        if (tag === 'button') return 'button';
        if (/^h[1-6]$/.test(tag)) return 'heading';
        if (tag === 'input') {
            const ty = (el.getAttribute('type') || 'text').toLowerCase();
            if (ty === 'checkbox') return 'checkbox';
            if (ty === 'radio') return 'radio';
            if (ty === 'submit' || ty === 'button' || ty === 'reset') return 'button';
            if (ty === 'search') return 'searchbox';
            if (ty === 'hidden') return 'generic';
            return 'textbox';
        }
        if (tag === 'textarea') return 'textbox';
        if (tag === 'select') return 'combobox';
        if (tag === 'option') return 'option';
        if (tag === 'nav') return 'navigation';
        if (tag === 'main') return 'main';
        if (tag === 'header') return 'banner';
        if (tag === 'footer') return 'contentinfo';
        if (tag === 'article') return 'article';
        if (tag === 'aside') return 'complementary';
        if (tag === 'section') return 'region';
        if (tag === 'form') return 'form';
        if (tag === 'dialog') return 'dialog';
        if (tag === 'img') return 'img';
        if (tag === 'ul' || tag === 'ol') return 'list';
        if (tag === 'li') return 'listitem';
        if (tag === 'table') return 'table';
        if (tag === 'tr') return 'row';
        if (tag === 'td') return 'cell';
        if (tag === 'th') return 'columnheader';
        if (tag === 'p') return 'paragraph';
        return 'generic';
    };
    const nameOf = (el, role) => {
        const al = el.getAttribute('aria-label');
        if (al && al.trim()) return norm(al);
        const alb = el.getAttribute('aria-labelledby');
        if (alb) {
            const t = alb.split(/\s+/).map((id) => {
                const n = document.getElementById(id);
                return n ? norm(n.innerText || n.textContent) : '';
            }).filter(Boolean).join(' ');
            if (t) return t;
        }
        if (el.id) {
            const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
            if (lbl) {
                const t = norm(lbl.innerText || lbl.textContent);
                if (t) return t;
            }
        }
        const tag = el.tagName.toLowerCase();
        if (tag === 'img') return norm(el.getAttribute('alt'));
        if (tag === 'input' || tag === 'textarea') {
            const ph = norm(el.getAttribute('placeholder'));
            if (ph) return ph;
            const ty = (el.getAttribute('type') || '').toLowerCase();
            if (ty === 'submit' || ty === 'button' || ty === 'reset') return norm(el.value);
        }
        if (['heading','button','link','option','cell','columnheader','tab','menuitem','menuitemcheckbox','menuitemradio','switch','treeitem'].includes(role)) {
            const t = norm(el.innerText || el.textContent);
            if (t) return t;
        }
        return norm(el.getAttribute('title'));
    };
    const isHidden = (el) => {
        if (el.hidden) return true;
        if (el.getAttribute('aria-hidden') === 'true') return true;
        const cs = getComputedStyle(el);
        return cs.display === 'none' || cs.visibility === 'hidden';
    };
    const roleFilter = f.role ? String(f.role).toLowerCase() : null;
    const nameFilter = f.name ? String(f.name) : null;
    const nameFilterLow = nameFilter ? nameFilter.toLowerCase() : null;
    const limit = Math.max(1, Math.min(500, Number(f.limit || 50)));
    const activeEl = document.activeElement;
    if (!window.__cdpMcpRefs) window.__cdpMcpRefs = new Map();
    const refs = window.__cdpMcpRefs;
    const elToRef = new Map();
    let maxRef = 0;
    for (const [k, v] of refs.entries()) {
        const m = /^e(\d+)$/.exec(k);
        if (m) maxRef = Math.max(maxRef, Number(m[1]));
        elToRef.set(v, k);
    }
    const ensureRef = (el) => {
        let r = elToRef.get(el);
        if (!r) {
            maxRef += 1;
            r = 'e' + maxRef;
            refs.set(r, el);
            elToRef.set(el, r);
        }
        return r;
    };
    const nodes = [];
    let totalMatched = 0;
    let truncated = false;
    const all = document.body ? document.body.querySelectorAll('*') : [];
    for (let i = 0; i < all.length; i++) {
        const el = all[i];
        if (!f.includeHidden && isHidden(el)) continue;
        const role = roleOf(el);
        if (role === 'generic' && roleFilter !== 'generic' && !el.hasAttribute('aria-label')) continue;
        if (roleFilter && role !== roleFilter) continue;
        const name = nameOf(el, role);
        if (nameFilter) {
            const ok = f.exact ? (name === nameFilter) : name.toLowerCase().includes(nameFilterLow);
            if (!ok) continue;
        }
        const ac = el.getAttribute('aria-checked');
        let checked = null;
        if (ac === 'true') checked = true;
        else if (ac === 'false') checked = false;
        else if (role === 'checkbox' || role === 'radio' || role === 'switch') checked = Boolean(el.checked);
        const disabled = Boolean(el.disabled) || el.getAttribute('aria-disabled') === 'true';
        const ae = el.getAttribute('aria-expanded');
        let expanded = null;
        if (ae === 'true') expanded = true;
        else if (ae === 'false') expanded = false;
        else if (el.tagName.toLowerCase() === 'details') expanded = Boolean(el.open);
        const asel = el.getAttribute('aria-selected');
        let selected = null;
        if (asel === 'true') selected = true;
        else if (asel === 'false') selected = false;
        else if (el.tagName.toLowerCase() === 'option') selected = Boolean(el.selected);
        const focused = el === activeEl && el !== document.body && el !== document.documentElement;
        if (typeof f.checked === 'boolean' && checked !== f.checked) continue;
        if (typeof f.disabled === 'boolean' && disabled !== f.disabled) continue;
        if (typeof f.expanded === 'boolean' && expanded !== f.expanded) continue;
        if (typeof f.selected === 'boolean' && selected !== f.selected) continue;
        if (typeof f.focused === 'boolean' && focused !== f.focused) continue;
        totalMatched += 1;
        if (nodes.length >= limit) {
            truncated = true;
            continue;
        }
        const tag = el.tagName.toLowerCase();
        const r = el.getBoundingClientRect();
        const bounds = (r.width > 0 || r.height > 0) ? { x: r.x, y: r.y, width: r.width, height: r.height } : null;
        let level = null;
        if (role === 'heading') {
            const al = el.getAttribute('aria-level');
            level = al ? Number(al) : (Number(tag.slice(1)) || null);
        }
        let value = null;
        if (['textbox','searchbox','combobox','spinbutton','slider'].includes(role)) {
            const v = el.value ?? el.getAttribute('aria-valuenow');
            if (v !== undefined && v !== null && String(v).length > 0) value = String(v);
        }
        nodes.push({
            ref: ensureRef(el),
            nodeId: i + 1,
            role,
            name,
            value,
            tag,
            states: { checked, disabled, expanded, selected, focused, level },
            bounds
        });
    }
    return { totalMatched, truncated, nodes };
})"#;

const EXTERNAL_PAGE_STATE_JS: &str = r#"(() => {
    const ensureTracker = () => {
        if (window.__papzMutationTracker) return window.__papzMutationTracker;
        let nextNodeId = 1;
        const nodeIds = new WeakMap();
        const getNodeId = (n) => {
            if (!n || typeof n !== 'object') return 0;
            let id = nodeIds.get(n);
            if (!id) { id = nextNodeId++; nodeIds.set(n, id); }
            return id;
        };
        const tracker = { seq: 0, log: [], truncatedBefore: 0, getNodeId };
        const pushEntry = (target) => {
            if (!target) return;
            const el = target.nodeType === 1 ? target : target.parentElement;
            const nodeId = getNodeId(el || target);
            tracker.seq += 1;
            const r = (el && typeof el.getBoundingClientRect === 'function')
                ? el.getBoundingClientRect()
                : null;
            if (tracker.log.length >= 4096) {
                tracker.log.shift();
                tracker.truncatedBefore = tracker.log.length ? tracker.log[0].seq : tracker.seq;
            }
            tracker.log.push({
                seq: tracker.seq,
                nodeId,
                node: el || target,
                prevRect: r ? { x: r.x, y: r.y, width: r.width, height: r.height } : null,
            });
        };
        if (typeof MutationObserver === 'function' && document.documentElement) {
            const obs = new MutationObserver((records) => {
                for (const rec of records) {
                    pushEntry(rec.target);
                    if (rec.addedNodes) {
                        for (const n of rec.addedNodes) pushEntry(n);
                    }
                }
            });
            obs.observe(document.documentElement, {
                childList: true,
                attributes: true,
                characterData: true,
                subtree: true,
            });
            tracker.observer = obs;
        }
        window.__papzMutationTracker = tracker;
        return tracker;
    };
    const t = ensureTracker();
    return {
        url: window.location ? window.location.href : '',
        title: document.title || '',
        mutationSeq: t.seq,
        scrollX: Number(window.scrollX || window.pageXOffset || 0),
        scrollY: Number(window.scrollY || window.pageYOffset || 0),
    };
})()"#;

const EXTERNAL_PAINT_DAMAGE_JS: &str = r#"(sinceSeq, excludeNodeId) => {
    const t = window.__papzMutationTracker;
    if (!t) {
        return {
            sinceSeq,
            currentSeq: 0,
            hasDamage: false,
            fullDamage: false,
            damagedNodes: [],
            boundingRect: null,
        };
    }
    const currentSeq = t.seq;
    if (currentSeq <= sinceSeq) {
        return {
            sinceSeq,
            currentSeq,
            hasDamage: false,
            fullDamage: false,
            damagedNodes: [],
            boundingRect: null,
        };
    }
    const isExcluded = (node, nodeId) => {
        if (excludeNodeId === null || excludeNodeId === undefined) return false;
        if (nodeId === excludeNodeId) return true;
        let cur = node;
        while (cur) {
            if (t.getNodeId(cur) === excludeNodeId) return true;
            cur = cur.parentElement;
        }
        return false;
    };
    const unionRect = (a, b) => {
        if (!a || (a.width <= 0 && a.height <= 0)) return b;
        if (!b || (b.width <= 0 && b.height <= 0)) return a;
        const minX = Math.min(a.x, b.x);
        const minY = Math.min(a.y, b.y);
        const maxX = Math.max(a.x + a.width, b.x + b.width);
        const maxY = Math.max(a.y + a.height, b.y + b.height);
        return { x: minX, y: minY, width: Math.max(0, maxX - minX), height: Math.max(0, maxY - minY) };
    };
    const fullDamage = t.truncatedBefore > 0 && sinceSeq < t.truncatedBefore;
    const byNode = new Map();
    for (const e of t.log) {
        if (e.seq <= sinceSeq) continue;
        if (isExcluded(e.node, e.nodeId)) continue;
        const prev = byNode.get(e.nodeId);
        if (!prev || e.seq > prev.seq) {
            byNode.set(e.nodeId, {
                nodeId: e.nodeId,
                seq: e.seq,
                node: e.node,
                prevRect: prev ? unionRect(prev.prevRect, e.prevRect) : e.prevRect,
            });
        }
    }
    const damagedNodes = [];
    let boundingRect = fullDamage
        ? { x: 0, y: 0, width: window.innerWidth || 0, height: window.innerHeight || 0 }
        : null;
    for (const item of byNode.values()) {
        const el = item.node && item.node.nodeType === 1 ? item.node : (item.node && item.node.parentElement);
        const cr = (el && el.isConnected && typeof el.getBoundingClientRect === 'function')
            ? el.getBoundingClientRect()
            : null;
        const curRect = cr ? { x: cr.x, y: cr.y, width: cr.width, height: cr.height } : null;
        const rect = unionRect(item.prevRect, curRect) || { x: 0, y: 0, width: 0, height: 0 };
        if (rect.width > 0 || rect.height > 0) {
            boundingRect = unionRect(boundingRect, rect);
        }
        damagedNodes.push({
            nodeId: item.nodeId,
            seq: item.seq,
            x: rect.x,
            y: rect.y,
            width: rect.width,
            height: rect.height,
        });
    }
    return {
        sinceSeq,
        currentSeq,
        hasDamage: fullDamage || damagedNodes.length > 0,
        fullDamage,
        damagedNodes,
        boundingRect,
    };
}"#;

/// In-process zero-copy Rust `BrowserEngine` implementation (`--browser builtin`).
#[cfg(feature = "builtin")]
pub struct BuiltinEngine {
    inner: Arc<papz_builtin::BuiltinBrowser>,
}

#[cfg(feature = "builtin")]
impl BuiltinEngine {
    pub fn new(cfg: papz_builtin::BuiltinConfig) -> Self {
        Self {
            inner: Arc::new(papz_builtin::BuiltinBrowser::new(cfg)),
        }
    }
}

#[cfg(feature = "builtin")]
impl BrowserEngine for BuiltinEngine {
    fn kind(&self) -> BrowserKind {
        BrowserKind::Builtin
    }

    fn browser_version(&self, _timeout: Duration) -> EngineFuture<'_, String> {
        let ver = self.inner.version_string();
        Box::pin(async move { Ok(ver) })
    }

    fn navigate<'a>(
        &'a self,
        tab: &'a str,
        url: &'a str,
        timeout: Duration,
    ) -> EngineFuture<'a, NavigateResult> {
        Box::pin(async move {
            let error_text = self.inner.navigate(tab, url, timeout).await?;
            Ok(NavigateResult {
                is_document_load: error_text.is_none(),
                error_text,
            })
        })
    }

    fn navigate_back<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, bool> {
        Box::pin(async move { self.inner.navigate_back(tab, timeout).await })
    }

    fn navigate_forward<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, bool> {
        Box::pin(async move { self.inner.navigate_forward(tab, timeout).await })
    }

    fn reload<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, ()> {
        Box::pin(async move { self.inner.reload(tab, timeout).await })
    }

    fn evaluate<'a>(
        &'a self,
        tab: &'a str,
        expression: &'a str,
        _await_promise: bool,
        timeout: Duration,
    ) -> EngineFuture<'a, EvalOutcome> {
        Box::pin(async move {
            let out = self.inner.evaluate_js(tab, expression, timeout).await?;
            Ok(EvalOutcome {
                value: out.value,
                undefined: out.undefined,
                description: out.description,
                exception: out.exception,
            })
        })
    }

    fn capture_screenshot<'a>(
        &'a self,
        tab: &'a str,
        _req: ScreenshotRequest,
        timeout: Duration,
    ) -> EngineFuture<'a, Vec<u8>> {
        Box::pin(async move { self.inner.capture_png_async(tab, timeout).await })
    }

    fn set_viewport<'a>(
        &'a self,
        tab: &'a str,
        width: u32,
        height: u32,
        _timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        self.inner.set_viewport(tab, width, height);
        Box::pin(async move { Ok(()) })
    }

    fn emulate_media<'a>(
        &'a self,
        tab: &'a str,
        req: MediaEmulationRequest,
        _timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        let is_print = req
            .media
            .as_deref()
            .map(|m| m.eq_ignore_ascii_case("print"));
        let dark_mode = req
            .color_scheme
            .as_deref()
            .map(|c| c.eq_ignore_ascii_case("dark"));
        let reduced_motion = req
            .reduced_motion
            .as_deref()
            .map(|r| r.eq_ignore_ascii_case("reduce"));
        self.inner
            .set_media_emulation(tab, is_print, dark_mode, reduced_motion);
        Box::pin(async move { Ok(()) })
    }

    fn dispatch_mouse<'a>(
        &'a self,
        tab: &'a str,
        ev: MouseEvent,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            match ev.kind {
                MouseEventType::Released => {
                    self.inner.click_at(tab, ev.x, ev.y, timeout).await?;
                }
                MouseEventType::Wheel => {
                    self.inner.scroll_by(
                        tab,
                        ev.delta_x.unwrap_or(0.0),
                        ev.delta_y.unwrap_or(0.0),
                    );
                }
                MouseEventType::Moved | MouseEventType::Pressed => {}
            }
            Ok(())
        })
    }

    fn dispatch_key<'a>(
        &'a self,
        tab: &'a str,
        ev: KeyEvent,
        _timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            if matches!(ev.kind, KeyEventType::KeyDown | KeyEventType::Char) {
                if let Some(ref txt) = ev.text {
                    if !txt.is_empty() && txt != "\r" {
                        self.inner.insert_text(tab, txt).await?;
                        return Ok(());
                    }
                }
                self.inner.dispatch_key_name(tab, &ev.key).await?;
            }
            Ok(())
        })
    }

    fn insert_text<'a>(
        &'a self,
        tab: &'a str,
        text: &'a str,
        _timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move { self.inner.insert_text(tab, text).await })
    }

    fn handle_dialog<'a>(
        &'a self,
        _tab: &'a str,
        _accept: bool,
        _prompt_text: Option<&'a str>,
        _timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move { Ok(()) })
    }

    fn get_cookies<'a>(
        &'a self,
        _tab: &'a str,
        _timeout: Duration,
    ) -> EngineFuture<'a, Vec<Value>> {
        let cookies = self.inner.list_cookies_json();
        Box::pin(async move { Ok(cookies) })
    }

    fn set_cookie<'a>(
        &'a self,
        tab: &'a str,
        cookie: Value,
        _timeout: Duration,
    ) -> EngineFuture<'a, bool> {
        let ok = self.inner.set_cookie_json(tab, &cookie);
        Box::pin(async move { Ok(ok) })
    }

    fn delete_cookies<'a>(
        &'a self,
        _tab: &'a str,
        name: &'a str,
        domain: Option<&'a str>,
        path: Option<&'a str>,
        _timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        self.inner.delete_cookies(name, domain, path);
        Box::pin(async move { Ok(()) })
    }

    fn clear_cookies<'a>(&'a self, _tab: &'a str, _timeout: Duration) -> EngineFuture<'a, ()> {
        self.inner.clear_cookies();
        Box::pin(async move { Ok(()) })
    }

    fn set_offline<'a>(
        &'a self,
        tab: &'a str,
        offline: bool,
        _timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        self.inner.set_offline(tab, offline);
        Box::pin(async move { Ok(()) })
    }

    fn print_to_pdf<'a>(
        &'a self,
        tab: &'a str,
        _print_background: bool,
        _prefer_css_page_size: bool,
        _timeout: Duration,
    ) -> EngineFuture<'a, Vec<u8>> {
        Box::pin(async move { self.inner.print_to_pdf(tab) })
    }

    fn get_tab_metadata<'a>(
        &'a self,
        tab: &'a str,
        _timeout: Duration,
    ) -> EngineFuture<'a, TabMetadata> {
        let (url, title) = self.inner.tab_metadata(tab);
        Box::pin(async move { Ok(TabMetadata { url, title }) })
    }

    fn create_engine_tab<'a>(
        &'a self,
        width: u32,
        height: u32,
        _timeout: Duration,
    ) -> Option<EngineFuture<'a, String>> {
        let id = self.inner.create_tab(width, height);
        Some(Box::pin(async move { Ok(id) }))
    }

    fn close_engine_tab<'a>(
        &'a self,
        tab: &'a str,
        _timeout: Duration,
    ) -> Option<EngineFuture<'a, ()>> {
        self.inner.close_tab(tab);
        Some(Box::pin(async move { Ok(()) }))
    }

    fn native_snapshot_yaml<'a>(
        &'a self,
        tab: &'a str,
        target: Option<&'a str>,
        max_depth: Option<usize>,
        boxes: bool,
        preserve_refs: bool,
        include_hidden: bool,
    ) -> Option<EngineFuture<'a, String>> {
        Some(Box::pin(async move {
            self.inner.snapshot_yaml_with_options(
                tab,
                target,
                max_depth,
                boxes,
                preserve_refs,
                include_hidden,
            )
        }))
    }

    fn native_actionable_box<'a>(
        &'a self,
        tab: &'a str,
        target: &'a str,
        require_enabled: bool,
    ) -> Option<EngineFuture<'a, (f64, f64, f64, f64)>> {
        Some(Box::pin(async move {
            self.inner.actionable_box(tab, target, require_enabled)
        }))
    }

    fn drain_telemetry(&self, tab: &str) -> EngineTelemetry {
        let console = self.inner.drain_console_logs(tab);
        let network = self
            .inner
            .drain_network_exchanges()
            .into_iter()
            .map(|r| EngineNetworkRecord {
                method: r.method,
                url: r.url,
                status: r.status,
                status_text: r.status_text,
                content_type: r.content_type,
                protocol: r.protocol,
                decoded_bytes: r.decoded_bytes,
            })
            .collect();
        EngineTelemetry { console, network }
    }

    fn page_state<'a>(&'a self, tab: &'a str, _timeout: Duration) -> EngineFuture<'a, Value> {
        let st = self.inner.state(tab);
        Box::pin(async move {
            Ok(json!({
                "url": st.url,
                "title": st.title,
                "mutationSeq": st.mutation_seq,
                "scrollX": st.scroll_x,
                "scrollY": st.scroll_y,
            }))
        })
    }

    fn paint_damage_since<'a>(
        &'a self,
        tab: &'a str,
        since_seq: u64,
        exclude_node_id: Option<u32>,
        _timeout: Duration,
    ) -> EngineFuture<'a, Value> {
        let res = self.inner.paint_damage_since(tab, since_seq, exclude_node_id);
        Box::pin(async move {
            let report = res?;
            let nodes: Vec<Value> = report
                .damaged_nodes
                .into_iter()
                .map(|n| {
                    json!({
                        "nodeId": n.node_id,
                        "seq": n.seq,
                        "x": n.x,
                        "y": n.y,
                        "width": n.width,
                        "height": n.height,
                    })
                })
                .collect();
            let bounding_rect = report.bounding_rect.map(|r| {
                json!({
                    "x": r.x,
                    "y": r.y,
                    "width": r.width,
                    "height": r.height,
                })
            });
            Ok(json!({
                "sinceSeq": report.since_seq,
                "currentSeq": report.current_seq,
                "hasDamage": report.has_damage,
                "fullDamage": report.full_damage,
                "damagedNodes": nodes,
                "boundingRect": bounding_rect,
            }))
        })
    }

    fn query_ax<'a>(
        &'a self,
        tab: &'a str,
        filter: &'a EngineAxQueryFilter,
        _timeout: Duration,
    ) -> EngineFuture<'a, Value> {
        let dom_filter = papz_builtin::AxQueryFilter {
            role: filter.role.clone(),
            name: filter.name.clone(),
            exact_name: filter.exact_name,
            checked: filter.checked,
            disabled: filter.disabled,
            expanded: filter.expanded,
            selected: filter.selected,
            focused: filter.focused,
            limit: filter.limit.clamp(1, MAX_QUERY_AX_LIMIT),
            include_hidden: filter.include_hidden,
        };
        let res = self.inner.query_ax(tab, &dom_filter);
        Box::pin(async move {
            let outcome = res?;
            Ok(crate::tools::ax_query::normalize_builtin_ax_outcome(outcome))
        })
    }
}

/// First `BrowserEngine` implementation: direct Chromium Chrome DevTools Protocol (CDP).
pub struct CdpEngine {
    cdp: Arc<CdpClient>,
}

impl CdpEngine {
    pub fn new(cdp: Arc<CdpClient>) -> Self {
        Self { cdp }
    }
}

impl BrowserEngine for CdpEngine {
    fn kind(&self) -> BrowserKind {
        BrowserKind::Chromium
    }

    fn as_cdp(&self) -> Option<&Arc<CdpClient>> {
        Some(&self.cdp)
    }

    fn browser_version(&self, timeout: Duration) -> EngineFuture<'_, String> {
        Box::pin(async move {
            let res = self
                .cdp
                .call(None, "Browser.getVersion", json!({}), timeout)
                .await?;
            Ok(res
                .get("product")
                .and_then(Value::as_str)
                .unwrap_or("Chromium")
                .to_string())
        })
    }

    fn navigate<'a>(
        &'a self,
        tab: &'a str,
        url: &'a str,
        timeout: Duration,
    ) -> EngineFuture<'a, NavigateResult> {
        Box::pin(async move {
            let res = self
                .cdp
                .call(Some(tab), "Page.navigate", json!({ "url": url }), timeout)
                .await?;
            let error_text = res
                .get("errorText")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let is_document_load = res
                .get("loaderId")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            Ok(NavigateResult {
                error_text,
                is_document_load,
            })
        })
    }

    fn navigate_back<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, bool> {
        Box::pin(async move { navigate_history_delta(&self.cdp, tab, -1, timeout).await })
    }

    fn navigate_forward<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, bool> {
        Box::pin(async move { navigate_history_delta(&self.cdp, tab, 1, timeout).await })
    }

    fn reload<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            self.cdp
                .call(Some(tab), "Page.reload", json!({}), timeout)
                .await?;
            Ok(())
        })
    }

    fn evaluate<'a>(
        &'a self,
        tab: &'a str,
        expression: &'a str,
        await_promise: bool,
        timeout: Duration,
    ) -> EngineFuture<'a, EvalOutcome> {
        Box::pin(async move {
            let res = self
                .cdp
                .call(
                    Some(tab),
                    "Runtime.evaluate",
                    json!({
                        "expression": expression,
                        "awaitPromise": await_promise,
                        "returnByValue": true
                    }),
                    timeout,
                )
                .await?;
            if let Some(exc) = res.get("exceptionDetails") {
                let desc = exc
                    .pointer("/exception/description")
                    .and_then(Value::as_str)
                    .or_else(|| exc.get("text").and_then(Value::as_str))
                    .unwrap_or("JavaScript evaluation threw an exception")
                    .to_string();
                return Ok(EvalOutcome {
                    value: None,
                    undefined: false,
                    description: None,
                    exception: Some(desc),
                });
            }
            let result_obj = &res["result"];
            let undefined = result_obj.get("type").and_then(Value::as_str) == Some("undefined");
            Ok(EvalOutcome {
                value: result_obj.get("value").cloned(),
                undefined,
                description: result_obj
                    .get("description")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                exception: None,
            })
        })
    }

    fn capture_screenshot<'a>(
        &'a self,
        tab: &'a str,
        req: ScreenshotRequest,
        timeout: Duration,
    ) -> EngineFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let transparent = req.omit_background && req.format != "jpeg";
            if transparent {
                let _ = self
                    .cdp
                    .call(
                        Some(tab),
                        "Emulation.setDefaultBackgroundColorOverride",
                        json!({ "color": { "r": 0, "g": 0, "b": 0, "a": 0 } }),
                        timeout,
                    )
                    .await;
            }

            let mut params = json!({
                "format": req.format,
                "fromSurface": true,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(q) = req.quality {
                    obj.insert("quality".to_string(), json!(q));
                }
                if req.full_page {
                    obj.insert("captureBeyondViewport".to_string(), json!(true));
                }
                if let Some(c) = req.clip {
                    obj.insert(
                        "clip".to_string(),
                        json!({
                            "x": c.x,
                            "y": c.y,
                            "width": c.width,
                            "height": c.height,
                            "scale": c.scale
                        }),
                    );
                }
            }

            let shot_res = self
                .cdp
                .call(Some(tab), "Page.captureScreenshot", params, timeout)
                .await;

            if transparent {
                let _ = self
                    .cdp
                    .call(
                        Some(tab),
                        "Emulation.setDefaultBackgroundColorOverride",
                        json!({}),
                        timeout,
                    )
                    .await;
            }

            let shot = shot_res?;
            let b64 = shot
                .get("data")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("Page.captureScreenshot returned no image data"))?;
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .context("failed to decode base64 screenshot from CDP")
        })
    }

    fn set_viewport<'a>(
        &'a self,
        tab: &'a str,
        width: u32,
        height: u32,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            self.cdp
                .call(
                    Some(tab),
                    "Emulation.setDeviceMetricsOverride",
                    json!({
                        "width": width,
                        "height": height,
                        "deviceScaleFactor": 1,
                        "mobile": false
                    }),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn emulate_media<'a>(
        &'a self,
        tab: &'a str,
        req: MediaEmulationRequest,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let mut features: Vec<Value> = Vec::new();
            if let Some(ref v) = req.color_scheme {
                features.push(json!({ "name": "prefers-color-scheme", "value": v }));
            }
            if let Some(ref v) = req.reduced_motion {
                features.push(json!({ "name": "prefers-reduced-motion", "value": v }));
            }
            if let Some(ref v) = req.forced_colors {
                features.push(json!({ "name": "forced-colors", "value": v }));
            }
            if let Some(ref v) = req.contrast {
                features.push(json!({ "name": "prefers-contrast", "value": v }));
            }
            self.cdp
                .call(
                    Some(tab),
                    "Emulation.setEmulatedMedia",
                    json!({
                        "media": req.media.as_deref().unwrap_or(""),
                        "features": features,
                    }),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn dispatch_mouse<'a>(
        &'a self,
        tab: &'a str,
        ev: MouseEvent,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let ev_type = match ev.kind {
                MouseEventType::Moved => "mouseMoved",
                MouseEventType::Pressed => "mousePressed",
                MouseEventType::Released => "mouseReleased",
                MouseEventType::Wheel => "mouseWheel",
            };
            let mut params = json!({
                "type": ev_type,
                "x": ev.x,
                "y": ev.y,
                "modifiers": ev.modifiers,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(btn) = ev.button {
                    obj.insert("button".to_string(), json!(btn));
                }
                if let Some(btns) = ev.buttons {
                    obj.insert("buttons".to_string(), json!(btns));
                }
                if let Some(cc) = ev.click_count {
                    obj.insert("clickCount".to_string(), json!(cc));
                }
                if let Some(dx) = ev.delta_x {
                    obj.insert("deltaX".to_string(), json!(dx));
                }
                if let Some(dy) = ev.delta_y {
                    obj.insert("deltaY".to_string(), json!(dy));
                }
            }
            self.cdp
                .call(Some(tab), "Input.dispatchMouseEvent", params, timeout)
                .await?;
            Ok(())
        })
    }

    fn dispatch_key<'a>(
        &'a self,
        tab: &'a str,
        ev: KeyEvent,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let ev_type = match ev.kind {
                KeyEventType::RawKeyDown => "rawKeyDown",
                KeyEventType::KeyDown => "keyDown",
                KeyEventType::KeyUp => "keyUp",
                KeyEventType::Char => "char",
            };
            let mut params = json!({
                "type": ev_type,
                "key": ev.key,
                "code": ev.code,
                "modifiers": ev.modifiers,
                "windowsVirtualKeyCode": ev.windows_vk,
                "nativeVirtualKeyCode": ev.windows_vk,
            });
            if let Some(text) = ev.text {
                if let Some(obj) = params.as_object_mut() {
                    obj.insert("text".to_string(), json!(text));
                    obj.insert("unmodifiedText".to_string(), json!(text));
                }
            }
            self.cdp
                .call(Some(tab), "Input.dispatchKeyEvent", params, timeout)
                .await?;
            Ok(())
        })
    }

    fn insert_text<'a>(
        &'a self,
        tab: &'a str,
        text: &'a str,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            self.cdp
                .call(
                    Some(tab),
                    "Input.insertText",
                    json!({ "text": text }),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn handle_dialog<'a>(
        &'a self,
        tab: &'a str,
        accept: bool,
        prompt_text: Option<&'a str>,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let mut params = json!({ "accept": accept });
            if let Some(txt) = prompt_text {
                if let Some(obj) = params.as_object_mut() {
                    obj.insert("promptText".to_string(), json!(txt));
                }
            }
            self.cdp
                .call(Some(tab), "Page.handleJavaScriptDialog", params, timeout)
                .await?;
            Ok(())
        })
    }

    fn get_cookies<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, Vec<Value>> {
        Box::pin(async move {
            let res = self
                .cdp
                .call(Some(tab), "Network.getAllCookies", json!({}), timeout)
                .await?;
            Ok(res
                .get("cookies")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default())
        })
    }

    fn set_cookie<'a>(
        &'a self,
        tab: &'a str,
        cookie: Value,
        timeout: Duration,
    ) -> EngineFuture<'a, bool> {
        Box::pin(async move {
            let res = self
                .cdp
                .call(Some(tab), "Network.setCookie", cookie, timeout)
                .await?;
            Ok(res.get("success").and_then(Value::as_bool) != Some(false))
        })
    }

    fn delete_cookies<'a>(
        &'a self,
        tab: &'a str,
        name: &'a str,
        domain: Option<&'a str>,
        path: Option<&'a str>,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let mut params = json!({ "name": name });
            if let Some(obj) = params.as_object_mut() {
                if let Some(d) = domain {
                    obj.insert("domain".to_string(), json!(d));
                }
                if let Some(p) = path {
                    obj.insert("path".to_string(), json!(p));
                }
            }
            self.cdp
                .call(Some(tab), "Network.deleteCookies", params, timeout)
                .await?;
            Ok(())
        })
    }

    fn clear_cookies<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            self.cdp
                .call(Some(tab), "Network.clearBrowserCookies", json!({}), timeout)
                .await?;
            Ok(())
        })
    }

    fn set_offline<'a>(
        &'a self,
        tab: &'a str,
        offline: bool,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            self.cdp
                .call(
                    Some(tab),
                    "Network.emulateNetworkConditions",
                    json!({
                        "offline": offline,
                        "latency": 0,
                        "downloadThroughput": -1,
                        "uploadThroughput": -1
                    }),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn print_to_pdf<'a>(
        &'a self,
        tab: &'a str,
        print_background: bool,
        prefer_css_page_size: bool,
        timeout: Duration,
    ) -> EngineFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let res = self
                .cdp
                .call(
                    Some(tab),
                    "Page.printToPDF",
                    json!({
                        "printBackground": print_background,
                        "preferCSSPageSize": prefer_css_page_size
                    }),
                    timeout,
                )
                .await?;
            let b64 = res
                .get("data")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("Page.printToPDF returned no PDF data"))?;
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .context("failed to decode base64 PDF from CDP")
        })
    }

    fn get_tab_metadata<'a>(
        &'a self,
        tab: &'a str,
        timeout: Duration,
    ) -> EngineFuture<'a, TabMetadata> {
        Box::pin(async move {
            let out = self
                .evaluate(
                    tab,
                    "({ url: window.location.href, title: document.title })",
                    false,
                    timeout,
                )
                .await?;
            let val = out.value.unwrap_or_else(|| json!({}));
            Ok(TabMetadata {
                url: val
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                title: val
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            })
        })
    }

    fn query_ax<'a>(
        &'a self,
        tab: &'a str,
        filter: &'a EngineAxQueryFilter,
        timeout: Duration,
    ) -> EngineFuture<'a, Value> {
        Box::pin(async move {
            // 1. Best-effort enable Accessibility domain on the target session.
            let _ = self
                .cdp
                .call(Some(tab), "Accessibility.enable", json!({}), timeout)
                .await;

            // 2. Prefer `Accessibility.queryAXTree` when `role` or exact `name` is provided
            //    (Chromium matches `accessibleName` strictly, so substring `name` falls back to
            //    filtered `Accessibility.getFullAXTree`).
            let can_use_query_ax = filter.role.is_some()
                || (filter.name.is_some() && filter.exact_name);
            let mut raw_nodes: Option<Vec<Value>> = None;
            let mut source = "cdp-getFullAXTree";

            if can_use_query_ax {
                if let Ok(doc) = self
                    .cdp
                    .call(Some(tab), "DOM.getDocument", json!({ "depth": 0 }), timeout)
                    .await
                {
                    let root_backend = doc.pointer("/root/backendNodeId").and_then(Value::as_i64);
                    let root_node_id = doc.pointer("/root/nodeId").and_then(Value::as_i64);
                    let mut params = serde_json::Map::new();
                    if let Some(bid) = root_backend {
                        params.insert("backendNodeId".to_string(), json!(bid));
                    } else if let Some(nid) = root_node_id {
                        params.insert("nodeId".to_string(), json!(nid));
                    }
                    if let Some(ref role) = filter.role {
                        params.insert("role".to_string(), json!(role.to_ascii_lowercase()));
                    }
                    if filter.exact_name {
                        if let Some(ref name) = filter.name {
                            params.insert("accessibleName".to_string(), json!(name));
                        }
                    }
                    if params.contains_key("backendNodeId") || params.contains_key("nodeId") {
                        if let Ok(res) = self
                            .cdp
                            .call(
                                Some(tab),
                                "Accessibility.queryAXTree",
                                Value::Object(params),
                                timeout,
                            )
                            .await
                        {
                            if let Some(arr) = res.get("nodes").and_then(Value::as_array) {
                                raw_nodes = Some(arr.clone());
                                source = "cdp-queryAXTree";
                            }
                        }
                    }
                }
            }

            // 3. Fallback to `Accessibility.getFullAXTree` when `queryAXTree` is unsupported or
            //    not applicable (e.g., state-only or substring name filter).
            let raw_nodes = match raw_nodes {
                Some(n) => n,
                None => {
                    let res = self
                        .cdp
                        .call(Some(tab), "Accessibility.getFullAXTree", json!({}), timeout)
                        .await?;
                    res.get("nodes")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default()
                }
            };

            // 4. First-pass filter to identify matched backendDOMNodeIds, then enrich tag/bounds
            //    for the capped result set so giant trees never trigger unbounded CDP round-trips.
            let empty_meta = std::collections::HashMap::new();
            let prelim = crate::tools::ax_query::normalize_cdp_ax_nodes(
                &raw_nodes,
                filter,
                &empty_meta,
                source,
            );
            let mut dom_meta = std::collections::HashMap::new();
            if let Some(matched) = prelim.get("nodes").and_then(Value::as_array) {
                for node in matched.iter().take(filter.limit.clamp(1, MAX_QUERY_AX_LIMIT)) {
                    let Some(bid) = node.get("nodeId").and_then(Value::as_i64) else {
                        continue;
                    };
                    if bid <= 0 || dom_meta.contains_key(&bid) {
                        continue;
                    }
                    let mut entry = crate::tools::ax_query::CdpNodeDomMeta::default();
                    if let Ok(desc) = self
                        .cdp
                        .call(
                            Some(tab),
                            "DOM.describeNode",
                            json!({ "backendNodeId": bid }),
                            timeout,
                        )
                        .await
                    {
                        entry.tag = desc
                            .pointer("/node/localName")
                            .or_else(|| desc.pointer("/node/nodeName"))
                            .and_then(Value::as_str)
                            .map(str::to_ascii_lowercase)
                            .filter(|s| !s.is_empty());
                    }
                    if let Ok(bm) = self
                        .cdp
                        .call(
                            Some(tab),
                            "DOM.getBoxModel",
                            json!({ "backendNodeId": bid }),
                            timeout,
                        )
                        .await
                    {
                        if let Some(quad) = bm
                            .pointer("/model/border")
                            .or_else(|| bm.pointer("/model/content"))
                            .and_then(Value::as_array)
                        {
                            if quad.len() >= 8 {
                                let xs = [
                                    quad[0].as_f64().unwrap_or(0.0),
                                    quad[2].as_f64().unwrap_or(0.0),
                                    quad[4].as_f64().unwrap_or(0.0),
                                    quad[6].as_f64().unwrap_or(0.0),
                                ];
                                let ys = [
                                    quad[1].as_f64().unwrap_or(0.0),
                                    quad[3].as_f64().unwrap_or(0.0),
                                    quad[5].as_f64().unwrap_or(0.0),
                                    quad[7].as_f64().unwrap_or(0.0),
                                ];
                                let min_x = xs.into_iter().fold(f64::INFINITY, f64::min);
                                let max_x = xs.into_iter().fold(f64::NEG_INFINITY, f64::max);
                                let min_y = ys.into_iter().fold(f64::INFINITY, f64::min);
                                let max_y = ys.into_iter().fold(f64::NEG_INFINITY, f64::max);
                                let w = (max_x - min_x).max(0.0);
                                let h = (max_y - min_y).max(0.0);
                                if w > 0.0 || h > 0.0 {
                                    entry.bounds = Some(json!({
                                        "x": min_x,
                                        "y": min_y,
                                        "width": w,
                                        "height": h,
                                    }));
                                }
                            }
                        }
                    }
                    if entry.tag.is_some() || entry.bounds.is_some() {
                        dom_meta.insert(bid, entry);
                    }
                }
            }

            Ok(crate::tools::ax_query::normalize_cdp_ax_nodes(
                &raw_nodes,
                filter,
                &dom_meta,
                source,
            ))
        })
    }
}

async fn navigate_history_delta(
    cdp: &CdpClient,
    tab: &str,
    delta: isize,
    timeout: Duration,
) -> Result<bool> {
    let hist = cdp
        .call(Some(tab), "Page.getNavigationHistory", json!({}), timeout)
        .await?;
    let current = hist
        .get("currentIndex")
        .and_then(Value::as_i64)
        .unwrap_or(0) as isize;
    let entries = hist
        .get("entries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let target_idx = current + delta;
    if target_idx < 0 || (target_idx as usize) >= entries.len() {
        return Ok(false);
    }
    let Some(entry_id) = entries[target_idx as usize]
        .get("id")
        .and_then(Value::as_i64)
    else {
        return Ok(false);
    };
    cdp.call(
        Some(tab),
        "Page.navigateToHistoryEntry",
        json!({ "entryId": entry_id }),
        timeout,
    )
    .await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_browser_kind_aliases_and_reports_capabilities() {
        assert_eq!(BrowserKind::default(), BrowserKind::Builtin);
        assert_eq!(
            "builtin".parse::<BrowserKind>().unwrap(),
            BrowserKind::Builtin
        );
        assert_eq!(
            "chromium".parse::<BrowserKind>().unwrap(),
            BrowserKind::Chromium
        );
        assert_eq!(
            "chrome".parse::<BrowserKind>().unwrap(),
            BrowserKind::Chromium
        );
        assert_eq!(
            "msedge".parse::<BrowserKind>().unwrap(),
            BrowserKind::Chromium
        );
        assert_eq!(
            "firefox".parse::<BrowserKind>().unwrap(),
            BrowserKind::Firefox
        );
        assert_eq!(
            "webkit".parse::<BrowserKind>().unwrap(),
            BrowserKind::WebKit
        );
        assert_eq!(
            "safari".parse::<BrowserKind>().unwrap(),
            BrowserKind::WebKit
        );
        assert_eq!("servo".parse::<BrowserKind>().unwrap(), BrowserKind::Servo);
        assert!("netscape".parse::<BrowserKind>().is_err());

        let wk = EngineCapabilities::for_kind(BrowserKind::WebKit);
        assert!(!wk.pdf);
        assert!(!wk.tracing);
        assert!(!wk.emulate_media);
        assert!(EngineCapabilities::require(wk.pdf, "pdf export", BrowserKind::WebKit).is_err());

        let cr = EngineCapabilities::for_kind(BrowserKind::Chromium);
        assert!(cr.pdf && cr.tracing && cr.screencast_video && cr.oopif_auto_attach);
        assert!(EngineCapabilities::require(cr.tracing, "tracing", BrowserKind::Chromium).is_ok());
    }
}
