//! In-process demand-driven zero-copy Rust browser engine (`papz-builtin`).
//!
//! - Stage 1 (Always-on): `papz-wire` HTTP/1.1 + ALPN HTTP/2 + `sqwsh` `dcz`/`dcb`/`zstd`/`br`
//!   + `papz-dom` `u32` Arena & 16B `ByteView` + persistent per-tab QuickJS-ng (`rquickjs`) worker
//!     with `fetch()` & `WebSocket` + zero-JSON native ARIA YAML snapshots.
//! - Stage 2 (On-demand): CSS specificity/custom-var/`@media` cascade + `TaffyArenaTree`
//!   Block/Flexbox/Grid + SFNT typography metrics + 64-byte image header probes (`0` RGBA buffers).
//! - Stage 3 (On-demand): `64x64` dirty-tile RGBA PNG rasterizer & selectable vector PDF 1.7 emitter.

#![forbid(unsafe_code)]

#[cfg(feature = "quickjs")]
mod js_worker;

use anyhow::{anyhow, Result};
#[cfg(feature = "quickjs")]
use js_worker::TabJsWorker;
pub use papz_dom::{AxNodeStates, AxQueryFilter, AxQueryNode, AxQueryOutcome, InlineEvictionStats};
use papz_dom::{decode_html_bytes, encode_urlencoded_pairs, ArenaDom, TagAtom, NONE_ID};
use papz_layout::{probe_image_dimensions, LayoutRect};
use papz_math::{lz4_compress_block, lz4_decompress_block};
use papz_paint::{
    decode_image_rgba, parse_svg_points, render_selectable_pdf, DecodedImage, ImageDecodeLimits,
    ImageFit, ImageScaling, PaintCommand, PaintImage, PaintSvg, SvgShape,
};
use papz_style::{parse_css_color, RgbaColor};
use papz_wire::security_headers::{
    is_blocked_mixed_content, verify_sri_integrity, CspPolicySet, FetchCredentials, FetchMode,
    ReferrerPolicy,
};
use papz_wire::{
    decode_data_url, resolve_url, StoredCookie, WireClient, WireClientConfig, WireExchangeRecord,
    WireFetchContext,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct BuiltinConfig {
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub max_dom_nodes: u32,
    pub js_heap_cap_bytes: usize,
    pub js_stack_cap_bytes: usize,
    pub js_timeout: Duration,
    pub idle_park_after_secs: u64,
    pub filter_hidden_prompt_injection: bool,
    pub isolate_origins: bool,
    pub storage_snapshot_path: Option<PathBuf>,
    pub wire: WireClientConfig,
}

impl Default for BuiltinConfig {
    fn default() -> Self {
        Self {
            viewport_width: 1280,
            viewport_height: 900,
            max_dom_nodes: 500_000,
            js_heap_cap_bytes: 32 * 1024 * 1024,
            js_stack_cap_bytes: 512 * 1024,
            js_timeout: Duration::from_secs(15),
            idle_park_after_secs: 30,
            filter_hidden_prompt_injection: true,
            isolate_origins: false,
            storage_snapshot_path: None,
            wire: WireClientConfig::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct JsEvalResult {
    pub value: Option<Value>,
    pub undefined: bool,
    pub description: Option<String>,
    pub exception: Option<String>,
    pub console_logs: Vec<(String, String)>,
}

/// Snapshot of a tab's lightweight runtime state without triggering rasterization or JS eval.
#[derive(Debug, Clone, PartialEq)]
pub struct TabRuntimeState {
    pub url: String,
    pub title: String,
    pub mutation_seq: u64,
    pub scroll_x: f64,
    pub scroll_y: f64,
}

/// Single damaged DOM node entry returned by `BuiltinBrowser::paint_damage_since`.
#[derive(Debug, Clone, PartialEq)]
pub struct DamagedNode {
    pub node_id: u32,
    pub seq: u64,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

/// Aggregated paint-damage report since a prior `mutation_seq` watermark.
#[derive(Debug, Clone, PartialEq)]
pub struct PaintDamageReport {
    pub since_seq: u64,
    pub current_seq: u64,
    pub has_damage: bool,
    pub full_damage: bool,
    pub damaged_nodes: Vec<DamagedNode>,
    pub bounding_rect: Option<LayoutRect>,
}

#[derive(Debug, Clone)]
pub(crate) struct HistoryEntry {
    pub(crate) url: String,
    pub(crate) state_json: String,
    pub(crate) doc_epoch: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct ParkedHtmlPayload {
    pub(crate) raw_len: usize,
    pub(crate) content_type: String,
    pub(crate) lz4_bytes: Vec<u8>,
    pub(crate) mutation_seq: u64,
    pub(crate) external_stylesheets: Vec<String>,
    pub(crate) intrinsic_dimensions: HashMap<u32, (f32, f32)>,
    pub(crate) form_values: HashMap<u32, String>,
    pub(crate) checked_states: HashMap<u32, bool>,
}

pub(crate) struct TabDocState {
    pub(crate) url: String,
    pub(crate) title: String,
    pub(crate) viewport_w: u32,
    pub(crate) viewport_h: u32,
    pub(crate) scroll_x: f64,
    pub(crate) scroll_y: f64,
    pub(crate) layout_dirty: bool,
    pub(crate) meta_revision: u32,
    pub(crate) max_dom_nodes: u32,
    pub(crate) last_active: Instant,
    pub(crate) raw_html_lz4: Option<(usize, String, Vec<u8>)>,
    pub(crate) parked: Option<ParkedHtmlPayload>,
    pub(crate) focused_node: Option<u32>,
    pub(crate) history: Vec<HistoryEntry>,
    pub(crate) history_idx: usize,
    pub(crate) current_doc_epoch: u64,
    pub(crate) session_storage: HashMap<String, HashMap<String, String>>,
    pub(crate) pending_form_submit: Option<(u32, Option<u32>)>,
    pub(crate) pending_history_nav_url: Option<String>,
    pub(crate) offline: bool,
    pub(crate) csp: CspPolicySet,
    pub(crate) referrer_policy: ReferrerPolicy,
    pub(crate) dom: ArenaDom,
    pub(crate) console_logs: Vec<(String, String)>,
}

impl TabDocState {
    fn new(width: u32, height: u32, max_nodes: u32) -> Self {
        Self {
            url: "about:blank".to_string(),
            title: String::new(),
            viewport_w: width,
            viewport_h: height,
            scroll_x: 0.0,
            scroll_y: 0.0,
            layout_dirty: true,
            meta_revision: 1,
            max_dom_nodes: max_nodes,
            last_active: Instant::now(),
            raw_html_lz4: None,
            parked: None,
            focused_node: None,
            history: vec![HistoryEntry {
                url: "about:blank".to_string(),
                state_json: "null".to_string(),
                doc_epoch: 0,
            }],
            history_idx: 0,
            current_doc_epoch: 0,
            session_storage: HashMap::new(),
            pending_form_submit: None,
            pending_history_nav_url: None,
            offline: false,
            csp: CspPolicySet::default(),
            referrer_policy: ReferrerPolicy::default(),
            dom: ArenaDom::parse_html(
                "<!doctype html><html><head></head><body></body></html>",
                max_nodes,
            ),
            console_logs: Vec::new(),
        }
    }

    pub(crate) fn touch_and_unpark(&mut self) {
        self.last_active = Instant::now();
        if let Some(payload) = self.parked.take() {
            if let Some(raw_html) = lz4_decompress_block(&payload.lz4_bytes, payload.raw_len) {
                let prev_media = self.dom.media;
                let mut restored = ArenaDom::parse_html_bytes(
                    &raw_html,
                    &payload.content_type,
                    self.max_dom_nodes,
                );
                restored.media = prev_media;
                restored.set_mutation_seq_base(payload.mutation_seq, false);
                restored.external_stylesheets = payload.external_stylesheets;
                restored.intrinsic_dimensions = payload.intrinsic_dimensions;
                restored.form_values = payload.form_values;
                restored.checked_states = payload.checked_states;
                self.dom = restored;
                self.layout_dirty = true;
                self.meta_revision = self.meta_revision.wrapping_add(1);
            }
        }
    }

    pub(crate) fn ensure_layout(&mut self) {
        self.touch_and_unpark();
        if self.layout_dirty {
            self.dom.viewport_scroll_y = self.scroll_y as f32;
            self.dom.compute_layout(self.viewport_w, self.viewport_h);
            self.layout_dirty = false;
        }
    }
}

struct BuiltinTab {
    doc: Arc<Mutex<TabDocState>>,
    #[cfg(feature = "quickjs")]
    js_worker: Mutex<Option<TabJsWorker>>,
    origin_wire: Mutex<Option<(String, Arc<WireClient>)>>,
}

impl BuiltinTab {
    fn new(width: u32, height: u32, max_nodes: u32) -> Self {
        Self {
            doc: Arc::new(Mutex::new(TabDocState::new(width, height, max_nodes))),
            #[cfg(feature = "quickjs")]
            js_worker: Mutex::new(None),
            origin_wire: Mutex::new(None),
        }
    }

    #[cfg(feature = "quickjs")]
    fn reset_js_worker(&self) {
        if let Ok(mut w) = self.js_worker.lock() {
            *w = None;
        }
    }
}

/// Bounded LRU cache of decoded Stage-3 RGBA8 `<img>` surfaces keyed by resolved URL.
struct DecodedImageCache {
    entries: HashMap<String, (u64, DecodedImage)>,
    total_bytes: usize,
    max_bytes: usize,
    max_entries: usize,
    seq: u64,
}

impl DecodedImageCache {
    fn new(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
            max_bytes,
            max_entries,
            seq: 0,
        }
    }

    fn get(&mut self, key: &str) -> Option<DecodedImage> {
        let next_seq = self.seq.wrapping_add(1);
        let entry = self.entries.get_mut(key)?;
        self.seq = next_seq;
        entry.0 = next_seq;
        Some(entry.1.clone())
    }

    fn insert(&mut self, key: String, img: DecodedImage) {
        let byte_len = img.byte_len();
        if byte_len == 0 || byte_len > self.max_bytes {
            return;
        }
        if let Some((_, prev)) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.byte_len());
        }
        while (self.total_bytes.saturating_add(byte_len) > self.max_bytes
            || self.entries.len() >= self.max_entries)
            && !self.entries.is_empty()
        {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, (stamp, _))| *stamp)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest_key {
                if let Some((_, evicted)) = self.entries.remove(&k) {
                    self.total_bytes = self.total_bytes.saturating_sub(evicted.byte_len());
                }
            } else {
                break;
            }
        }
        self.seq = self.seq.wrapping_add(1);
        self.total_bytes = self.total_bytes.saturating_add(byte_len);
        self.entries.insert(key, (self.seq, img));
    }

    fn stats(&self) -> (usize, usize) {
        (self.entries.len(), self.total_bytes)
    }
}

const IMAGE_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const IMAGE_CACHE_MAX_ENTRIES: usize = 128;

pub struct BuiltinBrowser {
    cfg: BuiltinConfig,
    wire: Arc<WireClient>,
    tabs: Mutex<HashMap<String, Arc<BuiltinTab>>>,
    image_cache: Mutex<DecodedImageCache>,
    next_tab_id: AtomicU64,
}

impl BuiltinBrowser {
    #[must_use]
    pub fn new(cfg: BuiltinConfig) -> Self {
        let base_wire = WireClient::new(cfg.wire.clone());
        let wire = Arc::new(match cfg.storage_snapshot_path {
            Some(ref path) => base_wire.with_fsst_disk_cache(path),
            None => base_wire,
        });
        Self {
            cfg,
            wire,
            tabs: Mutex::new(HashMap::new()),
            image_cache: Mutex::new(DecodedImageCache::new(
                IMAGE_CACHE_MAX_BYTES,
                IMAGE_CACHE_MAX_ENTRIES,
            )),
            next_tab_id: AtomicU64::new(1),
        }
    }

    /// Returns `(cached_image_count, total_cached_rgba_bytes)` for the decoded `<img>` cache.
    #[must_use]
    pub fn image_cache_stats(&self) -> (usize, usize) {
        self.image_cache
            .lock()
            .map(|c| c.stats())
            .unwrap_or((0, 0))
    }

    #[must_use]
    pub fn wire_client(&self) -> &Arc<WireClient> {
        &self.wire
    }

    /// Drains recorded wire HTTP/data/cache exchanges since last poll for `TabState::network`.
    #[must_use]
    pub fn drain_network_exchanges(&self) -> Vec<WireExchangeRecord> {
        self.wire.drain_exchanges()
    }

    /// Drains accumulated `console.{log,info,warn,error}` & uncaught JS error entries for `tab_id`.
    #[must_use]
    pub fn drain_console_logs(&self, tab_id: &str) -> Vec<(String, String)> {
        let Some(tab) = self.get_tab(tab_id) else {
            return Vec::new();
        };
        let Ok(mut doc) = tab.doc.lock() else {
            return Vec::new();
        };
        std::mem::take(&mut doc.console_logs)
    }

    #[must_use]
    pub fn version_string(&self) -> String {
        format!("papz-builtin/{}", env!("CARGO_PKG_VERSION"))
    }

    pub fn create_tab(&self, width: u32, height: u32) -> String {
        let id = format!(
            "builtin-tab-{}",
            self.next_tab_id.fetch_add(1, Ordering::Relaxed)
        );
        let w = if width > 0 {
            width
        } else {
            self.cfg.viewport_width
        };
        let h = if height > 0 {
            height
        } else {
            self.cfg.viewport_height
        };
        if let Ok(mut guard) = self.tabs.lock() {
            guard.insert(
                id.clone(),
                Arc::new(BuiltinTab::new(w, h, self.cfg.max_dom_nodes)),
            );
        }
        id
    }

    pub fn close_tab(&self, tab_id: &str) {
        if let Ok(mut guard) = self.tabs.lock() {
            guard.remove(tab_id);
        }
        self.wire.storage.flush();
    }

    /// Parks tabs that have been idle for at least `max_idle` (`[builtin] idle_park_after_secs`).
    /// Drops transient Stage-2 CSS/Taffy maps on all idle tabs, and swaps static non-JS `ArenaDom`
    /// heaps for a compact LZ4 block (`>4 GB/s` transparent rehydration on next access).
    #[must_use]
    pub fn park_idle_tabs(&self, max_idle: Duration) -> usize {
        let tabs_snapshot: Vec<Arc<BuiltinTab>> = self
            .tabs
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        let now = Instant::now();
        let mut parked_count = 0usize;

        for tab in tabs_snapshot {
            #[cfg(feature = "quickjs")]
            let has_js_worker = tab.js_worker.lock().is_ok_and(|w| w.is_some());
            #[cfg(not(feature = "quickjs"))]
            let has_js_worker = false;

            let Ok(mut doc) = tab.doc.lock() else {
                continue;
            };
            if doc.parked.is_some() || now.saturating_duration_since(doc.last_active) < max_idle {
                continue;
            }

            // Always reclaim derived Stage-2 layout/style maps and excess Vec capacity.
            doc.dom.computed_styles = HashMap::new();
            doc.dom.layout_boxes = HashMap::new();
            doc.dom.clear_layout_cache();
            doc.layout_dirty = true;
            doc.dom.slots.shrink_to_fit();
            doc.dom.attr_entries.shrink_to_fit();
            doc.dom.attr_spans.shrink_to_fit();
            doc.dom.text_views.shrink_to_fit();

            if !has_js_worker {
                if let Some((raw_len, ref ct, ref lz4_bytes)) = doc.raw_html_lz4 {
                    let payload = ParkedHtmlPayload {
                        raw_len,
                        content_type: ct.clone(),
                        lz4_bytes: lz4_bytes.clone(),
                        mutation_seq: doc.dom.mutation_seq,
                        external_stylesheets: std::mem::take(&mut doc.dom.external_stylesheets),
                        intrinsic_dimensions: std::mem::take(&mut doc.dom.intrinsic_dimensions),
                        form_values: std::mem::take(&mut doc.dom.form_values),
                        checked_states: std::mem::take(&mut doc.dom.checked_states),
                    };
                    let prev_media = doc.dom.media;
                    doc.dom = ArenaDom::new(64);
                    doc.dom.media = prev_media;
                    doc.parked = Some(payload);
                }
            }
            parked_count += 1;
        }
        parked_count
    }

    pub fn ensure_tab_exists(&self, tab_id: &str) {
        if let Ok(mut guard) = self.tabs.lock() {
            guard.entry(tab_id.to_string()).or_insert_with(|| {
                Arc::new(BuiltinTab::new(
                    self.cfg.viewport_width,
                    self.cfg.viewport_height,
                    self.cfg.max_dom_nodes,
                ))
            });
        }
    }

    /// Returns either the shared `WireClient` or, when `--isolate-origins` is active, a dedicated
    /// per-origin `WireClient` (isolated cookie jar, HTTP cache, and Web Storage) bound to `tab`.
    fn wire_for_tab(&self, tab: &Arc<BuiltinTab>, url: &str) -> Arc<WireClient> {
        if !self.cfg.isolate_origins {
            return Arc::clone(&self.wire);
        }
        let origin = papz_wire::ParsedUrl::parse_http(url)
            .map(|u| u.origin())
            .unwrap_or_else(|_| "null".to_string());
        if let Ok(mut guard) = tab.origin_wire.lock() {
            if let Some((ref cur_origin, ref client)) = *guard {
                if cur_origin == &origin {
                    return Arc::clone(client);
                }
            }
            let fresh = Arc::new(WireClient::new(self.cfg.wire.clone()));
            *guard = Some((origin, Arc::clone(&fresh)));
            return fresh;
        }
        Arc::clone(&self.wire)
    }

    fn get_tab(&self, tab_id: &str) -> Option<Arc<BuiltinTab>> {
        self.ensure_tab_exists(tab_id);
        let tab = self.tabs.lock().ok()?.get(tab_id).cloned()?;
        if let Ok(mut doc) = tab.doc.lock() {
            doc.touch_and_unpark();
        }
        Some(tab)
    }

    pub fn set_viewport(&self, tab_id: &str, width: u32, height: u32) {
        if let Some(tab) = self.get_tab(tab_id) {
            if let Ok(mut doc) = tab.doc.lock() {
                doc.viewport_w = width.clamp(64, 16_384);
                doc.viewport_h = height.clamp(64, 16_384);
                doc.layout_dirty = true;
                doc.meta_revision = doc.meta_revision.wrapping_add(1);
            }
        }
    }

    pub fn set_media_emulation(
        &self,
        tab_id: &str,
        is_print: Option<bool>,
        dark_mode: Option<bool>,
        reduced_motion: Option<bool>,
    ) {
        if let Some(tab) = self.get_tab(tab_id) {
            if let Ok(mut doc) = tab.doc.lock() {
                if let Some(p) = is_print {
                    doc.dom.media.is_print = p;
                }
                if let Some(d) = dark_mode {
                    doc.dom.media.dark_mode = d;
                }
                if let Some(r) = reduced_motion {
                    doc.dom.media.reduced_motion = r;
                }
                doc.layout_dirty = true;
            }
        }
    }

    pub fn set_offline(&self, tab_id: &str, offline: bool) {
        if let Some(tab) = self.get_tab(tab_id) {
            if let Ok(mut doc) = tab.doc.lock() {
                doc.offline = offline;
            }
        }
    }

    #[must_use]
    pub fn tab_metadata(&self, tab_id: &str) -> (String, String) {
        let Some(tab) = self.get_tab(tab_id) else {
            return ("about:blank".into(), String::new());
        };
        let Ok(doc) = tab.doc.lock() else {
            return ("about:blank".into(), String::new());
        };
        (doc.url.clone(), doc.title.clone())
    }

    /// Return `{ url, title, mutation_seq, scroll_x, scroll_y }` in O(1) without rasterization.
    #[must_use]
    pub fn state(&self, tab_id: &str) -> TabRuntimeState {
        let Some(tab) = self.get_tab(tab_id) else {
            return TabRuntimeState {
                url: "about:blank".into(),
                title: String::new(),
                mutation_seq: 0,
                scroll_x: 0.0,
                scroll_y: 0.0,
            };
        };
        let Ok(doc) = tab.doc.lock() else {
            return TabRuntimeState {
                url: "about:blank".into(),
                title: String::new(),
                mutation_seq: 0,
                scroll_x: 0.0,
                scroll_y: 0.0,
            };
        };
        TabRuntimeState {
            url: doc.url.clone(),
            title: doc.title.clone(),
            mutation_seq: doc.dom.mutation_seq,
            scroll_x: doc.scroll_x,
            scroll_y: doc.scroll_y,
        }
    }

    /// Scroll the active tab viewport by `(delta_x, delta_y)` pixels, clamped to document bounds,
    /// and run the offscreen inline-text eviction / lazy re-hydration pass for the new scroll window.
    pub fn scroll_by(&self, tab_id: &str, delta_x: f64, delta_y: f64) {
        if let Some(tab) = self.get_tab(tab_id) {
            if let Ok(mut doc) = tab.doc.lock() {
                doc.ensure_layout();
                let max_x = (f64::from(doc.dom.scroll_width) - f64::from(doc.viewport_w)).max(0.0);
                let max_y = (f64::from(doc.dom.scroll_height) - f64::from(doc.viewport_h)).max(0.0);
                doc.scroll_x = (doc.scroll_x + delta_x).clamp(0.0, max_x);
                doc.scroll_y = (doc.scroll_y + delta_y).clamp(0.0, max_y);
                let sy = doc.scroll_y as f32;
                let vh = doc.viewport_h as f32;
                let _ = doc.dom.compact_offscreen_inline_text(sy, vh);
            }
        }
    }

    /// Set absolute viewport scroll offset `(x, y)` clamped to document scroll bounds,
    /// and run the offscreen inline-text eviction / lazy re-hydration pass for the new scroll window.
    pub fn scroll_to(&self, tab_id: &str, x: f64, y: f64) {
        if let Some(tab) = self.get_tab(tab_id) {
            if let Ok(mut doc) = tab.doc.lock() {
                doc.ensure_layout();
                let max_x = (f64::from(doc.dom.scroll_width) - f64::from(doc.viewport_w)).max(0.0);
                let max_y = (f64::from(doc.dom.scroll_height) - f64::from(doc.viewport_h)).max(0.0);
                doc.scroll_x = x.clamp(0.0, max_x);
                doc.scroll_y = y.clamp(0.0, max_y);
                let sy = doc.scroll_y as f32;
                let vh = doc.viewport_h as f32;
                let _ = doc.dom.compact_offscreen_inline_text(sy, vh);
            }
        }
    }

    /// Return current offscreen inline-text eviction and residency metrics for `tab_id`.
    #[must_use]
    pub fn inline_eviction_stats(&self, tab_id: &str) -> InlineEvictionStats {
        let Some(tab) = self.get_tab(tab_id) else {
            return InlineEvictionStats::default();
        };
        let Ok(mut doc) = tab.doc.lock() else {
            return InlineEvictionStats::default();
        };
        doc.ensure_layout();
        doc.dom.inline_eviction_stats()
    }

    /// Return DOM nodes and unioned paint-damage bounding rect mutated strictly after `since_seq`.
    /// When `exclude_node_id` is provided, mutations targeting that node or any of its descendants
    /// are filtered out so volatile regions (e.g. clocks/spinners) do not trigger false positives.
    pub fn paint_damage_since(
        &self,
        tab_id: &str,
        since_seq: u64,
        exclude_node_id: Option<u32>,
    ) -> Result<PaintDamageReport> {
        let tab = self
            .get_tab(tab_id)
            .ok_or_else(|| anyhow!("tab not found"))?;
        let mut doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
        doc.touch_and_unpark();

        let current_seq = doc.dom.mutation_seq;
        if current_seq <= since_seq {
            return Ok(PaintDamageReport {
                since_seq,
                current_seq,
                has_damage: false,
                full_damage: false,
                damaged_nodes: Vec::new(),
                bounding_rect: None,
            });
        }

        // 1. Filter ring-buffer entries strictly newer than `since_seq` and outside `exclude_node_id`.
        let mut full_damage = doc.dom.damage_log_truncated_before > 0
            && since_seq < doc.dom.damage_log_truncated_before;
        let mut by_node: HashMap<u32, (u64, Option<LayoutRect>)> = HashMap::new();
        for entry in &doc.dom.damage_log {
            if entry.seq <= since_seq {
                continue;
            }
            if entry.node_id == 0 {
                full_damage = true;
                continue;
            }
            if let Some(ex) = exclude_node_id {
                if doc.dom.is_descendant_or_self(entry.node_id, ex) {
                    continue;
                }
            }
            by_node
                .entry(entry.node_id)
                .and_modify(|(max_seq, prev_r)| {
                    if entry.seq > *max_seq {
                        *max_seq = entry.seq;
                    }
                    if let Some(er) = entry.prev_rect {
                        *prev_r = Some(match *prev_r {
                            Some(acc) => union_layout_rect(acc, er),
                            None => er,
                        });
                    }
                })
                .or_insert((entry.seq, entry.prev_rect));
        }

        if !full_damage && by_node.is_empty() {
            return Ok(PaintDamageReport {
                since_seq,
                current_seq,
                has_damage: false,
                full_damage: false,
                damaged_nodes: Vec::new(),
                bounding_rect: None,
            });
        }

        // 2. Refresh Stage-2 layout boxes on demand so newly mutated/inserted nodes have exact rects.
        doc.ensure_layout();

        let mut damaged_nodes: Vec<DamagedNode> = Vec::with_capacity(by_node.len());
        let mut bounding_rect: Option<LayoutRect> = if full_damage {
            Some(LayoutRect {
                x: 0.0,
                y: 0.0,
                width: doc.viewport_w as f32,
                height: doc.viewport_h as f32,
            })
        } else {
            None
        };

        let mut ordered: Vec<(u32, u64, Option<LayoutRect>)> = by_node
            .into_iter()
            .map(|(nid, (seq, pr))| (nid, seq, pr))
            .collect();
        ordered.sort_by_key(|&(nid, seq, _)| (seq, nid));

        for (nid, seq, prev_rect) in ordered {
            let cur_rect = resolve_node_or_ancestor_rect(&doc.dom, nid);
            let combined = match (prev_rect, cur_rect) {
                (Some(a), Some(b)) => union_layout_rect(a, b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => LayoutRect::default(),
            };
            if combined.width > 0.0 || combined.height > 0.0 {
                bounding_rect = Some(match bounding_rect {
                    Some(acc) => union_layout_rect(acc, combined),
                    None => combined,
                });
            }
            damaged_nodes.push(DamagedNode {
                node_id: nid,
                seq,
                x: combined.x,
                y: combined.y,
                width: combined.width,
                height: combined.height,
            });
        }

        Ok(PaintDamageReport {
            since_seq,
            current_seq,
            has_damage: full_damage || !damaged_nodes.is_empty(),
            full_damage,
            damaged_nodes,
            bounding_rect,
        })
    }

    /// Stage-1 navigation: fetches document over `papz-wire`, decodes UTF-8 or legacy
    /// `windows-1252` / `iso-8859-1` charsets into `u32` Arena DOM, loads `<link rel="stylesheet">`
    /// & 64-byte `<img>` header dimensions, resets the tab's persistent QuickJS-ng worker,
    /// and runs `<script src>` + inline `<script>` in document order.
    pub async fn navigate(
        &self,
        tab_id: &str,
        url: &str,
        timeout: Duration,
    ) -> Result<Option<String>> {
        self.navigate_with_request(tab_id, "GET", url, &[], None, true, timeout)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn navigate_with_request(
        &self,
        tab_id: &str,
        method: &str,
        url: &str,
        extra_headers: &[(String, String)],
        body: Option<&[u8]>,
        push_history: bool,
        timeout: Duration,
    ) -> Result<Option<String>> {
        let tab = self
            .get_tab(tab_id)
            .ok_or_else(|| anyhow!("tab not found"))?;
        let is_offline = tab.doc.lock().map(|d| d.offline).unwrap_or(false);
        if is_offline && !url.starts_with("about:") && !url.starts_with("data:") {
            return Ok(Some("net::ERR_INTERNET_DISCONNECTED".to_string()));
        }

        let tab_wire = self.wire_for_tab(&tab, url);
        let resp = match tab_wire
            .fetch(method, url, extra_headers, body, false, timeout)
            .await
        {
            Ok(r) => r,
            Err(e) => return Ok(Some(e.to_string())),
        };
        let final_url = resp.final_url.clone();
        let tab_wire = self.wire_for_tab(&tab, &final_url);
        let csp = CspPolicySet::from_headers(&resp.headers);
        let referrer_policy = resp
            .headers
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case("referrer-policy"))
            .and_then(|(_, v)| ReferrerPolicy::parse(v))
            .unwrap_or_default();
        let mut dom =
            ArenaDom::parse_html_bytes(&resp.body, &resp.content_type, self.cfg.max_dom_nodes);

        // 1. Fetch external `<link rel="stylesheet" href="...">` (bounded to 16 sheets, CSP + Mixed Content + SRI).
        let css_links = dom.stylesheet_link_entries();
        let sub_timeout = timeout.min(Duration::from_secs(5));
        for (href, integrity) in css_links.into_iter().take(16) {
            let css_url = resolve_url(&final_url, &href);
            if is_blocked_mixed_content(&final_url, &css_url, true)
                || !csp.allows_url("style-src", &final_url, &css_url, None)
            {
                continue;
            }
            let sub_ctx = WireFetchContext {
                initiator_url: Some(final_url.clone()),
                mode: FetchMode::NoCors,
                credentials: FetchCredentials::SameOrigin,
                dest: "style".to_string(),
                referrer_policy,
            };
            if let Ok(css_resp) = tab_wire
                .fetch_with_context("GET", &css_url, &[], None, true, &sub_ctx, sub_timeout)
                .await
            {
                if (200..300).contains(&css_resp.status) {
                    if let Some(ref sri) = integrity {
                        if !verify_sri_integrity(sri, &css_resp.body) {
                            continue;
                        }
                    }
                    dom.external_stylesheets.push(
                        decode_html_bytes(&css_resp.body, &css_resp.content_type).into_owned(),
                    );
                }
            }
        }

        // 2. Probe 64-byte image headers (`Range: bytes=0-511`) for `<img>` lacking explicit dims (`0` RGBA RAM).
        let img_sources = dom.image_sources();
        let range_hdr = [("Range".to_string(), "bytes=0-511".to_string())];
        for (img_id, src) in img_sources.into_iter().take(32) {
            let img_url = resolve_url(&final_url, &src);
            if !csp.allows_url("img-src", &final_url, &img_url, None) {
                continue;
            }
            let img_ctx = WireFetchContext {
                initiator_url: Some(final_url.clone()),
                mode: FetchMode::NoCors,
                credentials: FetchCredentials::SameOrigin,
                dest: "image".to_string(),
                referrer_policy,
            };
            if let Ok(img_resp) = tab_wire
                .fetch_with_context(
                    "GET",
                    &img_url,
                    &range_hdr,
                    None,
                    true,
                    &img_ctx,
                    sub_timeout,
                )
                .await
            {
                if let Some((iw, ih)) = probe_image_dimensions(&img_resp.body) {
                    dom.intrinsic_dimensions
                        .insert(img_id, (iw as f32, ih as f32));
                }
            }
        }

        // 3. Collect ordered `<script>` descriptors (enforcing CSP Level 3, Mixed Content, and SRI).
        struct PendingScript {
            url: String,
            code: String,
            is_module: bool,
            is_defer: bool,
        }
        let script_entries = dom.ordered_scripts();
        let mut scripts_to_run: Vec<PendingScript> = Vec::with_capacity(script_entries.len());
        let mut inline_mod_idx = 0usize;
        for entry in script_entries.into_iter().take(32) {
            if let Some(src) = entry.src {
                let script_url = resolve_url(&final_url, &src);
                if is_blocked_mixed_content(&final_url, &script_url, true)
                    || !csp.allows_url(
                        "script-src",
                        &final_url,
                        &script_url,
                        entry.nonce.as_deref(),
                    )
                {
                    continue;
                }
                let script_ctx = WireFetchContext {
                    initiator_url: Some(final_url.clone()),
                    mode: if entry.is_module {
                        FetchMode::Cors
                    } else {
                        FetchMode::NoCors
                    },
                    credentials: FetchCredentials::SameOrigin,
                    dest: "script".to_string(),
                    referrer_policy,
                };
                if let Ok(s_resp) = tab_wire
                    .fetch_with_context(
                        "GET",
                        &script_url,
                        &[],
                        None,
                        true,
                        &script_ctx,
                        sub_timeout,
                    )
                    .await
                {
                    if (200..300).contains(&s_resp.status) {
                        if let Some(ref sri) = entry.integrity {
                            if !verify_sri_integrity(sri, &s_resp.body) {
                                continue;
                            }
                        }
                        let code =
                            decode_html_bytes(&s_resp.body, &s_resp.content_type).into_owned();
                        if !code.trim().is_empty() {
                            scripts_to_run.push(PendingScript {
                                url: s_resp.final_url,
                                code,
                                is_module: entry.is_module,
                                is_defer: entry.is_defer,
                            });
                        }
                    }
                }
            } else if !entry.inline_code.trim().is_empty()
                && csp.allows_inline_script(entry.nonce.as_deref(), &entry.inline_code)
            {
                let mod_url = if entry.is_module {
                    inline_mod_idx += 1;
                    format!("{final_url}#inline-module-{inline_mod_idx}")
                } else {
                    final_url.clone()
                };
                scripts_to_run.push(PendingScript {
                    url: mod_url,
                    code: entry.inline_code,
                    is_module: entry.is_module,
                    is_defer: entry.is_defer,
                });
            }
        }

        if self.cfg.idle_park_after_secs > 0 {
            let _ = self.park_idle_tabs(Duration::from_secs(self.cfg.idle_park_after_secs));
        }

        let title = dom.document_title();
        let html_lz4 = Some((
            resp.body.len(),
            resp.content_type.clone(),
            lz4_compress_block(&resp.body),
        ));
        #[cfg(feature = "quickjs")]
        tab.reset_js_worker();

        {
            let mut doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
            let prev_media = doc.dom.media;
            let prev_mutation_seq = doc.dom.mutation_seq;
            doc.current_doc_epoch = doc.current_doc_epoch.wrapping_add(1);
            let epoch = doc.current_doc_epoch;
            doc.url = final_url.clone();
            doc.title = title;
            doc.scroll_x = 0.0;
            doc.scroll_y = 0.0;
            doc.csp = csp;
            doc.referrer_policy = referrer_policy;
            dom.media = prev_media;
            // Preserve monotonic tab-level mutation sequence across document navigations.
            dom.set_mutation_seq_base(prev_mutation_seq, true);
            doc.dom = dom;
            doc.raw_html_lz4 = html_lz4;
            doc.parked = None;
            doc.last_active = Instant::now();
            doc.layout_dirty = true;
            doc.meta_revision = doc.meta_revision.wrapping_add(1);
            doc.focused_node = None;
            doc.pending_form_submit = None;
            doc.pending_history_nav_url = None;
            let cur_idx = doc.history_idx;
            if push_history {
                if doc.history.get(cur_idx).map(|e| e.url.as_str()) != Some(final_url.as_str()) {
                    let keep = cur_idx + 1;
                    doc.history.truncate(keep);
                    doc.history.push(HistoryEntry {
                        url: final_url,
                        state_json: "null".to_string(),
                        doc_epoch: epoch,
                    });
                    doc.history_idx = doc.history.len() - 1;
                } else if let Some(cur) = doc.history.get_mut(cur_idx) {
                    cur.doc_epoch = epoch;
                    cur.state_json = "null".to_string();
                }
            } else if let Some(cur) = doc.history.get_mut(cur_idx) {
                cur.doc_epoch = epoch;
            }
        }

        // Execute immediate classic scripts first, then deferred classic & ES module scripts in document order.
        let mut deferred_scripts: Vec<PendingScript> = Vec::new();
        for script in scripts_to_run {
            if script.is_defer || script.is_module {
                deferred_scripts.push(script);
            } else {
                let _ = self
                    .evaluate_js_raw(tab_id, &script.code, self.cfg.js_timeout)
                    .await;
            }
        }
        for script in deferred_scripts {
            if script.is_module {
                let _ = self
                    .evaluate_module_raw(tab_id, &script.url, &script.code, self.cfg.js_timeout)
                    .await;
            } else {
                let _ = self
                    .evaluate_js_raw(tab_id, &script.code, self.cfg.js_timeout)
                    .await;
            }
        }
        let _ = self
            .dispatch_dom_event_if_worker_active(tab_id, 0, "DOMContentLoaded", "{}")
            .await;
        let _ = self
            .dispatch_dom_event_if_worker_active(tab_id, 0, "load", "{}")
            .await;
        self.drain_pending_js_navigations(tab_id, timeout).await?;
        Ok(None)
    }

    pub async fn navigate_back(&self, tab_id: &str, timeout: Duration) -> Result<bool> {
        let Some(tab) = self.get_tab(tab_id) else {
            return Ok(false);
        };
        let (same_doc, target_url, state_json) = {
            let mut doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
            if doc.history_idx == 0 {
                return Ok(false);
            }
            doc.history_idx -= 1;
            let entry = doc.history[doc.history_idx].clone();
            let same = entry.doc_epoch == doc.current_doc_epoch;
            if same {
                doc.url = entry.url.clone();
            }
            (same, entry.url, entry.state_json)
        };
        if same_doc {
            let detail = format!("{{\"state\":{state_json}}}");
            let _ = self
                .dispatch_dom_event_if_worker_active(tab_id, 0, "popstate", &detail)
                .await;
            self.drain_pending_js_navigations(tab_id, timeout).await?;
        } else {
            let _ = self
                .navigate_with_request(tab_id, "GET", &target_url, &[], None, false, timeout)
                .await?;
        }
        Ok(true)
    }

    pub async fn navigate_forward(&self, tab_id: &str, timeout: Duration) -> Result<bool> {
        let Some(tab) = self.get_tab(tab_id) else {
            return Ok(false);
        };
        let (same_doc, target_url, state_json) = {
            let mut doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
            if doc.history_idx + 1 >= doc.history.len() {
                return Ok(false);
            }
            doc.history_idx += 1;
            let entry = doc.history[doc.history_idx].clone();
            let same = entry.doc_epoch == doc.current_doc_epoch;
            if same {
                doc.url = entry.url.clone();
            }
            (same, entry.url, entry.state_json)
        };
        if same_doc {
            let detail = format!("{{\"state\":{state_json}}}");
            let _ = self
                .dispatch_dom_event_if_worker_active(tab_id, 0, "popstate", &detail)
                .await;
            self.drain_pending_js_navigations(tab_id, timeout).await?;
        } else {
            let _ = self
                .navigate_with_request(tab_id, "GET", &target_url, &[], None, false, timeout)
                .await?;
        }
        Ok(true)
    }

    pub async fn reload(&self, tab_id: &str, timeout: Duration) -> Result<()> {
        let (url, _) = self.tab_metadata(tab_id);
        let _ = self
            .navigate_with_request(tab_id, "GET", &url, &[], None, false, timeout)
            .await?;
        Ok(())
    }

    async fn submit_form_native(
        &self,
        tab_id: &str,
        form_id: u32,
        submitter: Option<u32>,
        timeout: Duration,
    ) -> Result<()> {
        let Some(tab) = self.get_tab(tab_id) else {
            return Ok(());
        };
        let (method, action_base, encoded) = {
            let doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
            if doc.dom.slots.get(form_id as usize).map(|s| s.atom) != Some(TagAtom::Form) {
                return Ok(());
            }
            let method = doc
                .dom
                .get_attribute(form_id, "method")
                .unwrap_or_else(|| "GET".to_string())
                .trim()
                .to_ascii_uppercase();
            let raw_action = doc.dom.get_attribute(form_id, "action").unwrap_or_default();
            let base_no_frag = doc.url.split('#').next().unwrap_or(&doc.url);
            let resolved_action = if raw_action.trim().is_empty() {
                base_no_frag.to_string()
            } else {
                resolve_url(&doc.url, raw_action.trim())
            };
            let pairs = doc.dom.collect_form_entries(form_id, submitter);
            let encoded = encode_urlencoded_pairs(&pairs);
            (method, resolved_action, encoded)
        };

        if method == "POST" {
            let hdrs = [(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            )];
            let _ = self
                .navigate_with_request(
                    tab_id,
                    "POST",
                    &action_base,
                    &hdrs,
                    Some(encoded.as_bytes()),
                    true,
                    timeout,
                )
                .await?;
        } else {
            let clean_base = action_base
                .split('#')
                .next()
                .unwrap_or(&action_base)
                .split('?')
                .next()
                .unwrap_or(&action_base);
            let target_url = if encoded.is_empty() {
                clean_base.to_string()
            } else {
                format!("{clean_base}?{encoded}")
            };
            let _ = self
                .navigate_with_request(tab_id, "GET", &target_url, &[], None, true, timeout)
                .await?;
        }
        Ok(())
    }

    async fn drain_pending_js_navigations(&self, tab_id: &str, timeout: Duration) -> Result<()> {
        let Some(tab) = self.get_tab(tab_id) else {
            return Ok(());
        };
        let (pending_form, pending_hist_url) = {
            let Ok(mut doc) = tab.doc.lock() else {
                return Ok(());
            };
            (
                doc.pending_form_submit.take(),
                doc.pending_history_nav_url.take(),
            )
        };
        if let Some((form_id, submitter)) = pending_form {
            Box::pin(self.submit_form_native(tab_id, form_id, submitter, timeout)).await?;
        } else if let Some(target_url) = pending_hist_url {
            let _ = Box::pin(self.navigate_with_request(
                tab_id,
                "GET",
                &target_url,
                &[],
                None,
                false,
                timeout,
            ))
            .await?;
        }
        Ok(())
    }

    /// Direct zero-JSON Stage-1 ARIA YAML snapshot + BLAKE3 Merkle subtree computation.
    pub fn snapshot_yaml(
        &self,
        tab_id: &str,
        target: Option<&str>,
        max_depth: Option<usize>,
        boxes: bool,
        preserve_refs: bool,
    ) -> Result<String> {
        self.snapshot_yaml_with_options(tab_id, target, max_depth, boxes, preserve_refs, false)
    }

    /// ARIA YAML snapshot honoring `[security] filter_hidden_prompt_injection` unless `include_hidden` is set.
    pub fn snapshot_yaml_with_options(
        &self,
        tab_id: &str,
        target: Option<&str>,
        max_depth: Option<usize>,
        boxes: bool,
        preserve_refs: bool,
        include_hidden: bool,
    ) -> Result<String> {
        let tab = self
            .get_tab(tab_id)
            .ok_or_else(|| anyhow!("tab not found"))?;
        let mut doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
        let filter_hidden = self.cfg.filter_hidden_prompt_injection && !include_hidden;
        if boxes || filter_hidden || doc.layout_dirty {
            doc.ensure_layout();
        }
        let (yaml, _merkle) = doc
            .dom
            .build_aria_snapshot_yaml_with_policy(target, max_depth, preserve_refs, filter_hidden)
            .map_err(|e| anyhow!("{e}"))?;
        doc.meta_revision = doc.meta_revision.wrapping_add(1);
        Ok(yaml)
    }

    /// Fast direct targeted ARIA query over `ArenaDom` with layout bounds and focus tracking
    /// (`0` JS eval, `0` JSON round-trips).
    pub fn query_ax(&self, tab_id: &str, filter: &AxQueryFilter) -> Result<AxQueryOutcome> {
        let tab = self
            .get_tab(tab_id)
            .ok_or_else(|| anyhow!("tab not found"))?;
        let mut doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
        doc.ensure_layout();
        let focused = doc.focused_node;
        let filter_hidden = self.cfg.filter_hidden_prompt_injection && !filter.include_hidden;
        Ok(doc.dom.query_ax(filter, focused, filter_hidden))
    }

    /// Stage-2 on-demand bounding-box resolution (`0` JS eval, `0` JSON round-trip).
    pub fn actionable_box(
        &self,
        tab_id: &str,
        target: &str,
        require_enabled: bool,
    ) -> Result<(f64, f64, f64, f64)> {
        let tab = self
            .get_tab(tab_id)
            .ok_or_else(|| anyhow!("tab not found"))?;
        let mut doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
        doc.ensure_layout();
        let nid = doc.dom.resolve_ref_or_selector(target).ok_or_else(|| {
            anyhow!("Element '{target}' not found. Take a fresh browser_snapshot to refresh refs.")
        })?;
        if require_enabled
            && (doc.dom.get_attribute(nid, "disabled").is_some()
                || doc.dom.get_attribute(nid, "aria-disabled").as_deref() == Some("true"))
        {
            return Err(anyhow!("Element '{target}' is disabled"));
        }
        let rect = doc.dom.layout_boxes.get(&nid).copied().unwrap_or_default();
        if rect.width <= 0.0 || rect.height <= 0.0 {
            return Err(anyhow!(
                "Element '{target}' is hidden or has zero bounding box"
            ));
        }
        Ok((
            f64::from(rect.x),
            f64::from(rect.y),
            f64::from(rect.width),
            f64::from(rect.height),
        ))
    }

    /// Hit-tests `(x, y)` against Stage-2 `layout_boxes`, focuses the deepest hit element,
    /// toggles checkboxes/radios, dispatches bubbling `click` into the persistent QuickJS worker
    /// (firing `addEventListener('click')` and `onclick`), and follows `<a href>` unless prevented.
    pub async fn click_at(&self, tab_id: &str, x: f64, y: f64, timeout: Duration) -> Result<()> {
        let Some(tab) = self.get_tab(tab_id) else {
            return Ok(());
        };
        let mut hit_node: Option<u32> = None;
        let mut has_inline_onclick = false;
        let mut link_href: Option<String> = None;
        let mut submit_target: Option<(u32, u32)> = None;
        let mut has_inline_onsubmit = false;

        {
            let mut doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
            doc.ensure_layout();
            let px = x as f32;
            let py = y as f32;
            for id in 1..(doc.dom.slots.len() as u32) {
                if (doc.dom.slots[id as usize].atom != TagAtom::Text)
                    && doc.dom.layout_boxes.get(&id).is_some_and(|r| {
                        r.width > 0.0 && r.height > 0.0 && r.contains_point(px, py)
                    })
                {
                    hit_node = Some(id);
                }
            }
            if let Some(nid) = hit_node {
                doc.focused_node = Some(nid);
                doc.meta_revision = doc.meta_revision.wrapping_add(1);
                if doc.dom.slots[nid as usize].atom == TagAtom::Input {
                    let ty = doc
                        .dom
                        .get_attribute(nid, "type")
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if ty == "checkbox" {
                        let prev = doc.dom.checked_states.get(&nid).copied().unwrap_or(false);
                        doc.dom.set_checked(nid, !prev);
                    } else if ty == "radio" {
                        doc.dom.set_checked(nid, true);
                    }
                }
                has_inline_onclick = doc.dom.get_attribute(nid, "onclick").is_some();
                submit_target = doc.dom.form_submit_target(nid);
                if let Some((fid, _)) = submit_target {
                    has_inline_onsubmit = doc.dom.get_attribute(fid, "onsubmit").is_some();
                }
                let mut cur = nid;
                while cur != 0 && cur != NONE_ID {
                    if doc.dom.slots[cur as usize].atom == TagAtom::A {
                        if let Some(href) = doc.dom.get_attribute(cur, "href") {
                            link_href = Some(resolve_url(&doc.url, &href));
                            break;
                        }
                    }
                    cur = doc.dom.slots[cur as usize].parent;
                }
            }
        }

        let mut default_prevented = false;
        if let Some(nid) = hit_node {
            let detail = json!({ "x": x, "y": y }).to_string();
            if has_inline_onclick {
                default_prevented = self
                    .dispatch_dom_event_ensuring_worker(tab_id, nid, "click", &detail, timeout)
                    .await
                    .unwrap_or(false);
            } else if let Some(dp) = self
                .dispatch_dom_event_if_worker_active(tab_id, nid, "click", &detail)
                .await
            {
                default_prevented = dp;
            }
        }

        if !default_prevented {
            if let Some((form_id, sub_id)) = submit_target {
                let sub_detail = json!({ "submitterId": sub_id }).to_string();
                let submit_prevented = if has_inline_onsubmit {
                    self.dispatch_dom_event_ensuring_worker(
                        tab_id,
                        form_id,
                        "submit",
                        &sub_detail,
                        timeout,
                    )
                    .await
                    .unwrap_or(false)
                } else {
                    self.dispatch_dom_event_if_worker_active(tab_id, form_id, "submit", &sub_detail)
                        .await
                        .unwrap_or(false)
                };
                if !submit_prevented {
                    self.submit_form_native(tab_id, form_id, Some(sub_id), timeout)
                        .await?;
                }
            } else if let Some(next_url) = link_href {
                if let Some(js_code) = next_url.strip_prefix("javascript:") {
                    let _ = self.evaluate_js(tab_id, js_code, timeout).await;
                } else if !next_url.starts_with('#') {
                    let _ = self.navigate(tab_id, &next_url, timeout).await?;
                }
            }
        }
        self.drain_pending_js_navigations(tab_id, timeout).await?;
        Ok(())
    }

    pub async fn insert_text(&self, tab_id: &str, text: &str) -> Result<()> {
        let Some(tab) = self.get_tab(tab_id) else {
            return Ok(());
        };
        let focused = {
            let mut doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
            if let Some(nid) = doc.focused_node {
                let updated = {
                    let entry = doc.dom.form_values.entry(nid).or_default();
                    entry.push_str(text);
                    entry.clone()
                };
                doc.dom.set_attribute(nid, "value", &updated);
                doc.layout_dirty = true;
            }
            doc.focused_node
        };
        if let Some(nid) = focused {
            let _ = self
                .dispatch_dom_event_if_worker_active(tab_id, nid, "input", "{}")
                .await;
            let _ = self
                .dispatch_dom_event_if_worker_active(tab_id, nid, "change", "{}")
                .await;
        }
        Ok(())
    }

    pub async fn dispatch_key_name(&self, tab_id: &str, key: &str) -> Result<()> {
        let Some(tab) = self.get_tab(tab_id) else {
            return Ok(());
        };
        let (focused, enter_form) = {
            let mut doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
            let mut form_opt = None;
            if let Some(nid) = doc.focused_node {
                if key == "Backspace" {
                    if let Some(val) = doc.dom.form_values.get_mut(&nid) {
                        val.pop();
                        let cloned = val.clone();
                        doc.dom.set_attribute(nid, "value", &cloned);
                    }
                } else if key == "Enter" && doc.dom.slots[nid as usize].atom == TagAtom::Input {
                    form_opt = doc
                        .dom
                        .enclosing_form(nid)
                        .map(|fid| (fid, doc.dom.get_attribute(fid, "onsubmit").is_some()));
                }
            }
            (doc.focused_node, form_opt)
        };
        let mut kd_prevented = false;
        if let Some(nid) = focused {
            let detail = json!({ "key": key }).to_string();
            kd_prevented = self
                .dispatch_dom_event_if_worker_active(tab_id, nid, "keydown", &detail)
                .await
                .unwrap_or(false);
            let _ = self
                .dispatch_dom_event_if_worker_active(tab_id, nid, "keyup", &detail)
                .await;
        }
        if !kd_prevented {
            if let Some((form_id, has_onsubmit)) = enter_form {
                let sub_prevented = if has_onsubmit {
                    self.dispatch_dom_event_ensuring_worker(
                        tab_id,
                        form_id,
                        "submit",
                        "{}",
                        self.cfg.js_timeout,
                    )
                    .await
                    .unwrap_or(false)
                } else {
                    self.dispatch_dom_event_if_worker_active(tab_id, form_id, "submit", "{}")
                        .await
                        .unwrap_or(false)
                };
                if !submit_prevented_flag(sub_prevented) {
                    self.submit_form_native(tab_id, form_id, None, self.cfg.js_timeout)
                        .await?;
                }
            }
        }
        self.drain_pending_js_navigations(tab_id, self.cfg.js_timeout)
            .await?;
        Ok(())
    }

    fn get_cached_image(&self, key: &str) -> Option<DecodedImage> {
        self.image_cache.lock().ok()?.get(key)
    }

    fn decode_and_cache_data_image(&self, data_url: &str) -> Option<DecodedImage> {
        if let Some(cached) = self.get_cached_image(data_url) {
            return Some(cached);
        }
        let (_mime, raw_bytes) = decode_data_url(data_url).ok()?;
        let decoded = decode_image_rgba(&raw_bytes, &ImageDecodeLimits::default()).ok()?;
        if let Ok(mut cache) = self.image_cache.lock() {
            cache.insert(data_url.to_string(), decoded.clone());
        }
        Some(decoded)
    }

    /// Fetches and decodes all rendered `<img>` assets (`data:` URIs and HTTP/HTTPS PNG/JPEG/WebP)
    /// into the bounded RGBA surface cache prior to Stage-3 painting.
    pub async fn ensure_images_loaded(&self, tab_id: &str, timeout: Duration) {
        let Some(tab) = self.get_tab(tab_id) else {
            return;
        };
        // 1. Collect rendered `<img>` elements + page security context without holding lock across I/O.
        let (page_url, offline, csp, referrer_policy, img_nodes) = {
            let Ok(mut doc) = tab.doc.lock() else {
                return;
            };
            doc.ensure_layout();
            let mut nodes: Vec<(u32, String)> = Vec::new();
            for id in 1..(doc.dom.slots.len() as u32) {
                if doc.dom.slots[id as usize].atom != TagAtom::Img
                    || !doc.dom.layout_boxes.contains_key(&id)
                {
                    continue;
                }
                if let Some(src) = doc
                    .dom
                    .get_attribute(id, "src")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    let resolved = resolve_url(&doc.url, &src);
                    nodes.push((id, resolved));
                    if nodes.len() >= 64 {
                        break;
                    }
                }
            }
            (
                doc.url.clone(),
                doc.offline,
                doc.csp.clone(),
                doc.referrer_policy,
                nodes,
            )
        };

        if img_nodes.is_empty() {
            return;
        }

        // 2. Decode `data:` URIs or fetch HTTP/HTTPS image payloads into the bounded surface cache.
        let tab_wire = self.wire_for_tab(&tab, &page_url);
        let sub_timeout = timeout.min(Duration::from_secs(5));
        let limits = ImageDecodeLimits::default();
        let mut discovered_dims: Vec<(u32, (f32, f32))> = Vec::new();

        for (node_id, img_url) in img_nodes {
            if let Some(cached) = self.get_cached_image(&img_url) {
                discovered_dims.push((node_id, (cached.width as f32, cached.height as f32)));
                continue;
            }
            if !csp.allows_url("img-src", &page_url, &img_url, None) {
                continue;
            }
            if img_url.starts_with("data:") {
                if let Some(decoded) = self.decode_and_cache_data_image(&img_url) {
                    discovered_dims.push((node_id, (decoded.width as f32, decoded.height as f32)));
                }
                continue;
            }
            if offline
                || (!img_url.starts_with("http://") && !img_url.starts_with("https://"))
            {
                continue;
            }
            let img_ctx = WireFetchContext {
                initiator_url: Some(page_url.clone()),
                mode: FetchMode::NoCors,
                credentials: FetchCredentials::SameOrigin,
                dest: "image".to_string(),
                referrer_policy,
            };
            if let Ok(resp) = tab_wire
                .fetch_with_context("GET", &img_url, &[], None, true, &img_ctx, sub_timeout)
                .await
            {
                if (200..300).contains(&resp.status) {
                    if let Ok(decoded) = decode_image_rgba(&resp.body, &limits) {
                        discovered_dims
                            .push((node_id, (decoded.width as f32, decoded.height as f32)));
                        if let Ok(mut cache) = self.image_cache.lock() {
                            cache.insert(img_url, decoded);
                        }
                    }
                }
            }
        }

        // 3. Backfill any missing intrinsic dimensions so Taffy lays out `<img>` at true aspect ratio.
        if !discovered_dims.is_empty() {
            if let Ok(mut doc) = tab.doc.lock() {
                let mut changed = false;
                for (node_id, dims) in discovered_dims {
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        doc.dom.intrinsic_dimensions.entry(node_id)
                    {
                        e.insert(dims);
                        changed = true;
                    }
                }
                if changed {
                    doc.layout_dirty = true;
                }
            }
        }
    }

    /// Stage-3 on-demand async PNG screenshot capture: fetches & decodes rendered `<img>` assets
    /// into the bounded RGBA surface cache before invoking the multi-core band painter.
    pub async fn capture_png_async(&self, tab_id: &str, timeout: Duration) -> Result<Vec<u8>> {
        self.ensure_images_loaded(tab_id, timeout).await;
        self.capture_png(tab_id)
    }

    /// Stage-3 on-demand PNG screenshot capture (`0` pixel RAM allocated until called).
    /// Renders cached TrueType `glyf` alpha masks and decoded `<img>` surfaces across multi-core
    /// `64`-row bands into our single-pass `Up`/SIMD-`Sub` Fixed-Huffman PNG encoder.
    pub fn capture_png(&self, tab_id: &str) -> Result<Vec<u8>> {
        let (commands, vw, vh) = self.collect_paint_commands(tab_id)?;
        Ok(papz_paint::render_commands_to_png(
            &commands,
            vw,
            vh,
            RgbaColor::WHITE,
        ))
    }

    /// Stage-3 on-demand selectable vector PDF 1.7 generation.
    pub fn print_to_pdf(&self, tab_id: &str) -> Result<Vec<u8>> {
        let (commands, _, _) = self.collect_paint_commands(tab_id)?;
        let (_, title) = self.tab_metadata(tab_id);
        Ok(render_selectable_pdf(&title, &commands, 612.0, 792.0))
    }

    pub fn collect_paint_commands(&self, tab_id: &str) -> Result<(Vec<PaintCommand>, u32, u32)> {
        let tab = self
            .get_tab(tab_id)
            .ok_or_else(|| anyhow!("tab not found"))?;
        let mut doc = tab.doc.lock().map_err(|_| anyhow!("tab lock poisoned"))?;
        doc.touch_and_unpark();

        // Synchronously backfill `data:` URI `<img>` dimensions before layout so direct sync
        // `capture_png()` callers also get accurate aspect ratios and pixels.
        let mut backfill_dims: Vec<(u32, (f32, f32))> = Vec::new();
        for id in 1..(doc.dom.slots.len() as u32) {
            if doc.dom.slots[id as usize].atom != TagAtom::Img
                || doc.dom.intrinsic_dimensions.contains_key(&id)
            {
                continue;
            }
            if let Some(src) = doc.dom.get_attribute(id, "src") {
                let trimmed = src.trim();
                if trimmed.starts_with("data:") {
                    if let Some(decoded) = self.decode_and_cache_data_image(trimmed) {
                        backfill_dims.push((id, (decoded.width as f32, decoded.height as f32)));
                    }
                }
            }
        }
        if !backfill_dims.is_empty() {
            for (id, dims) in backfill_dims {
                doc.dom.intrinsic_dimensions.insert(id, dims);
            }
            doc.layout_dirty = true;
        }

        doc.ensure_layout();
        let mut cmds = Vec::new();
        let mut clip_map: HashMap<u32, LayoutRect> = HashMap::new();
        for id in doc.dom.preorder_elements() {
            let Some(&raw_rect) = doc.dom.layout_boxes.get(&id) else {
                continue;
            };
            if raw_rect.width <= 0.0 || raw_rect.height <= 0.0 {
                continue;
            }
            let st = doc
                .dom
                .computed_styles
                .get(&id)
                .cloned()
                .unwrap_or_default();
            let parent_id = doc.dom.slots[id as usize].parent;
            let parent_clip = clip_map.get(&parent_id).copied();

            // Propagate clip rect to descendants when this element has `overflow: hidden/auto/scroll`.
            let own_clip = if st.overflow_x_hidden || st.overflow_y_hidden {
                let c = match parent_clip {
                    Some(pc) => intersect_layout_rect(pc, raw_rect),
                    None => Some(raw_rect),
                };
                if let Some(cr) = c {
                    clip_map.insert(id, cr);
                }
                c
            } else {
                if let Some(pc) = parent_clip {
                    clip_map.insert(id, pc);
                }
                parent_clip
            };

            if st.opacity_zero || st.hidden_visibility {
                continue;
            }

            // Skip elements completely outside an ancestor's overflow clip box; clip fills/borders to it.
            let rect = if let Some(pc) = parent_clip {
                let Some(clipped) = intersect_layout_rect(pc, raw_rect) else {
                    continue;
                };
                // Skip rows/items whose top or bottom is mostly clipped off at a scroll container edge.
                if clipped.height < raw_rect.height * 0.5 || clipped.width < raw_rect.width * 0.25 {
                    continue;
                }
                clipped
            } else {
                raw_rect
            };
            let _ = own_clip;
            let fill = (st.background.a > 0).then_some(st.background);
            let has_side_borders = st.border_sides.top > 0.0
                || st.border_sides.right > 0.0
                || st.border_sides.bottom > 0.0
                || st.border_sides.left > 0.0;
            let (border, border_sides) = match st.border_color.filter(|c| c.a > 0) {
                Some(c) if has_side_borders => (None, Some((st.border_sides, c))),
                Some(c) if st.border_width_px > 0.0 => (Some((st.border_width_px.max(1.0), c)), None),
                _ => (None, None),
            };
            let direct_text = if doc.dom.slots[id as usize].atom == TagAtom::Svg {
                String::new()
            } else {
                direct_element_text(&doc.dom, id)
            };
            let text =
                (!direct_text.is_empty()).then_some((direct_text, st.color, st.font_size_px));
            let image = if doc.dom.slots[id as usize].atom == TagAtom::Img {
                doc.dom
                    .get_attribute(id, "src")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .and_then(|src| {
                        let resolved = resolve_url(&doc.url, &src);
                        if resolved.starts_with("data:") {
                            self.decode_and_cache_data_image(&resolved)
                        } else {
                            self.get_cached_image(&resolved)
                        }
                    })
                    .map(|decoded| PaintImage {
                        image: decoded,
                        fit: ImageFit::from(st.object_fit),
                        scaling: ImageScaling::from(st.image_rendering),
                    })
            } else {
                None
            };
            let svg = if doc.dom.slots[id as usize].atom == TagAtom::Svg {
                extract_paint_svg(&doc.dom, id, st.color)
            } else {
                None
            };
            if fill.is_some()
                || border.is_some()
                || border_sides.is_some()
                || text.is_some()
                || image.is_some()
                || svg.is_some()
            {
                cmds.push(PaintCommand {
                    rect,
                    fill,
                    border,
                    border_sides,
                    text,
                    image,
                    svg,
                });
            }
        }
        Ok((cmds, doc.viewport_w, doc.viewport_h))
    }

    #[must_use]
    pub fn list_cookies_json(&self) -> Vec<Value> {
        self.wire
            .cookies
            .list_all()
            .into_iter()
            .map(|c| {
                json!({
                    "name": c.name,
                    "value": c.value,
                    "domain": c.domain,
                    "path": c.path,
                    "secure": c.secure,
                    "httpOnly": c.http_only,
                    "sameSite": c.same_site,
                    "expires": -1
                })
            })
            .collect()
    }

    pub fn set_cookie_json(&self, tab_id: &str, cookie: &Value) -> bool {
        let Some(name) = cookie
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        let value = cookie.get("value").and_then(Value::as_str).unwrap_or("");
        let fallback_domain = self
            .tab_metadata(tab_id)
            .0
            .split("://")
            .nth(1)
            .and_then(|s| s.split(['/', ':']).next())
            .unwrap_or("localhost")
            .to_string();
        let domain = cookie
            .get("domain")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&fallback_domain)
            .to_string();
        let path = cookie
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("/")
            .to_string();
        self.wire.cookies.upsert(StoredCookie {
            name: name.to_string(),
            value: value.to_string(),
            domain,
            path,
            secure: cookie
                .get("secure")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            http_only: cookie
                .get("httpOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            same_site: cookie
                .get("sameSite")
                .and_then(Value::as_str)
                .unwrap_or("Lax")
                .to_string(),
        });
        true
    }

    pub fn delete_cookies(&self, name: &str, domain: Option<&str>, path: Option<&str>) {
        self.wire.cookies.delete(name, domain, path);
    }

    pub fn clear_cookies(&self) {
        self.wire.cookies.clear();
    }

    /// Evaluates JavaScript inside the tab's persistent QuickJS-ng worker (`window.*` globals,
    /// closures, `addEventListener`, `MutationObserver`, `fetch()`, and `WebSocket`s survive across turns).
    pub async fn evaluate_js(
        &self,
        tab_id: &str,
        expression: &str,
        timeout: Duration,
    ) -> Result<JsEvalResult> {
        let res = self.evaluate_js_raw(tab_id, expression, timeout).await?;
        self.drain_pending_js_navigations(tab_id, timeout).await?;
        Ok(res)
    }

    async fn evaluate_js_raw(
        &self,
        tab_id: &str,
        expression: &str,
        timeout: Duration,
    ) -> Result<JsEvalResult> {
        #[cfg(feature = "quickjs")]
        {
            let tab = self
                .get_tab(tab_id)
                .ok_or_else(|| anyhow!("tab not found"))?;
            let worker = self.ensure_js_worker(&tab)?;
            worker.eval(expression, timeout).await
        }
        #[cfg(not(feature = "quickjs"))]
        {
            let _ = (tab_id, expression, timeout);
            Err(anyhow!(
                "papz was built without the 'quickjs' feature; JavaScript evaluation is unavailable"
            ))
        }
    }

    async fn evaluate_module_raw(
        &self,
        tab_id: &str,
        module_url: &str,
        code: &str,
        timeout: Duration,
    ) -> Result<JsEvalResult> {
        #[cfg(feature = "quickjs")]
        {
            let tab = self
                .get_tab(tab_id)
                .ok_or_else(|| anyhow!("tab not found"))?;
            let worker = self.ensure_js_worker(&tab)?;
            worker.eval_module(module_url, code, timeout).await
        }
        #[cfg(not(feature = "quickjs"))]
        {
            let _ = (tab_id, module_url, code, timeout);
            Err(anyhow!(
                "papz was built without the 'quickjs' feature; JavaScript evaluation is unavailable"
            ))
        }
    }

    #[cfg(feature = "quickjs")]
    fn ensure_js_worker(&self, tab: &Arc<BuiltinTab>) -> Result<TabJsWorker> {
        let mut guard = tab
            .js_worker
            .lock()
            .map_err(|_| anyhow!("js worker lock poisoned"))?;
        if guard.is_none() {
            let cur_url = tab
                .doc
                .lock()
                .map(|d| d.url.clone())
                .unwrap_or_else(|_| "about:blank".into());
            let tab_wire = self.wire_for_tab(tab, &cur_url);
            let worker = TabJsWorker::spawn(
                Arc::clone(&tab.doc),
                tab_wire,
                self.cfg.js_heap_cap_bytes,
                self.cfg.js_stack_cap_bytes,
                self.cfg.js_timeout,
            )?;
            *guard = Some(worker);
        }
        guard
            .as_ref()
            .cloned()
            .ok_or_else(|| anyhow!("js worker missing"))
    }

    async fn dispatch_dom_event_ensuring_worker(
        &self,
        tab_id: &str,
        node_id: u32,
        event_type: &str,
        detail_json: &str,
        timeout: Duration,
    ) -> Result<bool> {
        #[cfg(feature = "quickjs")]
        {
            let tab = self
                .get_tab(tab_id)
                .ok_or_else(|| anyhow!("tab not found"))?;
            let worker = self.ensure_js_worker(&tab)?;
            let (dp, _) = worker
                .dispatch_dom_event(node_id, event_type, detail_json, timeout)
                .await?;
            Ok(dp)
        }
        #[cfg(not(feature = "quickjs"))]
        {
            let _ = (tab_id, node_id, event_type, detail_json, timeout);
            Ok(false)
        }
    }

    async fn dispatch_dom_event_if_worker_active(
        &self,
        tab_id: &str,
        node_id: u32,
        event_type: &str,
        detail_json: &str,
    ) -> Option<bool> {
        #[cfg(feature = "quickjs")]
        {
            let tab = self.get_tab(tab_id)?;
            let worker = tab.js_worker.lock().ok()?.as_ref().cloned()?;
            worker
                .dispatch_dom_event(node_id, event_type, detail_json, self.cfg.js_timeout)
                .await
                .ok()
                .map(|(dp, _)| dp)
        }
        #[cfg(not(feature = "quickjs"))]
        {
            let _ = (tab_id, node_id, event_type, detail_json);
            None
        }
    }
}

fn resolve_svg_paint_attr(raw: Option<String>, current_color: RgbaColor) -> Option<Option<RgbaColor>> {
    let s = raw?;
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if t.eq_ignore_ascii_case("none") {
        return Some(None);
    }
    if t.eq_ignore_ascii_case("currentcolor") {
        return Some(Some(current_color));
    }
    parse_css_color(t).map(Some)
}

fn extract_paint_svg(dom: &ArenaDom, svg_id: u32, current_color: RgbaColor) -> Option<PaintSvg> {
    let view_box = dom
        .get_attribute(svg_id, "viewBox")
        .or_else(|| dom.get_attribute(svg_id, "viewbox"))
        .and_then(|vb| {
            let nums: Vec<f32> = vb
                .split(|c: char| c.is_ascii_whitespace() || c == ',')
                .filter_map(|t| t.parse::<f32>().ok())
                .collect();
            (nums.len() == 4 && nums[2] > 0.0 && nums[3] > 0.0)
                .then_some((nums[0], nums[1], nums[2], nums[3]))
        })
        .unwrap_or((0.0, 0.0, 24.0, 24.0));

    // Inline SVG icons (e.g. Lucide) default to stroke="currentColor", fill="none" when styled via CSS classes.
    let stroke = resolve_svg_paint_attr(dom.get_attribute(svg_id, "stroke"), current_color)
        .unwrap_or(Some(current_color));
    let fill =
        resolve_svg_paint_attr(dom.get_attribute(svg_id, "fill"), current_color).unwrap_or(None);
    let stroke_width = dom
        .get_attribute(svg_id, "stroke-width")
        .and_then(|s| s.trim_end_matches("px").parse::<f32>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(1.9);

    let mut shapes = Vec::new();
    collect_svg_shapes(dom, svg_id, current_color, &mut shapes);
    if shapes.is_empty() {
        return None;
    }
    Some(PaintSvg {
        view_box,
        stroke,
        fill,
        stroke_width,
        shapes,
    })
}

fn collect_svg_shapes(
    dom: &ArenaDom,
    parent: u32,
    current_color: RgbaColor,
    out: &mut Vec<SvgShape>,
) {
    let mut ch = dom.slots[parent as usize].first_child;
    while ch != NONE_ID {
        let slot = dom.slots[ch as usize];
        if slot.atom != TagAtom::Text {
            let tag = dom.tag_name(ch).to_ascii_lowercase();
            let s_override =
                resolve_svg_paint_attr(dom.get_attribute(ch, "stroke"), current_color).flatten();
            let f_override =
                resolve_svg_paint_attr(dom.get_attribute(ch, "fill"), current_color).flatten();
            let attr_f = |k: &str| -> f32 {
                dom.get_attribute(ch, k)
                    .and_then(|v| v.trim_end_matches("px").parse::<f32>().ok())
                    .filter(|v| v.is_finite())
                    .unwrap_or(0.0)
            };
            match tag.as_str() {
                "path" => {
                    if let Some(d) = dom.get_attribute(ch, "d") {
                        if !d.trim().is_empty() {
                            out.push(SvgShape::Path {
                                d,
                                stroke: s_override,
                                fill: f_override,
                            });
                        }
                    }
                }
                "rect" => {
                    let w = attr_f("width");
                    let h = attr_f("height");
                    if w > 0.0 && h > 0.0 {
                        out.push(SvgShape::Rect {
                            x: attr_f("x"),
                            y: attr_f("y"),
                            w,
                            h,
                            rx: attr_f("rx").max(attr_f("ry")),
                            stroke: s_override,
                            fill: f_override,
                        });
                    }
                }
                "circle" => {
                    let r = attr_f("r");
                    if r > 0.0 {
                        out.push(SvgShape::Circle {
                            cx: attr_f("cx"),
                            cy: attr_f("cy"),
                            r,
                            stroke: s_override,
                            fill: f_override,
                        });
                    }
                }
                "ellipse" => {
                    let rx = attr_f("rx");
                    let ry = attr_f("ry");
                    if rx > 0.0 && ry > 0.0 {
                        out.push(SvgShape::Ellipse {
                            cx: attr_f("cx"),
                            cy: attr_f("cy"),
                            rx,
                            ry,
                            stroke: s_override,
                            fill: f_override,
                        });
                    }
                }
                "line" => {
                    out.push(SvgShape::Line {
                        x1: attr_f("x1"),
                        y1: attr_f("y1"),
                        x2: attr_f("x2"),
                        y2: attr_f("y2"),
                        stroke: s_override,
                    });
                }
                "polyline" | "polygon" => {
                    if let Some(pts_raw) = dom.get_attribute(ch, "points") {
                        let points = parse_svg_points(&pts_raw);
                        if !points.is_empty() {
                            out.push(SvgShape::Polyline {
                                points,
                                closed: tag == "polygon",
                                stroke: s_override,
                                fill: f_override,
                            });
                        }
                    }
                }
                "g" => collect_svg_shapes(dom, ch, current_color, out),
                _ => {}
            }
        }
        ch = slot.next_sibling;
    }
}

fn direct_element_text(dom: &ArenaDom, node: u32) -> String {
    let mut parts = Vec::new();
    let mut ch = dom.slots[node as usize].first_child;
    while ch != NONE_ID {
        if dom.slots[ch as usize].atom == TagAtom::Text {
            let idx = dom.slots[ch as usize].payload_idx as usize;
            if let Some(view) = dom.text_views.get(idx) {
                let s = dom.slab.get_str(*view);
                let trimmed = s.split_whitespace().collect::<Vec<_>>().join(" ");
                if !trimmed.is_empty() {
                    parts.push(trimmed);
                }
            }
        }
        ch = dom.slots[ch as usize].next_sibling;
    }
    if parts.is_empty() {
        if let Some(val) = dom.form_values.get(&node) {
            return val.clone();
        }
    }
    parts.join(" ")
}

#[inline]
const fn submit_prevented_flag(prevented: bool) -> bool {
    prevented
}

fn intersect_layout_rect(a: LayoutRect, b: LayoutRect) -> Option<LayoutRect> {
    let x0 = a.x.max(b.x);
    let y0 = a.y.max(b.y);
    let x1 = (a.x + a.width).min(b.x + b.width);
    let y1 = (a.y + a.height).min(b.y + b.height);
    if x1 <= x0 || y1 <= y0 {
        None
    } else {
        Some(LayoutRect {
            x: x0,
            y: y0,
            width: x1 - x0,
            height: y1 - y0,
        })
    }
}

fn union_layout_rect(a: LayoutRect, b: LayoutRect) -> LayoutRect {
    if a.width <= 0.0 && a.height <= 0.0 {
        return b;
    }
    if b.width <= 0.0 && b.height <= 0.0 {
        return a;
    }
    let min_x = a.x.min(b.x);
    let min_y = a.y.min(b.y);
    let max_x = (a.x + a.width).max(b.x + b.width);
    let max_y = (a.y + a.height).max(b.y + b.height);
    LayoutRect {
        x: min_x,
        y: min_y,
        width: (max_x - min_x).max(0.0),
        height: (max_y - min_y).max(0.0),
    }
}

fn resolve_node_or_ancestor_rect(dom: &ArenaDom, mut nid: u32) -> Option<LayoutRect> {
    let mut hops = 0usize;
    while nid != 0 && nid != NONE_ID && hops < 64 {
        if let Some(&r) = dom.layout_boxes.get(&nid) {
            if r.width > 0.0 || r.height > 0.0 {
                return Some(r);
            }
        }
        nid = dom.slots.get(nid as usize).map_or(NONE_ID, |s| s.parent);
        hops += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn builtin_browser_navigates_persists_listeners_fetches_subresources_and_websockets() {
        // 1. Spin up a real local HTTP + WebSocket server for external CSS, external JS, JSON fetch(), and WS echo.
        let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("http bind");
        let http_port = http_listener.local_addr().expect("addr").port();

        let ws_listener = TcpListener::bind("127.0.0.1:0").await.expect("ws bind");
        let ws_port = ws_listener.local_addr().expect("ws addr").port();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = http_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let (ct, body) = match path {
                        "/app.css" => (
                            "text/css",
                            ".secret { display: none; } #grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }".to_string(),
                        ),
                        "/app.js" => (
                            "application/javascript",
                            format!(
                                r#"
                                window.__clicks = 0;
                                document.getElementById('status').textContent = 'BootedFromExternalJS';
                                document.getElementById('act').addEventListener('click', (ev) => {{
                                    ev.preventDefault();
                                    window.__clicks += 1;
                                    const badge = document.createElement('span');
                                    badge.id = 'dyn-badge';
                                    badge.textContent = 'ListenerClicks=' + window.__clicks;
                                    document.querySelector('main').appendChild(badge);
                                }});
                                window.__wsUrl = 'ws://127.0.0.1:{ws_port}/echo';
                                "#
                            ),
                        ),
                        "/api/profile" => (
                            "application/json",
                            r#"{"user":"Ada","plan":"pro"}"#.to_string(),
                        ),
                        _ => (
                            "text/html; charset=utf-8",
                            r#"<!doctype html><html><head><title>Builtin Live Suite</title>
                            <link rel="stylesheet" href="/app.css">
                            </head><body><main>
                            <h1>Fast Builtin</h1>
                            <p id="status">Loading</p>
                            <p class="secret">MustStayHidden</p>
                            <div id="grid"><div>A</div><div>B</div></div>
                            <button id="act">Run</button>
                            </main><script src="/app.js"></script></body></html>"#
                                .to_string(),
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        tokio::spawn(async move {
            if let Ok((sock, _)) = ws_listener.accept().await {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(sock).await {
                    while let Some(Ok(msg)) = ws.next().await {
                        if msg.is_text() {
                            let reply = format!("echo:{}", msg.to_text().unwrap_or(""));
                            let _ = ws
                                .send(tokio_tungstenite::tungstenite::Message::Text(reply))
                                .await;
                        }
                    }
                }
            }
        });

        let browser = BuiltinBrowser::new(BuiltinConfig::default());
        let tab = browser.create_tab(1280, 800);
        let page_url = format!("http://127.0.0.1:{http_port}/");

        let err = browser
            .navigate(&tab, &page_url, Duration::from_secs(5))
            .await
            .expect("nav");
        assert!(err.is_none());
        assert_eq!(browser.tab_metadata(&tab).1, "Builtin Live Suite");

        // External CSS `.secret { display: none }` + external JS `/app.js` applied!
        let yaml1 = browser
            .snapshot_yaml(&tab, None, None, false, false)
            .expect("snap1");
        assert!(yaml1.contains("BootedFromExternalJS"));
        assert!(!yaml1.contains("MustStayHidden"));

        // Click fires persistent `addEventListener('click')` closure + `document.createElement` + `appendChild`!
        let (bx, by, bw, bh) = browser.actionable_box(&tab, "#act", true).expect("box");
        browser
            .click_at(&tab, bx + bw * 0.5, by + bh * 0.5, Duration::from_secs(5))
            .await
            .expect("click 1");
        browser
            .click_at(&tab, bx + bw * 0.5, by + bh * 0.5, Duration::from_secs(5))
            .await
            .expect("click 2");

        let yaml2 = browser
            .snapshot_yaml(&tab, None, None, false, false)
            .expect("snap2");
        let logs = browser.drain_console_logs(&tab);
        assert!(
            yaml2.contains("ListenerClicks=2"),
            "yaml2={yaml2}\nlogs={logs:?}"
        );

        // Test in-page `await fetch('/api/profile')`!
        let fetch_res = browser
            .evaluate_js(
                &tab,
                "(async () => { const r = await fetch('/api/profile'); const j = await r.json(); return j.user + ':' + j.plan; })()",
                Duration::from_secs(5),
            )
            .await
            .expect("fetch eval");
        assert_eq!(fetch_res.value, Some(json!("Ada:pro")));

        // Test real in-page `new WebSocket(...)` round-trip!
        let _ = browser
            .evaluate_js(
                &tab,
                r#"(() => {
                    window.__wsMsg = 'pending';
                    const ws = new WebSocket(window.__wsUrl);
                    ws.onopen = () => ws.send('hello-builtin');
                    ws.onmessage = (e) => { window.__wsMsg = e.data; ws.close(); };
                    window.__wsRef = ws;
                })()"#,
                Duration::from_secs(5),
            )
            .await
            .expect("ws open");
        // Allow async loopback handshake + echo frame to arrive and pump into QuickJS.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let ws_val = browser
            .evaluate_js(&tab, "window.__wsMsg", Duration::from_secs(5))
            .await
            .expect("ws read");
        assert_eq!(ws_val.value, Some(json!("echo:hello-builtin")));

        // Verify network telemetry captured HTML, CSS, JS, and fetch()!
        let net = browser.drain_network_exchanges();
        assert!(net.len() >= 4);

        let png = browser.capture_png(&tab).expect("png");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        let pdf = browser.print_to_pdf(&tab).expect("pdf");
        assert!(pdf.starts_with(b"%PDF-1.7"));
    }

    #[tokio::test]
    async fn fast_dom_reflectors_handle_6000_ops_under_16mib_and_lz4_parks_idle_tabs() {
        let cfg = BuiltinConfig {
            js_heap_cap_bytes: 16 * 1024 * 1024,
            ..BuiltinConfig::default()
        };
        let browser = BuiltinBrowser::new(cfg);

        // 1. Cold-tab LZ4 parking & transparent rehydration on a static SSR tab.
        let cold_tab = browser.create_tab(1280, 720);
        let ssr_html = "data:text/html,<!doctype html><html><head><title>SSR Parked</title></head><body><main><h1>Cold Parked Heading</h1><button id=\"b\">Action</button></main></body></html>";
        assert!(browser
            .navigate(&cold_tab, ssr_html, Duration::from_secs(5))
            .await
            .expect("ssr nav")
            .is_none());
        assert_eq!(browser.park_idle_tabs(Duration::ZERO), 1);
        // Accessing `snapshot_yaml` must transparently LZ4-decompress and restore the DOM.
        let restored_yaml = browser
            .snapshot_yaml(&cold_tab, None, None, false, false)
            .expect("unpark snap");
        assert!(restored_yaml.contains("Cold Parked Heading"));
        assert!(restored_yaml.contains("button \"Action\""));

        // 2. 6,000-op JS DOM + localStorage loop inside a strict 16 MiB QuickJS heap ceiling.
        let js_tab = browser.create_tab(1280, 720);
        assert!(browser
            .navigate(
                &js_tab,
                "data:text/html,<!doctype html><html><body><div id=\"mount\"></div></body></html>",
                Duration::from_secs(5)
            )
            .await
            .expect("js nav")
            .is_none());
        let loop_res = browser
            .evaluate_js(
                &js_tab,
                r#"(() => {
                    const m = document.getElementById('mount');
                    for (let i = 0; i < 2000; i++) {
                        const d = document.createElement('div');
                        m.appendChild(d);
                    }
                    for (let j = 0; j < 1000; j++) {
                        localStorage.setItem('k' + j, 'val_' + j);
                    }
                    let hits = 0;
                    for (let j = 0; j < 1000; j++) {
                        if (localStorage.getItem('k' + j) === 'val_' + j) hits++;
                    }
                    return m.children.length + ':' + hits;
                })()"#,
                Duration::from_secs(5),
            )
            .await
            .expect("6000-op loop");
        assert_eq!(loop_res.exception, None);
        assert_eq!(loop_res.value, Some(json!("2000:1000")));
    }

    #[tokio::test]
    async fn navigator_model_context_and_mutation_paint_damage_tracking() {
        let browser = BuiltinBrowser::new(BuiltinConfig::default());
        let tab = browser.create_tab(800, 600);
        let html = r#"data:text/html,<!doctype html><html><head><title>WebMCP &amp; Damage</title>
        <style>body{margin:0;height:2000px;} #clock{width:120px;height:30px;} #panel{width:300px;height:80px;}</style>
        </head><body>
          <div id="clock">00:00</div>
          <div id="panel">Initial</div>
          <script>
            navigator.modelContext.registerTool({
              name: 'sum_pair',
              description: 'Add two numbers',
              inputSchema: { type: 'object', properties: { a: { type: 'number' }, b: { type: 'number' } } },
              annotations: { readOnly: true, untrustedContent: true, consequential: false, autosubmit: false },
              execute: async (params) => ({ sum: (params.a || 0) + (params.b || 0) })
            });
          </script>
        </body></html>"#;

        assert!(browser
            .navigate(&tab, html, Duration::from_secs(5))
            .await
            .expect("nav")
            .is_none());

        // 1. Verify navigator.modelContext registerTool / getTools / callTool / unregisterTool / provideContext / clearContext.
        let tools_res = browser
            .evaluate_js(
                &tab,
                "(async () => await navigator.modelContext.getTools())()",
                Duration::from_secs(5),
            )
            .await
            .expect("getTools");
        let tools = tools_res
            .value
            .as_ref()
            .and_then(Value::as_array)
            .expect("tools array");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], json!("sum_pair"));
        assert_eq!(tools[0]["annotations"]["readOnly"], json!(true));
        assert_eq!(tools[0]["annotations"]["untrustedContent"], json!(true));
        assert_eq!(tools[0]["annotations"]["consequential"], json!(false));
        assert_eq!(tools[0]["annotations"]["autosubmit"], json!(false));

        let call_res = browser
            .evaluate_js(
                &tab,
                "(async () => await navigator.modelContext.callTool('sum_pair', { a: 7, b: 35 }))()",
                Duration::from_secs(5),
            )
            .await
            .expect("callTool");
        assert_eq!(call_res.value, Some(json!({ "sum": 42 })));

        let lifecycle_res = browser
            .evaluate_js(
                &tab,
                r#"(async () => {
                    navigator.modelContext.unregisterTool('sum_pair');
                    const afterUnreg = (await navigator.modelContext.getTools()).length;
                    navigator.modelContext.provideContext({
                        tools: [{
                            name: 'submit_order',
                            description: 'Submit order',
                            annotations: { consequential: true, autosubmit: true },
                            execute: (p) => ({ ok: true, id: p.id })
                        }]
                    });
                    const afterProvide = await navigator.modelContext.getTools();
                    const res = await navigator.modelContext.callTool('submit_order', { id: 9 });
                    navigator.modelContext.clearContext();
                    const afterClear = (await navigator.modelContext.getTools()).length;
                    return { afterUnreg, name: afterProvide[0].name, ann: afterProvide[0].annotations, res, afterClear };
                })()"#,
                Duration::from_secs(5),
            )
            .await
            .expect("lifecycle");
        let lv = lifecycle_res.value.expect("lifecycle val");
        assert_eq!(lv["afterUnreg"], json!(0));
        assert_eq!(lv["name"], json!("submit_order"));
        assert_eq!(lv["ann"]["consequential"], json!(true));
        assert_eq!(lv["ann"]["autosubmit"], json!(true));
        assert_eq!(lv["res"], json!({ "ok": true, "id": 9 }));
        assert_eq!(lv["afterClear"], json!(0));

        // 2. Verify state(), scroll tracking, monotonic mutationSeq, and paintDamageSince with excludeNodeId.
        let st0 = browser.state(&tab);
        assert_eq!(st0.title, "WebMCP & Damage");
        assert_eq!(st0.scroll_x, 0.0);
        assert_eq!(st0.scroll_y, 0.0);

        browser.scroll_by(&tab, 0.0, 240.0);
        let st_scrolled = browser.state(&tab);
        assert!((st_scrolled.scroll_y - 240.0).abs() <= 0.5);

        let no_dmg = browser
            .paint_damage_since(&tab, st0.mutation_seq, None)
            .expect("no damage");
        assert!(!no_dmg.has_damage);
        assert!(no_dmg.damaged_nodes.is_empty());

        let clock_nid = browser
            .evaluate_js(
                &tab,
                "(() => { const c = document.getElementById('clock'); c.textContent = '00:01'; return c.__nid; })()",
                Duration::from_secs(5),
            )
            .await
            .expect("mutate clock")
            .value
            .and_then(|v| v.as_u64())
            .expect("clock nid") as u32;

        let st1 = browser.state(&tab);
        assert!(st1.mutation_seq > st0.mutation_seq);

        // Excluding `#clock` hides the clock-only tick.
        let excluded_dmg = browser
            .paint_damage_since(&tab, st0.mutation_seq, Some(clock_nid))
            .expect("excluded damage");
        assert!(!excluded_dmg.has_damage);

        // Including `#clock` reports the damaged node & non-empty rect.
        let clock_dmg = browser
            .paint_damage_since(&tab, st0.mutation_seq, None)
            .expect("clock damage");
        assert!(clock_dmg.has_damage);
        assert!(clock_dmg.bounding_rect.is_some());

        // Mutating `#panel` while excluding `#clock` reports `#panel`.
        let _ = browser
            .evaluate_js(
                &tab,
                "document.getElementById('panel').textContent = 'Updated';",
                Duration::from_secs(5),
            )
            .await
            .expect("mutate panel");
        let panel_dmg = browser
            .paint_damage_since(&tab, st1.mutation_seq, Some(clock_nid))
            .expect("panel damage");
        assert!(panel_dmg.has_damage);
        assert!(!panel_dmg.damaged_nodes.is_empty());
        assert!(panel_dmg.bounding_rect.is_some());
    }

    #[tokio::test]
    async fn builtin_scroll_evicts_inline_text_and_query_ax_tracks_focus() {
        let mut html = String::from(
            "<!doctype html><html><head><title>Long Doc</title></head><body>\
            <button id=\"primary\">Deploy Release</button>\
            <button id=\"disabled-btn\" disabled>Archive</button>\
            <input id=\"chk\" type=\"checkbox\" aria-label=\"Enable Telemetry\" checked>\
            <button id=\"acc\" aria-expanded=\"true\">Details</button>\
            <button id=\"tab1\" role=\"tab\" aria-selected=\"true\">Metrics</button>",
        );
        for i in 0..1_200 {
            html.push_str(&format!(
                "<p>Log line {i:04}: status ok processing batch item payload for eviction verification.</p>"
            ));
        }
        html.push_str("</body></html>");

        let browser = BuiltinBrowser::new(BuiltinConfig {
            viewport_width: 800,
            viewport_height: 600,
            ..Default::default()
        });
        let tab = browser.create_tab(800, 600);
        use base64::Engine as _;
        let data_url = format!(
            "data:text/html;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(html.as_bytes())
        );
        browser
            .navigate(&tab, &data_url, Duration::from_secs(5))
            .await
            .expect("navigate");

        // 1. Initial layout evicts far-offscreen paragraphs while keeping top nodes resident.
        let stats0 = browser.inline_eviction_stats(&tab);
        assert!(stats0.evicted_inline_nodes > 900, "stats0={stats0:?}");
        assert!(stats0.resident_inline_nodes > 0 && stats0.resident_inline_nodes < 300);

        // 2. Scroll far down -> top nodes evict and mid-document nodes lazily re-hydrate.
        browser.scroll_to(&tab, 0.0, 12_000.0);
        let stats1 = browser.inline_eviction_stats(&tab);
        assert!(stats1.total_rehydrations > 0, "stats1={stats1:?}");
        assert!(stats1.evicted_inline_nodes > 800);
        assert!(stats1.resident_inline_nodes < 350);

        // 3. Direct query_ax finds button, clicks its center to focus, and verifies `focused: true`.
        let btn_res = browser
            .query_ax(
                &tab,
                &AxQueryFilter {
                    role: Some("button".into()),
                    name: Some("Deploy".into()),
                    limit: 10,
                    ..Default::default()
                },
            )
            .expect("query button");
        assert_eq!(btn_res.nodes.len(), 1);
        let b = btn_res.nodes[0].bounds.expect("button bounds");
        browser
            .click_at(
                &tab,
                f64::from(b.x + b.width * 0.5),
                f64::from(b.y + b.height * 0.5),
                Duration::from_secs(5),
            )
            .await
            .expect("click");

        let focused = browser
            .query_ax(
                &tab,
                &AxQueryFilter {
                    focused: Some(true),
                    limit: 10,
                    ..Default::default()
                },
            )
            .expect("query focused");
        assert_eq!(focused.nodes.len(), 1);
        assert_eq!(focused.nodes[0].name, "Deploy Release");
        assert!(focused.nodes[0].states.focused);
    }

    #[tokio::test]
    async fn es_modules_inline_external_relative_imports_defer_and_nomodule() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (ct, body) = match path {
                        "/assets/math.js" => (
                            "application/javascript",
                            "export const FACTOR = 6;\nexport function mul(a, b) { return a * b; }\n",
                        ),
                        "/assets/root-helper.js" => (
                            "application/javascript",
                            "export const TAG = 'esm-ok';\n",
                        ),
                        "/assets/main.js" => (
                            "application/javascript",
                            r#"
                            import { FACTOR, mul } from './math.js';
                            import { TAG } from '/assets/root-helper.js';
                            export const ANSWER = mul(FACTOR, 7);
                            window.__order.push('ext-module');
                            window.__metaUrl = import.meta.url;
                            document.getElementById('out').textContent = `${TAG}:${ANSWER}`;
                            "#,
                        ),
                        _ => (
                            "text/html; charset=utf-8",
                            r#"<!doctype html><html><head><title>ESM Suite</title>
                            <script>window.__order = ['classic'];</script>
                            <script nomodule>window.__order.push('nomodule-should-skip');</script>
                            <script type="module" src="/assets/main.js"></script>
                            <script type="module">
                              import { mul } from './assets/math.js';
                              export const inlineVal = mul(3, 4);
                              window.__order.push('inline-module:' + inlineVal);
                            </script>
                            </head><body><p id="out">pending</p></body></html>"#,
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let browser = BuiltinBrowser::new(BuiltinConfig::default());
        let tab = browser.create_tab(1024, 768);
        let url = format!("http://127.0.0.1:{port}/");
        assert!(browser
            .navigate(&tab, &url, Duration::from_secs(5))
            .await
            .expect("nav")
            .is_none());

        let logs = browser.drain_console_logs(&tab);
        assert!(logs.is_empty(), "unexpected console logs: {logs:?}");

        let probe = browser
            .evaluate_js(
                &tab,
                "({ out: document.getElementById('out').textContent, order: window.__order, metaUrl: window.__metaUrl, readyState: document.readyState })",
                Duration::from_secs(5),
            )
            .await
            .expect("probe")
            .value
            .expect("val");

        assert_eq!(probe["out"], json!("esm-ok:42"));
        assert_eq!(
            probe["order"],
            json!(["classic", "ext-module", "inline-module:12"])
        );
        assert_eq!(
            probe["metaUrl"],
            json!(format!("http://127.0.0.1:{port}/assets/main.js"))
        );
        assert_eq!(probe["readyState"], json!("complete"));
    }

    #[tokio::test]
    async fn cssom_style_methods_dom_parser_svg_and_modern_web_apis() {
        let html = r#"<!doctype html><html><head><title>DOM & SVG Suite</title>
        <style>
          :root { --row-height: 24px; --accent: #38bdf8; }
          body { margin: 0; background: #09090b; color: #fafafa; }
          .row { height: var(--row-height); display: grid; grid-template-columns: minmax(120px, 1fr) 80px; }
          .ico { width: 20px; height: 20px; display: inline-block; color: var(--accent); }
        </style>
        </head><body>
          <div id="icon-slot" class="ico"></div>
          <div id="list"></div>
          <script type="module">
            // 1. CSSOM style.setProperty / getPropertyValue / removeProperty (including custom props)
            const rootStyle = document.documentElement.style;
            rootStyle.setProperty('--row-height', '36px');
            rootStyle.setProperty('--temp-Var', '123px');
            rootStyle.setProperty('background-color', '#111113', 'important');
            window.__cssProps = {
              rowH: rootStyle.getPropertyValue('--row-height'),
              tempCase: rootStyle.getPropertyValue('--temp-Var'),
              bg: rootStyle.getPropertyValue('background-color'),
              removed: rootStyle.removeProperty('--temp-Var'),
              afterRemove: rootStyle.getPropertyValue('--temp-Var'),
            };

            // 2. DOMParser + importNode + cloneNode + replaceChildren + DocumentFragment + instanceof Node
            const parser = new DOMParser();
            const svgDoc = parser.parseFromString(
              '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="20" height="20"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M9 3v18"/></svg>',
              'image/svg+xml'
            );
            const imported = document.importNode(svgDoc.documentElement, true);
            const cloned = imported.cloneNode(true);
            document.getElementById('icon-slot').replaceChildren(cloned);

            const frag = document.createDocumentFragment();
            const row = document.createElement('div');
            row.className = 'row';
            row.id = 'r1';
            const c1 = document.createElement('span');
            c1.textContent = 'alpha.txt';
            const c2 = document.createElement('span');
            c2.textContent = '4 KiB';
            row.append(c1, c2);
            frag.appendChild(row);
            const list = document.getElementById('list');
            list.replaceChildren(frag);

            // 3. ResizeObserver + Blob + createElementNS + timers + scroll metrics
            window.__roFired = false;
            const ro = new ResizeObserver((entries) => {
              if (entries.length > 0 && entries[0].target === list) window.__roFired = true;
            });
            ro.observe(list);
            const iv = setInterval(() => {}, 25000);
            clearInterval(iv);
            const svgEl = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            const blob = new Blob(['hello'], { type: 'text/plain' });
            list.scrollTop = 15;
            window.__checks = {
              isNode: row instanceof Node,
              containsChild: list.contains(c1),
              svgTag: svgEl.tagName,
              blobOk: (blob instanceof Blob) && blob.size === 5,
              scrollTop: list.scrollTop,
              rowRectH: row.getBoundingClientRect().height,
            };
          </script>
        </body></html>"#;

        let browser = BuiltinBrowser::new(BuiltinConfig {
            viewport_width: 400,
            viewport_height: 200,
            ..Default::default()
        });
        let tab = browser.create_tab(400, 200);
        use base64::Engine as _;
        let data_url = format!(
            "data:text/html;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(html.as_bytes())
        );
        assert!(browser
            .navigate(&tab, &data_url, Duration::from_secs(5))
            .await
            .expect("nav")
            .is_none());

        let logs = browser.drain_console_logs(&tab);
        assert!(logs.is_empty(), "unexpected console logs: {logs:?}");

        let res = browser
            .evaluate_js(
                &tab,
                "({ css: window.__cssProps, checks: window.__checks, ro: window.__roFired })",
                Duration::from_secs(5),
            )
            .await
            .expect("eval")
            .value
            .expect("val");

        assert_eq!(res["css"]["rowH"], json!("36px"));
        assert_eq!(res["css"]["tempCase"], json!("123px"));
        assert_eq!(res["css"]["bg"], json!("#111113"));
        assert_eq!(res["css"]["removed"], json!("123px"));
        assert_eq!(res["css"]["afterRemove"], json!(""));
        assert_eq!(res["checks"]["isNode"], json!(true));
        assert_eq!(res["checks"]["containsChild"], json!(true));
        assert_eq!(res["checks"]["svgTag"], json!("svg"));
        assert_eq!(res["checks"]["blobOk"], json!(true));
        assert_eq!(res["checks"]["scrollTop"], json!(15));
        assert_eq!(res["checks"]["rowRectH"].as_f64(), Some(36.0));
        assert_eq!(res["ro"], json!(true));

        // Verify inline SVG was collected into PaintCommand and rasterized into non-blank PNG pixels.
        let (cmds, _, _) = browser.collect_paint_commands(&tab).expect("cmds");
        assert!(
            cmds.iter().any(|c| c.svg.is_some()),
            "expected inline <svg> paint command"
        );
        let png = browser.capture_png(&tab).expect("png");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    }
}
