//! Demand-driven Stage-2 layout engine for `papz-builtin`:
//! - `taffy` Block, Flexbox, and CSS Grid (`TraversePartialTree` over `u32` Arena IDs; omits `taffy_tree`)
//! - PLDI 2025 *Spineless Traversal* depth-ordered dirty-root min-heap
//! - Clean-room SFNT (`head`/`hhea`/`hmtx`/`cmap`) typography metrics (`0` RGBA glyph buffers)
//! - 64-byte header-only PNG/JPEG/WebP/GIF intrinsic image dimension prober (`0` RGBA decode RAM).

#![forbid(unsafe_code)]

pub mod sfnt;

use papz_style::{
    AlignMode, ComputedStyle, DisplayMode, FlexDirection as CssFlexDir, GridTrack, PositionMode,
};
use sfnt::{fallback_char_advance_em, measure_wrapped_text, SfntFontMetrics};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use taffy::prelude::*;
use taffy::{
    compute_block_layout, compute_cached_layout, compute_flexbox_layout, compute_grid_layout,
    compute_hidden_layout, compute_leaf_layout, compute_oof_layout, compute_root_layout,
    round_layout, Cache, CacheTree, CalcHandle, LayoutOutput,
};

/// Offscreen eviction margin measured in multiples of `viewport_height` above and below
/// the active scroll viewport `[scroll_y, scroll_y + viewport_height]`.
pub const OFFSCREEN_EVICTION_VIEWPORT_MARGIN: f32 = 2.0;

/// Single wrapped line segment computed for a resident inline text box.
#[derive(Debug, Clone, PartialEq)]
pub struct WrappedInlineLine {
    pub byte_start: u32,
    pub byte_len: u32,
    pub width_px: f32,
    pub y_offset_px: f32,
}

/// Fixed-size compact summary retained for evicted offscreen inline text boxes
/// (`> 2 * viewport_height` away from the current scroll viewport) so layout geometry
/// and `scroll_height` remain stable while dropping resident text strings and wrapped-line vectors.
#[derive(Debug, Clone, PartialEq)]
pub struct EvictedInlineSummary {
    pub char_count: u32,
    pub byte_len: u32,
    pub measured_width: f32,
    pub measured_height: f32,
    pub content_hash: u64,
    pub snippet: [u8; 32],
    pub snippet_len: u8,
    pub font_size_px: f32,
    pub line_height_px: f32,
    pub font_weight: u16,
    pub monospace: bool,
    pub wrap_width_px: Option<f32>,
}

impl EvictedInlineSummary {
    /// Builds a zero-allocation eviction summary from resident inline text and its measured box.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_text(
        text: &str,
        measured_width: f32,
        measured_height: f32,
        font_size_px: f32,
        line_height_px: f32,
        font_weight: u16,
        monospace: bool,
        wrap_width_px: Option<f32>,
    ) -> Self {
        let mut snippet = [0u8; 32];
        let mut snippet_len = 0usize;
        for ch in text.chars() {
            let n = ch.len_utf8();
            if snippet_len + n > snippet.len() {
                break;
            }
            ch.encode_utf8(&mut snippet[snippet_len..snippet_len + n]);
            snippet_len += n;
        }
        Self {
            char_count: text.chars().count().min(u32::MAX as usize) as u32,
            byte_len: text.len().min(u32::MAX as usize) as u32,
            measured_width,
            measured_height,
            content_hash: compact_inline_text_hash(text),
            snippet,
            snippet_len: snippet_len as u8,
            font_size_px,
            line_height_px,
            font_weight,
            monospace,
            wrap_width_px,
        }
    }

    /// Returns the lightweight UTF-8 preview snippet preserved across eviction.
    #[must_use]
    pub fn snippet_str(&self) -> &str {
        let len = (self.snippet_len as usize).min(self.snippet.len());
        std::str::from_utf8(&self.snippet[..len]).unwrap_or("")
    }
}

/// Accounting counters for offscreen inline-text eviction and scroll re-hydration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InlineEvictionStats {
    pub resident_inline_nodes: usize,
    pub evicted_inline_nodes: usize,
    pub resident_text_bytes: usize,
    pub resident_line_entries: usize,
    pub evicted_original_bytes: usize,
    pub total_evictions: u64,
    pub total_rehydrations: u64,
}

/// Resident vs. evicted inline text entry stored in `InlineTextCache` (`Send + Sync`, zero `taffy::Style` retention).
#[derive(Debug, Clone, PartialEq)]
pub enum InlineTextEntry {
    Resident {
        content: String,
        wrapped_lines: Vec<WrappedInlineLine>,
        rect: LayoutRect,
        font_size_px: f32,
        line_height_px: f32,
        font_weight: u16,
        monospace: bool,
    },
    Evicted {
        summary: EvictedInlineSummary,
        rect: LayoutRect,
    },
}

/// `Send + Sync` persistent inline-text layout cache retained across scrolls without keeping
/// ephemeral `TaffyArenaTree` / `taffy::Style` allocations alive between layout passes.
#[derive(Debug, Clone, Default)]
pub struct InlineTextCache {
    pub entries: HashMap<u32, InlineTextEntry>,
    total_evictions: u64,
    total_rehydrations: u64,
    stats: InlineEvictionStats,
}

impl InlineTextCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Evicts resident inline entries `> 2 * viewport_h` away from `[scroll_y, scroll_y + viewport_h]`
    /// and lazily re-hydrates evicted entries that have scrolled back within range.
    pub fn compact_offscreen<F>(
        &mut self,
        scroll_y: f32,
        viewport_h: f32,
        sfnt: Option<&SfntFontMetrics>,
        mut hydrate_text: F,
    ) -> InlineEvictionStats
    where
        F: FnMut(u32) -> Option<String>,
    {
        let mut stats = InlineEvictionStats::default();
        let node_ids: Vec<u32> = self.entries.keys().copied().collect();

        for nid in node_ids {
            let Some(entry) = self.entries.get_mut(&nid) else {
                continue;
            };
            match entry {
                InlineTextEntry::Resident {
                    content,
                    wrapped_lines,
                    rect,
                    font_size_px,
                    line_height_px,
                    font_weight,
                    monospace,
                } => {
                    let r = *rect;
                    let in_window =
                        TaffyArenaTree::is_box_within_eviction_window(r, scroll_y, viewport_h);
                    if !in_window && (r.height > 0.0 || r.width > 0.0) {
                        let summary = EvictedInlineSummary::from_text(
                            content,
                            r.width,
                            r.height,
                            *font_size_px,
                            *line_height_px,
                            *font_weight,
                            *monospace,
                            (r.width > 0.0).then_some(r.width),
                        );
                        stats.evicted_inline_nodes += 1;
                        stats.evicted_original_bytes += summary.byte_len as usize;
                        *entry = InlineTextEntry::Evicted { summary, rect: r };
                        self.total_evictions = self.total_evictions.saturating_add(1);
                    } else {
                        if wrapped_lines.is_empty() && !content.is_empty() {
                            let max_w = (r.width > 0.0).then_some(r.width);
                            let (lines, _, _) = compute_wrapped_inline_lines(
                                content,
                                *font_size_px,
                                *line_height_px,
                                *font_weight,
                                *monospace,
                                max_w,
                                sfnt,
                            );
                            *wrapped_lines = lines;
                        }
                        stats.resident_inline_nodes += 1;
                        stats.resident_text_bytes += content.len();
                        stats.resident_line_entries += wrapped_lines.len();
                    }
                }
                InlineTextEntry::Evicted { summary, rect } => {
                    let r = *rect;
                    let in_window =
                        TaffyArenaTree::is_box_within_eviction_window(r, scroll_y, viewport_h);
                    if in_window {
                        let sum = summary.clone();
                        if let Some(restored) = hydrate_text(nid) {
                            let max_w = sum
                                .wrap_width_px
                                .or((r.width > 0.0).then_some(r.width));
                            let (lines, _, _) = compute_wrapped_inline_lines(
                                &restored,
                                sum.font_size_px,
                                sum.line_height_px,
                                sum.font_weight,
                                sum.monospace,
                                max_w,
                                sfnt,
                            );
                            stats.resident_inline_nodes += 1;
                            stats.resident_text_bytes += restored.len();
                            stats.resident_line_entries += lines.len();
                            *entry = InlineTextEntry::Resident {
                                content: restored,
                                wrapped_lines: lines,
                                rect: r,
                                font_size_px: sum.font_size_px,
                                line_height_px: sum.line_height_px,
                                font_weight: sum.font_weight,
                                monospace: sum.monospace,
                            };
                            self.total_rehydrations = self.total_rehydrations.saturating_add(1);
                        } else {
                            stats.evicted_inline_nodes += 1;
                            stats.evicted_original_bytes += sum.byte_len as usize;
                        }
                    } else {
                        stats.evicted_inline_nodes += 1;
                        stats.evicted_original_bytes += summary.byte_len as usize;
                    }
                }
            }
        }

        stats.total_evictions = self.total_evictions;
        stats.total_rehydrations = self.total_rehydrations;
        self.stats = stats;
        stats
    }

    #[must_use]
    pub const fn stats(&self) -> InlineEvictionStats {
        self.stats
    }

    #[must_use]
    pub fn evicted_summary(&self, node_id: u32) -> Option<&EvictedInlineSummary> {
        match self.entries.get(&node_id)? {
            InlineTextEntry::Evicted { summary, .. } => Some(summary),
            InlineTextEntry::Resident { .. } => None,
        }
    }

    #[must_use]
    pub fn wrapped_lines(&self, node_id: u32) -> &[WrappedInlineLine] {
        match self.entries.get(&node_id) {
            Some(InlineTextEntry::Resident { wrapped_lines, .. }) => wrapped_lines.as_slice(),
            _ => &[],
        }
    }

    #[must_use]
    pub fn resident_heap_bytes(&self) -> usize {
        self.entries
            .values()
            .map(|entry| match entry {
                InlineTextEntry::Resident {
                    content,
                    wrapped_lines,
                    ..
                } => {
                    content.capacity()
                        + wrapped_lines.capacity() * std::mem::size_of::<WrappedInlineLine>()
                }
                InlineTextEntry::Evicted { .. } => 0,
            })
            .sum()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.stats = InlineEvictionStats {
            total_evictions: self.total_evictions,
            total_rehydrations: self.total_rehydrations,
            ..InlineEvictionStats::default()
        };
    }
}

/// Fast 64-bit FNV-1a content fingerprint used to validate evicted inline text summaries.
#[must_use]
pub fn compact_inline_text_hash(text: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in text.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LayoutRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl LayoutRect {
    #[must_use]
    pub const fn center(self) -> (f32, f32) {
        (self.x + self.width * 0.5, self.y + self.height * 0.5)
    }

    #[must_use]
    pub fn contains_point(self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.width && py >= self.y && py <= self.y + self.height
    }
}

/// Depth-ordered priority queue for incremental layout invalidation (*Spineless Traversal*, PLDI 2025).
/// Pops the shallowest dirty DOM node first (`depth: u16`) without walking clean ancestor spines.
#[derive(Debug, Default)]
pub struct SpinelessDirtyQueue {
    heap: BinaryHeap<Reverse<(u16, u32)>>,
    queued: HashSet<u32>,
}

impl SpinelessDirtyQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_dirty(&mut self, node_id: u32, depth: u16) {
        if self.queued.insert(node_id) {
            self.heap.push(Reverse((depth, node_id)));
        }
    }

    pub fn pop_shallowest(&mut self) -> Option<(u16, u32)> {
        let Reverse((depth, id)) = self.heap.pop()?;
        self.queued.remove(&id);
        Some((depth, id))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    pub fn clear(&mut self) {
        self.heap.clear();
        self.queued.clear();
    }
}

/// Leaf measurement payload attached to `u32` Arena nodes when building a `TaffyArenaTree`.
#[derive(Debug, Clone, Default)]
pub enum LeafPayload {
    #[default]
    None,
    Text {
        content: String,
        font_size_px: f32,
        line_height_px: f32,
        font_weight: u16,
        monospace: bool,
    },
    /// Compact offscreen inline-text summary retained after eviction (`0` heap allocations).
    EvictedText(EvictedInlineSummary),
    IntrinsicBox {
        width: f32,
        height: f32,
    },
}

/// Contiguous per-node layout state indexed directly by `papz-dom` `u32` slot index.
pub struct ArenaLayoutSlot {
    pub style: Style,
    pub children: Vec<u32>,
    pub leaf: LeafPayload,
    /// Resident wrapped inline line runs (cleared + shrunk to 0 capacity when evicted offscreen).
    pub wrapped_lines: Vec<WrappedInlineLine>,
    /// Cached page-space layout box from the most recent layout pass.
    pub world_rect: LayoutRect,
    cache: Cache,
    unrounded: Layout,
    final_layout: Layout,
    hoisted: Vec<NodeId>,
}

impl Default for ArenaLayoutSlot {
    fn default() -> Self {
        Self {
            style: Style::default(),
            children: Vec::new(),
            leaf: LeafPayload::None,
            wrapped_lines: Vec::new(),
            world_rect: LayoutRect::default(),
            cache: Cache::new(),
            unrounded: Layout::with_order(0),
            final_layout: Layout::with_order(0),
            hoisted: Vec::new(),
        }
    }
}

/// Zero-`slotmap` Taffy layout tree operating directly over `u32`-indexed arena slots.
pub struct TaffyArenaTree {
    pub slots: Vec<ArenaLayoutSlot>,
    pub sfnt: Option<SfntFontMetrics>,
    total_evictions: u64,
    total_rehydrations: u64,
    eviction_stats: InlineEvictionStats,
}

impl TaffyArenaTree {
    #[must_use]
    pub fn with_capacity(node_count: usize) -> Self {
        let mut slots = Vec::with_capacity(node_count);
        slots.resize_with(node_count, ArenaLayoutSlot::default);
        Self {
            slots,
            sfnt: None,
            total_evictions: 0,
            total_rehydrations: 0,
            eviction_stats: InlineEvictionStats::default(),
        }
    }

    /// Translates `papz-style::ComputedStyle` into a `taffy::Style` on slot `id`.
    pub fn configure_node(
        &mut self,
        id: u32,
        css: &ComputedStyle,
        children: Vec<u32>,
        leaf: LeafPayload,
    ) {
        let Some(slot) = self.slots.get_mut(id as usize) else {
            return;
        };
        slot.style = css_to_taffy_style(css, &leaf);
        slot.children = children;
        slot.leaf = leaf;
        slot.wrapped_lines.clear();
        slot.cache.clear();
    }

    /// Returns true when `rect` lies within `2 * viewport_h` of `[scroll_y, scroll_y + viewport_h]`.
    #[must_use]
    pub fn is_box_within_eviction_window(rect: LayoutRect, scroll_y: f32, viewport_h: f32) -> bool {
        let vh = viewport_h.max(1.0);
        let margin = vh * OFFSCREEN_EVICTION_VIEWPORT_MARGIN;
        let min_y = scroll_y - margin;
        let max_y = scroll_y + vh + margin;
        let box_bottom = rect.y + rect.height;
        box_bottom >= min_y && rect.y <= max_y
    }

    /// Evicts resident inline text strings and wrapped-line vectors for layout boxes more than
    /// `2 * viewport_h` away from `[scroll_y, scroll_y + viewport_h]`, replacing them with a
    /// compact `EvictedInlineSummary`, and lazily re-hydrates previously evicted boxes that have
    /// scrolled back within range using `hydrate_text`.
    pub fn compact_offscreen_inline_text<F>(
        &mut self,
        scroll_y: f32,
        viewport_h: f32,
        mut hydrate_text: F,
    ) -> InlineEvictionStats
    where
        F: FnMut(u32) -> Option<String>,
    {
        let mut stats = InlineEvictionStats {
            total_evictions: self.total_evictions,
            total_rehydrations: self.total_rehydrations,
            ..InlineEvictionStats::default()
        };

        // 1. Walk all slots, evicting far-offscreen inline text and re-hydrating in-window text.
        let sfnt_ref = self.sfnt.as_ref();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            let rect = slot.world_rect;
            let in_window = Self::is_box_within_eviction_window(rect, scroll_y, viewport_h);

            match &slot.leaf {
                LeafPayload::Text {
                    content,
                    font_size_px,
                    line_height_px,
                    font_weight,
                    monospace,
                } => {
                    if content.is_empty() {
                        continue;
                    }
                    if !in_window && (rect.height > 0.0 || rect.width > 0.0) {
                        let summary = EvictedInlineSummary::from_text(
                            content,
                            rect.width,
                            rect.height,
                            *font_size_px,
                            *line_height_px,
                            *font_weight,
                            *monospace,
                            (rect.width > 0.0).then_some(rect.width),
                        );
                        stats.evicted_inline_nodes += 1;
                        stats.evicted_original_bytes += summary.byte_len as usize;
                        slot.leaf = LeafPayload::EvictedText(summary);
                        slot.wrapped_lines.clear();
                        slot.wrapped_lines.shrink_to_fit();
                        self.total_evictions = self.total_evictions.saturating_add(1);
                    } else {
                        if slot.wrapped_lines.is_empty() {
                            let max_w = (rect.width > 0.0).then_some(rect.width);
                            let (lines, _, _) = compute_wrapped_inline_lines(
                                content,
                                *font_size_px,
                                *line_height_px,
                                *font_weight,
                                *monospace,
                                max_w,
                                sfnt_ref,
                            );
                            slot.wrapped_lines = lines;
                        }
                        stats.resident_inline_nodes += 1;
                        stats.resident_text_bytes += content.len();
                        stats.resident_line_entries += slot.wrapped_lines.len();
                    }
                }
                LeafPayload::EvictedText(summary) => {
                    if in_window {
                        let summary_copy = summary.clone();
                        if let Some(restored) = hydrate_text(idx as u32) {
                            let max_w = summary_copy
                                .wrap_width_px
                                .or((rect.width > 0.0).then_some(rect.width));
                            let (lines, _, _) = compute_wrapped_inline_lines(
                                &restored,
                                summary_copy.font_size_px,
                                summary_copy.line_height_px,
                                summary_copy.font_weight,
                                summary_copy.monospace,
                                max_w,
                                sfnt_ref,
                            );
                            stats.resident_inline_nodes += 1;
                            stats.resident_text_bytes += restored.len();
                            stats.resident_line_entries += lines.len();
                            slot.wrapped_lines = lines;
                            slot.leaf = LeafPayload::Text {
                                content: restored,
                                font_size_px: summary_copy.font_size_px,
                                line_height_px: summary_copy.line_height_px,
                                font_weight: summary_copy.font_weight,
                                monospace: summary_copy.monospace,
                            };
                            self.total_rehydrations = self.total_rehydrations.saturating_add(1);
                        } else {
                            stats.evicted_inline_nodes += 1;
                            stats.evicted_original_bytes += summary_copy.byte_len as usize;
                        }
                    } else {
                        stats.evicted_inline_nodes += 1;
                        stats.evicted_original_bytes += summary.byte_len as usize;
                    }
                }
                LeafPayload::None | LeafPayload::IntrinsicBox { .. } => {}
            }
        }

        // 2. Snapshot cumulative counters onto the tree for O(1) inspection.
        stats.total_evictions = self.total_evictions;
        stats.total_rehydrations = self.total_rehydrations;
        self.eviction_stats = stats;
        stats
    }

    /// Returns the most recent offscreen inline-text eviction & residency accounting stats.
    #[must_use]
    pub const fn inline_eviction_stats(&self) -> InlineEvictionStats {
        self.eviction_stats
    }

    /// Returns the compact eviction summary if slot `node_id` is currently evicted offscreen.
    #[must_use]
    pub fn evicted_summary(&self, node_id: u32) -> Option<&EvictedInlineSummary> {
        match &self.slots.get(node_id as usize)?.leaf {
            LeafPayload::EvictedText(summary) => Some(summary),
            _ => None,
        }
    }

    /// Returns resident wrapped line segments for `node_id` (empty when evicted or non-text).
    #[must_use]
    pub fn wrapped_lines(&self, node_id: u32) -> &[WrappedInlineLine] {
        self.slots
            .get(node_id as usize)
            .map_or(&[], |s| s.wrapped_lines.as_slice())
    }

    /// Estimates resident heap memory (in bytes) held by inline text strings and wrapped-line
    /// vectors across all slots — used to verify bounded memory under scroll eviction.
    #[must_use]
    pub fn resident_inline_heap_bytes(&self) -> usize {
        self.slots
            .iter()
            .map(|slot| {
                let text_cap = match &slot.leaf {
                    LeafPayload::Text { content, .. } => content.capacity(),
                    _ => 0,
                };
                let lines_cap = slot.wrapped_lines.capacity()
                    * std::mem::size_of::<WrappedInlineLine>();
                text_cap + lines_cap
            })
            .sum()
    }

    /// Preserves cumulative eviction/rehydration counters when rebuilding a tree across layouts.
    pub fn inherit_eviction_counters(&mut self, prev: &Self) {
        self.total_evictions = prev.total_evictions;
        self.total_rehydrations = prev.total_rehydrations;
    }

    /// Exports all resident and evicted inline-text slots into a compact `Send + Sync`
    /// `InlineTextCache` so `ArenaDom` can discard ephemeral `taffy::Style` state after layout.
    pub fn into_inline_cache(self, prev_evictions: u64, prev_rehydrations: u64) -> InlineTextCache {
        let mut entries = HashMap::new();
        for (idx, slot) in self.slots.into_iter().enumerate() {
            let rect = slot.world_rect;
            match slot.leaf {
                LeafPayload::Text {
                    content,
                    font_size_px,
                    line_height_px,
                    font_weight,
                    monospace,
                } if !content.is_empty() => {
                    entries.insert(
                        idx as u32,
                        InlineTextEntry::Resident {
                            content,
                            wrapped_lines: slot.wrapped_lines,
                            rect,
                            font_size_px,
                            line_height_px,
                            font_weight,
                            monospace,
                        },
                    );
                }
                LeafPayload::EvictedText(summary) => {
                    entries.insert(idx as u32, InlineTextEntry::Evicted { summary, rect });
                }
                _ => {}
            }
        }
        let total_evictions = prev_evictions.saturating_add(self.total_evictions);
        let total_rehydrations = prev_rehydrations.saturating_add(self.total_rehydrations);
        let mut stats = self.eviction_stats;
        stats.total_evictions = total_evictions;
        stats.total_rehydrations = total_rehydrations;
        InlineTextCache {
            entries,
            total_evictions,
            total_rehydrations,
            stats,
        }
    }

    /// Invalidates cached Taffy measurements along dirty subtrees popped from `SpinelessDirtyQueue`
    /// and recomputes layout from `root_id`.
    pub fn compute_with_spineless_queue(
        &mut self,
        root_id: u32,
        viewport_w: f32,
        viewport_h: f32,
        dirty_queue: &mut SpinelessDirtyQueue,
    ) -> (Vec<(u32, LayoutRect)>, f32, f32) {
        while let Some((_depth, dirty_id)) = dirty_queue.pop_shallowest() {
            self.invalidate_subtree_cache(dirty_id);
        }
        self.compute_full(root_id, viewport_w, viewport_h)
    }

    fn invalidate_subtree_cache(&mut self, node_id: u32) {
        let Some(slot) = self.slots.get_mut(node_id as usize) else {
            return;
        };
        slot.cache.clear();
        let children = slot.children.clone();
        for ch in children {
            self.invalidate_subtree_cache(ch);
        }
    }

    /// Runs Taffy Block/Flexbox/Grid layout from `root_id` and returns flattened page-space
    /// `(node_id, LayoutRect)` pairs plus `(scroll_width, scroll_height)`.
    pub fn compute_full(
        &mut self,
        root_id: u32,
        viewport_w: f32,
        viewport_h: f32,
    ) -> (Vec<(u32, LayoutRect)>, f32, f32) {
        if (root_id as usize) >= self.slots.len() {
            return (Vec::new(), viewport_w, viewport_h);
        }
        let avail = Size {
            width: AvailableSpace::Definite(viewport_w),
            height: AvailableSpace::MaxContent,
        };
        let root_nid = NodeId::from(root_id as usize);
        compute_root_layout(self, root_nid, avail);
        round_layout(self, root_nid);

        let mut rects = Vec::with_capacity(self.slots.len());
        let mut max_right = viewport_w;
        let mut max_bottom = viewport_h;
        self.collect_world_rects(
            root_id,
            0.0,
            0.0,
            &mut rects,
            &mut max_right,
            &mut max_bottom,
        );
        (rects, max_right, max_bottom)
    }

    fn collect_world_rects(
        &mut self,
        id: u32,
        parent_x: f32,
        parent_y: f32,
        out: &mut Vec<(u32, LayoutRect)>,
        max_right: &mut f32,
        max_bottom: &mut f32,
    ) {
        let Some(slot) = self.slots.get_mut(id as usize) else {
            return;
        };
        if slot.style.display == Display::None {
            slot.world_rect = LayoutRect::default();
            out.push((id, LayoutRect::default()));
            return;
        }
        let lay = slot.final_layout;
        let wx = parent_x + lay.location.x;
        let wy = parent_y + lay.location.y;
        let rect = LayoutRect {
            x: wx,
            y: wy,
            width: lay.size.width,
            height: lay.size.height,
        };
        slot.world_rect = rect;
        let children = slot.children.clone();
        *max_right = max_right.max(rect.x + rect.width);
        *max_bottom = max_bottom.max(rect.y + rect.height);
        out.push((id, rect));
        for ch in children {
            self.collect_world_rects(ch, wx, wy, out, max_right, max_bottom);
        }
    }
}

pub struct U32ChildIter<'a>(std::slice::Iter<'a, u32>);

impl Iterator for U32ChildIter<'_> {
    type Item = NodeId;
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|&id| NodeId::from(id as usize))
    }
}

impl taffy::TraversePartialTree for TaffyArenaTree {
    type ChildIter<'a> = U32ChildIter<'a>;

    fn child_ids(&self, node_id: NodeId) -> Self::ChildIter<'_> {
        U32ChildIter(self.slots[usize::from(node_id)].children.iter())
    }

    fn child_count(&self, node_id: NodeId) -> usize {
        self.slots[usize::from(node_id)].children.len()
    }

    fn get_child_id(&self, node_id: NodeId, index: usize) -> NodeId {
        NodeId::from(self.slots[usize::from(node_id)].children[index] as usize)
    }
}

impl taffy::TraverseTree for TaffyArenaTree {}

impl taffy::LayoutPartialTree for TaffyArenaTree {
    type CustomIdent = String;

    type CoreContainerStyle<'a>
        = &'a Style
    where
        Self: 'a;

    fn get_core_container_style(&self, node_id: NodeId) -> Self::CoreContainerStyle<'_> {
        &self.slots[usize::from(node_id)].style
    }

    fn set_unrounded_layout(&mut self, node_id: NodeId, layout: &Layout) {
        self.slots[usize::from(node_id)].unrounded = *layout;
    }

    fn resolve_calc_value(&self, _val: CalcHandle, _basis: f32) -> f32 {
        0.0
    }

    fn compute_child_layout(
        &mut self,
        node_id: NodeId,
        inputs: taffy::tree::LayoutInput,
    ) -> LayoutOutput {
        compute_cached_layout(self, node_id, inputs, |tree, node_id, inputs| {
            let idx = usize::from(node_id);
            let display = tree.slots[idx].style.display;
            if display == Display::None || inputs.run_mode == taffy::RunMode::PerformHiddenLayout {
                return compute_hidden_layout(tree, node_id);
            }
            let has_children = !tree.slots[idx].children.is_empty();
            let mut output = if !has_children && !matches!(tree.slots[idx].leaf, LeafPayload::None)
            {
                let style = tree.slots[idx].style.clone();
                let leaf = tree.slots[idx].leaf.clone();
                let sfnt_ref = tree.sfnt.as_ref();
                compute_leaf_layout(
                    inputs,
                    &style,
                    |_val, _basis| 0.0,
                    |known_dims, avail_space| {
                        measure_leaf_payload(&leaf, known_dims, avail_space, sfnt_ref)
                    },
                )
            } else {
                match display {
                    Display::Flex => compute_flexbox_layout(tree, node_id, inputs),
                    Display::Grid => compute_grid_layout(tree, node_id, inputs),
                    Display::Block | Display::FlowRoot => {
                        compute_block_layout(tree, node_id, inputs, None)
                    }
                    Display::None => compute_hidden_layout(tree, node_id),
                }
            };

            if inputs.run_mode == taffy::RunMode::PerformLayout {
                compute_oof_layout(tree, node_id, &mut output);
            }
            output
        })
    }
}

impl taffy::LayoutContainingBlock for TaffyArenaTree {
    type OofItemStyle<'a>
        = &'a Style
    where
        Self: 'a;

    fn get_oof_item_style(&self, node_id: NodeId) -> Self::OofItemStyle<'_> {
        &self.slots[usize::from(node_id)].style
    }

    fn clear_hoisted_children(&mut self, node_id: NodeId) {
        self.slots[usize::from(node_id)].hoisted.clear();
    }

    fn add_hoisted_children(&mut self, node_id: NodeId, hoisted: &[NodeId]) {
        self.slots[usize::from(node_id)]
            .hoisted
            .extend_from_slice(hoisted);
    }
}

impl CacheTree for TaffyArenaTree {
    fn cache_get(
        &self,
        node_id: NodeId,
        inputs: &taffy::LayoutInput,
    ) -> Option<taffy::LayoutOutput> {
        self.slots[usize::from(node_id)].cache.get(inputs)
    }

    fn cache_store(
        &mut self,
        node_id: NodeId,
        inputs: &taffy::LayoutInput,
        layout_output: taffy::LayoutOutput,
    ) {
        self.slots[usize::from(node_id)]
            .cache
            .store(inputs, layout_output);
    }

    fn cache_clear(&mut self, node_id: NodeId) {
        self.slots[usize::from(node_id)].cache.clear();
    }
}

impl taffy::LayoutBlockContainer for TaffyArenaTree {
    type BlockContainerStyle<'a>
        = &'a Style
    where
        Self: 'a;

    type BlockItemStyle<'a>
        = &'a Style
    where
        Self: 'a;

    fn get_block_container_style(&self, node_id: NodeId) -> Self::BlockContainerStyle<'_> {
        &self.slots[usize::from(node_id)].style
    }

    fn get_block_child_style(&self, child_node_id: NodeId) -> Self::BlockItemStyle<'_> {
        &self.slots[usize::from(child_node_id)].style
    }
}

impl taffy::LayoutFlexboxContainer for TaffyArenaTree {
    type FlexboxContainerStyle<'a>
        = &'a Style
    where
        Self: 'a;

    type FlexboxItemStyle<'a>
        = &'a Style
    where
        Self: 'a;

    fn get_flexbox_container_style(&self, node_id: NodeId) -> Self::FlexboxContainerStyle<'_> {
        &self.slots[usize::from(node_id)].style
    }

    fn get_flexbox_child_style(&self, child_node_id: NodeId) -> Self::FlexboxItemStyle<'_> {
        &self.slots[usize::from(child_node_id)].style
    }
}

impl taffy::LayoutGridContainer for TaffyArenaTree {
    type GridContainerStyle<'a>
        = &'a Style
    where
        Self: 'a;

    type GridItemStyle<'a>
        = &'a Style
    where
        Self: 'a;

    fn get_grid_container_style(&self, node_id: NodeId) -> Self::GridContainerStyle<'_> {
        &self.slots[usize::from(node_id)].style
    }

    fn get_grid_child_style(&self, child_node_id: NodeId) -> Self::GridItemStyle<'_> {
        &self.slots[usize::from(child_node_id)].style
    }
}

impl taffy::RoundTree for TaffyArenaTree {
    fn get_unrounded_layout(&self, node_id: NodeId) -> Layout {
        self.slots[usize::from(node_id)].unrounded
    }

    fn set_final_layout(&mut self, node_id: NodeId, layout: &Layout) {
        self.slots[usize::from(node_id)].final_layout = *layout;
    }

    fn is_out_of_flow(&self, node_id: NodeId) -> bool {
        self.slots[usize::from(node_id)]
            .style
            .position
            .is_out_of_flow()
    }

    fn hoisted_child_count(&self, node_id: NodeId) -> usize {
        self.slots[usize::from(node_id)].hoisted.len()
    }

    fn get_hoisted_child_id(&self, node_id: NodeId, index: usize) -> NodeId {
        self.slots[usize::from(node_id)].hoisted[index]
    }
}

fn measure_leaf_payload(
    leaf: &LeafPayload,
    known_dims: Size<Option<f32>>,
    avail_space: Size<AvailableSpace>,
    sfnt: Option<&SfntFontMetrics>,
) -> Size<f32> {
    match leaf {
        LeafPayload::None => Size {
            width: known_dims.width.unwrap_or(0.0),
            height: known_dims.height.unwrap_or(0.0),
        },
        LeafPayload::IntrinsicBox { width, height } => Size {
            width: known_dims.width.unwrap_or(*width),
            height: known_dims.height.unwrap_or(*height),
        },
        LeafPayload::EvictedText(summary) => Size {
            width: known_dims.width.unwrap_or(summary.measured_width),
            height: known_dims.height.unwrap_or(summary.measured_height),
        },
        LeafPayload::Text {
            content,
            font_size_px,
            line_height_px,
            font_weight,
            monospace,
        } => {
            let max_w = known_dims.width.or(match avail_space.width {
                AvailableSpace::Definite(w) => Some(w),
                AvailableSpace::MinContent => Some(*font_size_px * 2.0),
                AvailableSpace::MaxContent => None,
            });
            let (tw, th) = measure_wrapped_text(
                content,
                *font_size_px,
                *line_height_px,
                *font_weight,
                *monospace,
                max_w,
                sfnt,
            );
            Size {
                width: known_dims.width.unwrap_or(tw),
                height: known_dims.height.unwrap_or(th),
            }
        }
    }
}

/// Computes wrapped inline line segments and total `(width_px, height_px)` matching
/// `sfnt::measure_wrapped_text` for resident inline text boxes.
#[must_use]
pub fn compute_wrapped_inline_lines(
    text: &str,
    font_size_px: f32,
    line_height_px: f32,
    font_weight: u16,
    monospace: bool,
    max_width: Option<f32>,
    sfnt: Option<&SfntFontMetrics>,
) -> (Vec<WrappedInlineLine>, f32, f32) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (Vec::new(), 0.0, 0.0);
    }
    let trim_offset = text.len().saturating_sub(text.trim_start().len());
    let bold_scale = if font_weight >= 600 { 1.04 } else { 1.0 };
    let space_w = sfnt.map_or_else(
        || fallback_char_advance_em(' ', monospace) * font_size_px,
        |f| f.char_advance_px(' ', font_size_px),
    ) * bold_scale;
    let lh = line_height_px.max(font_size_px * 1.2);
    let limit = max_width.filter(|&w| w > 1.0);

    let mut lines = Vec::new();
    let mut max_line_w = 0.0f32;
    let mut cur_line_w = 0.0f32;
    let mut cur_start: Option<usize> = None;
    let mut cur_end = trim_offset;

    let bytes = trimmed.as_bytes();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() {
            break;
        }
        let word_rel_start = cursor;
        while cursor < bytes.len() && !bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        let word = &trimmed[word_rel_start..cursor];
        let abs_start = trim_offset + word_rel_start;
        let abs_end = trim_offset + cursor;

        let word_w: f32 = word
            .chars()
            .map(|ch| {
                sfnt.map_or_else(
                    || fallback_char_advance_em(ch, monospace) * font_size_px,
                    |f| f.char_advance_px(ch, font_size_px),
                ) * bold_scale
            })
            .sum();

        if cur_line_w == 0.0 {
            cur_start = Some(abs_start);
            cur_end = abs_end;
            if let Some(lim) = limit {
                if word_w > lim && lim > font_size_px {
                    let extra_lines = (word_w / lim).ceil().max(1.0) as u32;
                    for sub in 0..extra_lines {
                        let y_off = lines.len() as f32 * lh;
                        let w = if sub + 1 == extra_lines {
                            let rem = word_w % lim;
                            if rem > 0.0 { rem } else { lim }
                        } else {
                            lim
                        };
                        lines.push(WrappedInlineLine {
                            byte_start: abs_start as u32,
                            byte_len: (abs_end - abs_start) as u32,
                            width_px: w,
                            y_offset_px: y_off,
                        });
                    }
                    max_line_w = max_line_w.max(lim);
                    cur_line_w = 0.0;
                    cur_start = None;
                    continue;
                }
            }
            cur_line_w = word_w;
        } else if let Some(lim) = limit {
            if cur_line_w + space_w + word_w > lim {
                let start = cur_start.unwrap_or(abs_start);
                lines.push(WrappedInlineLine {
                    byte_start: start as u32,
                    byte_len: cur_end.saturating_sub(start) as u32,
                    width_px: cur_line_w,
                    y_offset_px: lines.len() as f32 * lh,
                });
                max_line_w = max_line_w.max(cur_line_w);
                cur_line_w = word_w;
                cur_start = Some(abs_start);
                cur_end = abs_end;
            } else {
                cur_line_w += space_w + word_w;
                cur_end = abs_end;
            }
        } else {
            cur_line_w += space_w + word_w;
            cur_end = abs_end;
        }
    }

    if let Some(start) = cur_start {
        lines.push(WrappedInlineLine {
            byte_start: start as u32,
            byte_len: cur_end.saturating_sub(start) as u32,
            width_px: cur_line_w,
            y_offset_px: lines.len() as f32 * lh,
        });
        max_line_w = max_line_w.max(cur_line_w);
    }

    let total_h = (lines.len().max(1) as f32 * lh).ceil();
    (lines, max_line_w.ceil(), total_h)
}

fn css_to_taffy_style(css: &ComputedStyle, leaf: &LeafPayload) -> Style {
    if !css.is_rendered() {
        return Style {
            display: Display::None,
            ..Style::default()
        };
    }

    let display = match css.display {
        DisplayMode::None => Display::None,
        DisplayMode::Flex => Display::Flex,
        DisplayMode::Grid => Display::Grid,
        DisplayMode::Block | DisplayMode::Inline | DisplayMode::InlineBlock => Display::Block,
    };

    let item_is_compressible_replaced =
        matches!(css.display, DisplayMode::Inline | DisplayMode::InlineBlock)
            || matches!(leaf, LeafPayload::IntrinsicBox { .. });

    let position = match css.position {
        PositionMode::Absolute | PositionMode::Fixed => Position::Absolute,
        PositionMode::Static | PositionMode::Relative => Position::Relative,
    };

    let flex_direction = match css.flex_direction {
        CssFlexDir::Row => FlexDirection::Row,
        CssFlexDir::Column => FlexDirection::Column,
        CssFlexDir::RowReverse => FlexDirection::RowReverse,
        CssFlexDir::ColumnReverse => FlexDirection::ColumnReverse,
    };

    let flex_wrap = if css.flex_wrap {
        FlexWrap::Wrap
    } else {
        FlexWrap::NoWrap
    };

    let justify_content = map_justify_content(css.justify_content);
    let align_items = map_align_items(css.align_items);

    let grid_template_columns: Vec<GridTemplateComponent<String>> = css
        .grid_cols
        .iter()
        .map(|t| match *t {
            GridTrack::Px(px) => length(px),
            GridTrack::Fr(v) => fr(v),
            GridTrack::MinMax(min_px, v) => {
                taffy::prelude::minmax(taffy::prelude::length(min_px), taffy::prelude::fr(v))
            }
            GridTrack::Auto => auto(),
        })
        .collect();

    let border_has_sides = css.border_sides.top > 0.0
        || css.border_sides.right > 0.0
        || css.border_sides.bottom > 0.0
        || css.border_sides.left > 0.0;
    let b_sides = if border_has_sides {
        css.border_sides
    } else {
        papz_style::Sides::uniform(css.border_width_px)
    };

    Style {
        display,
        item_is_compressible_replaced,
        position,
        flex_direction,
        flex_wrap,
        flex_grow: css.flex_grow,
        flex_shrink: css.flex_shrink,
        flex_basis: css
            .flex_basis_pct
            .map(Dimension::percent)
            .or_else(|| css.flex_basis_px.map(Dimension::length))
            .unwrap_or_else(Dimension::auto),
        justify_content,
        align_items,
        grid_template_columns,
        size: Size {
            width: css
                .width_pct
                .map(Dimension::percent)
                .or_else(|| css.width_px.map(Dimension::length))
                .unwrap_or_else(Dimension::auto),
            height: css
                .height_pct
                .map(Dimension::percent)
                .or_else(|| css.height_px.map(Dimension::length))
                .unwrap_or_else(Dimension::auto),
        },
        min_size: Size {
            width: css
                .min_width_pct
                .map(LengthPercentageAuto::percent)
                .or_else(|| css.min_width_px.map(LengthPercentageAuto::length))
                .unwrap_or_else(LengthPercentageAuto::auto),
            height: css
                .min_height_pct
                .map(LengthPercentageAuto::percent)
                .or_else(|| css.min_height_px.map(LengthPercentageAuto::length))
                .unwrap_or_else(LengthPercentageAuto::auto),
        },
        max_size: Size {
            width: css
                .max_width_pct
                .map(LengthPercentageAuto::percent)
                .or_else(|| css.max_width_px.map(LengthPercentageAuto::length))
                .unwrap_or_else(LengthPercentageAuto::auto),
            height: css
                .max_height_pct
                .map(LengthPercentageAuto::percent)
                .or_else(|| css.max_height_px.map(LengthPercentageAuto::length))
                .unwrap_or_else(LengthPercentageAuto::auto),
        },
        padding: Rect {
            top: LengthPercentage::length(css.padding.top),
            right: LengthPercentage::length(css.padding.right),
            bottom: LengthPercentage::length(css.padding.bottom),
            left: LengthPercentage::length(css.padding.left),
        },
        margin: Rect {
            top: LengthPercentageAuto::length(css.margin.top),
            right: LengthPercentageAuto::length(css.margin.right),
            bottom: LengthPercentageAuto::length(css.margin.bottom),
            left: LengthPercentageAuto::length(css.margin.left),
        },
        border: Rect {
            top: LengthPercentage::length(b_sides.top),
            right: LengthPercentage::length(b_sides.right),
            bottom: LengthPercentage::length(b_sides.bottom),
            left: LengthPercentage::length(b_sides.left),
        },
        inset: Rect {
            top: css
                .inset
                .top
                .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
            right: css
                .inset
                .right
                .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
            bottom: css
                .inset
                .bottom
                .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
            left: css
                .inset
                .left
                .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
        },
        gap: Size {
            width: LengthPercentage::length(css.col_gap_px.max(css.gap_px)),
            height: LengthPercentage::length(css.row_gap_px),
        },
        ..Style::default()
    }
}

const fn map_justify_content(m: AlignMode) -> JustifyContent {
    match m {
        AlignMode::Stretch => JustifyContent::NORMAL,
        AlignMode::Start => JustifyContent::START,
        AlignMode::Center => JustifyContent::CENTER,
        AlignMode::End => JustifyContent::END,
        AlignMode::SpaceBetween => JustifyContent::SPACE_BETWEEN,
        AlignMode::SpaceAround => JustifyContent::SPACE_AROUND,
        AlignMode::SpaceEvenly => JustifyContent::SPACE_EVENLY,
    }
}

const fn map_align_items(m: AlignMode) -> AlignItems {
    match m {
        AlignMode::Stretch => AlignItems::STRETCH,
        AlignMode::Start => AlignItems::START,
        AlignMode::Center => AlignItems::CENTER,
        AlignMode::End => AlignItems::END,
        AlignMode::SpaceBetween | AlignMode::SpaceAround | AlignMode::SpaceEvenly => {
            AlignItems::NORMAL
        }
    }
}

/// Probes intrinsic `(width, height)` from the leading header bytes of PNG, GIF, WebP, or JPEG
/// without decoding pixel payloads into RGBA buffers.
#[must_use]
pub fn probe_image_dimensions(header: &[u8]) -> Option<(u32, u32)> {
    // 1. PNG (`89 50 4E 47 0D 0A 1A 0A` + `IHDR` width/height at bytes 16..24).
    if header.len() >= 24 && header.starts_with(b"\x89PNG\r\n\x1a\n") {
        let w = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
        let h = u32::from_be_bytes([header[20], header[21], header[22], header[23]]);
        if w > 0 && h > 0 {
            return Some((w, h));
        }
    }
    // 2. GIF87a / GIF89a (little-endian u16 width/height at bytes 6..10).
    if header.len() >= 10 && (header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a")) {
        let w = u32::from(u16::from_le_bytes([header[6], header[7]]));
        let h = u32::from(u16::from_le_bytes([header[8], header[9]]));
        if w > 0 && h > 0 {
            return Some((w, h));
        }
    }
    // 3. WebP (`RIFF....WEBP` + `VP8X` extended header at bytes 12..30).
    if header.len() >= 30
        && header.starts_with(b"RIFF")
        && &header[8..12] == b"WEBP"
        && &header[12..16] == b"VP8X"
    {
        let w = 1
            + (u32::from(header[24])
                | (u32::from(header[25]) << 8)
                | (u32::from(header[26]) << 16));
        let h = 1
            + (u32::from(header[27])
                | (u32::from(header[28]) << 8)
                | (u32::from(header[29]) << 16));
        return Some((w, h));
    }
    // 4. JPEG SOF0/SOF2 marker scan.
    if header.len() >= 4 && header[0] == 0xFF && header[1] == 0xD8 {
        let mut i = 2;
        while i + 8 < header.len() {
            if header[i] != 0xFF {
                i += 1;
                continue;
            }
            let marker = header[i + 1];
            if marker == 0xFF {
                i += 1;
                continue;
            }
            if matches!(marker, 0xC0..=0xC2) && i + 8 < header.len() {
                let h = u32::from(u16::from_be_bytes([header[i + 5], header[i + 6]]));
                let w = u32::from(u16::from_be_bytes([header[i + 7], header[i + 8]]));
                if w > 0 && h > 0 {
                    return Some((w, h));
                }
            }
            if i + 3 >= header.len() {
                break;
            }
            let seg_len = usize::from(u16::from_be_bytes([header[i + 2], header[i + 3]]));
            if seg_len < 2 {
                break;
            }
            i += 2 + seg_len;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spineless_queue_orders_shallowest_depth_first_and_deduplicates() {
        let mut q = SpinelessDirtyQueue::new();
        q.mark_dirty(42, 7);
        q.mark_dirty(5, 2);
        q.mark_dirty(42, 7);
        q.mark_dirty(12, 4);

        assert_eq!(q.pop_shallowest(), Some((2, 5)));
        assert_eq!(q.pop_shallowest(), Some((4, 12)));
        assert_eq!(q.pop_shallowest(), Some((7, 42)));
        assert!(q.is_empty());
    }

    #[test]
    fn taffy_arena_computes_flexbox_and_three_column_css_grid() {
        let mut tree = TaffyArenaTree::with_capacity(5);
        let mut root_css = ComputedStyle::default();
        root_css.apply_declarations(
            "display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; width: 640px;",
            640.0,
            480.0,
        );
        let mut card_css = ComputedStyle::default();
        card_css.apply_declarations("height: 80px;", 640.0, 480.0);

        tree.configure_node(1, &root_css, vec![2, 3, 4], LeafPayload::None);
        tree.configure_node(2, &card_css, Vec::new(), LeafPayload::None);
        tree.configure_node(3, &card_css, Vec::new(), LeafPayload::None);
        tree.configure_node(4, &card_css, Vec::new(), LeafPayload::None);

        let (rects, sw, _sh) = tree.compute_full(1, 640.0, 480.0);
        let r2 = rects.iter().find(|(id, _)| *id == 2).expect("c1").1;
        let r3 = rects.iter().find(|(id, _)| *id == 3).expect("c2").1;
        let r4 = rects.iter().find(|(id, _)| *id == 4).expect("c3").1;
        // (640 - 2*20) / 3 = 200px per grid column!
        assert!((r2.width - 200.0).abs() <= 1.0);
        assert!((r3.x - 220.0).abs() <= 1.0);
        assert!((r4.x - 440.0).abs() <= 1.0);
        assert!(sw >= 640.0);
    }

    #[test]
    fn probes_png_and_gif_headers_without_pixel_decode() {
        let mut png = vec![
            0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 0, 0, 0, 13, b'I', b'H', b'D', b'R',
        ];
        png.extend_from_slice(&320u32.to_be_bytes());
        png.extend_from_slice(&180u32.to_be_bytes());
        assert_eq!(probe_image_dimensions(&png), Some((320, 180)));

        let gif = [b'G', b'I', b'F', b'8', b'9', b'a', 64, 0, 48, 0];
        assert_eq!(probe_image_dimensions(&gif), Some((64, 48)));
    }

    #[test]
    fn evicts_offscreen_inline_text_bounds_memory_and_rehydrates_on_scroll() {
        const TOTAL_NODES: usize = 3_000;
        const VIEWPORT_W: f32 = 800.0;
        const VIEWPORT_H: f32 = 600.0;

        let mut tree = TaffyArenaTree::with_capacity(TOTAL_NODES + 2);
        let mut root_css = ComputedStyle::default();
        root_css.apply_declarations("display: block; width: 800px;", VIEWPORT_W, VIEWPORT_H);
        let mut item_css = ComputedStyle::default();
        item_css.apply_declarations("display: block; width: 760px;", VIEWPORT_W, VIEWPORT_H);

        let mut texts: Vec<String> = Vec::with_capacity(TOTAL_NODES);
        let mut child_ids = Vec::with_capacity(TOTAL_NODES);
        for i in 0..TOTAL_NODES {
            let nid = (i + 2) as u32;
            let body = format!(
                "Paragraph #{i:04}: Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua."
            );
            texts.push(body.clone());
            child_ids.push(nid);
            tree.configure_node(
                nid,
                &item_css,
                Vec::new(),
                LeafPayload::Text {
                    content: body,
                    font_size_px: 16.0,
                    line_height_px: 22.0,
                    font_weight: 400,
                    monospace: false,
                },
            );
        }
        tree.configure_node(1, &root_css, child_ids, LeafPayload::None);

        // 1. Initial full layout before eviction.
        let (rects_before, sw_before, sh_before) = tree.compute_full(1, VIEWPORT_W, VIEWPORT_H);
        let heap_before = tree.resident_inline_heap_bytes();
        assert!(sh_before > VIEWPORT_H * 50.0, "expected giant scroll height, got {sh_before}");
        assert!(heap_before > 300_000, "expected substantial uncompacted text heap, got {heap_before}");

        // 2. Evict inline text > 2 * viewport_height away from scroll_y = 0.
        let stats_top = tree.compact_offscreen_inline_text(0.0, VIEWPORT_H, |id| {
            texts.get((id as usize).saturating_sub(2)).cloned()
        });
        let heap_top = tree.resident_inline_heap_bytes();
        assert!(stats_top.evicted_inline_nodes > 2_500);
        assert!(stats_top.resident_inline_nodes > 0 && stats_top.resident_inline_nodes < 300);
        assert!(
            heap_top * 5 < heap_before,
            "resident heap should drop >80% after eviction (before={heap_before}, after={heap_top})"
        );
        assert!(!tree.wrapped_lines(2).is_empty(), "top node must stay resident with wrapped lines");
        let far_id = (TOTAL_NODES + 1) as u32;
        let far_summary = tree.evicted_summary(far_id).expect("far node must be evicted");
        assert!(far_summary.snippet_str().starts_with("Paragraph #2999"));
        assert_eq!(far_summary.char_count as usize, texts[TOTAL_NODES - 1].chars().count());
        assert_eq!(far_summary.byte_len as usize, texts[TOTAL_NODES - 1].len());
        assert!(tree.wrapped_lines(far_id).is_empty());

        // 3. Re-running layout with evicted summaries keeps scroll_height & all boxes stable.
        let (rects_after, sw_after, sh_after) = tree.compute_full(1, VIEWPORT_W, VIEWPORT_H);
        assert!((sw_after - sw_before).abs() <= 0.5);
        assert!((sh_after - sh_before).abs() <= 0.5);
        assert_eq!(rects_before.len(), rects_after.len());
        let far_rect_before = rects_before.iter().find(|(id, _)| *id == far_id).unwrap().1;
        let far_rect_after = rects_after.iter().find(|(id, _)| *id == far_id).unwrap().1;
        assert!((far_rect_before.y - far_rect_after.y).abs() <= 0.5);
        assert!((far_rect_before.height - far_rect_after.height).abs() <= 0.5);

        // 4. Scroll down to the middle: top nodes evict, middle nodes lazily re-hydrate!
        let mid_idx = TOTAL_NODES / 2;
        let mid_id = (mid_idx + 2) as u32;
        let mid_y = rects_before.iter().find(|(id, _)| *id == mid_id).unwrap().1.y;
        assert!(tree.evicted_summary(mid_id).is_some());

        let stats_mid = tree.compact_offscreen_inline_text(mid_y, VIEWPORT_H, |id| {
            texts.get((id as usize).saturating_sub(2)).cloned()
        });
        let heap_mid = tree.resident_inline_heap_bytes();
        assert!(tree.evicted_summary(2).is_some(), "top node must now be evicted");
        assert!(tree.evicted_summary(mid_id).is_none(), "middle node must be re-hydrated");
        assert!(!tree.wrapped_lines(mid_id).is_empty());
        assert!(stats_mid.total_rehydrations > 0);
        assert!(
            heap_mid * 4 < heap_before,
            "resident heap must stay bounded mid-document (before={heap_before}, mid={heap_mid})"
        );
        match &tree.slots[mid_id as usize].leaf {
            LeafPayload::Text { content, .. } => assert_eq!(content, &texts[mid_idx]),
            other => panic!("expected re-hydrated LeafPayload::Text, got {other:?}"),
        }

        // 5. Scroll back to top: top node re-hydrates accurately!
        let stats_back = tree.compact_offscreen_inline_text(0.0, VIEWPORT_H, |id| {
            texts.get((id as usize).saturating_sub(2)).cloned()
        });
        assert!(tree.evicted_summary(2).is_none(), "top node must re-hydrate on scroll back");
        assert!(tree.evicted_summary(mid_id).is_some(), "middle node must evict again");
        assert!(stats_back.total_rehydrations > stats_mid.total_rehydrations);
    }
}
