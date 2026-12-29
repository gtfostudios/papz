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
use sfnt::{measure_wrapped_text, SfntFontMetrics};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use taffy::prelude::*;
use taffy::{
    compute_block_layout, compute_cached_layout, compute_flexbox_layout, compute_grid_layout,
    compute_hidden_layout, compute_leaf_layout, compute_oof_layout, compute_root_layout,
    round_layout, Cache, CacheTree, CalcHandle, LayoutOutput,
};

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
}

impl TaffyArenaTree {
    #[must_use]
    pub fn with_capacity(node_count: usize) -> Self {
        let mut slots = Vec::with_capacity(node_count);
        slots.resize_with(node_count, ArenaLayoutSlot::default);
        Self { slots, sfnt: None }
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
        slot.cache.clear();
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
        &self,
        id: u32,
        parent_x: f32,
        parent_y: f32,
        out: &mut Vec<(u32, LayoutRect)>,
        max_right: &mut f32,
        max_bottom: &mut f32,
    ) {
        let Some(slot) = self.slots.get(id as usize) else {
            return;
        };
        if slot.style.display == Display::None {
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
        *max_right = max_right.max(rect.x + rect.width);
        *max_bottom = max_bottom.max(rect.y + rect.height);
        out.push((id, rect));
        for &ch in &slot.children {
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
            GridTrack::Auto => auto(),
        })
        .collect();

    Style {
        display,
        item_is_compressible_replaced,
        position,
        flex_direction,
        flex_wrap,
        flex_grow: css.flex_grow,
        flex_shrink: css.flex_shrink,
        flex_basis: css
            .flex_basis_px
            .map_or(Dimension::auto(), Dimension::length),
        justify_content,
        align_items,
        grid_template_columns,
        size: Size {
            width: css.width_px.map_or(Dimension::auto(), Dimension::length),
            height: css.height_px.map_or(Dimension::auto(), Dimension::length),
        },
        min_size: Size {
            width: css
                .min_width_px
                .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
            height: css
                .min_height_px
                .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
        },
        max_size: Size {
            width: css
                .max_width_px
                .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
            height: css
                .max_height_px
                .map_or(LengthPercentageAuto::auto(), LengthPercentageAuto::length),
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
            top: LengthPercentage::length(css.border_width_px),
            right: LengthPercentage::length(css.border_width_px),
            bottom: LengthPercentage::length(css.border_width_px),
            left: LengthPercentage::length(css.border_width_px),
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
}
