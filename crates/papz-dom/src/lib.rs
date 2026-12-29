//! Contiguous `u32` Arena DOM, 16-byte German Strings (`ByteView`), compile-time `TagAtom`s,
//! SWAR HTML5 tree builder with WHATWG optional-tag/rawtext/table foster-parenting quirks,
//! Selectors Level 4 matcher (`>`, `+`, `~`, `:nth-child`, `AncestorBloom`), Stage-2 `TaffyArenaTree`
//! + PLDI 2025 `SpinelessDirtyQueue` layout pass, and BLAKE3 Merkle ARIA snapshot distiller.

#![forbid(unsafe_code)]

pub mod selectors;

pub use selectors::decode_html_entities;

use papz_layout::{LayoutRect, LeafPayload, SpinelessDirtyQueue, TaffyArenaTree};
use papz_math::{fast_hash_ascii_ci, AncestorBloom};
use papz_sec::{merkle_branch_hash, merkle_leaf_hash};
use papz_style::{ComputedStyle, DisplayMode, MediaContext, RgbaColor, Sides, StyleSheet};
use selectors::{
    matches_compound as eval_compound, matches_selector_chain, tokenize_selector_chain,
};
use std::borrow::Cow;
use std::collections::HashMap;

pub const NONE_ID: u32 = u32::MAX;
pub const MAX_DOM_DEPTH: usize = 256;

/// 16-byte German String (`ByteView`, TUM Umbra / Arrow `StringViewArray` layout):
/// - `len <= 12`: inline UTF-8 bytes (`0` heap allocations, `0` pointer dereferences).
/// - `len > 12`: 4-byte inline prefix (fast inequality reject) + `(slab_offset, reserved)` into `StringSlab`.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct ByteView {
    len: u32,
    head: [u8; 4],
    tail: [u8; 8],
}

const _: () = assert!(std::mem::size_of::<ByteView>() == 16);

impl ByteView {
    pub const EMPTY: Self = Self {
        len: 0,
        head: [0; 4],
        tail: [0; 8],
    };

    #[inline]
    #[must_use]
    pub const fn len(self) -> usize {
        self.len as usize
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    #[inline]
    #[must_use]
    pub const fn is_inline(self) -> bool {
        self.len <= 12
    }
}

/// Append-only UTF-8 string arena backing long `ByteView` values (`> 12` bytes).
#[derive(Debug, Default, Clone)]
pub struct StringSlab {
    bytes: Vec<u8>,
}

impl StringSlab {
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(4 * 1024),
        }
    }

    pub fn intern(&mut self, s: &str) -> ByteView {
        let b = s.as_bytes();
        let len = b.len();
        if len == 0 {
            return ByteView::EMPTY;
        }
        let mut head = [0u8; 4];
        let mut tail = [0u8; 8];
        if len <= 12 {
            let n_head = len.min(4);
            head[..n_head].copy_from_slice(&b[..n_head]);
            if len > 4 {
                tail[..len - 4].copy_from_slice(&b[4..len]);
            }
            ByteView {
                len: len as u32,
                head,
                tail,
            }
        } else {
            head.copy_from_slice(&b[..4]);
            let offset = self.bytes.len() as u32;
            self.bytes.extend_from_slice(b);
            tail[..4].copy_from_slice(&offset.to_le_bytes());
            ByteView {
                len: len as u32,
                head,
                tail,
            }
        }
    }

    #[must_use]
    pub fn resolve<'a>(&'a self, view: &'a ByteView) -> &'a str {
        let len = view.len();
        if len == 0 {
            return "";
        }
        if len <= 4 {
            return std::str::from_utf8(&view.head[..len]).unwrap_or("");
        }
        if len <= 12 {
            return "";
        }
        let mut off_bytes = [0u8; 4];
        off_bytes.copy_from_slice(&view.tail[..4]);
        let start = u32::from_le_bytes(off_bytes) as usize;
        let end = (start + len).min(self.bytes.len());
        std::str::from_utf8(&self.bytes[start..end]).unwrap_or("")
    }

    #[must_use]
    pub fn get_str(&self, view: ByteView) -> String {
        let len = view.len();
        if len == 0 {
            return String::new();
        }
        if len <= 12 {
            let mut stack = [0u8; 12];
            stack[..4].copy_from_slice(&view.head);
            stack[4..12].copy_from_slice(&view.tail);
            return String::from_utf8_lossy(&stack[..len]).into_owned();
        }
        self.resolve(&view).to_string()
    }

    #[must_use]
    pub fn eq_str(&self, view: ByteView, needle: &str) -> bool {
        let nb = needle.as_bytes();
        if view.len() != nb.len() {
            return false;
        }
        if nb.is_empty() {
            return true;
        }
        let prefix_len = nb.len().min(4);
        if view.head[..prefix_len] != nb[..prefix_len] {
            return false;
        }
        if nb.len() <= 4 {
            return true;
        }
        if nb.len() <= 12 {
            return view.tail[..nb.len() - 4] == nb[4..];
        }
        self.resolve(&view).as_bytes() == nb
    }
}

/// Compile-time HTML5 tag vocabulary so tag comparisons run in 1 integer cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum TagAtom {
    Document = 0,
    Text = 1,
    Html,
    Head,
    Body,
    Title,
    Meta,
    Link,
    Style,
    Script,
    Noscript,
    Template,
    Main,
    Header,
    Footer,
    Nav,
    Section,
    Article,
    Aside,
    Div,
    Span,
    P,
    H1,
    H2,
    H3,
    H4,
    H5,
    H6,
    A,
    Button,
    Input,
    Textarea,
    Select,
    OptionTag,
    Form,
    Label,
    Img,
    Ul,
    Ol,
    Li,
    Dt,
    Dd,
    Table,
    Thead,
    Tbody,
    Tfoot,
    Tr,
    Td,
    Th,
    Dialog,
    Br,
    Hr,
    Iframe,
    Svg,
    Custom,
}

impl TagAtom {
    #[must_use]
    pub fn from_tag_name(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "html" => Self::Html,
            "head" => Self::Head,
            "body" => Self::Body,
            "title" => Self::Title,
            "meta" => Self::Meta,
            "link" => Self::Link,
            "style" => Self::Style,
            "script" => Self::Script,
            "noscript" => Self::Noscript,
            "template" => Self::Template,
            "main" => Self::Main,
            "header" => Self::Header,
            "footer" => Self::Footer,
            "nav" => Self::Nav,
            "section" => Self::Section,
            "article" => Self::Article,
            "aside" => Self::Aside,
            "div" => Self::Div,
            "span" => Self::Span,
            "p" => Self::P,
            "h1" => Self::H1,
            "h2" => Self::H2,
            "h3" => Self::H3,
            "h4" => Self::H4,
            "h5" => Self::H5,
            "h6" => Self::H6,
            "a" => Self::A,
            "button" => Self::Button,
            "input" => Self::Input,
            "textarea" => Self::Textarea,
            "select" => Self::Select,
            "option" => Self::OptionTag,
            "form" => Self::Form,
            "label" => Self::Label,
            "img" => Self::Img,
            "ul" => Self::Ul,
            "ol" => Self::Ol,
            "li" => Self::Li,
            "dt" => Self::Dt,
            "dd" => Self::Dd,
            "table" => Self::Table,
            "thead" => Self::Thead,
            "tbody" => Self::Tbody,
            "tfoot" => Self::Tfoot,
            "tr" => Self::Tr,
            "td" => Self::Td,
            "th" => Self::Th,
            "dialog" => Self::Dialog,
            "br" => Self::Br,
            "hr" => Self::Hr,
            "iframe" => Self::Iframe,
            "svg" => Self::Svg,
            _ => Self::Custom,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Document => "#document",
            Self::Text => "#text",
            Self::Html => "html",
            Self::Head => "head",
            Self::Body => "body",
            Self::Title => "title",
            Self::Meta => "meta",
            Self::Link => "link",
            Self::Style => "style",
            Self::Script => "script",
            Self::Noscript => "noscript",
            Self::Template => "template",
            Self::Main => "main",
            Self::Header => "header",
            Self::Footer => "footer",
            Self::Nav => "nav",
            Self::Section => "section",
            Self::Article => "article",
            Self::Aside => "aside",
            Self::Div => "div",
            Self::Span => "span",
            Self::P => "p",
            Self::H1 => "h1",
            Self::H2 => "h2",
            Self::H3 => "h3",
            Self::H4 => "h4",
            Self::H5 => "h5",
            Self::H6 => "h6",
            Self::A => "a",
            Self::Button => "button",
            Self::Input => "input",
            Self::Textarea => "textarea",
            Self::Select => "select",
            Self::OptionTag => "option",
            Self::Form => "form",
            Self::Label => "label",
            Self::Img => "img",
            Self::Ul => "ul",
            Self::Ol => "ol",
            Self::Li => "li",
            Self::Dt => "dt",
            Self::Dd => "dd",
            Self::Table => "table",
            Self::Thead => "thead",
            Self::Tbody => "tbody",
            Self::Tfoot => "tfoot",
            Self::Tr => "tr",
            Self::Td => "td",
            Self::Th => "th",
            Self::Dialog => "dialog",
            Self::Br => "br",
            Self::Hr => "hr",
            Self::Iframe => "iframe",
            Self::Svg => "svg",
            Self::Custom => "custom",
        }
    }

    #[must_use]
    pub fn is_void_element(name: &str) -> bool {
        matches!(
            name.to_ascii_lowercase().as_str(),
            "area"
                | "base"
                | "br"
                | "col"
                | "embed"
                | "hr"
                | "img"
                | "input"
                | "link"
                | "meta"
                | "param"
                | "source"
                | "track"
                | "wbr"
        )
    }

    #[must_use]
    pub const fn closes_open_p(self) -> bool {
        matches!(
            self,
            Self::P
                | Self::Div
                | Self::H1
                | Self::H2
                | Self::H3
                | Self::H4
                | Self::H5
                | Self::H6
                | Self::Ul
                | Self::Ol
                | Self::Table
                | Self::Section
                | Self::Article
                | Self::Aside
                | Self::Header
                | Self::Footer
                | Self::Main
                | Self::Nav
                | Self::Form
                | Self::Hr
                | Self::Dialog
        )
    }
}

/// ABA-safe generational DOM handle (`(index: u32, generation: u32)` packed in `u64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeHandle {
    pub index: u32,
    pub generation: u32,
}

impl NodeHandle {
    #[must_use]
    pub const fn pack(self) -> u64 {
        ((self.generation as u64) << 32) | (self.index as u64)
    }

    #[must_use]
    pub const fn unpack(raw: u64) -> Self {
        Self {
            index: (raw & 0xFFFF_FFFF) as u32,
            generation: (raw >> 32) as u32,
        }
    }
}

/// Exact 32-byte hot traversal node slot (2 nodes fit in a single 64-byte CPU cache line).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct NodeSlot {
    pub atom: TagAtom,
    pub flags: u16,
    pub generation: u32,
    pub parent: u32,
    pub first_child: u32,
    pub last_child: u32,
    pub prev_sibling: u32,
    pub next_sibling: u32,
    pub payload_idx: u32,
}

const _: () = assert!(std::mem::size_of::<NodeSlot>() == 32);

pub(crate) const FLAG_ALIVE: u16 = 1 << 0;
pub(crate) const FLAG_TEXT: u16 = 1 << 1;

#[derive(Clone, Copy)]
pub struct AttrEntry {
    pub name: ByteView,
    pub value: ByteView,
}

/// Document-order `<script>` descriptor (inline or external `src`).
#[derive(Debug, Clone)]
pub struct ScriptEntry {
    pub node_id: u32,
    pub src: Option<String>,
    pub inline_code: String,
}

pub struct ArenaDom {
    pub slots: Vec<NodeSlot>,
    pub slab: StringSlab,
    pub text_views: Vec<ByteView>,
    pub node_attrs: Vec<Vec<AttrEntry>>,
    pub custom_tags: HashMap<u32, ByteView>,
    pub form_values: HashMap<u32, String>,
    pub checked_states: HashMap<u32, bool>,
    pub computed_styles: HashMap<u32, ComputedStyle>,
    pub layout_boxes: HashMap<u32, LayoutRect>,
    pub intrinsic_dimensions: HashMap<u32, (f32, f32)>,
    pub external_stylesheets: Vec<String>,
    pub media: MediaContext,
    pub dirty_layout: SpinelessDirtyQueue,
    pub ref_to_handle: HashMap<String, NodeHandle>,
    pub scroll_width: f32,
    pub scroll_height: f32,
    max_nodes: u32,
}

impl Default for ArenaDom {
    fn default() -> Self {
        Self::new(500_000)
    }
}

impl ArenaDom {
    #[must_use]
    pub fn new(max_nodes: u32) -> Self {
        let mut dom = Self {
            slots: Vec::with_capacity(256),
            slab: StringSlab::new(),
            text_views: Vec::new(),
            node_attrs: Vec::new(),
            custom_tags: HashMap::new(),
            form_values: HashMap::new(),
            checked_states: HashMap::new(),
            computed_styles: HashMap::new(),
            layout_boxes: HashMap::new(),
            intrinsic_dimensions: HashMap::new(),
            external_stylesheets: Vec::new(),
            media: MediaContext::default(),
            dirty_layout: SpinelessDirtyQueue::new(),
            ref_to_handle: HashMap::new(),
            scroll_width: 1280.0,
            scroll_height: 900.0,
            max_nodes: max_nodes.max(64),
        };
        let _root = dom.alloc_element(TagAtom::Document, None);
        dom
    }

    /// Decodes raw HTTP bytes using `Content-Type` / `<meta charset>` (UTF-8 fast path with
    /// WHATWG `windows-1252` / `iso-8859-1` single-byte fallback) and parses into `ArenaDom`.
    #[must_use]
    pub fn parse_html_bytes(raw: &[u8], content_type: &str, max_nodes: u32) -> Self {
        let html = decode_html_bytes(raw, content_type);
        Self::parse_html(&html, max_nodes)
    }

    /// Parses an HTML5 document into a contiguous `u32` Arena DOM with WHATWG rawtext/RCDATA
    /// scanning, optional-tag auto-closing, implicit `<tbody>`, and table foster-parenting.
    #[must_use]
    pub fn parse_html(html: &str, max_nodes: u32) -> Self {
        let mut dom = Self::new(max_nodes);
        let mut open_stack: Vec<u32> = vec![0];
        let bytes = html.as_bytes();
        let mut pos = 0;

        while pos < bytes.len() {
            let next_lt = scan_next_lt_swar(bytes, pos);
            if next_lt > pos {
                let raw_text = &html[pos..next_lt];
                let parent = *open_stack.last().unwrap_or(&0);
                let parent_atom = dom.slots[parent as usize].atom;
                let decoded = decode_html_entities(raw_text);
                if !decoded.is_empty() {
                    if is_table_foster_context(parent_atom) {
                        if !decoded.trim().is_empty() {
                            if let Some(txt_id) = dom.alloc_text(&decoded) {
                                dom.attach_foster_or_append(&open_stack, parent, txt_id);
                            }
                        }
                    } else if let Some(txt_id) = dom.alloc_text(&decoded) {
                        dom.append_child(parent, txt_id);
                    }
                }
            }
            if next_lt >= bytes.len() {
                break;
            }

            if html[next_lt..].starts_with("<!--") {
                if let Some(rel_end) = html[next_lt + 4..].find("-->") {
                    pos = next_lt + 4 + rel_end + 3;
                } else {
                    break;
                }
                continue;
            }

            if html[next_lt..].starts_with("<!") || html[next_lt..].starts_with("<?") {
                if let Some(rel_gt) = html[next_lt + 2..].find('>') {
                    pos = next_lt + 2 + rel_gt + 1;
                } else {
                    break;
                }
                continue;
            }

            if html[next_lt..].starts_with("</") {
                let Some(rel_gt) = html[next_lt + 2..].find('>') else {
                    break;
                };
                let close_name = html[next_lt + 2..next_lt + 2 + rel_gt].trim();
                pos = next_lt + 2 + rel_gt + 1;
                if !close_name.is_empty() {
                    let target_atom = TagAtom::from_tag_name(close_name);
                    if let Some(match_pos) = open_stack
                        .iter()
                        .rposition(|&nid| nid != 0 && dom.tag_matches(nid, target_atom, close_name))
                    {
                        open_stack.truncate(match_pos);
                    }
                }
                continue;
            }

            let Some(ParsedOpenTag {
                end: tag_end,
                name: tag_name,
                attrs,
                self_closing,
            }) = parse_open_tag(html, next_lt)
            else {
                pos = next_lt + 1;
                continue;
            };
            pos = tag_end;
            if tag_name.is_empty() {
                continue;
            }

            let atom = TagAtom::from_tag_name(&tag_name);
            apply_whatwg_implicit_closures(&mut dom, &mut open_stack, atom);

            if open_stack.len() >= MAX_DOM_DEPTH {
                continue;
            }

            let custom = (atom == TagAtom::Custom).then_some(tag_name.as_str());
            let Some(el_id) = dom.alloc_element(atom, custom) else {
                break;
            };
            for (k, v) in attrs {
                let val_decoded = decode_html_entities(&v);
                dom.set_attribute(el_id, &k, &val_decoded);
            }

            let parent = *open_stack.last().unwrap_or(&0);
            let parent_atom = dom.slots[parent as usize].atom;
            let should_foster = is_table_foster_context(parent_atom)
                && !is_valid_table_child(parent_atom, atom)
                && !matches!(atom, TagAtom::Script | TagAtom::Style | TagAtom::Template);

            if should_foster {
                dom.attach_foster_or_append(&open_stack, parent, el_id);
            } else {
                dom.append_child(parent, el_id);
            }

            // Rawtext (`<script>`, `<style>`) and RCDATA (`<title>`, `<textarea>`) scan to matching end tag.
            if matches!(
                atom,
                TagAtom::Script | TagAtom::Style | TagAtom::Title | TagAtom::Textarea
            ) && !self_closing
            {
                let close_pat = match atom {
                    TagAtom::Script => "</script",
                    TagAtom::Style => "</style",
                    TagAtom::Title => "</title",
                    TagAtom::Textarea => "</textarea",
                    _ => "",
                };
                if let Some(rel_close) = find_rawtext_end_tag(&html[pos..], close_pat) {
                    let raw_inner = &html[pos..pos + rel_close];
                    let text_val = if matches!(atom, TagAtom::Title | TagAtom::Textarea) {
                        decode_html_entities(raw_inner)
                    } else {
                        raw_inner.to_string()
                    };
                    if atom == TagAtom::Textarea {
                        dom.form_values.insert(el_id, text_val.clone());
                    }
                    if !text_val.is_empty() {
                        if let Some(txt_id) = dom.alloc_text(&text_val) {
                            dom.append_child(el_id, txt_id);
                        }
                    }
                    let after_close = pos + rel_close;
                    pos = html[after_close..]
                        .find('>')
                        .map_or(bytes.len(), |g| after_close + g + 1);
                } else {
                    pos = bytes.len();
                }
                continue;
            }

            if !self_closing && !TagAtom::is_void_element(&tag_name) {
                open_stack.push(el_id);
            }
        }

        dom.dirty_layout.clear();
        dom
    }

    fn attach_foster_or_append(&mut self, open_stack: &[u32], fallback_parent: u32, child: u32) {
        if let Some(&table_id) = open_stack
            .iter()
            .rev()
            .find(|&&nid| self.slots[nid as usize].atom == TagAtom::Table)
        {
            let table_parent = self.slots[table_id as usize].parent;
            if table_parent != NONE_ID {
                self.insert_before(table_parent, table_id, child);
                return;
            }
        }
        self.append_child(fallback_parent, child);
    }

    #[must_use]
    pub fn node_depth(&self, mut node: u32) -> u16 {
        let mut d = 0u16;
        while node != 0 && node != NONE_ID && d < 512 {
            node = self.slots.get(node as usize).map_or(NONE_ID, |s| s.parent);
            d += 1;
        }
        d
    }

    pub fn mark_layout_dirty(&mut self, node: u32) {
        if (node as usize) < self.slots.len() {
            let depth = self.node_depth(node);
            self.dirty_layout.mark_dirty(node, depth);
        }
    }

    pub fn alloc_element(&mut self, atom: TagAtom, custom_name: Option<&str>) -> Option<u32> {
        if (self.slots.len() as u32) >= self.max_nodes {
            return None;
        }
        let id = self.slots.len() as u32;
        let attr_idx = self.node_attrs.len() as u32;
        self.node_attrs.push(Vec::new());
        if let Some(name) = custom_name {
            let view = self.slab.intern(&name.to_ascii_lowercase());
            self.custom_tags.insert(id, view);
        }
        self.slots.push(NodeSlot {
            atom,
            flags: FLAG_ALIVE,
            generation: 1,
            parent: NONE_ID,
            first_child: NONE_ID,
            last_child: NONE_ID,
            prev_sibling: NONE_ID,
            next_sibling: NONE_ID,
            payload_idx: attr_idx,
        });
        Some(id)
    }

    pub fn alloc_text(&mut self, text: &str) -> Option<u32> {
        if (self.slots.len() as u32) >= self.max_nodes {
            return None;
        }
        let id = self.slots.len() as u32;
        let view = self.slab.intern(text);
        let txt_idx = self.text_views.len() as u32;
        self.text_views.push(view);
        self.slots.push(NodeSlot {
            atom: TagAtom::Text,
            flags: FLAG_ALIVE | FLAG_TEXT,
            generation: 1,
            parent: NONE_ID,
            first_child: NONE_ID,
            last_child: NONE_ID,
            prev_sibling: NONE_ID,
            next_sibling: NONE_ID,
            payload_idx: txt_idx,
        });
        Some(id)
    }

    pub fn append_child(&mut self, parent: u32, child: u32) {
        if parent == child
            || (parent as usize) >= self.slots.len()
            || (child as usize) >= self.slots.len()
        {
            return;
        }
        self.detach(child);
        let prev_last = self.slots[parent as usize].last_child;
        self.slots[child as usize].parent = parent;
        self.slots[child as usize].prev_sibling = prev_last;
        self.slots[child as usize].next_sibling = NONE_ID;
        if prev_last != NONE_ID {
            self.slots[prev_last as usize].next_sibling = child;
        } else {
            self.slots[parent as usize].first_child = child;
        }
        self.slots[parent as usize].last_child = child;
        self.mark_layout_dirty(parent);
    }

    pub fn insert_before(&mut self, parent: u32, ref_child: u32, new_child: u32) {
        if ref_child == NONE_ID {
            self.append_child(parent, new_child);
            return;
        }
        if parent == new_child
            || ref_child == new_child
            || (parent as usize) >= self.slots.len()
            || (ref_child as usize) >= self.slots.len()
            || (new_child as usize) >= self.slots.len()
            || self.slots[ref_child as usize].parent != parent
        {
            return;
        }
        self.detach(new_child);
        let prev = self.slots[ref_child as usize].prev_sibling;
        self.slots[new_child as usize].parent = parent;
        self.slots[new_child as usize].prev_sibling = prev;
        self.slots[new_child as usize].next_sibling = ref_child;
        self.slots[ref_child as usize].prev_sibling = new_child;
        if prev != NONE_ID {
            self.slots[prev as usize].next_sibling = new_child;
        } else {
            self.slots[parent as usize].first_child = new_child;
        }
        self.mark_layout_dirty(parent);
    }

    pub fn detach(&mut self, node: u32) {
        let Some(slot) = self.slots.get(node as usize).copied() else {
            return;
        };
        if slot.parent == NONE_ID {
            return;
        }
        let old_parent = slot.parent;
        if slot.prev_sibling != NONE_ID {
            self.slots[slot.prev_sibling as usize].next_sibling = slot.next_sibling;
        } else {
            self.slots[slot.parent as usize].first_child = slot.next_sibling;
        }
        if slot.next_sibling != NONE_ID {
            self.slots[slot.next_sibling as usize].prev_sibling = slot.prev_sibling;
        } else {
            self.slots[slot.parent as usize].last_child = slot.prev_sibling;
        }
        self.slots[node as usize].parent = NONE_ID;
        self.slots[node as usize].prev_sibling = NONE_ID;
        self.slots[node as usize].next_sibling = NONE_ID;
        self.mark_layout_dirty(old_parent);
    }

    pub fn clear_children(&mut self, parent: u32) {
        let mut cur = self
            .slots
            .get(parent as usize)
            .map_or(NONE_ID, |s| s.first_child);
        while cur != NONE_ID {
            let next = self.slots[cur as usize].next_sibling;
            self.slots[cur as usize].parent = NONE_ID;
            self.slots[cur as usize].prev_sibling = NONE_ID;
            self.slots[cur as usize].next_sibling = NONE_ID;
            self.slots[cur as usize].flags &= !FLAG_ALIVE;
            self.slots[cur as usize].generation =
                self.slots[cur as usize].generation.wrapping_add(1);
            cur = next;
        }
        if let Some(p) = self.slots.get_mut(parent as usize) {
            p.first_child = NONE_ID;
            p.last_child = NONE_ID;
        }
        self.mark_layout_dirty(parent);
    }

    pub fn set_text_content(&mut self, node: u32, text: &str) {
        if (node as usize) >= self.slots.len() {
            return;
        }
        if (self.slots[node as usize].flags & FLAG_TEXT) != 0 {
            let idx = self.slots[node as usize].payload_idx as usize;
            if idx < self.text_views.len() {
                self.text_views[idx] = self.slab.intern(text);
            }
            let p = self.slots[node as usize].parent;
            if p != NONE_ID {
                self.mark_layout_dirty(p);
            }
            return;
        }
        self.clear_children(node);
        if !text.is_empty() {
            if let Some(tid) = self.alloc_text(text) {
                self.append_child(node, tid);
            }
        }
        self.mark_layout_dirty(node);
    }

    pub fn set_inner_html(&mut self, node: u32, fragment_html: &str) {
        if (node as usize) >= self.slots.len() {
            return;
        }
        self.clear_children(node);
        let parsed = Self::parse_html(
            fragment_html,
            self.max_nodes.saturating_sub(self.slots.len() as u32),
        );
        self.graft_children_from(&parsed, 0, node);
        self.mark_layout_dirty(node);
    }

    fn graft_children_from(&mut self, other: &Self, other_parent: u32, dst_parent: u32) {
        let mut cur = other.slots[other_parent as usize].first_child;
        while cur != NONE_ID {
            let oslot = other.slots[cur as usize];
            if (oslot.flags & FLAG_TEXT) != 0 {
                let txt = other
                    .slab
                    .get_str(other.text_views[oslot.payload_idx as usize]);
                if let Some(new_txt) = self.alloc_text(&txt) {
                    self.append_child(dst_parent, new_txt);
                }
            } else {
                let cname = other.custom_tags.get(&cur).map(|v| other.slab.get_str(*v));
                if let Some(new_el) = self.alloc_element(oslot.atom, cname.as_deref()) {
                    for attr in &other.node_attrs[oslot.payload_idx as usize] {
                        let k = other.slab.get_str(attr.name);
                        let v = other.slab.get_str(attr.value);
                        self.set_attribute(new_el, &k, &v);
                    }
                    self.append_child(dst_parent, new_el);
                    self.graft_children_from(other, cur, new_el);
                }
            }
            cur = oslot.next_sibling;
        }
    }

    #[must_use]
    pub fn handle_of(&self, node: u32) -> Option<NodeHandle> {
        let slot = self.slots.get(node as usize)?;
        if (slot.flags & FLAG_ALIVE) == 0 {
            return None;
        }
        Some(NodeHandle {
            index: node,
            generation: slot.generation,
        })
    }

    #[must_use]
    pub fn resolve_handle(&self, handle: NodeHandle) -> Option<u32> {
        let slot = self.slots.get(handle.index as usize)?;
        if (slot.flags & FLAG_ALIVE) != 0 && slot.generation == handle.generation {
            Some(handle.index)
        } else {
            None
        }
    }

    pub fn set_attribute(&mut self, node: u32, name: &str, value: &str) {
        let Some(slot) = self.slots.get(node as usize).copied() else {
            return;
        };
        if (slot.flags & FLAG_TEXT) != 0 {
            return;
        }
        let name_lc = name.trim().to_ascii_lowercase();
        if name_lc == "value" {
            self.form_values.insert(node, value.to_string());
        } else if name_lc == "checked" {
            self.checked_states.insert(node, true);
        }
        let val_view = self.slab.intern(value);
        let attrs = &mut self.node_attrs[slot.payload_idx as usize];
        for entry in attrs.iter_mut() {
            if self.slab.eq_str(entry.name, &name_lc) {
                entry.value = val_view;
                self.mark_layout_dirty(node);
                return;
            }
        }
        let name_view = self.slab.intern(&name_lc);
        attrs.push(AttrEntry {
            name: name_view,
            value: val_view,
        });
        self.mark_layout_dirty(node);
    }

    pub fn remove_attribute(&mut self, node: u32, name: &str) {
        let Some(slot) = self.slots.get(node as usize).copied() else {
            return;
        };
        if (slot.flags & FLAG_TEXT) != 0 {
            return;
        }
        let name_lc = name.trim().to_ascii_lowercase();
        if name_lc == "checked" {
            self.checked_states.insert(node, false);
        }
        let slab = &self.slab;
        self.node_attrs[slot.payload_idx as usize].retain(|e| !slab.eq_str(e.name, &name_lc));
        self.mark_layout_dirty(node);
    }

    #[must_use]
    pub fn get_attribute(&self, node: u32, name: &str) -> Option<String> {
        let slot = self.slots.get(node as usize)?;
        if (slot.flags & FLAG_TEXT) != 0 {
            return None;
        }
        let name_lc = name.trim().to_ascii_lowercase();
        for entry in &self.node_attrs[slot.payload_idx as usize] {
            if self.slab.eq_str(entry.name, &name_lc) {
                return Some(self.slab.get_str(entry.value));
            }
        }
        None
    }

    #[must_use]
    pub fn tag_name(&self, node: u32) -> String {
        let Some(slot) = self.slots.get(node as usize) else {
            return String::new();
        };
        if slot.atom == TagAtom::Custom {
            self.custom_tags
                .get(&node)
                .map(|v| self.slab.get_str(*v))
                .unwrap_or_else(|| "div".to_string())
        } else {
            slot.atom.as_str().to_string()
        }
    }

    #[must_use]
    pub fn text_content(&self, node: u32) -> String {
        let mut out = String::new();
        self.collect_text(node, &mut out);
        out
    }

    fn collect_text(&self, node: u32, out: &mut String) {
        let Some(slot) = self.slots.get(node as usize) else {
            return;
        };
        if (slot.flags & FLAG_TEXT) != 0 {
            if let Some(view) = self.text_views.get(slot.payload_idx as usize) {
                out.push_str(&self.slab.get_str(*view));
            }
            return;
        }
        if matches!(
            slot.atom,
            TagAtom::Script | TagAtom::Style | TagAtom::Template
        ) {
            return;
        }
        let mut cur = slot.first_child;
        while cur != NONE_ID {
            self.collect_text(cur, out);
            cur = self.slots[cur as usize].next_sibling;
        }
    }

    #[must_use]
    pub fn visible_text_content(&self, node: u32) -> String {
        let mut out = String::new();
        self.collect_visible_text(node, &mut out);
        out
    }

    fn collect_visible_text(&self, node: u32, out: &mut String) {
        let Some(slot) = self.slots.get(node as usize) else {
            return;
        };
        if (slot.flags & FLAG_TEXT) != 0 {
            if let Some(view) = self.text_views.get(slot.payload_idx as usize) {
                out.push_str(&self.slab.get_str(*view));
            }
            return;
        }
        if matches!(
            slot.atom,
            TagAtom::Head
                | TagAtom::Script
                | TagAtom::Style
                | TagAtom::Template
                | TagAtom::Noscript
        ) || self.get_attribute(node, "aria-hidden").as_deref() == Some("true")
            || self.get_attribute(node, "hidden").is_some()
            || self
                .computed_styles
                .get(&node)
                .is_some_and(|s| !s.is_rendered())
        {
            return;
        }
        let mut cur = slot.first_child;
        while cur != NONE_ID {
            self.collect_visible_text(cur, out);
            cur = self.slots[cur as usize].next_sibling;
        }
    }

    #[must_use]
    pub fn document_title(&self) -> String {
        for id in 1..(self.slots.len() as u32) {
            if (self.slots[id as usize].flags & FLAG_ALIVE) != 0
                && self.slots[id as usize].atom == TagAtom::Title
                && !self.is_inside_template(id)
            {
                return collapse_ws(&self.text_content(id));
            }
        }
        String::new()
    }

    fn is_inside_template(&self, mut node: u32) -> bool {
        while node != 0 && node != NONE_ID {
            if self.slots[node as usize].atom == TagAtom::Template {
                return true;
            }
            node = self.slots[node as usize].parent;
        }
        false
    }

    /// Returns inline `<script>` blocks not inside `<template>`.
    #[must_use]
    pub fn inline_scripts(&self) -> Vec<String> {
        self.ordered_scripts()
            .into_iter()
            .filter(|s| s.src.is_none() && !s.inline_code.trim().is_empty())
            .map(|s| s.inline_code)
            .collect()
    }

    /// Returns all `<script>` elements (inline or `src="..."`) in document order, skipping `<template>`.
    #[must_use]
    pub fn ordered_scripts(&self) -> Vec<ScriptEntry> {
        let mut scripts = Vec::new();
        for id in 1..(self.slots.len() as u32) {
            let slot = self.slots[id as usize];
            if (slot.flags & FLAG_ALIVE) != 0
                && slot.atom == TagAtom::Script
                && !self.is_inside_template(id)
            {
                if let Some(ty) = self.get_attribute(id, "type") {
                    let t = ty.trim().to_ascii_lowercase();
                    if !t.is_empty()
                        && t != "module"
                        && !t.contains("javascript")
                        && !t.contains("ecmascript")
                    {
                        continue;
                    }
                }
                let src = self
                    .get_attribute(id, "src")
                    .filter(|s| !s.trim().is_empty());
                let mut code = String::new();
                let mut ch = slot.first_child;
                while ch != NONE_ID {
                    if (self.slots[ch as usize].flags & FLAG_TEXT) != 0 {
                        let view = self.text_views[self.slots[ch as usize].payload_idx as usize];
                        code.push_str(&self.slab.get_str(view));
                    }
                    ch = self.slots[ch as usize].next_sibling;
                }
                scripts.push(ScriptEntry {
                    node_id: id,
                    src,
                    inline_code: code,
                });
            }
        }
        scripts
    }

    /// Returns `<link rel="stylesheet" href="...">` URLs in document order.
    #[must_use]
    pub fn stylesheet_links(&self) -> Vec<String> {
        let mut urls = Vec::new();
        for id in 1..(self.slots.len() as u32) {
            let slot = self.slots[id as usize];
            if (slot.flags & FLAG_ALIVE) != 0
                && slot.atom == TagAtom::Link
                && !self.is_inside_template(id)
                && self.get_attribute(id, "rel").is_some_and(|r| {
                    r.split_whitespace()
                        .any(|t| t.eq_ignore_ascii_case("stylesheet"))
                })
            {
                if let Some(href) = self
                    .get_attribute(id, "href")
                    .filter(|h| !h.trim().is_empty())
                {
                    urls.push(href);
                }
            }
        }
        urls
    }

    /// Returns `(node_id, src)` for `<img>` tags lacking explicit `width` and `height` attributes.
    #[must_use]
    pub fn image_sources(&self) -> Vec<(u32, String)> {
        let mut imgs = Vec::new();
        for id in 1..(self.slots.len() as u32) {
            let slot = self.slots[id as usize];
            if (slot.flags & FLAG_ALIVE) != 0
                && slot.atom == TagAtom::Img
                && !self.is_inside_template(id)
                && (self.get_attribute(id, "width").is_none()
                    || self.get_attribute(id, "height").is_none())
            {
                if let Some(src) = self
                    .get_attribute(id, "src")
                    .filter(|s| !s.trim().is_empty())
                {
                    imgs.push((id, src));
                }
            }
        }
        imgs
    }

    #[must_use]
    pub fn collect_stylesheets(&self) -> StyleSheet {
        let mut combined = String::new();
        for ext in &self.external_stylesheets {
            combined.push_str(ext);
            combined.push('\n');
        }
        for id in 1..(self.slots.len() as u32) {
            let slot = self.slots[id as usize];
            if (slot.flags & FLAG_ALIVE) != 0
                && slot.atom == TagAtom::Style
                && !self.is_inside_template(id)
            {
                let mut ch = slot.first_child;
                while ch != NONE_ID {
                    if (self.slots[ch as usize].flags & FLAG_TEXT) != 0 {
                        let view = self.text_views[self.slots[ch as usize].payload_idx as usize];
                        combined.push_str(&self.slab.get_str(view));
                        combined.push('\n');
                    }
                    ch = self.slots[ch as usize].next_sibling;
                }
            }
        }
        StyleSheet::parse_with_media(&combined, self.media)
    }

    #[must_use]
    pub fn get_element_by_id(&self, target_id: &str) -> Option<u32> {
        (1..(self.slots.len() as u32)).find(|&id| {
            let slot = self.slots[id as usize];
            (slot.flags & FLAG_ALIVE) != 0
                && (slot.flags & FLAG_TEXT) == 0
                && !self.is_inside_template(id)
                && self.get_attribute(id, "id").as_deref() == Some(target_id)
        })
    }

    #[must_use]
    pub fn query_selector(&self, selector: &str) -> Option<u32> {
        self.query_selector_all(selector).into_iter().next()
    }

    #[must_use]
    pub fn query_selector_all(&self, selector: &str) -> Vec<u32> {
        let groups: Vec<Vec<String>> = selector
            .split(',')
            .map(tokenize_selector_chain)
            .filter(|g| !g.is_empty())
            .collect();
        if groups.is_empty() {
            return Vec::new();
        }
        let mut matches = Vec::new();
        self.walk_query(0, AncestorBloom::new(), &groups, &mut matches);
        matches
    }

    fn walk_query(
        &self,
        node: u32,
        bloom: AncestorBloom,
        groups: &[Vec<String>],
        out: &mut Vec<u32>,
    ) {
        let slot = self.slots[node as usize];
        if (slot.flags & FLAG_ALIVE) == 0
            || (slot.flags & FLAG_TEXT) != 0
            || slot.atom == TagAtom::Template
        {
            return;
        }
        if node != 0 {
            for parts in groups {
                if matches_selector_chain(self, node, bloom, parts) {
                    out.push(node);
                    break;
                }
            }
        }
        let mut child_bloom = bloom;
        if node != 0 {
            child_bloom.insert_hash(fast_hash_ascii_ci(self.tag_name(node).as_bytes()));
            if let Some(id_val) = self.get_attribute(node, "id") {
                child_bloom.insert_hash(fast_hash_ascii_ci(format!("#{id_val}").as_bytes()));
            }
            if let Some(cls) = self.get_attribute(node, "class") {
                for tok in cls.split_whitespace() {
                    child_bloom.insert_hash(fast_hash_ascii_ci(format!(".{tok}").as_bytes()));
                }
            }
        }
        let mut ch = slot.first_child;
        while ch != NONE_ID {
            self.walk_query(ch, child_bloom, groups, out);
            ch = self.slots[ch as usize].next_sibling;
        }
    }

    #[must_use]
    pub fn matches_compound(&self, node: u32, compound: &str) -> bool {
        eval_compound(self, node, compound)
    }

    /// Finds the nearest enclosing `<form>` ancestor of `node` (inclusive).
    #[must_use]
    pub fn enclosing_form(&self, mut node: u32) -> Option<u32> {
        while node != 0 && node != NONE_ID {
            let slot = self.slots.get(node as usize)?;
            if slot.atom == TagAtom::Form {
                return Some(node);
            }
            node = slot.parent;
        }
        None
    }

    /// If `node` (or an ancestor `<button>`) is an enabled submit control inside a `<form>`,
    /// returns `(form_id, submitter_id)`.
    #[must_use]
    pub fn form_submit_target(&self, mut node: u32) -> Option<(u32, u32)> {
        while node != 0 && node != NONE_ID {
            let slot = *self.slots.get(node as usize)?;
            if slot.atom == TagAtom::Button {
                if self.is_control_disabled(node) {
                    return None;
                }
                let ty = self
                    .get_attribute(node, "type")
                    .unwrap_or_else(|| "submit".to_string())
                    .to_ascii_lowercase();
                if ty == "submit" || ty.is_empty() {
                    return self.enclosing_form(node).map(|f| (f, node));
                }
                return None;
            }
            if slot.atom == TagAtom::Input {
                if self.is_control_disabled(node) {
                    return None;
                }
                let ty = self
                    .get_attribute(node, "type")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if ty == "submit" || ty == "image" {
                    return self.enclosing_form(node).map(|f| (f, node));
                }
                return None;
            }
            if slot.atom == TagAtom::A || slot.atom == TagAtom::Form {
                break;
            }
            node = slot.parent;
        }
        None
    }

    fn is_control_disabled(&self, mut node: u32) -> bool {
        if self.get_attribute(node, "disabled").is_some() {
            return true;
        }
        while node != 0 && node != NONE_ID {
            let Some(slot) = self.slots.get(node as usize) else {
                break;
            };
            if slot.atom == TagAtom::Custom
                && self.tag_name(node).eq_ignore_ascii_case("fieldset")
                && self.get_attribute(node, "disabled").is_some()
            {
                return true;
            }
            node = slot.parent;
        }
        false
    }

    /// Collects WHATWG HTML §4.10.21 submittable `(name, value)` entries for `<form>` in tree order.
    #[must_use]
    pub fn collect_form_entries(
        &self,
        form_id: u32,
        submitter: Option<u32>,
    ) -> Vec<(String, String)> {
        let mut entries = Vec::new();
        self.walk_form_controls(form_id, submitter, &mut entries);
        entries
    }

    fn walk_form_controls(
        &self,
        node: u32,
        submitter: Option<u32>,
        out: &mut Vec<(String, String)>,
    ) {
        let Some(&slot) = self.slots.get(node as usize) else {
            return;
        };
        if (slot.flags & FLAG_ALIVE) == 0 || slot.atom == TagAtom::Template {
            return;
        }

        if node != 0 && !self.is_control_disabled(node) {
            match slot.atom {
                TagAtom::Input => {
                    if let Some(name) = self.get_attribute(node, "name").filter(|n| !n.is_empty()) {
                        let ty = self
                            .get_attribute(node, "type")
                            .unwrap_or_else(|| "text".to_string())
                            .to_ascii_lowercase();
                        match ty.as_str() {
                            "button" | "reset" | "file" | "image" => {}
                            "submit" => {
                                if submitter == Some(node) {
                                    let val = self
                                        .form_values
                                        .get(&node)
                                        .cloned()
                                        .or_else(|| self.get_attribute(node, "value"))
                                        .unwrap_or_default();
                                    out.push((name, val));
                                }
                            }
                            "checkbox" | "radio" => {
                                let checked =
                                    self.checked_states.get(&node).copied().unwrap_or_else(|| {
                                        self.get_attribute(node, "checked").is_some()
                                    });
                                if checked {
                                    let val = self
                                        .form_values
                                        .get(&node)
                                        .cloned()
                                        .or_else(|| self.get_attribute(node, "value"))
                                        .unwrap_or_else(|| "on".to_string());
                                    out.push((name, val));
                                }
                            }
                            _ => {
                                let val = self
                                    .form_values
                                    .get(&node)
                                    .cloned()
                                    .or_else(|| self.get_attribute(node, "value"))
                                    .unwrap_or_default();
                                out.push((name, val));
                            }
                        }
                    }
                    return;
                }
                TagAtom::Textarea => {
                    if let Some(name) = self.get_attribute(node, "name").filter(|n| !n.is_empty()) {
                        let val = self
                            .form_values
                            .get(&node)
                            .cloned()
                            .unwrap_or_else(|| self.text_content(node));
                        out.push((name, val));
                    }
                    return;
                }
                TagAtom::Select => {
                    if let Some(name) = self.get_attribute(node, "name").filter(|n| !n.is_empty()) {
                        if let Some(explicit_val) = self.form_values.get(&node) {
                            out.push((name, explicit_val.clone()));
                        } else {
                            let is_multi = self.get_attribute(node, "multiple").is_some();
                            let mut options = Vec::new();
                            self.collect_select_options(node, &mut options);
                            let mut pushed = false;
                            for opt_id in &options {
                                let selected =
                                    self.checked_states.get(opt_id).copied().unwrap_or_else(|| {
                                        self.get_attribute(*opt_id, "selected").is_some()
                                    });
                                if selected {
                                    let val =
                                        self.get_attribute(*opt_id, "value").unwrap_or_else(|| {
                                            self.text_content(*opt_id).trim().to_string()
                                        });
                                    out.push((name.clone(), val));
                                    pushed = true;
                                    if !is_multi {
                                        break;
                                    }
                                }
                            }
                            if !pushed && !is_multi {
                                if let Some(&first_opt) = options.first() {
                                    let val =
                                        self.get_attribute(first_opt, "value").unwrap_or_else(
                                            || self.text_content(first_opt).trim().to_string(),
                                        );
                                    out.push((name, val));
                                }
                            }
                        }
                    }
                    return;
                }
                TagAtom::Button => {
                    if submitter == Some(node) {
                        let ty = self
                            .get_attribute(node, "type")
                            .unwrap_or_else(|| "submit".to_string())
                            .to_ascii_lowercase();
                        if ty == "submit" || ty.is_empty() {
                            if let Some(name) =
                                self.get_attribute(node, "name").filter(|n| !n.is_empty())
                            {
                                let val = self
                                    .form_values
                                    .get(&node)
                                    .cloned()
                                    .or_else(|| self.get_attribute(node, "value"))
                                    .unwrap_or_default();
                                out.push((name, val));
                            }
                        }
                    }
                    return;
                }
                _ => {}
            }
        }

        let mut ch = slot.first_child;
        while ch != NONE_ID {
            let next = self.slots[ch as usize].next_sibling;
            // Do not cross into nested `<form>` elements if malformed markup produced one.
            if self.slots[ch as usize].atom != TagAtom::Form {
                self.walk_form_controls(ch, submitter, out);
            }
            ch = next;
        }
    }

    fn collect_select_options(&self, node: u32, out: &mut Vec<u32>) {
        let Some(&slot) = self.slots.get(node as usize) else {
            return;
        };
        let mut ch = slot.first_child;
        while ch != NONE_ID {
            let c_slot = self.slots[ch as usize];
            if c_slot.atom == TagAtom::OptionTag && self.get_attribute(ch, "disabled").is_none() {
                out.push(ch);
            } else {
                self.collect_select_options(ch, out);
            }
            ch = c_slot.next_sibling;
        }
    }

    /// Runs Stage-2 CSS cascade (specificity + custom properties + `@media` + `!important`)
    /// and `TaffyArenaTree` Block/Flexbox/Grid layout (`0` RGBA pixel buffers).
    pub fn compute_layout(&mut self, viewport_w: u32, viewport_h: u32) {
        let vw = viewport_w as f32;
        let vh = viewport_h as f32;
        self.media.viewport_w = vw;
        self.media.viewport_h = vh;

        let sheet = self.collect_stylesheets();
        let tokenized_rules: Vec<(&papz_style::StyleRule, Vec<String>)> = sheet
            .rules
            .iter()
            .map(|r| (r, tokenize_selector_chain(&r.selector)))
            .collect();

        self.computed_styles.clear();
        self.layout_boxes.clear();

        // Extract `:root` / `html` custom properties (`--*`) once so descendants inherit them.
        let mut root_vars: HashMap<String, String> = HashMap::new();
        if let Some(html_id) = self.find_first_atom(TagAtom::Html) {
            let bloom = self.ancestor_bloom_of(html_id);
            let mut root_st = ComputedStyle::default();
            for (rule, chain) in &tokenized_rules {
                if matches_selector_chain(self, html_id, bloom, chain) {
                    root_st.apply_declarations_with_vars(
                        &rule.declarations,
                        vw,
                        vh,
                        &mut root_vars,
                        false,
                    );
                }
            }
        }

        for id in 1..(self.slots.len() as u32) {
            let slot = self.slots[id as usize];
            if (slot.flags & FLAG_ALIVE) == 0 || (slot.flags & FLAG_TEXT) != 0 {
                continue;
            }
            let mut st = default_style_for_atom(slot.atom);
            // Inherit basic font/text properties from parent element when present.
            if slot.parent != 0 && slot.parent != NONE_ID {
                if let Some(pst) = self.computed_styles.get(&slot.parent) {
                    if !matches!(
                        slot.atom,
                        TagAtom::H1 | TagAtom::H2 | TagAtom::H3 | TagAtom::Button | TagAtom::Input
                    ) {
                        st.font_size_px = pst.font_size_px;
                        st.line_height_px = pst.line_height_px;
                        st.font_weight = pst.font_weight;
                        st.monospace = pst.monospace;
                        st.color = pst.color;
                    }
                }
            }

            // HTML presentational width/height attributes on `<img>`, `<iframe>`, `<svg>`.
            if matches!(slot.atom, TagAtom::Img | TagAtom::Iframe | TagAtom::Svg) {
                if let Some(w) = self
                    .get_attribute(id, "width")
                    .and_then(|s| s.trim_end_matches("px").parse::<f32>().ok())
                {
                    st.width_px = Some(w);
                }
                if let Some(h) = self
                    .get_attribute(id, "height")
                    .and_then(|s| s.trim_end_matches("px").parse::<f32>().ok())
                {
                    st.height_px = Some(h);
                }
            }

            let bloom = self.ancestor_bloom_of(id);
            let mut node_vars = root_vars.clone();
            let mut matched_important: Vec<&str> = Vec::new();
            for (rule, chain) in &tokenized_rules {
                if matches_selector_chain(self, id, bloom, chain) {
                    st.apply_declarations_with_vars(
                        &rule.declarations,
                        vw,
                        vh,
                        &mut node_vars,
                        false,
                    );
                    if rule.has_important {
                        matched_important.push(&rule.declarations);
                    }
                }
            }
            if let Some(inline_css) = self.get_attribute(id, "style") {
                st.apply_declarations_with_vars(&inline_css, vw, vh, &mut node_vars, false);
                if inline_css.to_ascii_lowercase().contains("!important") {
                    st.apply_declarations_with_vars(&inline_css, vw, vh, &mut node_vars, true);
                }
            }
            for imp_decl in matched_important {
                st.apply_declarations_with_vars(imp_decl, vw, vh, &mut node_vars, true);
            }
            if self.get_attribute(id, "hidden").is_some()
                || matches!(
                    slot.atom,
                    TagAtom::Head
                        | TagAtom::Script
                        | TagAtom::Style
                        | TagAtom::Meta
                        | TagAtom::Link
                        | TagAtom::Title
                        | TagAtom::Template
                )
            {
                st.display = DisplayMode::None;
            }
            self.computed_styles.insert(id, st);
        }

        // Build `TaffyArenaTree` over `u32` Arena IDs and execute Spineless-invalidated layout.
        let mut taffy_tree = TaffyArenaTree::with_capacity(self.slots.len());
        for id in 0..(self.slots.len() as u32) {
            let slot = self.slots[id as usize];
            if (slot.flags & FLAG_ALIVE) == 0 {
                continue;
            }
            if (slot.flags & FLAG_TEXT) != 0 {
                let raw_txt = self
                    .text_views
                    .get(slot.payload_idx as usize)
                    .map(|v| self.slab.get_str(*v))
                    .unwrap_or_default();
                let collapsed = collapse_ws(&raw_txt);
                let pst = self
                    .computed_styles
                    .get(&slot.parent)
                    .cloned()
                    .unwrap_or_default();
                let mut txt_css = ComputedStyle::default();
                if collapsed.is_empty() {
                    txt_css.display = DisplayMode::None;
                }
                taffy_tree.configure_node(
                    id,
                    &txt_css,
                    Vec::new(),
                    LeafPayload::Text {
                        content: collapsed,
                        font_size_px: pst.font_size_px,
                        line_height_px: pst.line_height_px,
                        font_weight: pst.font_weight,
                        monospace: pst.monospace,
                    },
                );
                continue;
            }

            let mut css = self.computed_styles.get(&id).cloned().unwrap_or_default();
            if (id == 0 || slot.atom == TagAtom::Body) && css.width_px.is_none() {
                css.width_px = Some(vw);
            }

            let mut children = Vec::new();
            let mut ch = slot.first_child;
            while ch != NONE_ID {
                if (self.slots[ch as usize].flags & FLAG_ALIVE) != 0 {
                    children.push(ch);
                }
                ch = self.slots[ch as usize].next_sibling;
            }

            let leaf = self.intrinsic_leaf_for(id, slot.atom, &css, children.is_empty());
            taffy_tree.configure_node(id, &css, children, leaf);
        }

        let root_id = self
            .find_first_atom(TagAtom::Body)
            .or_else(|| self.find_first_atom(TagAtom::Html))
            .unwrap_or(0);
        let (rects, sw, sh) =
            taffy_tree.compute_with_spineless_queue(root_id, vw, vh, &mut self.dirty_layout);
        for (nid, rect) in rects {
            self.layout_boxes.insert(nid, rect);
        }
        self.scroll_width = sw;
        self.scroll_height = sh;
    }

    fn intrinsic_leaf_for(
        &self,
        node: u32,
        atom: TagAtom,
        css: &ComputedStyle,
        no_children: bool,
    ) -> LeafPayload {
        if let Some(&(iw, ih)) = self.intrinsic_dimensions.get(&node) {
            return LeafPayload::IntrinsicBox {
                width: iw,
                height: ih,
            };
        }
        match atom {
            TagAtom::Input => {
                let ty = self
                    .get_attribute(node, "type")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if matches!(ty.as_str(), "checkbox" | "radio") {
                    LeafPayload::IntrinsicBox {
                        width: 18.0,
                        height: 18.0,
                    }
                } else if ty == "hidden" {
                    LeafPayload::IntrinsicBox {
                        width: 0.0,
                        height: 0.0,
                    }
                } else {
                    LeafPayload::IntrinsicBox {
                        width: 180.0,
                        height: 36.0,
                    }
                }
            }
            TagAtom::Textarea => LeafPayload::IntrinsicBox {
                width: 240.0,
                height: 72.0,
            },
            TagAtom::Select => LeafPayload::IntrinsicBox {
                width: 160.0,
                height: 36.0,
            },
            TagAtom::Button if no_children => {
                let chars = self.accessible_name(node).chars().count().max(4) as f32;
                LeafPayload::IntrinsicBox {
                    width: chars * (css.font_size_px * 0.55) + 24.0,
                    height: 36.0,
                }
            }
            TagAtom::Img => LeafPayload::IntrinsicBox {
                width: css.width_px.unwrap_or(120.0),
                height: css.height_px.unwrap_or(90.0),
            },
            TagAtom::Hr => LeafPayload::IntrinsicBox {
                width: 100.0,
                height: 2.0,
            },
            TagAtom::Br => LeafPayload::IntrinsicBox {
                width: 0.0,
                height: css.line_height_px,
            },
            _ => LeafPayload::None,
        }
    }

    fn ancestor_bloom_of(&self, node: u32) -> AncestorBloom {
        let mut bloom = AncestorBloom::new();
        let mut p = self.slots[node as usize].parent;
        while p != 0 && p != NONE_ID {
            bloom.insert_hash(fast_hash_ascii_ci(self.tag_name(p).as_bytes()));
            if let Some(id_val) = self.get_attribute(p, "id") {
                bloom.insert_hash(fast_hash_ascii_ci(format!("#{id_val}").as_bytes()));
            }
            if let Some(cls) = self.get_attribute(p, "class") {
                for tok in cls.split_whitespace() {
                    bloom.insert_hash(fast_hash_ascii_ci(format!(".{tok}").as_bytes()));
                }
            }
            p = self.slots[p as usize].parent;
        }
        bloom
    }

    fn find_first_atom(&self, want: TagAtom) -> Option<u32> {
        (1..(self.slots.len() as u32)).find(|&id| {
            (self.slots[id as usize].flags & FLAG_ALIVE) != 0
                && self.slots[id as usize].atom == want
                && !self.is_inside_template(id)
        })
    }

    /// Pull-only Stage-1 ARIA YAML snapshot generator + BLAKE3 Merkle root digest (`0` JSON round-trips).
    pub fn build_aria_snapshot_yaml(
        &mut self,
        target: Option<&str>,
        max_depth: Option<usize>,
        preserve_refs: bool,
    ) -> Result<(String, [u8; 32]), String> {
        let start_node = if let Some(t) = target {
            self.resolve_ref_or_selector(t)
                .ok_or_else(|| format!("Target element not found: {t}"))?
        } else {
            self.find_first_atom(TagAtom::Body)
                .or_else(|| self.find_first_atom(TagAtom::Html))
                .unwrap_or(0)
        };

        let mut next_ref = if preserve_refs {
            (self.ref_to_handle.len() as u32) + 1
        } else {
            self.ref_to_handle.clear();
            1
        };
        let mut lines = Vec::new();
        let mut child_hashes = Vec::new();
        if start_node == 0
            || matches!(
                self.slots[start_node as usize].atom,
                TagAtom::Body | TagAtom::Html
            )
        {
            let mut ch = self.slots[start_node as usize].first_child;
            while ch != NONE_ID {
                let h = self.emit_aria_node(ch, 0, max_depth, &mut next_ref, &mut lines);
                child_hashes.push(h);
                ch = self.slots[ch as usize].next_sibling;
            }
        } else {
            let h = self.emit_aria_node(start_node, 0, max_depth, &mut next_ref, &mut lines);
            child_hashes.push(h);
        }
        let root_hash = merkle_branch_hash(b"aria-root", &child_hashes);
        if lines.is_empty() {
            Ok((String::new(), root_hash))
        } else {
            Ok((lines.join("\n"), root_hash))
        }
    }

    #[must_use]
    pub fn resolve_ref_or_selector(&self, target: &str) -> Option<u32> {
        if let Some(&handle) = self.ref_to_handle.get(target) {
            return self.resolve_handle(handle);
        }
        self.query_selector(target)
    }

    fn emit_aria_node(
        &mut self,
        node: u32,
        depth: usize,
        max_depth: Option<usize>,
        next_ref: &mut u32,
        lines: &mut Vec<String>,
    ) -> [u8; 32] {
        if max_depth.is_some_and(|m| depth > m) {
            return merkle_leaf_hash(b"truncated");
        }
        let slot = self.slots[node as usize];
        if (slot.flags & FLAG_ALIVE) == 0 {
            return merkle_leaf_hash(b"dead");
        }
        if (slot.flags & FLAG_TEXT) != 0 {
            let txt = collapse_ws(
                &self
                    .slab
                    .get_str(self.text_views[slot.payload_idx as usize]),
            );
            if !txt.is_empty() {
                let indent = "  ".repeat(depth);
                lines.push(format!("{indent}- text: {}", yaml_quote(&txt)));
            }
            return merkle_leaf_hash(txt.as_bytes());
        }
        if matches!(
            slot.atom,
            TagAtom::Head
                | TagAtom::Script
                | TagAtom::Style
                | TagAtom::Meta
                | TagAtom::Link
                | TagAtom::Title
                | TagAtom::Noscript
                | TagAtom::Template
        ) || self.get_attribute(node, "aria-hidden").as_deref() == Some("true")
            || self.get_attribute(node, "hidden").is_some()
            || self
                .computed_styles
                .get(&node)
                .is_some_and(|s| !s.is_rendered())
        {
            return merkle_leaf_hash(b"hidden");
        }

        let (role, level_opt, actionable) = self.aria_role_of(node);
        let indent = "  ".repeat(depth);

        if role == "generic" && !actionable && self.get_attribute(node, "aria-label").is_none() {
            let mut sub_hashes = Vec::new();
            let mut ch = slot.first_child;
            while ch != NONE_ID {
                sub_hashes.push(self.emit_aria_node(ch, depth, max_depth, next_ref, lines));
                ch = self.slots[ch as usize].next_sibling;
            }
            return merkle_branch_hash(b"generic", &sub_hashes);
        }

        let name = self.accessible_name(node);
        let mut head = format!("{indent}- {role}");
        if !name.is_empty() {
            head.push(' ');
            head.push_str(&yaml_quote(&name));
        }
        if let Some(lvl) = level_opt {
            head.push_str(&format!(" [level={lvl}]"));
        }
        if self.checked_states.get(&node).copied().unwrap_or(false)
            || self.get_attribute(node, "aria-checked").as_deref() == Some("true")
        {
            head.push_str(" [checked]");
        }
        if self.get_attribute(node, "disabled").is_some()
            || self.get_attribute(node, "aria-disabled").as_deref() == Some("true")
        {
            head.push_str(" [disabled]");
        }
        if actionable || matches!(role, "heading" | "img") {
            let r = format!("e{}", *next_ref);
            *next_ref += 1;
            if let Some(h) = self.handle_of(node) {
                self.ref_to_handle.insert(r.clone(), h);
            }
            head.push_str(&format!(" [ref={r}]"));
        }

        let suppress_dup_text = matches!(role, "heading" | "button" | "link" | "option");
        let mut sub_lines = Vec::new();
        let mut sub_hashes = Vec::new();
        if !suppress_dup_text {
            let mut ch = slot.first_child;
            while ch != NONE_ID {
                sub_hashes.push(self.emit_aria_node(
                    ch,
                    depth + 1,
                    max_depth,
                    next_ref,
                    &mut sub_lines,
                ));
                ch = self.slots[ch as usize].next_sibling;
            }
        }
        if role == "link" {
            if let Some(href) = self.get_attribute(node, "href").filter(|u| !u.is_empty()) {
                sub_lines.insert(0, format!("{}  - /url: {}", indent, yaml_quote(&href)));
            }
        }
        if matches!(role, "textbox" | "searchbox" | "combobox") {
            if let Some(val) = self.form_values.get(&node).filter(|v| !v.is_empty()) {
                head.push_str(&format!(": {}", yaml_quote(val)));
            }
        }
        if !sub_lines.is_empty() && !head.ends_with(':') {
            head.push(':');
        }
        lines.push(head.clone());
        lines.extend(sub_lines);
        merkle_branch_hash(head.as_bytes(), &sub_hashes)
    }

    #[must_use]
    pub fn accessible_name(&self, node: u32) -> String {
        if let Some(al) = self.get_attribute(node, "aria-label") {
            let c = collapse_ws(&al);
            if !c.is_empty() {
                return c;
            }
        }
        if let Some(id_val) = self.get_attribute(node, "id") {
            for lid in 1..(self.slots.len() as u32) {
                if (self.slots[lid as usize].flags & FLAG_ALIVE) != 0
                    && self.slots[lid as usize].atom == TagAtom::Label
                    && self.get_attribute(lid, "for").as_deref() == Some(id_val.as_str())
                {
                    let c = collapse_ws(&self.text_content(lid));
                    if !c.is_empty() {
                        return c;
                    }
                }
            }
        }
        let atom = self.slots[node as usize].atom;
        if atom == TagAtom::Img {
            if let Some(alt) = self.get_attribute(node, "alt") {
                return collapse_ws(&alt);
            }
        }
        if matches!(atom, TagAtom::Input | TagAtom::Textarea) {
            if let Some(ph) = self.get_attribute(node, "placeholder") {
                let c = collapse_ws(&ph);
                if !c.is_empty() {
                    return c;
                }
            }
            if let Some(val) = self.get_attribute(node, "value") {
                let t = self.get_attribute(node, "type").unwrap_or_default();
                if matches!(
                    t.to_ascii_lowercase().as_str(),
                    "submit" | "button" | "reset"
                ) {
                    return collapse_ws(&val);
                }
            }
        }
        let (role, _, _) = self.aria_role_of(node);
        // W3C WAI-ARIA 1.2 §5.2.7: only "Name From: contents" roles derive accessible name from child text.
        if matches!(
            role,
            "heading" | "button" | "link" | "option" | "cell" | "columnheader"
        ) {
            let txt = collapse_ws(&self.visible_text_content(node));
            if !txt.is_empty() {
                return txt;
            }
        }
        self.get_attribute(node, "title")
            .map(|t| collapse_ws(&t))
            .unwrap_or_default()
    }

    fn aria_role_of(&self, node: u32) -> (&'static str, Option<u8>, bool) {
        if let Some(explicit) = self.get_attribute(node, "role") {
            let role = match explicit.trim().to_ascii_lowercase().as_str() {
                "button" => return ("button", None, true),
                "link" => return ("link", None, true),
                "textbox" => return ("textbox", None, true),
                "checkbox" => return ("checkbox", None, true),
                "radio" => return ("radio", None, true),
                "combobox" => return ("combobox", None, true),
                "navigation" => return ("navigation", None, false),
                "main" => return ("main", None, false),
                "dialog" => return ("dialog", None, false),
                "banner" => return ("banner", None, false),
                "contentinfo" => return ("contentinfo", None, false),
                _ => "generic",
            };
            if role != "generic" {
                return (role, None, false);
            }
        }
        match self.slots[node as usize].atom {
            TagAtom::H1 => ("heading", Some(1), false),
            TagAtom::H2 => ("heading", Some(2), false),
            TagAtom::H3 => ("heading", Some(3), false),
            TagAtom::H4 => ("heading", Some(4), false),
            TagAtom::H5 => ("heading", Some(5), false),
            TagAtom::H6 => ("heading", Some(6), false),
            TagAtom::Button => ("button", None, true),
            TagAtom::A if self.get_attribute(node, "href").is_some() => ("link", None, true),
            TagAtom::Input => {
                let ty = self
                    .get_attribute(node, "type")
                    .unwrap_or_else(|| "text".into())
                    .to_ascii_lowercase();
                match ty.as_str() {
                    "checkbox" => ("checkbox", None, true),
                    "radio" => ("radio", None, true),
                    "submit" | "button" | "reset" => ("button", None, true),
                    "search" => ("searchbox", None, true),
                    "hidden" => ("generic", None, false),
                    _ => ("textbox", None, true),
                }
            }
            TagAtom::Textarea => ("textbox", None, true),
            TagAtom::Select => ("combobox", None, true),
            TagAtom::OptionTag => ("option", None, true),
            TagAtom::Main => ("main", None, false),
            TagAtom::Nav => ("navigation", None, false),
            TagAtom::Header => ("banner", None, false),
            TagAtom::Footer => ("contentinfo", None, false),
            TagAtom::Article => ("article", None, false),
            TagAtom::Aside => ("complementary", None, false),
            TagAtom::Section => ("region", None, false),
            TagAtom::Form => ("form", None, false),
            TagAtom::Dialog => ("dialog", None, false),
            TagAtom::Img => ("img", None, false),
            TagAtom::Ul | TagAtom::Ol => ("list", None, false),
            TagAtom::Li => ("listitem", None, false),
            TagAtom::Table => ("table", None, false),
            TagAtom::Tr => ("row", None, false),
            TagAtom::Td => ("cell", None, false),
            TagAtom::Th => ("columnheader", None, false),
            TagAtom::P => ("paragraph", None, false),
            _ => (
                "generic",
                None,
                self.get_attribute(node, "onclick").is_some(),
            ),
        }
    }

    fn tag_matches(&self, node: u32, atom: TagAtom, raw_name: &str) -> bool {
        let slot = self.slots[node as usize];
        if slot.atom != atom {
            return false;
        }
        if atom == TagAtom::Custom {
            self.custom_tags
                .get(&node)
                .is_some_and(|v| self.slab.eq_str(*v, &raw_name.to_ascii_lowercase()))
        } else {
            true
        }
    }
}

const fn is_table_foster_context(atom: TagAtom) -> bool {
    matches!(
        atom,
        TagAtom::Table | TagAtom::Thead | TagAtom::Tbody | TagAtom::Tfoot | TagAtom::Tr
    )
}

const fn is_valid_table_child(parent: TagAtom, child: TagAtom) -> bool {
    match parent {
        TagAtom::Table => matches!(
            child,
            TagAtom::Thead | TagAtom::Tbody | TagAtom::Tfoot | TagAtom::Tr
        ),
        TagAtom::Thead | TagAtom::Tbody | TagAtom::Tfoot => matches!(child, TagAtom::Tr),
        TagAtom::Tr => matches!(child, TagAtom::Td | TagAtom::Th),
        _ => true,
    }
}

fn apply_whatwg_implicit_closures(dom: &mut ArenaDom, stack: &mut Vec<u32>, incoming: TagAtom) {
    // 1. Auto-close `<head>` when `<body>` opens.
    if incoming == TagAtom::Body {
        if let Some(&top) = stack.last() {
            if dom.slots[top as usize].atom == TagAtom::Head {
                stack.pop();
            }
        }
    }

    // 2. Auto-close open `<p>` on block-level start tags (stopping at table/template scopes).
    if incoming.closes_open_p() {
        for idx in (1..stack.len()).rev() {
            let a = dom.slots[stack[idx] as usize].atom;
            if a == TagAtom::P {
                stack.truncate(idx);
                break;
            }
            if matches!(
                a,
                TagAtom::Table | TagAtom::Td | TagAtom::Th | TagAtom::Template
            ) {
                break;
            }
        }
    }

    // 3. Auto-close `<li>`, `<dt>`/`<dd>`, `<option>` siblings.
    match incoming {
        TagAtom::Li => {
            for idx in (1..stack.len()).rev() {
                let a = dom.slots[stack[idx] as usize].atom;
                if a == TagAtom::Li {
                    stack.truncate(idx);
                    break;
                }
                if matches!(a, TagAtom::Ul | TagAtom::Ol | TagAtom::Template) {
                    break;
                }
            }
        }
        TagAtom::Dt | TagAtom::Dd => {
            if let Some(&top) = stack.last() {
                if matches!(dom.slots[top as usize].atom, TagAtom::Dt | TagAtom::Dd) {
                    stack.pop();
                }
            }
        }
        TagAtom::OptionTag => {
            if let Some(&top) = stack.last() {
                if dom.slots[top as usize].atom == TagAtom::OptionTag {
                    stack.pop();
                }
            }
        }
        TagAtom::Thead | TagAtom::Tbody | TagAtom::Tfoot => {
            while let Some(&top) = stack.last() {
                if matches!(
                    dom.slots[top as usize].atom,
                    TagAtom::Td
                        | TagAtom::Th
                        | TagAtom::Tr
                        | TagAtom::Thead
                        | TagAtom::Tbody
                        | TagAtom::Tfoot
                ) {
                    stack.pop();
                } else {
                    break;
                }
            }
        }
        TagAtom::Tr => {
            while let Some(&top) = stack.last() {
                if matches!(
                    dom.slots[top as usize].atom,
                    TagAtom::Td | TagAtom::Th | TagAtom::Tr
                ) {
                    stack.pop();
                } else {
                    break;
                }
            }
            if let Some(&top) = stack.last() {
                if dom.slots[top as usize].atom == TagAtom::Table {
                    if let Some(tbody) = dom.alloc_element(TagAtom::Tbody, None) {
                        dom.append_child(top, tbody);
                        stack.push(tbody);
                    }
                }
            }
        }
        TagAtom::Td | TagAtom::Th => {
            while let Some(&top) = stack.last() {
                if matches!(dom.slots[top as usize].atom, TagAtom::Td | TagAtom::Th) {
                    stack.pop();
                } else {
                    break;
                }
            }
            if let Some(&top) = stack.last() {
                if dom.slots[top as usize].atom == TagAtom::Table {
                    if let Some(tbody) = dom.alloc_element(TagAtom::Tbody, None) {
                        dom.append_child(top, tbody);
                        stack.push(tbody);
                    }
                }
            }
            if let Some(&top) = stack.last() {
                if matches!(
                    dom.slots[top as usize].atom,
                    TagAtom::Thead | TagAtom::Tbody | TagAtom::Tfoot
                ) {
                    if let Some(tr) = dom.alloc_element(TagAtom::Tr, None) {
                        dom.append_child(top, tr);
                        stack.push(tr);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Finds a rawtext/RCDATA closing tag (`</script`, `</style`, `</title`, `</textarea`) ensuring
/// the byte immediately following the tag name is `>`, `/`, or ASCII whitespace per WHATWG §13.2.5.17.
fn find_rawtext_end_tag(haystack: &str, close_pat_lc: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = close_pat_lc.as_bytes();
    if nb.is_empty() || hb.len() <= nb.len() {
        return None;
    }
    let mut offset = 0usize;
    while offset + nb.len() < hb.len() {
        let rel = hb[offset..]
            .windows(nb.len())
            .position(|w| w.eq_ignore_ascii_case(nb))?;
        let candidate = offset + rel;
        let next_byte = hb[candidate + nb.len()];
        if next_byte == b'>' || next_byte == b'/' || next_byte.is_ascii_whitespace() {
            return Some(candidate);
        }
        offset = candidate + nb.len();
    }
    None
}

/// SWAR 8-byte word scanner advancing quickly to the next `<` delimiter (`#![forbid(unsafe_code)]`).
fn scan_next_lt_swar(bytes: &[u8], start: usize) -> usize {
    const LT_BROADCAST: u64 = 0x3C3C_3C3C_3C3C_3C3C;
    const LO_MAGIC: u64 = 0x0101_0101_0101_0101;
    const HI_MAGIC: u64 = 0x8080_8080_8080_8080;

    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let word = u64::from_le_bytes(chunk) ^ LT_BROADCAST;
        let has_zero = (word.wrapping_sub(LO_MAGIC)) & (!word) & HI_MAGIC;
        if has_zero != 0 {
            let offset = (has_zero.trailing_zeros() / 8) as usize;
            return i + offset;
        }
        i += 8;
    }
    while i < bytes.len() {
        if bytes[i] == b'<' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

struct ParsedOpenTag {
    end: usize,
    name: String,
    attrs: Vec<(String, String)>,
    self_closing: bool,
}

fn parse_open_tag(html: &str, lt_pos: usize) -> Option<ParsedOpenTag> {
    let bytes = html.as_bytes();
    let mut i = lt_pos + 1;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let name_start = i;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/'
    {
        i += 1;
    }
    let tag_name = html[name_start..i].to_string();
    let mut attrs = Vec::new();
    let mut self_closing = false;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        if bytes[i] == b'>' {
            return Some(ParsedOpenTag {
                end: i + 1,
                name: tag_name,
                attrs,
                self_closing,
            });
        }
        if bytes[i] == b'/' {
            self_closing = true;
            i += 1;
            continue;
        }
        let k_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let key = html[k_start..i].to_string();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut val = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let v_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                val = html[v_start..i].to_string();
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                val = html[v_start..i].to_string();
            }
        }
        if !key.is_empty() && attrs.len() < 256 {
            attrs.push((key, val));
        }
    }
    None
}

fn default_style_for_atom(atom: TagAtom) -> ComputedStyle {
    let mut st = ComputedStyle::default();
    match atom {
        TagAtom::H1 => {
            st.font_size_px = 32.0;
            st.line_height_px = 40.0;
            st.font_weight = 700;
        }
        TagAtom::H2 => {
            st.font_size_px = 24.0;
            st.line_height_px = 32.0;
            st.font_weight = 700;
        }
        TagAtom::H3 => {
            st.font_size_px = 20.0;
            st.line_height_px = 28.0;
            st.font_weight = 600;
        }
        TagAtom::Span | TagAtom::A | TagAtom::Label => st.display = DisplayMode::Inline,
        TagAtom::Button => {
            st.display = DisplayMode::InlineBlock;
            st.background = RgbaColor {
                r: 240,
                g: 240,
                b: 240,
                a: 255,
            };
            st.border_color = Some(RgbaColor {
                r: 120,
                g: 120,
                b: 120,
                a: 255,
            });
            st.border_width_px = 1.0;
            st.padding = Sides::uniform(6.0);
            st.padding_px = 6.0;
        }
        TagAtom::Input | TagAtom::Select | TagAtom::Textarea => {
            st.display = DisplayMode::InlineBlock;
            st.background = RgbaColor::WHITE;
            st.border_color = Some(RgbaColor {
                r: 140,
                g: 140,
                b: 140,
                a: 255,
            });
            st.border_width_px = 1.0;
            st.padding = Sides::uniform(6.0);
            st.padding_px = 6.0;
        }
        TagAtom::Tr => {
            st.display = DisplayMode::Flex;
            st.gap_px = 8.0;
            st.col_gap_px = 8.0;
        }
        _ => {}
    }
    st
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn yaml_quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// WHATWG Encoding Standard §5.2 `windows-1252` C1 extension table (`0x80..=0x9F`).
/// Per WHATWG, `iso-8859-1`, `latin1`, and `windows-1252` labels all map to this table.
const WINDOWS_1252_80_9F: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

/// Decodes raw HTML/CSS/JS wire bytes into UTF-8 with zero-copy `Cow::Borrowed` for valid UTF-8
/// and WHATWG `windows-1252` / `iso-8859-1` single-byte decoding when signaled by `Content-Type`,
/// `<meta charset>`, or legacy non-UTF-8 byte sequences.
#[must_use]
pub fn decode_html_bytes<'a>(raw: &'a [u8], content_type: &str) -> Cow<'a, str> {
    // 1. Byte-Order Mark (BOM) overrides HTTP and `<meta>` charset labels per WHATWG Encoding §4.2.
    if let Some(stripped) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return match std::str::from_utf8(stripped) {
            Ok(s) => Cow::Borrowed(s),
            Err(_) => Cow::Owned(String::from_utf8_lossy(stripped).into_owned()),
        };
    }
    if let Some(stripped) = raw.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = stripped
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        return Cow::Owned(String::from_utf16_lossy(&units));
    }
    if let Some(stripped) = raw.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = stripped
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .collect();
        return Cow::Owned(String::from_utf16_lossy(&units));
    }

    // 2. Check explicit HTTP `Content-Type` charset parameter, falling back to `<meta>` prescan.
    let declared = extract_charset_from_header(content_type)
        .or_else(|| sniff_meta_charset(&raw[..raw.len().min(1024)]));

    if let Some(ref label) = declared {
        if is_windows_1252_label(label) {
            if raw.iter().all(u8::is_ascii) {
                if let Ok(s) = std::str::from_utf8(raw) {
                    return Cow::Borrowed(s);
                }
            }
            return Cow::Owned(decode_windows_1252(raw));
        }
    }

    // 3. Zero-copy UTF-8 fast path; gracefully fall back to `windows-1252` on invalid legacy bytes.
    match std::str::from_utf8(raw) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => Cow::Owned(decode_windows_1252(raw)),
    }
}

fn is_windows_1252_label(label: &str) -> bool {
    matches!(
        label,
        "windows-1252"
            | "cp1252"
            | "x-cp1252"
            | "iso-8859-1"
            | "iso_8859-1"
            | "iso8859-1"
            | "iso88591"
            | "latin1"
            | "latin-1"
            | "l1"
            | "ascii"
            | "us-ascii"
    )
}

fn extract_charset_from_header(ct: &str) -> Option<String> {
    for part in ct.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("charset") {
                let clean = v
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .trim()
                    .to_ascii_lowercase();
                if !clean.is_empty() {
                    return Some(clean);
                }
            }
        }
    }
    None
}

fn sniff_meta_charset(prefix: &[u8]) -> Option<String> {
    let ascii_lc: String = prefix
        .iter()
        .map(|&b| {
            if b.is_ascii() {
                (b as char).to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();
    let mut search = ascii_lc.as_str();
    while let Some(meta_pos) = search.find("<meta") {
        let after = &search[meta_pos + 5..];
        let end = after.find('>').unwrap_or(after.len());
        let tag_body = &after[..end];
        if let Some(cs_pos) = tag_body.find("charset") {
            let rest = tag_body[cs_pos + 7..].trim_start();
            if let Some(after_eq) = rest.strip_prefix('=') {
                let after_eq = after_eq.trim_start();
                let val =
                    if let Some(q) = after_eq.chars().next().filter(|&c| c == '"' || c == '\'') {
                        let inner = &after_eq[1..];
                        inner.split(q).next().unwrap_or("")
                    } else {
                        after_eq
                            .split(|c: char| {
                                c.is_ascii_whitespace() || c == ';' || c == '"' || c == '\''
                            })
                            .next()
                            .unwrap_or("")
                    };
                let clean = val.trim();
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
        }
        search = &after[end..];
    }
    None
}

#[must_use]
pub fn decode_windows_1252(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len() + raw.len() / 8);
    for &b in raw {
        if b < 0x80 {
            out.push(b as char);
        } else if b < 0xA0 {
            out.push(WINDOWS_1252_80_9F[(b - 0x80) as usize]);
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// Serializes `(name, value)` form entries as `application/x-www-form-urlencoded` (WHATWG URL §5.2).
#[must_use]
pub fn encode_urlencoded_pairs(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        push_urlencoded_component(&mut out, k);
        out.push('=');
        push_urlencoded_component(&mut out, v);
    }
    out
}

fn push_urlencoded_component(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in s.as_bytes() {
        match b {
            b' ' => out.push('+'),
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0F) as usize] as char);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byteview_inlines_short_strings_and_slices_long_strings_with_prefix_check() {
        let mut slab = StringSlab::new();
        let short = slab.intern("submit-btn");
        assert!(short.is_inline());
        assert!(slab.eq_str(short, "submit-btn"));
        assert!(!slab.eq_str(short, "submit-btx"));

        let long = slab.intern("https://example.com/very/long/resource/path");
        assert!(!long.is_inline());
        assert!(slab.eq_str(long, "https://example.com/very/long/resource/path"));
        assert!(!slab.eq_str(long, "http://example.com/very/long/resource/path"));
    }

    #[test]
    fn parses_html_queries_selectors_and_distills_merkle_aria_snapshot() {
        let html = r#"<!doctype html><html><head><title>Portal</title>
        <style>.secret { display: none; } .row { display: flex; gap: 12px; }</style></head>
        <body><main><h1>Welcome &amp; Login</h1>
        <div class="row"><label for="u">Username</label><input id="u" type="text" />
        <button id="go" class="primary">Sign In</button></div>
        <p class="secret">Hidden Text</p></main></body></html>"#;

        let mut dom = ArenaDom::parse_html(html, 10_000);
        assert_eq!(dom.document_title(), "Portal");
        assert!(dom.query_selector("main .row > button.primary").is_some());

        dom.compute_layout(1280, 900);
        let (yaml1, hash1) = dom
            .build_aria_snapshot_yaml(None, None, false)
            .expect("snap");
        assert!(yaml1.contains("heading \"Welcome & Login\" [level=1]"));
        assert!(yaml1.contains("textbox \"Username\""));
        assert!(yaml1.contains("button \"Sign In\""));
        assert!(!yaml1.contains("Hidden Text"));

        let btn = dom.resolve_ref_or_selector("#go").expect("btn");
        dom.set_text_content(btn, "Signed In");
        let (yaml2, hash2) = dom
            .build_aria_snapshot_yaml(None, None, false)
            .expect("snap2");
        assert!(yaml2.contains("button \"Signed In\""));
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn handles_whatwg_table_foster_parenting_rawtext_combinators_and_taffy_grid() {
        let html = r#"<!doctype html><html><head><title>1 < 2 &amp; 3</title>
        <style>
          .grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 16px; width: 416px; }
          ul > li + li { color: #ff0000; }
          ul > li:nth-child(2n + 1) { font-weight: bold; }
        </style></head><body>
        <p>First para<div>Auto-closed para!</div>
        <ul><li id="a">One<li id="b">Two<li id="c">Three</ul>
        <div class="grid"><div id="c1">Col1</div><div id="c2">Col2</div></div>
        <table><tr><td>Cell</td></tr><span>Fostered!</span></table>
        <template><button id="ghost">Inert</button></template>
        <script>const s = "</scripture>"; if (1 < 2) { window.ok = 1; }</script>
        </body></html>"#;

        let mut dom = ArenaDom::parse_html(html, 10_000);
        assert_eq!(dom.document_title(), "1 < 2 & 3");
        // Template content must be inert in querySelector and scripts!
        assert!(dom.query_selector("#ghost").is_none());
        assert_eq!(dom.inline_scripts().len(), 1);
        assert!(dom.inline_scripts()[0].contains("</scripture>"));

        // Implicit <tbody> inside <table> + foster-parented <span> placed BEFORE <table>!
        assert!(dom.query_selector("table > tbody > tr > td").is_some());
        assert!(dom.query_selector("span + table").is_some());

        // Combinators `+`, `~`, `:nth-child(2n + 1)`
        assert_eq!(dom.query_selector_all("ul > li + li").len(), 2);
        assert_eq!(dom.query_selector_all("ul > li#a ~ li").len(), 2);
        assert_eq!(dom.query_selector_all("ul > li:nth-child(2n + 1)").len(), 2);

        // Taffy 2-column CSS Grid layout (416px - 16px gap = 400px -> 200px each!)
        dom.compute_layout(800, 600);
        let c1 = dom.query_selector("#c1").expect("c1");
        let c2 = dom.query_selector("#c2").expect("c2");
        assert!((dom.layout_boxes[&c1].width - 200.0).abs() <= 1.0);
        assert!((dom.layout_boxes[&c2].x - dom.layout_boxes[&c1].x - 216.0).abs() <= 1.0);
    }

    #[test]
    fn decodes_windows_1252_iso_8859_1_charsets_and_serializes_forms() {
        // 0x80 = '€', 0x93 = '“', 0x94 = '”', 0xE9 = 'é'
        let raw_cp1252 = b"<html><head><title>Caf\xE9 \x8025</title></head><body><p>\x93Smart\x94</p></body></html>";
        let decoded = decode_html_bytes(raw_cp1252, "text/html; charset=iso-8859-1");
        assert!(decoded.contains("Café €25"));
        assert!(decoded.contains("“Smart”"));

        let dom = ArenaDom::parse_html_bytes(raw_cp1252, "text/html; charset=windows-1252", 1024);
        assert_eq!(dom.document_title(), "Café €25");

        // `<meta charset="latin1">` sniffed when HTTP header omits charset
        let raw_meta = b"<!doctype html><html><head><meta charset=\"latin1\"></head><body>Cr\xE8me</body></html>";
        let dom_meta = ArenaDom::parse_html_bytes(raw_meta, "text/html", 1024);
        assert!(dom_meta.text_content(0).contains("Crème"));

        // Form control collection + application/x-www-form-urlencoded serialization
        let form_html = r#"<form id="f" action="/login" method="post">
            <input name="user" value="alice smith" />
            <input name="skip_disabled" value="no" disabled />
            <input type="checkbox" name="remember" value="yes" checked />
            <input type="checkbox" name="optin" value="1" />
            <select name="role"><option value="viewer">Viewer</option><option value="admin" selected>Admin</option></select>
            <textarea name="note">a+b=c</textarea>
            <button id="sub" type="submit" name="intent" value="go">Go</button>
        </form>"#;
        let fdom = ArenaDom::parse_html(form_html, 1024);
        let fid = fdom.query_selector("#f").expect("form");
        let sub = fdom.query_selector("#sub").expect("sub");
        assert_eq!(fdom.form_submit_target(sub), Some((fid, sub)));
        let pairs = fdom.collect_form_entries(fid, Some(sub));
        let encoded = encode_urlencoded_pairs(&pairs);
        assert_eq!(
            encoded,
            "user=alice+smith&remember=yes&role=admin&note=a%2Bb%3Dc&intent=go"
        );
    }
}
