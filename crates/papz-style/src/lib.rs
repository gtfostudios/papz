//! Scoped CSS parser, `@media` evaluator, specificity sorter, custom-property (`var(--x)`)
//! resolver, and `ComputedStyle` cascade engine for `papz-builtin`.
//!
//! Focuses strictly on properties that determine ARIA visibility, Block/Flexbox/Grid box
//! geometry, horizontal overflow (`browser_audit_layout`), and WCAG 2.1 contrast.

#![forbid(unsafe_code)]

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DisplayMode {
    #[default]
    Block,
    Inline,
    InlineBlock,
    Flex,
    Grid,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PositionMode {
    #[default]
    Static,
    Relative,
    Absolute,
    Fixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlexDirection {
    #[default]
    Row,
    Column,
    RowReverse,
    ColumnReverse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AlignMode {
    #[default]
    Stretch,
    Start,
    Center,
    End,
    SpaceBetween,
    SpaceAround,
    SpaceEvenly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ObjectFit {
    #[default]
    Fill,
    Contain,
    Cover,
    None,
    ScaleDown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImageRendering {
    #[default]
    Auto,
    Pixelated,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GridTrack {
    Px(f32),
    Fr(f32),
    MinMax(f32, f32),
    Auto,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Sides {
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
    pub left: f32,
}

impl Sides {
    #[must_use]
    pub const fn uniform(v: f32) -> Self {
        Self {
            top: v,
            right: v,
            bottom: v,
            left: v,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct OptionalSides {
    pub top: Option<f32>,
    pub right: Option<f32>,
    pub bottom: Option<f32>,
    pub left: Option<f32>,
}

/// W3C Selectors Level 4 specificity tuple `(id_count, class_attr_pseudo_count, type_count)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Specificity(pub u16, pub u16, pub u16);

impl Specificity {
    #[must_use]
    pub fn compute(selector: &str) -> Self {
        let mut ids = 0u16;
        let mut classes = 0u16;
        let mut tags = 0u16;

        for raw_tok in selector.replace(['>', '+', '~'], " ").split_whitespace() {
            let mut s = raw_tok;
            while let Some(not_idx) = s.find(":not(") {
                let after = &s[not_idx + 5..];
                if let Some(end) = after.find(')') {
                    let inner = Self::compute(&after[..end]);
                    ids = ids.saturating_add(inner.0);
                    classes = classes.saturating_add(inner.1);
                    tags = tags.saturating_add(inner.2);
                    s = &s[..not_idx];
                } else {
                    break;
                }
            }
            let attr_count = u16::try_from(s.matches('[').count()).unwrap_or(0);
            classes = classes.saturating_add(attr_count);

            // Strip `[...]` blocks before counting `#`, `.`, `:`
            let mut stripped = String::with_capacity(s.len());
            let mut depth = 0usize;
            for ch in s.chars() {
                if ch == '[' {
                    depth += 1;
                } else if ch == ']' {
                    depth = depth.saturating_sub(1);
                } else if depth == 0 {
                    stripped.push(ch);
                }
            }

            ids = ids.saturating_add(u16::try_from(stripped.matches('#').count()).unwrap_or(0));
            classes =
                classes.saturating_add(u16::try_from(stripped.matches('.').count()).unwrap_or(0));
            // Pseudo-classes (`:hover`, `:nth-child(...)`) count in column B; `::before` in C.
            let double_colons = u16::try_from(stripped.matches("::").count()).unwrap_or(0);
            let single_colons = u16::try_from(stripped.matches(':').count())
                .unwrap_or(0)
                .saturating_sub(double_colons * 2);
            classes = classes.saturating_add(single_colons);
            tags = tags.saturating_add(double_colons);

            let lead = stripped.split(['#', '.', ':']).next().unwrap_or("").trim();
            if !lead.is_empty() && lead != "*" {
                tags = tags.saturating_add(1);
            }
        }
        Self(ids, classes, tags)
    }
}

/// Active viewport and user-preference environment for `@media` query filtering.
#[derive(Debug, Clone, Copy)]
pub struct MediaContext {
    pub viewport_w: f32,
    pub viewport_h: f32,
    pub dark_mode: bool,
    pub reduced_motion: bool,
    pub is_print: bool,
}

impl Default for MediaContext {
    fn default() -> Self {
        Self {
            viewport_w: 1280.0,
            viewport_h: 900.0,
            dark_mode: false,
            reduced_motion: false,
            is_print: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbaColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl RgbaColor {
    pub const BLACK: Self = Self {
        r: 17,
        g: 17,
        b: 17,
        a: 255,
    };
    pub const WHITE: Self = Self {
        r: 255,
        g: 255,
        b: 255,
        a: 255,
    };
    pub const TRANSPARENT: Self = Self {
        r: 0,
        g: 0,
        b: 0,
        a: 0,
    };
}

#[derive(Debug, Clone)]
pub struct ComputedStyle {
    pub display: DisplayMode,
    pub position: PositionMode,
    pub flex_direction: FlexDirection,
    pub flex_wrap: bool,
    pub flex_grow: f32,
    pub flex_shrink: f32,
    pub flex_basis_px: Option<f32>,
    pub flex_basis_pct: Option<f32>,
    pub justify_content: AlignMode,
    pub align_items: AlignMode,
    pub grid_cols: Vec<GridTrack>,
    pub hidden_visibility: bool,
    pub opacity_zero: bool,
    pub opacity_val: f32,
    pub font_size_zero: bool,
    pub zero_area_clip: bool,
    pub offscreen_text_indent: bool,
    pub transform_hidden: bool,
    pub z_index: i32,
    pub color_set: bool,
    pub color_inherit: bool,
    pub overflow_x_hidden: bool,
    pub overflow_y_hidden: bool,
    pub width_px: Option<f32>,
    pub width_pct: Option<f32>,
    pub height_px: Option<f32>,
    pub height_pct: Option<f32>,
    pub min_width_px: Option<f32>,
    pub min_width_pct: Option<f32>,
    pub min_height_px: Option<f32>,
    pub min_height_pct: Option<f32>,
    pub max_width_px: Option<f32>,
    pub max_width_pct: Option<f32>,
    pub max_height_px: Option<f32>,
    pub max_height_pct: Option<f32>,
    pub padding: Sides,
    pub margin: Sides,
    pub inset: OptionalSides,
    pub padding_px: f32,
    pub margin_px: f32,
    pub gap_px: f32,
    pub row_gap_px: f32,
    pub col_gap_px: f32,
    pub font_size_px: f32,
    pub line_height_px: f32,
    pub font_weight: u16,
    pub monospace: bool,
    pub color: RgbaColor,
    pub background: RgbaColor,
    pub border_color: Option<RgbaColor>,
    pub border_width_px: f32,
    pub border_sides: Sides,
    pub object_fit: ObjectFit,
    pub image_rendering: ImageRendering,
}

impl Default for ComputedStyle {
    fn default() -> Self {
        Self {
            display: DisplayMode::Block,
            position: PositionMode::Static,
            flex_direction: FlexDirection::Row,
            flex_wrap: false,
            flex_grow: 0.0,
            flex_shrink: 1.0,
            flex_basis_px: None,
            flex_basis_pct: None,
            justify_content: AlignMode::Stretch,
            align_items: AlignMode::Stretch,
            grid_cols: Vec::new(),
            hidden_visibility: false,
            opacity_zero: false,
            opacity_val: 1.0,
            font_size_zero: false,
            zero_area_clip: false,
            offscreen_text_indent: false,
            transform_hidden: false,
            z_index: 0,
            color_set: false,
            color_inherit: false,
            overflow_x_hidden: false,
            overflow_y_hidden: false,
            width_px: None,
            width_pct: None,
            height_px: None,
            height_pct: None,
            min_width_px: None,
            min_width_pct: None,
            min_height_px: None,
            min_height_pct: None,
            max_width_px: None,
            max_width_pct: None,
            max_height_px: None,
            max_height_pct: None,
            padding: Sides::default(),
            margin: Sides::default(),
            inset: OptionalSides::default(),
            padding_px: 0.0,
            margin_px: 0.0,
            gap_px: 0.0,
            row_gap_px: 0.0,
            col_gap_px: 0.0,
            font_size_px: 16.0,
            line_height_px: 21.0,
            font_weight: 400,
            monospace: false,
            color: RgbaColor::BLACK,
            background: RgbaColor::TRANSPARENT,
            border_color: None,
            border_width_px: 0.0,
            border_sides: Sides::default(),
            object_fit: ObjectFit::Fill,
            image_rendering: ImageRendering::Auto,
        }
    }
}

impl ComputedStyle {
    #[must_use]
    pub const fn is_rendered(&self) -> bool {
        !matches!(self.display, DisplayMode::None) && !self.hidden_visibility
    }

    /// Applies semicolon-delimited CSS declarations onto `self` without custom-property table.
    pub fn apply_declarations(&mut self, css_decls: &str, viewport_w: f32, viewport_h: f32) {
        let mut empty_vars = HashMap::new();
        self.apply_declarations_with_vars(
            css_decls,
            viewport_w,
            viewport_h,
            &mut empty_vars,
            false,
        );
    }

    /// Applies CSS declarations with custom-property (`--x` / `var(--x, fallback)`) resolution.
    /// When `only_important` is `true`, applies only `!important` declarations; when `false`,
    /// applies all declarations (or non-important ones during a two-pass cascade).
    pub fn apply_declarations_with_vars(
        &mut self,
        css_decls: &str,
        viewport_w: f32,
        viewport_h: f32,
        custom_props: &mut HashMap<String, String>,
        important_filter: bool,
    ) {
        for raw_decl in css_decls.split(';') {
            let Some((prop_raw, val_raw)) = raw_decl.split_once(':') else {
                continue;
            };
            let prop_trimmed = prop_raw.trim();
            let val_trimmed = val_raw.trim();
            let is_important = val_trimmed.len() >= 10
                && val_trimmed.as_bytes()[val_trimmed.len() - 10..]
                    .eq_ignore_ascii_case(b"!important");
            if important_filter && !is_important {
                continue;
            }
            let clean_val = if is_important {
                val_trimmed[..val_trimmed.len() - 10].trim()
            } else {
                val_trimmed
            };

            if prop_trimmed.starts_with("--") {
                if custom_props.len() < 1024 {
                    custom_props.insert(prop_trimmed.to_string(), clean_val.to_string());
                }
                continue;
            }

            let Some(prop_atom) = CssPropAtom::from_name(prop_trimmed) else {
                continue;
            };
            let resolved = resolve_css_vars(clean_val, custom_props, 0);
            let r_trim = resolved.trim();
            if r_trim.bytes().all(|b| !b.is_ascii_uppercase()) {
                self.apply_single_property(prop_atom, r_trim, viewport_w, viewport_h);
            } else if r_trim.len() <= 64 {
                let mut stack_lc = [0u8; 64];
                for (dst, src) in stack_lc[..r_trim.len()].iter_mut().zip(r_trim.bytes()) {
                    *dst = src.to_ascii_lowercase();
                }
                if let Ok(val_lc) = std::str::from_utf8(&stack_lc[..r_trim.len()]) {
                    self.apply_single_property(prop_atom, val_lc, viewport_w, viewport_h);
                }
            } else {
                let val_lc = r_trim.to_ascii_lowercase();
                self.apply_single_property(prop_atom, &val_lc, viewport_w, viewport_h);
            }
        }
    }

    fn apply_single_property(&mut self, prop: CssPropAtom, val: &str, vw: f32, vh: f32) {
        let fs = self.font_size_px;
        match prop {
            CssPropAtom::Display => {
                self.display = match val {
                    "none" => DisplayMode::None,
                    "flex" | "inline-flex" => DisplayMode::Flex,
                    "grid" | "inline-grid" => DisplayMode::Grid,
                    "inline-block" => DisplayMode::InlineBlock,
                    "inline" => DisplayMode::Inline,
                    _ => DisplayMode::Block,
                };
            }
            CssPropAtom::Position => {
                self.position = match val {
                    "relative" => PositionMode::Relative,
                    "absolute" => PositionMode::Absolute,
                    "fixed" => PositionMode::Fixed,
                    _ => PositionMode::Static,
                };
            }
            CssPropAtom::FlexDirection => {
                self.flex_direction = match val {
                    "column" => FlexDirection::Column,
                    "row-reverse" => FlexDirection::RowReverse,
                    "column-reverse" => FlexDirection::ColumnReverse,
                    _ => FlexDirection::Row,
                };
            }
            CssPropAtom::FlexWrap => {
                self.flex_wrap = val.starts_with("wrap");
            }
            CssPropAtom::FlexGrow => {
                if let Ok(g) = val.parse::<f32>() {
                    self.flex_grow = g.max(0.0);
                }
            }
            CssPropAtom::FlexShrink => {
                if let Ok(s) = val.parse::<f32>() {
                    self.flex_shrink = s.max(0.0);
                }
            }
            CssPropAtom::FlexBasis => {
                if let Some(pct) = parse_css_percent(val) {
                    self.flex_basis_pct = Some(pct);
                    self.flex_basis_px = None;
                } else if val == "auto" {
                    self.flex_basis_pct = None;
                    self.flex_basis_px = None;
                } else {
                    self.flex_basis_pct = None;
                    self.flex_basis_px = parse_css_length(val, vw, vh, fs);
                }
            }
            CssPropAtom::Flex => {
                if val == "none" {
                    self.flex_grow = 0.0;
                    self.flex_shrink = 0.0;
                    self.flex_basis_px = None;
                    self.flex_basis_pct = None;
                } else {
                    let parts: Vec<&str> = val.split_whitespace().collect();
                    if let Some(g) = parts.first().and_then(|p| p.parse::<f32>().ok()) {
                        self.flex_grow = g.max(0.0);
                        if parts.len() == 1 {
                            self.flex_shrink = 1.0;
                            self.flex_basis_px = Some(0.0);
                            self.flex_basis_pct = None;
                        }
                    }
                    if let Some(s) = parts.get(1).and_then(|p| p.parse::<f32>().ok()) {
                        self.flex_shrink = s.max(0.0);
                    }
                    if let Some(&b_tok) = parts.get(2) {
                        if let Some(pct) = parse_css_percent(b_tok) {
                            self.flex_basis_pct = Some(pct);
                            self.flex_basis_px = None;
                        } else if b_tok == "auto" {
                            self.flex_basis_pct = None;
                            self.flex_basis_px = None;
                        } else if let Some(b) = parse_css_length(b_tok, vw, vh, fs) {
                            self.flex_basis_pct = None;
                            self.flex_basis_px = Some(b);
                        }
                    }
                }
            }
            CssPropAtom::JustifyContent => {
                self.justify_content = parse_align_mode(val);
            }
            CssPropAtom::AlignItems => {
                self.align_items = parse_align_mode(val);
            }
            CssPropAtom::GridTemplateColumns => {
                self.grid_cols = parse_grid_tracks(val, vw, vh, fs);
            }
            CssPropAtom::Visibility => {
                self.hidden_visibility = matches!(val, "hidden" | "collapse");
            }
            CssPropAtom::Opacity => {
                if let Ok(o) = val.parse::<f32>() {
                    let clamped = o.clamp(0.0, 1.0);
                    self.opacity_val = clamped;
                    self.opacity_zero = clamped <= 0.05;
                }
            }
            CssPropAtom::Overflow => {
                let clips = matches!(val, "hidden" | "clip" | "scroll" | "auto");
                self.overflow_x_hidden = clips;
                self.overflow_y_hidden = clips;
            }
            CssPropAtom::OverflowX => {
                self.overflow_x_hidden = matches!(val, "hidden" | "clip" | "scroll" | "auto");
            }
            CssPropAtom::OverflowY => {
                self.overflow_y_hidden = matches!(val, "hidden" | "clip" | "scroll" | "auto");
            }
            CssPropAtom::Clip => {
                let compact: String = val.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                self.zero_area_clip = compact.contains("rect(0,0,0,0)")
                    || compact.contains("rect(0px,0px,0px,0px)")
                    || compact.contains("rect(0,1px,1px,0)")
                    || compact.contains("rect(0px,1px,1px,0px)")
                    || compact.starts_with("inset(50%")
                    || compact.starts_with("inset(49")
                    || compact.starts_with("inset(100%")
                    || compact == "polygon(00)"
                    || compact.starts_with("polygon(00,1px0,01px)")
                    || compact.starts_with("circle(0")
                    || compact.starts_with("ellipse(0");
            }
            CssPropAtom::TextIndent => {
                if let Some(px) = parse_css_length(val, vw, vh, fs) {
                    self.offscreen_text_indent = px.abs() >= 300.0;
                }
            }
            CssPropAtom::Transform => {
                self.transform_hidden = is_hiding_transform(val);
            }
            CssPropAtom::ZIndex => {
                if let Ok(z) = val.parse::<i32>() {
                    self.z_index = z;
                }
            }
            CssPropAtom::Width => {
                if let Some(pct) = parse_css_percent(val) {
                    self.width_pct = Some(pct);
                    self.width_px = None;
                } else {
                    self.width_pct = None;
                    self.width_px = parse_css_length(val, vw, vh, fs);
                }
            }
            CssPropAtom::MinWidth => {
                if let Some(pct) = parse_css_percent(val) {
                    self.min_width_pct = Some(pct);
                    self.min_width_px = None;
                } else {
                    self.min_width_pct = None;
                    self.min_width_px = parse_css_length(val, vw, vh, fs);
                }
            }
            CssPropAtom::MaxWidth => {
                if let Some(pct) = parse_css_percent(val) {
                    self.max_width_pct = Some(pct);
                    self.max_width_px = None;
                } else {
                    self.max_width_pct = None;
                    self.max_width_px = parse_css_length(val, vw, vh, fs);
                }
            }
            CssPropAtom::Height => {
                if let Some(pct) = parse_css_percent(val) {
                    self.height_pct = Some(pct);
                    self.height_px = None;
                } else {
                    self.height_pct = None;
                    self.height_px = parse_css_length(val, vw, vh, fs);
                }
            }
            CssPropAtom::MinHeight => {
                if let Some(pct) = parse_css_percent(val) {
                    self.min_height_pct = Some(pct);
                    self.min_height_px = None;
                } else {
                    self.min_height_pct = None;
                    self.min_height_px = parse_css_length(val, vw, vh, fs);
                }
            }
            CssPropAtom::MaxHeight => {
                if let Some(pct) = parse_css_percent(val) {
                    self.max_height_pct = Some(pct);
                    self.max_height_px = None;
                } else {
                    self.max_height_pct = None;
                    self.max_height_px = parse_css_length(val, vw, vh, fs);
                }
            }
            CssPropAtom::Padding => {
                if let Some(sides) = parse_box_sides(val, vw, vh, fs) {
                    self.padding = sides;
                    self.padding_px = sides.top;
                }
            }
            CssPropAtom::PaddingTop => {
                if let Some(px) = parse_css_length(val, vw, vh, fs) {
                    self.padding.top = px;
                }
            }
            CssPropAtom::PaddingRight => {
                if let Some(px) = parse_css_length(val, vw, vh, fs) {
                    self.padding.right = px;
                }
            }
            CssPropAtom::PaddingBottom => {
                if let Some(px) = parse_css_length(val, vw, vh, fs) {
                    self.padding.bottom = px;
                }
            }
            CssPropAtom::PaddingLeft => {
                if let Some(px) = parse_css_length(val, vw, vh, fs) {
                    self.padding.left = px;
                }
            }
            CssPropAtom::Margin => {
                if let Some(sides) = parse_box_sides(val, vw, vh, fs) {
                    self.margin = sides;
                    self.margin_px = sides.top;
                }
            }
            CssPropAtom::MarginTop => {
                if let Some(px) = parse_css_length(val, vw, vh, fs) {
                    self.margin.top = px;
                }
            }
            CssPropAtom::MarginRight => {
                if let Some(px) = parse_css_length(val, vw, vh, fs) {
                    self.margin.right = px;
                }
            }
            CssPropAtom::MarginBottom => {
                if let Some(px) = parse_css_length(val, vw, vh, fs) {
                    self.margin.bottom = px;
                }
            }
            CssPropAtom::MarginLeft => {
                if let Some(px) = parse_css_length(val, vw, vh, fs) {
                    self.margin.left = px;
                }
            }
            CssPropAtom::Top => self.inset.top = parse_css_length(val, vw, vh, fs),
            CssPropAtom::Right => self.inset.right = parse_css_length(val, vw, vh, fs),
            CssPropAtom::Bottom => self.inset.bottom = parse_css_length(val, vw, vh, fs),
            CssPropAtom::Left => self.inset.left = parse_css_length(val, vw, vh, fs),
            CssPropAtom::Inset => {
                if let Some(s) = parse_box_sides(val, vw, vh, fs) {
                    self.inset = OptionalSides {
                        top: Some(s.top),
                        right: Some(s.right),
                        bottom: Some(s.bottom),
                        left: Some(s.left),
                    };
                }
            }
            CssPropAtom::Font => {
                if val.contains("mono") {
                    self.monospace = true;
                }
                for tok in val.split_whitespace() {
                    if tok == "bold" || tok == "700" || tok == "600" {
                        self.font_weight = 700;
                    } else if let Some((sz_s, _lh_s)) = tok.split_once('/') {
                        if let Some(px) = parse_css_length(sz_s, vw, vh, 16.0) {
                            self.font_size_zero = px <= 0.5;
                            self.font_size_px = px.clamp(8.0, 128.0);
                        }
                    } else if let Some(px) = parse_css_length(tok, vw, vh, 16.0) {
                        self.font_size_zero = px <= 0.5;
                        self.font_size_px = px.clamp(8.0, 128.0);
                    }
                }
            }
            CssPropAtom::Gap => {
                let parts: Vec<f32> = val
                    .split_whitespace()
                    .filter_map(|t| parse_css_length(t, vw, vh, fs))
                    .collect();
                if let Some(&r) = parts.first() {
                    let c = parts.get(1).copied().unwrap_or(r);
                    self.row_gap_px = r;
                    self.col_gap_px = c;
                    self.gap_px = c;
                }
            }
            CssPropAtom::RowGap => {
                if let Some(px) = parse_css_length(val, vw, vh, fs) {
                    self.row_gap_px = px;
                }
            }
            CssPropAtom::ColumnGap => {
                if let Some(px) = parse_css_length(val, vw, vh, fs) {
                    self.col_gap_px = px;
                    self.gap_px = px;
                }
            }
            CssPropAtom::FontSize => {
                if let Some(px) = parse_css_length(val, vw, vh, 16.0) {
                    self.font_size_zero = px <= 1.0;
                    self.font_size_px = px.clamp(8.0, 128.0);
                    self.line_height_px = (self.font_size_px * 1.32).round();
                }
            }
            CssPropAtom::LineHeight => {
                if let Ok(mult) = val.parse::<f32>() {
                    self.line_height_px = (self.font_size_px * mult.clamp(0.8, 4.0)).max(8.0);
                } else if let Some(px) = parse_css_length(val, vw, vh, self.font_size_px) {
                    self.line_height_px = px.max(8.0);
                }
            }
            CssPropAtom::FontWeight => {
                self.font_weight = match val {
                    "bold" | "bolder" => 700,
                    "normal" | "lighter" => 400,
                    _ => val.parse::<u16>().unwrap_or(400).clamp(100, 900),
                };
            }
            CssPropAtom::FontFamily => {
                self.monospace = val.contains("mono")
                    || val.contains("consolas")
                    || val.contains("courier")
                    || val.contains("menlo");
            }
            CssPropAtom::Color => {
                if val == "inherit" {
                    self.color_inherit = true;
                } else if let Some(c) = parse_css_color(val) {
                    self.color = c;
                    self.color_set = true;
                    self.color_inherit = false;
                }
            }
            CssPropAtom::Background => {
                if let Some(c) = parse_css_color(val) {
                    self.background = c;
                } else {
                    for tok in val.split_whitespace() {
                        if let Some(c) = parse_css_color(tok) {
                            self.background = c;
                            break;
                        }
                    }
                }
            }
            CssPropAtom::Border => {
                if val == "none" || val == "0" || val == "0px" {
                    self.border_width_px = 0.0;
                    self.border_sides = Sides::default();
                    self.border_color = None;
                } else {
                    let mut parsed_w = None;
                    for tok in val.split_whitespace() {
                        if let Some(px) = parse_css_length(tok, vw, vh, fs) {
                            parsed_w = Some(px);
                        } else if let Some(c) = parse_css_color(tok) {
                            self.border_color = (c.a > 0).then_some(c);
                        }
                    }
                    if let Some(w) = parsed_w {
                        self.border_width_px = w;
                        self.border_sides = Sides::uniform(w);
                        if w <= 0.0 {
                            self.border_color = None;
                        }
                    }
                }
            }
            CssPropAtom::BorderColor => {
                if let Some(c) = parse_css_color(val) {
                    self.border_color = (c.a > 0).then_some(c);
                }
            }
            CssPropAtom::BorderTop
            | CssPropAtom::BorderRight
            | CssPropAtom::BorderBottom
            | CssPropAtom::BorderLeft => {
                let side_w = if val == "none" || val == "0" || val == "0px" {
                    0.0
                } else {
                    let mut w = 0.0f32;
                    for tok in val.split_whitespace() {
                        if let Some(px) = parse_css_length(tok, vw, vh, fs) {
                            w = px;
                        } else if let Some(c) = parse_css_color(tok) {
                            if c.a > 0 {
                                self.border_color = Some(c);
                            }
                        }
                    }
                    w
                };
                match prop {
                    CssPropAtom::BorderTop => self.border_sides.top = side_w,
                    CssPropAtom::BorderRight => self.border_sides.right = side_w,
                    CssPropAtom::BorderBottom => self.border_sides.bottom = side_w,
                    CssPropAtom::BorderLeft => self.border_sides.left = side_w,
                    _ => {}
                }
                self.border_width_px = self
                    .border_sides
                    .top
                    .max(self.border_sides.right)
                    .max(self.border_sides.bottom)
                    .max(self.border_sides.left);
                if self.border_width_px <= 0.0 {
                    self.border_color = None;
                }
            }
            CssPropAtom::ObjectFit => {
                self.object_fit = match val {
                    "contain" => ObjectFit::Contain,
                    "cover" => ObjectFit::Cover,
                    "none" => ObjectFit::None,
                    "scale-down" => ObjectFit::ScaleDown,
                    _ => ObjectFit::Fill,
                };
            }
            CssPropAtom::ImageRendering => {
                self.image_rendering = match val {
                    "pixelated" | "crisp-edges" | "-webkit-optimize-contrast" => {
                        ImageRendering::Pixelated
                    }
                    _ => ImageRendering::Auto,
                };
            }
        }
    }
}

/// Zero-allocation CSS property atom resolved via length-bucketed ASCII case-insensitive match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CssPropAtom {
    Display,
    Position,
    FlexDirection,
    FlexWrap,
    FlexGrow,
    FlexShrink,
    FlexBasis,
    Flex,
    JustifyContent,
    AlignItems,
    GridTemplateColumns,
    Visibility,
    Opacity,
    Overflow,
    OverflowX,
    OverflowY,
    Clip,
    TextIndent,
    Transform,
    ZIndex,
    Width,
    MinWidth,
    MaxWidth,
    Height,
    MinHeight,
    MaxHeight,
    Padding,
    PaddingTop,
    PaddingRight,
    PaddingBottom,
    PaddingLeft,
    Margin,
    MarginTop,
    MarginRight,
    MarginBottom,
    MarginLeft,
    Top,
    Right,
    Bottom,
    Left,
    Inset,
    Font,
    Gap,
    RowGap,
    ColumnGap,
    FontSize,
    LineHeight,
    FontWeight,
    FontFamily,
    Color,
    Background,
    Border,
    BorderColor,
    BorderTop,
    BorderRight,
    BorderBottom,
    BorderLeft,
    ObjectFit,
    ImageRendering,
}

impl CssPropAtom {
    #[must_use]
    pub fn from_name(p: &str) -> Option<Self> {
        match p.len() {
            3 => {
                if p.eq_ignore_ascii_case("top") {
                    Some(Self::Top)
                } else if p.eq_ignore_ascii_case("gap") {
                    Some(Self::Gap)
                } else {
                    None
                }
            }
            4 => {
                if p.eq_ignore_ascii_case("flex") {
                    Some(Self::Flex)
                } else if p.eq_ignore_ascii_case("left") {
                    Some(Self::Left)
                } else if p.eq_ignore_ascii_case("font") {
                    Some(Self::Font)
                } else if p.eq_ignore_ascii_case("clip") {
                    Some(Self::Clip)
                } else {
                    None
                }
            }
            5 => {
                if p.eq_ignore_ascii_case("width") {
                    Some(Self::Width)
                } else if p.eq_ignore_ascii_case("color") {
                    Some(Self::Color)
                } else if p.eq_ignore_ascii_case("right") {
                    Some(Self::Right)
                } else if p.eq_ignore_ascii_case("inset") {
                    Some(Self::Inset)
                } else {
                    None
                }
            }
            6 => {
                if p.eq_ignore_ascii_case("height") {
                    Some(Self::Height)
                } else if p.eq_ignore_ascii_case("margin") {
                    Some(Self::Margin)
                } else if p.eq_ignore_ascii_case("border") {
                    Some(Self::Border)
                } else if p.eq_ignore_ascii_case("bottom") {
                    Some(Self::Bottom)
                } else if p.eq_ignore_ascii_case("z-index") {
                    Some(Self::ZIndex)
                } else {
                    None
                }
            }
            7 => {
                if p.eq_ignore_ascii_case("display") {
                    Some(Self::Display)
                } else if p.eq_ignore_ascii_case("padding") {
                    Some(Self::Padding)
                } else if p.eq_ignore_ascii_case("opacity") {
                    Some(Self::Opacity)
                } else if p.eq_ignore_ascii_case("row-gap") {
                    Some(Self::RowGap)
                } else if p.eq_ignore_ascii_case("z-index") {
                    Some(Self::ZIndex)
                } else {
                    None
                }
            }
            8 => {
                if p.eq_ignore_ascii_case("position") {
                    Some(Self::Position)
                } else if p.eq_ignore_ascii_case("overflow") {
                    Some(Self::Overflow)
                } else {
                    None
                }
            }
            9 => {
                if p.eq_ignore_ascii_case("font-size") {
                    Some(Self::FontSize)
                } else if p.eq_ignore_ascii_case("flex-wrap") {
                    Some(Self::FlexWrap)
                } else if p.eq_ignore_ascii_case("flex-grow") {
                    Some(Self::FlexGrow)
                } else if p.eq_ignore_ascii_case("min-width") {
                    Some(Self::MinWidth)
                } else if p.eq_ignore_ascii_case("max-width") {
                    Some(Self::MaxWidth)
                } else if p.eq_ignore_ascii_case("clip-path") {
                    Some(Self::Clip)
                } else if p.eq_ignore_ascii_case("transform") {
                    Some(Self::Transform)
                } else {
                    None
                }
            }
            10 => {
                if p.eq_ignore_ascii_case("background") {
                    Some(Self::Background)
                } else if p.eq_ignore_ascii_case("visibility") {
                    Some(Self::Visibility)
                } else if p.eq_ignore_ascii_case("margin-top") {
                    Some(Self::MarginTop)
                } else if p.eq_ignore_ascii_case("min-height") {
                    Some(Self::MinHeight)
                } else if p.eq_ignore_ascii_case("max-height") {
                    Some(Self::MaxHeight)
                } else if p.eq_ignore_ascii_case("flex-basis") {
                    Some(Self::FlexBasis)
                } else if p.eq_ignore_ascii_case("overflow-x") {
                    Some(Self::OverflowX)
                } else if p.eq_ignore_ascii_case("overflow-y") {
                    Some(Self::OverflowY)
                } else if p.eq_ignore_ascii_case("column-gap") {
                    Some(Self::ColumnGap)
                } else if p.eq_ignore_ascii_case("object-fit") {
                    Some(Self::ObjectFit)
                } else if p.eq_ignore_ascii_case("border-top") {
                    Some(Self::BorderTop)
                } else {
                    None
                }
            }
            11 => {
                if p.eq_ignore_ascii_case("font-weight") {
                    Some(Self::FontWeight)
                } else if p.eq_ignore_ascii_case("font-family") {
                    Some(Self::FontFamily)
                } else if p.eq_ignore_ascii_case("line-height") {
                    Some(Self::LineHeight)
                } else if p.eq_ignore_ascii_case("align-items") {
                    Some(Self::AlignItems)
                } else if p.eq_ignore_ascii_case("padding-top") {
                    Some(Self::PaddingTop)
                } else if p.eq_ignore_ascii_case("margin-left") {
                    Some(Self::MarginLeft)
                } else if p.eq_ignore_ascii_case("flex-shrink") {
                    Some(Self::FlexShrink)
                } else if p.eq_ignore_ascii_case("text-indent") {
                    Some(Self::TextIndent)
                } else if p.eq_ignore_ascii_case("border-left") {
                    Some(Self::BorderLeft)
                } else {
                    None
                }
            }
            12 => {
                if p.eq_ignore_ascii_case("padding-left") {
                    Some(Self::PaddingLeft)
                } else if p.eq_ignore_ascii_case("margin-right") {
                    Some(Self::MarginRight)
                } else if p.eq_ignore_ascii_case("border-color") {
                    Some(Self::BorderColor)
                } else if p.eq_ignore_ascii_case("border-right") {
                    Some(Self::BorderRight)
                } else {
                    None
                }
            }
            13 => {
                if p.eq_ignore_ascii_case("padding-right") {
                    Some(Self::PaddingRight)
                } else if p.eq_ignore_ascii_case("margin-bottom") {
                    Some(Self::MarginBottom)
                } else if p.eq_ignore_ascii_case("border-bottom") {
                    Some(Self::BorderBottom)
                } else {
                    None
                }
            }
            14 => {
                if p.eq_ignore_ascii_case("flex-direction") {
                    Some(Self::FlexDirection)
                } else if p.eq_ignore_ascii_case("padding-bottom") {
                    Some(Self::PaddingBottom)
                } else {
                    None
                }
            }
            15 => {
                if p.eq_ignore_ascii_case("justify-content") {
                    Some(Self::JustifyContent)
                } else if p.eq_ignore_ascii_case("image-rendering") {
                    Some(Self::ImageRendering)
                } else {
                    None
                }
            }
            16 => {
                if p.eq_ignore_ascii_case("background-color") {
                    Some(Self::Background)
                } else if p.eq_ignore_ascii_case("border-top-color") {
                    Some(Self::BorderColor)
                } else {
                    None
                }
            }
            17 => p
                .eq_ignore_ascii_case("border-left-color")
                .then_some(Self::BorderColor),
            18 => p
                .eq_ignore_ascii_case("border-right-color")
                .then_some(Self::BorderColor),
            19 => p
                .eq_ignore_ascii_case("border-bottom-color")
                .then_some(Self::BorderColor),
            21 => p
                .eq_ignore_ascii_case("grid-template-columns")
                .then_some(Self::GridTemplateColumns),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StyleRule {
    pub selector: String,
    pub declarations: String,
    pub specificity: Specificity,
    pub source_order: u32,
    pub has_important: bool,
}

#[derive(Debug, Default, Clone)]
pub struct StyleSheet {
    pub rules: Vec<StyleRule>,
}

impl StyleSheet {
    /// Parses `<style>` CSS text with default desktop `MediaContext` (`1280x900`, light).
    #[must_use]
    pub fn parse(css: &str) -> Self {
        Self::parse_with_media(css, MediaContext::default())
    }

    /// Parses CSS rules, evaluating `@media (...) { ... }` blocks against `media` and sorting
    /// rules by `(specificity, source_order)` so higher-specificity selectors always win.
    #[must_use]
    pub fn parse_with_media(css: &str, media: MediaContext) -> Self {
        let cleaned = strip_css_comments(css);
        let mut rules = Vec::new();
        let mut order_counter = 0u32;
        collect_css_blocks(&cleaned, media, &mut order_counter, &mut rules);
        rules.sort_by_key(|r| (r.specificity, r.source_order));
        Self { rules }
    }
}

fn collect_css_blocks(
    css: &str,
    media: MediaContext,
    order_counter: &mut u32,
    out: &mut Vec<StyleRule>,
) {
    let bytes = css.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 8_192 {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let Some(rel_open) = css[i..].find('{') else {
            break;
        };
        let header = css[i..i + rel_open].trim();
        let body_start = i + rel_open + 1;
        let mut depth = 1usize;
        let mut j = body_start;
        while j < bytes.len() && depth > 0 {
            if bytes[j] == b'{' {
                depth += 1;
            } else if bytes[j] == b'}' {
                depth -= 1;
            }
            j += 1;
        }
        let body_end = j.saturating_sub(1);
        let body = if body_end >= body_start {
            css[body_start..body_end].trim()
        } else {
            ""
        };
        i = j;

        if header.is_empty() || body.is_empty() {
            continue;
        }
        let header_lc = header.to_ascii_lowercase();
        if let Some(mq) = header_lc.strip_prefix("@media") {
            if eval_media_query(mq.trim(), media) {
                collect_css_blocks(body, media, order_counter, out);
            }
            continue;
        }
        if header.starts_with('@') {
            continue;
        }

        let has_important = body.to_ascii_lowercase().contains("!important");
        for single_sel in header.split(',') {
            let s = single_sel.trim();
            if !s.is_empty() && out.len() < 8_192 {
                let order = *order_counter;
                *order_counter = order_counter.saturating_add(1);
                out.push(StyleRule {
                    selector: s.to_string(),
                    declarations: body.to_string(),
                    specificity: Specificity::compute(s),
                    source_order: order,
                    has_important,
                });
            }
        }
    }
}

/// Evaluates common responsive and preference `@media` queries.
#[must_use]
pub fn eval_media_query(query: &str, media: MediaContext) -> bool {
    if query.is_empty() {
        return true;
    }
    query.split(',').any(|branch| {
        let b = branch.trim();
        let negated = b.starts_with("not ");
        let body = b
            .strip_prefix("not ")
            .or_else(|| b.strip_prefix("only "))
            .unwrap_or(b);
        let matched = body.split("and").all(|clause| {
            let c = clause.trim();
            if c.is_empty() || c == "all" {
                return true;
            }
            if c == "screen" {
                return !media.is_print;
            }
            if c == "print" {
                return media.is_print;
            }
            if let Some(inner) = c.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
                if let Some((feat, val)) = inner.split_once(':') {
                    let f = feat.trim();
                    let v = val.trim();
                    return match f {
                        "min-width" => {
                            parse_css_length(v, media.viewport_w, media.viewport_h, 16.0)
                                .is_some_and(|px| media.viewport_w >= px)
                        }
                        "max-width" => {
                            parse_css_length(v, media.viewport_w, media.viewport_h, 16.0)
                                .is_some_and(|px| media.viewport_w <= px)
                        }
                        "min-height" => {
                            parse_css_length(v, media.viewport_w, media.viewport_h, 16.0)
                                .is_some_and(|px| media.viewport_h >= px)
                        }
                        "max-height" => {
                            parse_css_length(v, media.viewport_w, media.viewport_h, 16.0)
                                .is_some_and(|px| media.viewport_h <= px)
                        }
                        "prefers-color-scheme" => {
                            (v == "dark" && media.dark_mode) || (v == "light" && !media.dark_mode)
                        }
                        "prefers-reduced-motion" => {
                            (v == "reduce" && media.reduced_motion)
                                || (v == "no-preference" && !media.reduced_motion)
                        }
                        _ => true,
                    };
                }
            }
            true
        });
        if negated {
            !matched
        } else {
            matched
        }
    })
}

fn resolve_css_vars(val: &str, vars: &HashMap<String, String>, depth: u8) -> String {
    if depth >= 8 || !val.contains("var(") {
        return val.to_string();
    }
    let mut out = String::with_capacity(val.len());
    let mut rest = val;
    while let Some(start) = rest.find("var(") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        let mut paren_depth = 1usize;
        let mut end_idx = None;
        for (idx, ch) in after.char_indices() {
            if ch == '(' {
                paren_depth += 1;
            } else if ch == ')' {
                paren_depth -= 1;
                if paren_depth == 0 {
                    end_idx = Some(idx);
                    break;
                }
            }
        }
        let Some(end) = end_idx else {
            out.push_str(&rest[start..]);
            return out;
        };
        let inside = &after[..end];
        let (var_name, fallback) = match inside.split_once(',') {
            Some((n, fb)) => (n.trim(), Some(fb.trim())),
            None => (inside.trim(), None),
        };
        if let Some(found) = vars.get(var_name) {
            out.push_str(&resolve_css_vars(found, vars, depth + 1));
        } else if let Some(fb) = fallback {
            out.push_str(&resolve_css_vars(fb, vars, depth + 1));
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn parse_align_mode(val: &str) -> AlignMode {
    match val {
        "flex-start" | "start" | "left" => AlignMode::Start,
        "center" => AlignMode::Center,
        "flex-end" | "end" | "right" => AlignMode::End,
        "space-between" => AlignMode::SpaceBetween,
        "space-around" => AlignMode::SpaceAround,
        "space-evenly" => AlignMode::SpaceEvenly,
        _ => AlignMode::Stretch,
    }
}

fn parse_grid_tracks(val: &str, vw: f32, vh: f32, fs: f32) -> Vec<GridTrack> {
    let mut tracks = Vec::new();
    let bytes = val.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && tracks.len() < 32 {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut depth = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && b.is_ascii_whitespace() {
                break;
            }
            i += 1;
        }
        let tok = val[start..i].trim();
        if let Some(inner) = tok.strip_prefix("repeat(").and_then(|s| s.strip_suffix(')')) {
            if let Some((cnt_s, trk_s)) = inner.split_once(',') {
                let count = cnt_s.trim().parse::<usize>().unwrap_or(1).clamp(1, 16);
                let unit = parse_single_grid_track(trk_s.trim(), vw, vh, fs);
                for _ in 0..count {
                    tracks.push(unit);
                }
                continue;
            }
        }
        tracks.push(parse_single_grid_track(tok, vw, vh, fs));
    }
    tracks
}

fn parse_single_grid_track(tok: &str, vw: f32, vh: f32, fs: f32) -> GridTrack {
    if let Some(inner) = tok.strip_prefix("minmax(").and_then(|s| s.strip_suffix(')')) {
        if let Some((min_s, max_s)) = inner.split_once(',') {
            let min_px = parse_css_length(min_s.trim(), vw, vh, fs).unwrap_or(0.0);
            if let Some(fr_s) = max_s.trim().strip_suffix("fr") {
                if let Ok(fr) = fr_s.trim().parse::<f32>() {
                    return GridTrack::MinMax(min_px.max(0.0), fr.max(0.1));
                }
            }
            if let Some(max_px) = parse_css_length(max_s.trim(), vw, vh, fs) {
                return GridTrack::Px(max_px.max(min_px));
            }
            return GridTrack::Fr(1.0);
        }
    }
    if let Some(fr_s) = tok.strip_suffix("fr") {
        if let Ok(fr) = fr_s.trim().parse::<f32>() {
            return GridTrack::Fr(fr.max(0.1));
        }
    }
    if tok == "auto" {
        return GridTrack::Auto;
    }
    parse_css_length(tok, vw, vh, fs).map_or(GridTrack::Fr(1.0), GridTrack::Px)
}

fn parse_css_percent(token: &str) -> Option<f32> {
    let n = token.trim().strip_suffix('%')?;
    let v = n.trim().parse::<f32>().ok()?;
    v.is_finite().then_some(v / 100.0)
}

fn parse_box_sides(val: &str, vw: f32, vh: f32, fs: f32) -> Option<Sides> {
    let vals: Vec<f32> = val
        .split_whitespace()
        .map(|t| {
            if t == "auto" {
                Some(0.0)
            } else {
                parse_css_length(t, vw, vh, fs)
            }
        })
        .collect::<Option<Vec<_>>>()?;
    match vals.as_slice() {
        [a] => Some(Sides::uniform(*a)),
        [v, h] => Some(Sides {
            top: *v,
            right: *h,
            bottom: *v,
            left: *h,
        }),
        [t, h, b] => Some(Sides {
            top: *t,
            right: *h,
            bottom: *b,
            left: *h,
        }),
        [t, r, b, l, ..] => Some(Sides {
            top: *t,
            right: *r,
            bottom: *b,
            left: *l,
        }),
        [] => None,
    }
}

fn strip_css_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let bytes = css.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

const MAX_CALC_DEPTH: usize = 16;

fn is_hiding_transform(val: &str) -> bool {
    let compact: String = val.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.contains("scale(0)")
        || compact.contains("scale(0,")
        || compact.contains(",0)")
        || compact.contains("scalex(0)")
        || compact.contains("scaley(0)")
        || compact.contains("scale3d(0")
        || compact.contains("rotatey(90deg)")
        || compact.contains("rotatex(90deg)")
    {
        return true;
    }
    for prefix in ["translatex(", "translatey(", "translate(", "translate3d("] {
        if let Some(pos) = compact.find(prefix) {
            let rest = &compact[pos + prefix.len()..];
            if let Some(end) = rest.find(')') {
                for arg in rest[..end].split(',') {
                    if let Some(num) = arg.strip_suffix("px").and_then(|s| s.parse::<f32>().ok()) {
                        if num.abs() >= 500.0 {
                            return true;
                        }
                    }
                    if let Some(num) = arg
                        .strip_suffix("vw")
                        .or_else(|| arg.strip_suffix("vh"))
                        .and_then(|s| s.parse::<f32>().ok())
                    {
                        if num.abs() >= 100.0 {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

#[must_use]
pub fn parse_css_length(token: &str, vw: f32, vh: f32, font_px: f32) -> Option<f32> {
    parse_css_length_depth(token, vw, vh, font_px, 0)
}

fn parse_css_length_depth(
    token: &str,
    vw: f32,
    vh: f32,
    font_px: f32,
    depth: usize,
) -> Option<f32> {
    if depth > MAX_CALC_DEPTH {
        return None;
    }
    let t = token.trim();
    if t == "0" {
        return Some(0.0);
    }
    if let Some(inner) = t.strip_prefix("calc(").and_then(|s| s.strip_suffix(')')) {
        return eval_simple_calc(inner, vw, vh, font_px, depth + 1);
    }
    if let Some(n) = t.strip_suffix("px") {
        return n.trim().parse::<f32>().ok().filter(|v| v.is_finite());
    }
    if let Some(n) = t.strip_suffix("rem") {
        return n
            .trim()
            .parse::<f32>()
            .ok()
            .filter(|v| v.is_finite())
            .map(|v| v * 16.0);
    }
    if let Some(n) = t.strip_suffix("em") {
        return n
            .trim()
            .parse::<f32>()
            .ok()
            .filter(|v| v.is_finite())
            .map(|v| v * font_px);
    }
    if let Some(n) = t.strip_suffix("vw") {
        return n
            .trim()
            .parse::<f32>()
            .ok()
            .filter(|v| v.is_finite())
            .map(|v| (v / 100.0) * vw);
    }
    if let Some(n) = t.strip_suffix("vh") {
        return n
            .trim()
            .parse::<f32>()
            .ok()
            .filter(|v| v.is_finite())
            .map(|v| (v / 100.0) * vh);
    }
    if let Some(n) = t.strip_suffix('%') {
        return n
            .trim()
            .parse::<f32>()
            .ok()
            .filter(|v| v.is_finite())
            .map(|v| (v / 100.0) * vw);
    }
    if let Some(n) = t.strip_suffix("pt") {
        return n
            .trim()
            .parse::<f32>()
            .ok()
            .filter(|v| v.is_finite())
            .map(|v| v * (96.0 / 72.0));
    }
    None
}

fn eval_simple_calc(expr: &str, vw: f32, vh: f32, font_px: f32, depth: usize) -> Option<f32> {
    if depth > MAX_CALC_DEPTH {
        return None;
    }
    let tokens: Vec<&str> = expr.split_whitespace().collect();
    if tokens.is_empty() || tokens.len() > 64 {
        return None;
    }
    let mut sum = 0.0f32;
    let mut sign = 1.0f32;
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i] {
            "+" => {
                sign = 1.0;
                i += 1;
            }
            "-" => {
                sign = -1.0;
                i += 1;
            }
            tok => {
                let mut term = parse_css_length_depth(tok, vw, vh, font_px, depth)
                    .or_else(|| tok.parse::<f32>().ok().filter(|v| v.is_finite()))?;
                i += 1;
                while i + 1 < tokens.len() && matches!(tokens[i], "*" | "/") {
                    let op = tokens[i];
                    let rhs_tok = tokens[i + 1];
                    let rhs = parse_css_length_depth(rhs_tok, vw, vh, font_px, depth)
                        .or_else(|| rhs_tok.parse::<f32>().ok().filter(|v| v.is_finite()))?;
                    if op == "*" {
                        term *= rhs;
                    } else {
                        if rhs.abs() < f32::EPSILON {
                            return None;
                        }
                        term /= rhs;
                    }
                    i += 2;
                }
                sum += sign * term;
            }
        }
    }
    sum.is_finite().then_some(sum)
}

#[must_use]
pub fn parse_css_color(token: &str) -> Option<RgbaColor> {
    let t = token.trim();
    if let Some(hex) = t.strip_prefix('#') {
        return match hex.len() {
            3 => {
                let r = u8::from_str_radix(&hex[0..1], 16).ok()? * 17;
                let g = u8::from_str_radix(&hex[1..2], 16).ok()? * 17;
                let b = u8::from_str_radix(&hex[2..3], 16).ok()? * 17;
                Some(RgbaColor { r, g, b, a: 255 })
            }
            6 | 8 => {
                let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
                let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
                let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
                let a = if hex.len() == 8 {
                    u8::from_str_radix(&hex[6..8], 16).ok()?
                } else {
                    255
                };
                Some(RgbaColor { r, g, b, a })
            }
            _ => None,
        };
    }
    if let Some(inner) = t
        .strip_prefix("rgba(")
        .or_else(|| t.strip_prefix("rgb("))
        .and_then(|s| s.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner.split([',', '/']).map(str::trim).collect();
        if parts.len() >= 3 {
            let r = parts[0].parse::<u8>().ok()?;
            let g = parts[1].parse::<u8>().ok()?;
            let b = parts[2].parse::<u8>().ok()?;
            let a = parts
                .get(3)
                .and_then(|s| s.parse::<f32>().ok())
                .map_or(255, |af| (af.clamp(0.0, 1.0) * 255.0).round() as u8);
            return Some(RgbaColor { r, g, b, a });
        }
    }
    match t {
        "black" => Some(RgbaColor {
            r: 0,
            g: 0,
            b: 0,
            a: 255,
        }),
        "white" => Some(RgbaColor::WHITE),
        "red" => Some(RgbaColor {
            r: 220,
            g: 38,
            b: 38,
            a: 255,
        }),
        "blue" => Some(RgbaColor {
            r: 37,
            g: 99,
            b: 235,
            a: 255,
        }),
        "green" => Some(RgbaColor {
            r: 22,
            g: 163,
            b: 74,
            a: 255,
        }),
        "yellow" => Some(RgbaColor {
            r: 234,
            g: 179,
            b: 8,
            a: 255,
        }),
        "gray" | "grey" => Some(RgbaColor {
            r: 128,
            g: 128,
            b: 128,
            a: 255,
        }),
        "transparent" => Some(RgbaColor::TRANSPARENT),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stylesheet_specificity_media_queries_and_custom_properties() {
        let css = r#"
            :root { --pad: 20px; --brand: #112233; }
            #hero.card { width: 500px; }
            .card { width: 200px; padding: var(--pad); color: var(--brand); grid-template-columns: repeat(3, 1fr); }
            @media (max-width: 600px) {
                .card { display: none; }
            }
        "#;
        let desktop = StyleSheet::parse_with_media(css, MediaContext::default());
        // `.card` has lower specificity `(0,1,0)` than `#hero.card` `(1,1,0)` so `#hero.card` sorts last!
        assert_eq!(desktop.rules.len(), 3);
        assert_eq!(desktop.rules[2].selector, "#hero.card");

        let mut vars = HashMap::new();
        let mut st = ComputedStyle::default();
        for r in &desktop.rules {
            st.apply_declarations_with_vars(&r.declarations, 1280.0, 900.0, &mut vars, false);
        }
        assert_eq!(st.width_px, Some(500.0));
        assert!((st.padding.left - 20.0).abs() < f32::EPSILON);
        assert_eq!(st.color.r, 0x11);
        assert_eq!(st.grid_cols.len(), 3);

        let mobile = StyleSheet::parse_with_media(
            css,
            MediaContext {
                viewport_w: 390.0,
                viewport_h: 844.0,
                ..MediaContext::default()
            },
        );
        assert_eq!(mobile.rules.len(), 4);
    }
}
