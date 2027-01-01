//! Clean-room `#![forbid(unsafe_code)]` OpenType CFF (`CFF ` table, Adobe Tech Note #5176)
//! and Type 2 Charstring (Adobe Tech Note #5177) parser & cubic Bezier outline flattener.
//!
//! Feeds directed `OutlineEdge` segments directly into `ttf_glyf`'s analytic signed-area
//! scanline rasterizer and `128 KiB` subpixel glyph atlas, with strict operand-stack,
//! call-depth, operator-count, and edge-count ceilings against malicious fonts.

#![forbid(unsafe_code)]

use crate::ttf_glyf::{push_edge, Affine2d, OutlineEdge, MAX_TOTAL_GLYPH_EDGES};

const MAX_CFF_DICT_STACK: usize = 48;
const MAX_CFF_STACK: usize = 48;
const MAX_CFF_CALL_DEPTH: u8 = 10;
const MAX_CFF_OPS: usize = 4_096;
const MAX_CFF_STEMS: usize = 96;
const MAX_CFF_FD_COUNT: usize = 256;
const MAX_CFF_TRANSIENT: usize = 32;

/// Zero-copy descriptor for a CFF `INDEX` structure inside the `CFF ` table slice.
#[derive(Debug, Clone, Copy, Default)]
struct CffIndex {
    count: u16,
    off_size: u8,
    offsets_start: usize,
    data_start: usize,
}

impl CffIndex {
    /// Parses a CFF INDEX at `offset`, returning `(index, byte_offset_after_index)`.
    fn parse(cff: &[u8], offset: usize) -> Option<(Self, usize)> {
        let count = read_u16_be(cff, offset)?;
        if count == 0 {
            return Some((Self::default(), offset.checked_add(2)?));
        }
        let off_size = *cff.get(offset.checked_add(2)?)?;
        if !(1..=4).contains(&off_size) {
            return None;
        }
        let offsets_start = offset.checked_add(3)?;
        let num_offsets = usize::from(count).checked_add(1)?;
        let offsets_bytes = num_offsets.checked_mul(usize::from(off_size))?;
        let data_start = offsets_start.checked_add(offsets_bytes)?;
        if data_start > cff.len() {
            return None;
        }

        let first_off = read_cff_offset(cff, offsets_start, off_size)?;
        let last_off_pos =
            offsets_start.checked_add(usize::from(count).checked_mul(usize::from(off_size))?)?;
        let last_off = read_cff_offset(cff, last_off_pos, off_size)?;
        if first_off < 1 || last_off < first_off {
            return None;
        }
        let data_end = data_start.checked_add(last_off - 1)?;
        if data_end > cff.len() {
            return None;
        }

        Some((
            Self {
                count,
                off_size,
                offsets_start,
                data_start,
            },
            data_end,
        ))
    }

    #[inline]
    fn len(self) -> usize {
        usize::from(self.count)
    }

    #[inline]
    fn get(self, cff: &[u8], idx: usize) -> Option<&[u8]> {
        if idx >= usize::from(self.count) || self.off_size == 0 {
            return None;
        }
        let os = usize::from(self.off_size);
        let p0 = self.offsets_start.checked_add(idx.checked_mul(os)?)?;
        let p1 = p0.checked_add(os)?;
        let o0 = read_cff_offset(cff, p0, self.off_size)?;
        let o1 = read_cff_offset(cff, p1, self.off_size)?;
        if o0 < 1 || o1 < o0 {
            return None;
        }
        let s = self.data_start.checked_add(o0 - 1)?;
        let e = self.data_start.checked_add(o1 - 1)?;
        cff.get(s..e)
    }
}

#[derive(Debug, Clone, Copy)]
struct CffFontDict {
    local_subrs: CffIndex,
    matrix: Option<[f64; 6]>,
}

#[derive(Debug, Clone)]
enum FdSelect {
    Format0 {
        start: usize,
        len: usize,
    },
    Format3 {
        ranges_start: usize,
        num_ranges: u16,
        sentinel: u16,
    },
}

impl FdSelect {
    fn parse(cff: &[u8], offset: usize, num_glyphs: u16) -> Option<Self> {
        let fmt = *cff.get(offset)?;
        match fmt {
            0 => {
                let start = offset.checked_add(1)?;
                let len = usize::from(num_glyphs);
                if start.checked_add(len)? > cff.len() {
                    return None;
                }
                Some(Self::Format0 { start, len })
            }
            3 => {
                let num_ranges = read_u16_be(cff, offset.checked_add(1)?)?;
                if num_ranges == 0 {
                    return None;
                }
                let ranges_start = offset.checked_add(3)?;
                let ranges_bytes = usize::from(num_ranges).checked_mul(3)?;
                let sentinel_off = ranges_start.checked_add(ranges_bytes)?;
                let sentinel = read_u16_be(cff, sentinel_off)?;
                Some(Self::Format3 {
                    ranges_start,
                    num_ranges,
                    sentinel,
                })
            }
            _ => None,
        }
    }

    fn lookup(&self, cff: &[u8], gid: u16) -> Option<usize> {
        match *self {
            Self::Format0 { start, len } => {
                let idx = usize::from(gid);
                if idx >= len {
                    return None;
                }
                cff.get(start + idx).map(|&b| usize::from(b))
            }
            Self::Format3 {
                ranges_start,
                num_ranges,
                sentinel,
            } => {
                if gid >= sentinel {
                    return None;
                }
                let mut lo = 0usize;
                let mut hi = usize::from(num_ranges);
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    let rec = ranges_start + mid * 3;
                    let first = read_u16_be(cff, rec)?;
                    let next_first = if mid + 1 < usize::from(num_ranges) {
                        read_u16_be(cff, rec + 3)?
                    } else {
                        sentinel
                    };
                    if gid < first {
                        hi = mid;
                    } else if gid >= next_first {
                        lo = mid + 1;
                    } else {
                        return cff.get(rec + 2).map(|&fd| usize::from(fd));
                    }
                }
                None
            }
        }
    }
}

/// Parsed OpenType `CFF ` table metadata ready for zero-allocation Type 2 charstring evaluation.
#[derive(Debug, Clone)]
pub(crate) struct CffTable {
    pub num_glyphs: u16,
    charstrings: CffIndex,
    gsubrs: CffIndex,
    local_subrs: CffIndex,
    top_matrix: [f64; 6],
    units_per_em: f64,
    fd_dicts: Vec<CffFontDict>,
    fd_select: Option<FdSelect>,
}

impl CffTable {
    /// Parses a CFF v1.0 table slice from an `OTTO` OpenType font.
    pub(crate) fn parse(cff: &[u8], units_per_em: u16) -> Option<Self> {
        // 1. Validate CFF 1.0 header.
        if cff.len() < 4 {
            return None;
        }
        let major = cff[0];
        let hdr_size = usize::from(cff[2]);
        let off_size = cff[3];
        if major != 1 || hdr_size < 4 || hdr_size > cff.len() || !(1..=4).contains(&off_size) {
            return None;
        }

        // 2. Walk Name INDEX -> Top DICT INDEX -> String INDEX -> Global Subr INDEX.
        let (name_idx, pos) = CffIndex::parse(cff, hdr_size)?;
        if name_idx.len() == 0 {
            return None;
        }
        let (top_dict_idx, pos) = CffIndex::parse(cff, pos)?;
        let top_dict_bytes = top_dict_idx.get(cff, 0)?;
        let (_string_idx, pos) = CffIndex::parse(cff, pos)?;
        let (gsubrs, _pos) = CffIndex::parse(cff, pos)?;

        // 3. Parse Top DICT for CharStrings, Private DICT, FontMatrix, and optional CID FDArray/FDSelect.
        let top = parse_dict(top_dict_bytes)?;
        let charstrings_off = top.charstrings_offset?;
        let (charstrings, _) = CffIndex::parse(cff, charstrings_off)?;
        if charstrings.len() == 0 {
            return None;
        }
        let num_glyphs = charstrings.count;

        let local_subrs = if let Some((priv_size, priv_off)) = top.private {
            parse_private_subrs(cff, priv_off, priv_size)?
        } else {
            CffIndex::default()
        };

        // 4. Optional CID-keyed Font DICT array and FDSelect mapping.
        let mut fd_dicts = Vec::new();
        let mut fd_select = None;
        if let (Some(fda_off), Some(fds_off)) = (top.fd_array_offset, top.fd_select_offset) {
            let (fd_index, _) = CffIndex::parse(cff, fda_off)?;
            let fd_count = fd_index.len().min(MAX_CFF_FD_COUNT);
            fd_dicts.reserve(fd_count);
            for i in 0..fd_count {
                let fd_bytes = fd_index.get(cff, i)?;
                let fd_parsed = parse_dict(fd_bytes)?;
                let subrs = if let Some((ps, po)) = fd_parsed.private {
                    parse_private_subrs(cff, po, ps)?
                } else {
                    CffIndex::default()
                };
                fd_dicts.push(CffFontDict {
                    local_subrs: subrs,
                    matrix: fd_parsed.font_matrix,
                });
            }
            fd_select = FdSelect::parse(cff, fds_off, num_glyphs);
        }

        let top_matrix = top
            .font_matrix
            .unwrap_or([0.001, 0.0, 0.0, 0.001, 0.0, 0.0]);

        Some(Self {
            num_glyphs,
            charstrings,
            gsubrs,
            local_subrs,
            top_matrix,
            units_per_em: f64::from(units_per_em.max(64)),
            fd_dicts,
            fd_select,
        })
    }

    /// Evaluates the Type 2 charstring for `gid` and appends flattened directed edges into `edges`.
    pub(crate) fn collect_glyph_edges(
        &self,
        cff: &[u8],
        gid: u16,
        xf: Affine2d,
        edges: &mut Vec<OutlineEdge>,
    ) -> bool {
        let Some(cs_bytes) = self.charstrings.get(cff, usize::from(gid)) else {
            return false;
        };
        if cs_bytes.is_empty() {
            return true;
        }

        // Resolve local subrs + effective FontMatrix (supports both name-keyed and CID-keyed CFF).
        let (local_subrs, eff_matrix) = if let Some(ref fds) = self.fd_select {
            if let Some(fd_idx) = fds.lookup(cff, gid) {
                if let Some(fd) = self.fd_dicts.get(fd_idx) {
                    let mat = match fd.matrix {
                        Some(fd_mat) => compose_matrix6(self.top_matrix, fd_mat),
                        None => self.top_matrix,
                    };
                    (fd.local_subrs, mat)
                } else {
                    (self.local_subrs, self.top_matrix)
                }
            } else {
                (self.local_subrs, self.top_matrix)
            }
        } else {
            (self.local_subrs, self.top_matrix)
        };

        let cff_to_design = Affine2d {
            a: (eff_matrix[0] * self.units_per_em) as f32,
            b: (eff_matrix[1] * self.units_per_em) as f32,
            c: (eff_matrix[2] * self.units_per_em) as f32,
            d: (eff_matrix[3] * self.units_per_em) as f32,
            dx: (eff_matrix[4] * self.units_per_em) as f32,
            dy: (eff_matrix[5] * self.units_per_em) as f32,
        };
        let combined_xf = xf.compose(cff_to_design);

        let mut vm = Type2Vm {
            cff,
            gsubrs: self.gsubrs,
            local_subrs,
            xf: combined_xf,
            stack: Vec::with_capacity(16),
            transient: [0.0; MAX_CFF_TRANSIENT],
            cur: (0.0, 0.0),
            subpath_start: (0.0, 0.0),
            in_subpath: false,
            seen_width_op: false,
            stem_count: 0,
            op_count: 0,
            corrupt: false,
            edges,
        };

        match vm.exec(cs_bytes, 0) {
            ExecStatus::EndChar | ExecStatus::Return => {
                vm.close_subpath();
                !vm.corrupt && vm.edges.len() <= MAX_TOTAL_GLYPH_EDGES
            }
            ExecStatus::Error => false,
        }
    }
}

#[derive(Default)]
struct ParsedDict {
    charstrings_offset: Option<usize>,
    private: Option<(usize, usize)>,
    subrs_offset: Option<usize>,
    font_matrix: Option<[f64; 6]>,
    fd_array_offset: Option<usize>,
    fd_select_offset: Option<usize>,
}

fn parse_private_subrs(cff: &[u8], priv_off: usize, priv_size: usize) -> Option<CffIndex> {
    if priv_size == 0 {
        return Some(CffIndex::default());
    }
    let end = priv_off.checked_add(priv_size)?;
    let slice = cff.get(priv_off..end)?;
    let parsed = parse_dict(slice)?;
    if let Some(rel_off) = parsed.subrs_offset {
        let abs_off = priv_off.checked_add(rel_off)?;
        let (idx, _) = CffIndex::parse(cff, abs_off)?;
        Some(idx)
    } else {
        Some(CffIndex::default())
    }
}

fn parse_dict(bytes: &[u8]) -> Option<ParsedDict> {
    let mut out = ParsedDict::default();
    let mut stack: Vec<f64> = Vec::with_capacity(16);
    let mut pos = 0usize;

    while pos < bytes.len() {
        let b0 = bytes[pos];
        pos += 1;

        match b0 {
            // Two-byte escape operator.
            12 => {
                let b1 = *bytes.get(pos)?;
                pos += 1;
                match b1 {
                    // FontMatrix
                    7 => {
                        if stack.len() >= 6 {
                            let base = stack.len() - 6;
                            out.font_matrix = Some([
                                stack[base],
                                stack[base + 1],
                                stack[base + 2],
                                stack[base + 3],
                                stack[base + 4],
                                stack[base + 5],
                            ]);
                        }
                    }
                    // FDArray
                    36 => {
                        if let Some(&v) = stack.last() {
                            out.fd_array_offset = dict_offset(v);
                        }
                    }
                    // FDSelect
                    37 => {
                        if let Some(&v) = stack.last() {
                            out.fd_select_offset = dict_offset(v);
                        }
                    }
                    _ => {}
                }
                stack.clear();
            }
            // Single-byte operators (0..=21 excluding 12).
            0..=11 | 13..=21 => {
                match b0 {
                    // CharStrings
                    17 => {
                        if let Some(&v) = stack.last() {
                            out.charstrings_offset = dict_offset(v);
                        }
                    }
                    // Private: [size, offset]
                    18 => {
                        if stack.len() >= 2 {
                            let sz = dict_offset(stack[stack.len() - 2]);
                            let off = dict_offset(stack[stack.len() - 1]);
                            if let (Some(sz), Some(off)) = (sz, off) {
                                out.private = Some((sz, off));
                            }
                        }
                    }
                    // Subrs (Private DICT relative offset)
                    19 => {
                        if let Some(&v) = stack.last() {
                            out.subrs_offset = dict_offset(v);
                        }
                    }
                    _ => {}
                }
                stack.clear();
            }
            // 3-byte signed 16-bit integer.
            28 => {
                let b1 = *bytes.get(pos)?;
                let b2 = *bytes.get(pos + 1)?;
                pos += 2;
                push_dict_val(&mut stack, f64::from(i16::from_be_bytes([b1, b2])))?;
            }
            // 5-byte signed 32-bit integer.
            29 => {
                let s = bytes.get(pos..pos + 4)?;
                pos += 4;
                push_dict_val(
                    &mut stack,
                    f64::from(i32::from_be_bytes([s[0], s[1], s[2], s[3]])),
                )?;
            }
            // Nibble-encoded BCD real number.
            30 => {
                let val = parse_bcd_real(bytes, &mut pos)?;
                push_dict_val(&mut stack, val)?;
            }
            // 1-byte integer [-107..=107].
            32..=246 => {
                push_dict_val(&mut stack, f64::from(i32::from(b0) - 139))?;
            }
            // 2-byte positive integer [108..=1131].
            247..=250 => {
                let b1 = *bytes.get(pos)?;
                pos += 1;
                let v = (i32::from(b0) - 247) * 256 + i32::from(b1) + 108;
                push_dict_val(&mut stack, f64::from(v))?;
            }
            // 2-byte negative integer [-1131..=-108].
            251..=254 => {
                let b1 = *bytes.get(pos)?;
                pos += 1;
                let v = -(i32::from(b0) - 251) * 256 - i32::from(b1) - 108;
                push_dict_val(&mut stack, f64::from(v))?;
            }
            _ => return None,
        }
    }

    Some(out)
}

#[inline]
fn dict_offset(v: f64) -> Option<usize> {
    if !v.is_finite() || v < 0.0 || v > f64::from(u32::MAX) {
        return None;
    }
    Some(v as usize)
}

#[inline]
fn push_dict_val(stack: &mut Vec<f64>, v: f64) -> Option<()> {
    if stack.len() >= MAX_CFF_DICT_STACK || !v.is_finite() {
        return None;
    }
    stack.push(v);
    Some(())
}

fn parse_bcd_real(bytes: &[u8], pos: &mut usize) -> Option<f64> {
    let mut text = String::with_capacity(24);
    for _ in 0..32 {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        for nibble in [byte >> 4, byte & 0x0F] {
            match nibble {
                0..=9 => text.push((b'0' + nibble) as char),
                0xA => text.push('.'),
                0xB => text.push('E'),
                0xC => text.push_str("E-"),
                0xE => text.push('-'),
                0xF => {
                    let val = text.parse::<f64>().ok()?;
                    return val.is_finite().then_some(val);
                }
                _ => return None,
            }
        }
    }
    None
}

#[inline]
fn compose_matrix6(a: [f64; 6], b: [f64; 6]) -> [f64; 6] {
    [
        a[0] * b[0] + a[2] * b[1],
        a[1] * b[0] + a[3] * b[1],
        a[0] * b[2] + a[2] * b[3],
        a[1] * b[2] + a[3] * b[3],
        a[0] * b[4] + a[2] * b[5] + a[4],
        a[1] * b[4] + a[3] * b[5] + a[5],
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecStatus {
    Return,
    EndChar,
    Error,
}

struct Type2Vm<'a> {
    cff: &'a [u8],
    gsubrs: CffIndex,
    local_subrs: CffIndex,
    xf: Affine2d,
    stack: Vec<f32>,
    transient: [f32; MAX_CFF_TRANSIENT],
    cur: (f32, f32),
    subpath_start: (f32, f32),
    in_subpath: bool,
    seen_width_op: bool,
    stem_count: usize,
    op_count: usize,
    corrupt: bool,
    edges: &'a mut Vec<OutlineEdge>,
}

impl Type2Vm<'_> {
    fn exec(&mut self, code: &[u8], depth: u8) -> ExecStatus {
        if depth > MAX_CFF_CALL_DEPTH || self.corrupt {
            return ExecStatus::Error;
        }
        let mut pos = 0usize;

        while pos < code.len() {
            if self.corrupt || self.edges.len() >= MAX_TOTAL_GLYPH_EDGES {
                return ExecStatus::Error;
            }
            let b0 = code[pos];
            pos += 1;

            match b0 {
                // 1-byte number [-107..=107].
                32..=246 => {
                    if !self.push((i32::from(b0) - 139) as f32) {
                        return ExecStatus::Error;
                    }
                }
                // 2-byte positive integer [108..=1131].
                247..=250 => {
                    let Some(&b1) = code.get(pos) else {
                        return ExecStatus::Error;
                    };
                    pos += 1;
                    let v = (i32::from(b0) - 247) * 256 + i32::from(b1) + 108;
                    if !self.push(v as f32) {
                        return ExecStatus::Error;
                    }
                }
                // 2-byte negative integer [-1131..=-108].
                251..=254 => {
                    let Some(&b1) = code.get(pos) else {
                        return ExecStatus::Error;
                    };
                    pos += 1;
                    let v = -(i32::from(b0) - 251) * 256 - i32::from(b1) - 108;
                    if !self.push(v as f32) {
                        return ExecStatus::Error;
                    }
                }
                // 3-byte signed 16-bit integer.
                28 => {
                    let (Some(&b1), Some(&b2)) = (code.get(pos), code.get(pos + 1)) else {
                        return ExecStatus::Error;
                    };
                    pos += 2;
                    if !self.push(f32::from(i16::from_be_bytes([b1, b2]))) {
                        return ExecStatus::Error;
                    }
                }
                // 5-byte 16.16 signed fixed-point number (Type 2 specific).
                255 => {
                    let Some(s) = code.get(pos..pos + 4) else {
                        return ExecStatus::Error;
                    };
                    pos += 4;
                    let raw = i32::from_be_bytes([s[0], s[1], s[2], s[3]]);
                    if !self.push(raw as f32 / 65_536.0) {
                        return ExecStatus::Error;
                    }
                }
                // Operators (0..=31 excluding 28).
                op => {
                    self.op_count += 1;
                    if self.op_count > MAX_CFF_OPS {
                        return ExecStatus::Error;
                    }
                    match op {
                        // hstem (1), vstem (3), hstemhm (18), vstemhm (23)
                        1 | 3 | 18 | 23 => {
                            let start = self.consume_optional_width_odd();
                            let pairs = (self.stack.len().saturating_sub(start)) / 2;
                            self.stem_count = (self.stem_count + pairs).min(MAX_CFF_STEMS);
                            self.stack.clear();
                        }
                        // hintmask (19), cntrmask (20)
                        19 | 20 => {
                            let start = self.consume_optional_width_odd();
                            let pairs = (self.stack.len().saturating_sub(start)) / 2;
                            self.stem_count = (self.stem_count + pairs).min(MAX_CFF_STEMS);
                            self.stack.clear();
                            let mask_bytes = self.stem_count.div_ceil(8);
                            let Some(next_pos) = pos.checked_add(mask_bytes) else {
                                return ExecStatus::Error;
                            };
                            if next_pos > code.len() {
                                return ExecStatus::Error;
                            }
                            pos = next_pos;
                        }
                        // vmoveto (4)
                        4 => {
                            let start = self.consume_optional_width_exact(1);
                            let Some(&dy) = self.stack.get(start) else {
                                return ExecStatus::Error;
                            };
                            self.move_to(0.0, dy);
                            self.stack.clear();
                        }
                        // rlineto (5)
                        5 => {
                            if self.stack.len() < 2 || self.stack.len() % 2 != 0 {
                                return ExecStatus::Error;
                            }
                            for i in (0..self.stack.len()).step_by(2) {
                                let dx = self.stack[i];
                                let dy = self.stack[i + 1];
                                self.line_to(dx, dy);
                            }
                            self.stack.clear();
                        }
                        // hlineto (6)
                        6 => {
                            if self.stack.is_empty() {
                                return ExecStatus::Error;
                            }
                            let mut horiz = true;
                            for i in 0..self.stack.len() {
                                let v = self.stack[i];
                                if horiz {
                                    self.line_to(v, 0.0);
                                } else {
                                    self.line_to(0.0, v);
                                }
                                horiz = !horiz;
                            }
                            self.stack.clear();
                        }
                        // vlineto (7)
                        7 => {
                            if self.stack.is_empty() {
                                return ExecStatus::Error;
                            }
                            let mut horiz = false;
                            for i in 0..self.stack.len() {
                                let v = self.stack[i];
                                if horiz {
                                    self.line_to(v, 0.0);
                                } else {
                                    self.line_to(0.0, v);
                                }
                                horiz = !horiz;
                            }
                            self.stack.clear();
                        }
                        // rrcurveto (8)
                        8 => {
                            if self.stack.len() < 6 || self.stack.len() % 6 != 0 {
                                return ExecStatus::Error;
                            }
                            for i in (0..self.stack.len()).step_by(6) {
                                self.curve_to(
                                    self.stack[i],
                                    self.stack[i + 1],
                                    self.stack[i + 2],
                                    self.stack[i + 3],
                                    self.stack[i + 4],
                                    self.stack[i + 5],
                                );
                            }
                            self.stack.clear();
                        }
                        // callsubr (10)
                        10 => {
                            let Some(arg) = self.stack.pop() else {
                                return ExecStatus::Error;
                            };
                            let status = self.call_subr(self.local_subrs, arg, depth);
                            if status != ExecStatus::Return {
                                return status;
                            }
                        }
                        // return (11)
                        11 => return ExecStatus::Return,
                        // 2-byte escape operator (12)
                        12 => {
                            let Some(&esc) = code.get(pos) else {
                                return ExecStatus::Error;
                            };
                            pos += 1;
                            if !self.exec_escape(esc) {
                                return ExecStatus::Error;
                            }
                        }
                        // endchar (14)
                        14 => {
                            self.seen_width_op = true;
                            self.stack.clear();
                            self.close_subpath();
                            return ExecStatus::EndChar;
                        }
                        // rmoveto (21)
                        21 => {
                            let start = self.consume_optional_width_exact(2);
                            let (Some(&dx), Some(&dy)) =
                                (self.stack.get(start), self.stack.get(start + 1))
                            else {
                                return ExecStatus::Error;
                            };
                            self.move_to(dx, dy);
                            self.stack.clear();
                        }
                        // hmoveto (22)
                        22 => {
                            let start = self.consume_optional_width_exact(1);
                            let Some(&dx) = self.stack.get(start) else {
                                return ExecStatus::Error;
                            };
                            self.move_to(dx, 0.0);
                            self.stack.clear();
                        }
                        // rcurveline (24)
                        24 => {
                            let n = self.stack.len();
                            if n < 8 || (n - 2) % 6 != 0 {
                                return ExecStatus::Error;
                            }
                            for i in (0..(n - 2)).step_by(6) {
                                self.curve_to(
                                    self.stack[i],
                                    self.stack[i + 1],
                                    self.stack[i + 2],
                                    self.stack[i + 3],
                                    self.stack[i + 4],
                                    self.stack[i + 5],
                                );
                            }
                            self.line_to(self.stack[n - 2], self.stack[n - 1]);
                            self.stack.clear();
                        }
                        // rlinecurve (25)
                        25 => {
                            let n = self.stack.len();
                            if n < 8 || (n - 6) % 2 != 0 {
                                return ExecStatus::Error;
                            }
                            for i in (0..(n - 6)).step_by(2) {
                                self.line_to(self.stack[i], self.stack[i + 1]);
                            }
                            let c = n - 6;
                            self.curve_to(
                                self.stack[c],
                                self.stack[c + 1],
                                self.stack[c + 2],
                                self.stack[c + 3],
                                self.stack[c + 4],
                                self.stack[c + 5],
                            );
                            self.stack.clear();
                        }
                        // vvcurveto (26)
                        26 => {
                            let n = self.stack.len();
                            if n < 4 {
                                return ExecStatus::Error;
                            }
                            let mut i = 0usize;
                            let mut first_dx1 = if n % 4 == 1 {
                                i = 1;
                                self.stack[0]
                            } else {
                                0.0
                            };
                            if (n - i) % 4 != 0 {
                                return ExecStatus::Error;
                            }
                            while i < n {
                                self.curve_to(
                                    first_dx1,
                                    self.stack[i],
                                    self.stack[i + 1],
                                    self.stack[i + 2],
                                    0.0,
                                    self.stack[i + 3],
                                );
                                first_dx1 = 0.0;
                                i += 4;
                            }
                            self.stack.clear();
                        }
                        // hhcurveto (27)
                        27 => {
                            let n = self.stack.len();
                            if n < 4 {
                                return ExecStatus::Error;
                            }
                            let mut i = 0usize;
                            let mut first_dy1 = if n % 4 == 1 {
                                i = 1;
                                self.stack[0]
                            } else {
                                0.0
                            };
                            if (n - i) % 4 != 0 {
                                return ExecStatus::Error;
                            }
                            while i < n {
                                self.curve_to(
                                    self.stack[i],
                                    first_dy1,
                                    self.stack[i + 1],
                                    self.stack[i + 2],
                                    self.stack[i + 3],
                                    0.0,
                                );
                                first_dy1 = 0.0;
                                i += 4;
                            }
                            self.stack.clear();
                        }
                        // callgsubr (29)
                        29 => {
                            let Some(arg) = self.stack.pop() else {
                                return ExecStatus::Error;
                            };
                            let status = self.call_subr(self.gsubrs, arg, depth);
                            if status != ExecStatus::Return {
                                return status;
                            }
                        }
                        // vhcurveto (30)
                        30 => {
                            if !self.exec_alternating_curve(false) {
                                return ExecStatus::Error;
                            }
                            self.stack.clear();
                        }
                        // hvcurveto (31)
                        31 => {
                            if !self.exec_alternating_curve(true) {
                                return ExecStatus::Error;
                            }
                            self.stack.clear();
                        }
                        // Unsupported / reserved single-byte op.
                        _ => return ExecStatus::Error,
                    }
                }
            }
        }

        ExecStatus::Return
    }

    fn exec_alternating_curve(&mut self, mut horiz: bool) -> bool {
        let n = self.stack.len();
        if n < 4 {
            return false;
        }
        let mut i = 0usize;
        while i < n {
            let rem = n - i;
            if rem < 4 {
                return false;
            }
            let has_extra = rem == 5;
            if horiz {
                let dx1 = self.stack[i];
                let dx2 = self.stack[i + 1];
                let dy2 = self.stack[i + 2];
                let dy3 = self.stack[i + 3];
                let dx3 = if has_extra { self.stack[i + 4] } else { 0.0 };
                self.curve_to(dx1, 0.0, dx2, dy2, dx3, dy3);
            } else {
                let dy1 = self.stack[i];
                let dx2 = self.stack[i + 1];
                let dy2 = self.stack[i + 2];
                let dx3 = self.stack[i + 3];
                let dy3 = if has_extra { self.stack[i + 4] } else { 0.0 };
                self.curve_to(0.0, dy1, dx2, dy2, dx3, dy3);
            }
            i += if has_extra { 5 } else { 4 };
            horiz = !horiz;
        }
        true
    }

    fn exec_escape(&mut self, esc: u8) -> bool {
        match esc {
            // hflex (12 34): dx1 dx2 dy2 dx3 dx4 dx5 dx6
            34 => {
                if self.stack.len() < 7 {
                    return false;
                }
                let (dx1, dx2, dy2, dx3, dx4, dx5, dx6) = (
                    self.stack[0],
                    self.stack[1],
                    self.stack[2],
                    self.stack[3],
                    self.stack[4],
                    self.stack[5],
                    self.stack[6],
                );
                self.curve_to(dx1, 0.0, dx2, dy2, dx3, 0.0);
                self.curve_to(dx4, 0.0, dx5, -dy2, dx6, 0.0);
                self.stack.clear();
                true
            }
            // flex (12 35): dx1 dy1 dx2 dy2 dx3 dy3 dx4 dy4 dx5 dy5 dx6 dy6 fd
            35 => {
                if self.stack.len() < 13 {
                    return false;
                }
                self.curve_to(
                    self.stack[0],
                    self.stack[1],
                    self.stack[2],
                    self.stack[3],
                    self.stack[4],
                    self.stack[5],
                );
                self.curve_to(
                    self.stack[6],
                    self.stack[7],
                    self.stack[8],
                    self.stack[9],
                    self.stack[10],
                    self.stack[11],
                );
                self.stack.clear();
                true
            }
            // hflex1 (12 36): dx1 dy1 dx2 dy2 dx3 dx4 dx5 dy5 dx6
            36 => {
                if self.stack.len() < 9 {
                    return false;
                }
                let (dx1, dy1, dx2, dy2, dx3, dx4, dx5, dy5, dx6) = (
                    self.stack[0],
                    self.stack[1],
                    self.stack[2],
                    self.stack[3],
                    self.stack[4],
                    self.stack[5],
                    self.stack[6],
                    self.stack[7],
                    self.stack[8],
                );
                self.curve_to(dx1, dy1, dx2, dy2, dx3, 0.0);
                self.curve_to(dx4, 0.0, dx5, dy5, dx6, -(dy1 + dy2 + dy5));
                self.stack.clear();
                true
            }
            // flex1 (12 37): dx1 dy1 dx2 dy2 dx3 dy3 dx4 dy4 dx5 dy5 d6
            37 => {
                if self.stack.len() < 11 {
                    return false;
                }
                let sum_dx =
                    self.stack[0] + self.stack[2] + self.stack[4] + self.stack[6] + self.stack[8];
                let sum_dy =
                    self.stack[1] + self.stack[3] + self.stack[5] + self.stack[7] + self.stack[9];
                let d6 = self.stack[10];
                let (dx6, dy6) = if sum_dx.abs() > sum_dy.abs() {
                    (d6, -sum_dy)
                } else {
                    (-sum_dx, d6)
                };
                self.curve_to(
                    self.stack[0],
                    self.stack[1],
                    self.stack[2],
                    self.stack[3],
                    self.stack[4],
                    self.stack[5],
                );
                self.curve_to(
                    self.stack[6],
                    self.stack[7],
                    self.stack[8],
                    self.stack[9],
                    dx6,
                    dy6,
                );
                self.stack.clear();
                true
            }
            // Arithmetic, conditional, and transient-storage Type 2 operators.
            3 => self.bin_op(|a, b| if a != 0.0 && b != 0.0 { 1.0 } else { 0.0 }),
            4 => self.bin_op(|a, b| if a != 0.0 || b != 0.0 { 1.0 } else { 0.0 }),
            5 => self.un_op(|a| if a == 0.0 { 1.0 } else { 0.0 }),
            9 => self.un_op(f32::abs),
            10 => self.bin_op(|a, b| a + b),
            11 => self.bin_op(|a, b| a - b),
            12 => self.bin_op(|a, b| if b == 0.0 { 0.0 } else { a / b }),
            14 => self.un_op(|a| -a),
            15 => self.bin_op(|a, b| if (a - b).abs() <= f32::EPSILON { 1.0 } else { 0.0 }),
            18 => self.stack.pop().is_some(),
            20 => {
                // put: val i -> store transient[i] = val
                let (Some(i_f), Some(val)) = (self.stack.pop(), self.stack.pop()) else {
                    return false;
                };
                let idx = i_f as isize;
                if idx >= 0 && (idx as usize) < MAX_CFF_TRANSIENT {
                    self.transient[idx as usize] = val;
                }
                true
            }
            21 => {
                // get: i -> push transient[i]
                let Some(i_f) = self.stack.pop() else {
                    return false;
                };
                let idx = i_f as isize;
                let v = if idx >= 0 && (idx as usize) < MAX_CFF_TRANSIENT {
                    self.transient[idx as usize]
                } else {
                    0.0
                };
                self.push(v)
            }
            22 => {
                // ifelse: s1 s2 v1 v2 -> push (v1 <= v2 ? s1 : s2)
                if self.stack.len() < 4 {
                    return false;
                }
                let v2 = self.stack.pop().unwrap_or(0.0);
                let v1 = self.stack.pop().unwrap_or(0.0);
                let s2 = self.stack.pop().unwrap_or(0.0);
                let s1 = self.stack.pop().unwrap_or(0.0);
                self.push(if v1 <= v2 { s1 } else { s2 })
            }
            23 => self.push(0.5),
            24 => self.bin_op(|a, b| a * b),
            26 => self.un_op(|a| if a > 0.0 { a.sqrt() } else { 0.0 }),
            27 => {
                let Some(&top) = self.stack.last() else {
                    return false;
                };
                self.push(top)
            }
            28 => {
                let n = self.stack.len();
                if n < 2 {
                    return false;
                }
                self.stack.swap(n - 1, n - 2);
                true
            }
            29 => {
                let Some(i_f) = self.stack.pop() else {
                    return false;
                };
                let n = self.stack.len();
                if n == 0 {
                    return false;
                }
                let idx = (i_f.max(0.0) as usize).min(n - 1);
                let v = self.stack[n - 1 - idx];
                self.push(v)
            }
            30 => {
                let (Some(j_f), Some(n_f)) = (self.stack.pop(), self.stack.pop()) else {
                    return false;
                };
                let n = n_f as isize;
                if n <= 0 || (n as usize) > self.stack.len() {
                    return false;
                }
                let nu = n as usize;
                let base = self.stack.len() - nu;
                let shift = (j_f as isize).rem_euclid(n) as usize;
                self.stack[base..].rotate_right(shift);
                true
            }
            _ => false,
        }
    }

    fn call_subr(&mut self, index: CffIndex, raw_arg: f32, depth: u8) -> ExecStatus {
        let count = index.len();
        if count == 0 {
            return ExecStatus::Error;
        }
        let bias: i32 = if count < 1240 {
            107
        } else if count < 33_900 {
            1131
        } else {
            32_768
        };
        let subr_idx = (raw_arg.round() as i32).saturating_add(bias);
        if subr_idx < 0 {
            return ExecStatus::Error;
        }
        let Some(subr_bytes) = index.get(self.cff, subr_idx as usize) else {
            return ExecStatus::Error;
        };
        self.exec(subr_bytes, depth + 1)
    }

    #[inline]
    fn push(&mut self, v: f32) -> bool {
        if self.stack.len() >= MAX_CFF_STACK || !v.is_finite() {
            return false;
        }
        self.stack.push(v);
        true
    }

    #[inline]
    fn un_op(&mut self, f: impl FnOnce(f32) -> f32) -> bool {
        let Some(a) = self.stack.pop() else {
            return false;
        };
        self.push(f(a))
    }

    #[inline]
    fn bin_op(&mut self, f: impl FnOnce(f32, f32) -> f32) -> bool {
        let (Some(b), Some(a)) = (self.stack.pop(), self.stack.pop()) else {
            return false;
        };
        self.push(f(a, b))
    }

    /// Returns index of first non-width operand for operators taking even pairs (stems/masks).
    #[inline]
    fn consume_optional_width_odd(&mut self) -> usize {
        if !self.seen_width_op {
            self.seen_width_op = true;
            if self.stack.len() % 2 == 1 {
                return 1;
            }
        }
        0
    }

    /// Returns index of first non-width operand for move operators taking `expected` args.
    #[inline]
    fn consume_optional_width_exact(&mut self, expected: usize) -> usize {
        if !self.seen_width_op {
            self.seen_width_op = true;
            if self.stack.len() > expected {
                return 1;
            }
        }
        0
    }

    #[inline]
    fn close_subpath(&mut self) {
        if self.in_subpath {
            if (self.cur.0 - self.subpath_start.0).abs() > 1e-4
                || (self.cur.1 - self.subpath_start.1).abs() > 1e-4
            {
                let a = self.xf.apply(self.cur.0, self.cur.1);
                let b = self.xf.apply(self.subpath_start.0, self.subpath_start.1);
                push_edge(self.edges, a, b);
            }
            self.in_subpath = false;
        }
    }

    #[inline]
    fn move_to(&mut self, dx: f32, dy: f32) {
        self.close_subpath();
        let next = (self.cur.0 + dx, self.cur.1 + dy);
        if !next.0.is_finite() || !next.1.is_finite() {
            self.corrupt = true;
            return;
        }
        self.cur = next;
        self.subpath_start = self.cur;
        self.in_subpath = true;
    }

    #[inline]
    fn line_to(&mut self, dx: f32, dy: f32) {
        if !self.in_subpath {
            self.subpath_start = self.cur;
            self.in_subpath = true;
        }
        let next = (self.cur.0 + dx, self.cur.1 + dy);
        if !next.0.is_finite() || !next.1.is_finite() {
            self.corrupt = true;
            return;
        }
        let a = self.xf.apply(self.cur.0, self.cur.1);
        let b = self.xf.apply(next.0, next.1);
        if !a.0.is_finite() || !a.1.is_finite() || !b.0.is_finite() || !b.1.is_finite() {
            self.corrupt = true;
            return;
        }
        push_edge(self.edges, a, b);
        self.cur = next;
    }

    fn curve_to(&mut self, dx1: f32, dy1: f32, dx2: f32, dy2: f32, dx3: f32, dy3: f32) {
        if !self.in_subpath {
            self.subpath_start = self.cur;
            self.in_subpath = true;
        }
        let p0_raw = self.cur;
        let p1_raw = (p0_raw.0 + dx1, p0_raw.1 + dy1);
        let p2_raw = (p1_raw.0 + dx2, p1_raw.1 + dy2);
        let p3_raw = (p2_raw.0 + dx3, p2_raw.1 + dy3);
        if !(p1_raw.0.is_finite()
            && p1_raw.1.is_finite()
            && p2_raw.0.is_finite()
            && p2_raw.1.is_finite()
            && p3_raw.0.is_finite()
            && p3_raw.1.is_finite())
        {
            self.corrupt = true;
            return;
        }
        self.cur = p3_raw;

        let p0 = self.xf.apply(p0_raw.0, p0_raw.1);
        let p1 = self.xf.apply(p1_raw.0, p1_raw.1);
        let p2 = self.xf.apply(p2_raw.0, p2_raw.1);
        let p3 = self.xf.apply(p3_raw.0, p3_raw.1);
        if !(p0.0.is_finite()
            && p0.1.is_finite()
            && p1.0.is_finite()
            && p1.1.is_finite()
            && p2.0.is_finite()
            && p2.1.is_finite()
            && p3.0.is_finite()
            && p3.1.is_finite())
        {
            self.corrupt = true;
            return;
        }

        flatten_cubic_bezier(self.edges, p0, p1, p2, p3);
    }
}

/// Flattens a screen-space cubic Bezier curve into directed `OutlineEdge` chords using
/// control-polygon flatness estimation (Wang's formula bound, capped at 16 segments).
fn flatten_cubic_bezier(
    edges: &mut Vec<OutlineEdge>,
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    p3: (f32, f32),
) {
    if edges.len() >= MAX_TOTAL_GLYPH_EDGES {
        return;
    }
    // Control-point deviation from the chord p0->p3 in pixel coordinates.
    let d1x = 3.0 * p1.0 - 2.0 * p0.0 - p3.0;
    let d1y = 3.0 * p1.1 - 2.0 * p0.1 - p3.1;
    let d2x = 3.0 * p2.0 - p0.0 - 2.0 * p3.0;
    let d2y = 3.0 * p2.1 - p0.1 - 2.0 * p3.1;
    let max_dev_sq = (d1x * d1x + d1y * d1y).max(d2x * d2x + d2y * d2y);
    if !max_dev_sq.is_finite() {
        return;
    }

    // Flatness tolerance ~0.2px; 3x scale factor is already absorbed in d1/d2.
    let steps = if max_dev_sq <= 0.16 {
        1usize
    } else {
        let approx = (max_dev_sq.sqrt() * 0.75).sqrt().ceil() as usize;
        approx.clamp(2, 16)
    };

    let inv = 1.0 / (steps as f32);
    let mut prev = p0;
    for step in 1..=steps {
        if edges.len() >= MAX_TOTAL_GLYPH_EDGES {
            break;
        }
        let t = (step as f32) * inv;
        let mt = 1.0 - t;
        let mt2 = mt * mt;
        let t2 = t * t;
        let nx = mt2 * mt * p0.0 + 3.0 * mt2 * t * p1.0 + 3.0 * mt * t2 * p2.0 + t2 * t * p3.0;
        let ny = mt2 * mt * p0.1 + 3.0 * mt2 * t * p1.1 + 3.0 * mt * t2 * p2.1 + t2 * t * p3.1;
        push_edge(edges, prev, (nx, ny));
        prev = (nx, ny);
    }
}

#[inline]
fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = data.get(off..end)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn read_cff_offset(data: &[u8], off: usize, off_size: u8) -> Option<usize> {
    let sz = usize::from(off_size);
    let s = data.get(off..off.checked_add(sz)?)?;
    let mut v = 0usize;
    for &b in s {
        v = (v << 8) | usize::from(b);
    }
    Some(v)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{TileFramebuffer, TrueTypeFont};
    use papz_layout::sfnt::SfntFontMetrics;
    use papz_style::RgbaColor;
    use std::path::Path;

    fn encode_cff_int(v: i32, out: &mut Vec<u8>) {
        if (-107..=107).contains(&v) {
            out.push((v + 139) as u8);
        } else if (108..=1131).contains(&v) {
            let n = v - 108;
            out.push((247 + (n >> 8)) as u8);
            out.push((n & 0xFF) as u8);
        } else if (-1131..=-108).contains(&v) {
            let n = -v - 108;
            out.push((251 + (n >> 8)) as u8);
            out.push((n & 0xFF) as u8);
        } else if i16::try_from(v).is_ok() {
            out.push(28);
            out.extend_from_slice(&(v as i16).to_be_bytes());
        } else {
            out.push(29);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn build_cff_index(items: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(items.len() as u16).to_be_bytes());
        if items.is_empty() {
            return out;
        }
        let total_data: usize = items.iter().map(|s| s.len()).sum();
        let off_size: u8 = if total_data < 255 { 1 } else { 2 };
        out.push(off_size);
        let mut cur = 1usize;
        for item in items {
            if off_size == 1 {
                out.push(cur as u8);
            } else {
                out.extend_from_slice(&(cur as u16).to_be_bytes());
            }
            cur += item.len();
        }
        if off_size == 1 {
            out.push(cur as u8);
        } else {
            out.extend_from_slice(&(cur as u16).to_be_bytes());
        }
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }

    /// Builds a minimal valid `CFF ` v1.0 table with CharStrings, optional Global Subrs,
    /// and optional Private DICT + Local Subrs.
    pub(crate) fn build_synthetic_cff_table(
        charstrings: &[&[u8]],
        gsubrs: &[&[u8]],
        local_subrs: &[&[u8]],
    ) -> Vec<u8> {
        let header = [1u8, 0, 4, 1];
        let name_idx = build_cff_index(&[b"SyntheticOTF"]);
        let string_idx = build_cff_index(&[]);
        let gsubr_idx = build_cff_index(gsubrs);
        let cs_idx = build_cff_index(charstrings);
        let lsubr_idx = build_cff_index(local_subrs);

        // Two-pass layout so Top DICT byte length converges cleanly.
        let mut top_dict_len = 0usize;
        for _ in 0..4 {
            let top_dict_idx_len = 2 + 1 + 2 + top_dict_len;
            let prefix_len =
                header.len() + name_idx.len() + top_dict_idx_len + string_idx.len() + gsubr_idx.len();
            let cs_off = prefix_len;
            let priv_off = cs_off + cs_idx.len();

            let mut priv_dict = Vec::new();
            if !local_subrs.is_empty() {
                // Relative offset to local subrs = priv_dict.len(); solve iteratively.
                let mut rel = 4usize;
                for _ in 0..3 {
                    priv_dict.clear();
                    encode_cff_int(rel as i32, &mut priv_dict);
                    priv_dict.push(19); // Subrs op
                    rel = priv_dict.len();
                }
            }

            let mut top_dict = Vec::new();
            encode_cff_int(cs_off as i32, &mut top_dict);
            top_dict.push(17); // CharStrings
            if !priv_dict.is_empty() {
                encode_cff_int(priv_dict.len() as i32, &mut top_dict);
                encode_cff_int(priv_off as i32, &mut top_dict);
                top_dict.push(18); // Private
            }

            if top_dict.len() == top_dict_len {
                let top_dict_idx = build_cff_index(&[&top_dict]);
                let mut cff = Vec::new();
                cff.extend_from_slice(&header);
                cff.extend_from_slice(&name_idx);
                cff.extend_from_slice(&top_dict_idx);
                cff.extend_from_slice(&string_idx);
                cff.extend_from_slice(&gsubr_idx);
                assert_eq!(cff.len(), cs_off);
                cff.extend_from_slice(&cs_idx);
                assert_eq!(cff.len(), priv_off);
                cff.extend_from_slice(&priv_dict);
                if !local_subrs.is_empty() {
                    cff.extend_from_slice(&lsubr_idx);
                }
                return cff;
            }
            top_dict_len = top_dict.len();
        }
        unreachable!("synthetic CFF Top DICT layout failed to converge")
    }

    /// Wraps a `CFF ` table into a complete valid `OTTO` OpenType SFNT mapping ASCII
    /// `'A'`, `'B'`, `'C'`, `'D'` to glyph IDs `1..=num_glyphs-1`.
    pub(crate) fn build_synthetic_otto_sfnt(cff: &[u8], num_glyphs: u16) -> Vec<u8> {
        let mut head = vec![0u8; 54];
        head[18..20].copy_from_slice(&1000u16.to_be_bytes()); // unitsPerEm = 1000

        let mut maxp = vec![0u8; 6];
        maxp[0..4].copy_from_slice(&0x0000_5000u32.to_be_bytes()); // CFF maxp v0.5
        maxp[4..6].copy_from_slice(&num_glyphs.to_be_bytes());

        let mut hhea = vec![0u8; 36];
        hhea[4..6].copy_from_slice(&800i16.to_be_bytes());
        hhea[6..8].copy_from_slice(&(-200i16).to_be_bytes());
        hhea[34..36].copy_from_slice(&num_glyphs.to_be_bytes());

        let mut hmtx = Vec::new();
        for g in 0..num_glyphs {
            let adv = if g == 0 { 500u16 } else { 700u16 };
            hmtx.extend_from_slice(&adv.to_be_bytes());
            hmtx.extend_from_slice(&50i16.to_be_bytes());
        }

        // Format 4 cmap mapping `'A'..=('A' + num_glyphs - 2)` -> `1..=(num_glyphs - 1)`.
        let end_ch = 65u16 + num_glyphs.saturating_sub(2);
        let mut cmap = Vec::new();
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&1u16.to_be_bytes());
        cmap.extend_from_slice(&3u16.to_be_bytes());
        cmap.extend_from_slice(&1u16.to_be_bytes());
        cmap.extend_from_slice(&12u32.to_be_bytes());
        cmap.extend_from_slice(&4u16.to_be_bytes());
        cmap.extend_from_slice(&32u16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&4u16.to_be_bytes());
        cmap.extend_from_slice(&4u16.to_be_bytes());
        cmap.extend_from_slice(&1u16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&end_ch.to_be_bytes());
        cmap.extend_from_slice(&0xFFFFu16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&65u16.to_be_bytes());
        cmap.extend_from_slice(&0xFFFFu16.to_be_bytes());
        cmap.extend_from_slice(&(-64i16).to_be_bytes());
        cmap.extend_from_slice(&1i16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());

        let tables: [(&[u8; 4], &[u8]); 6] = [
            (b"CFF ", cff),
            (b"cmap", &cmap),
            (b"head", &head),
            (b"hhea", &hhea),
            (b"hmtx", &hmtx),
            (b"maxp", &maxp),
        ];

        let mut sfnt = Vec::new();
        sfnt.extend_from_slice(b"OTTO");
        sfnt.extend_from_slice(&(tables.len() as u16).to_be_bytes());
        sfnt.extend_from_slice(&64u16.to_be_bytes());
        sfnt.extend_from_slice(&2u16.to_be_bytes());
        sfnt.extend_from_slice(&32u16.to_be_bytes());

        let mut cursor = 12 + tables.len() * 16;
        for (tag, bytes) in tables {
            sfnt.extend_from_slice(tag);
            sfnt.extend_from_slice(&0u32.to_be_bytes());
            sfnt.extend_from_slice(&(cursor as u32).to_be_bytes());
            sfnt.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            cursor += (bytes.len() + 3) & !3;
        }
        for (_, bytes) in tables {
            sfnt.extend_from_slice(bytes);
            while sfnt.len() % 4 != 0 {
                sfnt.push(0);
            }
        }
        sfnt
    }

    #[test]
    fn renders_synthetic_otto_cff_lines_curves_subrs_hintmask_and_flex() {
        // GID 0 (.notdef): empty endchar
        let cs0 = vec![14u8];

        // GID 1 ('A'): Hollow frame using optional width, hstem/vstem/hintmask,
        // rmoveto, hlineto, vlineto, rlineto, hmoveto, vmoveto (outer CCW + inner CW hole).
        let mut cs1 = Vec::new();
        encode_cff_int(50, &mut cs1); // optional width
        encode_cff_int(0, &mut cs1);
        encode_cff_int(100, &mut cs1);
        cs1.push(1); // hstem (1 stem)
        encode_cff_int(100, &mut cs1);
        encode_cff_int(100, &mut cs1);
        cs1.push(19); // hintmask (implicit 1 vstem -> total 2 stems -> 1 mask byte)
        cs1.push(0b1100_0000);
        // Outer square (50, 50) -> (550, 50) -> (550, 650) -> (50, 650) -> close
        encode_cff_int(50, &mut cs1);
        encode_cff_int(50, &mut cs1);
        cs1.push(21); // rmoveto
        encode_cff_int(500, &mut cs1);
        encode_cff_int(600, &mut cs1);
        encode_cff_int(-500, &mut cs1);
        cs1.push(6); // hlineto alternating H, V, H
        encode_cff_int(0, &mut cs1);
        encode_cff_int(-600, &mut cs1);
        cs1.push(5); // rlineto
        // Inner counter hole (200, 200) -> (200, 500) -> (400, 500) -> (400, 200) -> close
        encode_cff_int(150, &mut cs1);
        cs1.push(22); // hmoveto -> (200, 50)
        encode_cff_int(150, &mut cs1);
        cs1.push(4); // vmoveto -> (200, 200)
        encode_cff_int(300, &mut cs1);
        encode_cff_int(200, &mut cs1);
        encode_cff_int(-300, &mut cs1);
        cs1.push(7); // vlineto alternating V, H, V
        cs1.push(14); // endchar

        // GID 2 ('B'): Smooth closed oval using hvcurveto + vhcurveto + rrcurveto + hhcurveto + vvcurveto
        let mut cs2 = Vec::new();
        encode_cff_int(300, &mut cs2);
        encode_cff_int(50, &mut cs2);
        cs2.push(21); // rmoveto (300, 50)
        // Bottom-right arc via hvcurveto -> (550, 350)
        for v in [150, 100, 150, 150] {
            encode_cff_int(v, &mut cs2);
        }
        cs2.push(31); // hvcurveto
        // Top-right arc via vhcurveto -> (300, 650)
        for v in [150, -100, 150, -150] {
            encode_cff_int(v, &mut cs2);
        }
        cs2.push(30); // vhcurveto
        // Top-left arc via rrcurveto -> (50, 350)
        for v in [-150, 0, -100, -150, 0, -150] {
            encode_cff_int(v, &mut cs2);
        }
        cs2.push(8); // rrcurveto
        // Bottom-left arc via vvcurveto + hhcurveto -> (300, 50)
        for v in [-150, 100, -150, 0] {
            encode_cff_int(v, &mut cs2);
        }
        cs2.push(26); // vvcurveto -> (150, 50)
        for v in [50, 50, 0, 50] {
            encode_cff_int(v, &mut cs2);
        }
        cs2.push(27); // hhcurveto -> (300, 50)
        cs2.push(14); // endchar

        // GID 3 ('C'): Local subr calling Global subr + rlinecurve + rcurveline + hflex
        let mut gsubr0 = Vec::new();
        // Draw bottom edge + curve via rlinecurve
        for v in [0, 300, 100, 200, 200, 200, 200, 0] {
            encode_cff_int(v, &mut gsubr0);
        }
        gsubr0.push(25); // rlinecurve
        gsubr0.push(11); // return

        let mut lsubr0 = Vec::new();
        // Call gsubr 0 (biased index = 0 - 107 = -107)
        encode_cff_int(-107, &mut lsubr0);
        lsubr0.push(29); // callgsubr
        // Top curve + down line via rcurveline
        for v in [100, 0, 50, -100, 0, -200, 0, -400] {
            encode_cff_int(v, &mut lsubr0);
        }
        lsubr0.push(24); // rcurveline
        // Slight bowed base via hflex back toward start
        for v in [-100, -100, 20, -100, -100, -100, -150] {
            encode_cff_int(v, &mut lsubr0);
        }
        lsubr0.extend_from_slice(&[12, 34]); // hflex
        lsubr0.push(14); // endchar inside subr

        let mut cs3 = Vec::new();
        encode_cff_int(50, &mut cs3);
        encode_cff_int(50, &mut cs3);
        cs3.push(21); // rmoveto
        encode_cff_int(-107, &mut cs3); // local subr 0 (bias 107)
        cs3.push(10); // callsubr

        // GID 4 ('D'): Fixed 16.16 operand + flex + math ops (add)
        let mut cs4 = Vec::new();
        // Push 100.0 as 16.16 fixed
        cs4.push(255);
        cs4.extend_from_slice(&(100i32 << 16).to_be_bytes());
        encode_cff_int(50, &mut cs4);
        encode_cff_int(50, &mut cs4);
        cs4.extend_from_slice(&[12, 10]); // add -> 100
        cs4.push(21); // rmoveto (100, 100)
        // Flex rightwards by 400
        for v in [60, 10, 70, 10, 70, 0, 70, 0, 70, -10, 60, -10, 50] {
            encode_cff_int(v, &mut cs4);
        }
        cs4.extend_from_slice(&[12, 35]); // flex -> (500, 100)
        encode_cff_int(500, &mut cs4);
        encode_cff_int(-400, &mut cs4);
        cs4.push(7); // vlineto (+500y, -400x)
        cs4.push(14); // endchar

        let cff = build_synthetic_cff_table(&[&cs0, &cs1, &cs2, &cs3, &cs4], &[&gsubr0], &[&lsubr0]);
        let otto = build_synthetic_otto_sfnt(&cff, 5);

        // 1. Verify SFNT layout metrics recognize OTTO.
        let metrics = SfntFontMetrics::from_sfnt_bytes(&otto).expect("OTTO sfnt metrics");
        assert!(metrics.is_cff());
        assert!((metrics.char_advance_px('A', 20.0) - 14.0).abs() < 0.01);

        // 2. Parse into TrueTypeFont and rasterize all 4 glyphs into RGBA framebuffer.
        let font = TrueTypeFont::from_bytes(otto).expect("parse synthetic OTTO CFF");
        assert!(font.is_cff());
        assert_eq!(font.glyph_id('A'), 1);
        assert_eq!(font.glyph_id('B'), 2);
        assert_eq!(font.glyph_id('C'), 3);
        assert_eq!(font.glyph_id('D'), 4);

        let mut fb = TileFramebuffer::new(240, 80, RgbaColor::WHITE);
        fb.draw_text_styled(10.0, 10.0, "ABCD", RgbaColor::BLACK, 48.0, Some(&font));
        let dark_pixels = fb
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[0] < 128 && px[1] < 128 && px[2] < 128)
            .count();
        assert!(
            dark_pixels >= 300,
            "expected >= 300 inked OTTO CFF pixels, got {dark_pixels}"
        );

        // 3. Specifically check hollow frame 'A': interior center should remain white!
        let mut fb_a = TileFramebuffer::new(80, 80, RgbaColor::WHITE);
        fb_a.draw_text_styled(10.0, 10.0, "A", RgbaColor::BLACK, 50.0, Some(&font));
        // Baseline = 10 + 800/1000 * 50 = 50. Outer box x in [12.5..37.5], y in [17.5..47.5].
        // Inner hole x in [20..30], y in [25..40] -> pixel (25, 32) is strictly inside hole!
        let hole_off = (32usize * 80 + 25) * 4;
        assert!(
            fb_a.pixels[hole_off] > 240,
            "interior counter hole should stay white, got R={}",
            fb_a.pixels[hole_off]
        );
        // Left vertical bar x in [12.5..20], y in [25..40] -> pixel (16, 32) must be dark!
        let bar_off = (32usize * 80 + 16) * 4;
        assert!(
            fb_a.pixels[bar_off] < 32,
            "solid bar of CFF glyph should be inked dark, got R={}",
            fb_a.pixels[bar_off]
        );
    }

    #[test]
    fn rejects_malicious_cff_recursion_stack_overflow_and_op_bombs() {
        // 1. Infinite recursive local subroutine (subr 0 calls subr 0).
        let mut rec_subr = Vec::new();
        encode_cff_int(-107, &mut rec_subr);
        rec_subr.push(10); // callsubr 0
        rec_subr.push(11);
        let mut cs_rec = Vec::new();
        encode_cff_int(-107, &mut cs_rec);
        cs_rec.push(10);
        cs_rec.push(14);
        let cff_rec = build_synthetic_cff_table(&[&[14], &cs_rec], &[], &[&rec_subr]);
        let table = CffTable::parse(&cff_rec, 1000).expect("header valid");
        let mut edges = Vec::new();
        assert!(!table.collect_glyph_edges(&cff_rec, 1, Affine2d::IDENTITY, &mut edges));

        // 2. Operand stack overflow (> 48 numbers pushed).
        let mut cs_stack = vec![139u8; 60]; // 60 zeros
        cs_stack.push(14);
        let cff_stack = build_synthetic_cff_table(&[&[14], &cs_stack], &[], &[]);
        let table = CffTable::parse(&cff_stack, 1000).expect("header valid");
        assert!(!table.collect_glyph_edges(&cff_stack, 1, Affine2d::IDENTITY, &mut edges));

        // 3. Exponential subroutine op-budget bomb (8 levels of 4x fan-out = 65536 ops > MAX_CFF_OPS).
        let mut subrs: Vec<Vec<u8>> = Vec::new();
        for level in 0..8i32 {
            let mut s = Vec::new();
            if level < 7 {
                let target = (level + 1) - 107;
                for _ in 0..4 {
                    encode_cff_int(target, &mut s);
                    s.push(10); // callsubr
                }
            }
            s.push(11); // return
            subrs.push(s);
        }
        let subr_refs: Vec<&[u8]> = subrs.iter().map(Vec::as_slice).collect();
        let mut cs_bomb = Vec::new();
        encode_cff_int(-107, &mut cs_bomb);
        cs_bomb.push(10);
        cs_bomb.push(14);
        let cff_bomb = build_synthetic_cff_table(&[&[14], &cs_bomb], &[], &subr_refs);
        let table = CffTable::parse(&cff_bomb, 1000).expect("header valid");
        assert!(!table.collect_glyph_edges(&cff_bomb, 1, Affine2d::IDENTITY, &mut edges));

        // 4. Truncated / malformed CFF headers & INDEX tables.
        assert!(CffTable::parse(&[], 1000).is_none());
        assert!(CffTable::parse(&[2, 0, 4, 1], 1000).is_none()); // CFF2 major=2 rejected
        assert!(CffTable::parse(&[1, 0, 2, 1], 1000).is_none()); // hdrSize < 4
        assert!(CffTable::parse(&[1, 0, 4, 9], 1000).is_none()); // offSize > 4

        // 5. Regression: BCD real `1.8446744073709552E19` (== usize::MAX as f64) as CharStrings
        //    offset must be rejected cleanly without integer overflow panic in `read_u16_be`.
        let bcd_usize_max: &[u8] = &[
            30, // BCD real op
            0x1A, 0x84, 0x46, 0x74, 0x40, 0x73, 0x70, 0x95, 0x52, 0xB1, 0x9F,
            17, // CharStrings op
        ];
        let mut crafted = vec![1u8, 0, 4, 1];
        crafted.extend_from_slice(&build_cff_index(&[b"OverflowOTF"]));
        crafted.extend_from_slice(&build_cff_index(&[bcd_usize_max]));
        crafted.extend_from_slice(&build_cff_index(&[])); // String INDEX
        crafted.extend_from_slice(&build_cff_index(&[])); // Global Subr INDEX
        assert!(CffTable::parse(&crafted, 1000).is_none());

        // 6. Regression: extreme & overflowing coordinates from Type 2 arithmetic must not panic
        //    when rasterized through `TrueTypeFont` + `TileFramebuffer`.
        //    Build `rmoveto(-1e12, -1e12); rlineto(2e12, 2e12); endchar` via `mul` (`12 24`).
        let mut cs_extreme = Vec::new();
        // Push -1e12 = -(10000 * 10000 * 10000)
        for _ in 0..2 {
            encode_cff_int(-10_000, &mut cs_extreme);
            encode_cff_int(10_000, &mut cs_extreme);
            cs_extreme.extend_from_slice(&[12, 24]); // -1e8
            encode_cff_int(10_000, &mut cs_extreme);
            cs_extreme.extend_from_slice(&[12, 24]); // -1e12
        }
        cs_extreme.push(21); // rmoveto(-1e12, -1e12)
        for _ in 0..2 {
            encode_cff_int(20_000, &mut cs_extreme);
            encode_cff_int(10_000, &mut cs_extreme);
            cs_extreme.extend_from_slice(&[12, 24]); // 2e8
            encode_cff_int(10_000, &mut cs_extreme);
            cs_extreme.extend_from_slice(&[12, 24]); // 2e12
        }
        cs_extreme.push(5); // rlineto(+2e12, +2e12)
        cs_extreme.push(14); // endchar

        // Also build `cur + dx -> f32::INFINITY` via repeated squaring + rmoveto + rlineto.
        let mut cs_inf = Vec::new();
        encode_cff_int(30_000, &mut cs_inf);
        for _ in 0..3 {
            cs_inf.extend_from_slice(&[12, 27]); // dup
            cs_inf.extend_from_slice(&[12, 24]); // mul -> 9e8 -> 8.1e17 -> 6.5e35
        }
        encode_cff_int(400, &mut cs_inf);
        cs_inf.extend_from_slice(&[12, 24]); // ~2.6e38 (finite)
        cs_inf.extend_from_slice(&[12, 27]); // dup
        cs_inf.push(21); // rmoveto(2.6e38, 2.6e38)
        encode_cff_int(30_000, &mut cs_inf);
        for _ in 0..3 {
            cs_inf.extend_from_slice(&[12, 27]);
            cs_inf.extend_from_slice(&[12, 24]);
        }
        encode_cff_int(400, &mut cs_inf);
        cs_inf.extend_from_slice(&[12, 24]); // ~2.6e38
        cs_inf.extend_from_slice(&[12, 27]); // dup
        cs_inf.push(5); // rlineto -> cur + dx overflows to +inf
        cs_inf.push(14);

        let cff_ext = build_synthetic_cff_table(&[&[14], &cs_extreme, &cs_inf], &[], &[]);
        let otto_ext = build_synthetic_otto_sfnt(&cff_ext, 3);
        let font_ext = TrueTypeFont::from_bytes(otto_ext).expect("parse extreme CFF");
        let mut fb = TileFramebuffer::new(64, 64, RgbaColor::WHITE);
        fb.draw_text_styled(4.0, 4.0, "AB", RgbaColor::BLACK, 32.0, Some(&font_ext));
    }

    #[test]
    fn renders_cid_keyed_cff_with_fdarray_fdselect_and_flex1_variants() {
        // Test CID-keyed CFF font with FDArray + FDSelect Format 3 + per-FD local subr + hflex1/flex1.
        let mut fd1_subr0 = Vec::new();
        // Draw bottom bow via hflex1 (9 args) + top bow via flex1 (11 args)
        for v in [50, 10, 100, 10, 100, 100, 50, -10, 100] {
            encode_cff_int(v, &mut fd1_subr0);
        }
        fd1_subr0.extend_from_slice(&[12, 36]); // hflex1 -> +500x, 0y
        encode_cff_int(500, &mut fd1_subr0);
        fd1_subr0.push(7); // vlineto +500y
        for v in [-50, -5, -100, -5, -100, 0, -100, 5, -100, 5, -50] {
            encode_cff_int(v, &mut fd1_subr0);
        }
        fd1_subr0.extend_from_slice(&[12, 37]); // flex1 -> -500x, 0y
        fd1_subr0.push(11); // return

        let mut cs1 = Vec::new();
        encode_cff_int(50, &mut cs1);
        encode_cff_int(50, &mut cs1);
        cs1.push(21); // rmoveto
        encode_cff_int(-107, &mut cs1);
        cs1.push(10); // callsubr (resolves through FD 1's Private DICT Subrs!)
        cs1.push(14); // endchar

        let header = [1u8, 0, 4, 1];
        let name_idx = build_cff_index(&[b"CidOTF"]);
        let string_idx = build_cff_index(&[]);
        let gsubr_idx = build_cff_index(&[]);
        let cs_idx = build_cff_index(&[&[14u8], &cs1]);
        let fd1_lsubr_idx = build_cff_index(&[&fd1_subr0]);

        // FDSelect Format 3: 2 ranges: [0..1) -> FD 0, [1..2) -> FD 1, sentinel = 2
        let mut fd_select = vec![3u8]; // format 3
        fd_select.extend_from_slice(&2u16.to_be_bytes());
        fd_select.extend_from_slice(&0u16.to_be_bytes());
        fd_select.push(0);
        fd_select.extend_from_slice(&1u16.to_be_bytes());
        fd_select.push(1);
        fd_select.extend_from_slice(&2u16.to_be_bytes()); // sentinel

        // Private DICT for FD 1 (pointing to local subrs immediately after it)
        let mut fd1_priv = Vec::new();
        let mut rel = 4usize;
        for _ in 0..3 {
            fd1_priv.clear();
            encode_cff_int(rel as i32, &mut fd1_priv);
            fd1_priv.push(19);
            rel = fd1_priv.len();
        }

        // Solve Top DICT + FDArray offsets iteratively.
        let mut top_len = 0usize;
        let mut fda_len = 0usize;
        let mut cff = Vec::new();
        for _ in 0..6 {
            let top_idx_len = 2 + 1 + 2 + top_len;
            let cs_off = header.len() + name_idx.len() + top_idx_len + string_idx.len() + gsubr_idx.len();
            let fds_off = cs_off + cs_idx.len();
            let fda_off = fds_off + fd_select.len();
            let priv1_off = fda_off + fda_len;

            let fd0_dict: Vec<u8> = Vec::new();
            let mut fd1_dict = Vec::new();
            encode_cff_int(fd1_priv.len() as i32, &mut fd1_dict);
            encode_cff_int(priv1_off as i32, &mut fd1_dict);
            fd1_dict.push(18); // Private

            let fda_idx = build_cff_index(&[&fd0_dict, &fd1_dict]);

            let mut top_dict = Vec::new();
            encode_cff_int(cs_off as i32, &mut top_dict);
            top_dict.push(17); // CharStrings
            encode_cff_int(fda_off as i32, &mut top_dict);
            top_dict.extend_from_slice(&[12, 36]); // FDArray
            encode_cff_int(fds_off as i32, &mut top_dict);
            top_dict.extend_from_slice(&[12, 37]); // FDSelect

            if top_dict.len() == top_len && fda_idx.len() == fda_len {
                let top_idx = build_cff_index(&[&top_dict]);
                cff.clear();
                cff.extend_from_slice(&header);
                cff.extend_from_slice(&name_idx);
                cff.extend_from_slice(&top_idx);
                cff.extend_from_slice(&string_idx);
                cff.extend_from_slice(&gsubr_idx);
                assert_eq!(cff.len(), cs_off);
                cff.extend_from_slice(&cs_idx);
                assert_eq!(cff.len(), fds_off);
                cff.extend_from_slice(&fd_select);
                assert_eq!(cff.len(), fda_off);
                cff.extend_from_slice(&fda_idx);
                assert_eq!(cff.len(), priv1_off);
                cff.extend_from_slice(&fd1_priv);
                cff.extend_from_slice(&fd1_lsubr_idx);
                break;
            }
            top_len = top_dict.len();
            fda_len = fda_idx.len();
        }
        assert!(!cff.is_empty());

        let otto = build_synthetic_otto_sfnt(&cff, 2);
        let font = TrueTypeFont::from_bytes(otto).expect("parse CID-keyed OTTO");
        assert!(font.is_cff());
        let mut fb = TileFramebuffer::new(80, 80, RgbaColor::WHITE);
        fb.draw_text_styled(8.0, 8.0, "A", RgbaColor::BLACK, 48.0, Some(&font));
        let inked = fb
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|p| p[0] < 128)
            .count();
        assert!(inked >= 200, "expected >= 200 inked CID CFF pixels, got {inked}");
    }

    #[test]
    fn renders_real_system_otf_font_when_installed() {
        let path = Path::new("/usr/share/fonts/opentype/urw-base35/NimbusSans-Regular.otf");
        if !path.is_file() {
            return;
        }
        let font = TrueTypeFont::from_file(path).expect("parse real system .otf");
        assert!(font.is_cff());
        let metrics = SfntFontMetrics::from_sfnt_bytes(font.sfnt_bytes()).expect("OTTO metrics");
        assert!(metrics.is_cff());

        let mut fb = TileFramebuffer::new(320, 64, RgbaColor::WHITE);
        fb.draw_text_styled(
            12.0,
            12.0,
            "OpenType CFF OK 0123",
            RgbaColor::BLACK,
            24.0,
            Some(&font),
        );
        let inked = fb
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[0] < 200)
            .count();
        assert!(inked >= 200, "expected real .otf inked pixels, got {inked}");
    }
}
