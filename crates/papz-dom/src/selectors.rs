//! CSS Selectors Level 4 matcher (`>`, `+`, `~`, descendant, `:not`, `:nth-child`,
//! `:first-child`, `:last-child`, `:checked`, `:disabled`, `[attr^=...]`) with ancestor Bloom filter
//! stack `AncestorBloom` fast-rejection, plus WHATWG HTML5 character-reference decoding.

use crate::{ArenaDom, FLAG_ALIVE, FLAG_TEXT, NONE_ID};
use papz_math::{fast_hash_ascii_ci, AncestorBloom};

/// Splits a single selector chain (`main > ul.nav + div.card:nth-child(2n + 1)`) into
/// combinator-separated compound tokens without splitting inside `[...]` or `(...)`.
#[must_use]
pub fn tokenize_selector_chain(chain: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;

    for ch in chain.chars() {
        match ch {
            '[' => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur.push(ch);
            }
            '(' => {
                paren_depth += 1;
                cur.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(ch);
            }
            '>' | '+' | '~' if bracket_depth == 0 && paren_depth == 0 => {
                if !cur.trim().is_empty() {
                    tokens.push(cur.trim().to_string());
                }
                cur.clear();
                tokens.push(ch.to_string());
            }
            c if c.is_ascii_whitespace() && bracket_depth == 0 && paren_depth == 0 => {
                if !cur.trim().is_empty() {
                    tokens.push(cur.trim().to_string());
                    cur.clear();
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        tokens.push(cur.trim().to_string());
    }
    tokens
}

pub fn matches_selector_chain(
    dom: &ArenaDom,
    node: u32,
    bloom: AncestorBloom,
    parts: &[String],
) -> bool {
    let Some(last) = parts.last() else {
        return false;
    };
    if matches!(last.as_str(), ">" | "+" | "~") || !matches_compound(dom, node, last) {
        return false;
    }
    if parts.len() == 1 {
        return true;
    }

    // Fast ancestor Bloom filter pre-check ONLY on tokens followed by an ancestor/parent relation
    // (never pre-rejecting sibling `+` or `~` targets!).
    let has_sibling_combinator = parts.iter().any(|p| p == "+" || p == "~");
    if !has_sibling_combinator {
        for tok in &parts[..parts.len() - 1] {
            if tok != ">" {
                if let Some(hash) = simple_bloom_token_hash(tok) {
                    if !bloom.might_contain_hash(hash) {
                        return false;
                    }
                }
            }
        }
    }

    match_chain_step(dom, node, &parts[..parts.len() - 1])
}

fn match_chain_step(dom: &ArenaDom, current: u32, prefix: &[String]) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let last_idx = prefix.len() - 1;
    let tail = prefix[last_idx].as_str();
    match tail {
        ">" => {
            if last_idx == 0 {
                return false;
            }
            let target = &prefix[last_idx - 1];
            let p = dom.slots[current as usize].parent;
            p != 0
                && p != NONE_ID
                && matches_compound(dom, p, target)
                && match_chain_step(dom, p, &prefix[..last_idx - 1])
        }
        "+" => {
            if last_idx == 0 {
                return false;
            }
            let target = &prefix[last_idx - 1];
            let Some(prev_el) = prev_element_sibling(dom, current) else {
                return false;
            };
            matches_compound(dom, prev_el, target)
                && match_chain_step(dom, prev_el, &prefix[..last_idx - 1])
        }
        "~" => {
            if last_idx == 0 {
                return false;
            }
            let target = &prefix[last_idx - 1];
            let mut sib_opt = prev_element_sibling(dom, current);
            while let Some(sib) = sib_opt {
                if matches_compound(dom, sib, target)
                    && match_chain_step(dom, sib, &prefix[..last_idx - 1])
                {
                    return true;
                }
                sib_opt = prev_element_sibling(dom, sib);
            }
            false
        }
        compound => {
            let mut anc = dom.slots[current as usize].parent;
            while anc != 0 && anc != NONE_ID {
                if matches_compound(dom, anc, compound)
                    && match_chain_step(dom, anc, &prefix[..last_idx])
                {
                    return true;
                }
                anc = dom.slots[anc as usize].parent;
            }
            false
        }
    }
}

fn prev_element_sibling(dom: &ArenaDom, node: u32) -> Option<u32> {
    let mut cur = dom.slots.get(node as usize)?.prev_sibling;
    while cur != NONE_ID {
        let s = dom.slots[cur as usize];
        if (s.flags & FLAG_ALIVE) != 0 && (s.flags & FLAG_TEXT) == 0 {
            return Some(cur);
        }
        cur = s.prev_sibling;
    }
    None
}

fn next_element_sibling(dom: &ArenaDom, node: u32) -> Option<u32> {
    let mut cur = dom.slots.get(node as usize)?.next_sibling;
    while cur != NONE_ID {
        let s = dom.slots[cur as usize];
        if (s.flags & FLAG_ALIVE) != 0 && (s.flags & FLAG_TEXT) == 0 {
            return Some(cur);
        }
        cur = s.next_sibling;
    }
    None
}

fn element_child_index_1based(dom: &ArenaDom, node: u32) -> usize {
    let mut idx = 1usize;
    let mut cur = node;
    while let Some(prev) = prev_element_sibling(dom, cur) {
        idx += 1;
        cur = prev;
    }
    idx
}

pub fn matches_compound(dom: &ArenaDom, node: u32, compound: &str) -> bool {
    if compound == "*" {
        return true;
    }

    // 1. Evaluate `:not(...)`, `:is(...)`, and `:where(...)` functional pseudo-classes.
    let mut cleaned = compound.to_string();
    while let Some(not_idx) = cleaned.find(":not(") {
        let after = &cleaned[not_idx + 5..];
        let Some(end_paren) = find_matching_paren(after) else {
            return false;
        };
        let negated_list = &after[..end_paren];
        if negated_list
            .split(',')
            .any(|part| matches_compound(dom, node, part.trim()))
        {
            return false;
        }
        cleaned.replace_range(not_idx..not_idx + 5 + end_paren + 1, "");
    }
    for func in [":is(", ":where("] {
        while let Some(idx) = cleaned.find(func) {
            let after = &cleaned[idx + func.len()..];
            let Some(end_paren) = find_matching_paren(after) else {
                return false;
            };
            let list = &after[..end_paren];
            if !list
                .split(',')
                .any(|part| matches_compound(dom, node, part.trim()))
            {
                return false;
            }
            cleaned.replace_range(idx..idx + func.len() + end_paren + 1, "");
        }
    }
    if cleaned.is_empty() {
        return true;
    }

    // 2. Evaluate `[attr...]` predicates and strip them out.
    while let Some(b_start) = cleaned.find('[') {
        let after = &cleaned[b_start + 1..];
        let Some(b_end) = after.find(']') else {
            return false;
        };
        let pred = &after[..b_end];
        if !matches_attr_predicate(dom, node, pred) {
            return false;
        }
        cleaned.replace_range(b_start..b_start + 1 + b_end + 1, "");
    }

    // 3. Evaluate pseudo-classes (`:first-child`, `:nth-child(...)`, `:checked`, etc.).
    while let Some(colon_idx) = cleaned.find(':') {
        if cleaned[colon_idx..].starts_with("::") {
            // Pseudo-element (`::before`/`::after`) does not match real DOM element box directly.
            return false;
        }
        let after = &cleaned[colon_idx + 1..];
        let (pseudo_expr, consumed_len) = if let Some(open_p) = after.find('(') {
            let before_p = &after[..open_p];
            if before_p.contains([':', '#', '.']) {
                let end = find_ident_end(after);
                (&after[..end], 1 + end)
            } else if let Some(close_p) = find_matching_paren(&after[open_p + 1..]) {
                let total = open_p + 1 + close_p + 1;
                (&after[..total], 1 + total)
            } else {
                return false;
            }
        } else {
            let end = find_ident_end(after);
            (&after[..end], 1 + end)
        };
        if !matches_pseudo_class(dom, node, pseudo_expr) {
            return false;
        }
        cleaned.replace_range(colon_idx..colon_idx + consumed_len, "");
    }

    // 4. Match remaining `tag#id.cls1.cls2`.
    let rem = cleaned.as_str();
    let bytes = rem.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let kind = bytes[i];
        let start = usize::from(kind == b'#' || kind == b'.') + i;
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'#' && bytes[end] != b'.' {
            end += 1;
        }
        let ident = &rem[start..end];
        if kind == b'#' {
            if dom.get_attribute(node, "id").as_deref() != Some(ident) {
                return false;
            }
        } else if kind == b'.' {
            let has_cls = dom
                .get_attribute(node, "class")
                .is_some_and(|c| c.split_whitespace().any(|t| t == ident));
            if !has_cls {
                return false;
            }
        } else if !ident.is_empty()
            && ident != "*"
            && !dom.tag_name(node).eq_ignore_ascii_case(ident)
        {
            return false;
        }
        i = end;
    }
    true
}

fn matches_attr_predicate(dom: &ArenaDom, node: u32, pred: &str) -> bool {
    let Some((k_raw, v_raw)) = pred.split_once('=') else {
        return dom.get_attribute(node, pred.trim()).is_some();
    };
    let k_trim = k_raw.trim();
    let op = k_trim.chars().last().unwrap_or(' ');
    let k_clean = k_trim.trim_end_matches(['^', '$', '*', '~', '|']).trim();
    let v_trim = v_raw.trim();
    let (want_raw, case_i) = if let Some(stripped) = v_trim
        .strip_suffix(" i")
        .or_else(|| v_trim.strip_suffix(" I"))
    {
        (stripped.trim(), true)
    } else {
        (v_trim, false)
    };
    let want = want_raw.trim_matches(['"', '\'']);
    let Some(actual) = dom.get_attribute(node, k_clean) else {
        return false;
    };
    let (act_cmp, want_cmp) = if case_i {
        (actual.to_ascii_lowercase(), want.to_ascii_lowercase())
    } else {
        (actual, want.to_string())
    };
    match op {
        '^' => !want_cmp.is_empty() && act_cmp.starts_with(&want_cmp),
        '$' => !want_cmp.is_empty() && act_cmp.ends_with(&want_cmp),
        '*' => !want_cmp.is_empty() && act_cmp.contains(&want_cmp),
        '~' => !want_cmp.is_empty() && act_cmp.split_whitespace().any(|w| w == want_cmp),
        '|' => act_cmp == want_cmp || act_cmp.starts_with(&format!("{want_cmp}-")),
        _ => act_cmp == want_cmp,
    }
}

fn matches_pseudo_class(dom: &ArenaDom, node: u32, expr: &str) -> bool {
    let lc = expr.to_ascii_lowercase();
    match lc.as_str() {
        "root" => dom.tag_name(node).eq_ignore_ascii_case("html"),
        "first-child" => prev_element_sibling(dom, node).is_none(),
        "last-child" => next_element_sibling(dom, node).is_none(),
        "only-child" => {
            prev_element_sibling(dom, node).is_none() && next_element_sibling(dom, node).is_none()
        }
        "empty" => dom.slots[node as usize].first_child == NONE_ID,
        "checked" => {
            dom.checked_states.get(&node).copied().unwrap_or(false)
                || dom.get_attribute(node, "checked").is_some()
        }
        "disabled" => dom.get_attribute(node, "disabled").is_some(),
        "enabled" => dom.get_attribute(node, "disabled").is_none(),
        "hover" | "focus" | "focus-within" | "focus-visible" | "active" | "visited" => false,
        "link" | "any-link" => {
            dom.tag_name(node).eq_ignore_ascii_case("a")
                && dom.get_attribute(node, "href").is_some()
        }
        _ if lc.starts_with("nth-child(") && lc.ends_with(')') => {
            let arg = lc[10..lc.len() - 1].trim();
            let idx = element_child_index_1based(dom, node) as i32;
            eval_nth_expr(arg, idx)
        }
        _ => true,
    }
}

fn eval_nth_expr(expr: &str, index: i32) -> bool {
    let clean: String = expr.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if clean == "odd" {
        return index % 2 == 1;
    }
    if clean == "even" {
        return index % 2 == 0;
    }
    if let Some((a_str, b_str)) = clean.split_once('n') {
        let a: i32 = match a_str {
            "" | "+" => 1,
            "-" => -1,
            other => other.parse().unwrap_or(0),
        };
        let b: i32 = if b_str.is_empty() {
            0
        } else {
            b_str.parse().unwrap_or(0)
        };
        if a == 0 {
            return index == b;
        }
        let diff = index - b;
        (diff % a == 0) && (diff / a >= 0)
    } else {
        clean.parse::<i32>().is_ok_and(|n| index == n)
    }
}

fn find_matching_paren(s: &str) -> Option<usize> {
    let mut depth = 1usize;
    for (idx, ch) in s.char_indices() {
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn find_ident_end(s: &str) -> usize {
    s.find([':', '#', '.', '[']).unwrap_or(s.len())
}

fn simple_bloom_token_hash(tok: &str) -> Option<u64> {
    if tok.contains('[') || tok.contains(':') || tok == "*" {
        return None;
    }
    if !tok.starts_with('#')
        && !tok.starts_with('.')
        && !tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return None;
    }
    Some(fast_hash_ascii_ci(tok.as_bytes()))
}

/// Expands HTML5 named and decimal/hexadecimal numeric character references per WHATWG §13.2.5.72.
#[must_use]
pub fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';').filter(|&s| s <= 16) {
            let ent = &after[..semi];
            if let Some(decoded) = resolve_single_entity(ent) {
                out.push_str(decoded.as_str());
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn resolve_single_entity(ent: &str) -> Option<String> {
    let named = match ent {
        "amp" | "AMP" => Some("&"),
        "lt" | "LT" => Some("<"),
        "gt" | "GT" => Some(">"),
        "quot" | "QUOT" => Some("\""),
        "apos" => Some("'"),
        "nbsp" | "NBSP" => Some("\u{00A0}"),
        "iexcl" => Some("\u{00A1}"),
        "cent" => Some("\u{00A2}"),
        "pound" => Some("\u{00A3}"),
        "curren" => Some("\u{00A4}"),
        "yen" => Some("\u{00A5}"),
        "brvbar" => Some("\u{00A6}"),
        "sect" => Some("\u{00A7}"),
        "uml" => Some("\u{00A8}"),
        "copy" | "COPY" => Some("\u{00A9}"),
        "ordf" => Some("\u{00AA}"),
        "laquo" => Some("\u{00AB}"),
        "not" => Some("\u{00AC}"),
        "shy" => Some("\u{00AD}"),
        "reg" | "REG" => Some("\u{00AE}"),
        "macr" => Some("\u{00AF}"),
        "deg" => Some("\u{00B0}"),
        "plusmn" => Some("\u{00B1}"),
        "sup2" => Some("\u{00B2}"),
        "sup3" => Some("\u{00B3}"),
        "acute" => Some("\u{00B4}"),
        "micro" => Some("\u{00B5}"),
        "para" => Some("\u{00B6}"),
        "middot" => Some("\u{00B7}"),
        "cedil" => Some("\u{00B8}"),
        "sup1" => Some("\u{00B9}"),
        "ordm" => Some("\u{00BA}"),
        "raquo" => Some("\u{00BB}"),
        "frac14" => Some("\u{00BC}"),
        "frac12" => Some("\u{00BD}"),
        "frac34" => Some("\u{00BE}"),
        "iquest" => Some("\u{00BF}"),
        "Agrave" => Some("\u{00C0}"),
        "Aacute" => Some("\u{00C1}"),
        "Acirc" => Some("\u{00C2}"),
        "Atilde" => Some("\u{00C3}"),
        "Auml" => Some("\u{00C4}"),
        "Aring" => Some("\u{00C5}"),
        "AElig" => Some("\u{00C6}"),
        "Ccedil" => Some("\u{00C7}"),
        "Egrave" => Some("\u{00C8}"),
        "Eacute" => Some("\u{00C9}"),
        "Ecirc" => Some("\u{00CA}"),
        "Euml" => Some("\u{00CB}"),
        "Igrave" => Some("\u{00CC}"),
        "Iacute" => Some("\u{00CD}"),
        "Icirc" => Some("\u{00CE}"),
        "Iuml" => Some("\u{00CF}"),
        "ETH" => Some("\u{00D0}"),
        "Ntilde" => Some("\u{00D1}"),
        "Ograve" => Some("\u{00D2}"),
        "Oacute" => Some("\u{00D3}"),
        "Ocirc" => Some("\u{00D4}"),
        "Otilde" => Some("\u{00D5}"),
        "Ouml" => Some("\u{00D6}"),
        "times" => Some("\u{00D7}"),
        "Oslash" => Some("\u{00D8}"),
        "Ugrave" => Some("\u{00D9}"),
        "Uacute" => Some("\u{00DA}"),
        "Ucirc" => Some("\u{00DB}"),
        "Uuml" => Some("\u{00DC}"),
        "Yacute" => Some("\u{00DD}"),
        "THORN" => Some("\u{00DE}"),
        "szlig" => Some("\u{00DF}"),
        "agrave" => Some("\u{00E0}"),
        "aacute" => Some("\u{00E1}"),
        "acirc" => Some("\u{00E2}"),
        "atilde" => Some("\u{00E3}"),
        "auml" => Some("\u{00E4}"),
        "aring" => Some("\u{00E5}"),
        "aelig" => Some("\u{00E6}"),
        "ccedil" => Some("\u{00E7}"),
        "egrave" => Some("\u{00E8}"),
        "eacute" => Some("\u{00E9}"),
        "ecirc" => Some("\u{00EA}"),
        "euml" => Some("\u{00EB}"),
        "igrave" => Some("\u{00EC}"),
        "iacute" => Some("\u{00ED}"),
        "icirc" => Some("\u{00EE}"),
        "iuml" => Some("\u{00EF}"),
        "eth" => Some("\u{00F0}"),
        "ntilde" => Some("\u{00F1}"),
        "ograve" => Some("\u{00F2}"),
        "oacute" => Some("\u{00F3}"),
        "ocirc" => Some("\u{00F4}"),
        "otilde" => Some("\u{00F5}"),
        "ouml" => Some("\u{00F6}"),
        "divide" => Some("\u{00F7}"),
        "oslash" => Some("\u{00F8}"),
        "ugrave" => Some("\u{00F9}"),
        "uacute" => Some("\u{00FA}"),
        "ucirc" => Some("\u{00FB}"),
        "uuml" => Some("\u{00FC}"),
        "yacute" => Some("\u{00FD}"),
        "thorn" => Some("\u{00FE}"),
        "yuml" => Some("\u{00FF}"),
        "OElig" => Some("\u{0152}"),
        "oelig" => Some("\u{0153}"),
        "Scaron" => Some("\u{0160}"),
        "scaron" => Some("\u{0161}"),
        "Yuml" => Some("\u{0178}"),
        "fnof" => Some("\u{0192}"),
        "circ" => Some("\u{02C6}"),
        "tilde" => Some("\u{02DC}"),
        "Alpha" => Some("\u{0391}"),
        "Beta" => Some("\u{0392}"),
        "Gamma" => Some("\u{0393}"),
        "Delta" => Some("\u{0394}"),
        "Epsilon" => Some("\u{0395}"),
        "Zeta" => Some("\u{0396}"),
        "Eta" => Some("\u{0397}"),
        "Theta" => Some("\u{0398}"),
        "Iota" => Some("\u{0399}"),
        "Kappa" => Some("\u{039A}"),
        "Lambda" => Some("\u{039B}"),
        "Mu" => Some("\u{039C}"),
        "Nu" => Some("\u{039D}"),
        "Xi" => Some("\u{039E}"),
        "Omicron" => Some("\u{039F}"),
        "Pi" => Some("\u{03A0}"),
        "Rho" => Some("\u{03A1}"),
        "Sigma" => Some("\u{03A3}"),
        "Tau" => Some("\u{03A4}"),
        "Upsilon" => Some("\u{03A5}"),
        "Phi" => Some("\u{03A6}"),
        "Chi" => Some("\u{03A7}"),
        "Psi" => Some("\u{03A8}"),
        "Omega" => Some("\u{03A9}"),
        "alpha" => Some("\u{03B1}"),
        "beta" => Some("\u{03B2}"),
        "gamma" => Some("\u{03B3}"),
        "delta" => Some("\u{03B4}"),
        "epsilon" => Some("\u{03B5}"),
        "zeta" => Some("\u{03B6}"),
        "eta" => Some("\u{03B7}"),
        "theta" => Some("\u{03B8}"),
        "iota" => Some("\u{03B9}"),
        "kappa" => Some("\u{03BA}"),
        "lambda" => Some("\u{03BB}"),
        "mu" => Some("\u{03BC}"),
        "nu" => Some("\u{03BD}"),
        "xi" => Some("\u{03BE}"),
        "omicron" => Some("\u{03BF}"),
        "pi" => Some("\u{03C0}"),
        "rho" => Some("\u{03C1}"),
        "sigmaf" => Some("\u{03C2}"),
        "sigma" => Some("\u{03C3}"),
        "tau" => Some("\u{03C4}"),
        "upsilon" => Some("\u{03C5}"),
        "phi" => Some("\u{03C6}"),
        "chi" => Some("\u{03C7}"),
        "psi" => Some("\u{03C8}"),
        "omega" => Some("\u{03C9}"),
        "ensp" => Some("\u{2002}"),
        "emsp" => Some("\u{2003}"),
        "thinsp" => Some("\u{2009}"),
        "zwnj" => Some("\u{200C}"),
        "zwj" => Some("\u{200D}"),
        "lrm" => Some("\u{200E}"),
        "rlm" => Some("\u{200F}"),
        "ndash" => Some("\u{2013}"),
        "mdash" => Some("\u{2014}"),
        "lsquo" => Some("\u{2018}"),
        "rsquo" => Some("\u{2019}"),
        "sbquo" => Some("\u{201A}"),
        "ldquo" => Some("\u{201C}"),
        "rdquo" => Some("\u{201D}"),
        "bdquo" => Some("\u{201E}"),
        "dagger" => Some("\u{2020}"),
        "Dagger" => Some("\u{2021}"),
        "bull" => Some("\u{2022}"),
        "hellip" => Some("\u{2026}"),
        "permil" => Some("\u{2030}"),
        "prime" => Some("\u{2032}"),
        "Prime" => Some("\u{2033}"),
        "lsaquo" => Some("\u{2039}"),
        "rsaquo" => Some("\u{203A}"),
        "oline" => Some("\u{203E}"),
        "euro" => Some("\u{20AC}"),
        "trade" | "TRADE" => Some("\u{2122}"),
        "larr" => Some("\u{2190}"),
        "uarr" => Some("\u{2191}"),
        "rarr" => Some("\u{2192}"),
        "darr" => Some("\u{2193}"),
        "harr" => Some("\u{2194}"),
        "crarr" => Some("\u{21B5}"),
        "lArr" => Some("\u{21D0}"),
        "uArr" => Some("\u{21D1}"),
        "rArr" => Some("\u{21D2}"),
        "dArr" => Some("\u{21D3}"),
        "hArr" => Some("\u{21D4}"),
        "forall" => Some("\u{2200}"),
        "part" => Some("\u{2202}"),
        "exist" => Some("\u{2203}"),
        "empty" => Some("\u{2205}"),
        "nabla" => Some("\u{2207}"),
        "isin" => Some("\u{2208}"),
        "notin" => Some("\u{2209}"),
        "ni" => Some("\u{220B}"),
        "prod" => Some("\u{220F}"),
        "sum" => Some("\u{2211}"),
        "minus" => Some("\u{2212}"),
        "lowast" => Some("\u{2217}"),
        "radic" => Some("\u{221A}"),
        "prop" => Some("\u{221D}"),
        "infin" => Some("\u{221E}"),
        "ang" => Some("\u{2220}"),
        "and" => Some("\u{2227}"),
        "or" => Some("\u{2228}"),
        "cap" => Some("\u{2229}"),
        "cup" => Some("\u{222A}"),
        "int" => Some("\u{222B}"),
        "there4" => Some("\u{2234}"),
        "sim" => Some("\u{223C}"),
        "cong" => Some("\u{2245}"),
        "asymp" => Some("\u{2248}"),
        "ne" => Some("\u{2260}"),
        "equiv" => Some("\u{2261}"),
        "le" => Some("\u{2264}"),
        "ge" => Some("\u{2265}"),
        "sub" => Some("\u{2282}"),
        "sup" => Some("\u{2283}"),
        "nsub" => Some("\u{2284}"),
        "sube" => Some("\u{2286}"),
        "supe" => Some("\u{2287}"),
        "oplus" => Some("\u{2295}"),
        "otimes" => Some("\u{2297}"),
        "perp" => Some("\u{22A5}"),
        "sdot" => Some("\u{22C5}"),
        "loz" => Some("\u{25CA}"),
        "spades" => Some("\u{2660}"),
        "clubs" => Some("\u{2663}"),
        "hearts" => Some("\u{2665}"),
        "diams" => Some("\u{2666}"),
        "Tab" => Some("\t"),
        "NewLine" => Some("\n"),
        "sol" => Some("/"),
        "bsol" => Some("\\"),
        "colon" => Some(":"),
        "semi" => Some(";"),
        "comma" => Some(","),
        "period" => Some("."),
        "excl" => Some("!"),
        "quest" => Some("?"),
        "lpar" => Some("("),
        "rpar" => Some(")"),
        "lsqb" => Some("["),
        "rsqb" => Some("]"),
        "lcub" => Some("{"),
        "rcub" => Some("}"),
        "num" => Some("#"),
        "dollar" => Some("$"),
        "percnt" => Some("%"),
        "commat" => Some("@"),
        "ast" => Some("*"),
        "plus" => Some("+"),
        "equals" => Some("="),
        "lowbar" => Some("_"),
        "verbar" => Some("|"),
        _ => None,
    };
    if let Some(s) = named {
        return Some(s.to_string());
    }
    let code_opt = if let Some(hex) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if let Some(dec) = ent.strip_prefix('#') {
        dec.parse::<u32>().ok()
    } else {
        None
    };
    code_opt.map(|cp| {
        const C1_MAP: [char; 32] = [
            '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
            '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
            '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
            '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
            '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
        ];
        if cp == 0 || (0xD800..=0xDFFF).contains(&cp) || cp > 0x10_FFFF {
            "\u{FFFD}".to_string()
        } else if (0x80..=0x9F).contains(&cp) {
            C1_MAP[(cp - 0x80) as usize].to_string()
        } else {
            char::from_u32(cp).unwrap_or('\u{FFFD}').to_string()
        }
    })
}
