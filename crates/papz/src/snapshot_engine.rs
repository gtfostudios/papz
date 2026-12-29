//! Accessibility tree snapshotter, distiller, YAML renderer, and element `ref` resolver.
//! Contract: mirrors Playwright MCP's compact YAML format (`- button "Save" [ref=e5]`).

use crate::cdp::CdpClient;
use crate::engine::BrowserEngine;
use anyhow::{anyhow, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct SnapshotOptions {
    pub target: Option<String>,
    pub max_depth: Option<usize>,
    pub boxes: bool,
    pub preserve_refs: bool,
    pub include_hidden: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RawChild {
    Text(String),
    Node(Box<RawAriaNode>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawAriaNode {
    pub role: String,
    #[serde(default)]
    pub name: String,
    pub r#ref: Option<String>,
    pub level: Option<u32>,
    pub checked: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    pub expanded: Option<bool>,
    #[serde(default)]
    pub selected: bool,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub pointer: bool,
    pub url: Option<String>,
    pub value: Option<String>,
    pub placeholder: Option<String>,
    pub r#box: Option<[i32; 4]>,
    #[serde(default)]
    pub children: Vec<RawChild>,
}

/// Compact in-page walker executed via `Runtime.evaluate`.
/// Assigns stable short refs (`e1..eN`) in `window.__cdpMcpRefs` (WeakRef-free Map reset per snapshot)
/// and returns raw JSON for Rust-side distillation and YAML rendering.
const SNAPSHOT_EXTRACTOR_JS: &str = r#"
((opts) => {
  const refs = new Map();
  let nextId = 1;
  const assignRef = (el) => {
    const id = 'e' + (nextId++);
    refs.set(id, el);
    return id;
  };

  const INTERACTIVE_ROLES = new Set([
    'button','link','textbox','searchbox','checkbox','radio','combobox','listbox',
    'option','menuitem','menuitemcheckbox','menuitemradio','tab','switch','slider',
    'spinbutton','treeitem','gridcell'
  ]);
  const LANDMARK_OR_STRUCT = new Set([
    'heading','navigation','main','banner','contentinfo','complementary','form',
    'region','search','dialog','alertdialog','alert','status','table','row',
    'columnheader','rowheader','cell','list','listitem','img','figure','article',
    'blockquote','code','separator','tablist','tabpanel','menu','menubar','toolbar',
    'tree','group','progressbar','iframe'
  ]);

  const implicitRole = (el) => {
    const explicit = el.getAttribute('role');
    if (explicit) {
      const first = explicit.trim().split(/\s+/)[0].toLowerCase();
      if (first) return first;
    }
    const tag = el.tagName.toLowerCase();
    switch (tag) {
      case 'a': return el.hasAttribute('href') ? 'link' : 'generic';
      case 'button': case 'summary': return 'button';
      case 'h1': case 'h2': case 'h3': case 'h4': case 'h5': case 'h6': return 'heading';
      case 'input': {
        const t = (el.getAttribute('type') || 'text').toLowerCase();
        if (t === 'hidden') return 'none';
        if (t === 'checkbox') return 'checkbox';
        if (t === 'radio') return 'radio';
        if (t === 'submit' || t === 'button' || t === 'reset' || t === 'image') return 'button';
        if (t === 'search') return 'searchbox';
        if (t === 'number') return 'spinbutton';
        if (t === 'range') return 'slider';
        return 'textbox';
      }
      case 'textarea': return 'textbox';
      case 'select': return el.multiple || Number(el.size) > 1 ? 'listbox' : 'combobox';
      case 'option': return 'option';
      case 'nav': return 'navigation';
      case 'main': return 'main';
      case 'header': return 'banner';
      case 'footer': return 'contentinfo';
      case 'aside': return 'complementary';
      case 'form': return 'form';
      case 'section': return el.hasAttribute('aria-label') || el.hasAttribute('aria-labelledby') ? 'region' : 'generic';
      case 'article': return 'article';
      case 'dialog': return 'dialog';
      case 'ul': case 'ol': return 'list';
      case 'li': return 'listitem';
      case 'table': return 'table';
      case 'tr': return 'row';
      case 'th': return 'columnheader';
      case 'td': return 'cell';
      case 'img': return el.getAttribute('alt') === '' ? 'presentation' : 'img';
      case 'hr': return 'separator';
      case 'blockquote': return 'blockquote';
      case 'iframe': return 'iframe';
      case 'p': return 'paragraph';
      default: return 'generic';
    }
  };

  const normWs = (s) => (s || '').replace(/\s+/g, ' ').trim();

  const accessibleName = (el, role) => {
    const ariaLabel = el.getAttribute('aria-label');
    if (ariaLabel && ariaLabel.trim()) return normWs(ariaLabel);

    const labelledBy = el.getAttribute('aria-labelledby');
    if (labelledBy) {
      const parts = labelledBy.trim().split(/\s+/)
        .map(id => el.getRootNode().getElementById ? el.getRootNode().getElementById(id) : document.getElementById(id))
        .filter(Boolean)
        .map(n => normWs(n.innerText || n.textContent));
      if (parts.length) return normWs(parts.join(' '));
    }

    const tag = el.tagName.toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      if (el.id) {
        const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
        if (lbl) {
          const t = normWs(lbl.innerText || lbl.textContent);
          if (t) return t;
        }
      }
      const parentLbl = el.closest('label');
      if (parentLbl) {
        const clone = parentLbl.cloneNode(true);
        clone.querySelectorAll('input,textarea,select').forEach(n => n.remove());
        const t = normWs(clone.textContent);
        if (t) return t;
      }
      if (tag === 'input') {
        const ty = (el.getAttribute('type') || 'text').toLowerCase();
        if (ty === 'submit' || ty === 'button' || ty === 'reset') {
          if (el.value) return normWs(el.value);
        }
      }
      const ph = el.getAttribute('placeholder');
      if (ph && ph.trim()) return normWs(ph);
    }

    if (tag === 'img') {
      const alt = el.getAttribute('alt');
      if (alt) return normWs(alt);
    }

    if (role === 'button' || role === 'link' || role === 'heading' || role === 'option' || role === 'tab' || role === 'menuitem') {
      const t = normWs(el.innerText || el.textContent);
      if (t) return t.slice(0, 200);
    }

    const title = el.getAttribute('title');
    if (title && title.trim()) return normWs(title);
    return '';
  };

  const isHidden = (el) => {
    if (el.hidden) return true;
    const tag = el.tagName.toLowerCase();
    if (tag === 'script' || tag === 'style' || tag === 'noscript' || tag === 'template' || tag === 'head' || tag === 'meta' || tag === 'link') return true;
    if (el.getAttribute('aria-hidden') === 'true') return true;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse') return true;
    if (tag === 'input' && (el.getAttribute('type') || '').toLowerCase() === 'hidden') return true;
    return false;
  };

  const activeEl = document.activeElement;

  const visit = (node) => {
    if (node.nodeType === Node.TEXT_NODE) {
      const t = normWs(node.nodeValue);
      return t ? [t] : [];
    }
    if (node.nodeType !== Node.ELEMENT_NODE) return [];
    const el = node;
    if (isHidden(el)) return [];

    const role = implicitRole(el);
    if (role === 'none' || role === 'presentation') {
      const out = [];
      for (const ch of el.childNodes) out.push(...visit(ch));
      if (el.shadowRoot) for (const ch of el.shadowRoot.childNodes) out.push(...visit(ch));
      return out;
    }

    const cs = getComputedStyle(el);
    const pointer = cs.cursor === 'pointer' && el.parentElement && getComputedStyle(el.parentElement).cursor !== 'pointer';
    const name = accessibleName(el, role);
    const isInteractive = INTERACTIVE_ROLES.has(role) || pointer || el.tabIndex >= 0;
    const shouldRef = isInteractive || LANDMARK_OR_STRUCT.has(role);

    const children = [];
    const tag = el.tagName.toLowerCase();
    if (role !== 'textbox' && tag !== 'textarea' && tag !== 'input') {
      for (const ch of el.childNodes) children.push(...visit(ch));
      if (el.shadowRoot) {
        for (const ch of el.shadowRoot.childNodes) children.push(...visit(ch));
      }
      if (tag === 'iframe') {
        try {
          if (el.contentDocument && el.contentDocument.body) {
            children.push(...visit(el.contentDocument.body));
          }
        } catch (_) {}
      }
    }

    const item = { role, name, children };
    if (shouldRef) item.ref = assignRef(el);
    if (role === 'heading') {
      const al = el.getAttribute('aria-level');
      item.level = al ? Number(al) : Number(tag.slice(1)) || 1;
    }
    if (role === 'checkbox' || role === 'radio' || role === 'switch') {
      const ac = el.getAttribute('aria-checked');
      if (ac) item.checked = ac;
      else if ('checked' in el) item.checked = el.checked ? 'true' : 'false';
    }
    if (el.disabled || el.getAttribute('aria-disabled') === 'true') item.disabled = true;
    const exp = el.getAttribute('aria-expanded');
    if (exp === 'true' || exp === 'false') item.expanded = (exp === 'true');
    if (el.selected || el.getAttribute('aria-selected') === 'true') item.selected = true;
    if (el === activeEl && el !== document.body && el !== document.documentElement) item.active = true;
    if (pointer) item.pointer = true;
    if (role === 'link') {
      const href = el.getAttribute('href');
      if (href) item.url = href.slice(0, 200);
    }
    if ((tag === 'input' && role !== 'checkbox' && role !== 'radio' && role !== 'button') || tag === 'textarea') {
      if (el.value) item.value = String(el.value).slice(0, 200);
      const ph = el.getAttribute('placeholder');
      if (ph && ph !== name) item.placeholder = ph;
    }
    if (opts.boxes) {
      const r = el.getBoundingClientRect();
      item.box = [Math.round(r.x), Math.round(r.y), Math.round(r.width), Math.round(r.height)];
    }
    return [item];
  };

  let rootEl = document.body || document.documentElement;
  if (opts.target) {
    const prev = window.__cdpMcpRefs;
    const found = (prev && prev.get(opts.target)) || document.querySelector(opts.target);
    if (!found) return { error: 'Target element not found: ' + opts.target };
    rootEl = found;
  }

  const rootChildren = [];
  if (rootEl === document.body || rootEl === document.documentElement) {
    for (const ch of rootEl.childNodes) rootChildren.push(...visit(ch));
  } else {
    rootChildren.push(...visit(rootEl));
  }

  if (!opts.preserveRefs) {
    window.__cdpMcpRefs = refs;
  }
  return {
    root: { role: 'fragment', name: '', children: rootChildren },
    refCount: refs.size
  };
})
"#;

/// Capture and distill an accessibility tree of the active tab.
pub async fn capture_snapshot_tree(
    cdp: &CdpClient,
    sid: &str,
    opts: &SnapshotOptions,
    timeout: Duration,
) -> Result<RawAriaNode> {
    let opts_json = serde_json::to_string(&json!({
        "target": opts.target,
        "boxes": opts.boxes,
        "preserveRefs": opts.preserve_refs,
    }))?;
    let expr = format!("({SNAPSHOT_EXTRACTOR_JS})({opts_json})");

    let res = cdp
        .call(
            Some(sid),
            "Runtime.evaluate",
            json!({
                "expression": expr,
                "returnByValue": true
            }),
            timeout,
        )
        .await?;

    if let Some(exc) = res.get("exceptionDetails") {
        let desc = exc
            .pointer("/exception/description")
            .and_then(Value::as_str)
            .unwrap_or("snapshot extraction threw an exception");
        return Err(anyhow!("snapshot failed: {desc}"));
    }

    let val = res
        .pointer("/result/value")
        .ok_or_else(|| anyhow!("snapshot returned empty value"))?;
    if let Some(err) = val.get("error").and_then(Value::as_str) {
        return Err(anyhow!("{err}"));
    }

    let mut root: RawAriaNode = serde_json::from_value(val["root"].clone())?;
    distill_node(&mut root);
    Ok(root)
}

/// Protocol-agnostic ARIA snapshot capture using any `BrowserEngine` (Chromium, Firefox, WebKit).
pub async fn capture_snapshot_tree_engine(
    engine: &dyn BrowserEngine,
    tab: &str,
    opts: &SnapshotOptions,
    timeout: Duration,
) -> Result<RawAriaNode> {
    let opts_json = serde_json::to_string(&json!({
        "target": opts.target,
        "boxes": opts.boxes,
        "preserveRefs": opts.preserve_refs,
    }))?;
    let expr = format!("({SNAPSHOT_EXTRACTOR_JS})({opts_json})");

    let out = engine.evaluate(tab, &expr, false, timeout).await?;
    if let Some(desc) = out.exception {
        return Err(anyhow!("snapshot failed: {desc}"));
    }
    let val = out
        .value
        .ok_or_else(|| anyhow!("snapshot returned empty value"))?;
    if let Some(err) = val.get("error").and_then(Value::as_str) {
        return Err(anyhow!("{err}"));
    }
    let mut root: RawAriaNode = serde_json::from_value(val["root"].clone())?;
    distill_node(&mut root);
    Ok(root)
}

/// Protocol-agnostic ARIA YAML snapshot using any `BrowserEngine` (zero-JSON fast path on `Builtin`).
pub async fn capture_snapshot_yaml_engine(
    engine: &dyn BrowserEngine,
    tab: &str,
    opts: &SnapshotOptions,
    timeout: Duration,
) -> Result<String> {
    if let Some(fut) = engine.native_snapshot_yaml(
        tab,
        opts.target.as_deref(),
        opts.max_depth,
        opts.boxes,
        opts.preserve_refs,
        opts.include_hidden,
    ) {
        return fut.await;
    }
    let root = capture_snapshot_tree_engine(engine, tab, opts, timeout).await?;
    Ok(render_yaml(&root, opts.max_depth))
}

/// Capture and distill an accessibility snapshot of the active tab into Playwright-MCP YAML.
pub async fn capture_snapshot_yaml(
    cdp: &CdpClient,
    sid: &str,
    opts: &SnapshotOptions,
    timeout: Duration,
) -> Result<String> {
    let root = capture_snapshot_tree(cdp, sid, opts, timeout).await?;
    Ok(render_yaml(&root, opts.max_depth))
}

/// Distill raw ARIA tree: unwrap meaningless `generic` containers, merge adjacent text,
/// and drop text children that merely duplicate the parent's accessible name.
pub fn distill_node(node: &mut RawAriaNode) {
    let mut new_children: Vec<RawChild> = Vec::new();
    let mut text_buf: Vec<String> = Vec::new();

    let flush_text = |buf: &mut Vec<String>, out: &mut Vec<RawChild>| {
        if !buf.is_empty() {
            let joined = buf.join(" ");
            let trimmed = joined.trim();
            if !trimmed.is_empty() {
                out.push(RawChild::Text(trimmed.to_string()));
            }
            buf.clear();
        }
    };

    for child in std::mem::take(&mut node.children) {
        match child {
            RawChild::Text(t) => {
                let t = t.trim();
                if !t.is_empty() {
                    text_buf.push(t.to_string());
                }
            }
            RawChild::Node(mut child_node) => {
                distill_node(&mut child_node);
                let is_plain_generic = child_node.role == "generic"
                    && child_node.name.is_empty()
                    && !child_node.pointer
                    && !child_node.active
                    && !child_node.disabled
                    && child_node.r#box.is_none();

                if is_plain_generic {
                    if child_node.children.is_empty() {
                        continue;
                    }
                    // Unwrap plain `generic` wrapper into parent's child stream.
                    for grand in child_node.children {
                        match grand {
                            RawChild::Text(gt) => text_buf.push(gt),
                            RawChild::Node(gn) => {
                                flush_text(&mut text_buf, &mut new_children);
                                new_children.push(RawChild::Node(gn));
                            }
                        }
                    }
                } else {
                    flush_text(&mut text_buf, &mut new_children);
                    new_children.push(RawChild::Node(child_node));
                }
            }
        }
    }
    flush_text(&mut text_buf, &mut new_children);

    // Drop a lone text child that duplicates the node's own accessible name (e.g. button "Save" -> "Save").
    if !node.name.is_empty() && new_children.len() == 1 {
        if let RawChild::Text(ref t) = new_children[0] {
            if t == &node.name {
                new_children.clear();
            }
        }
    }

    node.children = new_children;
}

/// Render a distilled ARIA tree to compact Playwright-MCP-style YAML.
pub fn render_yaml(root: &RawAriaNode, max_depth: Option<usize>) -> String {
    let mut lines: Vec<String> = Vec::new();
    for child in &root.children {
        render_child(child, 0, max_depth, &mut lines);
    }
    lines.join("\n")
}

fn render_child(child: &RawChild, depth: usize, max_depth: Option<usize>, out: &mut Vec<String>) {
    if let Some(limit) = max_depth {
        if depth >= limit {
            return;
        }
    }
    let indent = "  ".repeat(depth);
    match child {
        RawChild::Text(t) => {
            out.push(format!("{indent}- text: {}", yaml_quote(t)));
        }
        RawChild::Node(n) => {
            let header = format_node_header(n);
            let mut extras: Vec<String> = Vec::new();
            if let Some(ref url) = n.url {
                extras.push(format!("{}  - /url: {}", indent, yaml_quote(url)));
            }
            if let Some(ref ph) = n.placeholder {
                extras.push(format!("{}  - /placeholder: {}", indent, yaml_quote(ph)));
            }

            // Inline single text child or textbox value when there are no sub-elements or extras.
            if n.children.is_empty() && extras.is_empty() {
                if let Some(ref val) = n.value {
                    out.push(format!("{indent}- {header}: {}", yaml_quote(val)));
                } else {
                    out.push(format!("{indent}- {header}"));
                }
                return;
            }
            if n.children.len() == 1 && extras.is_empty() && n.value.is_none() {
                if let RawChild::Text(ref t) = n.children[0] {
                    out.push(format!("{indent}- {header}: {}", yaml_quote(t)));
                    return;
                }
            }

            out.push(format!("{indent}- {header}:"));
            if let Some(ref val) = n.value {
                out.push(format!("{indent}  - /value: {}", yaml_quote(val)));
            }
            out.extend(extras);
            for ch in &n.children {
                render_child(ch, depth + 1, max_depth, out);
            }
        }
    }
}

fn format_node_header(n: &RawAriaNode) -> String {
    let mut s = n.role.clone();
    if !n.name.is_empty() {
        s.push(' ');
        s.push_str(&yaml_quote(&n.name));
    }
    if let Some(ref ch) = n.checked {
        match ch.as_str() {
            "true" => s.push_str(" [checked]"),
            "mixed" => s.push_str(" [checked=mixed]"),
            _ => {}
        }
    }
    if n.disabled {
        s.push_str(" [disabled]");
    }
    if let Some(exp) = n.expanded {
        if exp {
            s.push_str(" [expanded]");
        }
    }
    if n.active {
        s.push_str(" [active]");
    }
    if let Some(lvl) = n.level {
        s.push_str(&format!(" [level={lvl}]"));
    }
    if n.selected {
        s.push_str(" [selected]");
    }
    if let Some(ref r) = n.r#ref {
        s.push_str(&format!(" [ref={r}]"));
    }
    if n.pointer {
        s.push_str(" [cursor=pointer]");
    }
    if let Some([x, y, w, h]) = n.r#box {
        s.push_str(&format!(" [box={x},{y},{w},{h}]"));
    }
    s
}

fn yaml_quote(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "");
    format!("\"{escaped}\"")
}

/// Viewport-relative element geometry returned by `resolve_actionable_box`.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct ElementBox {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl ElementBox {
    pub fn center(&self) -> (f64, f64) {
        (self.x + self.width / 2.0, self.y + self.height / 2.0)
    }
}

/// Extract element target identifier, supporting both classic `ref` and upstream `target`.
pub fn extract_target_arg(args: &Value) -> Option<&str> {
    args.get("ref")
        .or_else(|| args.get("target"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
}

/// Capture a snapshot of the active tab plus any auto-attached cross-origin iframe (OOPIF) sessions.
pub async fn capture_snapshot_with_oopifs(
    cdp: &CdpClient,
    sid: &str,
    child_sessions: &[(String, String)],
    opts: &SnapshotOptions,
    timeout: Duration,
) -> Result<String> {
    let mut main_yaml = capture_snapshot_yaml(cdp, sid, opts, timeout).await?;
    if opts.target.is_some() || child_sessions.is_empty() {
        return Ok(main_yaml);
    }

    let child_opts = SnapshotOptions {
        target: None,
        max_depth: opts.max_depth,
        boxes: opts.boxes,
        preserve_refs: true,
        include_hidden: opts.include_hidden,
    };
    for (child_sid, url) in child_sessions {
        if let Ok(sub_yaml) = capture_snapshot_yaml(
            cdp,
            child_sid,
            &child_opts,
            Duration::from_secs(3).min(timeout),
        )
        .await
        {
            let trimmed = sub_yaml.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !main_yaml.is_empty() {
                main_yaml.push('\n');
            }
            main_yaml.push_str(&format!("- iframe {} [oopif]:\n", yaml_quote(url)));
            for line in trimmed.lines() {
                main_yaml.push_str("  ");
                main_yaml.push_str(line);
                main_yaml.push('\n');
            }
            if main_yaml.ends_with('\n') {
                main_yaml.pop();
            }
        }
    }
    Ok(main_yaml)
}

/// Strip volatile `[ref=eN]` tokens for structural snapshot diff comparisons.
fn normalize_ref_tokens(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find(" [ref=e") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 7..];
        if let Some(close) = after.find(']') {
            rest = &after[close + 1..];
        } else {
            out.push_str(&rest[pos..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Compute a token-lean structural diff between previous and current snapshot YAML.
/// Preserves YAML ancestor paths for changed/added lines while omitting unchanged subtrees.
pub fn diff_snapshot_yaml(prev: &str, curr: &str) -> String {
    use std::collections::HashSet;

    let prev_norm: HashSet<String> = prev.lines().map(normalize_ref_tokens).collect();
    let curr_lines: Vec<&str> = curr.lines().collect();
    let curr_norm: HashSet<String> = curr_lines.iter().map(|l| normalize_ref_tokens(l)).collect();

    let removed_count = prev
        .lines()
        .filter(|l| !curr_norm.contains(&normalize_ref_tokens(l)))
        .count();

    let mut changed_indices = Vec::new();
    for (i, line) in curr_lines.iter().enumerate() {
        if !prev_norm.contains(&normalize_ref_tokens(line)) {
            changed_indices.push(i);
        }
    }

    if changed_indices.is_empty() && removed_count == 0 {
        return "No changes since previous snapshot.".to_string();
    }

    let indents: Vec<usize> = curr_lines
        .iter()
        .map(|l| l.len() - l.trim_start().len())
        .collect();
    let mut include: HashSet<usize> = HashSet::new();
    for &idx in &changed_indices {
        include.insert(idx);
        let mut cur_indent = indents[idx];
        for a in (0..idx).rev() {
            if cur_indent == 0 {
                break;
            }
            if indents[a] < cur_indent {
                include.insert(a);
                cur_indent = indents[a];
            }
        }
    }

    let mut out = Vec::new();
    let mut ordered: Vec<usize> = include.into_iter().collect();
    ordered.sort_unstable();
    let changed_set: HashSet<usize> = changed_indices.into_iter().collect();
    for idx in ordered {
        let prefix = if changed_set.contains(&idx) {
            "+ "
        } else {
            "  "
        };
        out.push(format!("{prefix}{}", curr_lines[idx]));
    }
    if removed_count > 0 {
        out.push(format!(
            "# ({removed_count} line(s) removed since previous snapshot)"
        ));
    }
    out.join("\n")
}

/// Truncate a snapshot cleanly on a line boundary to enforce an LLM token/char budget.
pub fn truncate_snapshot_budget(yaml: &str, max_chars: usize) -> String {
    if yaml.chars().count() <= max_chars {
        return yaml.to_string();
    }
    let mut out = String::new();
    let mut used = 0usize;
    for line in yaml.lines() {
        let needed = line.chars().count() + usize::from(!out.is_empty());
        if used + needed > max_chars && !out.is_empty() {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
            used += 1;
        }
        out.push_str(line);
        used += line.chars().count();
    }
    let omitted = yaml.chars().count().saturating_sub(used);
    out.push_str(&format!(
        "\n# ... [truncated {omitted} chars; use depth, target, diff: true, or browser_find to narrow]"
    ));
    out
}

/// Poll until `target` (`eN` ref or CSS selector, piercing open Shadow DOM) is connected, visible, enabled,
/// scrolled into view, and has a non-zero bounding box.
pub async fn resolve_actionable_box(
    cdp: &CdpClient,
    sid: &str,
    target: &str,
    require_enabled: bool,
    timeout: Duration,
) -> Result<ElementBox> {
    let target_lit = serde_json::to_string(target)?;
    let check_enabled = if require_enabled { "true" } else { "false" };
    let expr = format!(
        "(() => {{ \
            const t = {target_lit}; \
            const refs = window.__cdpMcpRefs; \
            const deepQuery = (root, sel) => {{ \
                try {{ const hit = root.querySelector(sel); if (hit) return hit; }} catch (_) {{ return null; }} \
                for (const node of root.querySelectorAll('*')) {{ \
                    if (node.shadowRoot) {{ \
                        const nested = deepQuery(node.shadowRoot, sel); \
                        if (nested) return nested; \
                    }} \
                }} \
                return null; \
            }}; \
            const el = (refs && refs.get(t)) || deepQuery(document, t); \
            if (!el || !el.isConnected) return {{ err: 'not_found' }}; \
            if ({check_enabled} && (el.disabled || el.getAttribute('aria-disabled') === 'true')) return {{ err: 'disabled' }}; \
            const cs = getComputedStyle(el); \
            if (cs.display === 'none' || cs.visibility === 'hidden') return {{ err: 'hidden' }}; \
            el.scrollIntoView({{ block: 'center', inline: 'center', behavior: 'instant' }}); \
            const r = el.getBoundingClientRect(); \
            if (r.width <= 0 || r.height <= 0) return {{ err: 'zero_box' }}; \
            return {{ box: {{ x: r.x, y: r.y, width: r.width, height: r.height }} }}; \
        }})()"
    );

    let deadline = Instant::now() + timeout;
    let mut last_reason = "not_found".to_string();

    loop {
        let res = cdp
            .call(
                Some(sid),
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                Duration::from_secs(5).min(timeout),
            )
            .await?;

        if let Some(val) = res.pointer("/result/value") {
            if let Some(b) = val.get("box") {
                let parsed: ElementBox = serde_json::from_value(b.clone())?;
                return Ok(parsed);
            }
            if let Some(err) = val.get("err").and_then(Value::as_str) {
                last_reason = err.to_string();
            }
        }

        if Instant::now() >= deadline {
            return Err(anyhow!(
                "Element '{target}' not actionable within {}ms (last state: {last_reason}). Take a fresh browser_snapshot to refresh refs.",
                timeout.as_millis()
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Protocol-agnostic actionable bounding-box polling using any `BrowserEngine`.
pub async fn resolve_actionable_box_engine(
    engine: &dyn BrowserEngine,
    tab: &str,
    target: &str,
    require_enabled: bool,
    timeout: Duration,
) -> Result<ElementBox> {
    if let Some(fut) = engine.native_actionable_box(tab, target, require_enabled) {
        let (x, y, width, height) = fut.await?;
        return Ok(ElementBox {
            x,
            y,
            width,
            height,
        });
    }
    let target_lit = serde_json::to_string(target)?;
    let expr = format!(
        "(() => {{ \
            const t = {target_lit}; \
            const deepQuery = (root, sel) => {{ \
                try {{ const hit = root.querySelector(sel); if (hit) return hit; }} catch (_) {{ return null; }} \
                const all = root.querySelectorAll('*'); \
                for (let i = 0; i < all.length; i++) {{ \
                    if (all[i].shadowRoot) {{ const sub = deepQuery(all[i].shadowRoot, sel); if (sub) return sub; }} \
                }} \
                return null; \
            }}; \
            const refs = window.__cdpMcpRefs; \
            const el = (refs && refs.get(t)) || deepQuery(document, t); \
            if (!el || !el.isConnected) return {{ err: 'not_found' }}; \
            if ({require_enabled} && (el.disabled || el.getAttribute('aria-disabled') === 'true')) return {{ err: 'disabled' }}; \
            const cs = getComputedStyle(el); \
            if (cs.display === 'none' || cs.visibility === 'hidden') return {{ err: 'hidden' }}; \
            el.scrollIntoView({{ block: 'center', inline: 'center', behavior: 'instant' }}); \
            const r = el.getBoundingClientRect(); \
            if (r.width <= 0 || r.height <= 0) return {{ err: 'zero_box' }}; \
            return {{ box: {{ x: r.x, y: r.y, width: r.width, height: r.height }} }}; \
        }})()"
    );

    let deadline = Instant::now() + timeout;
    let mut last_reason = "not_found".to_string();

    loop {
        let out = engine
            .evaluate(tab, &expr, false, Duration::from_secs(5).min(timeout))
            .await?;

        if let Some(val) = out.value {
            if let Some(b) = val.get("box") {
                let parsed: ElementBox = serde_json::from_value(b.clone())?;
                return Ok(parsed);
            }
            if let Some(err) = val.get("err").and_then(Value::as_str) {
                last_reason = err.to_string();
            }
        }

        if Instant::now() >= deadline {
            return Err(anyhow!(
                "Element '{target}' not actionable within {}ms (last state: {last_reason}). Take a fresh browser_snapshot to refresh refs.",
                timeout.as_millis()
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_token_lean_snapshot_diffs_and_truncates_on_line_budget() {
        let prev = "- main [ref=e1]:\n  - heading \"Title\" [ref=e2]\n  - button \"Save\" [ref=e3]";
        let same_shifted =
            "- main [ref=e10]:\n  - heading \"Title\" [ref=e11]\n  - button \"Save\" [ref=e12]";
        assert_eq!(
            diff_snapshot_yaml(prev, same_shifted),
            "No changes since previous snapshot."
        );

        let updated =
            "- main [ref=e1]:\n  - heading \"Title\" [ref=e2]\n  - text: \"Saved!\"\n  - button \"Save\" [ref=e3]";
        let diff = diff_snapshot_yaml(prev, updated);
        assert!(diff.contains("  - main [ref=e1]:"));
        assert!(diff.contains("+   - text: \"Saved!\""));
        assert!(!diff.contains("heading \"Title\""));

        let trunc = truncate_snapshot_budget(updated, 35);
        assert!(trunc.contains("truncated"));
        assert!(trunc.contains("diff: true"));
    }

    #[test]
    fn distills_generic_wrappers_and_renders_aria_yaml() {
        let mut root = RawAriaNode {
            role: "fragment".into(),
            name: String::new(),
            r#ref: None,
            level: None,
            checked: None,
            disabled: false,
            expanded: None,
            selected: false,
            active: false,
            pointer: false,
            url: None,
            value: None,
            placeholder: None,
            r#box: None,
            children: vec![RawChild::Node(Box::new(RawAriaNode {
                role: "generic".into(),
                name: String::new(),
                r#ref: None,
                level: None,
                checked: None,
                disabled: false,
                expanded: None,
                selected: false,
                active: false,
                pointer: false,
                url: None,
                value: None,
                placeholder: None,
                r#box: None,
                children: vec![
                    RawChild::Node(Box::new(RawAriaNode {
                        role: "heading".into(),
                        name: "Welcome".into(),
                        r#ref: Some("e1".into()),
                        level: Some(1),
                        checked: None,
                        disabled: false,
                        expanded: None,
                        selected: false,
                        active: false,
                        pointer: false,
                        url: None,
                        value: None,
                        placeholder: None,
                        r#box: None,
                        children: vec![RawChild::Text("Welcome".into())],
                    })),
                    RawChild::Node(Box::new(RawAriaNode {
                        role: "button".into(),
                        name: "Save".into(),
                        r#ref: Some("e2".into()),
                        level: None,
                        checked: None,
                        disabled: false,
                        expanded: None,
                        selected: false,
                        active: false,
                        pointer: true,
                        url: None,
                        value: None,
                        placeholder: None,
                        r#box: None,
                        children: vec![RawChild::Text("Save".into())],
                    })),
                ],
            }))],
        };

        distill_node(&mut root);
        let yaml = render_yaml(&root, None);
        assert_eq!(
            yaml,
            "- heading \"Welcome\" [level=1] [ref=e1]\n- button \"Save\" [ref=e2] [cursor=pointer]"
        );
    }
}
