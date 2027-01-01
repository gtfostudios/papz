//! CDP `DOM`, `CSS`, and `Accessibility` helpers mapped onto `BrowserEngine` (`papz-builtin`).
//!
//! Node ID convention: CDP requires positive `nodeId >= 1`. `ArenaDom` uses `0` for the
//! Document root and `1..N` for elements/text nodes, so CDP `nodeId = arena_nid + 1`
//! (`1` = `#document`, `el.__nid + 1` for every element and text node).

#![forbid(unsafe_code)]

use crate::cdp_server::state::{CdpError, CdpServerState};
use serde_json::{json, Value};

/// Shared JS snippet defining `COMMON_ATTRS` and `findByNid(arenaNid)` over the live DOM.
const JS_DOM_HELPERS: &str = r#"
const COMMON_ATTRS = [
  'id','class','name','type','value','href','src','alt','title','role','tabindex',
  'placeholder','disabled','checked','selected','hidden','style','action','method',
  'for','target','rel','lang','dir','width','height','colspan','rowspan','rows','cols',
  'min','max','step','pattern','required','readonly','multiple','autocomplete',
  'aria-label','aria-labelledby','aria-describedby','aria-hidden','aria-expanded',
  'aria-checked','aria-selected','aria-disabled','aria-controls','aria-haspopup',
  'aria-live','aria-current','aria-modal','aria-level','aria-pressed',
  'aria-valuemin','aria-valuemax','aria-valuenow',
  'data-testid','data-test','data-id','data-value','data-state','data-action','data-role',
  'toolname','tooldescription','toolautosubmit'
];
const VOID_TAGS = new Set([
  'AREA','BASE','BR','COL','EMBED','HR','IMG','INPUT','LINK','META','PARAM','SOURCE','TRACK','WBR'
]);
const findByNid = (targetNid) => {
  if (targetNid === 0) return document;
  const stack = [];
  if (document.documentElement) stack.push(document.documentElement);
  let visited = 0;
  while (stack.length > 0 && visited < 20000) {
    const cur = stack.pop();
    visited++;
    if (!cur) continue;
    if (cur.__nid === targetNid) return cur;
    const kids = cur.childNodes || [];
    for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
  }
  return null;
};
const readAttrs = (el) => {
  const attrs = [];
  if (!el || typeof el.getAttribute !== 'function') return attrs;
  for (const k of COMMON_ATTRS) {
    const v = el.getAttribute(k);
    if (v !== null && v !== undefined) attrs.push(k, String(v));
  }
  return attrs;
};
"#;

async fn eval_json(
    state: &CdpServerState,
    target_id: &str,
    expr: &str,
) -> Result<Value, CdpError> {
    let out = state
        .engine
        .evaluate(target_id, expr, false, state.config.action_timeout)
        .await
        .map_err(|e| CdpError::server_error(e.to_string()))?;
    if let Some(exc) = out.exception {
        return Err(CdpError::server_error(exc));
    }
    Ok(out.value.unwrap_or(Value::Null))
}

/// `DOM.getDocument` — returns `{ root: Node }` (depth defaults to full tree up to 2000 nodes).
pub async fn dom_get_document(
    state: &CdpServerState,
    target_id: &str,
    depth: Option<i64>,
) -> Result<Value, CdpError> {
    let max_depth = depth.unwrap_or(-1);
    let expr = format!(
        r#"(() => {{
            {JS_DOM_HELPERS}
            const maxDepth = {max_depth};
            const maxNodes = 2000;
            let count = 0;
            const build = (el, d) => {{
                if (!el || count >= maxNodes) return null;
                count++;
                const nid = (el.__nid ?? 0) + 1;
                const nt = el.nodeType || 1;
                if (nt === 3) {{
                    return {{
                        nodeId: nid,
                        backendNodeId: nid,
                        nodeType: 3,
                        nodeName: '#text',
                        localName: '',
                        nodeValue: el.nodeValue ?? el.textContent ?? ''
                    }};
                }}
                const tag = String(el.tagName || 'DIV');
                const kids = el.childNodes || [];
                const node = {{
                    nodeId: nid,
                    backendNodeId: nid,
                    nodeType: 1,
                    nodeName: tag.toUpperCase(),
                    localName: tag.toLowerCase(),
                    nodeValue: '',
                    childNodeCount: kids.length,
                    attributes: readAttrs(el)
                }};
                if (maxDepth < 0 || d < maxDepth) {{
                    const children = [];
                    for (const ch of kids) {{
                        const built = build(ch, d + 1);
                        if (built) children.push(built);
                    }}
                    node.children = children;
                }}
                return node;
            }};
            const html = document.documentElement;
            const docChildren = [];
            if (html && (maxDepth < 0 || maxDepth >= 1)) {{
                const builtHtml = build(html, 1);
                if (builtHtml) docChildren.push(builtHtml);
            }}
            const href = (typeof location !== 'undefined' && location.href) ? location.href : 'about:blank';
            return {{
                nodeId: 1,
                backendNodeId: 1,
                nodeType: 9,
                nodeName: '#document',
                localName: '',
                nodeValue: '',
                childNodeCount: html ? 1 : 0,
                documentURL: href,
                baseURL: href,
                children: docChildren
            }};
        }})()"#
    );
    let root = eval_json(state, target_id, &expr).await?;
    Ok(json!({ "root": root }))
}

/// `DOM.querySelector` — returns `{ nodeId }` (`0` if not found).
pub async fn dom_query_selector(
    state: &CdpServerState,
    target_id: &str,
    node_id: i64,
    selector: &str,
) -> Result<Value, CdpError> {
    let arena_root = node_id.saturating_sub(1).max(0);
    let sel_json = serde_json::to_string(selector)
        .map_err(|e| CdpError::invalid_params(format!("invalid selector: {e}")))?;
    let expr = format!(
        r#"(() => {{
            {JS_DOM_HELPERS}
            const root = findByNid({arena_root});
            if (!root || typeof root.querySelector !== 'function') return 0;
            const found = root.querySelector({sel_json});
            return found && found.__nid !== undefined ? (found.__nid + 1) : 0;
        }})()"#
    );
    let val = eval_json(state, target_id, &expr).await?;
    let found_id = val.as_i64().unwrap_or(0);
    Ok(json!({ "nodeId": found_id }))
}

/// `DOM.querySelectorAll` — returns `{ nodeIds: [...] }`.
pub async fn dom_query_selector_all(
    state: &CdpServerState,
    target_id: &str,
    node_id: i64,
    selector: &str,
) -> Result<Value, CdpError> {
    let arena_root = node_id.saturating_sub(1).max(0);
    let sel_json = serde_json::to_string(selector)
        .map_err(|e| CdpError::invalid_params(format!("invalid selector: {e}")))?;
    let expr = format!(
        r#"(() => {{
            {JS_DOM_HELPERS}
            const root = findByNid({arena_root});
            if (!root || typeof root.querySelectorAll !== 'function') return [];
            const found = root.querySelectorAll({sel_json}) || [];
            const ids = [];
            for (const el of found) {{
                if (el && el.__nid !== undefined) ids.push(el.__nid + 1);
            }}
            return ids;
        }})()"#
    );
    let val = eval_json(state, target_id, &expr).await?;
    let ids = val.as_array().cloned().unwrap_or_default();
    Ok(json!({ "nodeIds": ids }))
}

/// `DOM.getOuterHTML` — serializes the specified node (or `<html>` if omitted) to HTML.
pub async fn dom_get_outer_html(
    state: &CdpServerState,
    target_id: &str,
    node_id: Option<i64>,
) -> Result<Value, CdpError> {
    let arena_target = node_id.map(|id| id.saturating_sub(1).max(0)).unwrap_or(0);
    let expr = format!(
        r#"(() => {{
            {JS_DOM_HELPERS}
            const escText = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
            const escAttr = (s) => escText(s).replace(/"/g, '&quot;');
            const serialize = (el, depth) => {{
                if (!el || depth > 128) return '';
                if (el.nodeType === 9) {{
                    return el.documentElement ? serialize(el.documentElement, depth + 1) : '';
                }}
                if (el.nodeType === 3) {{
                    return escText(el.nodeValue ?? el.textContent ?? '');
                }}
                const tag = String(el.tagName || 'div').toLowerCase();
                const upper = tag.toUpperCase();
                const attrs = readAttrs(el);
                let out = '<' + tag;
                for (let i = 0; i + 1 < attrs.length; i += 2) {{
                    out += ' ' + attrs[i] + '="' + escAttr(attrs[i + 1]) + '"';
                }}
                out += '>';
                if (VOID_TAGS.has(upper)) return out;
                const kids = el.childNodes || [];
                for (const ch of kids) out += serialize(ch, depth + 1);
                out += '</' + tag + '>';
                return out;
            }};
            const target = {arena_target} === 0 ? document.documentElement : findByNid({arena_target});
            if (!target) return null;
            return serialize(target, 0);
        }})()"#
    );
    let val = eval_json(state, target_id, &expr).await?;
    let Some(html) = val.as_str() else {
        return Err(CdpError::server_error("Could not find node with given id"));
    };
    Ok(json!({ "outerHTML": html }))
}

/// `DOM.getBoxModel` — reads the Stage-2 Taffy bounding rect for `node_id` as CDP quads.
pub async fn dom_get_box_model(
    state: &CdpServerState,
    target_id: &str,
    node_id: i64,
) -> Result<Value, CdpError> {
    let arena_target = node_id.saturating_sub(1).max(0);
    let expr = format!(
        r#"(() => {{
            {JS_DOM_HELPERS}
            const el = findByNid({arena_target});
            if (!el || typeof el.getBoundingClientRect !== 'function') return null;
            const r = el.getBoundingClientRect();
            return [r.x || 0, r.y || 0, r.width || 0, r.height || 0];
        }})()"#
    );
    let val = eval_json(state, target_id, &expr).await?;
    let Some(arr) = val.as_array() else {
        return Err(CdpError::server_error("Could not compute box model."));
    };
    let x = arr.first().and_then(Value::as_f64).unwrap_or(0.0);
    let y = arr.get(1).and_then(Value::as_f64).unwrap_or(0.0);
    let w = arr.get(2).and_then(Value::as_f64).unwrap_or(0.0);
    let h = arr.get(3).and_then(Value::as_f64).unwrap_or(0.0);
    let quad = json!([x, y, x + w, y, x + w, y + h, x, y + h]);
    Ok(json!({
        "model": {
            "content": quad,
            "padding": quad,
            "border": quad,
            "margin": quad,
            "width": w.round() as i64,
            "height": h.round() as i64
        }
    }))
}

/// `DOM.describeNode` — returns a shallow node description for `node_id`.
pub async fn dom_describe_node(
    state: &CdpServerState,
    target_id: &str,
    node_id: i64,
) -> Result<Value, CdpError> {
    let arena_target = node_id.saturating_sub(1).max(0);
    let expr = format!(
        r#"(() => {{
            {JS_DOM_HELPERS}
            const el = findByNid({arena_target});
            if (!el) return null;
            if (el.nodeType === 9) {{
                return {{
                    nodeId: 1, backendNodeId: 1, nodeType: 9, nodeName: '#document',
                    localName: '', nodeValue: '', childNodeCount: document.documentElement ? 1 : 0
                }};
            }}
            const nid = (el.__nid ?? 0) + 1;
            if (el.nodeType === 3) {{
                return {{
                    nodeId: nid, backendNodeId: nid, nodeType: 3, nodeName: '#text',
                    localName: '', nodeValue: el.nodeValue ?? el.textContent ?? ''
                }};
            }}
            const tag = String(el.tagName || 'DIV');
            return {{
                nodeId: nid,
                backendNodeId: nid,
                nodeType: 1,
                nodeName: tag.toUpperCase(),
                localName: tag.toLowerCase(),
                nodeValue: '',
                childNodeCount: (el.childNodes || []).length,
                attributes: readAttrs(el)
            }};
        }})()"#
    );
    let val = eval_json(state, target_id, &expr).await?;
    if val.is_null() {
        return Err(CdpError::server_error("Could not find node with given id"));
    }
    Ok(json!({ "node": val }))
}

/// `DOM.resolveNode` — returns a CDP `RemoteObject` referencing `node_id` for `Runtime.callFunctionOn`.
pub async fn dom_resolve_node(
    state: &CdpServerState,
    target_id: &str,
    node_id: i64,
) -> Result<Value, CdpError> {
    let desc = dom_describe_node(state, target_id, node_id).await?;
    let local = desc
        .pointer("/node/localName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("node");
    Ok(json!({
        "object": {
            "type": "object",
            "subtype": "node",
            "className": "Element",
            "description": local,
            "objectId": format!("node:{node_id}")
        }
    }))
}

/// `CSS.getComputedStyleForNode` — returns Stage-2 computed CSS properties as `[{name, value}]`.
pub async fn css_get_computed_style(
    state: &CdpServerState,
    target_id: &str,
    node_id: i64,
) -> Result<Value, CdpError> {
    if node_id <= 0 {
        return Ok(json!({ "computedStyle": [] }));
    }
    let arena_target = node_id.saturating_sub(1);
    let expr = format!(
        r#"(() => {{
            {JS_DOM_HELPERS}
            const el = findByNid({arena_target});
            if (!el || el.nodeType !== 1) return [];
            const cs = getComputedStyle(el);
            return [
                {{ name: 'display', value: String(cs.display ?? 'block') }},
                {{ name: 'visibility', value: String(cs.visibility ?? 'visible') }},
                {{ name: 'opacity', value: String(cs.opacity ?? '1') }},
                {{ name: 'overflow-x', value: String(cs.overflowX ?? 'visible') }},
                {{ name: 'color', value: String(cs.color ?? 'rgb(17, 17, 17)') }},
                {{ name: 'background-color', value: String(cs.backgroundColor ?? 'rgba(0, 0, 0, 0)') }},
                {{ name: 'font-size', value: String(cs.fontSize ?? '16px') }},
                {{ name: 'font-weight', value: String(cs.fontWeight ?? '400') }}
            ];
        }})()"#
    );
    let val = eval_json(state, target_id, &expr).await?;
    let list = val.as_array().cloned().unwrap_or_default();
    Ok(json!({ "computedStyle": list }))
}

/// `Accessibility.getFullAXTree` — builds a CDP `AXNode[]` array from the engine's native ARIA tree.
pub async fn accessibility_get_full_tree(
    state: &CdpServerState,
    target_id: &str,
    frame_id: &str,
    depth: Option<usize>,
) -> Result<Value, CdpError> {
    let meta = state
        .engine
        .get_tab_metadata(target_id, state.config.action_timeout)
        .await
        .ok();
    let title = meta.as_ref().map(|m| m.title.as_str()).unwrap_or("");
    let include_hidden = !state.config.filter_hidden_prompt_injection;

    let yaml = if let Some(fut) = state.engine.native_snapshot_yaml(
        target_id,
        None,
        depth,
        false,
        true,
        include_hidden,
    ) {
        fut.await
            .map_err(|e| CdpError::server_error(e.to_string()))?
    } else {
        String::new()
    };

    let nodes = parse_aria_yaml_to_ax_nodes(&yaml, title, frame_id);
    Ok(json!({ "nodes": nodes }))
}

/// `Accessibility.getPartialAXTree` — returns AXNode(s) for a specific `nodeId` / `backendNodeId`.
pub async fn accessibility_get_partial_tree(
    state: &CdpServerState,
    target_id: &str,
    frame_id: &str,
    node_id: Option<i64>,
    fetch_relatives: bool,
) -> Result<Value, CdpError> {
    let Some(nid) = node_id.filter(|&id| id > 1) else {
        return accessibility_get_full_tree(state, target_id, frame_id, Some(2)).await;
    };
    let arena_target = nid.saturating_sub(1);
    let expr = format!(
        r#"(() => {{
            {JS_DOM_HELPERS}
            const el = findByNid({arena_target});
            if (!el) return null;
            const roleOf = (n) => {{
                if (!n) return 'generic';
                if (n.nodeType === 3) return 'StaticText';
                const explicit = n.getAttribute && n.getAttribute('role');
                if (explicit) return explicit;
                const t = String(n.tagName || '').toUpperCase();
                if (t === 'A') return 'link';
                if (t === 'BUTTON') return 'button';
                if (t === 'H1' || t === 'H2' || t === 'H3' || t === 'H4' || t === 'H5' || t === 'H6') return 'heading';
                if (t === 'INPUT') {{
                    const ty = (n.getAttribute('type') || 'text').toLowerCase();
                    if (ty === 'checkbox') return 'checkbox';
                    if (ty === 'radio') return 'radio';
                    if (ty === 'submit' || ty === 'button') return 'button';
                    return 'textbox';
                }}
                if (t === 'TEXTAREA') return 'textbox';
                if (t === 'SELECT') return 'combobox';
                if (t === 'IMG') return 'img';
                if (t === 'NAV') return 'navigation';
                if (t === 'MAIN') return 'main';
                if (t === 'UL' || t === 'OL') return 'list';
                if (t === 'LI') return 'listitem';
                if (t === 'P') return 'paragraph';
                return 'generic';
            }};
            const nameOf = (n) => {{
                if (!n) return '';
                if (n.nodeType === 3) return String(n.nodeValue ?? n.textContent ?? '').trim();
                const al = n.getAttribute && n.getAttribute('aria-label');
                if (al) return al.trim();
                const alt = n.getAttribute && n.getAttribute('alt');
                if (alt) return alt.trim();
                return String(n.textContent ?? '').replace(/\s+/g, ' ').trim().slice(0, 256);
            }};
            const pack = (n) => ({{
                nid: (n.__nid ?? 0) + 1,
                role: roleOf(n),
                name: nameOf(n),
                disabled: Boolean(n.disabled),
                checked: Boolean(n.checked)
            }});
            const target = pack(el);
            const parent = ({fetch_relatives} && el.parentElement) ? pack(el.parentElement) : null;
            const children = {fetch_relatives} ? (el.children || []).slice(0, 32).map(pack) : [];
            return {{ target, parent, children }};
        }})()"#
    );
    let val = eval_json(state, target_id, &expr).await?;
    if val.is_null() {
        return Ok(json!({ "nodes": [] }));
    }

    let mut nodes = Vec::new();
    let target_obj = val.get("target").unwrap_or(&Value::Null);
    let target_ax_id = format!("ax-{}", target_obj.get("nid").and_then(Value::as_i64).unwrap_or(nid));

    let parent_ax_id = val.get("parent").and_then(Value::as_object).map(|p| {
        let pid = p.get("nid").and_then(Value::as_i64).unwrap_or(1);
        let ax_id = format!("ax-{pid}");
        nodes.push(make_ax_node(
            &ax_id,
            p.get("role").and_then(Value::as_str).unwrap_or("generic"),
            p.get("name").and_then(Value::as_str).unwrap_or(""),
            pid,
            frame_id,
            None,
            vec![target_ax_id.clone()],
            Vec::new(),
        ));
        ax_id
    });

    let mut child_ids = Vec::new();
    let mut child_nodes = Vec::new();
    if let Some(children) = val.get("children").and_then(Value::as_array) {
        for ch in children {
            let cid = ch.get("nid").and_then(Value::as_i64).unwrap_or(0);
            let c_ax_id = format!("ax-{cid}");
            child_ids.push(c_ax_id.clone());
            child_nodes.push(make_ax_node(
                &c_ax_id,
                ch.get("role").and_then(Value::as_str).unwrap_or("generic"),
                ch.get("name").and_then(Value::as_str).unwrap_or(""),
                cid,
                frame_id,
                Some(target_ax_id.clone()),
                Vec::new(),
                Vec::new(),
            ));
        }
    }

    let mut props = Vec::new();
    if target_obj.get("disabled").and_then(Value::as_bool) == Some(true) {
        props.push(json!({ "name": "disabled", "value": { "type": "boolean", "value": true } }));
    }
    if target_obj.get("checked").and_then(Value::as_bool) == Some(true) {
        props.push(json!({ "name": "checked", "value": { "type": "tristate", "value": "true" } }));
    }

    nodes.push(make_ax_node(
        &target_ax_id,
        target_obj
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("generic"),
        target_obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(""),
        nid,
        frame_id,
        parent_ax_id,
        child_ids,
        props,
    ));
    nodes.extend(child_nodes);
    Ok(json!({ "nodes": nodes }))
}

/// `Accessibility.queryAXTree` — queries the underlying engine's native ARIA tree and emits
/// standard Chrome CDP `AXNode[]` objects matching optional `role` and `accessibleName`.
pub async fn accessibility_query_tree(
    state: &CdpServerState,
    target_id: &str,
    frame_id: &str,
    role: Option<String>,
    accessible_name: Option<String>,
) -> Result<Value, CdpError> {
    let filter = crate::engine::EngineAxQueryFilter {
        role,
        name: accessible_name,
        exact_name: true,
        limit: crate::engine::MAX_QUERY_AX_LIMIT,
        include_hidden: !state.config.filter_hidden_prompt_injection,
        ..Default::default()
    };
    let res = state
        .engine
        .query_ax(target_id, &filter, state.config.action_timeout)
        .await
        .map_err(|e| CdpError::server_error(e.to_string()))?;

    let mut nodes = Vec::new();
    if let Some(arr) = res.get("nodes").and_then(Value::as_array) {
        for (idx, item) in arr.iter().enumerate() {
            let role_s = item
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("generic");
            let raw_name = item.get("name").and_then(Value::as_str).unwrap_or("");
            let unwrapped_name = raw_name
                .strip_prefix("[UNTRUSTED_PAGE_TEXT]")
                .and_then(|s| s.strip_suffix("[/UNTRUSTED_PAGE_TEXT]"))
                .unwrap_or(raw_name);
            let nid = item
                .get("nodeId")
                .and_then(Value::as_i64)
                .map(|n| n + 1)
                .unwrap_or((idx + 2) as i64);
            let ax_id = format!("ax-q-{nid}");

            let mut props = Vec::new();
            if let Some(r) = item.get("ref").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                props.push(json!({ "name": "ref", "value": { "type": "string", "value": r } }));
            }
            if let Some(st) = item.get("states") {
                if let Some(b) = st.get("checked").and_then(Value::as_bool) {
                    props.push(json!({
                        "name": "checked",
                        "value": { "type": "tristate", "value": if b { "true" } else { "false" } }
                    }));
                }
                if st.get("disabled").and_then(Value::as_bool) == Some(true) {
                    props.push(json!({ "name": "disabled", "value": { "type": "boolean", "value": true } }));
                }
                if let Some(b) = st.get("expanded").and_then(Value::as_bool) {
                    props.push(json!({ "name": "expanded", "value": { "type": "boolean", "value": b } }));
                }
                if let Some(b) = st.get("selected").and_then(Value::as_bool) {
                    props.push(json!({ "name": "selected", "value": { "type": "boolean", "value": b } }));
                }
                if st.get("focused").and_then(Value::as_bool) == Some(true) {
                    props.push(json!({ "name": "focused", "value": { "type": "boolean", "value": true } }));
                }
                if let Some(lvl) = st.get("level").and_then(Value::as_u64) {
                    props.push(json!({ "name": "level", "value": { "type": "integer", "value": lvl } }));
                }
            }

            nodes.push(make_ax_node(
                &ax_id,
                role_s,
                unwrapped_name,
                nid,
                frame_id,
                None,
                Vec::new(),
                props,
            ));
        }
    }
    Ok(json!({ "nodes": nodes }))
}

/// Parse `papz-dom`'s indented ARIA YAML snapshot into Chrome CDP `AXNode` objects.
pub fn parse_aria_yaml_to_ax_nodes(yaml: &str, title: &str, frame_id: &str) -> Vec<Value> {
    struct DraftNode {
        id: String,
        role: String,
        name: String,
        backend_id: i64,
        parent_id: Option<String>,
        child_ids: Vec<String>,
        properties: Vec<Value>,
    }

    let mut drafts = vec![DraftNode {
        id: "0".to_string(),
        role: "RootWebArea".to_string(),
        name: title.to_string(),
        backend_id: 1,
        parent_id: None,
        child_ids: Vec::new(),
        properties: Vec::new(),
    }];

    // Stack of `(indent_level, draft_index)`.
    let mut stack: Vec<(usize, usize)> = Vec::new();

    for raw_line in yaml.lines() {
        let trimmed_end = raw_line.trim_end();
        if trimmed_end.trim().is_empty() {
            continue;
        }
        let leading_spaces = trimmed_end.bytes().take_while(|&b| b == b' ').count();
        let rest = trimmed_end[leading_spaces..].trim_start();
        let Some(body) = rest.strip_prefix("- ") else {
            continue;
        };
        if body.starts_with("[security:") {
            continue;
        }

        let (role, name, props) = parse_aria_yaml_line(body);
        let depth = leading_spaces / 2;
        while stack.last().is_some_and(|&(d, _)| d >= depth) {
            stack.pop();
        }
        let parent_idx = stack.last().map(|&(_, idx)| idx).unwrap_or(0);
        let node_idx = drafts.len();
        let node_id = node_idx.to_string();
        let parent_id = drafts[parent_idx].id.clone();
        drafts[parent_idx].child_ids.push(node_id.clone());
        drafts.push(DraftNode {
            id: node_id,
            role,
            name,
            backend_id: (node_idx as i64) + 1,
            parent_id: Some(parent_id),
            child_ids: Vec::new(),
            properties: props,
        });
        stack.push((depth, node_idx));
    }

    drafts
        .into_iter()
        .map(|d| {
            make_ax_node(
                &d.id,
                &d.role,
                &d.name,
                d.backend_id,
                frame_id,
                d.parent_id,
                d.child_ids,
                d.properties,
            )
        })
        .collect()
}

fn parse_aria_yaml_line(body: &str) -> (String, String, Vec<Value>) {
    let mut properties = Vec::new();
    let mut working = body.trim().trim_end_matches(':').trim().to_string();

    // Extract trailing `[key=val]` / `[flag]` annotations.
    while working.ends_with(']') {
        let Some(open) = working.rfind('[') else {
            break;
        };
        let tag = working[open + 1..working.len() - 1].trim().to_string();
        working.truncate(open);
        working = working.trim_end().to_string();
        if let Some((k, v)) = tag.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "level" {
                if let Ok(lvl) = val.parse::<i64>() {
                    properties.push(json!({
                        "name": "level",
                        "value": { "type": "integer", "value": lvl }
                    }));
                }
            }
        } else if matches!(tag.as_str(), "checked" | "disabled" | "expanded" | "selected") {
            let val_type = if tag == "checked" { "tristate" } else { "boolean" };
            let val_json = if tag == "checked" {
                json!("true")
            } else {
                json!(true)
            };
            properties.push(json!({
                "name": tag,
                "value": { "type": val_type, "value": val_json }
            }));
        }
    }

    // Handle `text: "Hello"` leaf form.
    if let Some(txt) = working.strip_prefix("text:") {
        let unquoted = unquote_yaml_scalar(txt.trim());
        return ("StaticText".to_string(), unquoted, properties);
    }

    // Split `<role> ["<name>"|: <text>]`.
    let (raw_role, rest) = match working.find(|c: char| c.is_whitespace() || c == ':') {
        Some(idx) => (&working[..idx], working[idx..].trim_start_matches([' ', ':']).trim()),
        None => (working.as_str(), ""),
    };
    let role = match raw_role {
        "text" => "StaticText".to_string(),
        other => other.to_string(),
    };
    let name = unquote_yaml_scalar(rest);
    (role, name, properties)
}

fn unquote_yaml_scalar(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        serde_json::from_str::<String>(t).unwrap_or_else(|_| t[1..t.len() - 1].to_string())
    } else {
        t.to_string()
    }
}

#[allow(clippy::too_many_arguments)]
fn make_ax_node(
    node_id: &str,
    role: &str,
    name: &str,
    backend_dom_node_id: i64,
    frame_id: &str,
    parent_id: Option<String>,
    child_ids: Vec<String>,
    properties: Vec<Value>,
) -> Value {
    let mut node = json!({
        "nodeId": node_id,
        "ignored": false,
        "role": { "type": "role", "value": role },
        "backendDOMNodeId": backend_dom_node_id,
        "frameId": frame_id,
    });
    if let Some(obj) = node.as_object_mut() {
        if !name.is_empty() {
            obj.insert(
                "name".to_string(),
                json!({ "type": "computedString", "value": name }),
            );
        }
        if let Some(pid) = parent_id {
            obj.insert("parentId".to_string(), json!(pid));
        }
        if !child_ids.is_empty() {
            obj.insert("childIds".to_string(), json!(child_ids));
        }
        if !properties.is_empty() {
            obj.insert("properties".to_string(), json!(properties));
        }
    }
    node
}
