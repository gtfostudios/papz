//! JavaScript evaluation tool (`core` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/evaluate.ts`.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::snapshot_engine::extract_target_arg;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_EVALUATE: ToolDef = ToolDef {
    name: "browser_evaluate",
    capability: "core",
    description: "Evaluate JavaScript expression on page or element",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": {
                    "type": "string",
                    "description": "Human-readable element description when evaluating on an element."
                },
                "ref": {
                    "type": "string",
                    "description": "Optional element ref from browser_snapshot passed as first argument."
                },
                "target": {
                    "type": "string",
                    "description": "Optional element ref or CSS selector passed as first argument."
                },
                "function": {
                    "type": "string",
                    "description": "() => { /* code */ } or JS expression to evaluate on the page"
                },
                "filename": {
                    "type": "string",
                    "description": "Optional file path to save the evaluation result to."
                },
                "format": {
                    "type": "string",
                    "enum": ["json", "string", "default"],
                    "description": "Result format: json, string, or default."
                }
            },
            "required": ["function"],
            "additionalProperties": false
        })
    },
    handler: handle_evaluate,
};

/// Wrap user function or expression matching upstream Playwright MCP's `eval('(' + expr + ')')`.
/// When `target` is present, resolves `window.__cdpMcpRefs.get(target)` (or CSS selector) and passes it.
pub(crate) fn wrap_js_expression(user_expr: &str, target: Option<&str>) -> Result<String> {
    let expr_literal = serde_json::to_string(user_expr)?;
    if let Some(t) = target {
        let target_lit = serde_json::to_string(t)?;
        Ok(format!(
            "(async () => {{ \
                const __t = {target_lit}; \
                const __refs = window.__cdpMcpRefs; \
                const __el = (__refs && __refs.get(__t)) || (() => {{ try {{ return document.querySelector(__t); }} catch (_) {{ return null; }} }})(); \
                if (!__el) throw new Error('Element not found: ' + __t); \
                const __v = (0, eval)('(' + {expr_literal} + ')'); \
                return typeof __v === 'function' ? await __v(__el) : await __v; \
            }})()"
        ))
    } else {
        Ok(format!(
            "(async () => {{ \
                const __v = (0, eval)('(' + {expr_literal} + ')'); \
                return typeof __v === 'function' ? await __v() : await __v; \
            }})()"
        ))
    }
}

fn format_eval_output(val: &Value, format: &str) -> Result<(String, &'static str)> {
    match format {
        "string" => {
            let s = match val {
                Value::String(s) => s.clone(),
                Value::Null => "null".to_string(),
                other => other.to_string(),
            };
            Ok((s, "txt"))
        }
        _ => Ok((serde_json::to_string_pretty(val)?, "json")),
    }
}

fn handle_evaluate(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let user_fn = args
            .get("function")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: function"))?;
        let filename = args.get("filename").and_then(Value::as_str);
        let format = args
            .get("format")
            .and_then(Value::as_str)
            .unwrap_or("default");

        let target = extract_target_arg(&args);
        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let wrapped = wrap_js_expression(user_fn, target)?;

        let out = engine
            .evaluate(&sid, &wrapped, true, cfg.action_timeout)
            .await?;

        let mut resp = ToolResponse::new();

        // 1. Report JS exceptions as structured MCP tool errors (`isError: true`).
        if let Some(desc) = out.exception {
            resp.add_error(desc);
            return Ok(resp.to_mcp_result());
        }

        // 2. Format returned value (handling `undefined` cleanly when omitted).
        let (text, ext) = if out.undefined {
            ("undefined".to_string(), "txt")
        } else if let Some(val) = out.value.as_ref() {
            format_eval_output(val, format)?
        } else {
            let desc = out.description.as_deref().unwrap_or("undefined");
            (desc.to_string(), "txt")
        };

        if let Some(path_arg) = filename {
            let out_path =
                BrowserContextManager::resolve_output_path(&cfg, Some(path_arg), "result", ext)?;
            if let Some(parent) = out_path.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .with_context(|| format!("failed to create {}", parent.display()))?;
            }
            tokio::fs::write(&out_path, text.as_bytes())
                .await
                .with_context(|| format!("failed to write {}", out_path.display()))?;
            resp.add_result(format!("- [Evaluation result]({})", out_path.display()));
        } else {
            resp.add_result(text);
        }

        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_arrow_functions_and_bare_expressions() {
        let wrapped = wrap_js_expression("() => document.title", None).expect("wrap");
        assert!(wrapped.contains("typeof __v === 'function'"));
        assert!(wrapped.contains("document.title"));
        let el_wrapped = wrap_js_expression("(el) => el.id", Some("e4")).expect("el wrap");
        assert!(el_wrapped.contains("__cdpMcpRefs"));
        assert!(el_wrapped.contains("__v(__el)"));
    }
}
