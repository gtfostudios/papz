//! WebStorage tools (`storage` capability): `localStorage` and `sessionStorage` CRUD.
//! Implements the MCP web storage (`localStorage` / `sessionStorage`) tool contract.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Copy)]
enum StorageKind {
    Local,
    Session,
}

impl StorageKind {
    fn js_name(self) -> &'static str {
        match self {
            Self::Local => "localStorage",
            Self::Session => "sessionStorage",
        }
    }
}

pub static BROWSER_LOCALSTORAGE_LIST: ToolDef = ToolDef {
    name: "browser_localstorage_list",
    capability: "storage",
    description: "List all localStorage key-value pairs",
    input_schema: empty_schema,
    handler: |args, ctx| Box::pin(handle_list(StorageKind::Local, args, ctx)),
};

pub static BROWSER_LOCALSTORAGE_GET: ToolDef = ToolDef {
    name: "browser_localstorage_get",
    capability: "storage",
    description: "Get a localStorage item by key",
    input_schema: key_schema,
    handler: |args, ctx| Box::pin(handle_get(StorageKind::Local, args, ctx)),
};

pub static BROWSER_LOCALSTORAGE_SET: ToolDef = ToolDef {
    name: "browser_localstorage_set",
    capability: "storage",
    description: "Set a localStorage item",
    input_schema: key_value_schema,
    handler: |args, ctx| Box::pin(handle_set(StorageKind::Local, args, ctx)),
};

pub static BROWSER_LOCALSTORAGE_DELETE: ToolDef = ToolDef {
    name: "browser_localstorage_delete",
    capability: "storage",
    description: "Delete a localStorage item",
    input_schema: key_schema,
    handler: |args, ctx| Box::pin(handle_delete(StorageKind::Local, args, ctx)),
};

pub static BROWSER_LOCALSTORAGE_CLEAR: ToolDef = ToolDef {
    name: "browser_localstorage_clear",
    capability: "storage",
    description: "Clear all localStorage",
    input_schema: empty_schema,
    handler: |args, ctx| Box::pin(handle_clear(StorageKind::Local, args, ctx)),
};

pub static BROWSER_SESSIONSTORAGE_LIST: ToolDef = ToolDef {
    name: "browser_sessionstorage_list",
    capability: "storage",
    description: "List all sessionStorage key-value pairs",
    input_schema: empty_schema,
    handler: |args, ctx| Box::pin(handle_list(StorageKind::Session, args, ctx)),
};

pub static BROWSER_SESSIONSTORAGE_GET: ToolDef = ToolDef {
    name: "browser_sessionstorage_get",
    capability: "storage",
    description: "Get a sessionStorage item by key",
    input_schema: key_schema,
    handler: |args, ctx| Box::pin(handle_get(StorageKind::Session, args, ctx)),
};

pub static BROWSER_SESSIONSTORAGE_SET: ToolDef = ToolDef {
    name: "browser_sessionstorage_set",
    capability: "storage",
    description: "Set a sessionStorage item",
    input_schema: key_value_schema,
    handler: |args, ctx| Box::pin(handle_set(StorageKind::Session, args, ctx)),
};

pub static BROWSER_SESSIONSTORAGE_DELETE: ToolDef = ToolDef {
    name: "browser_sessionstorage_delete",
    capability: "storage",
    description: "Delete a sessionStorage item",
    input_schema: key_schema,
    handler: |args, ctx| Box::pin(handle_delete(StorageKind::Session, args, ctx)),
};

pub static BROWSER_SESSIONSTORAGE_CLEAR: ToolDef = ToolDef {
    name: "browser_sessionstorage_clear",
    capability: "storage",
    description: "Clear all sessionStorage",
    input_schema: empty_schema,
    handler: |args, ctx| Box::pin(handle_clear(StorageKind::Session, args, ctx)),
};

fn empty_schema() -> Value {
    json!({ "type": "object", "properties": {}, "additionalProperties": false })
}

fn key_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "key": { "type": "string", "description": "Storage key" }
        },
        "required": ["key"],
        "additionalProperties": false
    })
}

fn key_value_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "key": { "type": "string", "description": "Storage key" },
            "value": { "type": "string", "description": "Storage value" }
        },
        "required": ["key", "value"],
        "additionalProperties": false
    })
}

async fn eval_storage(
    ctx: &Arc<Mutex<BrowserContextManager>>,
    expr: String,
) -> Result<Result<Value, String>> {
    let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
    let out = engine
        .evaluate(&sid, &expr, false, cfg.action_timeout)
        .await?;
    if let Some(msg) = out.exception {
        return Ok(Err(msg));
    }
    Ok(Ok(out.value.unwrap_or(Value::Null)))
}

async fn handle_list(
    kind: StorageKind,
    _args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> Result<Value> {
    let name = kind.js_name();
    let expr = format!(
        "(() => {{ \
            const s = window.{name}; \
            const out = []; \
            for (let i = 0; i < s.length; i++) {{ \
                const k = s.key(i); \
                if (k !== null) out.push([k, s.getItem(k) ?? '']); \
            }} \
            out.sort((a, b) => a[0].localeCompare(b[0])); \
            return out; \
        }})()"
    );
    let mut resp = ToolResponse::new();
    match eval_storage(&ctx, expr).await? {
        Err(e) => resp.add_error(e),
        Ok(val) => {
            let items: Vec<(String, String)> = serde_json::from_value(val).unwrap_or_default();
            if items.is_empty() {
                resp.add_result(format!("No {name} items found"));
            } else {
                let text = items
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                resp.add_result(text);
            }
        }
    }
    Ok(resp.to_mcp_result())
}

async fn handle_get(
    kind: StorageKind,
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> Result<Value> {
    let key = args
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required parameter: key"))?;
    let name = kind.js_name();
    let key_lit = serde_json::to_string(key)?;
    let expr = format!("window.{name}.getItem({key_lit})");

    let mut resp = ToolResponse::new();
    match eval_storage(&ctx, expr).await? {
        Err(e) => resp.add_error(e),
        Ok(Value::String(v)) => resp.add_result(format!("{key}={v}")),
        Ok(_) => resp.add_result(format!("{name} key '{key}' not found")),
    }
    Ok(resp.to_mcp_result())
}

async fn handle_set(
    kind: StorageKind,
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> Result<Value> {
    let key = args
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required parameter: key"))?;
    let value = args
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required parameter: value"))?;
    let name = kind.js_name();
    let key_lit = serde_json::to_string(key)?;
    let val_lit = serde_json::to_string(value)?;
    let expr = format!("(() => {{ window.{name}.setItem({key_lit}, {val_lit}); return true; }})()");

    let mut resp = ToolResponse::new();
    match eval_storage(&ctx, expr).await? {
        Err(e) => resp.add_error(e),
        Ok(_) => resp.add_result(format!("Set {name} key '{key}'")),
    }
    Ok(resp.to_mcp_result())
}

async fn handle_delete(
    kind: StorageKind,
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> Result<Value> {
    let key = args
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required parameter: key"))?;
    let name = kind.js_name();
    let key_lit = serde_json::to_string(key)?;
    let expr = format!("(() => {{ window.{name}.removeItem({key_lit}); return true; }})()");

    let mut resp = ToolResponse::new();
    match eval_storage(&ctx, expr).await? {
        Err(e) => resp.add_error(e),
        Ok(_) => resp.add_result(format!("Deleted {name} key '{key}'")),
    }
    Ok(resp.to_mcp_result())
}

async fn handle_clear(
    kind: StorageKind,
    _args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> Result<Value> {
    let name = kind.js_name();
    let expr = format!("(() => {{ window.{name}.clear(); return true; }})()");

    let mut resp = ToolResponse::new();
    match eval_storage(&ctx, expr).await? {
        Err(e) => resp.add_error(e),
        Ok(_) => resp.add_result(format!("Cleared {name}")),
    }
    Ok(resp.to_mcp_result())
}

// Keep ToolFuture imported cleanly if referenced externally.
#[allow(dead_code)]
fn _assert_handler_signature(
    _: fn(Value, Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static>,
) {
}
