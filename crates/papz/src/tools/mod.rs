//! Capability-filtered MCP tool registry and dispatcher.
//! Phase 1+ tools are registered here one by one as each vertical slice is completed.

pub mod audit;
pub mod ax_query;
pub mod common;
pub mod config;
pub mod console;
pub mod cookies;
pub mod devtools;
pub mod dialogs;
pub mod emulation;
pub mod evaluate;
pub mod files;
pub mod find;
pub mod form;
pub mod keyboard;
pub mod mouse;
pub mod navigate;
pub mod network;
pub mod pdf;
pub mod recorder;
pub mod route;
pub mod screenshot;
pub mod script;
pub mod sheet;
pub mod snapshot;
pub mod storage;
pub mod tabs;
pub mod tracing;
pub mod verify;
pub mod video;
pub mod wait;
pub mod webmcp;
pub mod webstorage;

use crate::config::ResolvedConfig;
use crate::context::BrowserContextManager;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::Mutex;

pub type ToolFuture<'a> = Pin<Box<dyn Future<Output = Result<Value>> + Send + 'a>>;
pub type ToolHandler = fn(Value, Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static>;

pub struct ToolDef {
    pub name: &'static str,
    pub capability: &'static str,
    pub description: &'static str,
    pub input_schema: fn() -> Value,
    pub handler: ToolHandler,
}

pub struct ToolRegistry {
    tools: Vec<&'static ToolDef>,
}

impl ToolRegistry {
    /// Build registry containing only tools whose capability group is enabled in `config`.
    pub fn for_config(config: &ResolvedConfig) -> Self {
        let all: &[&'static ToolDef] = &[
            &navigate::BROWSER_NAVIGATE,
            &navigate::BROWSER_NAVIGATE_BACK,
            &navigate::BROWSER_NAVIGATE_FORWARD,
            &navigate::BROWSER_RELOAD,
            &tabs::BROWSER_TABS,
            &common::BROWSER_CLOSE,
            &common::BROWSER_RESIZE,
            &emulation::BROWSER_EMULATE_MEDIA,
            &screenshot::BROWSER_TAKE_SCREENSHOT,
            &sheet::BROWSER_CONTACT_SHEET,
            &evaluate::BROWSER_EVALUATE,
            &console::BROWSER_CONSOLE_MESSAGES,
            &console::BROWSER_CONSOLE_CLEAR,
            &network::BROWSER_NETWORK_REQUESTS,
            &network::BROWSER_NETWORK_REQUEST,
            &network::BROWSER_NETWORK_CLEAR,
            &network::BROWSER_NETWORK_STATE_SET,
            &network::BROWSER_NETWORK_EXPORT_HAR,
            &route::BROWSER_ROUTE,
            &route::BROWSER_ROUTE_LIST,
            &route::BROWSER_UNROUTE,
            &pdf::BROWSER_PDF_SAVE,
            &snapshot::BROWSER_SNAPSHOT,
            &find::BROWSER_FIND,
            &ax_query::BROWSER_QUERY_AX,
            &snapshot::BROWSER_CLICK,
            &snapshot::BROWSER_DRAG,
            &snapshot::BROWSER_HOVER,
            &snapshot::BROWSER_SELECT_OPTION,
            &snapshot::BROWSER_CHECK,
            &snapshot::BROWSER_UNCHECK,
            &files::BROWSER_FILE_UPLOAD,
            &files::BROWSER_DROP,
            &keyboard::BROWSER_PRESS_KEY,
            &keyboard::BROWSER_KEYDOWN,
            &keyboard::BROWSER_KEYUP,
            &keyboard::BROWSER_PRESS_SEQUENTIALLY,
            &keyboard::BROWSER_TYPE,
            &form::BROWSER_FILL_FORM,
            &wait::BROWSER_WAIT_FOR,
            &dialogs::BROWSER_HANDLE_DIALOG,
            &cookies::BROWSER_COOKIE_LIST,
            &cookies::BROWSER_COOKIE_GET,
            &cookies::BROWSER_COOKIE_SET,
            &cookies::BROWSER_COOKIE_DELETE,
            &cookies::BROWSER_COOKIE_CLEAR,
            &webstorage::BROWSER_LOCALSTORAGE_LIST,
            &webstorage::BROWSER_LOCALSTORAGE_GET,
            &webstorage::BROWSER_LOCALSTORAGE_SET,
            &webstorage::BROWSER_LOCALSTORAGE_DELETE,
            &webstorage::BROWSER_LOCALSTORAGE_CLEAR,
            &webstorage::BROWSER_SESSIONSTORAGE_LIST,
            &webstorage::BROWSER_SESSIONSTORAGE_GET,
            &webstorage::BROWSER_SESSIONSTORAGE_SET,
            &webstorage::BROWSER_SESSIONSTORAGE_DELETE,
            &webstorage::BROWSER_SESSIONSTORAGE_CLEAR,
            &storage::BROWSER_STORAGE_STATE,
            &storage::BROWSER_SET_STORAGE_STATE,
            &config::BROWSER_GET_CONFIG,
            &mouse::BROWSER_MOUSE_MOVE_XY,
            &mouse::BROWSER_MOUSE_CLICK_XY,
            &mouse::BROWSER_MOUSE_DOWN,
            &mouse::BROWSER_MOUSE_UP,
            &mouse::BROWSER_MOUSE_DRAG_XY,
            &mouse::BROWSER_MOUSE_WHEEL,
            &verify::BROWSER_VERIFY_ELEMENT_VISIBLE,
            &verify::BROWSER_VERIFY_TEXT_VISIBLE,
            &verify::BROWSER_VERIFY_LIST_VISIBLE,
            &verify::BROWSER_VERIFY_VALUE,
            &audit::BROWSER_AUDIT_A11Y,
            &audit::BROWSER_AUDIT_LAYOUT,
            &snapshot::BROWSER_GENERATE_LOCATOR,
            &devtools::BROWSER_HIGHLIGHT,
            &devtools::BROWSER_HIDE_HIGHLIGHT,
            &devtools::BROWSER_ANNOTATE,
            &devtools::BROWSER_RESUME,
            &tracing::BROWSER_START_TRACING,
            &tracing::BROWSER_STOP_TRACING,
            &video::BROWSER_START_VIDEO,
            &video::BROWSER_STOP_VIDEO,
            &video::BROWSER_VIDEO_CHAPTER,
            &video::BROWSER_VIDEO_SHOW_ACTIONS,
            &video::BROWSER_VIDEO_HIDE_ACTIONS,
            &recorder::BROWSER_START_RECORDING,
            &recorder::BROWSER_STOP_RECORDING,
            &webmcp::BROWSER_WEBMCP_LIST,
            &webmcp::BROWSER_WEBMCP_CALL,
            &script::BROWSER_API_SEARCH,
            &script::BROWSER_RUN_CODE,
        ];
        let tools = all
            .iter()
            .copied()
            .filter(|t| config.has_capability(t.capability))
            .collect();
        Self { tools }
    }

    pub fn list_schemas(&self) -> Vec<Value> {
        self.tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "inputSchema": (t.input_schema)(),
                })
            })
            .collect()
    }

    pub async fn dispatch(
        &self,
        name: &str,
        args: Value,
        ctx: &Arc<Mutex<BrowserContextManager>>,
    ) -> Result<Value> {
        let tool = self
            .tools
            .iter()
            .find(|t| t.name == name)
            .ok_or_else(|| anyhow!("Unknown tool: {name}"))?;
        (tool.handler)(args, Arc::clone(ctx)).await
    }
}
