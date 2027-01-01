//! Config inspection tool (`config` capability).
//! Implements the MCP runtime configuration tool contract.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_GET_CONFIG: ToolDef = ToolDef {
    name: "browser_get_config",
    capability: "config",
    description: "Get the final resolved config after merging CLI options, environment variables, and config file.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_get_config,
};

fn handle_get_config(_args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let cfg = { ctx.lock().await.config.clone() };
        let mut caps: Vec<&String> = cfg.capabilities.iter().collect();
        caps.sort();
        let executable_path = match cfg.browser {
            crate::engine::BrowserKind::Builtin => None,
            crate::engine::BrowserKind::Chromium => cfg.chromium_path.as_ref(),
            crate::engine::BrowserKind::Firefox => cfg.firefox_path.as_ref(),
            crate::engine::BrowserKind::WebKit => cfg.webkit_path.as_ref(),
            crate::engine::BrowserKind::Servo => cfg.servo_path.as_ref(),
        }
        .map(|p| p.display().to_string());
        let doc = json!({
            "browser": {
                "browserName": cfg.browser.as_str(),
                "isolated": cfg.isolated,
                "launchOptions": {
                    "headless": cfg.headless,
                    "executablePath": executable_path,
                    "args": cfg.launch_args,
                },
                "contextOptions": {
                    "viewport": {
                        "width": cfg.viewport.width,
                        "height": cfg.viewport.height,
                    },
                    "ignoreHTTPSErrors": cfg.ignore_https_errors,
                    "userAgent": cfg.user_agent,
                }
            },
            "outputDir": cfg.output_dir.display().to_string(),
            "timeouts": {
                "action": cfg.action_timeout.as_millis(),
                "navigation": cfg.navigation_timeout.as_millis(),
                "idle": cfg.idle_timeout.as_millis(),
            },
            "capabilities": caps,
        });
        let mut resp = ToolResponse::new();
        resp.add_result(serde_json::to_string_pretty(&doc)?);
        Ok(resp.to_mcp_result())
    })
}
