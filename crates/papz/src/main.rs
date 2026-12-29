//! Binary entrypoint for `papz` (native Rust MCP stdio server + headless QA CLI).
//!
//! Independent Rust reimplementation built on direct browser protocols (CDP) for
//! drop-in Playwright-MCP protocol compatibility — not Playwright, zero Node.js runtime.

#![warn(clippy::await_holding_lock)]

use anyhow::Result;
use clap::Parser;
use papz::config::{CliArgs, ResolvedConfig};
use papz::context::BrowserContextManager;
use papz::mcp::run_stdio_server;
use papz::qa::run_qa_command;
use papz::tools::ToolRegistry;
use std::sync::Arc;
use tokio::sync::Mutex;

// Single-threaded Tokio runtime keeps idle MCP RSS ~6–8 MB while supporting concurrent CDP tasks.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = CliArgs::parse();
    let cfg = ResolvedConfig::from_cli(&args)?;
    if cfg.browser == papz::engine::BrowserKind::Builtin {
        papz::sandbox::apply_builtin_sandbox(&cfg)?;
    }
    if let Some(cmd) = args.command {
        let code = run_qa_command(cmd, cfg).await?;
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }
    let registry = Arc::new(ToolRegistry::for_config(&cfg));
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));
    run_stdio_server(ctx, registry).await
}
