//! Binary entrypoint for `papz` (native Rust MCP stdio server + headless QA CLI).
//!
//! Independent Rust reimplementation built on direct browser protocols (CDP) for
//! drop-in Playwright-MCP protocol compatibility — not Playwright, zero Node.js runtime.

#![warn(clippy::await_holding_lock)]

use anyhow::Result;
use clap::error::ErrorKind;
use clap::Parser;
use papz::ai_render::format_ai_error;
use papz::config::{CliArgs, ResolvedConfig};
use papz::context::BrowserContextManager;
use papz::mcp::run_stdio_server;
use papz::qa::run_qa_command_with_ai;
use papz::tools::ToolRegistry;
use std::sync::Arc;
use tokio::sync::Mutex;

// Single-threaded Tokio runtime keeps idle MCP RSS ~6–8 MB while supporting concurrent CDP tasks.
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let raw_ai_hint = std::env::args_os().any(|a| a == "--ai");
    let args = match CliArgs::try_parse() {
        Ok(a) => a,
        Err(err) => {
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) || !raw_ai_hint
            {
                err.exit();
            }
            eprintln!("{}", format_ai_error(&err.to_string(), None));
            std::process::exit(2);
        }
    };
    let ai = args.ai;
    if let Err(err) = run_main(args).await {
        if ai {
            eprintln!("{}", format_ai_error(&format!("{err:#}"), None));
        } else {
            eprintln!("Error: {err:?}");
        }
        std::process::exit(1);
    }
}

async fn run_main(args: CliArgs) -> Result<()> {
    let ai = args.ai;
    let mut cfg = ResolvedConfig::from_cli(&args)?;
    let is_serve_cdp = matches!(args.command, Some(papz::qa::QaCommand::ServeCdp(_)));
    if is_serve_cdp
        && args.browser.is_none()
        && std::env::var("PAPZ_BROWSER")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
    {
        cfg.browser = papz::engine::BrowserKind::Builtin;
    }
    if cfg.browser == papz::engine::BrowserKind::Builtin {
        papz::sandbox::apply_builtin_sandbox(&cfg)?;
    }
    if let Some(cmd) = args.command {
        if let papz::qa::QaCommand::ServeCdp(serve_args) = cmd {
            return papz::cdp_server::run_serve_cdp_cli(serve_args, cfg).await;
        }
        let code = run_qa_command_with_ai(cmd, cfg, ai).await?;
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }
    let registry = Arc::new(ToolRegistry::for_config(&cfg));
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));
    run_stdio_server(ctx, registry).await
}
