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
        && args.chromium.is_none()
        && args.firefox.is_none()
        && args.webkit.is_none()
        && args.servo.is_none()
        && std::env::var("PAPZ_BROWSER")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
    {
        cfg.browser = papz::engine::BrowserKind::Builtin;
    }

    // Apply the in-process Landlock + W^X seccomp-bpf self-sandbox only for commands that
    // actually execute the built-in browser engine without spawning external browser binaries
    // or binding relay/CDP sockets first (`serve-cdp` applies the sandbox right after binding).
    let should_apply_sandbox = cfg.browser == papz::engine::BrowserKind::Builtin
        && match &args.command {
            None => true,
            Some(papz::qa::QaCommand::Shot(s)) => {
                if args.output_dir.is_none() {
                    if let Some(parent) = s
                        .output
                        .as_deref()
                        .and_then(|p| p.parent())
                        .filter(|p| !p.as_os_str().is_empty())
                    {
                        cfg.output_dir = parent.to_path_buf();
                    }
                }
                true
            }
            Some(papz::qa::QaCommand::VisualRegression(v)) => {
                if args.output_dir.is_none() {
                    if let Some(ref out_dir) = v.out_dir {
                        cfg.output_dir = out_dir.clone();
                    }
                }
                true
            }
            Some(papz::qa::QaCommand::A11y(_)) => true,
            Some(papz::qa::QaCommand::ResponsiveAudit(r)) => {
                // Skip seccomp `execve` confinement when `--browsers` requests any external engine.
                r.browsers.as_deref().is_none_or(|csv| {
                    csv.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .all(|tok| {
                            tok.parse::<papz::engine::BrowserKind>()
                                .is_ok_and(|k| k == papz::engine::BrowserKind::Builtin)
                        })
                })
            }
            Some(
                papz::qa::QaCommand::Doctor(_)
                | papz::qa::QaCommand::Relay(_)
                | papz::qa::QaCommand::Pair(_)
                | papz::qa::QaCommand::Sheet(_)
                | papz::qa::QaCommand::ServeCdp(_),
            ) => false,
        };
    if should_apply_sandbox {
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
