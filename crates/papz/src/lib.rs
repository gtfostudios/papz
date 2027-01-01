//! `papz` — Independent native Rust browser-automation MCP server and QA library.
//!
//! Provenance & Compatibility:
//! This crate is NOT Playwright and contains zero Playwright or Node.js code. It was
//! engineered from scratch in Rust on direct browser protocols (Chrome DevTools Protocol)
//! by studying and referencing upstream Playwright MCP tool contracts so existing MCP
//! clients and configs work drop-in without a Node.js runtime.

#![warn(clippy::await_holding_lock)]

pub mod ai_render;
pub mod bidi;
pub mod browser;
pub mod cdp;
pub mod cdp_server;
pub mod config;
pub mod context;
pub mod engine;
pub mod mcp;
pub mod qa;
#[cfg(feature = "relay")]
pub mod relay;
pub mod response;
pub mod sandbox;
pub mod script;
pub mod security;
pub mod snapshot_engine;
pub mod tools;
pub mod webdriver;
