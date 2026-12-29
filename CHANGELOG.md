# Changelog

All notable changes to `papz` are documented here.

---

## [Unreleased]

### Added
- **Opt-in 2-Tool Code Mode Profile (`--mode code` / `--caps code-only` / `PAPZ_MODE=code`):** Exposes only `browser_api_search` and `browser_run_code` in `tools/list` (1,523 bytes vs. 42,907 bytes for the full 87-tool catalog, a 96.5% Turn-1 schema reduction), while preserving full Classic `@playwright/mcp` compatibility as the default (`--mode classic`).
- **On-Demand API Discovery (`browser_api_search`, `script` capability):** Read-only static catalog search over all 24 `page.*` sandbox methods with keyword and category filtering (`navigation`, `inspect`, `input`, `audit`, `tabs`, `network`) and `--read-only` awareness.
- **Expanded QuickJS-ng `page.*` Runtime (12 -> 24 async methods):** Added `page.snapshotDiff`, `page.auditA11y`, `page.auditLayout`, `page.annotate`, `page.waitFor`, `page.pressKey`, `page.selectOption`, `page.resize`, `page.tabs`, `page.consoleMessages`, `page.networkRequests`, and `page.close`, backed by shared Rust audit and annotation engines so full multi-viewport QA sweeps execute in 1 MCP round-trip.
- **Live Integration Suite (`tests/code_mode_integration.rs`):** Verifies the 2-tool `tools/list` payload cap, `browser_api_search` filtering, single-turn 15-step Chromium QA sweep, 8 KB spillback truncation, and untrusted-page exception framing.

### Security
- **MAESTRO Code Mode Hardening (`src/security.rs`, `src/script.rs`, `src/tools/script.rs`):** Enforced a default 8 KB output cap (`maxBytes`, default `8192`) on `browser_run_code` with safe `outputDir` JSON spillback so large script returns cannot blow up agent context, and added `wrap_untrusted_page_error()` to strip control characters, cap length, and wrap page-originated or script-thrown exceptions in `[UNTRUSTED_PAGE_EXCEPTION ...]` markers to mitigate exception-mediated prompt injection.

## [0.1.1] (2026-12-26)

### Added
- **Startup `storageState` & Sandbox Env Parity (mirrors `microsoft/playwright-mcp#1923` & `#1862`):** Added `browser.contextOptions.storageState`, `--storage-state`, `PAPZ_STORAGE_STATE` / `PLAYWRIGHT_MCP_STORAGE_STATE` startup hydration (sandboxed via `resolve_safe_read_path` with `Page.addScriptToEvaluateOnNewDocument` origin `localStorage` replay), plus `--no-sandbox` / `PLAYWRIGHT_MCP_SANDBOX=false` launch-arg parity.

### Security
- **Dangling Symlink Sandbox Escape (`src/security.rs`, mirrors `microsoft/playwright#44825` / `#44828` in `playwright-mcp v0.0.88`):** Updated `canonicalize_with_tail` to inspect `symlink_metadata` and resolve symlink targets (including dangling symlinks and symlinked directories) with a 40-hop fail-closed cycle guard before checking allowed roots and sensitive-file denylists. Added `security::tests::blocks_dangling_symlinks_escaping_sandbox`.
- **RustSec Advisory Audit (`rustsec/advisory-db` @ `bc59f0e1a`):** Verified `cargo audit` across all 102 dependencies (`0` vulnerabilities, `0` warnings).

## [0.1.0] (2026-12-25)

Initial pre-1.0 release.

### Added
- **Native Rust MCP browser automation server (`papz`):** Single 6 to 7 MB binary with zero Node.js runtime, drop-in compatible with `@playwright/mcp` JSON configs and `--caps` flags, delivering 5.7 ms cold starts and ~8 MB idle driver RAM.
- **Four native browser engine backends (`--browser chromium|firefox|webkit|servo`):**
  - Chromium, Chrome, and Edge via direct Chrome DevTools Protocol (CDP), including cross-origin iframes (OOPIF), open Shadow DOM clicks, and renderer crash recovery.
  - Firefox via direct W3C WebDriver BiDi (no `geckodriver`).
  - WebKit / Safari (`WebKitWebDriver`, `WPEWebDriver`, macOS `safaridriver`) and Rust-native Servo (`servoshell`) via pure-Tokio W3C WebDriver HTTP/1.1.
- **86 MCP tools across 9 capability groups:**
  - Core navigation, tabs, input, ARIA snapshots with token-saving `diff: true` and `maxChars`, console/network logs, cookies/localStorage/sessionStorage, PDF export, request routing, W3C HAR 1.2 export, coordinate mouse vision tools, element/text assertions, Chrome/Perfetto tracing, optional `ffmpeg` screencast video with chapters and click indicators, and headless Set-of-Mark visual annotations (`browser_annotate`).
  - Built-in WCAG 2.1 AA contrast and ARIA audits (`browser_audit_a11y`) and responsive overflow/clipping/tap-target checks (`browser_audit_layout`).
- **Authenticated loopback relay and MV3 Chrome extension (`papz relay`, `papz pair`, `--relay`, `extension/`):**
  - One-time 8-character Crockford Base32 pairing codes (10-minute TTL, 5-attempt lockout), CSWSH `Origin` validation, constant-time Bearer auth, `0600` atomic state persistence, and per-tab Read-Only locks enforced on both sides.
- **Sandboxed QuickJS-ng multi-step script engine (`browser_run_code`, `--caps script`):**
  - Embedded ES2023 async `page.*` runner with 32 MiB heap cap, 512 KiB stack cap, bytecode interrupt timeouts, persistent host-side `state` mirror, and zero host filesystem or network APIs.
- **7 standalone headless QA CLI commands:** `doctor`, `shot`, `a11y`, `visual-regression`, `responsive-audit`, `relay`, `pair`.
- **Security and modular builds:** Fail-closed `--read-only` and `--allow-domains` guardrails, canonical symlink and credential-denylist filesystem sandboxing, URL scheme allowlisting, and optional Cargo features (`default = ["quickjs", "relay"]`; `--no-default-features` builds pure Rust without a C compiler).
- **Documentation and packaging:** MIT License, commented `config/papz.example.json`, `install.sh`, `BENCHMARKS.md`, `COMPATIBILITY.md`, `INSTALL.md`, `SECURITY.md`, and `TODO.md`.
