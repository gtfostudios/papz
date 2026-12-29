# Engineering Methodology, Function-by-Function Parity & Test Matrix

> **Independent Rust Reimplementation:** `papz` is **not** Playwright and contains zero Playwright, Chromium, or Node.js runtime code. We built it from scratch in Rust on direct browser protocols (in-process zero-copy Rust `builtin`, Chrome DevTools Protocol, W3C WebDriver BiDi, and W3C WebDriver HTTP) by studying upstream `@playwright/mcp` tool contracts one vertical slice at a time. Across `v0.2.2`, `papz` delivers **82 of 83 upstream MCP tools** (100% of safe functionality, plus 1 intentional host-RCE security refusal), **5 additional built-in audit, Set-of-Mark, and Code Mode tools** (**87 MCP tools total**), **7 native terminal QA CLI commands**, an **11-crate Cargo workspace** (`#![forbid(unsafe_code)]` across all 9 foundation and built-in browser crates plus the isolated zero-dep `papz-simd` runtime SIMD leaf crate), **TOML v1.1 configuration**, **86 unit tests**, **25 integration and conformance suites**, and full-stack `x86_64` and `aarch64` `Pss`/`VmRSS` benchmarks.

---

## 1. Development Methodology (Contract-First Vertical Slicing)

Rather than attempting a monolithic rewrite or translating Node/TypeScript line-by-line, we built `papz` through a strict 5-step clean-room vertical-slice loop:

1. **Upstream Contract Audit:**
   - Inspected all backend tool definitions in Microsoft's Apache-2.0 `playwright-core/src/tools/backend/*.ts` (83 tools total) and `playwright-mcp` CLI schema.
   - Mapped every tool's exact JSON Schema (`inputSchema`), capability group (`core`, `storage`, `pdf`, `network`, `vision`, `testing`, `devtools`, `script`, `config`), Markdown response format, and edge-case semantics (LIFO route precedence, `ref` vs. `target` element addressing, stateful cursor coordinates, and modal dialog interruption).

2. **Idiomatic Rust + Multi-Engine `BrowserEngine` Trait:**
   - Implemented all core tools against `Arc<dyn BrowserEngine>` (`crates/papz/src/engine.rs`), supporting five selectable engines (`--browser builtin|chromium|firefox|webkit|servo`).
   - Preserved dual-era schema compatibility: accepts both classic `ref` and newer upstream `target` on every element-targeting tool via `snapshot_engine::extract_target_arg()`.
   - Improved on upstream wherever Rust enables a faster or safer design: direct zero-JSON Rust `u32` Arena ARIA snapshots on `builtin`, racing `mouseReleased` against `Page.javascriptDialogOpening` with `tokio::select!` on CDP, headless Set-of-Mark `browser_annotate`, ref-normalized snapshot diffs, and 40-hop dangling-symlink filesystem sandboxing.

3. **5-Layer Verification Gate After Every Slice:**
   - **Static and Safety Gate:** `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `#![forbid(unsafe_code)]` across all 9 foundation and built-in browser crates (runtime CPU SIMD intrinsics isolated inside `papz-simd`; C99 FFI isolated to `rquickjs` under Linux `Landlock` + `W^X` `seccomp-bpf`), zero runtime panics on untrusted input.
   - **Deterministic Unit Suite (`86` tests):** Pure-Rust tests covering TOML v1.1 config parsing, `papz-simd` (`AVX2`, `SSSE3`/`SSE2`, `NEON`/`DotProd`, SWAR), `BinaryFuse8`, `LZ4` cold-tab parking, 256-entry MIME jump table, IDNA2008 Punycode, RFC 7541 HPACK Huffman/dynamic tables, pooled RFC 9113 HTTP/2 (`H2ClientSession`), RFC 8305 Happy Eyeballs v2, `sqwsh` `zstd`/`br` + RFC 9842 `dcz`/`dcb` shared-dictionary decoding, `FsstDiskCacheBackend`, 16-byte `ByteView` German Strings, 32-byte `NodeSlot` `u32` Arena DOM, OWASP LLM01 hidden prompt-injection filtering, `windows-1252` / `iso-8859-1` charsets, `<form>` serialization, `128 KiB` TrueType `glyf` mask atlas, Fixed-Huffman + LZ77 PNG encoding, `TaffyArenaTree` CSS Grid/Flexbox, `SpinelessDirtyQueue`, WCAG contrast, PNG `8x8` SSIM heatmaps, HAR 1.2, relay auth, Linux `Landlock` + `W^X` `seccomp-bpf` confinement, and sandbox path guards.
   - **Standards Conformance and Live Integration Suites (`25` suites):** Dedicated suites under `crates/papz/tests/` covering offline WHATWG HTML5/CSS/Taffy conformance (`html5_conformance.rs`), standalone `--browser builtin` Classic MCP + `--mode code` + `fetch()`/`WebSocket`/audits/Set-of-Mark (`builtin_integration.rs`), live Chromium CDP (`phase0` through `phase8`), Firefox BiDi, WebKit HTTP, Servo HTTP, Direct Attach, MV3 Relay, QuickJS sandbox, and adversarial `security_integration.rs`.

---

## 2. Complete Function-by-Function Parity & Test Matrix

### Phase 0: Core Runtime, Workspace & Protocol Infrastructure

| Component | Rust Crate / Module | Verified By |
| :--- | :--- | :--- |
| CLI flags & validated TOML v1.1 config loader (`papz.toml`) | `crates/papz/src/config.rs` | `config::tests::*`, `tests/builtin_integration.rs`, `tests/phase0_integration.rs` |
| In-process zero-copy Rust browser (`--browser builtin`, Stage 1/2/3 + runtime SIMD) | `papz-{simd,math,wire,dom,style,layout,paint,builtin}` | `tests/builtin_integration.rs`, `tests/html5_conformance.rs` |
| Lazy headless Chromium launcher (`chrome-headless-shell` preference, `0700` temp profile) | `crates/papz/src/browser.rs` | `browser::tests::*`, `tests/phase0_integration.rs` |
| Async CDP WebSocket client + flat `sessionId` event multiplexing | `crates/papz/src/cdp.rs` | `tests/phase0_integration.rs` |
| Direct W3C WebDriver BiDi (Firefox) & W3C WebDriver HTTP/1.1 (WebKit, Servo) | `crates/papz/src/{bidi,webdriver}.rs` | `bidi::tests::*`, `tests/{firefox,webkit,servo}_integration.rs` |
| Multi-tab context manager, telemetry flush, OOPIF auto-attach, crash recovery | `crates/papz/src/context.rs` | `tests/builtin_integration.rs`, `tests/phase2a_integration.rs`, `tests/phase8_integration.rs` |
| Line-delimited JSON-RPC 2.0 stdio loop, 16 MiB frame cap, `SIGINT`/`SIGTERM` teardown | `crates/papz/src/mcp.rs` | `mcp::tests::*`, all integration suites |
| Native Rust Arena + JS ARIA walker, YAML distiller, `diff: true`, `maxChars`, bbox resolver | `papz-dom`, `crates/papz/src/snapshot_engine.rs` | `snapshot_engine::tests::*`, `tests/builtin_integration.rs`, `tests/phase1_slice3.rs` |
| Defense-in-depth Linux `Landlock` + `W^X` `seccomp-bpf` self-sandbox, OWASP LLM01 snapshot filter, 40-hop symlink sandbox, connect-time SSRF guard | `papz-net`, `papz-sec`, `papz-dom`, `crates/papz/src/{sandbox,security}.rs` | `sandbox::tests::*`, `security::tests::*`, `papz_dom::tests::*`, `tests/security_integration.rs` |

---

### Phase 1: Core MVP (21 Upstream Tools)

| # | Tool Name | Upstream Source | Rust Module | Cap | Verification Suites |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | `browser_navigate` | `navigate.ts` | `tools/navigate.rs` | `core-navigation` | `builtin_integration.rs`, `phase1_slice1.rs`, `security_integration.rs` |
| 2 | `browser_resize` | `common.ts` | `tools/common.rs` | `core` | `validates_viewport_dimensions`, `phase1_slice1.rs` |
| 3 | `browser_close` | `common.ts` | `tools/common.rs` | `core` | `phase1_slice1.rs` |
| 4 | `browser_take_screenshot` | `screenshot.ts` | `tools/screenshot.rs` | `core` | `builtin_integration.rs`, `phase1_slice2.rs`, `security_integration.rs` |
| 5 | `browser_evaluate` | `evaluate.ts` | `tools/evaluate.rs` | `core` | `builtin_integration.rs`, `phase1_slice2.rs` |
| 6 | `browser_console_messages` | `console.ts` | `tools/console.rs` | `core` | `builtin_integration.rs`, `phase1_slice2.rs` |
| 7 | `browser_network_requests` | `network.ts` | `tools/network.rs` | `core` | `builtin_integration.rs`, `phase1_slice2.rs` |
| 8 | `browser_snapshot` | `snapshot.ts` | `tools/snapshot.rs` | `core` | `builtin_integration.rs`, `phase1_slice3.rs`, `phase8_integration.rs` |
| 9 | `browser_click` | `snapshot.ts` | `tools/snapshot.rs` | `core` | `builtin_integration.rs`, `phase1_slice3.rs`, `phase8_integration.rs` |
| 10 | `browser_type` | `keyboard.ts` | `tools/keyboard.rs` | `core` | `builtin_integration.rs`, `phase1_slice4.rs` |
| 11 | `browser_fill_form` | `form.ts` | `tools/form.rs` | `core` | `phase1_slice4.rs` |
| 12 | `browser_select_option` | `snapshot.ts` | `tools/snapshot.rs` | `core` | `phase1_slice4.rs` |
| 13 | `browser_press_key` | `keyboard.ts` | `tools/keyboard.rs` | `core` | `parses_named_keys_and_modifier_chords`, `phase1_slice4.rs` |
| 14 | `browser_hover` | `snapshot.ts` | `tools/snapshot.rs` | `core` | `phase1_slice4.rs` |
| 15 | `browser_wait_for` | `wait.ts` | `tools/wait.rs` | `core` | `phase1_slice5.rs` |
| 16 | `browser_handle_dialog` | `dialogs.ts` | `tools/dialogs.rs` | `core` | `phase1_slice5.rs` |
| 17 to 21 | `browser_cookie_{list,get,set,delete,clear}` (5) | `cookies.ts` | `tools/cookies.rs` | `storage` | `builtin_integration.rs`, `phase1_slice5.rs` |

---

### Phase 2: Multi-Tab, Storage & Media Emulation (19 Upstream Tools)

| # | Tool Name | Upstream Source | Rust Module | Cap | Verification Suites |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 22 | `browser_tabs` | `tabs.ts` | `tools/tabs.rs` | `core-tabs` | `phase2a_integration.rs` |
| 23 | `browser_navigate_back` | `navigate.ts` | `tools/navigate.rs` | `core-navigation` | `phase2a_integration.rs` |
| 24 | `browser_emulate_media` | `emulation.ts` | `tools/emulation.rs` | `core` | `builds_cdp_media_features_and_clears_nulls`, `phase2a_integration.rs` |
| 25 | `browser_network_request` | `network.ts` | `tools/network.rs` | `core` | `phase2a_integration.rs` |
| 26 | `browser_file_upload` | `files.ts` | `tools/files.rs` | `core` | `phase2a_integration.rs`, `security_integration.rs` |
| 27 | `browser_drag` | `snapshot.ts` | `tools/snapshot.rs` | `core` | `phase2a_integration.rs` |
| 28 | `browser_drop` | `files.ts` | `tools/files.rs` | `core` | `phase2a_integration.rs`, `security_integration.rs` |
| 29 to 33 | `browser_localstorage_{list,get,set,delete,clear}` (5) | `webstorage.ts` | `tools/webstorage.rs` | `storage` | `phase2b_integration.rs` |
| 34 to 38 | `browser_sessionstorage_{list,get,set,delete,clear}` (5) | `webstorage.ts` | `tools/webstorage.rs` | `storage` | `phase2b_integration.rs` |
| 39 to 40 | `browser_storage_state` / `browser_set_storage_state` (2) | `storage.ts` | `tools/storage.rs` | `storage` | `roundtrips_storage_state_json`, `phase2b_integration.rs`, `security_integration.rs` |

---

### Phase 3: Search, History & Fine-Grained Input (11 Upstream Tools)

| # | Tool Name | Upstream Source | Rust Module | Cap | Verification Suites |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 41 | `browser_find` | `find.ts` | `tools/find.rs` | `core` | `builtin_integration.rs`, `phase3_integration.rs`, `security_integration.rs` |
| 42 | `browser_navigate_forward` | `navigate.ts` | `tools/navigate.rs` | `core-navigation` | `phase3_integration.rs` |
| 43 | `browser_reload` | `navigate.ts` | `tools/navigate.rs` | `core-navigation` | `phase3_integration.rs` |
| 44 | `browser_console_clear` | `console.ts` | `tools/console.rs` | `core` | `phase3_integration.rs` |
| 45 | `browser_network_clear` | `network.ts` | `tools/network.rs` | `core` | `phase3_integration.rs` |
| 46 to 47 | `browser_check` / `browser_uncheck` (2) | `snapshot.ts` | `tools/snapshot.rs` | `core-input` | `phase3_integration.rs` |
| 48 to 50 | `browser_keydown` / `browser_keyup` / `browser_press_sequentially` (3) | `keyboard.ts` | `tools/keyboard.rs` | `core-input` | `phase3_integration.rs` |
| 51 | `browser_get_config` | `config.ts` | `tools/config.rs` | `config` | `phase3_integration.rs` |

---

### Phase 4: Network Interception & PDF (5 Upstream Tools)

| # | Tool Name | Upstream Source | Rust Module | Cap | Verification Suites |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 52 | `browser_pdf_save` | `pdf.ts` | `tools/pdf.rs` | `pdf` | `builtin_integration.rs` (selectable PDF 1.7), `phase4_integration.rs` |
| 53 | `browser_network_state_set` | `network.ts` | `tools/network.rs` | `network` | `phase4_integration.rs` |
| 54 to 56 | `browser_route` / `browser_route_list` / `browser_unroute` (3) | `route.ts` | `tools/route.rs` | `network` | `phase4_integration.rs`, `security_integration.rs` (Chromium/Firefox) |

---

### Phase 5: Vision Coordinates & Testing Assertions (11 Upstream Tools)

| # | Tool Name | Upstream Source | Rust Module | Cap | Verification Suites |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 57 to 62 | `browser_mouse_{move_xy,click_xy,down,up,drag_xy,wheel}` (6) | `mouse.ts` | `tools/mouse.rs` | `vision` | `maps_mouse_button_masks_and_validates_coords`, `phase5_integration.rs` |
| 63 to 66 | `browser_verify_{element_visible,text_visible,list_visible,value}` (4) | `verify.ts` | `tools/verify.rs` | `testing` | `builtin_integration.rs`, `phase5_integration.rs` |
| 67 | `browser_generate_locator` | `snapshot.ts` | `tools/snapshot.rs` | `testing` | `formats_locators_by_priority`, `phase5_integration.rs` |

---

### Phase 6: DevTools, Tracing, Video, Recorder & WebMCP (15 Implemented + 1 Intentional Security Refusal)

| # | Tool Name | Upstream Source | Rust Module | Cap | Local Delta / Enhancement | Verification Suites |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 68 to 69 | `browser_highlight` / `browser_hide_highlight` (2) | `devtools.ts` | `tools/devtools.rs` | `devtools` | Multi-element labelled overlays in headless PNGs | `phase6a_integration.rs` |
| 70 to 71 | `browser_start_tracing` / `browser_stop_tracing` (2) | `tracing.ts` | `tools/tracing.rs` | `devtools` | Chromium CDP only: streams Chrome/Perfetto `.json` + long-task summary | `phase6a_integration.rs` |
| 72 to 76 | `browser_{start,stop}_video`, `browser_video_{chapter,show_actions,hide_actions}` (5) | `video.ts` | `tools/video.rs` | `devtools` | Chromium CDP + `ffmpeg` (`libx264` MP4 / `libvpx-vp9` WebM) | `phase6b_integration.rs` |
| 77 | `browser_annotate` | `devtools.ts` | `tools/devtools.rs` | `devtools` | Headless Set-of-Mark (SoM) overlays on both `builtin` and external engines | `builtin_integration.rs`, `phase6c_integration.rs` |
| 78 | `browser_resume` | `devtools.ts` | `tools/devtools.rs` | `devtools` | Chromium CDP `Debugger.resume` / `stepOver` | `phase6c_integration.rs` |
| 79 to 80 | `browser_start_recording` / `browser_stop_recording` (2) | `recorder.ts` | `tools/recorder.rs` | `devtools` | Chromium CDP locator recorder (`getByRole`, `getByTestId`, `getByLabel`) | `phase6c_integration.rs` |
| 81 to 82 | `browser_webmcp_list` / `browser_webmcp_call` (2) | `webmcp.ts` | `tools/webmcp.rs` | `devtools` | Chromium CDP `navigator.modelContext` inspection with untrusted-content guardrail | `phase6c_integration.rs` |
| 83 | `browser_run_code_unsafe` | `runCode.ts` | `tools/script.rs` (`browser_run_code`) | `script` | **Intentional security upgrade:** upstream executes arbitrary Node `vm` code on the host. Replaced with sandboxed QuickJS-ng (`32 MiB` heap cap, `512 KiB` stack cap, bytecode timeout, zero host FS/network) | `builtin_integration.rs`, `script_integration.rs`, `code_mode_integration.rs` |

---

### Beyond Upstream: 5 Built-In MCP Tools + 7 Native CLI Subcommands (87 MCP Tools Total)

| Type | Name | Rust Module | What It Adds Beyond `@playwright/mcp` | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **MCP (`testing`)** | `browser_audit_a11y` | `tools/audit.rs` | Zero-dep ARIA + live computed WCAG 2.1 AA sRGB contrast ratios (`>= 4.5:1` / `>= 3.0:1`) | `builtin_integration.rs`, `phase8_integration.rs` |
| **MCP (`testing`)** | `browser_audit_layout` | `tools/audit.rs` | Horizontal overflow, broken images, clipped toolbars, table h-scroll, wrapped buttons, small tap targets | `builtin_integration.rs`, `phase8_integration.rs` |
| **MCP (`network`)** | `browser_network_export_har` | `tools/network.rs` | Standard W3C HAR 1.2 JSON export (`0600` permissions) | `builtin_integration.rs`, `phase8_integration.rs`, `security_integration.rs` |
| **MCP (`script`)** | `browser_api_search` | `tools/script.rs` | Read-only catalog search over 24 `page.*` methods for 2-tool `--mode code` (`96.5%` smaller Turn-1 schema) | `code_mode_integration.rs` |
| **MCP (`script`)** | `browser_run_code` | `tools/script.rs`, `script.rs` | Sandboxed QuickJS-ng async `page.*` runner (`8 KiB` output cap with spillback, untrusted exception framing) | `builtin_integration.rs`, `code_mode_integration.rs` |
| **CLI** | `papz doctor` | `qa.rs` | Host self-test: `builtin` + external browser discovery, QuickJS & Relay status, idle RSS, handshake latency | Verified on Linux `aarch64` & `x86_64` |
| **CLI** | `papz shot` / `a11y` / `visual-regression` / `responsive-audit` | `qa.rs` | Parallel multi-route screenshot, SSIM diff, WCAG ARIA, and 6-viewport responsive audits (`3.6x` faster than Puppeteer) | `qa::tests::*`, live QA runs |
| **CLI** | `papz relay` / `papz pair` | `relay.rs` | Authenticated `127.0.0.1` WS relay + Crockford 10m pairing + CSWSH `Origin` defense + per-tab Read-Only locks + MV3 extension | `relay::tests::*`, `phase7_relay_integration.rs` |

---

## 3. Engine Selection Guide (`--browser <engine>`)

| Engine | Best For | Intentional Boundaries |
| :--- | :--- | :--- |
| **`builtin`** (`papz-builtin` in-process Rust) | Fast daily agent browsing, DOM/ES2023 scripts, `fetch()`, `WebSocket`, OWASP LLM01-filtered ARIA snapshot diffs, Flexbox/Grid layout & WCAG audits, Set-of-Mark PNGs, selectable PDF 1.7 (`8.3 to 15.3 MiB Pss` on `x86_64`, zero external binary, Linux `Landlock` + `W^X` `seccomp-bpf` sandbox) | Does not run WebGL/WebGPU 3D canvases, hardware DRM media, or background ServiceWorkers |
| **`chromium`** (`chrome-headless-shell` / Chrome, CDP) | Full Blink/V8 web apps, WebGL/Canvas rendering, CDP Perfetto tracing, `ffmpeg` screencast video, route interception, OOPIF Shadow DOM | `~283 MiB` external binary, `~221 MiB Pss` (`9` procs / `61` threads) |
| **`firefox`** (Direct W3C WebDriver BiDi) | Cross-engine Gecko layout verification and route interception without `geckodriver` | `~308 MiB` external binary, `~532 MiB Pss`, no CDP tracing/video |
| **`webkit`** / **`servo`** (W3C WebDriver HTTP/1.1) | WebKit (`WebKitWebDriver`/`safaridriver`) and experimental Servo (`servoshell`) smoke testing | Serial WebDriver window handle; no PDF, tracing, or route interception |
| **`papz relay`** (MV3 Chrome Extension) | Inspecting authenticated human tabs in your live desktop Chrome window with per-tab Read-Only locks | Requires human 8-character pairing code approval |

---

## 4. Running the Verification Suite

```bash
# 1. Static lint + 86 unit tests across all 11 workspace crates
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --lib --release

# 2. Offline HTML5/CSS/Taffy conformance + live in-process builtin integration suites (zero external browser needed)
cargo test -p papz --test html5_conformance --test builtin_integration --release

# 3. Host health & live handshake timing
./target/release/papz doctor --json
```
