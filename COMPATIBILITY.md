# Engineering Methodology, Function-by-Function Parity & Test Matrix

> **Independent Rust Reimplementation**: `papz` is **not** Playwright and contains zero Playwright or Node.js runtime code. It was built from scratch in Rust on direct browser protocols (CDP, W3C WebDriver BiDi, and W3C WebDriver HTTP) by studying and referencing upstream `@playwright/mcp` tool contracts one vertical slice at a time — achieving **82 / 83 upstream tool parity** (100% of safe functionality; 1 intentional security refusal) + **4 built-in agent superpower tools** (**86 MCP tools total**, including sandboxed QuickJS-ng `browser_run_code`), **7 native CLI subcommands** (QA + authenticated MV3 extension relay), **46 unit tests**, **22 integration test suites** (Chromium, Firefox BiDi, WebKit HTTP, Servo, Direct Attach, Relay, QuickJS), and **13 head-to-head benchmark milestones**.

---

## 1. Development Methodology (Contract-First Vertical Slicing)

Rather than attempting a monolithic rewrite or blindly translating Node/TypeScript line-by-line, `papz` was built using a strict **5-step clean-room vertical-slice loop**:

1. **Upstream Contract Audit**:
   - Inspected all backend tool definitions in Microsoft's Apache-2.0 `playwright-core/src/tools/backend/*.ts` (83 tools total) and `playwright-mcp` CLI/config schema.
   - Mapped every tool's exact JSON Schema (`inputSchema`), capability group (`core`, `storage`, `pdf`, `network`, `vision`, `testing`, `devtools`, `config`), Markdown response format, and edge-case semantics (e.g., LIFO route precedence, `ref` vs `target` element addressing, stateful cursor coordinates, modal dialog interruption).
   - Maintained a live 83-tool master checklist organized into 9 progressive phases (Phases 0–8).

2. **Idiomatic Rust + Direct CDP Translation (Slice by Slice)**:
   - Implemented small, focused groups of tools (2–11 tools per slice) directly against **Chrome DevTools Protocol (CDP)** over `tokio-tungstenite` WebSockets with flat `sessionId` multiplexing.
   - Preserved **dual-era schema compatibility**: accepts both classic `ref` and newer upstream `target` on every element-targeting tool via `snapshot_engine::extract_target_arg()`.
   - Improved on upstream wherever CDP/Rust enables a cleaner, faster, or safer design (e.g., racing `mouseReleased` against `Page.javascriptDialogOpening` with `tokio::select!`, headless Set-of-Mark `browser_annotate`, ref-normalized snapshot diffs, symlink-safe filesystem sandboxing).

3. **5-Layer Verification Gate After Every Single Slice**:
   - **Static & Safety Gate**: `rustfmt --edition 2021`, `cargo clippy -p papz --all-targets -- -D warnings`, zero `unsafe` blocks, zero runtime `.unwrap()` / `.expect()` / `panic!()`.
   - **Deterministic Unit Tests (`46` tests)**: Pure-Rust tests covering config parsing, URL normalization, glob-to-regex compilation, ARIA tree distillation & YAML diffing, Playwright locator formatting, keyboard chord parsing, cookie domain/path matching, HAR 1.2 generation, `ffmpeg` argument building, relay pairing/auth, and security sandbox/URL/regex rules.
   - **Live Browser Integration Tests (`22` test suites)**: Each slice adds a dedicated integration test under `tests/` that spawns a local `tokio::net::TcpListener` HTTP fixture, launches real browsers (`chrome-headless-shell`, Firefox, WebKit, Servo), dispatches actual JSON-RPC 2.0 `tools/call` frames through `mcp::handle_raw_frame`, and asserts live DOM state, cookies, PDFs, MP4 bytes, Chrome trace JSON, HAR files, relay isolation, QuickJS sandboxing, and error cases.
   - **Head-to-Head Longitudinal Benchmarking (`bench_mcp.py`, Milestones 1–13)**: After every slice, the exact same JSON-RPC workflow (growing from 3 RPCs in Slice 1 to **11 scenarios / 10 browser sessions / 81 RPCs** in Milestone 13) was executed back-to-back against Microsoft's Node `@playwright/mcp` and Rust `papz` on the same Raspberry Pi 5 (`aarch64`), verifying identical behavioral assertions while logging cold start, `VmRSS`/`VmHWM`, process tree RSS, cumulative driver CPU, and wall time.
   - **Adversarial Security Verification (`tests/security_integration.rs`)**: Live Chromium attack suite verifying blocked URL schemes (`file://`, `chrome://`, `view-source:`, `javascript:`), path traversal rejection, symlink-to-`/etc/passwd` blocking across upload/drop/route/storage, oversized regex rejection, and `0600` file permissions on exported secrets.

---

## 2. Complete Function-by-Function Parity & Test Matrix

### Phase 0 — Core Runtime & Protocol Infrastructure

| Component | Rust Module | Verified By (Unit & Live Chromium Tests) |
| :--- | :--- | :--- |
| CLI flags & MCP-compatible JSON config loader (`papz.config.json`) | `src/config.rs` | `config::tests::parses_mcp_config_file` · `tests/phase0_integration.rs` |
| Lazy headless Chromium launcher (`chrome-headless-shell` preference, `0700` temp profile, `kill_on_drop`, crash check) | `src/browser.rs` | `browser::tests::extracts_devtools_url_from_chromium_stderr` · `tests/phase0_integration.rs` |
| Async CDP WebSocket client + flat `sessionId` event multiplexing | `src/cdp.rs` | `tests/phase0_integration.rs` (`live_chromium_launch_events_and_shutdown`) |
| Multi-tab context manager, named `isolatedContext`, 500-entry ring buffers, OOPIF auto-attach, crash recovery | `src/context.rs` | `tests/phase0_integration.rs` · `tests/phase2a_integration.rs` · `tests/phase8_integration.rs` |
| Line-delimited JSON-RPC 2.0 stdio loop, 16 MiB frame cap, 10s idle watchdog, `SIGINT`/`SIGTERM` teardown | `src/mcp.rs` | `mcp::tests::handles_initialize_ping_and_tools_list` · all `tests/phase*.rs` |
| MCP Markdown + base64 image response builder | `src/response.rs` | `response::tests::formats_mcp_markdown_sections` |
| In-page DOM/Shadow-DOM/iframe ARIA walker, YAML distiller, `diff: true`, `maxChars`, actionable box polling | `src/snapshot_engine.rs` | `snapshot_engine::tests::distills_generic_wrappers_and_renders_aria_yaml` · `computes_token_lean_snapshot_diffs_and_truncates_on_line_budget` · `tests/phase1_slice3.rs` · `tests/phase8_integration.rs` |
| Defense-in-depth sandbox, symlink/credential denylist, URL scheme allowlist, bounded regex, `0600`/`0700` perms | `src/security.rs` | `security::tests::blocks_path_traversal_and_sensitive_files` · `enforces_navigation_url_scheme_allowlist` · `rejects_invalid_qa_usernames_and_oversized_regexes` · `tests/security_integration.rs` |

---

### Phase 1 — Core MVP (17 Upstream Tools)

| # | Tool Name | Upstream Source | Rust Module | Cap | Unit Test(s) | Live Chromium Test |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `browser_navigate` | `navigate.ts` | `tools/navigate.rs` | `core-navigation` | `normalizes_missing_schemes_for_navigation` · `enforces_navigation_url_scheme_allowlist` | `phase1_slice1.rs` · `security_integration.rs` · `bench_mcp.py` (A–K) |
| 2 | `browser_resize` | `common.ts` | `tools/common.rs` | `core` | `validates_viewport_dimensions` | `phase1_slice1.rs` · `bench_mcp.py` (B) |
| 3 | `browser_close` | `common.ts` | `tools/common.rs` | `core` | — | `phase1_slice1.rs` · `bench_mcp.py` (B–K) |
| 4 | `browser_take_screenshot` | `screenshot.ts` | `tools/screenshot.rs` | `core` | `infers_screenshot_format_from_type_or_extension` | `phase1_slice2.rs` · `security_integration.rs` · `bench_mcp.py` (C) |
| 5 | `browser_evaluate` | `evaluate.ts` | `tools/evaluate.rs` | `core` | `wraps_arrow_functions_and_bare_expressions` | `phase1_slice2.rs` · `bench_mcp.py` (C, G, I, J) |
| 6 | `browser_console_messages` | `console.ts` | `tools/console.rs` | `core` | `console_severity_ranking_includes_higher_severities` | `phase1_slice2.rs` · `bench_mcp.py` (C) |
| 7 | `browser_network_requests` | `network.ts` | `tools/network.rs` | `core` | `hides_successful_static_assets_but_keeps_errors_and_fetches` | `phase1_slice2.rs` · `bench_mcp.py` (C) |
| 8 | `browser_snapshot` | `snapshot.ts` | `tools/snapshot.rs` | `core` | `distills_generic_wrappers_and_renders_aria_yaml` · `computes_token_lean_snapshot_diffs_and_truncates_on_line_budget` | `phase1_slice3.rs` · `phase8_integration.rs` · `bench_mcp.py` (D–K) |
| 9 | `browser_click` | `snapshot.ts` | `tools/snapshot.rs` | `core` | `encodes_modifier_bitmask_per_cdp_spec` | `phase1_slice3.rs` · `phase8_integration.rs` (Shadow DOM) · `bench_mcp.py` (D, F, K) |
| 10 | `browser_type` | `keyboard.ts` | `tools/keyboard.rs` | `core` | `parses_named_keys_and_modifier_chords` | `phase1_slice4.rs` · `bench_mcp.py` (E) |
| 11 | `browser_fill_form` | `form.ts` | `tools/form.rs` | `core` | — | `phase1_slice4.rs` · `bench_mcp.py` (E) |
| 12 | `browser_select_option` | `snapshot.ts` | `tools/snapshot.rs` | `core` | — | `phase1_slice4.rs` |
| 13 | `browser_press_key` | `keyboard.ts` | `tools/keyboard.rs` | `core` | `parses_named_keys_and_modifier_chords` | `phase1_slice4.rs` |
| 14 | `browser_hover` | `snapshot.ts` | `tools/snapshot.rs` | `core` | — | `phase1_slice4.rs` |
| 15 | `browser_wait_for` | `wait.ts` | `tools/wait.rs` | `core` | — | `phase1_slice5.rs` · `bench_mcp.py` (F) |
| 16 | `browser_handle_dialog` | `dialogs.ts` | `tools/dialogs.rs` | `core` | — | `phase1_slice5.rs` · `bench_mcp.py` (F) |
| 17–21 | `browser_cookie_{list,get,set,delete,clear}` (5) | `cookies.ts` | `tools/cookies.rs` | `storage` | `extracts_host_and_matches_cookie_domain_and_path` | `phase1_slice5.rs` · `bench_mcp.py` (F, H) |

---

### Phase 2 — Full `agy` Parity (23 Upstream Tools)

| # | Tool Name | Upstream Source | Rust Module | Cap | Unit Test(s) | Live Chromium Test |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 22 | `browser_tabs` | `tabs.ts` | `tools/tabs.rs` | `core-tabs` | — | `phase2a_integration.rs` · `bench_mcp.py` (G) |
| 23 | `browser_navigate_back` | `navigate.ts` | `tools/navigate.rs` | `core-navigation` | — | `phase2a_integration.rs` |
| 24 | `browser_emulate_media` | `emulation.ts` | `tools/emulation.rs` | `core` | `builds_cdp_media_features_and_clears_nulls` | `phase2a_integration.rs` · `bench_mcp.py` (G) |
| 25 | `browser_network_request` | `network.ts` | `tools/network.rs` | `core` | — | `phase2a_integration.rs` |
| 26 | `browser_file_upload` | `files.ts` | `tools/files.rs` | `core` | `blocks_path_traversal_and_sensitive_files` | `phase2a_integration.rs` · `security_integration.rs` |
| 27 | `browser_drag` | `snapshot.ts` | `tools/snapshot.rs` | `core` | — | `phase2a_integration.rs` |
| 28 | `browser_drop` | `files.ts` | `tools/files.rs` | `core` | `blocks_path_traversal_and_sensitive_files` | `phase2a_integration.rs` · `security_integration.rs` |
| 29–33 | `browser_localstorage_{list,get,set,delete,clear}` (5) | `webstorage.ts` | `tools/webstorage.rs` | `storage` | — | `phase2b_integration.rs` · `bench_mcp.py` (H) |
| 34–38 | `browser_sessionstorage_{list,get,set,delete,clear}` (5) | `webstorage.ts` | `tools/webstorage.rs` | `storage` | — | `phase2b_integration.rs` · `bench_mcp.py` (H) |
| 39–40 | `browser_storage_state` / `browser_set_storage_state` (2) | `storage.ts` | `tools/storage.rs` | `storage` | `roundtrips_storage_state_json` | `phase2b_integration.rs` · `security_integration.rs` (`0600` + symlink check) · `bench_mcp.py` (H) |

---

### Phase 3 — Full Upstream Core & Search (11 Upstream Tools)

| # | Tool Name | Upstream Source | Rust Module | Cap | Unit Test(s) | Live Chromium Test |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 41 | `browser_find` | `find.ts` | `tools/find.rs` | `core` | `finds_matches_with_ancestors_and_slash_regex_flags` · `rejects_invalid_qa_usernames_and_oversized_regexes` | `phase3_integration.rs` · `security_integration.rs` · `bench_mcp.py` (H) |
| 42 | `browser_navigate_forward` | `navigate.ts` | `tools/navigate.rs` | `core-navigation` | — | `phase3_integration.rs` |
| 43 | `browser_reload` | `navigate.ts` | `tools/navigate.rs` | `core-navigation` | — | `phase3_integration.rs` |
| 44 | `browser_console_clear` | `console.ts` | `tools/console.rs` | `core` | — | `phase3_integration.rs` |
| 45 | `browser_network_clear` | `network.ts` | `tools/network.rs` | `core` | — | `phase3_integration.rs` |
| 46–47 | `browser_check` / `browser_uncheck` (2) | `snapshot.ts` | `tools/snapshot.rs` | `core-input` | — | `phase3_integration.rs` |
| 48–50 | `browser_keydown` / `browser_keyup` / `browser_press_sequentially` (3) | `keyboard.ts` | `tools/keyboard.rs` | `core-input` | `parses_named_keys_and_modifier_chords` | `phase3_integration.rs` |
| 51 | `browser_get_config` | `config.ts` | `tools/config.rs` | `config` | — | `phase3_integration.rs` |

---

### Phase 4 — Network Interception & PDF (5 Upstream Tools)

| # | Tool Name | Upstream Source | Rust Module | Cap | Unit Test(s) | Live Chromium Test |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 52 | `browser_pdf_save` | `pdf.ts` | `tools/pdf.rs` | `pdf` | — | `phase4_integration.rs` · `bench_mcp.py` (I) |
| 53 | `browser_network_state_set` | `network.ts` | `tools/network.rs` | `network` | — | `phase4_integration.rs` · `bench_mcp.py` (I) |
| 54–56 | `browser_route` / `browser_route_list` / `browser_unroute` (3) | `route.ts` | `tools/route.rs` | `network` | `converts_url_globs_to_regex` | `phase4_integration.rs` · `security_integration.rs` (`bodyFile` symlink check) · `bench_mcp.py` (I) |

---

### Phase 5 — Vision Coordinates & Testing Assertions (11 Upstream Tools)

| # | Tool Name | Upstream Source | Rust Module | Cap | Unit Test(s) | Live Chromium Test |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 57–62 | `browser_mouse_{move_xy,click_xy,down,up,drag_xy,wheel}` (6) | `mouse.ts` | `tools/mouse.rs` | `vision` | `maps_mouse_button_masks_and_validates_coords` | `phase5_integration.rs` · `bench_mcp.py` (J) |
| 63–66 | `browser_verify_{element_visible,text_visible,list_visible,value}` (4) | `verify.ts` | `tools/verify.rs` | `testing` | `matches_role_and_accessible_name_case_insensitively` | `phase5_integration.rs` · `bench_mcp.py` (J) |
| 67 | `browser_generate_locator` | `snapshot.ts` | `tools/snapshot.rs` | `testing` | `formats_locators_by_priority` | `phase5_integration.rs` · `bench_mcp.py` (J) |

---

### Phase 6 — DevTools, Tracing, Video, Recorder & WebMCP (15 Implemented + 1 Intentional Security Refusal)

| # | Tool Name | Upstream Source | Rust Module | Cap | Enhancement Over Upstream | Unit / Live Chromium Test |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 68–69 | `browser_highlight` / `browser_hide_highlight` (2) | `devtools.ts` | `tools/devtools.rs` | `devtools` | Multi-element labelled overlays tracking scroll/resize cleanly in headless PNGs | `sanitizes_highlight_colors` · `phase6a_integration.rs` · `bench_mcp.py` (K) |
| 70–71 | `browser_start_tracing` / `browser_stop_tracing` (2) | `tracing.ts` | `tools/tracing.rs` | `devtools` | Streams native Chrome DevTools/Perfetto `.json` via `IO.read` + companion `.network.json` + instant perf summary (events, `>=50ms` long tasks, errors) | `resolves_default_and_screenshot_categories` · `summarizes_trace_events_and_long_tasks` · `phase6a_integration.rs` · `bench_mcp.py` (K) |
| 72–76 | `browser_{start,stop}_video`, `browser_video_{chapter,show_actions,hide_actions}` (5) | `video.ts` | `tools/video.rs` | `devtools` | Pipes CDP screencast directly into native `ffmpeg` (`libx264` MP4 / `libvpx-vp9` WebM), `file:` guard, odd-dimension padding, static-page frame guarantee | `selects_h264_for_mp4_and_vp9_for_webm` · `phase6b_integration.rs` |
| 77 | `browser_annotate` | `devtools.ts` | `tools/devtools.rs` | `devtools` | **Headless Set-of-Mark (SoM)**: auto-badges interactive elements (or custom boxes), saves+returns PNG, coords & snapshot (upstream requires desktop GUI) | `phase6c_integration.rs` |
| 78 | `browser_resume` | `devtools.ts` | `tools/devtools.rs` | `devtools` | Native CDP `Debugger.resume` / `stepOver` / `setBreakpointByUrl` | `parses_breakpoint_locations_safely` · `phase6c_integration.rs` |
| 79–80 | `browser_start_recording` / `browser_stop_recording` (2) | `recorder.ts` | `tools/recorder.rs` | `devtools` | Emits idiomatic TypeScript locator steps (`getByRole`, `getByTestId`, `getByLabel`) or JSON | `formats_recorded_dom_events_into_ts_code` · `phase6c_integration.rs` |
| 81–82 | `browser_webmcp_list` / `browser_webmcp_call` (2) | `webmcp.ts` | `tools/webmcp.rs` | `devtools` | W3C `navigator.modelContext` + same-origin iframes + untrusted-content guardrail | `renders_webmcp_listing_with_untrusted_warning` · `phase6c_integration.rs` |
| 83 | `browser_run_code_unsafe` | `runCode.ts` | `tools/script.rs` (`browser_run_code`) | `script` | **Intentional security upgrade**: upstream executes arbitrary Node `vm` code on host (RCE-equivalent). Replaced with hard-bounded QuickJS-ng (`rquickjs`: 32 MiB heap, 512 KiB stack, interrupt timeout, zero host FS/network, persistent `state`, `--read-only`/`--allow-domains` enforced on every `page.*` call) | `tests/script_integration.rs` · `tests/phase7_relay_integration.rs` |

---

### Beyond Upstream — 4 Superpower MCP Tools + 7 Native CLI Subcommands (86 MCP Tools Total)

| Type | Name | Rust Module | What It Adds Beyond `@playwright/mcp` | Unit / Live Verification |
| :--- | :--- | :--- | :--- | :--- |
| **MCP (`testing`)** | `browser_audit_a11y` | `tools/audit.rs` | Zero-dep ARIA + live computed WCAG 2.1 AA sRGB contrast ratios (`>= 4.5:1` / `>= 3.0:1`) | `formats_a11y_and_layout_reports` · `phase8_integration.rs` |
| **MCP (`testing`)** | `browser_audit_layout` | `tools/audit.rs` | Horizontal overflow, broken images, clipped toolbars, table h-scroll, wrapped buttons, small tap targets | `formats_a11y_and_layout_reports` · `phase8_integration.rs` |
| **MCP (`network`)** | `browser_network_export_har` | `tools/network.rs` | Standard W3C HAR 1.2 JSON export (`0600` perms) | `hides_successful_static_assets_but_keeps_errors_and_fetches` · `phase8_integration.rs` · `security_integration.rs` |
| **MCP (`script`)** | `browser_run_code` | `tools/script.rs` · `src/script.rs` | Sandboxed QuickJS-ng async `page.*` runner (32 MiB heap cap, 512 KiB stack, interrupt timeouts, zero host FS/net) | `tests/script_integration.rs` · `tests/phase7_relay_integration.rs` |
| **CLI** | `papz shot` | `src/qa.rs` | Single (optionally authenticated) PNG screenshot (**3.0× faster** than Puppeteer) | `extracts_cookie_domains_and_url_pathnames` · Live QA benchmark |
| **CLI** | `papz visual-regression` | `src/qa.rs` | Parallel multi-viewport PNG snapshots + overflow check (**3.6× faster** than Puppeteer) | `parses_generic_qa_project_config` · Live 24-viewport run |
| **CLI** | `papz a11y` | `src/qa.rs` | Parallel multi-route WCAG ARIA audit + `--json` (**4.1× faster** than Puppeteer) | Live 12-route run |
| **CLI** | `papz responsive-audit` | `src/qa.rs` | Parallel 6-viewport responsive, table, chrome-budget & `--open-click` modal fit audit (**1.9× faster**) | Live multi-viewport `/dashboard` & `/login` runs |
| **CLI** | `papz doctor` | `src/qa.rs` | Host self-test: Chromium/Firefox/WebKit/Servo discovery, QuickJS & Relay feature/listener status, `ffmpeg` codecs, idle RSS, live handshake latency | Verified on Linux `arm64` & `x64` |
| **CLI** | `papz relay` / `papz pair` | `src/relay.rs` | Authenticated `127.0.0.1` WS relay + Crockford 10m pairing + CSWSH Origin defense + per-tab Read-Only CDP locks + clean-room MV3 extension (`extension/`) | `relay::tests::*` · `tests/phase7_relay_integration.rs` |
| **Engine** | `--browser firefox` / `webkit` / `servo` | `src/bidi.rs` · `src/webdriver.rs` | Native W3C WebDriver BiDi (stock Firefox) & pure-Tokio W3C WebDriver HTTP/1.1 (`WebKitWebDriver` / `WPEWebDriver` / `safaridriver` / Rust-native **Servo 0.9.0**) | `tests/firefox_integration.rs` · `tests/webkit_integration.rs` · `tests/servo_integration.rs` |
| **Attach** | `--cdp-url` / `--bidi-url` / `--relay` | `src/browser.rs` · `src/security.rs` | Non-destructive attach + strict `--read-only` tool allowlist + pre/post-redirect `--allow-domains` quarantine | `tests/phase6_attach_guardrails.rs` · `tests/phase7_relay_integration.rs` |

---

## 3. Multi-Engine Headless Benchmarks & Engine Selection Guide (ARM64 Linux)

Measured live with `papz v0.1.0` on a Raspberry Pi 5 (`linux/aarch64`, 4 cores, headless) performing a cold launch → `1280×900` PNG screenshot → shutdown against a full Tailwind CSS v4 web application (`http://127.0.0.1/`):

| Engine | Wall Time | Peak RSS (Driver + Browser) | Total CPU Time | Notes & Modern Web Fidelity |
| :--- | ---: | ---: | ---: | :--- |
| **`chromium` (`chrome-headless-shell` 159, CDP)** | **1.19 s** | **99.3 MB** | **0.47 s** | Pixel-perfect (`183 KB` PNG); full CDP superpowers (`AXTree`, contrast, tracing, video, `Fetch`, OOPIF). **Best default for daily UI development & QA.** |
| **`firefox` (`Firefox 162`, W3C BiDi)** | **5.57 s** | **409.1 MB** | **4.94 s** | Clean Gecko rendering (`124 KB` PNG); ideal for pre-release cross-browser layout & responsive checks (`--browsers=chromium,firefox`). |
| **`servo` (`Servo 0.9.0`, Rust W3C WebDriver)** | **14.88 s** | **409.8 MB** | **42.68 s** | Passes minimal HTML fixtures in `4.30 s` (`tests/servo_integration.rs`), but timed out (`500 timeout`) on a full Tailwind v4 page while falling back to software WebRender (`llvmpipe` on CPU without DRM GPU access) and running SpiderMonkey (~410 MB RSS). |

### Alternative Lightweight / Rust Engines Evaluated for Agentic UI Work
- **Servo (Rust, Stylo + WebRender + SpiderMonkey)**: Valuable R&D/future-proofing target (already wired via `--browser servo`), but not yet suitable as a primary UI/module development engine due to software-compositor CPU cost on headless Linux, ~4× higher RAM than `chrome-headless-shell`, and alpha CSS/Web Platform gaps (Tailwind v4 `@layer`/OKLCH/`color-mix()`, Popover API, CSS Anchor Positioning, `<dialog>` top-layer quirks).
- **Blitz (Rust, Stylo + Taffy + Vello)**: Very low RAM (~20–40 MB), but lacks a full browser JS/DOM/Fetch/Cookie/WebSocket runtime — unsuitable for testing interactive web applications.
- **Lightpanda / Obscura (headless scraping engines)**: Ultra-fast (~15–30 MB RAM) because they skip full CSS layout and pixel painting — great for non-visual DOM scraping (attachable today via `--cdp-url`), but unsuitable for responsive layout, contrast, or screenshot QA.

**Architectural Takeaway**: The decisive Rust win is replacing the **Node.js middleware driver** (`170 MB → 6 MB` idle RSS, `158×` faster startup, `50×` less driver CPU) with `papz`, while keeping **`chrome-headless-shell`** as the primary headless rendering engine for daily UI work and **`firefox`** / **`webkit`** / **`servo`** as opt-in multi-engine verification targets.

---

## 4. Running the Full Verification Suite

```bash
# 1. Static lint + 46 unit tests + integration suites
cargo clippy -p papz --all-targets -- -D warnings
cargo test -p papz

# 2. Live single-suite checks (security, direct attach, relay, QuickJS, Firefox, WebKit, Servo)
cargo test -p papz --test security_integration --test phase6_attach_guardrails --test phase7_relay_integration --test script_integration --test firefox_integration --test webkit_integration --test servo_integration

# 3. Host health & live handshake timing (any engine)
papz doctor [--json] [--browser chromium|firefox|webkit|servo]
```
