# Changelog

All notable changes to `papz` are documented here.

---

## [0.2.2] (2026-12-29)

### Added
- **Portable Runtime-Dispatched CPU SIMD Leaf Crate (`papz-simd`):** Added a zero-dependency SIMD leaf crate dispatching `AVX2` (256-bit), `SSSE3`/`SSE2` (128-bit baseline `x86_64`), and `aarch64` `NEON` + `ARMv8.2 DotProd` (`UDOT`) with bit-exact portable SWAR fallbacks for HTML `<` scanning, RGBA framebuffer fills, PNG `Sub` scanline filtering, subpixel glyph alpha-mask blending, and single-pass integer BT.601 `8x8` SSIM moments, while preserving `#![forbid(unsafe_code)]` across all 9 upper foundation and browser crates.
- **In-Tree `BinaryFuse8`, `LZ4` Cold-Tab Parking, and `256`-Entry MIME Jump Table (`papz-math`, `papz-wire`, `papz-builtin`):** Added `#![forbid(unsafe_code)]` `BinaryFuse8` (`~9 bits/key`, sub-10ns domain filtering over a contiguous byte arena), `#![forbid(unsafe_code)]` `LZ4` block compression for idle background tab text slabs (`[builtin] park_idle_tab_secs = 30` with transparent rehydration on tab access), and a 256-entry `MIME_FIRST_BYTE_LUT` sniffer honoring `X-Content-Type-Options: nosniff` and flagging HTML polyglot prefixes.
- **`128 KiB` Subpixel Glyph Alpha-Mask Atlas, Multi-Core Band Paint & Fast Fixed-Huffman + LZ77 PNG Encoder (`papz-paint`):** Added a `128 KiB` `GlyphMaskAtlas` keyed by `(font_id, glyph_id, size_q4, subpx_x_q2)` with single-pass signed-area analytic scanline coverage, `std::thread::scope` 64-row parallel band rasterization (`render_commands_to_png`), and `encode_rgba_png_fast` combining `O(1)` identical-row `Up` filter RLE, SIMD `Sub` filtering, a 4-byte sliding-window LZ77 matcher (`dist <= 32768`), and single-block RFC 1951 Fixed-Huffman bit packing.

### Changed
- **Zero-JSON Primitive QuickJS-ng DOM Reflectors & Contiguous Attribute Spans (`papz-builtin`, `papz-dom`, `papz-style`):** Replaced per-wrap `DomNode` closures and JSON-string DOM FFI calls with one shared top-level `DomNode` prototype (enabling QuickJS-ng polymorphic inline caching), primitive `Option<u32>`/`u32`/`Vec<u32>` `rquickjs` bindings, lazy `scrollWidth`/`scrollHeight` layout evaluation, origin-scoped JS `Map` mirrors for `localStorage`/`sessionStorage` with deferred `StorageBackend::flush`, contiguous `AttrSpan` attribute storage (`0` per-element `Vec` allocations), unified 16-byte `ByteView` (`buf: [u8; 12]`) inline string resolution, and zero-allocation `TagAtom` / `CssPropAtom` ASCII case folding.
- **Lock-Free Async `.await` Boundaries (`crates/papz`):** Dropped all mutex guards prior to `.await` suspension points across `context.rs`, `relay.rs`, `script.rs`, and `tools/*.rs`, and enabled `#![warn(clippy::await_holding_lock)]`.

### Security
- **Unprivileged Linux `Landlock` + `W^X` `seccomp-bpf` Self-Sandbox (`sandbox.rs`, `[security] sandbox = "auto"`):** Enforces `PR_SET_NO_NEW_PRIVS`, `Landlock` ABI v1 to v5 filesystem and optional `allow_tcp_ports` confinement (blocking `~/.ssh`, `~/.aws`, `~/.gnupg`, and host secrets in kernel space), and a strict `W^X` `seccomp-bpf` syscall filter denying executable memory mappings (`PROT_EXEC` on `mmap`/`mprotect`), `execve`, `ptrace`, `bpf`, and `userfaultfd` by default on Linux `x86_64` and `aarch64` (`--no-sandbox` disables).
- **OWASP LLM01 Hidden Prompt-Injection Filter (`papz-dom`, `[security] filter_hidden_prompt_injection = true`):** Strips visually invisible or camouflaged `< 1.15:1` contrast nodes (`opacity: 0`, `font-size: 0`, zero-area `clip`/`clip-path`, off-screen negative-coordinate traps, and white-on-white text) from `browser_snapshot` by default, appends `[security: N hidden nodes omitted]` when triggered, and exposes `--include-hidden` / `includeHidden` for QA inspection.

### Benchmarks
- **Multi-Architecture `v0.2.2` Built-In Engine Gains ([BENCHMARKS.md](BENCHMARKS.md), [TESTING.md](TESTING.md)):** Shrunk stripped distribution binaries to **`13.71 MiB` (`x86_64`) and `11.26 MiB` (`aarch64`)**; accelerated the 6,000-operation JS DOM + `localStorage` loop by **9.7x to 17.1x** (`65.02 ms` down to **`5.38 ms` at `11.55 MiB Pss`** on Core i9-14900K; `278.69 ms` down to **`16.32 ms` at `13.38 MiB Pss`** on Raspberry Pi 5 Cortex-A76; `320.09 ms` down to **`32.90 ms` at `11.43 MiB Pss`** on Celeron J4105); accelerated warm `1280x720` PNG screenshots by **2.8x to 5.6x** (**`2.57 ms`** on Core i9-14900K, **`5.68 ms`** on Core i7-6700HQ, **`10.45 ms`** on Celeron J4105, **`11.38 ms`** on Raspberry Pi 5); and held 16 concurrent active tabs to **`18.94 to 20.87 MiB Pss` on `x86_64` (`78.08 ms` total on i9) and `44.81 MiB Pss` on `aarch64` (`136.42 ms` total)**.

---

## [0.2.1] (2026-12-29)

### Added
- **HTTP/2 Origin Connection Pooling & RFC 8305 Happy Eyeballs v2 (`papz-wire`):** Added persistent per-origin `H2ClientSession` stream multiplexing (`1, 3, 5, ...`) preserving RFC 7541 HPACK dynamic tables and connection flow-control windows across subresource bursts, paired with RFC 8305 Happy Eyeballs v2 staggered IPv6/IPv4 TCP connection racing (`250 ms` attempt delay, instant fallback on connection refusal).
- **Real-World SPA History, URL, FormData & Form Submit Serialization (`papz-builtin`, `papz-dom`):** Added same-origin `history.pushState`, `history.replaceState`, `history.back()`, `history.forward()`, `history.go()`, `PopStateEvent` (`popstate` on `window` without reloading or resetting QuickJS-ng), full `URL` + live `URLSearchParams`, `FormData(form)` backed by `ArenaDom::collect_form_entries`, `CustomEvent` / `SubmitEvent`, and native HTML `<form>` `GET`/`POST` `application/x-www-form-urlencoded` submission.
- **Persistent `FsstDiskCacheBackend` `localStorage` vs. Isolated Per-Tab `sessionStorage` (`papz-builtin`, `config.rs`):** Separated per-tab `sessionStorage` from origin-shared `localStorage` and exposed `[builtin] storage_snapshot_path` in `papz.toml` for atomic Zstd + FSST+ disk persistence.
- **WHATWG Legacy Charset Decoding (`papz-dom`):** Added `decode_html_bytes` and `ArenaDom::parse_html_bytes` supporting UTF-8/UTF-16 BOM stripping, HTTP `Content-Type` and `<meta charset>` prescanning, and `windows-1252` / `iso-8859-1` / `latin1` single-byte decoding while keeping zero-copy `Cow::Borrowed` fast paths for valid UTF-8.
- **Clean-Room TrueType `glyf` Outline Scanline Rasterizer & `8x8` SSIM Diff Heatmaps (`papz-paint`, `qa.rs`):** Added a `#![forbid(unsafe_code)]` TrueType (`head`, `maxp`, `hhea`, `hmtx`, `cmap`, `loca`, `glyf`) simple and composite outline parser with 4x vertically supersampled non-zero winding scanline alpha rasterization (`PAPZ_FONT_PATH` + host `.ttf` auto-discovery with zero-font 5x7 bitmap fallback), plus pure-Rust 8-bit PNG decoding (`decode_png_rgba`), `8x8` SSIM thermal diff heatmap PNGs, and side-by-side `visual-regression-report.html` output (`papz visual-regression --update-baseline`, `--baseline-dir`, `--ssim-threshold`).

### Benchmarks
- **Live ARM64 (`aarch64`) Cortex-A76 Cross-Benchmarks ([BENCHMARKS.md](BENCHMARKS.md), [TESTING.md](TESTING.md)):** Cross-compiled `aarch64-unknown-linux-gnu` (`12.07 MiB` stripped single binary) and measured `4.21 ms` MCP cold start (`5.51 MiB` idle `Pss`), **`6.96 ms` cold navigation + ARIA snapshot at `8.18 MiB Pss`** (**27.0x less physical RAM** and **40.8x faster** than headless Chromium on the exact same Raspberry Pi 5), **`12.12 ms` TrueType `glyf` PNG screenshot at `8.25 MiB Pss`** (**3.7x faster** than Chromium), **`37.35 MiB Pss` across 16 concurrent active tabs** (`120.25 ms` total, `7.52 ms/tab`), and **`1.30 s` for a 12-viewport `8x8` SSIM visual-regression pass**.

---

## [0.2.0] (2026-12-29)

### Added
- **In-Process Zero-Copy Rust Headless Browser (`--browser builtin`, `BrowserKind::Builtin`):** Compiled a clean-room, demand-driven 3-stage headless browser directly into `papz` across 9 `#![forbid(unsafe_code)]` workspace crates (`papz-math`, `papz-net`, `papz-sec`, `papz-wire`, `papz-dom`, `papz-style`, `papz-layout`, `papz-paint`, `papz-builtin`). Auto-selects `builtin` when no external browser binary is installed on the host.
  - **Stage 1 (`papz-wire`, `papz-dom`, `papz-builtin`):** Pooled HTTP/1.1 + TLS 1.3 (`rustls` `aws-lc-rs`) ALPN `h2` (clean-room RFC 9113 HTTP/2 + RFC 7541 HPACK), 16-shard wire DNS cache, zero-dep IDNA2008 Punycode, RFC 6265 cookies, bounded RFC 9111 HTTP cache, `sqwsh` `zstd`/`br`/`gzip` + RFC 9842 `dcz`/`dcb` shared-dictionary decompression, pluggable `StorageBackend` (`InMemoryStorageBackend` + persistent `FsstDiskCacheBackend`), 16-byte German Strings (`ByteView`), 32-byte `NodeSlot` `u32` Arena DOM with generational handles and WHATWG rawtext/RCDATA/optional-tag/table-foster-parenting quirks, BLAKE3 Merkle ARIA YAML snapshot distiller, and a persistent per-tab QuickJS-ng worker thread with lazy DOM reflection, bubbling `EventTarget`, `MutationObserver`, external `<link rel="stylesheet">` and `<script src>` loading, in-page `fetch()`, and SSRF-validated `tokio-tungstenite` `WebSocket`s.
  - **Stage 2 (`papz-style`, `papz-layout`):** Scoped CSS specificity sorter, `--var` custom properties, `@media` evaluator, stack `AncestorBloom` selector filter (`>`, `+`, `~`, `:nth-child`), clean-room SFNT (`head`/`hhea`/`hmtx`/`cmap`) typography metrics, 64-byte PNG/GIF/WebP/JPEG header dimension probing (`0` RGBA decode RAM), and `taffy 0.17` Block/Flexbox/Grid over `u32` Arena slots invalidated by a PLDI 2025 *Spineless Traversal* depth-ordered dirty min-heap.
  - **Stage 3 (`papz-paint`):** On-demand `64x64` dirty-tile RGBA framebuffer with SWAR row-hash deduplication, Set-of-Mark (`browser_annotate`) overlays, `sqwsh` zlib lossless PNG encoding, `8x8` structural SSIM diffing, WCAG 2.1 contrast math, and selectable vector PDF 1.7 (`BT`/`Tf`/`Td`/`Tj`/`ET`) output.
- **Opt-In 2-Tool Code Mode Profile (`--mode code` / `--caps code-only` / `PAPZ_MODE=code`):** Exposes only `browser_api_search` and `browser_run_code` in `tools/list` (`1,523` bytes vs. `42,907` bytes for the full 87-tool catalog, a `96.5%` Turn-1 schema reduction) backed by 24 async `page.*` methods.
- **Offline HTML5/CSS/Taffy Conformance & Built-In Integration Suites (`tests/html5_conformance.rs`, `tests/builtin_integration.rs`):** Deterministic offline conformance vectors plus live standalone Classic MCP and `--mode code` integration tests requiring zero external browser binaries.
- **Benchmarks (`BENCHMARKS.md`, `TESTING.md`):** Measured `2.31 ms` MCP cold start (`4.45 MiB` idle `Pss`), `2.38 ms` cold navigation + ARIA snapshot (`8.14 MiB Pss`, **27x less physical RAM** and **119x faster** than headless Chromium), `3.58 ms` PNG screenshot (`8.45 MiB Pss`), and **`17.41 MiB Pss` combined across 16 parallel active tabs** (`48.16 ms` total).

### Changed
- **TOML v1.1 Configuration (`papz.toml`, `papz-qa.toml`, `toml = "1"`):** Migrated `papz` and QA project configuration files from JSON to validated TOML v1.1 ([CONFIGURATION.md](CONFIGURATION.md), [config/papz.example.toml](config/papz.example.toml)), while keeping strict RFC 8259 JSON for MCP/CDP/WebDriver wire protocols.
- **Unified Multi-Engine Tool & QA Dispatch (`crates/papz`):** Migrated `find`, `verify`, `mouse`, `keyboard`, `snapshot`, `console`, `network` (including HAR 1.2 export), and `qa.rs` onto `Arc<dyn BrowserEngine>` with native zero-JSON snapshot and bounding-box fast paths.
- **Dual Licensing (`MIT OR Apache-2.0`):** Dual-licensed `papz` under `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE)) across `Cargo.toml`, `packaging/nfpm.yaml`, and documentation.

### Security
- **Connect-Time DNS-Rebinding SSRF Defense (`papz-net`, `papz-wire`):** Canonicalizes IPv4-mapped IPv6 (`::ffff:...`) and validates all resolved socket addresses (including cached 16-shard DNS entries and `ws://`/`wss://` WebSocket upgrades) at connect time when `block_private_networks` is enabled.
- **MAESTRO Code Mode Hardening (`security.rs`, `script.rs`, `tools/script.rs`):** Enforced a default `8 KiB` output cap (`maxBytes`) on `browser_run_code` with safe `outputDir` JSON spillback, plus `wrap_untrusted_page_error()` control/bidi scrubbing and `[UNTRUSTED_PAGE_EXCEPTION ...]` framing.

## [0.1.1] (2026-12-26)

### Added
- **Startup `storageState` & Sandbox Env Parity (mirrors `microsoft/playwright-mcp#1923` & `#1862`):** Added `browser.contextOptions.storageState`, `--storage-state`, `PAPZ_STORAGE_STATE` / `PLAYWRIGHT_MCP_STORAGE_STATE` startup hydration, plus `--no-sandbox` / `PLAYWRIGHT_MCP_SANDBOX=false` launch-arg parity.

### Security
- **Dangling Symlink Sandbox Escape (`security.rs`, mirrors `microsoft/playwright#44825` / `#44828`):** Updated `canonicalize_with_tail` to resolve symlink targets (including dangling symlinks and symlinked directories) with a 40-hop fail-closed cycle guard before checking allowed roots and sensitive-file denylists.
- **RustSec Advisory Audit (`rustsec/advisory-db` @ `bc59f0e1a`):** Verified `cargo audit` across all dependencies (`0` vulnerabilities, `0` warnings).

## [0.1.0] (2026-12-25)

Initial pre-1.0 release.

### Added
- **Native Rust MCP browser automation server (`papz`):** Drop-in compatible with `@playwright/mcp` configs and `--caps` flags, driving Chromium (direct CDP), Firefox (direct W3C WebDriver BiDi), WebKit (`WebKitWebDriver`/`safaridriver`), and Servo (`servoshell`).
- **86 MCP tools + 7 standalone QA CLI commands + Authenticated MV3 Chrome Extension Relay (`papz relay`, `papz pair`, `extension/`).**
