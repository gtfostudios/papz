# Roadmap and Open Items (`TODO.md`)

`papz` is currently **pre-1.0 (`v0.2.2`)**, dual-licensed under `MIT OR Apache-2.0`. The 11-crate workspace (`#![forbid(unsafe_code)]` across all 9 foundation and browser engine crates plus the isolated zero-dep `papz-simd` runtime SIMD leaf crate), TOML v1.1 configuration (`papz.toml`), in-process zero-copy Rust built-in browser (`--browser builtin`) with per-origin HTTP/2 connection pooling, RFC 8305 Happy Eyeballs v2, `BinaryFuse8` sub-10ns domain filtering, `LZ4` cold-tab parking, SPA `History`/`FormData`/storage APIs, `128 KiB` subpixel TrueType `glyf` glyph mask caching, native PNG/JPEG/WebP `<img>` decoding and compositing, multi-core band painting, fast Fixed-Huffman + LZ77 PNG encoding, `8x8` SSIM visual-regression heatmaps, unprivileged Linux `Landlock` + `W^X` `seccomp-bpf` self-sandboxing, OWASP LLM01 hidden prompt-injection filtering, 89 Classic MCP tools, opt-in 2-tool `--mode code` with structured spillback, loopback CDP server mode (`papz serve-cdp --browser builtin`), four external browser backends (`chromium`, `firefox`, `webkit`, `servo`), and authenticated MV3 Chrome tab sharing are complete and verified on both `x86_64` and `aarch64`.

Full architecture specification: [docs/architecture/BUILTIN_ENGINE.md](docs/architecture/BUILTIN_ENGINE.md) | Configuration spec: [CONFIGURATION.md](CONFIGURATION.md) | Standards ledger: [docs/standards/STANDARDS_MATRIX.md](docs/standards/STANDARDS_MATRIX.md)

## Recently Completed (`v0.2.x`)

- **SOCKS5h Proxy Routing (`papz-wire`):** Complete. Added RFC 1928/1929 `socks5h://` outbound proxy support (`--proxy`, `PAPZ_PROXY`, and `[browser] proxy`) with remote DNS resolution (`ATYP=0x03`), optional username/password auth, HTTP/HTTPS/WSS tunneling, and connect-time SSRF validation.
- **OpenType CFF (`OTTO`) & WOFF2 Font Decompression (`papz-paint`):** Complete. Added pure-Rust `#![forbid(unsafe_code)]` OpenType CFF (`OTTO`) Type 2 charstring cubic Bezier flattening alongside WOFF1 (zlib) and WOFF2 (Brotli with transformed `glyf`/`loca` reconstruction) font unpacking in `papz-paint` and `papz-layout`.
- **Targeted ARIA Queries & Offscreen Inline Text Eviction (`papz-dom` + `papz-layout`):** Complete. Added `browser_query_ax`, `page.queryAx`, and CDP `Accessibility.queryAXTree` role/name accessibility queries, plus offscreen inline text eviction (>2 viewport heights away) to keep memory flat on large documents.
- **WebMCP Support (`papz-builtin` + CDP + MCP + `--mode code`):** Complete. Added the `navigator.modelContext` shim in `builtin`, CDP `WebMCP` domain bridge on compatible browsers, `browser_webmcp_list` / `browser_webmcp_call` MCP tools, and `page.webmcp.*` helpers in `--mode code` with `readOnly`/`untrustedContent`/`consequential` annotation normalization and OWASP LLM01 framing.
- **Mutation-Sequence, Paint-Damage Tracking & Code Mode Spillback (`papz-builtin` + `--mode code`):** Complete. Added monotonic DOM `mutationSeq` and dirty-layout/paint-damage bounding boxes (`page.state()` / `page.paintDamageSince(seq, { excludeNodeId? })`) for microsecond change detection without rasterization, plus structured tail-truncation (`64 KiB` / `2000` lines) with temp-file spillback pointers (`{ status: "saved", path, totalBytes, totalLines }`) on `browser_run_code`.
- **Loopback CDP Server Mode (`papz serve-cdp --browser builtin`):** Complete. Exposed an authenticated loopback Chrome DevTools Protocol HTTP and WebSocket server (`Browser`, `Target`, `Page`, `Runtime`, `DOM`, `CSS`, `Accessibility`, `Input`, `Emulation`, `Network`, `WebMCP`, plus `{}` compatibility stubs for secondary domains) with constant-time Bearer auth and CSWSH Origin checks.
- **MCP Contact-Sheet Tool (`papz-paint` + MCP, synced with `piccy`):** Complete. Exposed the multi-shot `browser_contact_sheet` MCP tool alongside native `papz sheet` and `papz visual-regression --sheet` using `papz-paint/src/sheet.rs` (kept in sync with `piccy`'s canonical `src/sheet.rs`).
- **Builtin Engine Local `<img>` Decoding (`papz-builtin` + `papz-paint`):** Complete. Added pure-Rust `#![forbid(unsafe_code)]` decoding and compositing for PNG, WebP, and JPEG `<img>` assets over HTTP and `data:` URIs inside `--browser builtin`.

## Near-Term (`v0.2.x` Iterations)

- **Expanded Firefox BiDi and WebKit coverage:** Close remaining edge-case differences in PDF export and Shadow DOM traversal outside Chromium.
- **Chrome Web Store packaging:** Prepare the MV3 tab-sharing extension (`extension/`) for one-click install alongside unpacked loading.

## Medium-Term (Toward `1.0.0`)

- **Real-world site soak testing:** Gather community feedback across SPAs, multi-frame dashboards, and OAuth login flows across `builtin` and external engines.
- **IndexedDB key-value facade (`papz-builtin`):** Optional lightweight async IndexedDB shim backed by `papz_wire::StorageBackend` (`FsstDiskCacheBackend`) for offline-first SPA caches.

## Intentionally Out of Scope

- **Bundling 300 MiB external Chromium/Gecko binaries or Node.js:** `papz` ships one 11.3 to 13.7 MiB native binary with its own lean `builtin` headless engine and talks over standard wire protocols when you opt into an external browser (`--browser chromium|firefox|webkit|servo`).
- **WebGL, WebGPU, DRM media, or background ServiceWorkers inside `builtin`:** Heavy 3D/GPU/media pages belong on `--browser chromium` or `papz relay`, keeping `builtin` fast, auditable, and under `11 MiB Pss` per single tab (`18.9 to 20.9 MiB Pss` on `x86_64` and `44.8 MiB Pss` on `aarch64` across 16 active tabs).
- **Unrestricted local file reads by default:** Host filesystem access stays confined to workspace, `output_dir`, and temp directories unless explicitly opted in.
- **Replacing full Playwright test runners (`@playwright/test`):** `papz` is built for AI agent MCP sessions and fast terminal QA checks, not as a replacement for Node-based CI test frameworks.
