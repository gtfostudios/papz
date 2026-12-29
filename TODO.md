# Roadmap and Open Items (`TODO.md`)

`papz` is currently **pre-1.0 (`v0.2.1`)**, dual-licensed under `MIT OR Apache-2.0`. The 10-crate `#![forbid(unsafe_code)]` workspace, TOML v1.1 configuration (`papz.toml`), in-process zero-copy Rust built-in browser (`--browser builtin`) with per-origin HTTP/2 connection pooling, RFC 8305 Happy Eyeballs v2, SPA `History`/`FormData`/storage APIs, TrueType `glyf` scanline glyph rasterization, `8x8` SSIM visual-regression heatmaps, 87 Classic MCP tools, opt-in 2-tool `--mode code`, four external browser backends (`chromium`, `firefox`, `webkit`, `servo`), and authenticated MV3 Chrome tab sharing are complete and verified on both `x86_64` and `aarch64`.

Full architecture specification: [docs/architecture/BUILTIN_ENGINE.md](docs/architecture/BUILTIN_ENGINE.md) | Configuration spec: [CONFIGURATION.md](CONFIGURATION.md) | Standards ledger: [docs/standards/STANDARDS_MATRIX.md](docs/standards/STANDARDS_MATRIX.md)

## Near-Term (`v0.2.x` Iterations)

- **SOCKS5h proxy routing (`papz-wire`):** Optional RFC 1928 `socks5h://` outbound proxy support for isolated QA environments alongside connect-time SSRF validation.
- **OpenType CFF (`OTTO`) & WOFF2 font decompression (`papz-paint`):** Extend `TrueTypeFont` (`glyf`) with optional CFF cubic Bezier charstring flattening when hosts only provide `.otf` system fonts.
- **Expanded Firefox BiDi and WebKit coverage:** Close remaining edge-case differences in PDF export and Shadow DOM traversal outside Chromium.
- **Chrome Web Store packaging:** Prepare the MV3 tab-sharing extension (`extension/`) for one-click install alongside unpacked loading.

## Medium-Term (Toward `1.0.0`)

- **Real-world site soak testing:** Gather community feedback across SPAs, multi-frame dashboards, and OAuth login flows across `builtin` and external engines.
- **IndexedDB key-value facade (`papz-builtin`):** Optional lightweight async IndexedDB shim backed by `papz_wire::StorageBackend` (`FsstDiskCacheBackend`) for offline-first SPA caches.

## Intentionally Out of Scope

- **Bundling 300 MiB external Chromium/Gecko binaries or Node.js:** `papz` ships one 12 to 14.5 MiB native binary with its own lean `builtin` headless engine and talks over standard wire protocols when you opt into an external browser (`--browser chromium|firefox|webkit|servo`).
- **WebGL, WebGPU, DRM media, or background ServiceWorkers inside `builtin`:** Heavy 3D/GPU/media pages belong on `--browser chromium` or `papz relay`, keeping `builtin` fast, auditable, and under `9 MiB Pss` per single tab (`19.9 to 37.4 MiB Pss` across 16 tabs).
- **Unrestricted local file reads by default:** Host filesystem access stays confined to workspace, `output_dir`, and temp directories unless explicitly opted in.
- **Replacing full Playwright test runners (`@playwright/test`):** `papz` is built for AI agent MCP sessions and fast terminal QA checks, not as a replacement for Node-based CI test frameworks.
