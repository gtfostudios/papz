# Roadmap and Open Items (`TODO.md`)

`papz` is currently **pre-1.0 (`v0.2.2`)**, dual-licensed under `MIT OR Apache-2.0`. The 11-crate workspace (`#![forbid(unsafe_code)]` across all 9 foundation and browser engine crates plus the isolated zero-dep `papz-simd` runtime SIMD leaf crate), TOML v1.1 configuration (`papz.toml`), in-process zero-copy Rust built-in browser (`--browser builtin`) with per-origin HTTP/2 connection pooling, RFC 8305 Happy Eyeballs v2, `BinaryFuse8` sub-10ns domain filtering, `LZ4` cold-tab parking, SPA `History`/`FormData`/storage APIs, `128 KiB` subpixel TrueType `glyf` glyph mask caching, multi-core band painting, fast Fixed-Huffman + LZ77 PNG encoding, `8x8` SSIM visual-regression heatmaps, unprivileged Linux `Landlock` + `W^X` `seccomp-bpf` self-sandboxing, OWASP LLM01 hidden prompt-injection filtering, 87 Classic MCP tools, opt-in 2-tool `--mode code`, four external browser backends (`chromium`, `firefox`, `webkit`, `servo`), and authenticated MV3 Chrome tab sharing are complete and verified on both `x86_64` and `aarch64`.

Full architecture specification: [docs/architecture/BUILTIN_ENGINE.md](docs/architecture/BUILTIN_ENGINE.md) | Configuration spec: [CONFIGURATION.md](CONFIGURATION.md) | Standards ledger: [docs/standards/STANDARDS_MATRIX.md](docs/standards/STANDARDS_MATRIX.md)

## Near-Term (`v0.2.x` Iterations)

- **Native Screenshot Contact Sheets and Before/After Strips (`papz-paint` + CLI/MCP, synced with `piccy`):** Vendor and stay in sync with `piccy`'s canonical `src/sheet.rs` pure-RGBA contact-sheet, border, and TrueType caption module (following the same shared-source pattern already used for `8x8` SSIM heatmaps) to power `papz sheet`, `papz visual-regression --sheet` (Baseline, Current, and SSIM strip), and multi-viewport MCP sheet captures with zero external ImageMagick (`magick`) dependency.
- **Builtin Engine Local `<img>` Decoding (`papz-builtin`):** Decode PNG, WebP, and JPEG `<img>` assets over local HTTP and `data:` URIs inside `--browser builtin` so HTML galleries, visual reports, and component previews render embedded images natively.
- **SOCKS5h proxy routing (`papz-wire`):** Optional RFC 1928 `socks5h://` outbound proxy support for isolated QA environments alongside connect-time SSRF validation.
- **OpenType CFF (`OTTO`) & WOFF2 font decompression (`papz-paint`):** Extend `TrueTypeFont` (`glyf`) with optional CFF cubic Bezier charstring flattening when hosts only provide `.otf` system fonts.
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
