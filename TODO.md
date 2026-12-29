# Roadmap and Open Items (`TODO.md`)

`papz` is currently **pre-1.0 (`v0.2.0`)**, dual-licensed under `MIT OR Apache-2.0`. The 10-crate `#![forbid(unsafe_code)]` workspace, TOML v1.1 configuration (`papz.toml`), in-process zero-copy Rust built-in browser (`--browser builtin`), 87 Classic MCP tools, opt-in 2-tool `--mode code`, four external browser backends (`chromium`, `firefox`, `webkit`, `servo`), and authenticated MV3 Chrome tab sharing are complete and verified.

Full architecture specification: [docs/architecture/BUILTIN_ENGINE.md](docs/architecture/BUILTIN_ENGINE.md) | Configuration spec: [CONFIGURATION.md](CONFIGURATION.md) | Standards ledger: [docs/standards/STANDARDS_MATRIX.md](docs/standards/STANDARDS_MATRIX.md)

## Near-Term (`v0.2.x` Iterations)

- **ARM64 (`aarch64`) cross-benchmark table for `--browser builtin`:** Record `papz v0.2.0 --browser builtin` `/proc/<pid>/smaps_rollup` `Pss` and 16-tab `papz qa` timings directly on the 4-core Cortex-A76 reference host alongside the `x86_64` numbers in [BENCHMARKS.md](BENCHMARKS.md).
- **HTTP/2 connection pooling & Happy Eyeballs v2 (`papz-wire`):** Reuse open TLS ALPN `h2` streams across multi-asset subresource bursts on the same origin and add staggered IPv6/IPv4 RFC 8305 connection racing.
- **Expanded legacy charset & outline font glyph rasterization (`papz-dom`, `papz-paint`):** Optional single-byte Windows-1252 / ISO-8859-1 decoding fallback on non-UTF-8 `Content-Type` headers, plus optional anti-aliased TrueType `glyf` outline scanline rasterization when a host `.ttf` font is present (keeping the zero-font 5x7 bitmap fallback).
- **Expanded Firefox BiDi and WebKit coverage:** Close remaining edge-case differences in PDF export and Shadow DOM traversal outside Chromium.
- **Chrome Web Store packaging:** Prepare the MV3 tab-sharing extension (`extension/`) for one-click install alongside unpacked loading.

## Medium-Term (Toward `1.0.0`)

- **Real-world site soak testing:** Gather community feedback across SPAs, multi-frame dashboards, and OAuth login flows across `builtin` and external engines.
- **Richer visual regression reports:** Optional side-by-side HTML diff output using `papz-paint::compute_rgba_ssim` heatmaps for `papz visual-regression`.

## Intentionally Out of Scope

- **Bundling 300 MiB external Chromium/Gecko binaries or Node.js:** `papz` ships one ~14 MB native binary with its own lean `builtin` headless engine and talks over standard wire protocols when you opt into an external browser (`--browser chromium|firefox|webkit|servo`).
- **WebGL, WebGPU, DRM media, or background ServiceWorkers inside `builtin`:** Heavy 3D/GPU/media pages belong on `--browser chromium` or `papz relay`, keeping `builtin` fast, auditable, and under `9 MiB Pss` per single tab (`17.4 MiB Pss` across 16 tabs).
- **Unrestricted local file reads by default:** Host filesystem access stays confined to workspace, `output_dir`, and temp directories unless explicitly opted in.
- **Replacing full Playwright test runners (`@playwright/test`):** `papz` is built for AI agent MCP sessions and fast terminal QA checks, not as a replacement for Node-based CI test frameworks.
