# Benchmarks

All benchmarks compare `papz` (Rust `v0.2.1`) directly against Microsoft's `@playwright/mcp` (Node.js), Node/Puppeteer QA scripts, and full external browser process trees (`chrome-headless-shell`, `Firefox`, `Servo`) on real Linux hardware with verbatim `/proc/<pid>/smaps_rollup` and `/proc/<pid>/status` measurements.

## Test Hardware and Software

- **ARM64 Reference Host (Same-Hardware Built-In & Multi-Browser Comparison):** Raspberry Pi 5 (4-core ARM64 Cortex-A76, Linux `7.0.0-1024-raspi aarch64`, `12.07 MiB` stripped `papz v0.2.1` single binary, `5.51 MiB` idle `Pss` / `8.59 MiB` idle `VmRSS` on 16 KiB kernel pages)
- **x86_64 Reference Host (`papz v0.2.1` Built-In Engine):** Intel Core i9-14900K (32 threads, Linux `6.18.58.1-microsoft-standard-WSL2 x86_64`, `14.47 MiB` stripped single binary, `4.41 MiB` idle `Pss` / `6.69 MiB` idle `VmRSS` on 4 KiB kernel pages)
- **External Browsers Measured (`aarch64`):** `Google Chrome for Testing 159.0.8154.6` (`chrome-headless-shell`), `Mozilla Firefox 162.0.2`, `Servo 0.9.0-d3c09dcb1`

## 1. Full-Stack Process-Tree Comparison (`papz` + Browser Engine Combined)

Replacing Node.js eliminated the 132 to 170 MB driver overhead, leaving the external browser process tree itself as 95%+ of total memory, disk, and cold-navigation cost. Compiling `papz-builtin` directly into `papz` eliminates the external browser process tree too.

Measured across `papz` plus all child browser processes (`/proc/<pid>/smaps_rollup` `Pss` physical RAM, `VmRSS`, OS threads, and cumulative CPU time) when navigating to a local HTML5 + CSS Grid/Flexbox + persistent JS (`history.replaceState`) page, taking an ARIA snapshot, and capturing a TrueType `glyf` PNG screenshot:

| Full Stack (`papz` + Engine) | Extra Engine Disk | Cold Nav + Snapshot | Screenshot | Procs / Threads | Total `Pss` (After Snapshot) | Total `Pss` (After Screenshot) | Total CPU Time |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`papz --browser builtin`** (`v0.2.1`, Measured `aarch64`) | **`0 MiB`** (`12.1 MiB` total `papz`) | **`6.96 ms`** | **`12.12 ms`** | **`1` / `3`** | **`8.18 MiB`** (`12.59 MiB` RSS) | **`8.25 MiB`** (`12.77 MiB` RSS) | **`10.0 ms`** |
| **`papz --browser builtin`** (`v0.2.1`, Measured `x86_64`) | **`0 MiB`** (`14.5 MiB` total `papz`) | **`2.86 ms`** | **`5.83 ms`** | **`1` / `3`** | **`8.77 MiB`** (`11.05 MiB` RSS) | **`9.89 MiB`** (`12.17 MiB` RSS) | **`< 5.0 ms`** |
| **`papz --browser chromium`** (`chrome-headless-shell 159`, `aarch64`) | `283 MiB` | `284.27 ms` | `44.59 ms` | `9` / `61` | `220.88 MiB` (`474.83 MiB` RSS) | `226.50 MiB` (`481.59 MiB` RSS) | `430.0 ms` |
| **`papz --browser servo`** (`Servo 0.9.0`, `aarch64`) | `131 MiB` | `3,128.38 ms` | `40.25 ms` | `2` / `58` | `347.63 MiB` (`354.04 MiB` RSS) | `353.49 MiB` (`359.91 MiB` RSS) | `680.0 ms` |
| **`papz --browser firefox`** (`Firefox 162.0.2`, `aarch64`) | `308 MiB` | `4,007.99 ms` | `71.32 ms` | `10` / `212` | `532.09 MiB` (`1,040.84 MiB` RSS) | `539.74 MiB` (`1,049.98 MiB` RSS) | `7,990.0 ms` |

### 16-Tab Parallel Multi-Tab Scaling & 12-Viewport SSIM Diffing (`papz --browser builtin`, `v0.2.1`)

Opening **16 concurrent active tabs** inside a single `papz --browser builtin` session (each tab holding its own `u32` Arena DOM, CSS Grid layout, persistent QuickJS-ng ES2023 worker thread, SPA `History` state, and distilled ARIA snapshot):

- **ARM64 Cortex-A76 (`aarch64`, 16 KiB kernel pages):** **`120.25 ms` total** (`7.52 ms` per tab), **`37.35 MiB Pss`** (`41.77 MiB VmRSS`, `18` OS threads, `90.0 ms` cumulative CPU). That is **5.9x less physical RAM across 16 live `builtin` tabs than 1 single headless Chromium tab (`220.88 MiB Pss`)** on the exact same ARM64 host.
- **Intel Core i9-14900K (`x86_64`, 4 KiB kernel pages):** **`60.39 ms` total** (`3.77 ms` per tab), **`19.93 MiB Pss`** (`22.20 MiB VmRSS`, `18` OS threads, `40.0 ms` cumulative CPU), **11.1x less physical RAM than 1 headless Chromium tab**.
- **12-Viewport `8x8` SSIM Visual Regression (`papz --browser builtin visual-regression`, 4 routes x 3 viewports):** Captures 12 anti-aliased TrueType `glyf` PNG baselines in **`1.23 s` (`aarch64`) / `1.20 s` (`x86_64`)** and completes full `8x8` SSIM comparison + 12 thermal diff heatmap PNGs + `visual-regression-report.html` in **`1.30 s` (`aarch64`) / `1.29 s` (`x86_64`)**.

*(Honest trade-off: `papz --browser builtin` targets fast headless navigation, DOM/ES2023 scripts, `fetch()`, `WebSocket`, ARIA snapshots, Flexbox/Grid layout and WCAG contrast audits, Set-of-Mark PNG screenshots, and selectable vector PDFs without WebGL/WebGPU 3D rendering, DRM video playback, or background ServiceWorkers. Pages needing full Blink/Gecko APIs run via `--browser chromium|firefox` or `papz relay`.)*

See [docs/architecture/BUILTIN_ENGINE.md](docs/architecture/BUILTIN_ENGINE.md) for the demand-driven 3-stage architecture behind `--browser builtin`.

## 2. Head-to-Head MCP Driver Results (`aarch64`, External Chromium)

Running 11 sequential scenarios, 10 browser sessions, and 81 JSON-RPC 2.0 MCP calls against external Chromium 159 on Raspberry Pi 5 (`aarch64`):

| Metric | `@playwright/mcp` (Node) | `papz` (Rust) | Improvement |
| :--- | ---: | ---: | :--- |
| **Cold Start (`initialize` + `tools/list`)** | 900.1 ms | **2.3 to 5.7 ms** | **158x to 390x faster** |
| **Idle Driver RAM (`VmRSS`)** | 132.3 MB | **4.9 to 6.7 MB** | **20x to 27x less RAM** |
| **Post-Close Driver RAM (`VmRSS`)** | 170.6 MB | **14.9 MB** | **155.7 MB saved** |
| **Driver CPU Time (81 RPCs)** | 4,470 ms | **90 ms** | **49.7x less CPU** |
| **Total Wall Time (81 RPCs)** | 11.94 s | **3.20 s** | **3.7x faster** |
| **Driver Disk Footprint** | ~80+ MB Node + `node_modules` | **6.8 to 14 MB** | **Single binary, zero Node** |

## 3. Headless QA Suite Results (vs. Node / Puppeteer)

Running a full multi-route QA pass (screenshots, visual regression diffing, WCAG 2.1 AA accessibility audit, and responsive layout checks across mobile and desktop viewports):

| Metric | Node / Puppeteer Suite | `papz` CLI | Improvement |
| :--- | ---: | ---: | :--- |
| **Total Suite Runtime** | 95.9 s | **26.8 s** | **3.6x faster** |
| **Peak Driver RAM** | ~134 MB | **~15 MB** | **119 MB saved** |

## 4. Token Savings (Snapshot Diffing and Code Mode)

Standard browser MCP servers pay two separate token taxes: shipping dozens of JSON tool schemas on Turn 1, and returning full accessibility trees across every intermediate click. `papz` cuts both.

### Snapshot Diffing (`diff: true`)

Using `browser_snapshot` with `diff: true` normalizes ephemeral element refs and returns only added, removed, or changed subtrees:

- **Typical multi-step form or dashboard interaction:** 60% to 90% fewer tokens per step.
- **Large content pages:** `maxChars` enforces a hard output ceiling so a single accidental snapshot never blows up the agent context window.

### Classic MCP vs. Code Mode (`--mode code`)

Running the same 15-step headless Chromium QA sweep on Raspberry Pi 5 (`aarch64`):

| Profile | Exposed Tools | Turn-1 `tools/list` Schema | MCP Tool Calls | Returned Output | Driver + Browser Wall Time |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Classic (full catalog, all caps)** | 87 | 42,907 B (~10,727 tok) | 15 | 4,777 B (~1,194 tok) | ~441 ms |
| **Classic (`--caps testing`)** | 40 | 21,929 B (~5,482 tok) | 15 | 4,777 B (~1,194 tok) | 441.1 ms |
| **Code Mode (`--mode code`, search + run)** | **2** | **1,523 B (~381 tok)** | **2** | **2,965 B (~741 tok)** | **293.4 ms** |
| **Code Mode (`--mode code`, warm 1-call)** | **2** | **1,523 B (~381 tok)** | **1** | **352 B (~88 tok)** | **235.4 ms** |

- **Turn-1 schema reduction:** **96.5% smaller** vs. the full 87-tool catalog (28.2x reduction), and **93.1% smaller** vs. `--caps testing` (14.4x reduction).
- **Round-trip reduction:** **15 MCP calls down to 1** (or 2 with on-demand `browser_api_search`), eliminating 13 to 14 LLM inference turns in addition to the 1.87x faster local execution.

*(Honest trade-off: `--mode code` requires the default `quickjs` feature; `--no-default-features` pure-Rust builds run Classic MCP only. For a single one-off screenshot or quick click, Classic MCP avoids writing a small JS snippet. Code Mode wins whenever a task chains 3 or more browser actions or shares a context window with many other MCP servers.)*

## 5. Reproducing Locally

```bash
# Build release binary
cargo build --release -p papz

# Verify built-in & external browser detection, idle RSS, and handshake latency
./target/release/papz doctor --json

# Measure MCP cold start on the built-in engine
time printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"bench","version":"1"}}}\n' \
  | ./target/release/papz --browser builtin

# Run all workspace unit tests plus HTML5 conformance and built-in integration suites
cargo test --workspace --lib --release
cargo test -p papz --test html5_conformance --test builtin_integration --release
```
