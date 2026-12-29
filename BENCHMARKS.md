# Benchmarks

All benchmarks compare `papz` (Rust `v0.2.2`) directly against Microsoft's `@playwright/mcp` (Node.js), Node/Puppeteer QA scripts, and full external browser process trees (`chrome-headless-shell`, `Firefox`, `Servo`) on real Linux hardware across four CPU classes with verbatim `/proc/<pid>/smaps_rollup` and `/proc/<pid>/status` measurements.

## Test Hardware and Software

- **Desktop `x86_64` Host (`AVX2`):** Intel Core i9-14900K (`32` threads, Linux `6.18 x86_64`, `13.71 MiB` stripped `papz v0.2.2` single binary, `5.11 MiB` idle `Pss` / `6.97 MiB` idle `VmRSS`)
- **Laptop `x86_64` Host (`AVX2`):** Intel Core i7-6700HQ (`8` threads @ `2.60 GHz`, Linux `7.0 x86_64`, `13.71 MiB` stripped single binary, `4.63 MiB` idle `Pss` / `6.84 MiB` idle `VmRSS`)
- **Low-Power `x86_64` Host (`SSE4.2` / `SSSE3`, Non-AVX2):** Intel Celeron J4105 (`4` threads @ `1.50 GHz`, Linux `7.3 x86_64`, `13.71 MiB` stripped single binary, `4.65 MiB` idle `Pss` / `6.94 MiB` idle `VmRSS`)
- **ARM64 Reference Host (`NEON` + `ARMv8.2 DotProd`):** Raspberry Pi 5 (`4x ARM Cortex-A76`, Linux `7.0.0-1024-raspi aarch64`, `11.26 MiB` stripped `papz v0.2.2` single binary, `6.15 MiB` idle `Pss` / `7.64 MiB` idle `VmRSS`)
- **External Browsers Measured (`aarch64`):** `Google Chrome for Testing 159.0.8154.6` (`chrome-headless-shell`), `Mozilla Firefox 162.0.2`, `Servo 0.9.0-d3c09dcb1`

## 1. Full-Stack Process-Tree Comparison (`papz` + Browser Engine Combined)

Replacing Node.js eliminated the 132 to 170 MB driver overhead, leaving the external browser process tree itself as 95%+ of total memory, disk, and cold-navigation cost. Compiling `papz-builtin` directly into `papz` eliminates the external browser process tree too.

Measured across `papz` plus all child browser processes (`/proc/<pid>/smaps_rollup` `Pss` physical RAM, `VmRSS`, OS threads, and cumulative CPU time) when navigating to a local HTML5 + CSS Grid/Flexbox + persistent JS (`history.replaceState`) page, taking an ARIA snapshot, and capturing a TrueType `glyf` PNG screenshot:

| Full Stack (`papz` + Engine, 7-Run Medians) | Extra Engine Disk | Cold Nav + Snapshot | 6,000-Op DOM + Storage | Screenshot (`1280x720`) | Procs / Threads | Total `Pss` (After Snapshot) | Total `Pss` (After Screenshot) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`papz --browser builtin`** (`v0.2.2`, Core i9-14900K `x86_64`) | **`0 MiB`** (`13.7 MiB` total) | **`3.23 ms`** | **`5.38 ms` (`11.55 MiB`)** | **`2.57 ms`** | **`1` / `3`** | **`8.77 MiB`** (`10.75 MiB` RSS) | **`15.29 MiB`** (`17.36 MiB` RSS) |
| **`papz --browser builtin`** (`v0.2.2`, Core i7-6700HQ `x86_64`) | **`0 MiB`** (`13.7 MiB` total) | **`7.40 ms`** | **`12.70 ms` (`10.93 MiB`)** | **`5.68 ms`** | **`1` / `3`** | **`8.25 MiB`** (`10.62 MiB` RSS) | **`14.51 MiB`** (`17.03 MiB` RSS) |
| **`papz --browser builtin`** (`v0.2.2`, Pi 5 Cortex-A76 `aarch64`) | **`0 MiB`** (`11.3 MiB` total) | **`8.19 ms`** | **`16.32 ms` (`13.38 MiB`)** | **`11.38 ms`** | **`1` / `3`** | **`10.93 MiB`** (`12.61 MiB` RSS) | **`25.80 MiB`** (`27.66 MiB` RSS) |
| **`papz --browser builtin`** (`v0.2.2`, Celeron J4105 `x86_64`) | **`0 MiB`** (`13.7 MiB` total) | **`13.48 ms`** | **`32.90 ms` (`11.43 MiB`)** | **`10.45 ms`** | **`1` / `3`** | **`8.45 MiB`** (`10.82 MiB` RSS) | **`14.73 MiB`** (`17.34 MiB` RSS) |
| **`papz --browser chromium`** (`chrome-headless-shell 159`, `aarch64`) | `283 MiB` | `284.27 ms` | n/a | `44.59 ms` | `9` / `61` | `220.88 MiB` (`474.83 MiB` RSS) | `226.50 MiB` (`481.59 MiB` RSS) |
| **`papz --browser servo`** (`Servo 0.9.0`, `aarch64`) | `131 MiB` | `3,128.38 ms` | n/a | `40.25 ms` | `2` / `58` | `347.63 MiB` (`354.04 MiB` RSS) | `353.49 MiB` (`359.91 MiB` RSS) |
| **`papz --browser firefox`** (`Firefox 162.0.2`, `aarch64`) | `308 MiB` | `4,007.99 ms` | n/a | `71.32 ms` | `10` / `212` | `532.09 MiB` (`1,040.84 MiB` RSS) | `539.74 MiB` (`1,049.98 MiB` RSS) |

### 16-Tab Parallel Multi-Tab Scaling & 12-Viewport SSIM Diffing (`papz --browser builtin`, `v0.2.2`)

Opening **16 concurrent active tabs** inside a single `papz --browser builtin` session (each tab holding its own `u32` Arena DOM, CSS Grid layout, persistent `W^X` QuickJS-ng ES2023 worker thread, SPA `History` state, and OWASP LLM01-filtered ARIA snapshot, with unprivileged Linux `Landlock` + `seccomp-bpf` confinement active):

- **Intel Core i9-14900K (`x86_64`):** **`78.08 ms` total** (`4.88 ms` per tab), **`20.87 MiB Pss`** (`22.86 MiB VmRSS`, `18` OS threads, `40.0 ms` cumulative CPU), **10.6x less physical RAM than 1 headless Chromium tab**.
- **Intel Core i7-6700HQ (`x86_64`):** **`129.91 ms` total** (`8.12 ms` per tab), **`20.55 MiB Pss`** (`22.91 MiB VmRSS`, `18` OS threads, `100.0 ms` cumulative CPU).
- **Intel Celeron J4105 (`1.50 GHz x86_64`):** **`217.27 ms` total** (`13.58 ms` per tab), **`18.94 MiB Pss`** (`21.32 MiB VmRSS`, `18` OS threads, `190.0 ms` cumulative CPU), proving runtime `SSSE3`/`SSE2` fallback runs cleanly without `AVX2`.
- **ARM64 Cortex-A76 (`aarch64`, Raspberry Pi 5):** **`136.42 ms` total** (`8.53 ms` per tab), **`44.81 MiB Pss`** (`46.49 MiB VmRSS`, `18` OS threads, `110.0 ms` cumulative CPU). That is **4.9x less physical RAM across 16 live `builtin` tabs than 1 single headless Chromium tab (`220.88 MiB Pss`)** on the exact same ARM64 host.
- **12-Viewport `8x8` SSIM Visual Regression (`papz --browser builtin visual-regression`, 4 routes x 3 viewports):** Captures 12 anti-aliased TrueType `glyf` PNG baselines in **`1.23 s` (`aarch64`) / `1.20 s` (`x86_64`)** and completes full SIMD `8x8` SSIM comparison + 12 thermal diff heatmap PNGs + `visual-regression-report.html` in **`1.30 s` (`aarch64`) / `1.29 s` (`x86_64`)**.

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
