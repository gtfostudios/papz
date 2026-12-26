# Benchmarks

All benchmarks compare `papz` (Rust) directly against Microsoft's `@playwright/mcp` (Node.js) and Node/Puppeteer QA scripts on the exact same hardware, browser binary, and request sequence.

## Test Hardware and Software

- **Machine:** Raspberry Pi 5 (4-core ARM64 Cortex-A76, Linux `aarch64`)
- **Browser:** Chromium 159 (`chrome-headless-shell`)
- **Comparison Baseline:** `@playwright/mcp` (Node.js) vs `papz v0.1.0` (release build, LTO thin, stripped)
- **Workload:** 11 sequential scenarios, 10 browser sessions, 81 JSON-RPC 2.0 MCP calls (navigation, viewport resize, screenshots, JS evaluation, console/network logs, ARIA snapshots, clicks, typing, cookies/storage, route mocking, dialogs, and teardown)

## Head-to-Head MCP Driver Results

| Metric | `@playwright/mcp` (Node) | `papz` (Rust) | Improvement |
| :--- | ---: | ---: | :--- |
| **Cold Start (`initialize` + `tools/list`)** | 900.1 ms | **5.7 ms** | **158x faster** |
| **Idle Driver RAM (`VmRSS`)** | 132.3 MB | **8.0 MB** | **16.5x less RAM** |
| **Post-Close Driver RAM (`VmRSS`)** | 170.6 MB | **14.9 MB** | **155.7 MB saved** |
| **Driver CPU Time (81 RPCs)** | 4,470 ms | **90 ms** | **49.7x less CPU** |
| **Total Wall Time (81 RPCs)** | 11.94 s | **3.20 s** | **3.7x faster** |
| **Disk Footprint** | ~80+ MB Node + `node_modules` | **6 to 7 MB** | **~12x smaller, zero Node** |

## Headless QA Suite Results (vs Node / Puppeteer)

Running a full multi-route QA pass (screenshots, visual regression diffing, WCAG 2.1 AA accessibility audit, and responsive layout checks across mobile and desktop viewports):

| Metric | Node / Puppeteer Suite | `papz` CLI | Improvement |
| :--- | ---: | ---: | :--- |
| **Total Suite Runtime** | 95.9 s | **26.8 s** | **3.6x faster** |
| **Peak Driver RAM** | ~134 MB | **~15 MB** | **119 MB saved** |

## Token Savings (Snapshot Diffing)

Standard browser MCP servers return the entire accessibility tree on every interaction. Using `browser_snapshot` with `diff: true` normalizes ephemeral element refs and returns only added, removed, or changed subtrees:

- **Typical multi-step form or dashboard interaction:** 60% to 90% fewer tokens per step.
- **Large content pages:** `maxChars` enforces a hard output ceiling so a single accidental snapshot never blows up the agent context window.

## Honest Trade-Offs

- **Browser renderer memory is unchanged:** `papz` eliminates the Node.js and Playwright driver layer, not Chromium or Firefox itself. When a heavy web app uses 300 MB inside Chrome, Chrome still uses 300 MB.
- **Optional external tools:** Screencast video encoding (`.mp4` / `.webm`) shells out to `ffmpeg` if present on `PATH`. Without `ffmpeg`, all other 85 MCP tools still work normally.

## Reproducing Locally

```bash
# Build release binary
cargo build --release

# Verify browser detection and measure cold start
time printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"bench","version":"1"}}}\n' \
  | ./target/release/papz --headless

# Run the live Chromium and security integration suites
cargo test --release
```
