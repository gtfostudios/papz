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

## Token Savings (Snapshot Diffing and Code Mode)

Standard browser MCP servers pay two separate token taxes: shipping dozens of JSON tool schemas on Turn 1, and returning full accessibility trees across every intermediate click. `papz` cuts both.

### Snapshot Diffing (`diff: true`)

Using `browser_snapshot` with `diff: true` normalizes ephemeral element refs and returns only added, removed, or changed subtrees:

- **Typical multi-step form or dashboard interaction:** 60% to 90% fewer tokens per step.
- **Large content pages:** `maxChars` enforces a hard output ceiling so a single accidental snapshot never blows up the agent context window.

### Classic MCP vs. Code Mode (`--mode code`)

Running the same 15-step headless Chromium QA sweep (navigate, ARIA snapshot, fill input, select option, submit, wait for DOM update, snapshot diff, desktop and mobile layout audits, WCAG contrast audit, console warnings, filtered network check, and close) on Raspberry Pi 5 (`aarch64`, release binary, `6.8 MB`):

| Profile | Exposed Tools | Turn-1 `tools/list` Schema | MCP Tool Calls | Returned Output | Driver + Browser Wall Time |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Classic (full catalog, all caps)** | 87 | 42,907 B (~10,727 tok) | 15 | 4,777 B (~1,194 tok) | ~441 ms |
| **Classic (`--caps testing`)** | 40 | 21,929 B (~5,482 tok) | 15 | 4,777 B (~1,194 tok) | 441.1 ms |
| **Code Mode (`--mode code`, search + run)** | **2** | **1,523 B (~381 tok)** | **2** | **2,965 B (~741 tok)** | **293.4 ms** |
| **Code Mode (`--mode code`, warm 1-call)** | **2** | **1,523 B (~381 tok)** | **1** | **352 B (~88 tok)** | **235.4 ms** |

- **Turn-1 schema reduction:** **96.5% smaller** vs. the full 87-tool catalog (28.2x reduction), and **93.1% smaller** vs. `--caps testing` (14.4x reduction).
- **Round-trip reduction:** **15 MCP calls down to 1** (or 2 with on-demand `browser_api_search`), eliminating 13 to 14 LLM inference turns in addition to the 1.87x faster local execution.
- **Combined context footprint (schema + returned output):** `1,875` bytes in warm Code Mode vs. `26,706` bytes in Classic `--caps testing` (**93.0% reduction**; **83.2% reduction** even when including cold `browser_api_search`).

*(Honest trade-off: `--mode code` requires the default `quickjs` feature; `--no-default-features` pure-Rust builds run Classic MCP only. For a single one-off screenshot or quick click, Classic MCP avoids writing a small JS snippet. Code Mode wins whenever a task chains 3 or more browser actions or shares a context window with many other MCP servers.)*

## Honest Trade-Offs

- **Browser renderer memory is unchanged:** `papz` eliminates the Node.js and Playwright driver layer, not Chromium or Firefox itself. When a heavy web app uses 300 MB inside Chrome, Chrome still uses 300 MB.
- **Optional external tools:** Screencast video encoding (`.mp4` / `.webm`) shells out to `ffmpeg` if present on `PATH`. Without `ffmpeg`, all other 86 MCP tools still work normally.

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
