# `papz`

**`papz` is a tiny, lightning-fast Rust browser paparazzi for AI coding agents — giving your agent eyes, clicks, screenshots, video, and UI audits across Chrome, Firefox, WebKit, and Servo without dragging Node.js or Playwright along.**

One standalone Rust binary (`~6–7 MB`, zero Node.js runtime) · **5.7 ms cold start** (158× faster than `@playwright/mcp`) · **8 MB idle RAM** (−155 MB per session) · **86 MCP tools + 7 QA CLI commands** · drop-in compatible with existing Playwright MCP clients. *(Drives external browser binaries; optional `ffmpeg` on `PATH` enables video export.)*

> **Clean-Room Note:** `papz` is **not** Playwright and contains **zero** Playwright or Node.js code. It talks directly to real browsers over native protocols (Chrome DevTools Protocol, W3C WebDriver BiDi, and W3C WebDriver HTTP) while keeping the same MCP tool names and schemas so existing configs work out of the box.

---

## Why Use `papz`?

If you let an AI agent test your web app with Node-based browser MCP servers, you immediately hit three headaches:

- **Massive idle RAM drain.** Every agent session keeps a Node.js + Playwright driver sitting at **132–170 MB RAM** *before* a browser even opens.
- **Sluggish cold starts & chat bloat.** Booting V8 burns 1–2 seconds on every handshake, and raw full-page snapshots dump giant DOM trees into chat on every click.
- **No safe way to share your logged-in browser.** Either your agent starts logged out in a blank profile, or you hand it the keys to every open tab.

**`papz` replaces the entire Node layer with one native Rust binary** — plus snapshot diffs (60–90% fewer tokens per step), built-in accessibility & responsive audits, a sandboxed QuickJS script runner, and a Chrome extension that lets you share *only* specific tabs (even locked **Read-Only**).

---

## Real Benchmarks vs. `@playwright/mcp` (Node)

Measured head-to-head on Raspberry Pi 5 (`aarch64`, Chromium `159`) across 11 scenarios / 10 browser sessions / 81 MCP calls:

| Metric | `@playwright/mcp` (Node) | **`papz` (Rust)** | Difference |
| :--- | ---: | ---: | :--- |
| **Cold start (`initialize` + `tools/list`)** | 900.1 ms | **5.7 ms** | **158× faster** |
| **Idle driver RAM (`VmRSS`)** | 132.3 MB | **8.0 MB** | **16.5× less RAM** |
| **Post-close driver RAM** | 170.6 MB | **14.9 MB** | **−155.7 MB saved** |
| **Total wall time (81 RPCs)** | 11.94 s | **3.20 s** | **3.7× faster** |
| **Driver CPU time (81 RPCs)** | 4,470 ms | **90 ms** | **49.7× less CPU** |
| **Install footprint** | ~80+ MB Node + `node_modules` | **~6–7 MB** single binary | **Zero Node runtime** |

And for headless QA suites (screenshots + visual regression + accessibility + responsive checks) vs. Node/Puppeteer: **95.9 s → 26.8 s** (**3.6× faster**, **−119 MB peak RAM**).

---

## What `papz` Can Do

| Feature | Plain-English Job |
| :--- | :--- |
| **4 Native Browser Engines** | Drives external browser binaries over native protocols: **Chromium/Chrome/Edge** (CDP), **Firefox** (W3C BiDi, no `geckodriver`), **WebKit/Safari** (`WebKitWebDriver`/`safaridriver`), and Rust-native **Servo** (`servoshell` on `PATH` or `~/.cache/papz/servo-*`) via `--browser chromium\|firefox\|webkit\|servo`. |
| **Token-Saving Snapshot Diffs** | `browser_snapshot` with `diff: true` returns only what changed since the last step (**60–90% fewer tokens**), plus `maxChars` caps for huge pages. |
| **Visual Set-of-Mark (`browser_annotate`)** | Draws numbered `[1]..[N]` boxes on interactive elements so vision models can click accurately even on headless Linux servers. |
| **Built-In UI & A11y Audits** | `browser_audit_a11y` (WCAG 2.1 AA contrast ratios, ARIA labels, heading skips) and `browser_audit_layout` (horizontal overflow, clipped toolbars, broken images, tap targets). |
| **Safe Chrome Tab Sharing (`papz relay`)** | Pair the bundled Chrome/Edge/Brave MV3 extension ([`extension/`](extension/README.md)) with an 8-char one-time code and share *only* chosen tabs — with per-tab **Read-Only Locks** enforced on both sides. |
| **Sandboxed Multi-Step Scripts** | `browser_run_code` (`--caps script`) runs async ES2023 `page.*` loops in embedded QuickJS-ng with a hard 32 MiB heap cap, interrupt timeouts, and zero host FS/network access. |
| **Traces, HAR & Video** | Export DevTools-compatible `.har` files, Chrome/Perfetto traces with long-task summaries, and optional `ffmpeg` (external binary on `PATH`) screencast `.mp4`/`.webm` videos with animated clicks and chapter cards. |
| **Standalone QA CLI** | Run quick checks straight from your terminal (`papz doctor`, `papz shot`, `papz a11y`, `papz visual-regression`, `papz responsive-audit`) without even launching an MCP client. |

---

## Quick Start

### 1. Build & Install
```bash
git clone https://github.com/gtfostudios/papz.git papz
cd papz
bash install.sh
```
That compiles `papz`, installs it to `~/.local/bin/papz` (or `/usr/local/bin/papz` as root), and runs `papz doctor` to verify which browsers are available on your machine.

### 2. Wire into Any MCP Client (`mcp_config.json`)
Works with Antigravity, Claude Code, Cursor, VS Code, Windsurf, Zed, or any MCP client:

```json
{
  "mcpServers": {
    "papz": {
      "command": "papz",
      "args": [
        "--caps",
        "storage,pdf,network,vision,testing,devtools"
      ]
    }
  }
}
```
Need custom viewport, headless, or QA defaults? Copy [`config/papz.example.json`](config/papz.example.json) and pass `--config /path/to/papz.config.json`.

### 3. Share Logged-In Chrome Tabs Safely (Optional)
```bash
# Terminal 1: start loopback relay & print an 8-char one-time pairing code
papz relay

# Load extension/ unpacked in chrome://extensions, paste code, share 1 tab (Read-Only or Interactive)

# Terminal 2 / MCP args: connect strictly read-only to allowed domains
papz --relay --read-only --allow-domains example.com,*.example.com
```
See [`extension/README.md`](extension/README.md) for the 60-second Chrome/Edge/Brave setup.

### 4. Standalone Terminal QA Commands
```bash
papz doctor [--json] [--browser chromium|firefox|webkit|servo]
papz shot http://localhost:3000/ /tmp/page.png
papz a11y [--json] [/ /login /dashboard]
papz visual-regression [--out-dir reports/screenshots]
papz responsive-audit [--browsers=chromium,firefox,webkit,servo] [--all-viewports] [--screenshots] /dashboard
```

---

## Capability Groups (86 MCP Tools)

- **Always on (`core`, navigation, input, tabs — 33 tools):** navigate, back/forward, reload, tabs, close, resize, emulate media, screenshot, evaluate, console, network requests, snapshot, find, click, drag, hover, select, check/uncheck, upload, drop, keyboard, fill form, wait, dialogs.
- **`storage` (17 tools):** cookies, `localStorage`, `sessionStorage`, and full `storage_state` save/restore.
- **`pdf` (1 tool):** `browser_pdf_save`.
- **`network` (5 tools):** offline/online toggle, request interception/mocking, and W3C HAR 1.2 export.
- **`vision` (6 tools):** coordinate mouse move/click/down/up/drag/wheel.
- **`testing` (7 tools):** element/text/list/value assertions, locator generator, WCAG a11y audit, responsive layout audit.
- **`devtools` (15 tools):** element highlight, Set-of-Mark annotate, Chrome tracing, `ffmpeg` video recording + chapters, action recording, WebMCP discovery/calls.
- **`config` (1 tool):** `browser_get_config`.
- **`script` (1 tool):** `browser_run_code` (sandboxed QuickJS-ng `page.*` runner).

See [`COMPATIBILITY.md`](COMPATIBILITY.md) for the full tool-by-tool compatibility and test matrix.

---

## Security Built In

- **Fail-closed `--read-only` & `--allow-domains`:** Blocks clicks, typing, cookies, routes, and arbitrary JS in read-only mode; quarantines out-of-scope redirects to `about:blank`.
- **Filesystem & symlink sandboxing:** Canonicalizes paths, confines file reads/writes to your workspace/output/temp directory, and blocks sensitive targets (`~/.ssh`, `~/.aws`, `~/.gnupg`, `.env*`, `/etc/shadow`, etc.) unless `--allow-unrestricted-file-access` is explicitly passed.
- **URL allowlisting:** Blocks `file://` (unless `--allow-file-urls`), `chrome://`, `devtools://`, `view-source:`, and `javascript:` navigations.
- **Authenticated relay:** Loopback-only (`127.0.0.1`), CSWSH `Origin` checks, constant-time Bearer auth, 10-minute pairing codes with 5-attempt lockout, and `0600` credential files.
- **Hard-bounded QuickJS sandbox:** 32 MiB heap cap, 512 KiB stack cap, bytecode interrupt timeouts, zero host FS/network APIs.

---

## Build Options

```bash
# Default: all 4 browser engines + QuickJS-ng script sandbox + authenticated extension relay
cargo build --release

# Ultra-lean pure-Rust build (no C compiler needed, omits QuickJS & relay)
cargo build --release --no-default-features

# Pure-Rust + extension relay only (no C compiler / QuickJS)
cargo build --release --no-default-features --features relay

# Run unit tests & lints
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --lib
```

---

## License

Licensed under the **[MIT License](LICENSE)** — free for everyone (individuals, teams, commercial, and AI companies), provided AS-IS at your own risk.
