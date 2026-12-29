# papz

A fast, lightweight Rust browser automation server and QA CLI for AI coding agents, giving your agent eyes, clicks, screenshots, video, and UI audits across Chrome, Firefox, WebKit, and Servo without Node.js or Playwright.

`papz` compiles to a single 6 to 7 MB native binary, starts in 5.7 ms (158x faster than `@playwright/mcp`), idles at 8 MB of RAM, and ships 87 MCP tools (plus an opt-in 2-tool Code Mode profile) and 7 terminal QA commands.

**Current status:** Pre-1.0 (`v0.1.1`) | **License:** [MIT](LICENSE)

[Install](INSTALL.md) | [Benchmarks](BENCHMARKS.md) | [Compatibility](COMPATIBILITY.md) | [Security](SECURITY.md) | [Extension](extension/README.md) | [Roadmap](TODO.md) | [Changelog](CHANGELOG.md)

---

## Why We Built It

Playwright and `@playwright/mcp` are great tools, and their MCP tool schemas have become the standard way AI coding agents inspect web apps. Running them on top of Node.js and V8, however, brings real overhead on every single coding session:

- **Heavy idle RAM:** Every MCP session keeps a Node.js and Playwright driver sitting at 132 to 170 MB of RAM before a browser even opens.
- **Slow cold starts and noisy snapshots:** Booting V8 burns nearly a second on every handshake, and full-page snapshots dump giant DOM trees into chat after every click.
- **No safe way to share a logged-in browser:** Either your agent starts logged out in a blank profile, or you expose every open tab in your browser.

We wrote `papz` from scratch in Rust to speak directly to Chrome DevTools Protocol (CDP), W3C WebDriver BiDi, and W3C WebDriver HTTP while keeping the exact same MCP tool names and schemas so existing configs work as a drop-in replacement.

*(Clean-room note: `papz` is not Playwright and contains zero Playwright or Node.js code. It drives your existing external browser binaries over their native protocols.)*

---

## Fast, Lean, and Native

Every number below was measured head-to-head on a Raspberry Pi 5 (4-core ARM64, Chromium 159) running the exact same 11 scenarios, 10 browser sessions, and 81 MCP JSON-RPC calls back to back against Microsoft's Node `@playwright/mcp`:

| Metric | `@playwright/mcp` (Node) | `papz` (Rust) | Result |
| :--- | ---: | ---: | :--- |
| **Cold Start (`initialize` + `tools/list`)** | 900.1 ms | **5.7 ms** | **158x faster** |
| **Idle Driver RAM (`VmRSS`)** | 132.3 MB | **8.0 MB** | **16.5x less RAM** |
| **Post-Close Driver RAM** | 170.6 MB | **14.9 MB** | **155.7 MB saved per session** |
| **Driver CPU Time (81 RPCs)** | 4,470 ms | **90 ms** | **49.7x less CPU** |
| **Total Wall Time (81 RPCs)** | 11.94 s | **3.20 s** | **3.7x faster** |
| **Install Footprint** | ~80+ MB Node + `node_modules` | **6 to 7 MB binary** | **Zero Node runtime** |

For standalone headless QA suites (screenshots, visual regression, accessibility, and responsive layout checks) compared to Node/Puppeteer: **95.9 s down to 26.8 s** (3.6x faster, 119 MB less peak RAM).

*(One honest trade-off: `papz` still drives an external browser binary like Chromium, Firefox, WebKit, or Servo, so browser renderer RAM itself stays the same as any other driver. Video export also expects `ffmpeg` on your `PATH` if you enable screencast recording.)*

Full methodology, scenario breakdowns, and reproduction steps live in [BENCHMARKS.md](BENCHMARKS.md).

---

## What It Does

| Area | Capabilities |
| :--- | :--- |
| **Four Browser Engines** | Drives Chromium/Chrome/Edge (direct CDP), Firefox (direct W3C WebDriver BiDi, no `geckodriver`), WebKit/Safari (`WebKitWebDriver`/`safaridriver`), and Rust-native Servo (`servoshell`) via `--browser chromium\|firefox\|webkit\|servo`. |
| **Token-Saving Snapshot Diffs** | `browser_snapshot` with `diff: true` returns only what changed since the last step (60% to 90% fewer tokens), plus `maxChars` caps for large pages. |
| **Visual Set-of-Mark** | `browser_annotate` draws numbered `[1]..[N]` overlays on interactive elements so vision models can click accurately even on headless Linux servers. |
| **Accessibility and Layout Audits** | `browser_audit_a11y` (WCAG 2.1 AA contrast, ARIA labels, heading order) and `browser_audit_layout` (horizontal overflow, clipped toolbars, broken images, tap targets). |
| **Safe Chrome Tab Sharing** | Pair the bundled MV3 extension ([extension/README.md](extension/README.md)) with an 8-character one-time code via `papz relay` and share only chosen tabs, with per-tab Read-Only locks enforced on both sides. |
| **Sandboxed Code Mode (`--mode code`)** | Opt-in 2-tool MCP profile (`browser_api_search` + `browser_run_code`) cutting Turn-1 tool schemas by **96.5%** (42.9 KB down to 1.5 KB) and collapsing 15-step QA sweeps into 1 sandboxed QuickJS-ng call (24 async `page.*` methods, 32 MiB heap cap, 8 KB default output cap with file spillback, zero host FS/net). |
| **Traces, HAR, and Video** | Exports DevTools-compatible `.har` files, Chrome/Perfetto traces with long-task summaries, and optional `ffmpeg` `.mp4`/`.webm` screencasts with click indicators and chapter cards. |
| **Standalone Terminal QA CLI** | Run checks directly from your shell (`papz doctor`, `papz shot`, `papz a11y`, `papz visual-regression`, `papz responsive-audit`) without starting an MCP client. |

---

## Quickstart

### Install via APT (Debian / Ubuntu, `arm64` & `amd64`)

```bash
curl -fsSL https://apt.gtfostudios.com/gtfo-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/gtfo-archive-keyring.gpg >/dev/null
sudo tee /etc/apt/sources.list.d/gtfo.sources >/dev/null <<'EOF'
Types: deb
URIs: https://apt.gtfostudios.com/
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/gtfo-archive-keyring.gpg
EOF
sudo chmod 0644 /usr/share/keyrings/gtfo-archive-keyring.gpg /etc/apt/sources.list.d/gtfo.sources
sudo apt-get update && sudo apt-get install -y papz
```

Prebuilt `.deb` and `.rpm` packages (`arm64` and `amd64`) are also attached to [GitHub Releases](https://github.com/gtfostudios/papz/releases).

### Build and Install

```bash
git clone https://github.com/gtfostudios/papz.git papz
cd papz
bash install.sh
```

`install.sh` compiles `papz`, installs it to `~/.local/bin/papz` (or `/usr/local/bin/papz` as root), and runs `papz doctor` to show which browsers are detected on your machine. See [INSTALL.md](INSTALL.md) for pure-Rust builds without a C compiler (`--no-default-features`) and multi-browser setup.

### Wire Into Your MCP Client

Works with Antigravity, Claude Code, Cursor, VS Code, Windsurf, Zed, or any MCP client (`mcp_config.json`):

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

For custom viewports, headless defaults, or domain allowlists, copy [config/papz.example.json](config/papz.example.json) and pass `--config /path/to/papz.config.json`.

### Optional 2-Tool Code Mode (`--mode code`)

Keep Classic mode (default) for full drop-in `@playwright/mcp` tool compatibility, or switch to `--mode code` (or `PAPZ_MODE=code`) to expose only `browser_api_search` and `browser_run_code` (1.5 KB Turn-1 schema instead of 42.9 KB across all 87 tools):

```json
{
  "mcpServers": {
    "papz": {
      "command": "papz",
      "args": ["--mode", "code"]
    }
  }
}
```

See [BENCHMARKS.md](BENCHMARKS.md#classic-mcp-vs-code-mode---mode-code) for Classic vs. Code Mode head-to-head measurements.

### Share a Logged-In Chrome Tab Safely

```bash
# Terminal 1: start the loopback relay and print an 8-character one-time pairing code
papz relay

# Load extension/ unpacked in chrome://extensions, paste the code, and share 1 tab

# Terminal 2 / MCP args: connect strictly read-only to allowed domains
papz --relay --read-only --allow-domains example.com,*.example.com
```

### Standalone Terminal QA Commands

```bash
papz doctor --browser chromium
papz shot http://localhost:3000/ /tmp/page.png
papz a11y / /login /dashboard
papz visual-regression --out-dir reports/screenshots
papz responsive-audit --browsers=chromium,firefox,webkit,servo --all-viewports /dashboard
```

---

## Capability Groups and Testing

`papz` organizes its 87 MCP tools into toggleable capability groups: `core` (33 tools, always enabled in Classic mode), `storage` (17), `devtools` (15), `testing` (7), `vision` (6), `network` (5), `script` (2: `browser_api_search` + `browser_run_code`), `pdf` (1), and `config` (1). Passing `--mode code` (or `--caps code-only`) restricts `tools/list` to the 2 `script` tools.

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **Upstream Tool Parity** | `@playwright/mcp` 83-tool contract audit | **82 / 83 upstream tools** (1 intentional security refusal) + 5 built-in audit/annotate/Code-Mode tools |
| **Unit Tests** | Config, ARIA distillation, diffing, cookies, HAR, relay auth, security sandbox, Code Mode framing | **50 / 50 passed** |
| **Live Browser Integration Suites** | Chromium CDP, Firefox BiDi, WebKit HTTP, Servo, Direct Attach, Relay, QuickJS, Code Mode, Security | **23 / 23 suites passed** |
| **Static Analysis** | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, secret scanner | **0 warnings, 0 leaks** |

See [COMPATIBILITY.md](COMPATIBILITY.md) for the full tool-by-tool parity matrix and [SECURITY.md](SECURITY.md) for sandbox boundaries, relay authentication, and vulnerability reporting.

---

## Help Us Test and Improve It

`papz` is **pre-1.0 (`v0.1.1`)**. If you use browser MCP tools with AI coding agents, try swapping `papz` into your config and let us know where a site, browser version, or MCP client behaves differently than expected.

When opening an issue, please include:

1. Output of `papz --version` and `papz doctor --json`.
2. The browser engine (`chromium`, `firefox`, `webkit`, or `servo`) and OS you tested on.
3. The failing MCP tool call or CLI command and a minimal reproduction URL or HTML snippet.

Licensed under the [MIT License](LICENSE).
