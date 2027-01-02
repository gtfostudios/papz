# papz

A fast, lightweight Rust browser automation server, zero-copy built-in headless browser, and QA CLI for AI coding agents, giving your agent eyes, clicks, screenshots, video, and UI audits across its built-in Rust engine, Chrome, Firefox, WebKit, and Servo without Node.js or Playwright.

`papz` compiles to a single 11.3 to 13.7 MiB native binary (including its in-process `#![forbid(unsafe_code)]` Rust headless browser, zero-dep runtime SIMD leaf crate, and embedded `W^X` QuickJS-ng ES2023 runtime), starts in 2.3 to 7.0 ms across desktop, laptop, low-power Celeron, and ARM64 hardware, idles at 4.6 to 6.2 MiB physical `Pss` RAM, renders and snapshots live HTML5 + CSS Grid + JS pages in **3.2 ms on `x86_64` and 8.2 ms on `aarch64`** (`8.3 to 10.9 MiB Pss`), captures `1280x720` TrueType `glyf` PNG screenshots in **2.6 ms on `x86_64` and 11.4 ms on `aarch64`**, and ships 87 MCP tools (plus an opt-in 2-tool Code Mode profile) and 7 terminal QA commands.

**Current status:** Pre-1.0 (`v0.2.2`) | **License:** [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE)

[Install](INSTALL.md) | [Configuration](CONFIGURATION.md) | [Benchmarks](BENCHMARKS.md) | [Testing](TESTING.md) | [Compatibility](COMPATIBILITY.md) | [Standards](docs/standards/STANDARDS_MATRIX.md) | [Built-In Engine](docs/architecture/BUILTIN_ENGINE.md) | [Security](SECURITY.md) | [Extension](extension/README.md) | [Roadmap](TODO.md) | [Changelog](CHANGELOG.md)

---

## Why We Built It

Playwright and `@playwright/mcp` are great tools, and their MCP tool schemas have become the standard way AI coding agents inspect web apps. Running them on top of Node.js, V8, and a 300 MB external browser on every single coding session brings real overhead:

- **Heavy idle and renderer RAM:** Every Node.js MCP session burns 132 to 170 MB of driver RAM before a browser opens, and spawning a single headless browser tab adds another 221 to 532 MiB of physical `Pss` RAM (`475 to 1,041 MiB VmRSS`).
- **Slow cold starts and noisy snapshots:** Booting Node/V8 burns nearly a second on every handshake, and full-page snapshots dump giant DOM trees into chat after every click.
- **No safe way to share a logged-in browser:** Either your agent starts logged out in a blank profile, or you expose every open tab in your browser.

We built `papz` from scratch in Rust so AI agents and CI runners get a complete headless browser, multi-engine automation driver, and visual QA toolkit in one 11.3 to 13.7 MiB binary with zero external browser download:

- **In-process zero-copy Rust browser (`--browser builtin`, default):** Runs HTML5 parsing, CSS Cascade/Flexbox/Grid (`taffy`), persistent `W^X` QuickJS-ng ES2023 scripts, SPA `History.pushState`/`popstate` routing, `FormData` and `<form>` submissions, pooled HTTP/2 + Happy Eyeballs v2 `fetch()`, `WebSocket`, ARIA snapshots, layout/WCAG audits, anti-aliased TrueType `glyf` PNG screenshots, `8x8` SSIM visual-regression heatmaps, and selectable PDF 1.7 streams in **`8.3 to 10.9 MiB Pss`** (`18.9 to 20.9 MiB Pss` on `x86_64` and `44.8 MiB Pss` on `aarch64` across 16 parallel tabs).
- **Hardened kernel, web security, and LLM guardrails:** Automatically confines `--browser builtin` on Linux inside an unprivileged `Landlock` (ABI v1 to v6) + `W^X` `seccomp-bpf` self-sandbox (blocking `PROT_EXEC` JIT pages, `execve`, `ptrace`, `io_uring_*`, `memfd_create`, `TIOCSTI`, and host credentials without root or Docker), enforces SOP/CORS, RFC 6265bis/PSL cookies, CSP Level 3, SRI, and sealed QuickJS-ng host bindings by default (`--disable-web-security` and `--isolate-origins` available), and strips hidden or low-contrast (`< 1.25:1`) OWASP LLM01 / `ASI01` prompt-injection traps and Unicode Tag smuggling from ARIA snapshots by default.
- **Direct multi-browser wire protocols + safe Chrome tab sharing:** Speaks directly to Chrome DevTools Protocol (CDP), W3C WebDriver BiDi (Firefox, zero `geckodriver`), and W3C WebDriver HTTP (WebKit, Servo) when a page needs full Blink/Gecko APIs, and pairs with live logged-in Chrome tabs via `papz relay` with dual-enforced Read-Only locks.

*(Clean-room note: `papz` is not Playwright and contains zero Playwright, Chromium, or Node.js code.)*

---

## Fast, Lean, and Native

### 1. Full-Stack Process-Tree Comparison (`papz` + Browser Engine Combined)

Measured across `papz` plus all child browser processes (`/proc/<pid>/smaps_rollup` `Pss` physical RAM, `VmRSS`, OS threads, and cold navigation + ARIA snapshot latency):

| Full Stack (`papz` + Engine) | Extra Browser Disk | Cold Nav + Snapshot | Screenshot (`1280x720`) | Procs / Threads | Total `Pss` (After Snapshot) | Total `Pss` (After Screenshot) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`papz --browser builtin` (`v0.2.2`, `x86_64` Core i9-14900K)** | **`0 MiB`** (`13.7 MiB` total `papz`) | **`3.23 ms`** | **`2.57 ms`** | **`1` / `3`** | **`8.77 MiB` (`10.75 MiB` RSS)** | **`15.29 MiB` (`17.36 MiB` RSS)** |
| **`papz --browser builtin` (`v0.2.2`, `x86_64` Core i7-6700HQ)** | **`0 MiB`** (`13.7 MiB` total `papz`) | **`7.40 ms`** | **`5.68 ms`** | **`1` / `3`** | **`8.25 MiB` (`10.62 MiB` RSS)** | **`14.51 MiB` (`17.03 MiB` RSS)** |
| **`papz --browser builtin` (`v0.2.2`, `aarch64` Cortex-A76 Pi 5)** | **`0 MiB`** (`11.3 MiB` total `papz`) | **`8.19 ms`** | **`11.38 ms`** | **`1` / `3`** | **`10.93 MiB` (`12.61 MiB` RSS)** | **`25.80 MiB` (`27.66 MiB` RSS)** |
| **`papz --browser builtin` (`v0.2.2`, `x86_64` Celeron J4105)** | **`0 MiB`** (`13.7 MiB` total `papz`) | **`13.48 ms`** | **`10.45 ms`** | **`1` / `3`** | **`8.45 MiB` (`10.82 MiB` RSS)** | **`14.73 MiB` (`17.34 MiB` RSS)** |
| **`papz --browser chromium`** (`chrome-headless-shell 159`, `aarch64`) | `283 MiB` | `284.27 ms` | `44.59 ms` | `9` / `61` | `220.88 MiB` (`474.83 MiB` RSS) | `226.50 MiB` (`481.59 MiB` RSS) |
| **`papz --browser servo`** (`Servo 0.9.0`, `aarch64`) | `131 MiB` | `3,128.38 ms` | `40.25 ms` | `2` / `58` | `347.63 MiB` (`354.04 MiB` RSS) | `353.49 MiB` (`359.91 MiB` RSS) |
| **`papz --browser firefox`** (`Firefox 162.0.2`, `aarch64`) | `308 MiB` | `4,007.99 ms` | `71.32 ms` | `10` / `212` | `532.09 MiB` (`1,040.84 MiB` RSS) | `539.74 MiB` (`1,049.98 MiB` RSS) |

*(One honest trade-off: `papz --browser builtin` executes HTML5, CSS Cascade/Flexbox/Grid, persistent `W^X` QuickJS-ng ES2023 scripts, SPA `History`/`FormData`, pooled HTTP/2 + Happy Eyeballs v2 `fetch()`, `WebSocket`, OWASP LLM01-filtered ARIA snapshots, layout/contrast audits, `128 KiB`-cached TrueType `glyf` PNG screenshots, and selectable PDF 1.7 streams in `8.3 to 10.9 MiB Pss` (`20.2x less RAM` and `34.7x faster` than headless Chromium on the exact same Raspberry Pi 5, plus unprivileged Linux `Landlock` + `seccomp-bpf` confinement), but intentionally omits WebGL/WebGPU 3D canvases, DRM video codecs, and background ServiceWorkers. When a page needs full Blink/Gecko APIs or screencast video, pass `--browser chromium|firefox` or attach via `papz relay`.)*

### 2. MCP Driver Head-to-Head vs. `@playwright/mcp` (`aarch64`, External Chromium 159)

Even when driving external Chromium across 11 scenarios, 10 browser sessions, and 81 MCP JSON-RPC calls on a 4-core ARM64 Raspberry Pi 5:

| Metric | `@playwright/mcp` (Node) | `papz` (Rust) | Result |
| :--- | ---: | ---: | :--- |
| **Cold Start (`initialize` + `tools/list`)** | 900.1 ms | **2.3 to 5.7 ms** | **158x to 390x faster** |
| **Idle Driver RAM (`VmRSS`)** | 132.3 MB | **4.9 to 6.7 MB** | **20x to 27x less RAM** |
| **Driver CPU Time (81 RPCs)** | 4,470 ms | **90 ms** | **49.7x less CPU** |
| **Total Wall Time (81 RPCs)** | 11.94 s | **3.20 s** | **3.7x faster** |

Full methodology, 16-tab scaling numbers, and reproduction commands live in [BENCHMARKS.md](BENCHMARKS.md) and [TESTING.md](TESTING.md).

---

## What It Does

| Area | Capabilities |
| :--- | :--- |
| **Five Selectable Engines** | Runs the built-in zero-copy Rust browser (`builtin`) by default with zero external dependencies, and drives Chromium/Chrome/Edge (direct CDP), Firefox (direct W3C WebDriver BiDi, no `geckodriver`), WebKit/Safari (`WebKitWebDriver`/`safaridriver`), and Servo (`servoshell`) behind one `BrowserEngine` trait when explicitly requested (`--browser`, `PAPZ_BROWSER`, `papz.toml`, `--chromium`/`--firefox`/`--webkit`/`--servo`, or attach flags). |
| **Demand-Driven 3-Stage Pipeline** | `builtin` runs Stage-1 Arena DOM + QuickJS-ng + pull ARIA snapshots by default (`8.1 MiB Pss`), computes Stage-2 Taffy Flexbox/Grid + SFNT font metrics only when geometry is queried (`0` RGBA buffers), and allocates Stage-3 `64x64` dirty-tile PNG or vector PDF 1.7 output only when requested. |
| **Token-Saving Snapshot Diffs** | `browser_snapshot` with `diff: true` returns only what changed since the last step (60% to 90% fewer tokens), plus `maxChars` caps for large pages. |
| **Visual Set-of-Mark** | `browser_annotate` draws numbered `[1]..[N]` overlays on interactive elements across both `builtin` and external browsers so vision models click accurately on headless Linux servers. |
| **Accessibility and Layout Audits** | `browser_audit_a11y` (WCAG 2.1 AA contrast, ARIA labels, heading order) and `browser_audit_layout` (horizontal overflow, clipped toolbars, broken images, tap targets). |
| **Safe Chrome Tab Sharing** | Pair the bundled MV3 extension ([extension/README.md](extension/README.md)) with an 8-character one-time code via `papz relay` and share only chosen tabs, with per-tab Read-Only locks enforced on both sides. |
| **Sandboxed Code Mode (`--mode code`)** | Opt-in 2-tool MCP profile (`browser_api_search` + `browser_run_code`) cutting Turn-1 tool schemas by **96.5%** (42.9 KB down to 1.5 KB) and collapsing 15-step QA sweeps into 1 sandboxed QuickJS-ng call. |
| **TOML v1.1 Configuration** | Explicitly typed `papz.toml` configuration ([CONFIGURATION.md](CONFIGURATION.md), [config/papz.example.toml](config/papz.example.toml)) with 4-tier CLI, env, file, and built-in precedence. |
| **Traces, HAR, and Video** | Exports DevTools-compatible `.har` files (`builtin` + external), plus Chromium CDP Perfetto traces and optional `ffmpeg` `.mp4`/`.webm` screencasts. |
| **Standalone Terminal QA CLI** | Run checks directly from your shell (`papz doctor`, `papz shot`, `papz a11y`, `papz visual-regression --update-baseline` with `8x8` SSIM diff heatmaps and HTML reports, `papz responsive-audit`) without starting an MCP client. |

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

### Build and Install from Source

```bash
git clone https://github.com/gtfostudios/papz.git papz
cd papz
bash install.sh
```

`install.sh` compiles `papz` (`cargo build --release -p papz`), installs it to `~/.local/bin/papz` (or `/usr/local/bin/papz` as root), and runs `papz doctor` to confirm the built-in Rust engine and any installed external browsers. See [INSTALL.md](INSTALL.md) for feature flags and service setup.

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

`papz` uses the built-in zero-copy Rust browser (`builtin`) by default. Pass `--browser chromium` (or `firefox`, `webkit`, `servo`) when a task needs an external browser. For custom viewports, engine defaults, or domain allowlists, copy [config/papz.example.toml](config/papz.example.toml) to `~/.config/papz/config.toml` (see [CONFIGURATION.md](CONFIGURATION.md)).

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
papz doctor --json
papz doctor --ai
papz shot http://localhost:3000/ /tmp/page.png
papz a11y / /login /dashboard
papz a11y --ai --top 25 / /login /dashboard
papz visual-regression --ai --out-dir reports/screenshots
papz responsive-audit --ai --browsers=builtin,chromium,firefox --all-viewports /dashboard
```

Pass `--ai` to any QA subcommand (`doctor`, `a11y`, `visual-regression`, `responsive-audit`, `shot`, `pair`) for agent-compact output: a single-line `@papz` scalar summary, schema-once `#section[shown/total]` TSV tables capped by `--top <N>` (default `25`, `0` for all), explicit `> omitted=N next="..."` truncation receipts, zero ANSI escapes, and single-line `!err papz:` errors on stderr. Default human output and `--json` stay unchanged.

---

## Capability Groups and Testing

`papz` organizes its 87 MCP tools into toggleable capability groups: `core` (33 tools, always enabled in Classic mode), `storage` (17), `devtools` (15), `testing` (7), `vision` (6), `network` (5), `script` (2: `browser_api_search` + `browser_run_code`), `pdf` (1), and `config` (1). Passing `--mode code` (or `--caps code-only`) restricts `tools/list` to the 2 `script` tools.

| Verification Layer | Scope | Result |
| :--- | :--- | :--- |
| **Upstream Tool Parity** | `@playwright/mcp` 83-tool contract audit | **82 / 83 upstream tools** (1 intentional security refusal) + 5 built-in audit/annotate/Code-Mode tools |
| **Workspace Unit Tests** | 11 crates: `papz-simd` (`AVX2`, `SSSE3`/`SSE2`, `NEON+DotProd`), `BinaryFuse8`, `LZ4`, TOML v1.1, PSL, HPACK/H2, `dcz`/`dcb`, CORS/CSP/SRI, `encoding_rs`, `ByteView`, `u32` Arena, OWASP LLM01 / `ASI01` shield, TrueType `glyf` atlas, Fixed-Huffman/LZ77 PNG, Taffy Grid/Flex, WCAG, SSIM, `Landlock` ABI v6 / `seccomp` sandbox | **93 / 93 passed** |
| **Standards, Security, Property & Live Suites** | WHATWG HTML5/CSS/Taffy conformance, unconditional `builtin` security & AI-IPI suites, `png`/`qpdf` media/PDF validation, `proptest` + R2Z2 layout differential suite, `builtin` integration (`fetch`, `WebSocket`, SoM, PDF), Chromium, Firefox, WebKit, Servo, Relay, Security | **30 / 30 suites passed** |
| **Upstream Conformance Corpora & Fuzzing** | Desktop SHA-pinned corpora (`http2jp/hpack-test-case` `20,187/20,187`, Mozilla PSL `77/77`, `html5lib-tests` `6,820` tokenizer + `82` encoding, WPT URL & MIME) + 6 `libFuzzer` targets | **27,255 vectors passed** |
| **Static Analysis & Leak Gates** | `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `#![forbid(unsafe_code)]`, secret scanner | **0 warnings, 0 leaks** |

See [TESTING.md](TESTING.md) for the complete verification catalog, [COMPATIBILITY.md](COMPATIBILITY.md) for the tool-by-tool parity matrix, [docs/standards/STANDARDS_MATRIX.md](docs/standards/STANDARDS_MATRIX.md) for RFC/W3C/WHATWG compliance, and [SECURITY.md](SECURITY.md) for sandbox boundaries.

---

## Ecosystem Sister Projects

- [`papz-desktop`](https://github.com/gtfostudios/papz-desktop): Full-desktop and single-app AI operator over DinkyWire (`DKW1`) with GUI-Geass lossless WebP token budgeting (`overview`, `dirty_crop`, `dual`, also supported on `browser_take_screenshot` via `preset` and `sinceSeq`).
- [`papz-mobile`](https://github.com/gtfostudios/papz-mobile): Android and iOS device automation, farm management, and StrongBox biometric lease approver.
- [`dinkydesk`](https://github.com/gtfostudios/dinkydesk): Self-hosted remote desktop, terminal gateway, `wcp` 4-tier SSH copy CLI, and `dinkydesk-host` DinkyWire (`DKW1`) workstation server.

---

## Help Us Test and Improve It

`papz` is **pre-1.0 (`v0.2.2`)**. If you use browser MCP tools with AI coding agents, try swapping `papz --browser builtin` into your config and let us know where a site, browser version, or MCP client behaves differently than expected.

When opening an issue, please include:

1. Output of `papz --version` and `papz doctor --json`.
2. The browser engine (`builtin`, `chromium`, `firefox`, `webkit`, or `servo`) and OS you tested on.
3. The failing MCP tool call or CLI command and a minimal reproduction URL or HTML snippet.

Dual-licensed under your choice of the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE).
