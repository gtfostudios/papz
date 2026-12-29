# Roadmap and Open Items (`TODO.md`)

`papz` is currently **pre-1.0 (`v0.1.1`)**. Core MCP parity (82 of 83 upstream tools plus 5 built-in audit, annotate, and Code Mode tools), opt-in 2-tool `--mode code`, four browser engines, authenticated tab sharing, and the 24-method QuickJS script sandbox are complete and verified.

## Near-Term (Toward `v0.2.0`)

- **Prebuilt release binaries:** Publish signed GitHub Release tarballs for Linux (`x86_64`, `aarch64`) and macOS (`arm64`) so users can install without compiling Rust locally.
- **Expanded Firefox BiDi and WebKit coverage:** Close remaining edge-case differences in network interception, PDF export, and Shadow DOM traversal outside Chromium.
- **Chrome Web Store packaging:** Prepare the MV3 tab-sharing extension (`extension/`) for one-click install alongside unpacked loading.
- **x86_64 benchmark logs:** Add reproducible x86_64 Linux and macOS benchmark tables alongside the existing ARM64 Raspberry Pi 5 runs in [BENCHMARKS.md](BENCHMARKS.md).

## Medium-Term (Toward `1.0.0`)

- **Real-world site soak testing:** Gather community feedback across complex SPAs, multi-frame enterprise apps, and WebAuthn/OAuth login flows.
- **Servo WebDriver tracking:** Keep `servoshell` integration aligned as Servo's WebDriver implementation matures.
- **Richer visual regression reports:** Optional side-by-side HTML diff output for `papz visual-regression`.

## Intentionally Out of Scope

- **Bundling browser binaries or Node.js:** `papz` stays a small native driver that talks to browsers you already have installed.
- **Unrestricted local file reads by default:** Host filesystem access stays confined to workspace and temp directories unless explicitly opted in.
- **Replacing full Playwright test runners (`@playwright/test`):** `papz` is built for AI agent MCP sessions and fast terminal QA checks, not as a replacement for Node-based CI test frameworks.
