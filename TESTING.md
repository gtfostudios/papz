# `papz` Verification, Conformance & Benchmark Evidence (`TESTING.md`)

> **Version Verified:** `papz v0.2.2` (11-crate workspace with `#![forbid(unsafe_code)]` across all 9 foundation and browser engine crates + zero-dep `papz-simd` leaf crate, in-process `--browser builtin` engine, Linux `Landlock` + `W^X` `seccomp-bpf` self-sandbox, OWASP LLM01 snapshot filter, TOML v1.1 config, 2-tool Code Mode, MV3 Relay, and 4 external browser backends)
> **Verification Date:** `2026-12-29`
> **Status:** Pre-1.0 development head (`v1.0.0` requires broad multi-site soak testing and explicit maintainer sign-off).
> **Companion Docs:** [README.md](README.md) | [CONFIGURATION.md](CONFIGURATION.md) | [Standards Matrix](docs/standards/STANDARDS_MATRIX.md) | [Built-In Engine Spec](docs/architecture/BUILTIN_ENGINE.md) | [COMPATIBILITY.md](COMPATIBILITY.md) | [SECURITY.md](SECURITY.md) | [INSTALL.md](INSTALL.md) | [BENCHMARKS.md](BENCHMARKS.md) | [TODO.md](TODO.md) | [CHANGELOG.md](CHANGELOG.md)

Every performance, memory, security, and tool-parity claim made for `papz` is backed by reproducible automated suites and verbatim `/proc/<pid>/smaps_rollup` and `/proc/<pid>/status` measurements recorded here.

---

## 1. Verification Summary

| Verification Layer | Tool / Harness | Result | Scope |
| :--- | :--- | :---: | :--- |
| **Formatting, Linting & `#![forbid(unsafe_code)]`** | `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, secret scanner | **PASS (`0` warnings, `0` leaks)** | All 11 workspace crates (`#![forbid(unsafe_code)]` on all 9 foundation and browser crates + isolated `papz-simd` runtime SIMD leaf crate) + 25 test targets |
| **Upstream MCP Tool Contract Parity** | `@playwright/mcp` 83-tool schema & behavior audit | **`82 / 83` PASS** + `5` built-in audit/annotate/Code-Mode tools (`87` total) | 1 intentional security refusal documented in [COMPATIBILITY.md](COMPATIBILITY.md) |
| **Deterministic Workspace Unit Suite** | `cargo test --workspace --lib --release` | **`86 / 86` PASS** | TOML v1.1 config, `papz-simd` (`AVX2`, `SSSE3`/`SSE2`, `NEON`/`DotProd`, SWAR), `BinaryFuse8`, `LZ4` cold-tab parking, 256-entry MIME jump table, IDNA2008, RFC 7541 HPACK, pooled RFC 9113 HTTP/2 (`H2ClientSession`), RFC 8305 Happy Eyeballs v2, `sqwsh` `zstd`/`br` + RFC 9842 `dcz`/`dcb`, `FsstDiskCacheBackend`, 16B `ByteView`, 32B `NodeSlot` `u32` Arena, OWASP LLM01 hidden prompt-injection filter, `windows-1252`/`iso-8859-1` charsets, `<form>` serialization, `128 KiB` TrueType `glyf` mask atlas, Fixed-Huffman + LZ77 PNG encoder, `TaffyArenaTree`, `SpinelessDirtyQueue`, WCAG contrast, PNG `8x8` SSIM heatmaps, relay auth, Linux `Landlock` + `W^X` `seccomp-bpf` subprocess sandbox, dangling-symlink sandbox |
| **Offline Standards & Live Built-In Integration Suites** | `cargo test -p papz --test html5_conformance --test builtin_integration --release` | **`9 / 9` PASS** | WHATWG HTML5 rawtext/RCDATA/optional-tags/table-foster-parenting, CSS Selectors Level 4 (`+`, `~`, `:nth-child`), specificity/vars/`@media`, Spineless relayout equivalence, multi-route SPA `pushState`/`popstate` + `CustomEvent` + `FormData` + `<form>` submit + `FsstDiskCacheBackend` `localStorage` vs. per-tab `sessionStorage` + `iso-8859-1`, external `<link>`/`<script src>`, 64B `<img>` header probes, `fetch()`, `WebSocket`, HAR 1.2, WCAG/layout audits, Set-of-Mark PNG, `papz visual-regression` `8x8` SSIM heatmaps + HTML report, selectable PDF 1.7, and 1-call `--mode code` |
| **Live External Multi-Browser & Security Suites** | `cargo test -p papz --tests --release` | **`25 / 25` suites PASS** | Live Chromium CDP (`phase0` to `phase8`), Firefox BiDi, WebKit HTTP, Servo HTTP, Direct Attach, MV3 Relay, QuickJS sandbox, 2-tool Code Mode, and adversarial `security_integration` |
| **Full-Stack Process-Tree Measurements (`Pss` / `VmRSS`)** | Live `/proc/<pid>/smaps_rollup` & `/proc/<pid>/status` across `builtin` (4 CPU classes, `1` & `16` tabs), `chromium`, `firefox`, `servo` | **`8.25 to 10.93 MiB Pss` (1 tab) / `18.94 to 44.81 MiB Pss` (16 tabs)** | **20.2x less physical RAM** and **34.7x faster** cold nav+snapshot than headless Chromium (`220.88 MiB Pss`, `284.27 ms`) on the exact same ARM64 host |

---

## 2. Reference Test Environments

| Property | x86_64 Built-In Engine & Static Gate Host (`x86_64`) | ARM64 Live Multi-Browser Reference Host (`aarch64`) |
| :--- | :--- | :--- |
| **CPU** | `Intel Core i9-14900K` (`32` logical threads) | `4x ARM Cortex-A76` (`Raspberry Pi 5`) |
| **OS / Kernel** | Linux `6.18.58.1-microsoft-standard-WSL2 x86_64` | Linux `7.0.0-1024-raspi aarch64` |
| **Binary Footprint & Idle RAM (`v0.2.2`)** | `13.71 MiB` stripped (`5.11 MiB` idle `Pss`, `6.97 MiB` idle `VmRSS`) | `11.26 MiB` stripped (`6.15 MiB` idle `Pss`, `7.64 MiB` idle `VmRSS`) |
| **Browsers Verified** | Zero external browsers installed (`papz doctor --json` auto-selects `builtin`, `"ok": true`, `0 ms` handshake) | `Google Chrome for Testing 159.0.8154.6` (`chrome-headless-shell`), `Mozilla Firefox 162.0.2`, `Servo 0.9.0-d3c09dcb1` |

---

## 3. Conformance & Integration Suite Catalog (`crates/papz/tests/`)

| Suite File | Engine / Subsystem Under Test | Key Verified Invariants |
| :--- | :--- | :--- |
| `tests/html5_conformance.rs` | Offline `#![forbid(unsafe_code)]` WHATWG HTML5, CSS4, Taffy Grid/Flex, SFNT, SSIM | Rawtext `</scripture>` guard, RCDATA entities, `<p>`/`<li>`/`<td>` auto-close, implicit `<tbody>` + table foster-parenting, `<template>` inertness, `+`/`~`/`:nth-child`, Spineless incremental relayout bit-exactness, 64B WebP header probe, dirty-row hashing, SSIM |
| `tests/builtin_integration.rs` | Live `--browser builtin` Classic MCP, `--mode code`, `papz.toml`, subresources, `fetch()`, `WebSocket` | TOML v1.1 config load, external `<link rel="stylesheet">` & `<script src>`, 64B PNG `<img>` header probe (`400x100`), persistent `addEventListener` + `createElement`, async `fetch()`, real `WebSocket` echo, console/network/HAR 1.2, `browser_find`, `browser_verify_*`, WCAG & layout audits, Set-of-Mark `browser_annotate`, selectable vector PDF 1.7 |
| `tests/phase0_integration.rs` | Chromium launch, CDP multiplex, MCP stdio | Cold handshake, event routing, `SIGINT`/`SIGTERM` temp profile cleanup |
| `tests/phase1_slice1..5.rs` (`5` suites) | Core navigation, screenshots, ARIA snapshots, forms, dialogs, cookies | Ref/target resolution, `tokio::select!` click-vs-dialog race, RFC 6265 cookies |
| `tests/phase2a_integration.rs` & `phase2b_integration.rs` | Tabs, `emulateMedia`, uploads, drag, `localStorage`/`sessionStorage` | Multi-tab context isolation, media feature clearing, storage round-trips |
| `tests/phase3_integration.rs` & `phase4_integration.rs` | Route mocking, HAR 1.2 export, PDF export, assertions | LIFO route interception precedence, valid PDF/HAR generation |
| `tests/phase5_integration.rs` | Chrome/Perfetto tracing & optional `ffmpeg` screencast video | Trace long-task extraction, `.mp4`/`.webm` chapter & click overlays |
| `tests/phase6_attach_guardrails.rs`, `phase6a..6c_integration.rs` (`4` suites) | Direct `--cdp-url` attach, `--read-only`, `--allow-domains`, audits, Set-of-Mark | Out-of-domain redirect quarantine to `about:blank`, WCAG contrast, `browser_annotate` |
| `tests/phase7_relay_integration.rs` | `papz relay` + MV3 extension bridge | 8-char Crockford Base32 pairing, 5-attempt lockout, CSWSH `Origin` rejection, dual-enforced Read-Only lock |
| `tests/phase8_integration.rs` | Cross-origin iframes (OOPIF), open Shadow DOM, crash recovery | Frame-flattened ARIA snapshots, Shadow root hit-testing, renderer respawn |
| `tests/firefox_integration.rs` | Direct W3C WebDriver BiDi (Firefox, zero `geckodriver`) | BiDi WebSocket navigation, script eval, snapshots, input, screenshots |
| `tests/webkit_integration.rs` & `tests/servo_integration.rs` | Pure-Tokio W3C WebDriver HTTP/1.1 (`WebKitWebDriver`, `servoshell`) | Cross-engine `BrowserEngine` contract parity |
| `tests/script_integration.rs` & `tests/code_mode_integration.rs` | Embedded QuickJS-ng (`rquickjs 0.15`) & 2-tool `--mode code` | `1,523 B` Turn-1 schema cap, 15-step 1-call QA sweep, `32 MiB` heap cap, bytecode timeout, `8 KiB` spillback, `[UNTRUSTED_PAGE_EXCEPTION]` framing |
| `tests/security_integration.rs` | Adversarial filesystem, symlink, scheme, and regex attacks | Blocks `file://`/`chrome://`/`javascript:`, dangling 40-hop symlink escapes (`playwright#44825`), `/etc/passwd` reads, `.ssh`/`.env` access, and `0600` state permissions |

---

## 4. Full-Stack Process-Tree Measurements (`2026-12-29`)

Measured against a local loopback HTML5 + CSS Grid/Flexbox + JS document, summing `/proc/<pid>/smaps_rollup` (`Pss`), `/proc/<pid>/status` (`VmRSS`, `Threads`), and `/proc/<pid>/stat` (`utime + stime` CPU ms) across `papz` and every child browser process:

| Engine (`papz --browser <engine>`) | Extra Engine Disk | MCP `initialize` | Cold Nav + ARIA Snapshot | Screenshot (`1280x720`) | Procs / Threads | Tree `VmRSS` (Snap / Shot) | Tree `Pss` (Snap / Shot) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`builtin` (`papz v0.2.2`, 1 tab, Core i9-14900K `x86_64`)** | **`0 MiB`** | **`2.28 ms`** | **`3.23 ms`** | **`2.57 ms`** | **`1` / `3`** | **`10.75` / `17.36 MiB`** | **`8.77` / `15.29 MiB`** |
| **`builtin` (`papz v0.2.2`, 16 active tabs, Core i9-14900K `x86_64`)** | **`0 MiB`** | **`2.28 ms`** | **`78.08 ms` (`16` tabs)** | **`2.57 ms`** | **`1` / `18`** | **`22.86 MiB`** | **`20.87 MiB`** |
| **`builtin` (`papz v0.2.2`, 1 tab, Core i7-6700HQ `x86_64`)** | **`0 MiB`** | **`7.01 ms`** | **`7.40 ms`** | **`5.68 ms`** | **`1` / `3`** | **`10.62` / `17.03 MiB`** | **`8.25` / `14.51 MiB`** |
| **`builtin` (`papz v0.2.2`, 16 active tabs, Core i7-6700HQ `x86_64`)** | **`0 MiB`** | **`7.01 ms`** | **`129.91 ms` (`16` tabs)** | **`5.68 ms`** | **`1` / `18`** | **`22.91 MiB`** | **`20.55 MiB`** |
| **`builtin` (`papz v0.2.2`, 1 tab, Celeron J4105 `x86_64`)** | **`0 MiB`** | **`6.88 ms`** | **`13.48 ms`** | **`10.45 ms`** | **`1` / `3`** | **`10.82` / `17.34 MiB`** | **`8.45` / `14.73 MiB`** |
| **`builtin` (`papz v0.2.2`, 16 active tabs, Celeron J4105 `x86_64`)** | **`0 MiB`** | **`6.88 ms`** | **`217.27 ms` (`16` tabs)** | **`10.45 ms`** | **`1` / `18`** | **`21.32 MiB`** | **`18.94 MiB`** |
| **`builtin` (`papz v0.2.2`, 1 tab, Pi 5 Cortex-A76 `aarch64`)** | **`0 MiB`** | **`5.01 ms`** | **`8.19 ms`** | **`11.38 ms`** | **`1` / `3`** | **`12.61` / `27.66 MiB`** | **`10.93` / `25.80 MiB`** |
| **`builtin` (`papz v0.2.2`, 16 active tabs, Pi 5 Cortex-A76 `aarch64`)** | **`0 MiB`** | **`5.01 ms`** | **`136.42 ms` (`16` tabs)** | **`11.38 ms`** | **`1` / `18`** | **`46.49 MiB`** | **`44.81 MiB`** |
| **`chromium`** (`chrome-headless-shell 159.0.8154.6`, `aarch64`) | `283 MiB` | `4.43 ms` | `284.27 ms` | `44.59 ms` | `9` / `61` | `474.83` / `481.59 MiB` | `220.88` / `226.50 MiB` |
| **`servo`** (`Servo 0.9.0-d3c09dcb1`, `aarch64`) | `131 MiB` | `5.69 ms` | `3,128.38 ms` | `40.25 ms` | `2` / `58` | `354.04` / `359.91 MiB` | `347.63` / `353.49 MiB` |
| **`firefox`** (`Mozilla Firefox 162.0.2`, `aarch64`) | `308 MiB` | `5.51 ms` | `4,007.99 ms` | `71.32 ms` | `10` / `212` | `1,040.84` / `1,049.98 MiB` | `532.09` / `539.74 MiB` |
