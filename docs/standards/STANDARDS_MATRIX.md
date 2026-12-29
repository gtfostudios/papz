# `papz` Standards & Protocol Compliance Matrix

> **Version:** `papz v0.2.0` (verified across in-process `builtin` and external `chromium`, `firefox`, `webkit`, `servo` drivers)
> **Last Audited:** `2026-12-29`
> **Related Docs:** [README.md](../../README.md) | [Built-In Engine Spec](../architecture/BUILTIN_ENGINE.md) | [CONFIGURATION.md](../../CONFIGURATION.md) | [COMPATIBILITY.md](../../COMPATIBILITY.md) | [TESTING.md](../../TESTING.md) | [SECURITY.md](../../SECURITY.md)

This matrix tracks how `papz` implements AI agent protocols, W3C/WHATWG browser automation and web standards, and IETF network/security RFCs across both its external browser drivers (`chromium`, `firefox`, `webkit`, `servo`) and its in-process clean-room Rust browser (`builtin`).

**Status key:**
- **PASS**: Implemented and verified by automated unit, conformance, or live integration suites in [TESTING.md](../../TESTING.md).
- **PARTIAL**: Core headless agent subset implemented and verified, with documented scope boundaries.
- **PLANNED**: Scheduled for `v0.2.x` follow-up iterations in [TODO.md](../../TODO.md).
- **N/A**: Intentionally omitted by design (such as WebGL/WebGPU 3D rendering or DRM media inside `builtin`; delegate to `--browser chromium`).

---

## 1. Agent & Browser Automation Protocols

| Standard / Specification | Scope | External Drivers | `builtin` Engine (`v0.2.0`) | Notes & Verification Proof |
| :--- | :--- | :---: | :---: | :--- |
| **MCP `2024-11-05` / JSON-RPC 2.0** | Line-delimited stdio transport, `initialize`, `ping`, `tools/list`, `tools/call`, 16 MiB frame cap | **PASS** | **PASS** | 87 Classic tools + 2-tool `--mode code`. Proof: `mcp::tests::*`, `tests/builtin_integration.rs`, `tests/code_mode_integration.rs`. |
| **Chrome DevTools Protocol (CDP)** | Direct WebSocket flat-`sessionId` multiplexing, OOPIF auto-attach, DOM/Input/Network/Page/Runtime/Tracing | **PASS** | N/A (in-process Rust trait) | `builtin` implements `BrowserEngine` directly in Rust memory with zero CDP/JSON serialization. Proof (`chromium`): `tests/phase0..8_integration.rs`. |
| **W3C WebDriver BiDi** | Direct WebSocket BiDi (`session`, `browsingContext`, `script`, `network`, `input`, `storage`) without `geckodriver` | **PASS** | N/A | Proof (`firefox`): `tests/firefox_integration.rs`. |
| **W3C WebDriver HTTP/1.1** | Pure-Tokio W3C WebDriver wire client (`WebKitWebDriver`, `WPEWebDriver`, `safaridriver`, `servoshell`) | **PASS** | N/A | Proof (`webkit`, `servo`): `tests/webkit_integration.rs`, `tests/servo_integration.rs`. |
| **W3C HAR 1.2** | HTTP Archive export (`browser_network_export_har`) | **PASS** | **PASS** | Captures status codes, MIME types, protocol (`h2`/`http/1.1`/`cache`), and headers. Proof: `tests/builtin_integration.rs`, `tests/phase4_integration.rs`. |
| **TOML v1.1.0** | Configuration files (`papz.toml`, `papz-qa.toml`, multiline inline tables) | **PASS** | **PASS** | Parsed via `toml = "1"` (`spec-1.1.0`). Proof: `config::tests::*`, `tests/builtin_integration.rs`. |

---

## 2. Network, DNS, Caching & Compression Standards (`papz-wire`)

| Standard | Title / Scope | External Drivers | `builtin` Engine (`v0.2.0`) | Notes & Verification Proof |
| :--- | :--- | :---: | :---: | :--- |
| **RFC 9110 / 9112** | HTTP/1.1 Semantics, chunked transfer, redirects (5-hop cap), `Range` probes | Browser-native | **PASS** | Clean-room `#![forbid(unsafe_code)]` client. Proof: `papz_wire::tests::*`, `tests/builtin_integration.rs`. |
| **RFC 9113 / 7541** | HTTP/2 Framing & HPACK Header Compression over TLS 1.3 ALPN `h2` | Browser-native | **PASS** | Clean-room `#![forbid(unsafe_code)]` async H2 + HPACK Huffman/dynamic-table engine. Proof: `papz_wire::hpack::tests::*`, `papz_wire::h2::tests::*`. |
| **RFC 8446** | TLS 1.3 & TLS 1.2 (`rustls` `aws-lc-rs` + `webpki-roots`, zero OpenSSL C code) | Browser-native | **PASS** | Negotiates ALPN `["h2", "http/1.1"]` for HTTPS and `["http/1.1"]` for `wss://`. |
| **RFC 1035 / 3492 / 5891** | 16-Shard DNS Cache & Zero-Dep Punycode / IDNA2008 (`idna_to_ascii`) | Browser-native | **PASS** | Lock-striped 16-shard TTL DNS cache + pure-Rust IDNA2008 host normalization + connect-time SSRF validation. Proof: `papz_wire::tests::*`, `papz_net::tests::*`. |
| **RFC 6265** | HTTP State Management (`Cookie`, `Set-Cookie`, `SameSite`, `HttpOnly`, `Secure`, domain/path matching) | **PASS** | **PASS** | Proof: `papz_wire::tests::*`, `tests/builtin_integration.rs`, `tests/phase1_slice5.rs`. |
| **RFC 9111** | HTTP Caching (`Cache-Control: max-age`, `no-store`/`private`/`Authorization`/`Set-Cookie` bypass) | Browser-native | **PASS** | Bounded `16 MiB` default RAM cache (`512 KiB` max entry) + optional `FsstDiskCacheBackend`. |
| **RFC 9842 / 8878 / 7932 / 1952** | Shared-Dictionary `dcz` (Zstd) & `dcb` (Brotli), `zstd`, `br`, `gzip`, `deflate` | Browser-native | **PASS** | Backed by `sqwsh::http` streaming decoders with `16 MiB` body cap and `100x` bomb ratio cutoff. Proof: `papz_wire::tests::decodes_zstd_brotli_and_rfc9842_dcz_dcb_with_shared_dictionaries`. |
| **RFC 6455** | The WebSocket Protocol (`ws://` and `wss://`) | **PASS** (`papz relay` + browser) | **PASS** | Real async `tokio-tungstenite` page `WebSocket` over SSRF-validated `WireStream`. Proof: `papz_builtin::tests::*`, `tests/builtin_integration.rs`. |
| **RFC 8305 / 1928** | Happy Eyeballs v2 Staggered Racing & SOCKS5h Proxy Routing | Browser-native | **PLANNED** | Tracked in [TODO.md](../../TODO.md) for `v0.2.x`. |

---

## 3. HTML, DOM, URL & Scripting Standards (`papz-dom`, `papz-builtin`)

| Standard | Title / Scope | External Drivers | `builtin` Engine (`v0.2.0`) | Notes & Verification Proof |
| :--- | :--- | :---: | :---: | :--- |
| **WHATWG HTML (Core Tree Subset)** | SWAR fast-path scanner, rawtext/RCDATA, optional-tag auto-closing, implicit `<tbody>`, table foster-parenting, `<template>`, character references | Browser-native | **PARTIAL** | Contiguous 32B `NodeSlot` `u32` Arena + 16B German `ByteView`. Proof: `tests/html5_conformance.rs`. |
| **WHATWG URL** | Absolute & relative URL resolution (`http`, `https`, `ws`, `wss`, `data`, `about`, `#fragment`), dot-segments, `URLSearchParams` | **PASS** | **PASS** | Paired with scheme allowlisting (`security.rs`). Proof: `papz_wire::tests::*`, `tests/html5_conformance.rs`. |
| **WHATWG DOM** | Tree traversal, `createElement`, `appendChild`, `insertBefore`, `innerHTML`, `classList`, `dataset`, `style`, `querySelectorAll`, `MutationObserver`, bubbling `EventTarget` | Browser-native | **PARTIAL** | Lazy per-node QuickJS-ng reflection directly over `u32` Arena IDs (`0` untouched-node wrapper allocations). Proof: `tests/builtin_integration.rs`. |
| **ECMA-262 (ES2023)** | Persistent per-tab JavaScript runtime (`async`/`await`, Promises, microtasks, Proxies, TypedArrays, RegExp, JSON) | **PASS** | **PASS** | Embedded QuickJS-ng (`rquickjs 0.15`) on dedicated per-tab worker thread with `32 MiB` heap cap, `512 KiB` stack cap, and interrupt timeouts. |
| **WHATWG Fetch & Web Storage** | `fetch()`, `Headers`, `AbortController`, `localStorage`, `sessionStorage` | Browser-native | **PASS** | Backed by `papz-wire::WireClient` and pluggable `StorageBackend`. Proof: `tests/builtin_integration.rs`. |

---

## 4. CSS, Layout, Accessibility, Graphics & PDF Standards (`papz-style`, `papz-layout`, `papz-paint`)

| Standard | Title / Scope | External Drivers | `builtin` Engine (`v0.2.0`) | Notes & Verification Proof |
| :--- | :--- | :---: | :---: | :--- |
| **W3C Selectors Level 4 (Core Subset)** | Type, `#id`, `.class`, `[attr]` (`=`, `^=`, `$=`, `*=`, `~=`, `|=`), combinators (` `, `>`, `+`, `~`), `:not()`, `:nth-child()`, state pseudos | Browser-native | **PASS** | Accelerated via 128-bit stack `AncestorBloom` filter. Proof: `tests/html5_conformance.rs`. |
| **W3C CSS Cascade, Values & Media Queries** | Specificity `(id, class, tag)`, inheritance, `!important`, custom properties (`var(--x)`), `calc()`, `@media (min/max-width, prefers-color-scheme)` | Browser-native | **PARTIAL** | Scoped strictly to properties affecting visibility, ARIA, box geometry, typography metrics, and 2D paint. Proof: `papz_style::tests::*`, `tests/html5_conformance.rs`. |
| **W3C CSS Box, Flexbox & Grid Level 1** | `block`, `inline-block`, `flex`, `grid` (`repeat(N, 1fr)`/`px`/`auto`), `none`, `position` (`relative`/`absolute`/`fixed`), margins/borders/padding | Browser-native | **PASS** | `taffy 0.17` (`TraversePartialTree` over `u32` Arena) + PLDI 2025 *Spineless Traversal* dirty-root min-heap + 64B header image sizing + SFNT (`head`/`hhea`/`hmtx`/`cmap`) font metrics. Proof: `papz_layout::tests::*`, `tests/html5_conformance.rs`. |
| **W3C WAI-ARIA 1.2 & HTML-AAM** | Implicit HTML role mapping, `role`, `aria-label`/`hidden`/`checked`/`disabled`, §5.2.7 accessible name computation | **PASS** | **PASS** | Zero-JSON Rust pull snapshotter + BLAKE3 Merkle subtree hashes (`diff: true`). Proof: `papz_dom::tests::*`, `tests/builtin_integration.rs`. |
| **W3C WCAG 2.1 Level AA** | Relative luminance & contrast ratios (`4.5:1` normal, `3.0:1` large text), form labels, heading hierarchy, tap targets | **PASS** | **PASS** | Verified via `browser_audit_a11y` and `browser_audit_layout` on `builtin`. Proof: `tests/builtin_integration.rs`. |
| **ISO 32000-1 (PDF 1.7)** | `browser_pdf_save` (`print_to_pdf`) | **PASS** (Chromium/Firefox) | **PASS** | Clean-room `#![forbid(unsafe_code)]` vector boxes + selectable `BT`/`Tf`/`Td`/`Tj`/`ET` text streams. Proof: `tests/builtin_integration.rs`. |
| **WebGL / WebGPU / WebRTC Media / EME DRM / ServiceWorker** | 3D GPU rendering, hardware media codecs, encrypted video, background service workers | **PASS** (`chromium` / `firefox`) | **N/A** | Intentionally out of scope for `builtin` to preserve `~14 MiB` binary size and `8.1 MiB` Stage-1 `Pss`; escalate via `--browser chromium` or `papz relay`. |
