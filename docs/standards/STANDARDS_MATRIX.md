# `papz` Standards & Protocol Compliance Matrix

> **Version:** `papz v0.2.2` (verified across in-process `builtin` and external `chromium`, `firefox`, `webkit`, `servo` drivers)
> **Last Audited:** `2026-12-29`
> **Related Docs:** [README.md](../../README.md) | [Built-In Engine Spec](../architecture/BUILTIN_ENGINE.md) | [CONFIGURATION.md](../../CONFIGURATION.md) | [COMPATIBILITY.md](../../COMPATIBILITY.md) | [TESTING.md](../../TESTING.md) | [SECURITY.md](../../SECURITY.md)

This matrix tracks how `papz` implements AI agent protocols, W3C/WHATWG browser automation and web standards, IETF network RFCs, and kernel/LLM security controls across both its external browser drivers (`chromium`, `firefox`, `webkit`, `servo`) and its in-process clean-room Rust browser (`builtin`).

**Status key:**
- **PASS**: Implemented and verified by automated unit, conformance, or live integration suites in [TESTING.md](../../TESTING.md).
- **PARTIAL**: Core headless agent subset implemented and verified, with documented scope boundaries.
- **PLANNED**: Scheduled for `v0.2.x` follow-up iterations in [TODO.md](../../TODO.md).
- **N/A**: Intentionally omitted by design (such as WebGL/WebGPU 3D rendering or DRM media inside `builtin`; delegate to `--browser chromium`).

---

## 1. Agent & Browser Automation Protocols

| Standard / Specification | Scope | External Drivers | `builtin` Engine (`v0.2.2`) | Notes & Verification Proof |
| :--- | :--- | :---: | :---: | :--- |
| **MCP `2024-11-05` / JSON-RPC 2.0** | Line-delimited stdio transport, `initialize`, `ping`, `tools/list`, `tools/call`, 16 MiB frame cap | **PASS** | **PASS** | 87 Classic tools + 2-tool `--mode code`. Proof: `mcp::tests::*`, `tests/builtin_integration.rs`, `tests/code_mode_integration.rs`. |
| **Chrome DevTools Protocol (CDP)** | Direct WebSocket flat-`sessionId` multiplexing, OOPIF auto-attach, DOM/Input/Network/Page/Runtime/Tracing | **PASS** | N/A (in-process Rust trait) | `builtin` implements `BrowserEngine` directly in Rust memory with zero CDP/JSON serialization. Proof (`chromium`): `tests/phase0..8_integration.rs`. |
| **W3C WebDriver BiDi** | Direct WebSocket BiDi (`session`, `browsingContext`, `script`, `network`, `input`, `storage`) without `geckodriver` | **PASS** | N/A | Proof (`firefox`): `tests/firefox_integration.rs`. |
| **W3C WebDriver HTTP/1.1** | Pure-Tokio W3C WebDriver wire client (`WebKitWebDriver`, `WPEWebDriver`, `safaridriver`, `servoshell`) | **PASS** | N/A | Proof (`webkit`, `servo`): `tests/webkit_integration.rs`, `tests/servo_integration.rs`. |
| **W3C HAR 1.2** | HTTP Archive export (`browser_network_export_har`) | **PASS** | **PASS** | Captures status codes, MIME types, protocol (`h2`/`http/1.1`/`cache`), and headers. Proof: `tests/builtin_integration.rs`, `tests/phase4_integration.rs`. |
| **TOML v1.1.0** | Configuration files (`papz.toml`, `papz-qa.toml`, multiline inline tables) | **PASS** | **PASS** | Parsed via `toml = "1"` (`spec-1.1.0`). Proof: `config::tests::*`, `tests/builtin_integration.rs`. |

---

## 2. Network, DNS, MIME, Caching & Compression Standards (`papz-wire`, `papz-math`)

| Standard | Title / Scope | External Drivers | `builtin` Engine (`v0.2.2`) | Notes & Verification Proof |
| :--- | :--- | :---: | :---: | :--- |
| **RFC 9110 / 9112** | HTTP/1.1 Semantics, chunked transfer, redirects (5-hop cap), `Range` probes | Browser-native | **PASS** | Clean-room `#![forbid(unsafe_code)]` client. Proof: `papz_wire::tests::*`, `tests/builtin_integration.rs`. |
| **RFC 9113 / 7541** | HTTP/2 Framing & HPACK Header Compression over TLS 1.3 ALPN `h2` | Browser-native | **PASS** | Clean-room `#![forbid(unsafe_code)]` async H2 + per-origin `H2ClientSession` connection pool (`1, 3, 5, ...`) preserving HPACK dynamic tables across subresource bursts. Proof: `papz_wire::hpack::tests::*`, `papz_wire::h2::tests::*`. |
| **RFC 8446** | TLS 1.3 & TLS 1.2 (`rustls` `aws-lc-rs` + `webpki-roots`, zero OpenSSL C code) | Browser-native | **PASS** | Negotiates ALPN `["h2", "http/1.1"]` for HTTPS and `["http/1.1"]` for `wss://`. |
| **RFC 1035 / 3492 / 5891** | 16-Shard DNS Cache & Zero-Dep Punycode / IDNA2008 (`idna_to_ascii`) | Browser-native | **PASS** | Lock-striped 16-shard TTL DNS cache + pure-Rust IDNA2008 host normalization + pre-cache connect-time SSRF validation. Proof: `papz_wire::tests::*`, `papz_net::tests::*`. |
| **WHATWG MIME Sniffing** | 256-entry `MIME_FIRST_BYTE_LUT` magic-byte dispatch, `X-Content-Type-Options: nosniff`, HTML polyglot prefix check | Browser-native | **PASS** | Zero-branch first-byte jump table (`PNG`, `JPEG`, `GIF`, `WebP`, `AVIF`, `PDF`, `WASM`, `UTF-8`/`UTF-16` HTML/SVG/XML/JSON). Proof: `papz_wire::tests::mime_jump_table_sniffs_formats_honors_nosniff_and_flags_polyglots`. |
| **RFC 6265** | HTTP State Management (`Cookie`, `Set-Cookie`, `SameSite`, `HttpOnly`, `Secure`, domain/path matching) | **PASS** | **PASS** | Proof: `papz_wire::tests::*`, `tests/builtin_integration.rs`, `tests/phase1_slice5.rs`. |
| **RFC 9111** | HTTP Caching (`Cache-Control: max-age`, `no-store`/`private`/`Authorization`/`Set-Cookie` bypass) | Browser-native | **PASS** | Bounded `16 MiB` default RAM cache (`512 KiB` max entry) + optional `FsstDiskCacheBackend` with deferred `flush`. |
| **RFC 9842 / 8878 / 7932 / 1952** | Shared-Dictionary `dcz` (Zstd) & `dcb` (Brotli), `zstd`, `br`, `gzip`, `deflate` | Browser-native | **PASS** | Backed by `sqwsh::http` streaming decoders with `16 MiB` body cap and `100x` bomb ratio cutoff, plus in-tree `#![forbid(unsafe_code)]` `BinaryFuse8` (`~9 bits/key`) ad/tracker domain filtering and `LZ4` cold-tab parking. Proof: `papz_wire::tests::*`, `papz_math::tests::*`. |
| **RFC 6455** | The WebSocket Protocol (`ws://` and `wss://`) | **PASS** (`papz relay` + browser) | **PASS** | Real async `tokio-tungstenite` page `WebSocket` over SSRF-validated `WireStream`. Proof: `papz_builtin::tests::*`, `tests/builtin_integration.rs`. |
| **RFC 8305** | Happy Eyeballs v2 Staggered IPv6/IPv4 Racing (`250 ms` attempt delay) | Browser-native | **PASS** | Interleaves validated IPv6/IPv4 endpoints and races staggered TCP connects with instant fallback on refusal. Proof: `papz_wire::tests::happy_eyeballs_v2_interleaves_families_and_races_fallback_connect`. |
| **RFC 1928** | SOCKS5h Proxy Routing | Browser-native | **PLANNED** | Tracked in [TODO.md](../../TODO.md) for `v0.2.x`. |

---

## 3. HTML, DOM, URL & Scripting Standards (`papz-dom`, `papz-builtin`, `papz-simd`)

| Standard | Title / Scope | External Drivers | `builtin` Engine (`v0.2.2`) | Notes & Verification Proof |
| :--- | :--- | :---: | :---: | :--- |
| **WHATWG HTML (Core Tree & Forms Subset)** | Runtime `AVX2` / `SSSE3` / `NEON` + SWAR `<` scanner, rawtext/RCDATA, optional-tag auto-closing, implicit `<tbody>`, table foster-parenting, `<template>`, character references, `<form>` `GET`/`POST` serialization & `History.pushState`/`popstate` | Browser-native | **PARTIAL** | Contiguous 32B `NodeSlot` `u32` Arena + flat `AttrSpan` arena (`0` per-element `Vec` allocs) + 16B German `ByteView` + zero-alloc `TagAtom`. Proof: `tests/html5_conformance.rs`, `tests/builtin_integration.rs`. |
| **WHATWG Encoding (`utf-8`, `windows-1252`, `iso-8859-1`)** | BOM detection, HTTP `Content-Type` & `<meta charset>` prescan, zero-copy UTF-8 fast path, single-byte `windows-1252` fallback | Browser-native | **PARTIAL** | Covers UTF-8, UTF-16LE/BE BOM, and Latin-1 / Windows-1252 web encodings. Proof: `papz_dom::tests::decodes_windows_1252_iso_8859_1_charsets_and_serializes_forms`, `tests/builtin_integration.rs`. |
| **WHATWG URL** | Absolute & relative URL resolution (`http`, `https`, `ws`, `wss`, `data`, `about`, `#fragment`), dot-segments, `URL`, live `URLSearchParams` | **PASS** | **PASS** | Paired with scheme allowlisting (`security.rs`). Proof: `papz_wire::tests::*`, `tests/builtin_integration.rs`. |
| **WHATWG DOM** | Tree traversal, `createElement`, `appendChild`, `insertBefore`, `innerHTML`, `classList`, `dataset`, `style`, `querySelectorAll`, `MutationObserver`, bubbling `EventTarget` | Browser-native | **PARTIAL** | Single shared `DomNode` prototype (enabling QuickJS-ng polymorphic inline caching) over primitive `Option<u32>`/`u32` FFI (`5.38 ms` for 6,000 DOM/Storage ops on Core i9 at `11.55 MiB Pss`). Proof: `papz_builtin::tests::*`, `tests/builtin_integration.rs`. |
| **ECMA-262 (ES2023)** | Persistent per-tab non-JIT (`W^X`) JavaScript runtime (`async`/`await`, Promises, microtasks, Proxies, TypedArrays, RegExp, JSON) | **PASS** | **PASS** | Embedded QuickJS-ng (`rquickjs 0.15`) on dedicated per-tab worker thread with `32 MiB` heap cap, `512 KiB` stack cap, interrupt timeouts, and `LZ4` cold-tab parking (`park_idle_tab_secs = 30`). |
| **WHATWG Fetch, FormData & Web Storage** | `fetch()`, `Headers`, `FormData`, `AbortController`, `localStorage` (`FsstDiskCacheBackend`), per-tab `sessionStorage` | Browser-native | **PASS** | Origin-scoped JS `Map` mirrors (`0` FFI calls on `getItem`) synced to `StorageBackend` with deferred disk flush. Proof: `tests/builtin_integration.rs`. |

---

## 4. CSS, Layout, Accessibility, Graphics & PDF Standards (`papz-style`, `papz-layout`, `papz-paint`)

| Standard | Title / Scope | External Drivers | `builtin` Engine (`v0.2.2`) | Notes & Verification Proof |
| :--- | :--- | :---: | :---: | :--- |
| **W3C Selectors Level 4 (Core Subset)** | Type, `#id`, `.class`, `[attr]` (`=`, `^=`, `$=`, `*=`, `~=`, `|=`), combinators (` `, `>`, `+`, `~`), `:not()`, `:nth-child()`, state pseudos | Browser-native | **PASS** | Accelerated via 128-bit stack `AncestorBloom` filter. Proof: `tests/html5_conformance.rs`. |
| **W3C CSS Cascade, Values & Media Queries** | Zero-alloc `CssPropAtom`, specificity `(id, class, tag)`, inheritance, `!important`, custom properties (`var(--x)`), `calc()`, `@media (min/max-width, prefers-color-scheme)` | Browser-native | **PARTIAL** | Scoped strictly to properties affecting visibility, prompt-injection detection, ARIA, box geometry, typography metrics, and 2D paint. Proof: `papz_style::tests::*`, `tests/html5_conformance.rs`. |
| **W3C CSS Box, Flexbox & Grid Level 1** | `block`, `inline-block`, `flex`, `grid` (`repeat(N, 1fr)`/`px`/`auto`), `none`, `position` (`relative`/`absolute`/`fixed`), margins/borders/padding | Browser-native | **PASS** | `taffy 0.17` (`TraversePartialTree` over `u32` Arena) + PLDI 2025 *Spineless Traversal* dirty-root min-heap + 64B header image sizing + SFNT (`head`/`hhea`/`hmtx`/`cmap`) font metrics. Proof: `papz_layout::tests::*`, `tests/html5_conformance.rs`. |
| **W3C WAI-ARIA 1.2 & HTML-AAM** | Implicit HTML role mapping, `role`, `aria-label`/`hidden`/`checked`/`disabled`, §5.2.7 accessible name computation | **PASS** | **PASS** | Zero-JSON Rust pull snapshotter + BLAKE3 Merkle subtree hashes (`diff: true`) + OWASP LLM01 hidden-node stripping. Proof: `papz_dom::tests::*`, `tests/builtin_integration.rs`. |
| **W3C WCAG 2.1 Level AA** | Relative luminance & contrast ratios (`4.5:1` normal, `3.0:1` large text), form labels, heading hierarchy, tap targets | **PASS** | **PASS** | Verified via `browser_audit_a11y` and `browser_audit_layout` on `builtin`. Proof: `tests/builtin_integration.rs`. |
| **TrueType SFNT `glyf`, RFC 1951 Fast PNG & SIMD `8x8` SSIM** | Clean-room TrueType (`head`/`maxp`/`hhea`/`hmtx`/`cmap`/`loca`/`glyf`) signed-area analytic scanline rasterizer + `128 KiB` `GlyphMaskAtlas`, multi-core 64-row band paint, Fixed-Huffman + LZ77 PNG encoder, SIMD `8x8` SSIM diff heatmaps | **PASS** | **PASS** | Captures `1280x720` PNG screenshots in `2.57 ms` (`x86_64` i9) / `11.38 ms` (`aarch64` Pi 5) and powers `papz visual-regression`. Proof: `papz_paint::tests::*`, `papz_simd::tests::*`, `tests/builtin_integration.rs`. |
| **ISO 32000-1 (PDF 1.7)** | `browser_pdf_save` (`print_to_pdf`) | **PASS** (Chromium/Firefox) | **PASS** | Clean-room `#![forbid(unsafe_code)]` vector boxes + selectable `BT`/`Tf`/`Td`/`Tj`/`ET` text streams. Proof: `tests/builtin_integration.rs`. |
| **WebGL / WebGPU / WebRTC Media / EME DRM / ServiceWorker** | 3D GPU rendering, hardware media codecs, encrypted video, background service workers | **PASS** (`chromium` / `firefox`) | **N/A** | Intentionally out of scope for `builtin` to preserve `11.3 to 13.7 MiB` binary size and `8.3 to 10.9 MiB` Stage-1 `Pss`; escalate via `--browser chromium` or `papz relay`. |

---

## 5. Kernel Sandbox, SSRF & LLM Security Controls (`sandbox.rs`, `security.rs`, `papz-dom`)

| Control / Specification | Scope | External Drivers | `builtin` Engine (`v0.2.2`) | Notes & Verification Proof |
| :--- | :--- | :---: | :---: | :--- |
| **Linux `Landlock` LSM (ABI v1 to v5) & `W^X` `seccomp-bpf`** | Unprivileged `PR_SET_NO_NEW_PRIVS`, read-only `/usr`+fonts, confined `output_dir`/temp, optional `LANDLOCK_ACCESS_NET_CONNECT_TCP` (`allow_tcp_ports`), `PROT_EXEC`/`execve`/`ptrace`/`bpf`/`userfaultfd` denial | Browser-native sandbox | **PASS** | Automatic (`[security] sandbox = "auto"`, `--no-sandbox` escape hatch); degrades cleanly on older kernels/macOS/Windows. Proof: `sandbox::tests::linux_sandbox_enforces_wx_seccomp_and_landlock_in_isolated_child_process`. |
| **OWASP LLM01 Indirect Prompt-Injection Filter** | Strips `opacity: 0`, `font-size: 0`, zero-area `clip`/`clip-path`, off-screen `<= -900px` traps, and `< 1.15:1` camouflaged contrast text from `browser_snapshot` | N/A | **PASS** | Enabled by default (`filter_hidden_prompt_injection = true`, `--include-hidden` / `includeHidden` override); appends `[security: N hidden nodes omitted]`. Proof: `papz_dom::tests::owasp_llm01_shield_strips_opacity_zero_font_zero_clips_offscreen_and_white_on_white`. |
| **Connect-Time DNS-Rebinding SSRF & 40-Hop Symlink Jail** | Canonicalizes IPv4-mapped IPv6 (`::ffff:...`), blocks loopback/RFC-1918/link-local/metadata IPs before connect, and resolves dangling symlinks (`playwright#44825`) | **PASS** (path/scheme jail) | **PASS** | Proof: `papz_net::tests::*`, `security::tests::*`, `tests/security_integration.rs`. |
