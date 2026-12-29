# `papz` Built-In Zero-Copy Rust Browser Engine Specification

> **Target Milestone:** `papz v0.2.2` (`BrowserKind::Builtin`, `--browser builtin`)
> **License:** `MIT OR Apache-2.0`
> **Safety Posture:** `#![forbid(unsafe_code)]` across all 9 network, HTML, DOM, CSS, layout, paint, PDF, and foundation crates (runtime CPU SIMD intrinsics isolated inside the zero-dep `papz-simd` leaf crate; C99 FFI isolated inside QuickJS-ng `rquickjs` under a Linux `Landlock` + `W^X` `seccomp-bpf` self-sandbox).
> **Related Docs:** [README.md](../../README.md) | [CONFIGURATION.md](../../CONFIGURATION.md) | [Standards Matrix](../standards/STANDARDS_MATRIX.md) | [BENCHMARKS.md](../../BENCHMARKS.md) | [TESTING.md](../../TESTING.md) | [SECURITY.md](../../SECURITY.md)

---

## 1. Design Goal and Scope Discipline

External browser engines exist to render 30 years of legacy consumer web standards, 3D WebGL/WebGPU canvases, DRM video pipelines, and multi-process OS window compositors. Our live Phase-0 measurements on 4-core ARM64 Linux (`TESTING.md` and `BENCHMARKS.md`) show what that costs even for a single 380-byte HTML page:

- **`chrome-headless-shell 159`:** `283 MiB` on disk, `9` processes, `61` threads, `220.9 MiB Pss` (`474.8 MiB VmRSS`), `284.3 ms` cold navigation + ARIA snapshot.
- **`Servo 0.9.0`:** `131 MiB` on disk, `2` processes, `58` threads, `347.6 MiB Pss` (`354.0 MiB VmRSS`), `3,128.4 ms` cold navigation + ARIA snapshot.
- **`Firefox 162.0.2`:** `308 MiB` on disk, `10` processes, `212` threads, `532.1 MiB Pss` (`1,040.8 MiB VmRSS`), `4,008.0 ms` cold navigation + ARIA snapshot.

`papz`'s built-in engine (`BrowserKind::Builtin`) solves a much narrower, sharper problem: **execute only the web platform stages that `papz`'s 87 MCP tools, 2-tool `--mode code`, and 7 terminal QA commands actually observe**, inside the `papz` binary itself, with **zero IPC, zero base64 screenshot/snapshot encoding, zero duplicate JS runtime, and zero external 300 MiB browser download**.

When a page genuinely requires WebGL, WebRTC media streams, Widevine DRM, or an authenticated human Chrome window, `papz` routes that session to `--browser chromium|firefox|webkit|servo` or `papz relay` behind the exact same `BrowserEngine` trait.

---

## 2. Cargo Workspace Architecture

`papz v0.2.x` uses an 11-crate flat Cargo workspace sharing one warm `target/` directory, `lto = "thin"` (daily) / `lto = "fat"` (`release-dist`), `panic = "abort"`, and the system allocator (avoiding per-thread arena commit overhead across 16+ tab worker threads):

```text
papz/
├── Cargo.toml                  # Workspace root (MIT OR Apache-2.0, panic = "abort")
├── crates/
│   ├── papz-simd/              # Zero-dep runtime AVX2, SSSE3/SSE2, NEON + DotProd & SWAR kernels
│   ├── papz-math/              # #![forbid(unsafe_code)] BinaryFuse8, LZ4 block codec, AncestorBloom, globs
│   ├── papz-net/               # #![forbid(unsafe_code)] CIDR, IPv4-mapped IPv6, connect-time SSRF, GCRA
│   ├── papz-sec/               # #![forbid(unsafe_code)] ct_eq, BLAKE3 + Merkle trees, path jail, atomic_write
│   ├── papz-wire/              # #![forbid(unsafe_code)] HTTP/1.1 + RFC 9113 H2 + HPACK, 256-entry MIME LUT
│   ├── papz-dom/               # #![forbid(unsafe_code)] SIMD HTML5 scan, u32 Arena, 16B ByteView, OWASP LLM01 filter
│   ├── papz-style/             # #![forbid(unsafe_code)] Zero-alloc CssPropAtom, cascade, stack ancestor Bloom
│   ├── papz-layout/            # #![forbid(unsafe_code)] Taffy (no taffy_tree) + Spineless dirty heap + SFNT metrics
│   ├── papz-paint/             # #![forbid(unsafe_code)] 128 KiB glyph atlas, parallel bands, Fixed-Huffman+LZ77 PNG
│   ├── papz-builtin/           # Shared DomNode prototype, primitive u32 FFI, LZ4 cold-tab parking, BrowserEngine
│   └── papz/                   # MCP server, Landlock + W^X seccomp-bpf sandbox, Code Mode, CDP/BiDi/WebDriver, QA CLI
```

### Clean Public Dependency & Storage Boundary

- **Dependency-minimal in-tree kernels:** `papz` links `sqwsh` (`http-codecs`, `fsst`) for HTTP `zstd`/`br`/`gzip`/RFC 9842 `dcz`/`dcb` streams and implements `#![forbid(unsafe_code)]` `BinaryFuse8`, `LZ4` cold-tab block compression, a `256`-entry MIME jump-table sniffer, 64-byte image header dimension probes, and single-block Fixed-Huffman + sliding-window LZ77 PNG encoding directly in-tree without extra external crate dependencies.
- **Pluggable `StorageBackend` trait:** `papz-wire` defines `pub trait StorageBackend: Send + Sync` (including deferred `flush`) for persistent cookies, `localStorage`, and HTTP disk cache entries. Default public builds use `FsstDiskCacheBackend` (`sqwsh` `FSST+` + atomic file swaps); downstream embedders can inject custom embedded database backends out-of-tree without adding private dependencies to `Cargo.toml`.

---

## 3. Four Internal `papz` Seam Upgrades (Pre-Engine Refactor)

Before wiring `papz-builtin`, four existing `v0.1.1` internal bypasses in `crates/papz` are unified onto `pub trait BrowserEngine`:

1. **Direct Rust ARIA Snapshot Hook (`BrowserEngine::snapshot_tree`):** Replaces in-page `SNAPSHOT_EXTRACTOR_JS` string evaluation + JSON round-trip with a direct Rust arena read on `Builtin`, paired with BLAKE3 Merkle subtree hashing (`papz-sec`) for `O(changed_subtrees)` `diff: true`.
2. **Eliminate 33 Direct `cdp.*` Tool Calls:** Moves the remaining direct `as_cdp()` calls across `mouse.rs`, `snapshot.rs`, `video.rs`, `tracing.rs`, `keyboard.rs`, `storage.rs`, `recorder.rs`, and `files.rs` behind engine-neutral `BrowserEngine` methods and a unified `BrowserEvent` channel in `context.rs`.
3. **Engine-Neutral `qa.rs` Runner:** Replaces hardcoded `CdpClient` calls in `src/qa.rs` with `Arc<dyn BrowserEngine>` so `papz shot`, `papz a11y`, `papz visual-regression`, and `papz responsive-audit` run across `16` parallel `Builtin` worker tabs in `< 50 MiB` total RAM.
4. **TOML v1.1 Configuration (`src/config.rs`):** Replaces `serde_json` config files with validated TOML v1.1 (`papz.toml`, see `CONFIGURATION.md`).

---

## 4. Three-Stage Demand-Driven Execution Pipeline

`papz-builtin` never runs layout or pixel painting unless a tool call actually observes geometry or pixels:

```text
  Network Bytes (HTTP/1.1, H2, dcz/dcb, zstd/br/gzip)
         |
         v
  [ STAGE 1: ALWAYS ON (< 2 ms, 3 to 6 MiB/tab) ]
    - 10.7 ns MIME sniff + static html-text fast bypass (when JS not needed)
    - NEON / runtime-AVX2 / SWAR HTML5 fast-path scanner + WHATWG tree-builder bailout
    - Contiguous u32 Arena DOM + (u32 idx, u32 gen) handles + SoA sparse side tables
    - 16-byte German Strings (ByteView: <=12B inline; >12B 4B prefix + arena slice)
    - QuickJS-ng (<0.2 ms JS_READ_OBJ_ROM_DATA boot) + lazy TapeBuf fetch() proxies
    - Pull-only ARIA snapshot distiller + BLAKE3 Merkle subtree diffing
         |
         |  (Materialized ONLY on click bbox, hover, audit_layout, getComputedStyle)
         v
  [ STAGE 2: DEMAND-DRIVEN BOX LAYOUT (< 3 ms, 0 RGBA pixel buffers) ]
    - Scoped CSS tokenizer + cascade + stack ancestor tag/ID/class Bloom filter
    - piccy 64-byte image header width x height probes (zero full image decode)
    - Clean-room SFNT (cmap/hmtx/hhea/OS/2) font advance metrics + fallback table
    - Taffy Block/Flexbox/Grid over u32 Arena + Spineless depth-ordered dirty min-heap
         |
         |  (Materialized ONLY on screenshot, annotate, visual-regression, contrast, pdf)
         v
  [ STAGE 3: DEMAND-DRIVEN RASTER & VECTOR PDF (< 13 ms) ]
    - 64x64 RGBA TileFramebuffer with dirty-tile bitset + SimdRowHasher row dedup
    - Clean-room TrueType glyf 4x supersampled scanline outlines (5x7 zero-font fallback)
    - Lossless PNG encode/decode + 8x8 SSIM thermal diff heatmaps + HTML diff report
    - Clean-room PDF 1.7 vector box + BT/Tf/Tm/Tj/ET selectable text stream emitter
```

---

## 5. Key Data Structures and Research Grounding

### 5.1 Two-Tier Vectorized HTML5 Parser (`papz-dom`)
- **Tier 1 (SIMD/SWAR Fast-Path Scanner):** Classifies `<`, `&`, `"`, `\r`, and `\0` across 16 bytes/cycle on baseline ARM64 NEON, 32 bytes/cycle on runtime-detected `x86_64` AVX2 (`is_x86_feature_detected!("avx2")`), and 8 bytes/cycle in `#![forbid(unsafe_code)]` `u64` SWAR fallback (never compiled with global `-C target-cpu=native`, preventing `SIGILL` on non-AVX CPUs). Handles the ~85% well-formed markup path (inspired by Chrome 113's `HTMLFastPathParser` and Lemire's March 2025 ARM HTML scanner, `arXiv:2503.01662`) without intermediate token heap allocations.
- **Tier 2 (WHATWG Insertion-Mode Bailout):** On unclosed formatting elements, adoption-agency triggers, foster parenting, or table quirks, resumes cleanly at the exact byte offset in a full WHATWG tree-construction state machine verified against `html5lib-tests` `.dat` suites.

### 5.2 `u32` Arena DOM, SoA Side Tables, and 16-Byte `ByteView`
- **Hot `NodeSlot` (`32` bytes, 2 nodes per 64-byte cache line):**
  - `kind_and_flags: u32` (node type, dirty flags, namespace bit, rare-data bit)
  - `tag_or_atom: u32` (`u16` compile-time HTML/SVG/ARIA `Atom` + `u16` flags)
  - `parent: u32`, `first_child: u32`, `last_child: u32`, `prev_sibling: u32`, `next_sibling: u32` (`u32::MAX` sentinel)
  - `attr_or_text_span: u32` (index into flat attribute tape or `ByteView` text table)
- **ABA-safe agent refs:** Element references exposed to MCP callers pack `(index: u32, generation: u32)` into a `u64` token so stale refs after SPA re-renders fail cleanly with a targeted re-snapshot hint.
- **Struct-of-Arrays (SoA) rare data (Nova `trynova` pattern):** Inline `style`, `dataset`, custom ARIA overrides, event listener vectors, and computed layout boxes live in sparse secondary tables indexed by `NodeId(u32)` so 90%+ of static nodes pay zero memory for unused fields.
- **16-byte German Strings (`ByteView`, Umbra / Arrow `StringViewArray`):** Strings `<= 12` bytes live inline; longer strings store a 4-byte inline prefix plus `(slab_id: u32, offset: u32)` slicing directly into immutable network buffers or append-only arena slabs.

### 5.3 Zero-Bloat Layout (`taffy` `TraversePartialTree` + *Spineless Traversal*)
- Links `taffy` with `default-features = false, features = ["std", "block_layout", "flexbox", "flexbox_balance", "grid", "content_size", "calc"]` (pulling only `smallvec`, `#![deny(unsafe_code)]`, omitting `taffy_tree` / `slotmap`).
- Implements `taffy::TraversePartialTree` directly over `papz-dom`'s `u32` Arena and schedules incremental relayouts after JS mutations via a **PLDI 2025 *Spineless Traversal*** min-heap ordered by node depth (`1.80x` mean dirty-invalidation speedup without walking clean ancestors).
- Explicitly **forbids** linking Servo `stylo`, `icu_*` `compiled_data`, `parley`/`harfrust`, or `wgpu`/`vello`, keeping the entire `papz` binary within `~9 to 11 MiB` stripped.

### 5.4 QuickJS-ng Zero-Copy ROM Bytecode and Exotic Proxies (`papz-builtin`)
- **Shared runtime binary:** Reuses the `rquickjs` QuickJS-ng C99 library already linked by `papz` for `--mode code`, allowing `panic = "abort"` across the entire binary.
- **Sub-0.2ms tab boot (`JS_READ_OBJ_ROM_DATA`):** Web API glue (`EventTarget`, `CustomEvent`, `Headers`, `URLSearchParams`, `AbortController`, `MutationObserver` dispatch) is compiled to stripped QuickJS bytecode at `cargo build` time and executed directly from `.rodata` ROM without source parsing or buffer copying.
- **Lazy `JSClassExoticMethods` proxies:**
  - `NodeProxy`: reflects DOM properties (`children`, `getAttribute`, `textContent`, `classList`) directly off `NodeId(u32)` on JS property access instead of pre-allocating JS wrapper objects for 50,000 untouched DOM nodes.
  - `JsonTapeProxy`: wraps `fetch().then(r => r.json())` responses backed by `jarrah-json::TapeBuf`, materializing only the fields the SPA script actually reads.
- **Real WebSockets & Isolation:** `new WebSocket(...)` bridges onto real async `tokio-tungstenite` streams (enforcing `--allow-domains` and connect-time SSRF rules). Every tab runs on a dedicated worker thread with hard `js_heap_cap_mib`, `js_stack_cap_kib`, and `js_timeout_ms` interrupts; closing a tab drops its `Runtime` and `Arena` in one contiguous release with zero glibc `malloc` staircase fragmentation.

---

## 6. Target vs. Measured Performance Envelope (`v0.2.2`)

| Metric | `papz + Chromium 159` (Measured ARM64) | `papz + Builtin` Measured (`v0.2.2`, `aarch64` Pi 5) | `papz + Builtin` Measured (`v0.2.2`, `x86_64` i9-14900K) |
| :--- | ---: | ---: | ---: |
| **Total Install Size (Driver + Engine)** | `289.8 MiB` | **`11.26 MiB` single binary (`0` extra deps)** | **`13.71 MiB` single binary (`0` extra deps)** |
| **OS Processes / Threads (1 Active Tab)** | `9` procs / `61` threads | **`1` proc / `3` threads** | **`1` proc / `3` threads** |
| **Stage-1 Physical RAM (`Pss`, Nav + ARIA Snapshot)** | `220.9 MiB` (`474.8 MiB VmRSS`) | **`10.93 MiB Pss` (`12.61 MiB VmRSS`)** | **`8.77 MiB Pss` (`10.75 MiB VmRSS`)** |
| **6,000-Op JS DOM + `localStorage` Loop** | n/a | **`16.32 ms` (`13.38 MiB Pss`)** | **`5.38 ms` (`11.55 MiB Pss`)** |
| **Stage-3 `1280x720` PNG Screenshot** | `44.59 ms` (`226.5 MiB Pss`) | **`11.38 ms` (`25.80 MiB Pss`)** | **`2.57 ms` (`15.29 MiB Pss`)** |
| **16-Tab Parallel Active Session Total RAM** | `> 1,400 MiB` | **`44.81 MiB Pss` (`136.42 ms` total)** | **`20.87 MiB Pss` (`78.08 ms` total)** |
