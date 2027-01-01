# `papz` Configuration Reference (`CONFIGURATION.md`)

> **Applies to:** `papz v0.2.2` TOML v1.1 + Built-In Engine architecture
> **Related Docs:** [README.md](README.md) | [Built-In Engine Spec](docs/architecture/BUILTIN_ENGINE.md) | [Standards Matrix](docs/standards/STANDARDS_MATRIX.md) | [COMPATIBILITY.md](COMPATIBILITY.md) | [INSTALL.md](INSTALL.md) | [SECURITY.md](SECURITY.md) | [TESTING.md](TESTING.md) | [BENCHMARKS.md](BENCHMARKS.md)

`papz` uses **TOML v1.1** ([config/papz.example.toml](config/papz.example.toml)) for all human-edited configuration files, while keeping strict RFC 8259 JSON strictly for MCP JSON-RPC frames and external protocol payloads.

> **Configuration Format:** All configuration files (`--config`, `./papz.toml`, `~/.config/papz/config.toml`, `/etc/papz/config.toml`) use validated **TOML v1.1** (`toml = "1"`). Copy [config/papz.example.toml](config/papz.example.toml) as a starting template.

---

## 1. Four-Tier Precedence Order

Settings resolve from highest to lowest priority:

1. **CLI flags** (`--browser`, `--mode`, `--caps`, `--read-only`, `--allow-domains`, `--no-sandbox`, `--include-hidden`, `--output-dir`, `--config`)
2. **Environment variables** (`PAPZ_*`, plus `PLAYWRIGHT_MCP_*` compatibility aliases)
3. **TOML v1.1 configuration file**, searched in order:
   - Explicit `--config /path/to/papz.toml`
   - `./papz.toml` in the active working directory
   - `$XDG_CONFIG_HOME/papz/config.toml` (or `~/.config/papz/config.toml` on Linux/macOS, `%APPDATA%\papz\config.toml` on Windows)
   - `/etc/papz/config.toml`
4. **Compiled-in defaults** (`papz` runs with zero config file by default)

Every numeric key carries an explicit unit suffix (`_ms`, `_secs`, `_bytes`, `_kib`, `_mib`) and validates immediately at startup before opening sockets or launching workers.

---

## 2. Top-Level Keys

| Key | Type | Default | Notes & Limits |
| :--- | :--- | :--- | :--- |
| **`mode`** | `"classic" \| "code"` | `"classic"` | `"classic"` exposes enabled capability groups (up to 87 MCP tools). `"code"` exposes only `browser_api_search` and `browser_run_code` (1.5 KB Turn-1 schema). Overridden by `--mode` or `PAPZ_MODE`. |
| **`capabilities`** | `array<string>` | `["core"]` | Optional groups layered onto `core`: `"storage"`, `"pdf"`, `"network"`, `"vision"`, `"testing"`, `"devtools"`, `"script"`, `"config"`. Overridden by `--caps`. |
| **`output_dir`** | `string` | `"/tmp/papz"` | Confined root directory for screenshots, PDFs, traces, HAR exports, and Code Mode JSON spillback files. |
| **`save_trace`** | `bool` | `false` | Automatically writes session trace artifacts into `output_dir`. |
| **`storage_state`** | `string` (optional) | Unset | Path to an initial cookie and `localStorage` snapshot loaded at session startup (validated through symlink-safe sandbox checks). |

---

## 3. `[browser]` Section

| Key | Type | Default | Notes & Limits |
| :--- | :--- | :--- | :--- |
| **`engine`** | `string` | `"builtin"` | Target engine: `"builtin"` (default; in-process zero-copy Rust browser), `"chromium"` (aliases `"chrome"`, `"edge"`, `"brave"`), `"firefox"` (`"gecko"`), `"webkit"` (`"safari"`, `"wpe"`), or `"servo"`. Explicit CLI flags (`--chromium`, `--firefox`, `--webkit`, `--servo`, `--cdp-url`, `--bidi-url`, `--relay`) select their corresponding engine unless `--browser` is set. |
| **`headless`** | `bool` | `true` | Runs external browsers without a visible OS window (`builtin` is always headless). |
| **`executable_path`** | `string` (optional) | Auto-discovered | Explicit binary path when using an external engine (`chromium`, `firefox`, `webkit`, `servo`). |
| **`cdp_url`** | `string` (optional) | Unset | Attach to a running Chromium CDP endpoint (`http://127.0.0.1:9222` or `ws://...`). |
| **`bidi_url`** | `string` (optional) | Unset | Attach to a running Firefox WebDriver BiDi endpoint (`ws://127.0.0.1:<port>`). |
| **`relay_url`** | `string` (optional) | Unset | Connect to an authenticated local `papz relay` (`ws://127.0.0.1:19222`). |
| **`viewport`** | `inline table` | `{ width = 1280, height = 900, device_scale_factor = 1.0 }` | Initial CSS pixel viewport (`64..=16384` width/height, `0.25..=4.0` scale factor). |
| **`user_agent`** | `string` (optional) | Engine default | Custom `User-Agent` header override. |
| **`navigation_timeout_ms`** | `u64` | `30_000` | Maximum wall time (`100..=300_000` ms) for page navigation and network settle. |
| **`action_timeout_ms`** | `u64` | `10_000` | Maximum wall time (`50..=120_000` ms) for click, fill, wait, and snapshot calls. |

---

## 4. `[builtin]` Section (In-Process Rust Browser Engine, `v0.2.2`)

Controls per-tab memory ceilings, wire protocols, and lazy stage budgets for `engine = "builtin"`:

| Key | Type | Default | Notes & Hard Limits |
| :--- | :--- | :--- | :--- |
| **`arena_cap_mib`** | `usize` | `64` | Hard ceiling (`4..=512` MiB) on each tab's contiguous `u32` DOM, German-String (`ByteView`), and style arena. Exceeding this aborts page growth cleanly without crashing the MCP server. |
| **`max_dom_nodes`** | `u32` | `500_000` | Maximum live + recycled slots per document (`1_024..=4_000_000`). |
| **`max_dom_depth`** | `u16` | `256` | Maximum element nesting depth (prevents recursive tree-builder stack and mXSS bombs). |
| **`js_heap_cap_mib`** | `usize` | `32` | QuickJS-ng per-tab heap ceiling (`2..=256` MiB via `set_memory_limit`). |
| **`js_stack_cap_kib`** | `usize` | `512` | QuickJS-ng per-tab call stack ceiling (`128..=4096` KiB via `set_max_stack_size`). |
| **`js_timeout_ms`** | `u64` | `15_000` | Wall-clock interrupt timeout (`50..=60_000` ms) per script evaluation turn. |
| **`http_cache_ram_mib`** | `usize` | `16` | Bounded RFC 9111 `Vary`-partitioned in-memory HTTP response cache (`0` disables). |
| **`http_max_response_bytes`** | `usize` | `16_777_216` | Maximum decompressed single HTTP body size (`16 MiB` default, `100x` max decompression expansion ratio). |
| **`enable_http2`** | `bool` | `true` | Enables clean-room RFC 9113 HTTP/2 + RFC 7541 HPACK multiplexing over TLS 1.3 ALPN `h2`. |
| **`enable_shared_dictionaries`** | `bool` | `true` | Enables RFC 9842 `dcz` (Zstd) and `dcb` (Brotli) shared-dictionary `Content-Encoding` alongside `zstd`, `br`, `gzip`, and `deflate`. |
| **`block_ads_and_trackers`** | `bool` | `true` | Sub-10ns `BinaryFuse8` / reversed-label domain filter dropping third-party ad, telemetry, and cryptomining subresources before DNS resolution. |
| **`park_idle_tab_secs`** | `u64` | `30` | Compresses inactive tab HTML/text buffers in RAM with in-tree `LZ4` block compression after `N` seconds idle and transparently rehydrates on tab access (`0` disables). |
| **`storage_snapshot_path`** | `string` (optional) | Unset (in-memory) | Optional file path for persistent atomic Zstd + `FSST+` `localStorage` snapshots (`FsstDiskCacheBackend`). Per-tab `sessionStorage` always stays ephemeral in RAM. |

---

## 5. `[security]` Section

| Key | Type | Default | Notes & Limits |
| :--- | :--- | :--- | :--- |
| **`read_only`** | `bool` | `false` | Fail-closed lock blocking clicks, typing, form fills, cookie/storage writes, route mutation, and page JS `evaluate`. |
| **`read_only_allow_eval`** | `bool` | `false` | Explicit opt-in permitting `browser_evaluate` while `read_only = true`. |
| **`allow_domains`** | `array<string>` | `[]` (all allowed) | Domain allowlist (`["example.com", "*.example.com", "localhost"]`). Out-of-scope navigations and redirects fail closed immediately. |
| **`allow_file_urls`** | `bool` | `false` | Permits `file://` navigations (disabled by default to prevent local file exfiltration). |
| **`allow_unrestricted_file_access`** | `bool` | `false` | Lifts workspace/`output_dir`/temp path confinement on uploads and output files. |
| **`block_private_networks`** | `bool` | `false` | Enforces connect-time DNS-rebinding-safe bogon/RFC-1918/loopback/link-local blocking (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, `::1`, `fc00::/7`, `.local`, `.internal`) when browsing untrusted public URLs. |
| **`sandbox`** | `"auto" \| "strict" \| "off"` | `"auto"` | Linux unprivileged `Landlock` ABI v1 to v5 + `W^X` `seccomp-bpf` kernel self-sandbox for `engine = "builtin"`. `"auto"` degrades cleanly on older kernels/OSes; `"strict"` fails closed if kernel sandboxing is unavailable; `"off"` (or `--no-sandbox`) disables. |
| **`allow_tcp_ports`** | `array<u16>` | `[]` (unrestricted) | Optional outbound `LANDLOCK_ACCESS_NET_CONNECT_TCP` port allowlist (for example `[80, 443]`) enforced when Linux `Landlock` ABI v4+ is active. |
| **`filter_hidden_prompt_injection`** | `bool` | `true` | OWASP LLM01 snapshot shield stripping `opacity: 0`, `font-size: 0`, zero-area clips, off-screen traps, and `< 1.15:1` contrast text from `browser_snapshot` by default (`--include-hidden` or `includeHidden: true` overrides). |
| **`code_mode_max_output_bytes`** | `usize` | `8_192` | Maximum inline JSON bytes returned from `browser_run_code` before spilling safely to `output_dir`. |

---

## 6. `[qa]` Section (Terminal QA Subcommands)

Used by `papz shot`, `papz a11y`, `papz visual-regression`, and `papz responsive-audit`:

| Key | Type | Default | Notes |
| :--- | :--- | :--- | :--- |
| **`base_url`** | `string` | `"http://localhost:3000"` | Root origin prepended to relative route paths. |
| **`routes`** | `array<string>` | `["/"]` | Routes audited across desktop and mobile viewports. |
| **`concurrency`** | `usize` | `4` | Parallel worker tabs (`1..=32`). On `engine = "builtin"`, 16 parallel tabs fit under ~50 MiB total RAM. |
| **`viewports`** | `array<inline table>` | Desktop `1440x900` + Mobile `390x844` | Custom named viewport list (`{ name = "tablet", width = 768, height = 1024 }`). |
