# Security

Giving an AI agent control of a web browser carries real risks: prompt injection on hostile web pages, local file exfiltration, SSRF against internal LAN services, unauthorized clicks in logged-in sessions, and runaway scripts. `papz` treats those threats as first-class design constraints.

[README](README.md) | [Configuration](CONFIGURATION.md) | [Testing](TESTING.md) | [Standards](docs/standards/STANDARDS_MATRIX.md) | [Built-In Engine](docs/architecture/BUILTIN_ENGINE.md)

## Built-In Guardrails

- **Fail-closed `--read-only` mode:** Blocks clicks, typing, form submission, cookie mutation, route interception, and arbitrary `browser_evaluate` JS execution. Only navigation, snapshots, screenshots, and read-only audits are allowed unless `--read-only-allow-eval` is explicitly set.
- **Strict `--allow-domains` scoping:** Rejects navigation outside the allowlist and quarantines out-of-scope redirects immediately to `about:blank`.
- **Unprivileged Linux `Landlock` and `W^X` `seccomp-bpf` self-sandbox (`v0.2.2` `builtin` engine, `[security] sandbox = "auto"`):** On Linux `x86_64` and `aarch64`, `--browser builtin` automatically sets `PR_SET_NO_NEW_PRIVS`, applies a `Landlock` ABI v1 to v5 ruleset confining filesystem access to read-only system libraries/fonts plus `output_dir`/temp (blocking `~/.ssh`, `~/.aws`, `~/.gnupg`, and workspace secrets in kernel space, with optional outbound port lockdown via `allow_tcp_ports` on ABI v4+), and locks a `W^X` `seccomp-bpf` filter blocking `PROT_EXEC` on `mmap`/`mprotect`, `execve`, `ptrace`, `bpf`, and `userfaultfd` without root or containers. Older kernels, macOS, and Windows degrade cleanly (`--no-sandbox` disables).
- **OWASP LLM01 visual prompt-injection filter (`v0.2.2` `builtin` engine, `[security] filter_hidden_prompt_injection = true`):** Strips visually hidden or camouflaged DOM nodes (`opacity: 0`, `font-size: 0`, zero-area `clip`/`clip-path` boxes, off-screen negative coordinates `<= -900px`, and `< 1.15:1` foreground-to-background contrast such as white-on-white text) from `browser_snapshot` by default and appends `[security: N hidden nodes omitted]` when triggered (`--include-hidden` or `includeHidden: true` overrides for QA audits).
- **Connect-time DNS-rebinding SSRF defense (`v0.2.0` `builtin` engine):** Validates resolved socket IPv4 and IPv4-mapped IPv6 addresses at connect time (including cached DNS entries) against loopback, RFC 1918 private, link-local (`169.254.0.0/16`), cloud metadata, and `.local`/`.internal` blocks whenever `security.block_private_networks = true`.
- **Filesystem and symlink sandboxing:** Resolves symlinks (including dangling symlinks and symlink loops with a 40-hop fail-closed ceiling, addressing `microsoft/playwright#44825`) before reads or writes, confines operations to your workspace, `output_dir`, or temp directory, and blocks sensitive targets (`~/.ssh`, `~/.aws`, `~/.gnupg`, `.env*`, `/etc/shadow`, and symlink escapes) unless `--allow-unrestricted-file-access` is explicitly passed.
- **URL scheme allowlist:** Blocks `file://` (unless `--allow-file-urls` is passed), `chrome://`, `devtools://`, `view-source:`, and `javascript:` navigations.
- **Authenticated loopback relay:** `papz relay` binds strictly to `127.0.0.1`, validates WebSocket `Origin` headers (CSWSH protection), uses constant-time Bearer token comparison, enforces 10-minute pairing codes with a 5-attempt lockout, stores credentials with `0600` permissions, and enforces per-tab Read-Only locks on both the extension and relay sides.
- **Hard-bounded `W^X` QuickJS-ng sandboxes and MAESTRO output hardening:** Both `browser_run_code` and the `builtin` page script engine run inside isolated, non-JIT (`W^X`) QuickJS-ng runtimes with per-context heap ceilings (`32 MiB` default), stack ceilings (`512 KiB`), bytecode interrupt timeouts, and zero host filesystem access. `papz-math`, `papz-net`, `papz-sec`, `papz-wire`, `papz-dom`, `papz-style`, `papz-layout`, and `papz-paint` enforce `#![forbid(unsafe_code)]` (with runtime CPU SIMD intrinsics isolated inside the zero-dep `papz-simd` leaf crate), 256-level DOM nesting caps, and `100x` HTTP decompression-bomb cutoffs. `browser_run_code` defaults to an `8 KiB` output cap (`maxBytes`) with safe `output_dir` spillback and wraps untrusted exceptions inside `[UNTRUSTED_PAGE_EXCEPTION]` markers after stripping control characters.
- **Temp profile hygiene:** External browser profiles are created with `0700` permissions and cleaned up automatically via `kill_on_drop` and `SIGINT`/`SIGTERM` handlers.

## Security Verification

Live attack tests live in `tests/security_integration.rs` (cataloged in [TESTING.md](TESTING.md)), verifying blocked URL schemes, path traversal rejection, dangling-symlink-to-`/etc/passwd` blocking across uploads/routes/storage, oversized regex rejection, and `0600` permissions on exported state files.

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories on the repository ("Security" tab, then "Report a vulnerability"). Please include:

1. `papz --version` and your build features.
2. Affected browser engine (`builtin`, `chromium`, `firefox`, `webkit`, or `servo`), MCP tool, or relay/extension component.
3. Minimal reproduction steps or proof-of-concept payload.

We aim to acknowledge reports within 48 hours and publish a fix before public disclosure.
