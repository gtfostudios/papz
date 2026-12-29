# Security

Giving an AI agent control of a web browser carries real risks: prompt injection on hostile web pages, local file exfiltration, unauthorized clicks in logged-in sessions, and runaway scripts. `papz` treats those threats as first-class design constraints.

## Built-In Guardrails

- **Fail-closed `--read-only` mode:** Blocks clicks, typing, form submission, cookie mutation, route interception, and arbitrary `browser_evaluate` JS execution. Only navigation, snapshots, screenshots, and read-only audits are allowed.
- **Strict `--allow-domains` scoping:** Rejects navigation outside the allowlist and quarantines out-of-scope redirects immediately to `about:blank`.
- **Filesystem and symlink sandboxing:** Resolves symlinks (including dangling symlinks and symlink loops with a 40-hop fail-closed ceiling, addressing `microsoft/playwright#44825`) before reads or writes, confines operations to your workspace, output, or temp directory, and blocks sensitive targets (`~/.ssh`, `~/.aws`, `~/.gnupg`, `.env*`, `/etc/shadow`, and symlink escapes) unless `--allow-unrestricted-file-access` is explicitly passed.
- **URL scheme allowlist:** Blocks `file://` (unless `--allow-file-urls` is passed), `chrome://`, `devtools://`, `view-source:`, and `javascript:` navigations.
- **Authenticated loopback relay:** `papz relay` binds strictly to `127.0.0.1`, validates WebSocket `Origin` headers (CSWSH protection), uses constant-time Bearer token comparison, enforces 10-minute pairing codes with a 5-attempt lockout, stores credentials with `0600` permissions, and enforces per-tab Read-Only locks on both the extension and relay sides.
- **Hard-bounded QuickJS sandbox and Code Mode MAESTRO hardening:** `browser_run_code` runs inside embedded QuickJS-ng with a 32 MiB heap limit, 512 KiB stack limit, bytecode interrupt timeouts, and zero host filesystem or network APIs. Every `page.*` call enforces `--read-only` and `--allow-domains`. Output defaults to an 8 KB cap (`maxBytes`) with safe `outputDir` file spillback, and page-originated or script-thrown exceptions are stripped of control characters, truncated, and bracketed inside `[UNTRUSTED_PAGE_EXCEPTION]` markers to mitigate exception-mediated prompt injection.
- **Temp profile hygiene:** Headless browser profiles are created with `0700` permissions and cleaned up automatically via `kill_on_drop` and `SIGINT`/`SIGTERM` handlers.

## Security Verification

Live attack tests live in `tests/security_integration.rs` and run against real headless Chromium, verifying blocked URL schemes, path traversal rejection, symlink-to-`/etc/passwd` blocking across uploads/routes/storage, oversized regex rejection, and `0600` permissions on exported state files.

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories on the repository ("Security" tab, then "Report a vulnerability"). Please include:

1. `papz --version` and your build features.
2. Affected browser engine, MCP tool, or relay/extension component.
3. Minimal reproduction steps or proof-of-concept payload.

We aim to acknowledge reports within 48 hours and publish a fix before public disclosure.
