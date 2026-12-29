# Installation and Setup

`papz` compiles to a single native binary with zero Node.js or Python runtime dependencies.

[README](README.md) | [Configuration](CONFIGURATION.md) | [Benchmarks](BENCHMARKS.md) | [Testing](TESTING.md) | [Compatibility](COMPATIBILITY.md) | [Standards](docs/standards/STANDARDS_MATRIX.md) | [Built-In Engine](docs/architecture/BUILTIN_ENGINE.md) | [Security](SECURITY.md)

## Prerequisites

- **Rust toolchain:** 1.80+ (`cargo`, `rustc`)
- **Browser engine:**
  - `v0.1.1`: At least one external browser binary (Chromium, Google Chrome, `chrome-headless-shell`, Microsoft Edge, Firefox, WebKit `WebKitWebDriver`/`safaridriver`, or Servo `servoshell`), or a paired Chrome tab via `papz relay`.
  - `v0.2.0` (`--browser builtin`): Zero external browser binary required for headless browsing, ES2023 scripts, ARIA snapshots, layout/a11y audits, screenshots, and vector PDFs.
- **Optional:** `ffmpeg` on `PATH` for `.mp4`/`.webm` screencast video recording; a C compiler (`cc`) only when building the default embedded `quickjs` feature.

## Quick Install

```bash
git clone https://github.com/gtfostudios/papz.git papz
cd papz
bash install.sh
```

`install.sh` builds the release binary, installs it into `~/.local/bin/papz` (or `/usr/local/bin/papz` when run as root), and runs `papz doctor` to confirm which browsers were found.

## Cargo Build Profiles

```bash
# Default build: all browser backends + QuickJS-ng script sandbox + extension relay (~6.8 to 7.6 MB)
cargo build --release

# Pure-Rust build: no C compiler needed (omits QuickJS-ng and relay)
cargo build --release --no-default-features

# Pure-Rust + extension relay only (no C compiler or QuickJS-ng)
cargo build --release --no-default-features --features relay
```

## Verifying Browser Detection

```bash
papz doctor
papz doctor --json
papz doctor --browser firefox
```

If an external browser lives in a non-standard path, pass `--chromium /path/to/browser` (or `--firefox`, `--webkit`, `--servo`) or configure `executable_path` in `papz.toml` (see [CONFIGURATION.md](CONFIGURATION.md) and [config/papz.example.toml](config/papz.example.toml)).

## Configuring MCP Clients

Add `papz` to your client's `mcp_config.json`:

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

To enable sandboxed multi-step ES2023 scripts (`browser_run_code` and `browser_api_search`) alongside the classic tools, include `script` in `--caps`.

For a **2-tool Code Mode** profile (~381 tokens upfront instead of ~5.5k to 10.7k tokens), pass `--mode code` (or set `PAPZ_MODE=code`, `mode = "code"` in `papz.toml`, or `--caps code-only`):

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

To lock the agent into read-only inspection on specific domains, add `--read-only --allow-domains example.com,*.example.com`.

## Setting Up Chrome Tab Sharing (`papz relay`)

1. Run `papz relay` in a terminal to start the authenticated loopback server and generate an 8-character one-time pairing code.
2. Open `chrome://extensions`, enable Developer Mode, and load the [extension/](extension/README.md) folder unpacked.
3. Click the extension icon, paste the pairing code, and share individual tabs as Read-Only or Interactive.
4. Connect your MCP client with `papz --relay`.

## Uninstalling

```bash
rm -f ~/.local/bin/papz
# Or if installed as root:
sudo rm -f /usr/local/bin/papz
```
