# Installation and Setup

`papz` compiles to a single native binary with zero Node.js or Python runtime dependencies.

## Prerequisites

- **Rust toolchain:** 1.80+ (`cargo`, `rustc`)
- **At least one browser binary:** Chromium, Google Chrome, `chrome-headless-shell`, Microsoft Edge, Firefox, WebKit (`WebKitWebDriver` / `safaridriver`), or Servo (`servoshell`)
- **Optional:** `ffmpeg` on `PATH` for `.mp4`/`.webm` screencast video recording; a C compiler (`cc`) only if building the default embedded `quickjs` feature

## Quick Install

```bash
git clone https://github.com/gtfostudios/papz.git papz
cd papz
bash install.sh
```

`install.sh` builds the release binary, installs it into `~/.local/bin/papz` (or `/usr/local/bin/papz` when run as root), and runs `papz doctor` to confirm which browsers were found.

## Cargo Build Profiles

```bash
# Default build: all 4 browser engines + QuickJS-ng script sandbox + extension relay (~6 to 7 MB)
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

If your browser lives in a non-standard path, pass `--executable-path /path/to/browser` or set it in `papz.config.json` (see [config/papz.example.json](config/papz.example.json)).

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

For a **2-tool Code Mode** profile (~450 tokens upfront instead of ~4.5k to 10.5k tokens), pass `--mode code` (or set `PAPZ_MODE=code`, `"mode": "code"` in `papz.config.json`, or `--caps code-only`):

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
