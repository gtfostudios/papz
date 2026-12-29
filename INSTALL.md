# Installation and Setup

`papz` ships as a single native binary (`11.3 MiB` on `aarch64`, `13.7 MiB` on `x86_64`) containing its own in-process zero-copy Rust headless browser (`--browser builtin`), runtime-dispatched CPU SIMD (`papz-simd`), embedded `W^X` QuickJS-ng ES2023 engine, four external browser wire drivers (`chromium`, `firefox`, `webkit`, `servo`), authenticated MV3 Chrome tab-sharing relay, and 7 terminal QA commands, with zero Node.js or Python dependencies.

[README](README.md) | [Configuration](CONFIGURATION.md) | [Benchmarks](BENCHMARKS.md) | [Testing](TESTING.md) | [Compatibility](COMPATIBILITY.md) | [Standards](docs/standards/STANDARDS_MATRIX.md) | [Built-In Engine](docs/architecture/BUILTIN_ENGINE.md) | [Security](SECURITY.md)

## 1. Install Prebuilt Packages (APT, `.deb`, `.rpm`)

### Debian / Ubuntu APT Repository (`amd64` & `arm64`)

```bash
curl -fsSL https://apt.gtfostudios.com/gtfo-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/gtfo-archive-keyring.gpg >/dev/null
sudo tee /etc/apt/sources.list.d/gtfo.sources >/dev/null <<'EOF'
Types: deb
URIs: https://apt.gtfostudios.com/
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/gtfo-archive-keyring.gpg
EOF
sudo chmod 0644 /usr/share/keyrings/gtfo-archive-keyring.gpg /etc/apt/sources.list.d/gtfo.sources
sudo apt-get update && sudo apt-get install -y papz
```

Standalone `.deb` and `.rpm` packages for `amd64` and `arm64` are also published on [GitHub Releases](https://github.com/gtfostudios/papz/releases).

## 2. Build from Source

### Prerequisites

- **Rust toolchain:** 1.85+ (`cargo`, `rustc`) and a C compiler (`cc`) when building the default `quickjs` feature.
- **External browser binary:** **None required** for `--browser builtin` (HTML5, CSS Flexbox/Grid, ES2023 scripts, SPA `History`/`FormData`, HTTP/2 `fetch()`, `WebSocket`, ARIA snapshots, WCAG/layout audits, TrueType `glyf` PNG screenshots, `8x8` SSIM visual regression, and vector PDF 1.7 all run in-process). Install Chromium/Chrome, Firefox, WebKit (`WebKitWebDriver`/`safaridriver`), or Servo (`servoshell`) only if you plan to target external rendering engines, and `ffmpeg` only if you record `.mp4`/`.webm` CDP screencasts.

### Quick Source Install

```bash
git clone https://github.com/gtfostudios/papz.git papz
cd papz
bash install.sh
```

`install.sh` builds `papz`, installs it to `~/.local/bin/papz` (or `/usr/local/bin/papz` when run as root), and runs `papz doctor` to verify the built-in Rust engine and any external browsers on the host.

### Cargo Build Profiles and Feature Flags

```bash
# Fast daily release build (ThinLTO, panic = "abort", stripped; builtin + quickjs + relay)
cargo build --release -p papz

# Maximum-optimization distribution binary (Fat LTO; 13.7 MiB x86_64 / 11.3 MiB aarch64)
cargo build --profile release-dist -p papz

# Pure-Rust build without C compiler (omits QuickJS-ng script engine and relay)
cargo build --release -p papz --no-default-features --features builtin

# External browser drivers + MV3 relay only (omits in-process builtin engine and QuickJS-ng)
cargo build --release -p papz --no-default-features --features relay
```

## 3. Verifying Installation and Kernel Sandboxing

```bash
papz --version
papz doctor
papz --browser builtin doctor --json
```

On Linux `x86_64` and `aarch64`, `--browser builtin` automatically activates unprivileged `Landlock` filesystem confinement and `W^X` `seccomp-bpf` syscall filtering at startup (`[security] sandbox = "auto"`, requiring zero `sudo`, user namespaces, or Docker). Older kernels, macOS, and Windows degrade cleanly; pass `--no-sandbox` only when local kernel debugging requires lifting syscall filters.

If an external browser lives in a custom location, pass `--chromium /path/to/browser` (or `--firefox`, `--webkit`, `--servo`) or set `executable_path` in `papz.toml` (see [CONFIGURATION.md](CONFIGURATION.md) and [config/papz.example.toml](config/papz.example.toml)).

## 4. Configuring MCP Clients and `papz.toml`

`papz` searches `./papz.toml`, `$XDG_CONFIG_HOME/papz/config.toml` (`~/.config/papz/config.toml`), and `/etc/papz/config.toml` automatically, or accepts `--config /path/to/papz.toml`.

### Classic Mode (Drop-In `@playwright/mcp` Tool Compatibility)

```json
{
  "mcpServers": {
    "papz": {
      "command": "papz",
      "args": [
        "--browser",
        "builtin",
        "--caps",
        "storage,pdf,network,vision,testing,devtools"
      ]
    }
  }
}
```

Include `script` in `--caps` to expose `browser_api_search` and `browser_run_code` alongside the Classic tools.

### 2-Tool Code Mode (`--mode code`, 96.5% Smaller Turn-1 Schema)

Exposes only `browser_api_search` and `browser_run_code` (`1,523` bytes / ~381 tokens instead of `42,907` bytes across all 87 tools):

```json
{
  "mcpServers": {
    "papz": {
      "command": "papz",
      "args": ["--browser", "builtin", "--mode", "code"]
    }
  }
}
```

To lock an agent into read-only inspection on approved domains, add `--read-only --allow-domains example.com,*.example.com`.

## 5. Setting Up Chrome Tab Sharing (`papz relay`)

1. Run `papz relay` in a terminal to start the authenticated `127.0.0.1` loopback relay and generate an 8-character one-time pairing code.
2. Open `chrome://extensions`, enable Developer Mode, and load the [extension/](extension/README.md) folder unpacked.
3. Click the **papz Bridge** toolbar icon, paste the pairing code, and share individual tabs as Read-Only or Interactive.
4. Connect your MCP client with `papz --relay --read-only`.

## 6. Uninstalling

```bash
# If installed via APT / dpkg:
sudo apt-get remove -y papz

# If installed via install.sh:
rm -f ~/.local/bin/papz
sudo rm -f /usr/local/bin/papz
```
