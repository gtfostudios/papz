#!/usr/bin/env bash
set -euo pipefail

# papz installer — builds and installs the standalone `papz` Rust browser MCP & QA binary.
#
# Usage:
#   bash install.sh [--prefix ~/.local|/usr/local] [--no-default-features]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$(id -u)" -eq 0 ]]; then
  PREFIX="${PREFIX:-/usr/local}"
else
  PREFIX="${PREFIX:-$HOME/.local}"
fi
CARGO_FLAGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --no-default-features) CARGO_FLAGS+=(--no-default-features); shift ;;
    -h|--help)
      echo "Usage: bash install.sh [--prefix ~/.local|/usr/local] [--no-default-features]"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

BIN_DIR="$PREFIX/bin"

if [[ ! -x "$SCRIPT_DIR/target/release/papz" || ${#CARGO_FLAGS[@]} -gt 0 ]]; then
  echo "==> Building papz (release)..."
  (cd "$SCRIPT_DIR" && cargo build --release -p papz "${CARGO_FLAGS[@]}")
fi

mkdir -p "$BIN_DIR"
install -m 0755 "$SCRIPT_DIR/target/release/papz" "$BIN_DIR/papz"
echo "==> Installed binary: $BIN_DIR/papz"
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
  echo "==> Note: $BIN_DIR is not on your PATH yet. Add this to your shell profile (~/.bashrc or ~/.zshrc):"
  echo "    export PATH=\"$BIN_DIR:\$PATH\""
fi
echo "==> Running environment check:"
"$BIN_DIR/papz" doctor || true
