#!/usr/bin/env bash
# Reproducible Desktop conformance corpus fetcher for `papz`.
# Downloads upstream web standards test suites into gitignored `.test-corpora/`.
# Safe to re-run; skips already-populated directories unless `--refresh` is passed.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORPUS_DIR="${PAPZ_CORPUS_DIR:-$ROOT_DIR/.test-corpora}"
REFRESH="${1:-}"

mkdir -p "$CORPUS_DIR"

clone_or_update() {
    local name="$1"
    local repo="$2"
    local dest="$CORPUS_DIR/$name"
    if [[ -d "$dest/.git" && "$REFRESH" != "--refresh" ]]; then
        echo "[corpora] $name already cached at $dest"
        return 0
    fi
    rm -rf "$dest"
    echo "[corpora] Cloning $name ($repo)..."
    git clone --depth 1 --quiet "$repo" "$dest"
}

clone_or_update "html5lib-tests" "https://github.com/html5lib/html5lib-tests.git"
clone_or_update "hpack-test-case" "https://github.com/http2jp/hpack-test-case.git"
clone_or_update "publicsuffix-list" "https://github.com/publicsuffix/list.git"

# Sparse-checkout ONLY the headless-relevant WPT directories (keeps checkout < 60 MiB).
WPT_DIR="$CORPUS_DIR/wpt"
if [[ -d "$WPT_DIR/.git" && "$REFRESH" != "--refresh" ]]; then
    echo "[corpora] wpt (sparse) already cached at $WPT_DIR"
else
    rm -rf "$WPT_DIR"
    echo "[corpora] Sparse-cloning curated WPT subsets..."
    git clone --depth 1 --filter=blob:none --sparse --quiet \
        "https://github.com/web-platform-tests/wpt.git" "$WPT_DIR"
    (
        cd "$WPT_DIR"
        git sparse-checkout set --cone \
            url/resources \
            mimesniff/mime-types/resources \
            encoding/resources \
            cookies \
            cors \
            fetch \
            content-security-policy \
            referrer-policy \
            css/selectors \
            css/css-flexbox \
            css/css-grid \
            wai-aria \
            accname
    )
fi

echo "[corpora] Done. Corpus inventory:"
du -sh "$CORPUS_DIR"/* 2>/dev/null || ls -la "$CORPUS_DIR"
