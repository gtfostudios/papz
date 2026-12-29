#!/usr/bin/env bash
# Unified Desktop-only maximum-effort standards, security, and fuzz test runner for `papz`.
# Modes:
#   --fast        (<15s)  Workspace unit tests + builtin security + AI-IPI + media/PDF + proptest
#   --standard    (1-3m)  Fast + SHA-pinned upstream conformance corpora (html5lib, HPACK, PSL, WPT) + clippy + fmt
#   --full        (2-5m)  Standard + all remaining integration suites + release binary check
#   --fuzz [secs] (deep)  Runs all 6 libFuzzer targets via `cargo fuzz` (requires nightly + cargo-fuzz)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MODE="${1:---standard}"
FUZZ_SECS="${2:-30}"

run_fast() {
    echo "=== [Tier 1] Workspace unit tests + Builtin Security + AI-IPI + Media/PDF + Proptest ==="
    cargo test --workspace --lib
    cargo test -p papz \
        --test html5_conformance \
        --test builtin_integration \
        --test security_builtin \
        --test ai_prompt_injection \
        --test conformance_media_pdf \
        --test proptest_parsers
}

run_standard() {
    run_fast
    if [[ ! -d "$ROOT_DIR/.test-corpora/html5lib-tests" ]]; then
        echo "=== Fetching Desktop conformance corpora into .test-corpora/ ==="
        bash "$ROOT_DIR/scripts/fetch-test-corpora.sh"
    fi
    echo "=== [Tier 2] Upstream Conformance Corpora (html5lib, HPACK, PSL, WPT) ==="
    PAPZ_REQUIRE_CORPORA=1 cargo test -p papz --test conformance_corpora -- --nocapture
    echo "=== [Static Gates] cargo fmt + clippy ==="
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
}

run_full() {
    run_standard
    echo "=== [Tier 3] Full Release Integration Suite ==="
    PAPZ_REQUIRE_CORPORA=1 cargo test -p papz --tests --release
}

run_fuzz() {
    echo "=== [Tier 4] Running 6 libFuzzer targets (${FUZZ_SECS}s each) ==="
    if ! command -v cargo-fuzz >/dev/null 2>&1; then
        echo "Install cargo-fuzz first: cargo install cargo-fuzz" >&2
        exit 1
    fi
    local jobs=$(( $(nproc) / 2 ))
    [[ "$jobs" -lt 1 ]] && jobs=1
    for target in fuzz_html5_dom fuzz_css_style fuzz_wire_h1_h2 fuzz_url_ssrf fuzz_ttf_png fuzz_hpack_cookies_csp; do
        echo "--- Fuzzing $target for ${FUZZ_SECS}s ($jobs jobs) ---"
        cargo +nightly fuzz run "$target" -- -max_total_time="$FUZZ_SECS" -jobs="$jobs" -workers="$jobs"
    done
}

case "$MODE" in
    --fast) run_fast ;;
    --standard) run_standard ;;
    --full) run_full ;;
    --fuzz) run_fuzz ;;
    *)
        echo "Usage: $0 [--fast | --standard | --full | --fuzz [seconds]]" >&2
        exit 2
        ;;
esac
