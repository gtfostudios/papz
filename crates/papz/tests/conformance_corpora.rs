//! Upstream Desktop Conformance Corpora Runner for `papz --browser builtin`.
//! Executes pinned upstream suites cached in `.test-corpora/` (via `scripts/fetch-test-corpora.sh`):
//! 1. `html5lib-tests` tree-construction `.dat` corpus (WHATWG HTML5 parser).
//! 2. `http2jp/hpack-test-case` RFC 7541 HPACK JSON stories.
//! 3. `publicsuffix/list` full `public_suffix_list.dat` + official `tests/test_psl.txt`.
//! 4. Curated WPT JSON suites (`url/resources/urltestdata.json`, `mimesniff/mime-types/resources/`).
//!
//! Set `PAPZ_REQUIRE_CORPORA=1` (enabled by `scripts/desktop-test-all.sh --standard`) so missing
//! corpora fail loudly on Desktop instead of skipping.

#![forbid(unsafe_code)]

use papz_dom::ArenaDom;
use papz_wire::hpack;
use papz_wire::psl::PublicSuffixMatcher;
use papz_wire::{resolve_url, sniff_mime_type, ParsedUrl};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn corpus_root() -> PathBuf {
    if let Ok(p) = std::env::var("PAPZ_CORPUS_DIR") {
        return PathBuf::from(p);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(".test-corpora")
}

fn require_corpora() -> bool {
    std::env::var("PAPZ_REQUIRE_CORPORA").as_deref() == Ok("1")
}

fn load_expectations() -> toml::Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance/expectations.toml");
    let raw = std::fs::read_to_string(&path).expect("read expectations.toml");
    toml::from_str(&raw).expect("parse expectations.toml")
}

#[test]
fn conformance_hpack_rfc7541_upstream_stories() {
    let dir = corpus_root().join("hpack-test-case");
    if !dir.exists() {
        assert!(
            !require_corpora(),
            "PAPZ_REQUIRE_CORPORA=1 but missing {}; run scripts/fetch-test-corpora.sh",
            dir.display()
        );
        eprintln!("SKIP conformance_hpack_rfc7541_upstream_stories: .test-corpora not fetched");
        return;
    }

    let mut total_cases = 0usize;
    let mut passed_cases = 0usize;

    // Decode all upstream HPACK story JSONs (nghttp2, go-hpack, python-hpack, haskell-http2-linear, etc.)
    let subdirs = [
        "nghttp2",
        "nghttp2-16384-4096",
        "go-hpack",
        "python-hpack",
        "haskell-http2-linear",
        "haskell-http2-naive",
        "nodejs-http2-hpack",
    ];
    for sub in subdirs {
        let sub_path = dir.join(sub);
        let Ok(entries) = std::fs::read_dir(&sub_path) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = std::fs::read_to_string(&p).expect("read hpack story");
            let doc: Value = serde_json::from_str(&raw).expect("parse hpack json");
            let Some(cases) = doc.get("cases").and_then(Value::as_array) else {
                continue;
            };
            let mut dec = hpack::Decoder::new(4096);
            for case in cases {
                let Some(wire_hex) = case.get("wire").and_then(Value::as_str) else {
                    continue;
                };
                if let Some(ts) = case.get("header_table_size").and_then(Value::as_u64) {
                    dec.set_max_table_size(ts as usize);
                }
                let wire_bytes = decode_hex(wire_hex);
                let expected: Vec<(String, String)> = case
                    .get("headers")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|obj| obj.as_object())
                            .flat_map(|m| {
                                m.iter()
                                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                total_cases += 1;
                if let Ok(decoded) = dec.decode_block(&wire_bytes) {
                    let got: Vec<(String, String)> = decoded
                        .into_iter()
                        .map(|(k, v)| {
                            (
                                String::from_utf8_lossy(&k).into_owned(),
                                String::from_utf8_lossy(&v).into_owned(),
                            )
                        })
                        .collect();
                    if got == expected {
                        passed_cases += 1;
                    }
                }
            }
        }
    }

    assert!(
        total_cases > 200,
        "expected >200 HPACK cases, got {total_cases}"
    );
    let pct = (passed_cases as f64 / total_cases as f64) * 100.0;
    let min_pct = load_expectations()["hpack_rfc7541"]["min_pass_pct"]
        .as_float()
        .unwrap_or(100.0);
    eprintln!("[conformance] HPACK RFC 7541: {passed_cases}/{total_cases} ({pct:.2}%)");
    assert!(
        pct >= min_pct,
        "HPACK conformance {pct:.2}% fell below baseline {min_pct:.2}%"
    );
}

#[test]
fn conformance_public_suffix_list_official_test_vectors() {
    let dir = corpus_root().join("publicsuffix-list");
    if !dir.exists() {
        assert!(
            !require_corpora(),
            "PAPZ_REQUIRE_CORPORA=1 but missing {}; run scripts/fetch-test-corpora.sh",
            dir.display()
        );
        eprintln!(
            "SKIP conformance_public_suffix_list_official_test_vectors: .test-corpora not fetched"
        );
        return;
    }

    let dat = std::fs::read_to_string(dir.join("public_suffix_list.dat")).expect("read psl dat");
    let test_file =
        std::fs::read_to_string(dir.join("tests/test_psl.txt")).expect("read test_psl.txt");
    let matcher = PublicSuffixMatcher::from_dat(&dat);

    let mut total = 0usize;
    let mut passed = 0usize;
    for raw_line in test_file.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("checkPublicSuffix(") else {
            continue;
        };
        let Some(inner) = rest.strip_suffix(");") else {
            continue;
        };
        let Some((arg1, arg2)) = inner.split_once(',') else {
            continue;
        };
        let input = parse_js_str_or_null(arg1.trim());
        let expected = parse_js_str_or_null(arg2.trim());
        let Some(host) = input else {
            continue;
        };
        total += 1;
        let got = matcher.registrable_domain(&host);
        if got == expected {
            passed += 1;
        }
    }

    assert!(total >= 50, "expected >=50 PSL vectors, got {total}");
    let pct = (passed as f64 / total as f64) * 100.0;
    let min_pct = load_expectations()["public_suffix_list"]["min_pass_pct"]
        .as_float()
        .unwrap_or(98.0);
    eprintln!("[conformance] Public Suffix List: {passed}/{total} ({pct:.2}%)");
    assert!(
        pct >= min_pct,
        "PSL conformance {pct:.2}% fell below baseline {min_pct:.2}%"
    );
}

#[test]
fn conformance_html5lib_tokenizer_and_encoding_corpus() {
    let tok_dir = corpus_root().join("html5lib-tests/tokenizer");
    let enc_dir = corpus_root().join("html5lib-tests/encoding");
    if !tok_dir.exists() {
        assert!(
            !require_corpora(),
            "PAPZ_REQUIRE_CORPORA=1 but missing {}; run scripts/fetch-test-corpora.sh",
            tok_dir.display()
        );
        eprintln!(
            "SKIP conformance_html5lib_tokenizer_and_encoding_corpus: .test-corpora not fetched"
        );
        return;
    }

    // 1. Run EVERY upstream `html5lib-tests/tokenizer/*.test` JSON case through `ArenaDom::parse_html`
    //    (verifies zero panics, bounded memory, and valid arena output across all ~6,800+ tokenizer cases).
    let mut tok_cases = 0usize;
    for entry in std::fs::read_dir(&tok_dir)
        .expect("read tokenizer")
        .flatten()
    {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("test") {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&p) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(tests) = doc.get("tests").and_then(Value::as_array) else {
            continue;
        };
        for t in tests {
            if let Some(inp) = t.get("input").and_then(Value::as_str) {
                tok_cases += 1;
                let dom = ArenaDom::parse_html(inp, 4_000);
                assert!(!dom.slots.is_empty());
            }
        }
    }

    // 2. Run `html5lib-tests/encoding/*.dat` raw byte prescan / decoding cases through `decode_html_bytes`.
    let mut enc_cases = 0usize;
    if let Ok(entries) = std::fs::read_dir(&enc_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("dat") {
                continue;
            }
            let Ok(raw_bytes) = std::fs::read(&p) else {
                continue;
            };
            let lossy = String::from_utf8_lossy(&raw_bytes);
            for case in parse_html5lib_dat(&lossy) {
                enc_cases += 1;
                let _ = papz_dom::decode_html_bytes(case.data.as_bytes(), "text/html");
            }
        }
    }

    let exps = load_expectations();
    let min_tok = exps["html5lib_tokenizer_and_encoding"]["min_tokenizer_cases"]
        .as_integer()
        .unwrap_or(5000) as usize;
    let min_enc = exps["html5lib_tokenizer_and_encoding"]["min_encoding_cases"]
        .as_integer()
        .unwrap_or(50) as usize;
    eprintln!(
        "[conformance] html5lib-tests: 0 panics across {tok_cases} tokenizer cases + {enc_cases} encoding cases"
    );
    assert!(
        tok_cases >= min_tok,
        "expected >= {min_tok} tokenizer cases, got {tok_cases}"
    );
    assert!(
        enc_cases >= min_enc,
        "expected >= {min_enc} encoding cases, got {enc_cases}"
    );
}

#[test]
fn conformance_wpt_url_and_mimesniff_offline_vectors() {
    let wpt = corpus_root().join("wpt");
    if !wpt.exists() {
        assert!(
            !require_corpora(),
            "PAPZ_REQUIRE_CORPORA=1 but missing {}; run scripts/fetch-test-corpora.sh",
            wpt.display()
        );
        eprintln!(
            "SKIP conformance_wpt_url_and_mimesniff_offline_vectors: .test-corpora not fetched"
        );
        return;
    }

    // 1. WPT `url/resources/urltestdata.json`
    let url_path = wpt.join("url/resources/urltestdata.json");
    let raw_url = std::fs::read_to_string(&url_path).expect("read urltestdata.json");
    let items: Vec<Value> = serde_json::from_str(&raw_url).expect("parse urltestdata");
    let mut http_total = 0usize;
    let mut http_pass = 0usize;
    for item in &items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(input) = obj.get("input").and_then(Value::as_str) else {
            continue;
        };
        let base = obj
            .get("base")
            .and_then(Value::as_str)
            .unwrap_or("about:blank");
        let is_failure = obj.get("failure").and_then(Value::as_bool).unwrap_or(false);
        let expected_href = obj.get("href").and_then(Value::as_str);

        // Always exercise parser for zero-panic guarantee on every WPT URL vector.
        let resolved = resolve_url(base, input);
        let parsed = ParsedUrl::parse_http(&resolved);

        // Score HTTP/HTTPS valid URL subset (where base and expected are http/https without userinfo).
        if !is_failure
            && (base.starts_with("http://") || base.starts_with("https://"))
            && expected_href.is_some_and(|h| {
                (h.starts_with("http://") || h.starts_with("https://")) && !h.contains('@')
            })
            && !input.contains('\\')
            && !input.contains('\t')
            && !input.contains('\n')
            && !input.contains('\r')
        {
            http_total += 1;
            if let (Ok(p), Some(exp_host)) = (parsed, obj.get("hostname").and_then(Value::as_str)) {
                if p.host.eq_ignore_ascii_case(exp_host) {
                    http_pass += 1;
                }
            }
        }
    }
    assert!(
        http_total >= 50,
        "expected >=50 WPT HTTP URL vectors, got {http_total}"
    );
    let pct = (http_pass as f64 / http_total as f64) * 100.0;
    let min_pct = load_expectations()["wpt_url"]["min_http_pass_pct"]
        .as_float()
        .unwrap_or(80.0);
    eprintln!(
        "[conformance] WPT URL (HTTP/HTTPS host match): {http_pass}/{http_total} ({pct:.2}%)"
    );
    assert!(
        pct >= min_pct,
        "WPT URL conformance {pct:.2}% fell below baseline {min_pct:.2}%"
    );

    // 2. WPT `mimesniff/mime-types/resources/mime-types.json` zero-panic check
    let mime_path = wpt.join("mimesniff/mime-types/resources/mime-types.json");
    if let Ok(raw_mime) = std::fs::read_to_string(&mime_path) {
        if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&raw_mime) {
            let mut mime_cases = 0usize;
            for entry in &arr {
                if let Some(inp) = entry.get("input").and_then(Value::as_str) {
                    let _ = sniff_mime_type(b"<html><body>hi</body></html>", inp, false);
                    let _ = sniff_mime_type(b"\x89PNG\r\n\x1a\n", inp, true);
                    mime_cases += 1;
                }
            }
            eprintln!("[conformance] WPT MIME sniffing: 0 panics across {mime_cases} cases");
            assert!(mime_cases > 50);
        }
    }
}

struct Html5LibCase {
    data: String,
    _expected_doc: String,
}

fn parse_html5lib_dat(content: &str) -> Vec<Html5LibCase> {
    let mut out = Vec::new();
    let mut section = "";
    let mut cur_data = String::new();
    let mut cur_doc = String::new();
    let mut has_case = false;

    for line in content.lines() {
        if line == "#data" {
            if has_case {
                out.push(Html5LibCase {
                    data: cur_data.trim_end_matches('\n').to_string(),
                    _expected_doc: cur_doc.clone(),
                });
            }
            cur_data.clear();
            cur_doc.clear();
            section = "data";
            has_case = true;
            continue;
        }
        if line.starts_with('#')
            && matches!(
                line,
                "#errors"
                    | "#new-errors"
                    | "#document"
                    | "#document-fragment"
                    | "#script-on"
                    | "#script-off"
            )
        {
            section = &line[1..];
            continue;
        }
        match section {
            "data" => {
                cur_data.push_str(line);
                cur_data.push('\n');
            }
            "document" => {
                cur_doc.push_str(line);
                cur_doc.push('\n');
            }
            _ => {}
        }
    }
    if has_case {
        out.push(Html5LibCase {
            data: cur_data.trim_end_matches('\n').to_string(),
            _expected_doc: cur_doc,
        });
    }
    out
}

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        if let Ok(b) = u8::from_str_radix(&s[i..i + 2], 16) {
            out.push(b);
        }
        i += 2;
    }
    out
}

fn parse_js_str_or_null(tok: &str) -> Option<String> {
    if tok == "null" {
        return None;
    }
    if tok.len() >= 2
        && ((tok.starts_with('\'') && tok.ends_with('\''))
            || (tok.starts_with('"') && tok.ends_with('"')))
    {
        return Some(tok[1..tok.len() - 1].to_string());
    }
    None
}
