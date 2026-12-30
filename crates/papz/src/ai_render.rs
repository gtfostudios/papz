//! Token-lean AI-compact CLI output renderers (`--ai`) following the
//! GTFO Agent-Readable CLI Output Standard v1.0 (`@papz` header + `#section[shown/total]` TSV +
//! optional `> omitted=N next="..."` receipt, zero ANSI, single-line sanitization).

use std::fmt::Write as _;

/// Default row cap in `--ai` mode (`--top 0` disables capping).
pub const DEFAULT_AI_TOP: usize = 25;

/// Resolve the effective row limit for `--ai` tables (`Some(0)` means uncapped).
#[inline]
pub fn effective_top(top: Option<usize>, total: usize) -> usize {
    match top {
        Some(0) => total,
        Some(n) => n.min(total),
        None => DEFAULT_AI_TOP.min(total),
    }
}

#[inline]
fn finite_f64(v: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

/// Strips ANSI CSI/OSC escape sequences and collapses `\t`, `\r`, `\n`, and control bytes
/// into a single ASCII space so untrusted page/process text can never spoof TSV columns
/// or inject terminal chrome.
pub fn sanitize_single_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut last_was_space = false;

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // Strip ANSI CSI (`ESC [ ... final`) or OSC (`ESC ] ... BEL/ST`) sequences.
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            if !out.is_empty() && !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
            continue;
        }

        if ch == '\t' || ch == '\r' || ch == '\n' || ch.is_control() || ch == ' ' {
            if !out.is_empty() && !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(ch);
            last_was_space = false;
        }
    }

    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Sanitizes a TSV cell and applies 60/40 middle-truncation (`head~tail`) if it exceeds `max_chars`.
/// Empty cells emit `-`.
pub fn format_tsv_cell(raw: &str, max_chars: usize) -> String {
    let clean = sanitize_single_line(raw);
    if clean.is_empty() {
        return "-".to_string();
    }
    middle_truncate_clean(&clean, max_chars)
}

/// Sanitizes a `@papz` scalar token (`k=v`) by replacing whitespace with `_` and applying
/// 60/40 middle-truncation (`head~tail`). Empty values emit `-`.
pub fn format_scalar(raw: &str, max_chars: usize) -> String {
    let clean = sanitize_single_line(raw);
    if clean.is_empty() {
        return "-".to_string();
    }
    let no_spaces = clean.replace(' ', "_");
    middle_truncate_clean(&no_spaces, max_chars)
}

fn middle_truncate_clean(clean: &str, max_chars: usize) -> String {
    let total = clean.chars().count();
    if total <= max_chars {
        return clean.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    if max_chars == 1 {
        return "~".to_string();
    }
    let budget = max_chars - 1;
    let head_len = (budget * 6) / 10;
    let tail_len = budget - head_len;
    let skip_len = total - head_len - tail_len;

    let mut out = String::with_capacity(max_chars + 4);
    let mut iter = clean.chars();
    for _ in 0..head_len {
        if let Some(ch) = iter.next() {
            out.push(ch);
        }
    }
    out.push('~');
    for ch in iter.skip(skip_len) {
        out.push(ch);
    }
    out
}

/// Format a single-line stderr error in `--ai` mode (`!err papz: <cause> [hint: <fix>]`).
pub fn format_ai_error(cause: &str, hint: Option<&str>) -> String {
    let clean_cause = format_tsv_cell(cause, 240);
    match hint.map(sanitize_single_line).filter(|h| !h.is_empty()) {
        Some(h) => format!(
            "!err papz: {clean_cause} [hint: {}]",
            middle_truncate_clean(&h, 120)
        ),
        None => format!("!err papz: {clean_cause}"),
    }
}

/// Row describing one browser engine entry in `papz doctor --ai`.
#[derive(Debug, Clone)]
pub struct DoctorEngineRow {
    pub engine: &'static str,
    pub status: &'static str,
    pub version: Option<String>,
    pub path: Option<String>,
}

/// Structured telemetry payload for `papz doctor --ai`.
#[derive(Debug, Clone)]
pub struct DoctorAiData {
    pub ok: bool,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub browser: String,
    pub protocol: String,
    pub rss_mib: Option<f64>,
    pub handshake_ms: Option<u128>,
    pub quickjs_enabled: bool,
    pub relay_enabled: bool,
    pub relay_listening: bool,
    pub relay_port: Option<u16>,
    pub relay_profiles: usize,
    pub ffmpeg_ok: bool,
    pub has_h264: bool,
    pub has_vp9: bool,
    pub read_only: bool,
    pub attached: bool,
    pub live_error: Option<String>,
    pub engines: Vec<DoctorEngineRow>,
}

/// Render `papz doctor --ai` output.
pub fn render_doctor_ai(d: &DoctorAiData) -> String {
    let mut out = String::with_capacity(512);
    let rss_str = d
        .rss_mib
        .map(|v| format!("{:.1}", finite_f64(v)))
        .unwrap_or_else(|| "-".to_string());
    let hs_str = d
        .handshake_ms
        .map(|ms| ms.to_string())
        .unwrap_or_else(|| "-".to_string());
    let relay_state = if !d.relay_enabled {
        "off"
    } else if d.relay_listening {
        "listening"
    } else {
        "stopped"
    };
    let relay_port = d
        .relay_port
        .map(|p| p.to_string())
        .unwrap_or_else(|| "-".to_string());

    let _ = write!(
        out,
        "@papz cmd=doctor ok={} ver={} os={} arch={} engine={} proto={} rss_mib={} handshake_ms={} quickjs={} relay={} relay_port={} relay_profiles={} ffmpeg={} h264={} vp9={} read_only={} attached={}",
        d.ok,
        format_scalar(&d.version, 32),
        format_scalar(&d.os, 24),
        format_scalar(&d.arch, 24),
        format_scalar(&d.browser, 24),
        format_scalar(&d.protocol, 32),
        rss_str,
        hs_str,
        if d.quickjs_enabled { "on" } else { "off" },
        relay_state,
        relay_port,
        d.relay_profiles,
        if d.ffmpeg_ok { "ok" } else { "missing" },
        u8::from(d.has_h264),
        u8::from(d.has_vp9),
        u8::from(d.read_only),
        u8::from(d.attached),
    );
    if let Some(ref err) = d.live_error {
        let _ = write!(out, " live_err={}", format_scalar(err, 96));
    }
    out.push('\n');

    let total = d.engines.len();
    if total > 0 {
        let _ = writeln!(
            out,
            "#engines[{total}/{total}]\tengine\tstatus\tversion\tpath"
        );
        for row in &d.engines {
            let ver = row
                .version
                .as_deref()
                .map(|s| format_tsv_cell(s, 48))
                .unwrap_or_else(|| "-".to_string());
            let path = row
                .path
                .as_deref()
                .map(|s| format_tsv_cell(s, 96))
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(out, "{}\t{}\t{}\t{}", row.engine, row.status, ver, path);
        }
    }
    out
}

/// Summary row for a single route in `papz a11y --ai`.
#[derive(Debug, Clone)]
pub struct A11yAiRoute {
    pub route: String,
    pub status: &'static str,
    pub issues_count: usize,
}

/// Individual accessibility finding row in `papz a11y --ai`.
#[derive(Debug, Clone)]
pub struct A11yAiIssue {
    pub route: String,
    pub kind: String,
    pub element: String,
    pub message: String,
}

/// Render `papz a11y --ai` output.
pub fn render_a11y_ai(
    base_url: &str,
    routes: &[A11yAiRoute],
    issues: &[A11yAiIssue],
    top: Option<usize>,
) -> String {
    let mut out = String::with_capacity(512);
    let pass_cnt = routes.iter().filter(|r| r.status == "PASS").count();
    let warn_cnt = routes.iter().filter(|r| r.status == "WARN").count();
    let fail_cnt = routes.iter().filter(|r| r.status == "FAIL").count();
    let total_issues = issues.len();
    let overall = if fail_cnt > 0 {
        "fail"
    } else if total_issues > 0 || warn_cnt > 0 {
        "warn"
    } else {
        "pass"
    };

    let _ = writeln!(
        out,
        "@papz cmd=a11y status={} routes={} pass={} warn={} fail={} issues={} base={}",
        overall,
        routes.len(),
        pass_cnt,
        warn_cnt,
        fail_cnt,
        total_issues,
        format_scalar(base_url, 96)
    );

    if !routes.is_empty() {
        let shown_routes = effective_top(top, routes.len());
        let _ = writeln!(
            out,
            "#routes[{}/{}]\troute\tstatus\tissues",
            shown_routes,
            routes.len()
        );
        for r in routes.iter().take(shown_routes) {
            let _ = writeln!(
                out,
                "{}\t{}\t{}",
                format_tsv_cell(&r.route, 64),
                r.status,
                r.issues_count
            );
        }
        let omitted_routes = routes.len().saturating_sub(shown_routes);
        if omitted_routes > 0 {
            let _ = writeln!(
                out,
                "> omitted={omitted_routes} next=\"papz a11y --ai --top {}\"",
                routes.len()
            );
        }
    }

    if total_issues > 0 {
        let shown_issues = effective_top(top, total_issues);
        let _ = writeln!(
            out,
            "#issues[{shown_issues}/{total_issues}]\troute\tkind\telement\tmessage"
        );
        for issue in issues.iter().take(shown_issues) {
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}",
                format_tsv_cell(&issue.route, 64),
                format_tsv_cell(&issue.kind, 32),
                format_tsv_cell(&issue.element, 64),
                format_tsv_cell(&issue.message, 96),
            );
        }
        let omitted_issues = total_issues.saturating_sub(shown_issues);
        if omitted_issues > 0 {
            let _ = writeln!(
                out,
                "> omitted={omitted_issues} next=\"papz a11y --ai --top {total_issues}\""
            );
        }
    }

    out
}

/// One route/viewport entry for `papz visual-regression --ai`.
#[derive(Debug, Clone)]
pub struct VisualAiRow {
    pub route: String,
    pub viewport: String,
    pub overflow: &'static str,
    pub ssim_pct: Option<f64>,
    pub ssim_state: String,
    pub errors: usize,
    pub status: &'static str,
}

/// Render `papz visual-regression --ai` output.
pub fn render_visual_regression_ai(
    out_dir: &str,
    ssim_threshold: f64,
    rows: &[VisualAiRow],
    top: Option<usize>,
) -> String {
    let mut out = String::with_capacity(512);
    let pass_cnt = rows.iter().filter(|r| r.status == "PASS").count();
    let warn_cnt = rows.iter().filter(|r| r.status == "WARN").count();
    let fail_cnt = rows.iter().filter(|r| r.status == "FAIL").count();
    let overall = if fail_cnt > 0 {
        "fail"
    } else if warn_cnt > 0 {
        "warn"
    } else {
        "pass"
    };

    let _ = writeln!(
        out,
        "@papz cmd=visual-regression status={} checks={} pass={} warn={} fail={} ssim_min={:.1}% out_dir={}",
        overall,
        rows.len(),
        pass_cnt,
        warn_cnt,
        fail_cnt,
        finite_f64(ssim_threshold) * 100.0,
        format_scalar(out_dir, 96)
    );

    if !rows.is_empty() {
        let shown = effective_top(top, rows.len());
        let _ = writeln!(
            out,
            "#checks[{shown}/{}]\troute\tviewport\toverflow\tssim%\terrors\tstatus",
            rows.len()
        );
        for row in rows.iter().take(shown) {
            let ssim_cell = match row.ssim_pct {
                Some(pct) => format!("{:.1}", finite_f64(pct)),
                None => format_tsv_cell(&row.ssim_state, 16),
            };
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}",
                format_tsv_cell(&row.route, 64),
                format_tsv_cell(&row.viewport, 24),
                row.overflow,
                ssim_cell,
                row.errors,
                row.status
            );
        }
        let omitted = rows.len().saturating_sub(shown);
        if omitted > 0 {
            let _ = writeln!(
                out,
                "> omitted={omitted} next=\"papz visual-regression --ai --top {}\"",
                rows.len()
            );
        }
    }

    out
}

/// One `(engine, route, viewport)` row for `papz responsive-audit --ai`.
#[derive(Debug, Clone)]
pub struct ResponsiveAiCheck {
    pub engine: String,
    pub route: String,
    pub viewport: String,
    pub width: u64,
    pub height: u64,
    pub overflow_px: Option<u64>,
    pub chrome_pct: Option<f64>,
    pub errors: usize,
    pub warnings: usize,
    pub status: &'static str,
    pub detail: String,
}

/// Render `papz responsive-audit --ai` output.
pub fn render_responsive_audit_ai(
    base_url: &str,
    user: &str,
    engine_count: usize,
    route_count: usize,
    checks: &[ResponsiveAiCheck],
    top: Option<usize>,
) -> String {
    let mut out = String::with_capacity(512);
    let pass_cnt = checks.iter().filter(|c| c.status == "PASS").count();
    let warn_cnt = checks.iter().filter(|c| c.status == "WARN").count();
    let fail_cnt = checks.iter().filter(|c| c.status == "FAIL").count();
    let total_errors: usize = checks.iter().map(|c| c.errors).sum();
    let total_warnings: usize = checks.iter().map(|c| c.warnings).sum();
    let overall = if fail_cnt > 0 || total_errors > 0 {
        "fail"
    } else if warn_cnt > 0 || total_warnings > 0 {
        "warn"
    } else {
        "pass"
    };

    let _ = writeln!(
        out,
        "@papz cmd=responsive-audit status={} engines={} routes={} checks={} pass={} warn={} fail={} errors={} warnings={} user={} base={}",
        overall,
        engine_count,
        route_count,
        checks.len(),
        pass_cnt,
        warn_cnt,
        fail_cnt,
        total_errors,
        total_warnings,
        format_scalar(user, 32),
        format_scalar(base_url, 96)
    );

    if !checks.is_empty() {
        let shown = effective_top(top, checks.len());
        let _ = writeln!(
            out,
            "#checks[{shown}/{}]\tengine\troute\tviewport\tsize_px\toverflow_px\tchrome%\terrors\twarnings\tstatus\tdetail",
            checks.len()
        );
        for c in checks.iter().take(shown) {
            let overflow = c
                .overflow_px
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string());
            let chrome = c
                .chrome_pct
                .map(|v| format!("{:.1}", finite_f64(v)))
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}x{}\t{}\t{}\t{}\t{}\t{}\t{}",
                format_tsv_cell(&c.engine, 16),
                format_tsv_cell(&c.route, 48),
                format_tsv_cell(&c.viewport, 20),
                c.width,
                c.height,
                overflow,
                chrome,
                c.errors,
                c.warnings,
                c.status,
                format_tsv_cell(&c.detail, 96),
            );
        }
        let omitted = checks.len().saturating_sub(shown);
        if omitted > 0 {
            let _ = writeln!(
                out,
                "> omitted={omitted} next=\"papz responsive-audit --ai --top {}\"",
                checks.len()
            );
        }
    }

    out
}

/// Receipt payload for `papz shot --ai`.
#[derive(Debug, Clone)]
pub struct ShotAiData {
    pub url: String,
    pub width: u32,
    pub height: u32,
    pub full_page: bool,
    pub bytes: u64,
    pub out_path: String,
}

/// Render `papz shot --ai` single-line receipt.
pub fn render_shot_ai(d: &ShotAiData) -> String {
    format!(
        "@papz cmd=shot status=ok url={} size_px={}x{} full_page={} bytes={} out={}\n",
        format_scalar(&d.url, 96),
        d.width,
        d.height,
        u8::from(d.full_page),
        d.bytes,
        format_scalar(&d.out_path, 96),
    )
}

/// Receipt payload for `papz pair --ai`.
#[derive(Debug, Clone)]
pub struct PairAiData {
    pub code: String,
    pub port: u16,
    pub ttl_secs: u64,
}

/// Render `papz pair --ai` single-line receipt.
pub fn render_pair_ai(d: &PairAiData) -> String {
    format!(
        "@papz cmd=pair status=ok code={} url=ws://127.0.0.1:{}/extension ttl_s={}\n",
        format_scalar(&d.code, 32),
        d.port,
        d.ttl_secs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_tsv_well_formed(output: &str) {
        assert!(
            !output.contains('\x1b'),
            "output must not contain ANSI escapes"
        );
        let mut expected_cols: Option<usize> = None;
        for line in output.lines() {
            if line.starts_with('@') || line.starts_with('>') {
                expected_cols = None;
                continue;
            }
            if let Some(rest) = line.strip_prefix('#') {
                let mut parts = rest.split('\t');
                let _header_meta = parts.next().expect("section header");
                let cols = parts.count();
                assert!(
                    cols > 0,
                    "schema header must have tab-delimited columns: {line}"
                );
                expected_cols = Some(cols);
                continue;
            }
            if let Some(cols) = expected_cols {
                assert_eq!(
                    line.split('\t').count(),
                    cols,
                    "data row column count mismatch: {line}"
                );
            }
        }
    }

    #[test]
    fn sanitizes_control_bytes_tabs_newlines_and_ansi_to_single_space() {
        let dirty = "\x1b[31mERR\x1b[0m\tcol2\r\nline2\x00\x07tail";
        assert_eq!(format_tsv_cell(dirty, 128), "ERR col2 line2 tail");
        assert_eq!(format_tsv_cell("   \t\r\n\x00  ", 32), "-");
        assert_eq!(format_tsv_cell("", 32), "-");
    }

    #[test]
    fn middle_truncates_60_40_preserving_head_and_tail() {
        let long_path = "/usr/local/very/deeply/nested/browser/binary/chrome-headless-shell";
        let truncated = format_tsv_cell(long_path, 30);
        assert_eq!(truncated.chars().count(), 30);
        assert!(truncated.contains('~'));
        assert!(truncated.starts_with("/usr/local/very/d"));
        assert!(truncated.ends_with("dless-shell"));
        // 60/40 split: budget=29 => head=17, tail=12
        let (head, tail) = truncated.split_once('~').expect("tilde separator");
        assert_eq!(head.chars().count(), 17);
        assert_eq!(tail.chars().count(), 12);
    }

    #[test]
    fn formats_single_line_ai_error() {
        let err = format_ai_error(
            "\x1b[31mFailed\x1b[0m\nwith\tmultiline\r\ndetail",
            Some("pass --browser builtin\ninstead"),
        );
        assert!(!err.contains('\n'));
        assert!(!err.contains('\t'));
        assert!(!err.contains('\x1b'));
        assert_eq!(
            err,
            "!err papz: Failed with multiline detail [hint: pass --browser builtin instead]"
        );
    }

    #[test]
    fn renders_doctor_ai_with_units_and_engine_table() {
        let out = render_doctor_ai(&DoctorAiData {
            ok: true,
            version: "0.2.2".to_string(),
            os: "linux".to_string(),
            arch: "aarch64".to_string(),
            browser: "builtin".to_string(),
            protocol: "in-process".to_string(),
            rss_mib: Some(8.7654),
            handshake_ms: Some(3),
            quickjs_enabled: true,
            relay_enabled: true,
            relay_listening: false,
            relay_port: Some(19222),
            relay_profiles: 2,
            ffmpeg_ok: true,
            has_h264: true,
            has_vp9: false,
            read_only: false,
            attached: false,
            live_error: None,
            engines: vec![
                DoctorEngineRow {
                    engine: "builtin",
                    status: "ok",
                    version: Some("0.2.2".to_string()),
                    path: Some("builtin".to_string()),
                },
                DoctorEngineRow {
                    engine: "chromium",
                    status: "missing",
                    version: None,
                    path: None,
                },
            ],
        });
        assert_tsv_well_formed(&out);
        assert!(out.starts_with("@papz cmd=doctor ok=true ver=0.2.2 "));
        assert!(out.contains("rss_mib=8.8 "));
        assert!(out.contains("#engines[2/2]\tengine\tstatus\tversion\tpath\n"));
        assert!(out.contains("chromium\tmissing\t-\t-\n"));
    }

    #[test]
    fn renders_a11y_empty_zero_issues_and_bounded_omission_receipt() {
        let empty = render_a11y_ai("http://localhost:3000", &[], &[], None);
        assert_eq!(
            empty,
            "@papz cmd=a11y status=pass routes=0 pass=0 warn=0 fail=0 issues=0 base=http://localhost:3000\n"
        );

        let routes = vec![A11yAiRoute {
            route: "/dashboard".to_string(),
            status: "WARN",
            issues_count: 30,
        }];
        let issues: Vec<A11yAiIssue> = (0..30)
            .map(|i| A11yAiIssue {
                route: "/dashboard".to_string(),
                kind: "IMG_NO_ALT".to_string(),
                element: format!("<img id=\"p{i}\"\talt-missing>"),
                message: format!("Image {i}\nmissing alt"),
            })
            .collect();

        // Default cap = 25
        let capped = render_a11y_ai("http://localhost:3000", &routes, &issues, None);
        assert_tsv_well_formed(&capped);
        assert!(capped.contains("#issues[25/30]\troute\tkind\telement\tmessage\n"));
        assert!(capped.contains("> omitted=5 next=\"papz a11y --ai --top 30\"\n"));

        // `--top 0` disables cap
        let uncapped = render_a11y_ai("http://localhost:3000", &routes, &issues, Some(0));
        assert_tsv_well_formed(&uncapped);
        assert!(uncapped.contains("#issues[30/30]\troute\tkind\telement\tmessage\n"));
        assert!(!uncapped.contains("> omitted="));
    }

    #[test]
    fn renders_visual_regression_and_responsive_audit_with_omission_and_zero_receipts() {
        let empty_vis = render_visual_regression_ai("reports/screenshots", 0.985, &[], None);
        assert_eq!(
            empty_vis,
            "@papz cmd=visual-regression status=pass checks=0 pass=0 warn=0 fail=0 ssim_min=98.5% out_dir=reports/screenshots\n"
        );

        let rows: Vec<VisualAiRow> = (0..5)
            .map(|i| VisualAiRow {
                route: format!("/page/{i}"),
                viewport: "desktop".to_string(),
                overflow: if i == 0 { "leak" } else { "ok" },
                ssim_pct: Some(99.123),
                ssim_state: "99.1".to_string(),
                errors: usize::from(i == 0),
                status: if i == 0 { "FAIL" } else { "PASS" },
            })
            .collect();
        let vis = render_visual_regression_ai("reports/shots", 0.985, &rows, Some(2));
        assert_tsv_well_formed(&vis);
        assert!(vis.contains("#checks[2/5]\troute\tviewport\toverflow\tssim%\terrors\tstatus\n"));
        assert!(vis.contains("/page/0\tdesktop\tleak\t99.1\t1\tFAIL\n"));
        assert!(vis.contains("> omitted=3 next=\"papz visual-regression --ai --top 5\"\n"));

        let checks = vec![ResponsiveAiCheck {
            engine: "builtin".to_string(),
            route: "/".to_string(),
            viewport: "phone".to_string(),
            width: 375,
            height: 812,
            overflow_px: Some(0),
            chrome_pct: Some(18.44),
            errors: 0,
            warnings: 1,
            status: "WARN",
            detail: "WARN:tall\theader\n120px".to_string(),
        }];
        let resp =
            render_responsive_audit_ai("http://localhost:3000", "anonymous", 1, 1, &checks, None);
        assert_tsv_well_formed(&resp);
        assert!(resp.contains("@papz cmd=responsive-audit status=warn engines=1 routes=1 checks=1 pass=0 warn=1 fail=0 errors=0 warnings=1 user=anonymous base=http://localhost:3000\n"));
        assert!(resp
            .contains("builtin\t/\tphone\t375x812\t0\t18.4\t0\t1\tWARN\tWARN:tall header 120px\n"));
    }

    #[test]
    fn renders_shot_and_pair_receipts() {
        let shot = render_shot_ai(&ShotAiData {
            url: "http://localhost:3000/hello world".to_string(),
            width: 1280,
            height: 900,
            full_page: false,
            bytes: 12345,
            out_path: "/tmp/out.png".to_string(),
        });
        assert_eq!(
            shot,
            "@papz cmd=shot status=ok url=http://localhost:3000/hello_world size_px=1280x900 full_page=0 bytes=12345 out=/tmp/out.png\n"
        );
        let pair = render_pair_ai(&PairAiData {
            code: "ABCD-EFGH".to_string(),
            port: 19222,
            ttl_secs: 600,
        });
        assert_eq!(
            pair,
            "@papz cmd=pair status=ok code=ABCD-EFGH url=ws://127.0.0.1:19222/extension ttl_s=600\n"
        );
    }
}
