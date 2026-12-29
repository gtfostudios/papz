//! Defensive security primitives for `papz`: constant-time comparison, domain-separated
//! BLAKE3 Merkle subtree hashes (for `O(changed_subtrees)` ARIA snapshot diffing),
//! crash-safe atomic file writes, and UTF-8-safe control/bidi character scrubbing.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use subtle::ConstantTimeEq;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const MERKLE_LEAF_PREFIX: &[u8] = b"\x00papz-dom-leaf-v1:";
const MERKLE_BRANCH_PREFIX: &[u8] = b"\x01papz-dom-node-v1:";

/// Constant-time byte slice equality (prevents timing side channels on relay Bearer tokens).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Raw 32-byte BLAKE3 digest.
#[must_use]
pub fn blake3_digest(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Domain-separated RFC-6962-style leaf digest (`0x00` prefix) for DOM text/attribute leaves.
#[must_use]
pub fn merkle_leaf_hash(payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MERKLE_LEAF_PREFIX);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Domain-separated internal node digest (`0x01` prefix) combining an element header with child hashes.
#[must_use]
pub fn merkle_branch_hash(header: &[u8], children: &[[u8; 32]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MERKLE_BRANCH_PREFIX);
    hasher.update(&(header.len() as u32).to_le_bytes());
    hasher.update(header);
    for child in children {
        hasher.update(child);
    }
    *hasher.finalize().as_bytes()
}

/// Writes `bytes` to a unique sibling `.tmp` file (`O_CREAT | O_EXCL`), fsyncs, sets `0600`
/// when `private_mode` is true on Unix, and atomically renames over `target`.
///
/// # Errors
/// Returns `io::Error` if parent directory creation, temp write, fsync, or atomic rename fails.
pub fn atomic_write_file(target: &Path, bytes: &[u8], private_mode: bool) -> io::Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let pid = std::process::id();

    let (mut file, tmp_path) = loop {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private_mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private_mode;

        match opts.open(&candidate) {
            Ok(f) => break (f, candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };

    if let Err(err) = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()
    })() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Strips ASCII control characters (except `\n` and `\t`), Unicode bidi override codepoints,
/// Unicode Tag block ASCII-smuggling codepoints (`U+E0000..=U+E007F`), and zero-width invisible
/// formatters (Trojan-Source / OWASP LLM01 prompt-injection defense), truncating cleanly on a
/// UTF-8 char boundary.
#[must_use]
pub fn scrub_untrusted_text(input: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    for ch in input.chars() {
        if is_invisible_injection_char(ch) || (ch.is_control() && ch != '\n' && ch != '\t') {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

const fn is_invisible_injection_char(ch: char) -> bool {
    matches!(
        ch,
        // BiDi overrides & isolates (Trojan Source)
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            // Unicode Tag block (U+E0000..=U+E007F — invisible LLM ASCII smuggling)
            | '\u{E0000}'..='\u{E007F}'
            // Zero-width formatters, BOM, soft hyphen, invisible math operators
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
            | '\u{00AD}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_leaf_and_branch_are_domain_separated() {
        let leaf = merkle_leaf_hash(b"button:Submit");
        let branch = merkle_branch_hash(b"button:Submit", &[]);
        assert_ne!(leaf, branch);
        assert!(ct_eq(&leaf, &merkle_leaf_hash(b"button:Submit")));
        assert!(!ct_eq(&leaf, &branch));
    }

    #[test]
    fn atomic_write_persists_cleanly_and_scrubs_multibyte_utf8() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.toml");
        atomic_write_file(&path, b"mode = \"code\"\n", true).expect("write");
        assert_eq!(
            fs::read_to_string(&path).expect("read"),
            "mode = \"code\"\n"
        );

        let scrubbed = scrub_untrusted_text("Hello\x00\u{202E}World café", 14);
        assert!(!scrubbed.contains('\0'));
        assert!(!scrubbed.contains('\u{202E}'));
        assert!(scrubbed.starts_with("HelloWorld"));
    }
}
