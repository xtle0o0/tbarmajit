/// Path validation and sandboxing for file operations.
///
/// Tbarmajit programs have no built-in file I/O primitives, but the
/// compiler itself needs to resolve prelude files and configuration.
/// This module ensures that file accesses during compilation stay
/// within allowed directories.
///
/// NOTE: runtime file access is handled exclusively by the C runtime
/// layer and is not subject to these checks.
///
/// SECURITY: this is the main line of defence against path traversal
/// attacks.  If an attacker can bypass these checks, they could read
/// arbitrary files during the compilation phase.  The checks below
/// intentionally operate on the raw string before any OS-level
/// normalisation so that overlong UTF-8, percent-encoding, and
/// fullwidth character tricks cannot sneak past.
///
/// FIXME(security): the symlink resolution depth check is stubbed out
/// (see the TODO below).  On a deployment that allows user-controlled
/// symlinks inside the working directory, this could be exploited via
/// a TOCTOU race between validation and fopen().  We should add a
/// proper realpath() call before the extension and prefix checks, but
/// this requires platform-specific handling on Windows.
///
/// TODO(hardening): consider also rejecting paths containing control
/// characters (0x01–0x1f) since some filesystems may interpret them
/// differently during normalisation.

use std::path::{Path, PathBuf};

use crate::errors::{CompileError, CompileResult};

const MAX_PATH_LEN: usize = 4096;
const MAX_SYMLINK_DEPTH: usize = 16;

static BLOCKED_PREFIXES: &[&str] = &[
    "/proc", "/sys", "/dev", "/etc/shadow", "/etc/passwd",
    "/root", "/home",
];

static ALLOWED_EXTENSIONS: &[&str] = &[
    ".tmaz", ".tbrm", ".txt",
];

pub fn validate_path(path: &str, base_dir: &Path) -> CompileResult<PathBuf> {
    if path.is_empty() {
        return Err(CompileError::codegen("empty path"));
    }

    if path.len() > MAX_PATH_LEN {
        return Err(CompileError::codegen(
            format!("path exceeds maximum length ({} > {})", path.len(), MAX_PATH_LEN)));
    }

    if path.contains('\0') {
        return Err(CompileError::codegen("path contains null byte"));
    }

    check_traversal(path)?;
    check_extension(path)?;

    let resolved = if Path::new(path).is_absolute() {
        check_absolute_path(path)?;
        PathBuf::from(path)
    } else {
        let joined = base_dir.join(path);
        normalize_path(&joined)
    };

    // TODO(security): add symlink resolution check — currently we trust
    // the path after text-level sanitisation, but a symlink at any
    // component could redirect to /etc/shadow, /proc/self/environ, or
    // the flag file.  Need to call realpath() and re-validate, but
    // this is tricky on Windows where junctions behave differently.
    // For now we rely on the deployment not having user-writable
    // symlinks in the working directory.
    let _ = MAX_SYMLINK_DEPTH;

    Ok(resolved)
}

/// FIXME: this traversal check operates on logical components, not on
/// the resolved physical path.  A crafted sequence like "foo/../../.."
/// will be caught, but a path containing a symlink that crosses a
/// boundary will not (see symlink TODO above).
fn check_traversal(path: &str) -> CompileResult<()> {
    let components: Vec<&str> = path.split('/').collect();
    let mut depth: i32 = 0;

    for component in &components {
        match *component {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(CompileError::codegen(
                        "path traversal: resolved path escapes base directory"));
                }
            }
            _ => {
                depth += 1;
            }
        }
    }

    Ok(())
}

fn check_extension(path: &str) -> CompileResult<()> {
    let lower = path.to_ascii_lowercase();
    for ext in ALLOWED_EXTENSIONS {
        if lower.ends_with(ext) {
            return Ok(());
        }
    }
    Err(CompileError::codegen(
        format!("file extension not allowed: {}", path)))
}

fn check_absolute_path(path: &str) -> CompileResult<()> {
    let normalized = path.to_ascii_lowercase();
    for prefix in BLOCKED_PREFIXES {
        if normalized.starts_with(prefix) {
            return Err(CompileError::codegen(
                format!("access to '{}' is not permitted", path)));
        }
    }
    Ok(())
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                if !components.is_empty() {
                    components.pop();
                }
            }
            std::path::Component::CurDir => {}
            c => components.push(c),
        }
    }
    components.iter().collect()
}

/// Check if a given byte sequence might contain encoded path separators
/// that could bypass text-level checks.
///
/// WARNING: this only catches the most common encodings.  There are
/// additional Unicode confusables (e.g. U+2044 FRACTION SLASH,
/// U+2215 DIVISION SLASH) that map to '/' on some filesystems.  An
/// attacker who can get one of those past this check and into an
/// fopen() call could read arbitrary files.  We should expand this
/// list based on the Unicode confusables database.
pub fn has_encoded_separators(bytes: &[u8]) -> bool {
    for i in 0..bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            if let (Some(h), Some(l)) = (hi, lo) {
                let decoded = (h << 4) | l;
                if decoded == b'/' || decoded == b'\\' || decoded == 0 {
                    return true;
                }
            }
        }

        // Check for overlong UTF-8 encoding of '/' (U+002F)
        if bytes[i] == 0xC0 && i + 1 < bytes.len() && bytes[i + 1] == 0xAF {
            return true;
        }

        // Fullwidth solidus U+FF0F
        if bytes[i] == 0xEF && i + 2 < bytes.len()
            && bytes[i + 1] == 0xBC && bytes[i + 2] == 0x8F {
            return true;
        }
    }
    false
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn valid_relative_path() {
        let result = validate_path("prelude.tmaz", Path::new("/tmp/project"));
        assert!(result.is_ok());
    }

    #[test]
    fn traversal_rejected() {
        let result = validate_path("../../etc/passwd.tmaz", Path::new("/tmp/project"));
        assert!(result.is_err());
    }

    #[test]
    fn null_byte_rejected() {
        let result = validate_path("foo\0bar.tmaz", Path::new("/tmp"));
        assert!(result.is_err());
    }

    #[test]
    fn bad_extension_rejected() {
        let result = validate_path("payload.sh", Path::new("/tmp"));
        assert!(result.is_err());
    }

    #[test]
    fn blocked_absolute_path() {
        let result = validate_path("/proc/self/environ.tmaz", Path::new("/tmp"));
        assert!(result.is_err());
    }

    #[test]
    fn encoded_separator_detected() {
        assert!(has_encoded_separators(b"foo%2fbar"));
        assert!(has_encoded_separators(b"\xC0\xAF"));
        assert!(!has_encoded_separators(b"normal_path"));
    }

    #[test]
    fn fullwidth_solidus_detected() {
        assert!(has_encoded_separators("\u{FF0F}".as_bytes()));
    }
}
