use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

/// Securely wipes a mutable byte slice in-place using volatile writes and a
/// compiler fence so the optimizer cannot elide the zeroization.
pub fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusively borrowed `&mut u8`.
        unsafe {
            ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Fixed-size stack buffer whose contents are zeroized on drop.
pub struct ZeroizingBuffer<const N: usize>([u8; N]);

impl<const N: usize> ZeroizingBuffer<N> {
    pub fn new() -> Self {
        Self([0u8; N])
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const N: usize> Drop for ZeroizingBuffer<N> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Heap-allocated byte vector whose active buffer is zeroized on drop.
/// Callers reading sensitive data should pre-allocate with `with_capacity`
/// to avoid reallocation leaving unzeroized copies behind.
pub struct ZeroizingVec(Vec<u8>);

impl ZeroizingVec {
    pub fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Drop for ZeroizingVec {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Constant-time equality check for equal-length cryptographic digests/tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }

    let mut volatile_diff = diff;
    // SAFETY: `&mut volatile_diff` is a valid, aligned local variable.
    unsafe {
        ptr::write_volatile(&mut volatile_diff, diff);
    }
    compiler_fence(Ordering::SeqCst);
    // SAFETY: `&volatile_diff` is a valid, aligned local variable.
    let final_diff = unsafe { ptr::read_volatile(&volatile_diff) };
    final_diff == 0
}

/// Returns true if `c` is a control character, bidi override/isolate, or
/// non-ASCII line separator that could forge log entries or inject terminal
/// escape sequences.
fn is_unsafe_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Sanitizes untrusted text for safe single-line logging and terminal display.
/// Escapes control characters and Unicode bidi overrides, and truncates to at
/// most `max_chars` characters without panicking on UTF-8 boundaries.
pub fn sanitize_untrusted_text(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }

    let mut out = String::with_capacity(input.len().min(max_chars));
    let mut emitted_chars: usize = 0;

    for c in input.chars() {
        let escaped = if c == '\t' {
            " ".to_string()
        } else if c == '\r' {
            "\\r".to_string()
        } else if c == '\n' {
            "\\n".to_string()
        } else if c == '\0' {
            "\\0".to_string()
        } else if is_unsafe_display_char(c) {
            let code = c as u32;
            if code <= 0xFF {
                format!("\\x{:02x}", code)
            } else {
                format!("\\u{{{:x}}}", code)
            }
        } else {
            // Single safe character fast path.
            if emitted_chars >= max_chars {
                return append_truncation_marker(out, max_chars);
            }
            out.push(c);
            emitted_chars += 1;
            continue;
        };

        let esc_len = escaped.chars().count();
        if emitted_chars.saturating_add(esc_len) > max_chars {
            return append_truncation_marker(out, max_chars);
        }
        out.push_str(&escaped);
        emitted_chars += esc_len;
    }

    out
}

fn append_truncation_marker(s: String, max_chars: usize) -> String {
    if max_chars <= 3 {
        return ".".repeat(max_chars);
    }
    let keep = max_chars - 3;
    let mut truncated: String = s.chars().take(keep).collect();
    truncated.push_str("...");
    truncated
}

/// Safely extracts at most `max_chars` Unicode scalar values from `input`,
/// avoiding byte-index slicing panics on short or multi-byte UTF-8 strings.
pub fn safe_prefix(input: &str, max_chars: usize) -> String {
    input.chars().take(max_chars).collect()
}

fn is_sensitive_key(raw_key: &str) -> bool {
    let normalized = raw_key.trim_start_matches('-').to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }

    const SENSITIVE_SUBSTRINGS: &[&str] = &[
        "pass",
        "pwd",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api-key",
        "auth",
        "cred",
        "private_key",
        "private-key",
        "access_key",
        "access-key",
        "cookie",
        "session",
        "bearer",
        "jwt",
        "dsn",
    ];

    SENSITIVE_SUBSTRINGS
        .iter()
        .any(|needle| normalized.contains(needle))
}

fn is_sensitive_next_value_flag(arg: &str) -> bool {
    if !arg.starts_with("--") {
        return false;
    }
    let key = arg.trim_start_matches('-');
    !key.contains('=') && is_sensitive_key(key)
}

fn redact_sensitive_header(arg: &str) -> Option<String> {
    let (hdr_name, _hdr_val) = arg.split_once(':')?;
    let lower = hdr_name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "api-key"
    ) {
        Some(format!("{}: [REDACTED]", hdr_name.trim()))
    } else {
        None
    }
}

fn redact_inline_auth_scheme(arg: &str) -> Option<String> {
    if let Some(hdr) = redact_sensitive_header(arg) {
        return Some(hdr);
    }
    let lower = arg.to_ascii_lowercase();
    if lower.starts_with("bearer ") && arg.len() > 7 {
        return Some("Bearer [REDACTED]".to_string());
    }
    if lower.starts_with("basic ") && arg.len() > 6 {
        return Some("Basic [REDACTED]".to_string());
    }
    None
}

fn redact_url_credentials(arg: &str) -> Option<String> {
    let scheme_end = arg.find("://")?;
    let after_scheme_idx = scheme_end + 3;
    let rest = &arg[after_scheme_idx..];
    let authority_end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let at_pos = authority.rfind('@')?;
    let userinfo = &authority[..at_pos];
    let host_and_tail = &rest[at_pos..];

    let redacted_userinfo = match userinfo.split_once(':') {
        Some((user, _pass)) => format!("{}:[REDACTED]", user),
        None => "[REDACTED]".to_string(),
    };

    Some(format!(
        "{}://{}{}",
        &arg[..scheme_end],
        redacted_userinfo,
        host_and_tail
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArgRedactionState {
    Normal,
    RedactNextArg,
    InspectNextHeader,
    InspectNextUserPass,
}

/// Parses raw NUL-separated `/proc/[pid]/cmdline` bytes, redacts common
/// credential patterns (flags, key=value args, auth headers, URL userinfo),
/// and sanitizes the result against terminal/log escape injection.
pub fn sanitize_and_redact_cmdline(raw_cmdline: &[u8], max_chars: usize) -> String {
    if raw_cmdline.is_empty() || max_chars == 0 {
        return String::new();
    }

    let mut state = ArgRedactionState::Normal;
    let mut sanitized_args: Vec<String> = Vec::new();
    let mut approx_chars: usize = 0;

    for raw_arg in raw_cmdline.split(|&b| b == 0) {
        if raw_arg.is_empty() {
            continue;
        }
        if approx_chars > max_chars.saturating_add(16) {
            break;
        }
        let arg_cow = String::from_utf8_lossy(raw_arg);
        let arg = arg_cow.as_ref();

        let processed = match state {
            ArgRedactionState::RedactNextArg => {
                state = ArgRedactionState::Normal;
                "[REDACTED]".to_string()
            }
            ArgRedactionState::InspectNextHeader => {
                state = ArgRedactionState::Normal;
                redact_sensitive_header(arg).unwrap_or_else(|| arg.to_string())
            }
            ArgRedactionState::InspectNextUserPass => {
                state = ArgRedactionState::Normal;
                match arg.split_once(':') {
                    Some((user, _)) => format!("{}:[REDACTED]", user),
                    None => "[REDACTED]".to_string(),
                }
            }
            ArgRedactionState::Normal => {
                if arg == "-H" || arg == "--header" {
                    state = ArgRedactionState::InspectNextHeader;
                    arg.to_string()
                } else if arg == "-u" || arg == "--user" {
                    state = ArgRedactionState::InspectNextUserPass;
                    arg.to_string()
                } else if is_sensitive_next_value_flag(arg) {
                    state = ArgRedactionState::RedactNextArg;
                    arg.to_string()
                } else if let Some((key, val)) = arg.split_once('=') {
                    if is_sensitive_key(key) {
                        format!("{}=[REDACTED]", key)
                    } else if key == "--user" || key == "-u" {
                        match val.split_once(':') {
                            Some((user, _)) => format!("{}={}:[REDACTED]", key, user),
                            None => format!("{}=[REDACTED]", key),
                        }
                    } else if let Some(url) = redact_url_credentials(arg) {
                        url
                    } else {
                        arg.to_string()
                    }
                } else if let Some(inline) = redact_inline_auth_scheme(arg) {
                    inline
                } else if let Some(url) = redact_url_credentials(arg) {
                    url
                } else {
                    arg.to_string()
                }
            }
        };

        approx_chars = approx_chars.saturating_add(processed.chars().count().saturating_add(1));
        sanitized_args.push(processed);
    }

    let joined = sanitized_args.join(" ");
    sanitize_untrusted_text(&joined, max_chars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn test_zeroize_bytes() {
        let mut secret = [0x41u8; 32];
        zeroize_bytes(&mut secret);
        assert!(secret.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_sanitize_escapes_control_and_bidi_chars() {
        let malicious = "\x1b[2J\x1b]52;c;ZXYpbA==\x07\r\nfake\u{202e}txt";
        let sanitized = sanitize_untrusted_text(malicious, 256);
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\u{202e}'));
        assert!(sanitized.contains("\\x1b"));
        // Sanitization must be idempotent.
        assert_eq!(sanitized, sanitize_untrusted_text(&sanitized, 256));
    }

    #[test]
    fn test_sanitize_truncates_utf8_safely() {
        let input = "🔒🔒🔒🔒🔒🔒🔒🔒🔒🔒";
        let out = sanitize_untrusted_text(input, 6);
        assert_eq!(out, "🔒🔒🔒...");
        assert_eq!(safe_prefix(input, 2), "🔒🔒");
        assert_eq!(safe_prefix("abc", 8), "abc");
    }

    #[test]
    fn test_cmdline_redaction_and_non_utf8() {
        let raw = b"curl\0-H\0Authorization: Bearer secret_jwt\0--api-key=sk-12345\0--token\0supersecret\0https://admin:p@ss@example.com/v1\0";
        let out = sanitize_and_redact_cmdline(raw, 512);
        assert!(!out.contains("secret_jwt"));
        assert!(!out.contains("sk-12345"));
        assert!(!out.contains("supersecret"));
        assert!(!out.contains("p@ss"));
        assert!(out.contains("Authorization: [REDACTED]"));
        assert!(out.contains("--api-key=[REDACTED]"));
        assert!(out.contains("--token [REDACTED]"));
        assert!(out.contains("https://admin:[REDACTED]@example.com/v1"));

        let non_utf8 = b"/tmp/\xffbin\0--host\010.0.0.1\0";
        let out_non_utf8 = sanitize_and_redact_cmdline(non_utf8, 256);
        assert!(out_non_utf8.contains("--host 10.0.0.1"));
    }
}
