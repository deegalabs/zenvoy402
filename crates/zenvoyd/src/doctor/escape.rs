//! The one escape function for human doctor output (ADR-0028).
//!
//! Every string the doctor did not write itself (paths, account and group names, tool output,
//! file contents) can carry a newline, an ESC sequence or a bidi control. Printed raw, such a
//! string could forge a `PASS` line or rewrite the terminal. The human renderer passes every
//! field through [`escape`]; JSON output escapes everything outside printable ASCII on its own.

/// Escape everything outside printable ASCII. Backslash becomes `\\`, newline `\n`, carriage
/// return `\r`, tab `\t`; any other byte outside 0x20..=0x7e becomes `\xNN`. Non-ASCII text is
/// escaped byte by byte on purpose: it removes bidi and other invisible controls without a
/// Unicode table.
pub fn escape(s: &str) -> String {
    escape_bytes(s.as_bytes())
}

/// [`escape`] for raw bytes (file names and tool output need not be UTF-8).
pub fn escape_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_bytes_newlines_and_esc_are_escaped() {
        assert_eq!(escape("a\nPASS  X"), "a\\nPASS  X");
        assert_eq!(escape("\u{1b}[2J"), "\\x1b[2J");
        assert_eq!(escape("back\\slash"), "back\\\\slash");
        assert_eq!(escape("tab\there\r"), "tab\\there\\r");
        assert_eq!(escape("\u{7f}"), "\\x7f");
    }

    #[test]
    fn non_ascii_is_escaped_byte_by_byte_including_bidi_controls() {
        // U+202E RIGHT-TO-LEFT OVERRIDE
        assert_eq!(escape("a\u{202e}b"), "a\\xe2\\x80\\xaeb");
        assert_eq!(escape_bytes(&[0xff, b'x']), "\\xffx");
    }

    #[test]
    fn printable_ascii_is_unchanged() {
        let s = "/var/lib/zenvoy/testnet uid=998 mode=0700 (ok) #34";
        assert_eq!(escape(s), s);
    }

    #[test]
    fn escaped_output_never_contains_a_control_byte() {
        let all: Vec<u8> = (0u8..=255).collect();
        let e = escape_bytes(&all);
        assert!(e.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{e}");
    }
}
