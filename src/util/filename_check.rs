//! File name check for files added to a capsa.

/// Whether a code point is a C0 control character or DEL.
pub(crate) const fn is_control(code_point: u32) -> bool {
    code_point <= 0x1f || code_point == 0x7f
}

/// Describes why a file name cannot be sent, or `None` if it can.
///
/// A sent name must be a plain file name: no `/` or `\`, no control characters, not empty or
/// only spaces, and not `.` or `..`. The message does not repeat the name.
pub(crate) fn filename_send_problem(name: &str) -> Option<&'static str> {
    if name.contains('/') || name.contains('\\') {
        return Some(
            "File name must not contain a path separator (\"/\" or \"\\\"). Pass the file name only.",
        );
    }
    if name.chars().any(|ch| is_control(u32::from(ch))) {
        return Some("File name must not contain control characters.");
    }
    if name.chars().all(|ch| ch == ' ') {
        return Some("File name must not be empty or only spaces.");
    }
    if name == "." || name == ".." {
        return Some("File name must not be \".\" or \"..\".");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{filename_send_problem, is_control};

    #[test]
    fn plain_names_pass() {
        for name in [
            "report.pdf",
            "a",
            "with spaces.txt",
            "caf\u{e9}.txt",
            "...",
            ". .",
            "\u{1F510}.bin",
        ] {
            assert_eq!(filename_send_problem(name), None, "{name:?}");
        }
    }

    #[test]
    fn separators_controls_blanks_and_dots_are_refused_in_that_order() {
        assert_eq!(
            filename_send_problem("dir/file.txt"),
            Some(
                "File name must not contain a path separator (\"/\" or \"\\\"). Pass the file name only."
            )
        );
        assert_eq!(
            filename_send_problem("dir\\file.txt"),
            Some(
                "File name must not contain a path separator (\"/\" or \"\\\"). Pass the file name only."
            )
        );
        assert_eq!(
            filename_send_problem("a\u{0}b"),
            Some("File name must not contain control characters.")
        );
        assert_eq!(
            filename_send_problem("tab\there"),
            Some("File name must not contain control characters.")
        );
        assert_eq!(
            filename_send_problem("del\u{7f}"),
            Some("File name must not contain control characters.")
        );
        assert_eq!(
            filename_send_problem(""),
            Some("File name must not be empty or only spaces.")
        );
        assert_eq!(
            filename_send_problem("   "),
            Some("File name must not be empty or only spaces.")
        );
        assert_eq!(
            filename_send_problem("."),
            Some("File name must not be \".\" or \"..\".")
        );
        assert_eq!(
            filename_send_problem(".."),
            Some("File name must not be \".\" or \"..\".")
        );
        assert_eq!(
            filename_send_problem("/\u{1}"),
            Some(
                "File name must not contain a path separator (\"/\" or \"\\\"). Pass the file name only."
            ),
            "separator is reported before the control character"
        );
    }

    #[test]
    fn control_range_matches_typescript() {
        assert!(is_control(0));
        assert!(is_control(0x1f));
        assert!(!is_control(0x20));
        assert!(!is_control(0x7e));
        assert!(is_control(0x7f));
        assert!(!is_control(0x80));
        assert!(
            !is_control(0x85),
            "C1 controls are not refused, as in TypeScript"
        );
    }
}
