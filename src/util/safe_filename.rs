//! Safe file names for received files.
//!
//! A received file's name is decrypted from what the sender supplied, so it is untrusted: it can
//! hold path separators, control characters or names that Windows reserves. [`sanitize_filename`]
//! turns any name into a single path segment that is safe to join to a directory of the caller's
//! choosing. The rules are pinned by the shared `safe-filename-vectors.json` every SDK carries.

use super::filename_check::is_control;

/// Maximum UTF-8 bytes of a safe file name.
const MAX_FILENAME_BYTES: usize = 255;

/// Longest extension, in UTF-8 bytes including the dot, kept when a name is cut.
const MAX_EXTENSION_BYTES: usize = 32;

const FALLBACK_FILENAME: &str = "file";

const WINDOWS_INVALID: [char; 7] = ['<', '>', ':', '"', '|', '?', '*'];

const RESERVED_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

fn trim_end_spaces_and_dots(value: &str) -> &str {
    value.trim_end_matches([' ', '.'])
}

/// Whether the stem before the first dot, trailing spaces removed and ASCII letters uppercased,
/// is a Windows reserved device name.
fn is_reserved(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    RESERVED_NAMES.contains(&upper.as_str())
}

/// Longest prefix of whole characters whose UTF-8 form fits in `max_bytes`.
fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    let mut used = 0usize;
    let mut end = 0usize;
    for ch in value.chars() {
        let size = ch.len_utf8();
        if used.saturating_add(size) > max_bytes {
            break;
        }
        used = used.saturating_add(size);
        end = end.saturating_add(size);
    }
    value.get(..end).unwrap_or_default()
}

/// Caps the name at `max_bytes`, keeping an extension of up to 32 bytes.
fn cap_length(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_owned();
    }
    let (stem, extension) = match name.rfind('.') {
        Some(dot) if dot > 0 => {
            let candidate = name.get(dot..).unwrap_or_default();
            if candidate.len() <= MAX_EXTENSION_BYTES {
                (name.get(..dot).unwrap_or_default(), candidate)
            } else {
                (name, "")
            }
        }
        _ => (name, ""),
    };
    let stem = trim_end_spaces_and_dots(truncate_utf8(
        stem,
        max_bytes.saturating_sub(extension.len()),
    ));
    format!("{stem}{extension}")
}

/// Turns an untrusted file name into a safe single path segment.
///
/// Rules, applied in order:
/// 1. Keep only the part after the last `/` or `\`.
/// 2. Remove control characters (U+0000 to U+001F and U+007F).
/// 3. Replace the characters Windows does not allow (`< > : " | ? *`) with `_`.
/// 4. Trim leading and trailing spaces, and trailing dots.
/// 5. Cap the name at 255 UTF-8 bytes, keeping an extension of up to 32 bytes and never
///    splitting a character.
/// 6. Use `file` for an empty result, and prefix `_` to `.`, `..`, and Windows reserved device
///    names (CON, PRN, AUX, NUL, COM1 to COM9, LPT1 to LPT9, in any case, with or without an
///    extension).
///
/// The result is never empty, holds no path separator, and is at most 255 UTF-8 bytes. It is a
/// name only: join it to a directory you chose.
///
/// # Examples
///
/// ```
/// use capsara_sdk::sanitize_filename;
///
/// assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
/// assert_eq!(sanitize_filename("report: final?.pdf"), "report_ final_.pdf");
/// assert_eq!(sanitize_filename("CON"), "_CON");
/// assert_eq!(sanitize_filename("   "), "file");
/// ```
#[must_use]
pub fn sanitize_filename(name: &str) -> String {
    let after_separator = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut result = String::with_capacity(after_separator.len());
    for ch in after_separator.chars() {
        if is_control(u32::from(ch)) {
            continue;
        }
        result.push(if WINDOWS_INVALID.contains(&ch) {
            '_'
        } else {
            ch
        });
    }
    let trimmed = trim_end_spaces_and_dots(result.trim_start_matches(' '));
    let capped = cap_length(trimmed, MAX_FILENAME_BYTES);

    if capped.is_empty() {
        return FALLBACK_FILENAME.to_owned();
    }
    if capped == "." || capped == ".." || is_reserved(&capped) {
        return format!(
            "_{}",
            cap_length(&capped, MAX_FILENAME_BYTES.saturating_sub(1))
        );
    }
    capped
}

#[cfg(test)]
// reason: test code opts back into unwrap and indexing
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use serde_json::Value;

    use super::sanitize_filename;

    fn vectors() -> Vec<Value> {
        let file: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/safe-filename-vectors.json"
        ))
        .unwrap();
        file["vectors"].as_array().unwrap().clone()
    }

    #[test]
    fn every_shared_vector_gives_its_expected_name() {
        let vectors = vectors();
        assert!(vectors.len() >= 25);
        for vector in &vectors {
            let input = vector["input"].as_str().unwrap();
            let expected = vector["expected"].as_str().unwrap();
            assert_eq!(sanitize_filename(input), expected, "{}", vector["name"]);
        }
    }

    #[test]
    fn every_result_stays_inside_the_target_directory() {
        for vector in vectors() {
            let safe = sanitize_filename(vector["input"].as_str().unwrap());
            assert_ne!(safe, "");
            assert!(!safe.contains(['/', '\\']), "{safe}");
            assert!(safe.len() <= 255, "{safe}");
            assert_ne!(safe, ".");
            assert_ne!(safe, "..");
            assert!(
                !safe.chars().any(|c| u32::from(c) <= 0x1f || c == '\u{7f}'),
                "{safe}"
            );
        }
    }

    #[test]
    fn long_names_keep_a_short_extension_and_never_split_a_character() {
        let long = format!("{}.pdf", "a".repeat(300));
        let safe = sanitize_filename(&long);
        assert_eq!(safe.len(), 255);
        assert_eq!(
            std::path::Path::new(&safe)
                .extension()
                .and_then(|e| e.to_str()),
            Some("pdf")
        );
        let wide = "\u{65e5}".repeat(100);
        let safe = sanitize_filename(&wide);
        assert_eq!(safe.len(), 255);
        assert_eq!(safe.chars().count(), 85);
        let huge_extension = format!("x.{}", "e".repeat(40));
        let safe = sanitize_filename(&format!("{}{huge_extension}", "a".repeat(300)));
        assert_eq!(safe.len(), 255);
        assert!(
            !safe.contains('.'),
            "{safe}: an extension over 32 bytes is not kept"
        );
    }
}
