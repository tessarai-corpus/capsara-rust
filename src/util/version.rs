//! SDK version information and the `User-Agent` every SDK sends in the same shape.

use crate::error::{Error, Result};

/// The crate version, sent as `X-SDK-Version` on every API request.
pub(crate) const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The SDK's name in the `User-Agent`.
pub(crate) const SDK_NAME: &str = "Capsara-SDK-rust";

/// The compiler that built the crate, recorded by `build.rs`.
const RUSTC_VERSION: &str = env!("CAPSARA_RUSTC_VERSION");

/// The operating system family every SDK names: `Windows`, `Linux`, `macOS`, or `unknown` for
/// anything else.
pub(crate) const OS_NAME: &str = if cfg!(target_os = "windows") {
    "Windows"
} else if cfg!(target_os = "linux") {
    "Linux"
} else if cfg!(target_os = "macos") {
    "macOS"
} else {
    "unknown"
};

/// A runtime token without the characters the `User-Agent` shape reserves (`;`, `(`, `)`, CR,
/// LF become `_`), trimmed; `unknown` when nothing is left.
fn runtime_token(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|ch| match ch {
            ';' | '(' | ')' | '\r' | '\n' => '_',
            other => other,
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "unknown".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// The default `User-Agent`: `Capsara-SDK-rust/<version> (Rust <rustc version>; <os>)`, the
/// same shape as `Capsara-SDK-typescript/<version> (Node.js <node version>; <os>)`.
pub(crate) fn default_user_agent() -> String {
    format!(
        "{SDK_NAME}/{SDK_VERSION} (Rust {}; {OS_NAME})",
        runtime_token(RUSTC_VERSION)
    )
}

/// The `User-Agent` with the caller's suffix, when one is set, after one space.
pub(crate) fn build_user_agent(suffix: Option<&str>) -> String {
    match suffix {
        Some(custom) if !custom.is_empty() => format!("{} {custom}", default_user_agent()),
        _ => default_user_agent(),
    }
}

/// Message of the `VALIDATION_ERROR` for a `User-Agent` the SDK will not send; the same text in
/// every SDK.
pub(crate) const INVALID_USER_AGENT_MESSAGE: &str = "The user agent must contain only printable ASCII characters (0x20-0x7E); control characters and non-ASCII characters cannot be sent in a header.";

/// Refuses a whole `User-Agent` the HTTP stack could refuse or that could inject a header, so the
/// check happens once at client construction and never at request time: every character must be
/// printable ASCII (`0x20..=0x7E`); a control character (CR, LF, HTAB, DEL, …) or a non-ASCII
/// character is refused.
///
/// # Errors
///
/// `VALIDATION_ERROR` (status 0) when the value holds a character outside printable ASCII.
pub(crate) fn assert_valid_user_agent(user_agent: &str) -> Result<()> {
    if user_agent
        .bytes()
        .any(|byte| !(0x20..=0x7e).contains(&byte))
    {
        return Err(Error::validation(INVALID_USER_AGENT_MESSAGE));
    }
    Ok(())
}

/// Refuses a custom `User-Agent` suffix by checking the whole `User-Agent` it would produce.
///
/// # Errors
///
/// `VALIDATION_ERROR` (status 0), see [`assert_valid_user_agent`].
pub(crate) fn assert_valid_user_agent_suffix(suffix: Option<&str>) -> Result<()> {
    assert_valid_user_agent(&build_user_agent(suffix))
}

#[cfg(test)]
// reason: test code opts back into unwrap and indexing
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use serde_json::Value;

    use super::{
        INVALID_USER_AGENT_MESSAGE, OS_NAME, SDK_NAME, SDK_VERSION, assert_valid_user_agent,
        assert_valid_user_agent_suffix, build_user_agent, default_user_agent, runtime_token,
    };

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/parity-vectors.json")).unwrap()
    }

    /// The shared pattern of the parity fixture,
    /// `^Capsara-SDK-(...|rust)/x.y.z \([^;()]+; (Windows|Linux|macOS|unknown)\)( .+)?$`,
    /// checked by hand for the `rust` alternative (the crate has no regex dependency).
    fn matches_shared_pattern(user_agent: &str) -> bool {
        let Some(rest) = user_agent.strip_prefix("Capsara-SDK-rust/") else {
            return false;
        };
        let Some((version, rest)) = rest.split_once(' ') else {
            return false;
        };
        // Three dot-separated runs of digits, then optionally `-` and one or more of
        // [0-9A-Za-z.]
        let version_ok = {
            let (numbers, pre_release) = match version.split_once('-') {
                Some((numbers, pre_release)) => (numbers, Some(pre_release)),
                None => (version, None),
            };
            let parts: Vec<&str> = numbers.split('.').collect();
            parts.len() == 3
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                && pre_release.is_none_or(|p| {
                    !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
                })
        };
        let Some(rest) = rest.strip_prefix('(') else {
            return false;
        };
        let Some((inside, suffix)) = rest.split_once(')') else {
            return false;
        };
        let Some((runtime, os)) = inside.split_once("; ") else {
            return false;
        };
        let runtime_ok = !runtime.is_empty() && !runtime.contains([';', '(', ')']);
        let os_ok = matches!(os, "Windows" | "Linux" | "macOS" | "unknown");
        let suffix_ok = suffix.is_empty() || (suffix.starts_with(' ') && suffix.len() > 1);
        version_ok && runtime_ok && os_ok && suffix_ok
    }

    #[test]
    fn the_hand_matcher_accepts_an_optional_pre_release_part_after_the_version() {
        assert!(matches_shared_pattern(
            "Capsara-SDK-rust/3.0.0-rc.2 (Rust 1.91.0; Linux)"
        ));
        assert!(matches_shared_pattern(
            "Capsara-SDK-rust/3.0.0 (Rust 1.91.0; Linux)"
        ));
        assert!(!matches_shared_pattern(
            "Capsara-SDK-rust/3.0.0- (Rust 1.91.0; Linux)"
        ));
        assert!(!matches_shared_pattern(
            "Capsara-SDK-rust/3.0.0-rc_2 (Rust 1.91.0; Linux)"
        ));
        assert!(!matches_shared_pattern(
            "Capsara-SDK-rust/3.0-rc.2 (Rust 1.91.0; Linux)"
        ));
    }

    #[test]
    fn os_token_is_one_of_the_four_shared_names() {
        assert!(matches!(OS_NAME, "Windows" | "Linux" | "macOS" | "unknown"));
        if cfg!(target_os = "windows") {
            assert_eq!(OS_NAME, "Windows");
        } else if cfg!(target_os = "linux") {
            assert_eq!(OS_NAME, "Linux");
        } else if cfg!(target_os = "macos") {
            assert_eq!(OS_NAME, "macOS");
        } else {
            assert_eq!(OS_NAME, "unknown");
        }
        let v = vectors();
        let pattern = v["userAgent"]["pattern"].as_str().unwrap();
        assert!(pattern.contains("(Windows|Linux|macOS|unknown)"));
    }

    #[test]
    fn runtime_token_drops_the_reserved_characters() {
        assert_eq!(runtime_token("1.91.0"), "1.91.0");
        assert_eq!(
            runtime_token(" 1.91.0 (abc 2026-01-01)\n"),
            "1.91.0 _abc 2026-01-01__",
            "`)` and the line feed each become `_`, then the token is trimmed"
        );
        assert_eq!(runtime_token("a;b"), "a_b");
        assert_eq!(runtime_token(""), "unknown");
        assert_eq!(runtime_token("   "), "unknown");
        assert_eq!(
            runtime_token("  \r\n"),
            "__",
            "CR and LF become `_` before the trim, as in the TypeScript runtimeToken"
        );
    }

    #[test]
    fn constants_are_the_crate_version_and_the_rust_sdk_name() {
        assert_eq!(SDK_VERSION, env!("CARGO_PKG_VERSION"));
        // Three numbers; a pre-release adds `-` and its identifiers after them.
        let core = SDK_VERSION.split('-').next().unwrap_or(SDK_VERSION);
        assert_eq!(core.split('.').count(), 3);
        assert_eq!(SDK_NAME, "Capsara-SDK-rust");
        assert!(!SDK_NAME.contains(' '));
    }

    #[test]
    fn default_user_agent_has_the_shared_shape() {
        let ua = default_user_agent();
        assert!(
            ua.starts_with(&format!("{SDK_NAME}/{SDK_VERSION} (Rust ")),
            "{ua}"
        );
        assert!(ua.ends_with(&format!("; {OS_NAME})")), "{ua}");
        assert!(matches_shared_pattern(&ua), "{ua}");
        assert_eq!(build_user_agent(None), ua);
        assert_eq!(build_user_agent(Some("")), ua);
        let v = vectors();
        let pattern = v["userAgent"]["pattern"].as_str().unwrap();
        assert!(
            pattern.contains("|rust)/"),
            "the shared pattern lists the Rust SDK: {pattern}"
        );
        assert!(
            pattern.ends_with(r"\([^;()]+; (Windows|Linux|macOS|unknown)\)( .+)?$"),
            "the hand check above mirrors this tail: {pattern}"
        );
    }

    #[test]
    fn custom_suffix_is_appended_after_one_space_and_still_matches() {
        let v = vectors();
        let suffix = v["userAgent"]["customSuffix"].as_str().unwrap();
        let ua = build_user_agent(Some(suffix));
        assert_eq!(ua, format!("{} {suffix}", default_user_agent()));
        assert!(matches_shared_pattern(&ua), "{ua}");
        assert!(assert_valid_user_agent_suffix(Some(suffix)).is_ok());
        assert!(assert_valid_user_agent_suffix(None).is_ok());
    }

    #[test]
    fn the_whole_user_agent_is_checked_for_printable_ascii() {
        // The shared rule covers every character the header could not carry, not only CR/LF,
        // so no request can fail on the User-Agent after construction.
        for unsendable in [
            "App\u{1}",
            "App\u{7f}",
            "App\tv2",
            "App caf\u{e9}",
            "App \u{1F600}",
        ] {
            let error = assert_valid_user_agent(unsendable).unwrap_err();
            assert_eq!(error.code(), "VALIDATION_ERROR", "{unsendable:?}");
            assert_eq!(
                error.message(),
                INVALID_USER_AGENT_MESSAGE,
                "{unsendable:?}"
            );
        }
        assert!(assert_valid_user_agent(&default_user_agent()).is_ok());
        assert!(
            assert_valid_user_agent(" ~").is_ok(),
            "0x20 and 0x7E are the bounds"
        );
    }

    #[test]
    fn unsendable_suffixes_are_refused_with_validation_error() {
        let v = vectors();
        assert_eq!(
            v["userAgent"]["rejectedMessage"].as_str().unwrap(),
            INVALID_USER_AGENT_MESSAGE
        );
        for rejected in v["userAgent"]["rejectedSuffixes"].as_array().unwrap() {
            let suffix = rejected.as_str().unwrap();
            let error = assert_valid_user_agent_suffix(Some(suffix)).unwrap_err();
            assert_eq!(error.code(), "VALIDATION_ERROR", "{suffix:?}");
            assert_eq!(error.status_code(), 0);
            assert_eq!(error.message(), INVALID_USER_AGENT_MESSAGE);
        }
        for accepted in v["userAgent"]["acceptedSuffixes"].as_array().unwrap() {
            let suffix = accepted.as_str().unwrap();
            assert!(
                assert_valid_user_agent_suffix(Some(suffix)).is_ok(),
                "{suffix:?}"
            );
            assert!(matches_shared_pattern(&build_user_agent(Some(suffix))));
        }
    }
}
