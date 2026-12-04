//! The private-key ring: the party's current private key bundle plus the bundles it rotated
//! away from, selected by bundle fingerprint.

use super::suite::SuiteResult;
use super::suite::bundle::{LoadedPrivateBundle, parse_private_bundle};

/// The party's current private key bundle and the bundles it rotated away from.
///
/// A capsa names the bundle it was wrapped to by fingerprint; [`PrivateKeyRing::select`]
/// finds that bundle among the current and previous ones. A bundle is validated when it
/// enters the ring (`INVALID_PRIVATE_KEY` at that moment), so the ring never holds an invalid
/// one when a capsa arrives. The ring keeps the decoded seeds and scalars only, never the
/// text they were loaded from; they are zeroized when a bundle is dropped, and `Debug` prints
/// fingerprints and nothing else.
#[derive(Clone, Default)]
pub(crate) struct PrivateKeyRing {
    current: Option<LoadedPrivateBundle>,
    previous: Vec<LoadedPrivateBundle>,
}

impl PrivateKeyRing {
    /// An empty ring.
    pub(crate) const fn new() -> Self {
        Self {
            current: None,
            previous: Vec::new(),
        }
    }

    /// Installs the bundle in `text` as the current one, dropping any earlier current bundle.
    ///
    /// # Errors
    ///
    /// `INVALID_PRIVATE_KEY` when `text` is not a valid private key bundle.
    pub(crate) fn set_current(&mut self, text: &str) -> SuiteResult<()> {
        self.current = Some(parse_private_bundle(text)?);
        Ok(())
    }

    fn remember(&mut self, bundle: LoadedPrivateBundle) {
        let known = self
            .previous
            .iter()
            .any(|existing| existing.fingerprint == bundle.fingerprint);
        if !known {
            self.previous.push(bundle);
        }
    }

    /// Keeps an earlier bundle so capsas wrapped to it can still be opened. A bundle already
    /// kept is not added twice.
    ///
    /// # Errors
    ///
    /// As [`PrivateKeyRing::set_current`].
    pub(crate) fn add_previous(&mut self, text: &str) -> SuiteResult<()> {
        let bundle = parse_private_bundle(text)?;
        self.remember(bundle);
        Ok(())
    }

    /// Moves the current bundle into the kept set and installs the bundle in `text` in its
    /// place. Received capsas are never re-wrapped, so the earlier bundle stays usable.
    ///
    /// # Errors
    ///
    /// As [`PrivateKeyRing::set_current`]; the ring is unchanged on error.
    pub(crate) fn rotate(&mut self, text: &str) -> SuiteResult<()> {
        let bundle = parse_private_bundle(text)?;
        if let Some(retired) = self.current.take() {
            if retired.fingerprint != bundle.fingerprint {
                self.remember(retired);
            }
        }
        self.current = Some(bundle);
        Ok(())
    }

    /// The current bundle, if one is set.
    pub(crate) const fn current(&self) -> Option<&LoadedPrivateBundle> {
        self.current.as_ref()
    }

    /// The current bundle's fingerprint, if one is set.
    pub(crate) fn current_fingerprint(&self) -> Option<&str> {
        self.current
            .as_ref()
            .map(|bundle| bundle.fingerprint.as_str())
    }

    /// Whether a current bundle is set.
    pub(crate) const fn has_current(&self) -> bool {
        self.current.is_some()
    }

    /// Finds the bundle whose fingerprint is `fingerprint`: the current one first, then the
    /// earlier ones in the order they were added.
    pub(crate) fn select(&self, fingerprint: &str) -> Option<&LoadedPrivateBundle> {
        self.current
            .iter()
            .chain(self.previous.iter())
            .find(|bundle| bundle.fingerprint == fingerprint)
    }

    /// Drops every bundle; their seeds and scalars are zeroized as they go.
    pub(crate) fn clear(&mut self) {
        self.current = None;
        self.previous.clear();
    }
}

impl core::fmt::Debug for PrivateKeyRing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "PrivateKeyRing(current: {}, previous: {})",
            self.current_fingerprint().unwrap_or("none"),
            self.previous.len()
        )
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap
#[allow(clippy::unwrap_used)]
mod tests {
    use super::PrivateKeyRing;
    use crate::crypto::suite::SuiteCode;
    use crate::crypto::suite::bundle::generate_bundle;

    #[test]
    fn empty_ring_has_no_current_bundle_and_selects_nothing() {
        let ring = PrivateKeyRing::new();
        assert!(!ring.has_current());
        assert!(ring.current().is_none());
        assert!(ring.current_fingerprint().is_none());
        assert!(ring.select("anything").is_none());
        assert_eq!(
            format!("{ring:?}"),
            "PrivateKeyRing(current: none, previous: 0)"
        );
    }

    #[test]
    fn an_invalid_bundle_is_refused_when_it_enters_the_ring() {
        let mut ring = PrivateKeyRing::new();
        for text in [
            "",
            "not json",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
        ] {
            assert_eq!(
                ring.set_current(text).unwrap_err().code,
                SuiteCode::InvalidPrivateKey
            );
            assert_eq!(
                ring.add_previous(text).unwrap_err().code,
                SuiteCode::InvalidPrivateKey
            );
            assert_eq!(
                ring.rotate(text).unwrap_err().code,
                SuiteCode::InvalidPrivateKey
            );
        }
        assert!(!ring.has_current());
    }

    #[test]
    fn rotation_keeps_the_earlier_bundle_selectable_by_fingerprint() {
        let (first, second) = (generate_bundle().unwrap(), generate_bundle().unwrap());
        let mut ring = PrivateKeyRing::new();
        ring.set_current(&first.private_text).unwrap();
        assert_eq!(ring.current_fingerprint(), Some(first.fingerprint.as_str()));
        ring.rotate(&second.private_text).unwrap();
        assert_eq!(
            ring.current_fingerprint(),
            Some(second.fingerprint.as_str())
        );
        assert_eq!(
            ring.select(&first.fingerprint).unwrap().fingerprint,
            first.fingerprint
        );
        assert_eq!(
            ring.select(&second.fingerprint).unwrap().fingerprint,
            second.fingerprint
        );
        // Rotating to the same bundle, or adding one already kept, does not duplicate it.
        ring.rotate(&second.private_text).unwrap();
        ring.add_previous(&first.private_text).unwrap();
        assert_eq!(
            format!("{ring:?}"),
            format!(
                "PrivateKeyRing(current: {}, previous: 1)",
                second.fingerprint
            )
        );
        ring.clear();
        assert!(!ring.has_current());
        assert!(ring.select(&first.fingerprint).is_none());
    }

    #[test]
    fn debug_never_prints_private_values() {
        let generated = generate_bundle().unwrap();
        let mut ring = PrivateKeyRing::new();
        ring.set_current(&generated.private_text).unwrap();
        let printed = format!("{ring:?}");
        for line in generated
            .private_text
            .lines()
            .filter(|l| l.contains("Seed") || l.contains("PrivateKey"))
        {
            assert!(!printed.contains(line.split('"').nth(3).unwrap()));
        }
    }
}
