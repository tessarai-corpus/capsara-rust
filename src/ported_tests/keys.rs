//! Key fingerprints of CAPSARA-PQ1 key bundles, through the public
//! `PublicKeyBundle::fingerprint`: the two-level hash of the four keys, independent of how the
//! JSON is laid out, and the same one a capsa's `creatorSigningKeys` lead to.
//!
//! The earlier suite's DER-SPKI vectors (`derKeys` of the parity vectors) are gone with it; the
//! worked example of the fingerprint is checked in `crypto::suite::bundle`.

use serde_json::{Map, Value};

use super::support::TestParty;
use crate::crypto::suite::SuiteCode;
use crate::crypto::suite::bundle::{
    check_creator_signing_keys, creator_signing_keys_json, public_bundle_json,
};
use crate::types::PublicKeyBundle;

fn bundle_of(party: &TestParty) -> PublicKeyBundle {
    PublicKeyBundle::from_json(public_bundle_json(&party.bundle.public))
}

#[test]
fn the_fingerprint_is_64_lowercase_hex_characters_and_the_one_the_party_computed() {
    let party = TestParty::new("party_k");
    let fingerprint = bundle_of(&party).fingerprint().unwrap();
    assert_eq!(fingerprint.len(), 64);
    assert!(
        fingerprint
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{fingerprint}"
    );
    assert_eq!(fingerprint, party.bundle.fingerprint);
    assert_eq!(fingerprint, party.loaded.fingerprint);
}

#[test]
fn the_fingerprint_does_not_depend_on_the_order_of_the_members() {
    // The fingerprint is computed from the decoded keys, never from the JSON text
    let party = TestParty::new("party_k");
    let bundle = public_bundle_json(&party.bundle.public);
    let mut reversed = Map::new();
    for (name, value) in bundle.as_object().unwrap().iter().rev() {
        reversed.insert(name.clone(), value.clone());
    }
    let reordered = PublicKeyBundle::from_json(Value::Object(reversed));
    assert_eq!(
        reordered.fingerprint().unwrap(),
        bundle_of(&party).fingerprint().unwrap()
    );
}

#[test]
fn a_change_of_any_one_key_changes_the_fingerprint() {
    // Both inner hashes feed the outer one: swapping in one key of another bundle gives a bundle
    // that is valid but is neither of the two
    let first = TestParty::new("party_a");
    let second = TestParty::new("party_b");
    let own = bundle_of(&first).fingerprint().unwrap();
    let other = bundle_of(&second).fingerprint().unwrap();
    assert_ne!(own, other);
    let swapped_in = public_bundle_json(&second.bundle.public);
    for member in [
        "mlKem1024PublicKey",
        "ecdhP384PublicKey",
        "mlDsa87PublicKey",
        "ecdsaP384PublicKey",
    ] {
        let mut mixed = public_bundle_json(&first.bundle.public);
        mixed[member] = swapped_in[member].clone();
        let fingerprint = PublicKeyBundle::from_json(mixed).fingerprint().unwrap();
        assert_ne!(fingerprint, own, "{member}");
        assert_ne!(fingerprint, other, "{member}");
    }
}

#[test]
fn a_bundle_that_is_not_valid_has_no_fingerprint() {
    let party = TestParty::new("party_k");
    let mut other_suite = public_bundle_json(&party.bundle.public);
    other_suite["suite"] = Value::from("OTHER");
    let mut extra_member = public_bundle_json(&party.bundle.public);
    extra_member["extra"] = Value::from("x");
    let mut short = public_bundle_json(&party.bundle.public);
    let text = short["mlDsa87PublicKey"].as_str().unwrap().to_owned();
    short["mlDsa87PublicKey"] = Value::from(&text[..text.len() - 4]);
    let mut same_point = public_bundle_json(&party.bundle.public);
    same_point["ecdsaP384PublicKey"] = same_point["ecdhP384PublicKey"].clone();
    for bad in [
        Value::Null,
        Value::from("not a bundle"),
        Value::Object(Map::new()),
        other_suite,
        extra_member,
        short,
        same_point,
    ] {
        let error = PublicKeyBundle::from_json(bad.clone())
            .fingerprint()
            .unwrap_err();
        assert_eq!(error.code(), SuiteCode::InvalidPublicKey.as_str(), "{bad}");
        assert_eq!(error.status_code(), 0);
    }
}

#[test]
fn the_creator_fingerprint_a_capsa_leads_to_is_the_fingerprint_of_the_whole_bundle() {
    // creatorSigningKeys carries the two signing keys and the hash of the two
    // encryption keys, which is all the second level of the fingerprint needs
    let party = TestParty::new("party_k");
    let signing = creator_signing_keys_json(&party.bundle.public);
    let checked = check_creator_signing_keys(&signing).unwrap();
    assert_eq!(
        checked.fingerprint,
        bundle_of(&party).fingerprint().unwrap()
    );
    // The same signing keys under another hash of encryption keys are another creator
    let other = TestParty::new("party_o");
    let mut mixed = signing;
    mixed["encryptionKeysHash"] =
        creator_signing_keys_json(&other.bundle.public)["encryptionKeysHash"].clone();
    assert_ne!(
        check_creator_signing_keys(&mixed).unwrap().fingerprint,
        checked.fingerprint
    );
}
