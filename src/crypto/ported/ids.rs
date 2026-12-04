//! Ports of `id-generator.test.ts` (`unit/internal/utils/`) for `crypto::random::nanoid`.

use std::collections::{HashMap, HashSet};

use crate::crypto::random::{ID_ALPHABET, nanoid};

fn in_alphabet(text: &str) -> bool {
    text.bytes().all(|b| ID_ALPHABET.contains(&b))
}

#[test]
fn nanoid_should_return_a_string_of_the_requested_size() {
    // id-generator.test.ts:39-62 (sizes 1, 10, 50, 100, 256)
    for size in [1usize, 10, 21, 22, 50, 100, 256] {
        assert_eq!(nanoid(size).unwrap().chars().count(), size);
    }
}

#[test]
fn nanoid_should_handle_size_of_0_and_return_empty_string() {
    // id-generator.test.ts:64-70
    assert_eq!(nanoid(0).unwrap(), "");
}

#[test]
fn nanoid_should_generate_different_ids_on_each_call() {
    // id-generator.test.ts:31-37
    assert_ne!(nanoid(21).unwrap(), nanoid(21).unwrap());
}

#[test]
fn nanoid_should_only_contain_characters_from_the_url_safe_alphabet() {
    // id-generator.test.ts:72-111
    for size in [1usize, 8, 21, 22, 64, 256, 1000] {
        assert!(in_alphabet(&nanoid(size).unwrap()));
    }
    for _ in 0..1000 {
        assert!(in_alphabet(&nanoid(21).unwrap()));
    }
}

#[test]
fn nanoid_alphabet_is_the_64_character_url_safe_set_in_the_typescript_order() {
    // id-generator.test.ts:18 (A-Za-z0-9_-)
    assert_eq!(ID_ALPHABET.len(), 64);
    assert_eq!(
        std::str::from_utf8(ID_ALPHABET).unwrap(),
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
    );
    assert_eq!(
        ID_ALPHABET.iter().copied().collect::<HashSet<u8>>().len(),
        64
    );
}

#[test]
fn nanoid_should_generate_unique_ids_in_batches() {
    // id-generator.test.ts:113-171 (100, 1,000 and 10,000 IDs; size 8 and size 32)
    for (count, size) in [
        (100usize, 21usize),
        (1000, 21),
        (10_000, 21),
        (5000, 8),
        (10_000, 32),
    ] {
        let ids: HashSet<String> = (0..count).map(|_| nanoid(size).unwrap()).collect();
        assert_eq!(ids.len(), count, "count {count} size {size}");
    }
}

#[test]
fn nanoid_should_use_all_64_alphabet_characters_across_many_ids() {
    // id-generator.test.ts:173-194
    let seen: HashSet<char> = (0..2000)
        .flat_map(|_| nanoid(21).unwrap().chars().collect::<Vec<_>>())
        .collect();
    assert_eq!(seen.len(), 64);
}

#[test]
fn nanoid_should_have_roughly_uniform_distribution_across_alphabet_characters() {
    // id-generator.test.ts:196-221 (byte & 0x3f maps each byte value to one of 64 characters)
    let mut counts: HashMap<char, usize> = HashMap::new();
    for _ in 0..1000 {
        for c in nanoid(64).unwrap().chars() {
            *counts.entry(c).or_default() += 1;
        }
    }
    let total: usize = counts.values().sum();
    assert_eq!(total, 64_000);
    // Expected 1000 per character; allow a wide band so the test is stable.
    for (character, count) in &counts {
        assert!((700..=1300).contains(count), "{character}: {count}");
    }
}

#[test]
fn nanoid_should_generate_ids_that_are_valid_url_path_segments() {
    // id-generator.test.ts:368-413
    let id = nanoid(22).unwrap();
    assert!(
        id.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
}

#[test]
fn nanoid_should_handle_very_large_size_1000_characters() {
    // id-generator.test.ts:271-277
    assert_eq!(nanoid(1000).unwrap().len(), 1000);
}

fn class_present(predicate: fn(char) -> bool) -> bool {
    (0..500).any(|_| nanoid(21).unwrap().chars().any(predicate))
}

#[test]
fn nanoid_should_include_uppercase_letters() {
    // id-generator.test.ts:293-306
    assert!(class_present(|c| c.is_ascii_uppercase()));
}

#[test]
fn nanoid_should_include_lowercase_letters() {
    // id-generator.test.ts:308-321
    assert!(class_present(|c| c.is_ascii_lowercase()));
}

#[test]
fn nanoid_should_include_digits() {
    // id-generator.test.ts:323-336
    assert!(class_present(|c| c.is_ascii_digit()));
}

#[test]
fn nanoid_should_include_underscore_character() {
    // id-generator.test.ts:338-350
    assert!(class_present(|c| c == '_'));
}

#[test]
fn nanoid_should_include_hyphen_character() {
    // id-generator.test.ts:352-366
    assert!(class_present(|c| c == '-'));
}

#[test]
fn nanoid_should_have_uniform_distribution_at_each_position() {
    // id-generator.test.ts:223-253: every position can take every alphabet character
    let mut seen: Vec<HashSet<char>> = vec![HashSet::new(); 8];
    for _ in 0..3000 {
        for (position, c) in nanoid(8).unwrap().chars().enumerate() {
            seen[position].insert(c);
        }
    }
    for (position, set) in seen.iter().enumerate() {
        assert_eq!(set.len(), 64, "position {position}");
    }
}

#[test]
fn nanoid_should_produce_consistent_lengths_with_same_size_parameter() {
    // id-generator.test.ts:279-291
    for _ in 0..100 {
        assert_eq!(nanoid(22).unwrap().len(), 22);
    }
}

#[test]
fn nanoid_should_handle_consecutive_rapid_calls() {
    // id-generator.test.ts:255-269
    let ids: HashSet<String> = (0..1000).map(|_| nanoid(22).unwrap()).collect();
    assert_eq!(ids.len(), 1000);
}
