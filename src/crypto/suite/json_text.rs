//! JSON text checks: no member name twice in any object, no unpaired
//! surrogate in any name or string, and valid UTF-8.
//!
//! `serde_json` on its own keeps the last of two members with the same name and says nothing.
//! This module is the parser, not a scan in front of one: it reads with `serde_json`'s
//! tokenizer (so names are compared after JSON unescaping) and builds every object itself, so
//! there is no second parse for unchecked text to fall through to. A fault is reported with
//! the path of the object that holds it; the caller turns that path into the code of the
//! nearest object the specification names. The first fault met reading from the start
//! decides: for a duplicate, where its second occurrence starts.
//!
//! Nesting is capped, at the same number in every SDK and on the server, so the same text is
//! JSON to all of them or to none: text with more than [`MAX_JSON_DEPTH`] arrays and objects
//! open at once is not JSON, wherever in the text that happens and whatever comes before it.

use core::cell::RefCell;
use core::fmt;

use serde::Deserialize as _;
use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use super::{SuiteCode, SuiteError, validation_message};

/// The most arrays and objects that may be open at once.
pub(crate) const MAX_JSON_DEPTH: usize = 64;

/// One step of a path from the root of the text: a member name or an array index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    Name(String),
    Index(usize),
}

impl Step {
    /// Whether the step is the member `name`.
    pub(crate) fn is_name(&self, name: &str) -> bool {
        matches!(self, Self::Name(own) if own == name)
    }

    /// Whether the step is an array index.
    pub(crate) const fn is_index(&self) -> bool {
        matches!(self, Self::Index(_))
    }
}

/// What the parse shares between its nodes.
struct State {
    /// The path of the value being read.
    path: RefCell<Vec<Step>>,
    /// The path of the object a name or string read right now belongs to.
    holder: RefCell<Vec<Step>>,
    /// The holder of the first fault met.
    fault: RefCell<Option<Vec<Step>>>,
}

impl State {
    fn record_fault(&self, holder: Vec<Step>) {
        let mut fault = self.fault.borrow_mut();
        if fault.is_none() {
            *fault = Some(holder);
        }
    }
}

/// One JSON value being read.
#[derive(Clone, Copy)]
struct Node<'a> {
    state: &'a State,
}

impl Node<'_> {
    /// Stops reading at a container that would be open beyond the cap. No fault is recorded:
    /// such text is not JSON.
    fn check_depth<E: serde::de::Error>(self) -> Result<(), E> {
        if self.state.path.borrow().len() >= MAX_JSON_DEPTH {
            return Err(E::custom("JSON text is nested too deeply"));
        }
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Node<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        self.check_depth()?;
        // A string directly in this array belongs to the object that holds the array.
        let holder = self.state.holder.borrow().clone();
        let mut items = Vec::new();
        loop {
            self.state.holder.borrow_mut().clone_from(&holder);
            self.state.path.borrow_mut().push(Step::Index(items.len()));
            let item = seq.next_element_seed(self)?;
            self.state.path.borrow_mut().pop();
            match item {
                Some(item) => items.push(item),
                None => break,
            }
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        self.check_depth()?;
        let own_path = self.state.path.borrow().clone();
        let mut members = Map::new();
        loop {
            // Names and string values of this object are read with this object as the holder.
            self.state.holder.borrow_mut().clone_from(&own_path);
            // The tokenizer has already unescaped the name: "\u0066ingerprint" arrives as
            // "fingerprint", and the comparison is on the decoded strings.
            let Some(name) = map.next_key::<String>()? else {
                break;
            };
            if members.contains_key(&name) {
                self.state.record_fault(own_path);
                return Err(A::Error::custom("duplicate member name"));
            }
            self.state.path.borrow_mut().push(Step::Name(name.clone()));
            let value = map.next_value_seed(self)?;
            self.state.path.borrow_mut().pop();
            members.insert(name, value);
        }
        Ok(Value::Object(members))
    }
}

/// Why a text was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refused {
    /// A fault in the JSON text, with the code of the object that holds it.
    Fault(SuiteError),
    /// The text is not one JSON value.
    NotJson,
    /// The bytes are not valid UTF-8. No object holds this fault, so the reader decides its
    /// code: a capsa is refused as invalid, any other answer as not what the server sends.
    NotUtf8,
}

fn fault_error(code: SuiteCode, detail: &str, validation_text: &str) -> SuiteError {
    if code == SuiteCode::ValidationError {
        SuiteError::with_message(code, detail, validation_text)
    } else {
        SuiteError::new(code, detail)
    }
}

/// Whether the text is one JSON value by its grammar alone. Member names are not compared and
/// no string is decoded, so a duplicate name or an unpaired surrogate does not make it fail.
fn is_one_json_value(text: &str) -> bool {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    // The library skips an ignored value without recursion, so nesting has no limit here.
    serde::de::IgnoredAny::deserialize(&mut deserializer).is_ok() && deserializer.end().is_ok()
}

/// Whether text that is one JSON value by its grammar opens more than [`MAX_JSON_DEPTH`]
/// arrays and objects at once. Brackets inside strings do not count.
fn nests_deeper_than_the_cap(text: &str) -> bool {
    let mut open: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for byte in text.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                open = open.saturating_add(1);
                if open > MAX_JSON_DEPTH {
                    return true;
                }
            }
            b']' | b'}' => open = open.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Whether text that is one JSON value by its grammar holds a number token that rounds to
/// infinity as a binary64: `1e400`, `-1e400`, or a run of digits above the largest
/// double. Such text is not JSON, exactly as a syntax error is, so a duplicate member name
/// earlier in it is not reported. A token that underflows (`1e-400`) is JSON and reads as zero.
/// Numbers inside strings do not count.
fn has_infinite_number(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut at = 0_usize;
    let mut in_string = false;
    while let Some(&byte) = bytes.get(at) {
        if in_string {
            match byte {
                b'\\' => at = at.saturating_add(2),
                b'"' => {
                    in_string = false;
                    at = at.saturating_add(1);
                }
                _ => at = at.saturating_add(1),
            }
            continue;
        }
        if byte == b'"' {
            in_string = true;
            at = at.saturating_add(1);
        } else if byte == b'-' || byte.is_ascii_digit() {
            let start = at;
            while bytes.get(at).is_some_and(|c| {
                c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E')
            }) {
                at = at.saturating_add(1);
            }
            let token = text.get(start..at).unwrap_or("");
            if token.parse::<f64>().is_ok_and(f64::is_infinite) {
                return true;
            }
        } else {
            at = at.saturating_add(1);
        }
    }
    false
}

/// The value of the `\u` escape that starts at `bytes[at]` (the backslash), when four hex
/// digits follow.
fn unicode_escape_at(bytes: &[u8], at: usize) -> Option<u32> {
    if bytes.get(at) != Some(&b'\\') || bytes.get(at.checked_add(1)?) != Some(&b'u') {
        return None;
    }
    let digits = bytes.get(at.checked_add(2)?..at.checked_add(6)?)?;
    let text = core::str::from_utf8(digits).ok()?;
    if !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(text, 16).ok()
}

/// Whether text that is one JSON value by its grammar holds, inside a string, a `\u` escape in
/// the surrogate range that is not half of a leading-then-trailing pair.
fn has_unpaired_surrogate_escape(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut at = 0_usize;
    let mut in_string = false;
    while let Some(&byte) = bytes.get(at) {
        if !in_string {
            in_string = byte == b'"';
            at = at.saturating_add(1);
            continue;
        }
        match byte {
            b'"' => {
                in_string = false;
                at = at.saturating_add(1);
            }
            b'\\' => match unicode_escape_at(bytes, at) {
                Some(0xD800..=0xDBFF) => {
                    let paired = matches!(
                        unicode_escape_at(bytes, at.saturating_add(6)),
                        Some(0xDC00..=0xDFFF)
                    );
                    if !paired {
                        return true;
                    }
                    at = at.saturating_add(12);
                }
                Some(0xDC00..=0xDFFF) => return true,
                Some(_) => at = at.saturating_add(6),
                // Any other escape is two bytes: the backslash and what it escapes.
                None => at = at.saturating_add(2),
            },
            _ => at = at.saturating_add(1),
        }
    }
    false
}

/// Parses JSON text, refusing a repeated member name and an unpaired surrogate. `code_for` gives
/// the code of a fault from the path of the object that holds it.
pub(crate) fn parse_json_text(
    text: &str,
    code_for: &dyn Fn(&[Step]) -> SuiteCode,
) -> Result<Value, Refused> {
    let state = State {
        path: RefCell::new(Vec::new()),
        holder: RefCell::new(Vec::new()),
        fault: RefCell::new(None),
    };
    let mut deserializer = serde_json::Deserializer::from_str(text);
    // The cap above is this module's own; the library's own recursion limit stays on behind it.
    let parsed = Node { state: &state }
        .deserialize(&mut deserializer)
        .and_then(|value| deserializer.end().map(|()| value));
    if let Ok(value) = parsed {
        return Ok(value);
    }
    // A fault is a fault of JSON text. The parse above stops where it meets one, so the rest
    // of the text is still unread: text that is not exactly one JSON value from start to end,
    // or that nests deeper than the cap anywhere, is not JSON, whatever it holds before the
    // place where it breaks.
    if !is_one_json_value(text) || nests_deeper_than_the_cap(text) || has_infinite_number(text) {
        return Err(Refused::NotJson);
    }
    if let Some(holder) = state.fault.borrow().as_ref() {
        return Err(Refused::Fault(fault_error(
            code_for(holder),
            "duplicate member name",
            validation_message::DUPLICATE_MEMBER,
        )));
    }
    // The tokenizer's refusals of a `\u` escape that is not a scalar value: a lone trailing
    // surrogate, and a leading surrogate with no trailing one after it. A Rust string cannot
    // hold an unpaired surrogate written any other way.
    // Recognised by scanning the text itself, not by the wording of the library's message.
    if has_unpaired_surrogate_escape(text) {
        let holder = state.holder.borrow();
        return Err(Refused::Fault(fault_error(
            code_for(&holder),
            "unpaired surrogate",
            validation_message::NOT_WELL_FORMED,
        )));
    }
    Err(Refused::NotJson)
}

/// Parses a response body read as bytes: valid UTF-8 first, then [`parse_json_text`].
pub(crate) fn parse_json_body(
    body: &[u8],
    code_for: &dyn Fn(&[Step]) -> SuiteCode,
) -> Result<Value, Refused> {
    let Ok(text) = core::str::from_utf8(body) else {
        return Err(Refused::NotUtf8);
    };
    parse_json_text(text, code_for)
}

/// The code of a fault inside a capsa: the nearest named object that contains it decides.
pub(crate) fn capsa_fault_code(path: &[Step]) -> SuiteCode {
    match path {
        [first, second, ..] if first.is_name("signatures") && second.is_index() => {
            SuiteCode::InvalidSignatureSet
        }
        [first, ..] if first.is_name("creatorSigningKeys") => SuiteCode::InvalidPublicKey,
        _ => SuiteCode::ValidationError,
    }
}

#[cfg(test)]
// reason: test code opts back into unwrap, indexing and panics
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::{
        MAX_JSON_DEPTH, Refused, Step, capsa_fault_code, parse_json_body, parse_json_text,
    };
    use crate::crypto::suite::{SuiteCode, validation_message};

    fn code_of(text: &str) -> Option<SuiteCode> {
        match parse_json_text(text, &capsa_fault_code) {
            Ok(_) => None,
            Err(Refused::Fault(error)) => Some(error.code),
            Err(other) => panic!("not JSON: {text}: {other:?}"),
        }
    }

    #[test]
    fn a_duplicate_takes_the_code_of_the_object_that_holds_it() {
        assert_eq!(code_of(r#"{"a":1,"b":2}"#), None);
        assert_eq!(
            code_of(r#"{"a":1,"a":2}"#),
            Some(SuiteCode::ValidationError)
        );
        assert_eq!(
            code_of(r#"{"metadata":{"label":"x","label":"y"}}"#),
            Some(SuiteCode::ValidationError)
        );
        assert_eq!(
            code_of(r#"{"creatorSigningKeys":{"suite":"a","suite":"b"}}"#),
            Some(SuiteCode::InvalidPublicKey)
        );
        assert_eq!(
            code_of(r#"{"signatures":[{"signature":"a","signature":"b"}]}"#),
            Some(SuiteCode::InvalidSignatureSet)
        );
    }

    #[test]
    fn names_are_compared_after_unescaping() {
        assert_eq!(
            code_of(r#"{"fingerprint":"a","\u0066ingerprint":"b"}"#),
            Some(SuiteCode::ValidationError)
        );
    }

    #[test]
    fn the_first_fault_in_the_text_decides() {
        let text = r#"{"creatorSigningKeys":{"x":1,"x":2},"metadata":{"y":1,"y":2}}"#;
        assert_eq!(code_of(text), Some(SuiteCode::InvalidPublicKey));
        let text = r#"{"metadata":{"y":1,"y":2},"creatorSigningKeys":{"x":1,"x":2}}"#;
        assert_eq!(code_of(text), Some(SuiteCode::ValidationError));
    }

    #[test]
    fn every_unpaired_surrogate_shape_is_a_fault() {
        for escape in [
            r"\ud800",
            r"\udbff",
            r"\udc00",
            r"\udfff",
            r"\ud800\ud800",
            r"\ud800x",
            r"\ud800\n",
            r"\ud800A",
            r"\udc00\ud800",
            r"😀\ude00",
            r"\\\ud800",
        ] {
            let text = format!(r#"{{"creatorSigningKeys":{{"s":"{escape}"}}}}"#);
            assert_eq!(
                code_of(&text),
                Some(SuiteCode::InvalidPublicKey),
                "{escape}"
            );
        }
    }

    #[test]
    fn paired_surrogates_and_escaped_backslashes_are_not_faults() {
        for escape in [r"😀", r"😀", r"\\ud800", r"A😀B"] {
            let text = format!(r#"{{"a":"{escape}"}}"#);
            assert_eq!(code_of(&text), None, "{escape}");
        }
    }

    #[test]
    fn an_unpaired_surrogate_is_a_fault_of_its_object() {
        assert_eq!(
            code_of(r#"{"keychain":{"keys":[{"actingFor":["party_\ud800"]}]}}"#),
            Some(SuiteCode::ValidationError)
        );
        assert_eq!(
            code_of(r#"{"creatorSigningKeys":{"suite":"\udc00"}}"#),
            Some(SuiteCode::InvalidPublicKey)
        );
        // A well-formed pair is one code point.
        assert_eq!(code_of(r#"{"a":"\ud83d\ude00"}"#), None);
    }

    #[test]
    fn a_surrogate_escape_and_a_duplicate_give_different_validation_messages() {
        let message_of = |text: &str| match parse_json_text(text, &capsa_fault_code) {
            Err(Refused::Fault(error)) => {
                assert_eq!(error.code, SuiteCode::ValidationError, "{text}");
                error.message
            }
            other => panic!("expected a fault for {text}, got {other:?}"),
        };
        let surrogate = message_of(r#"{"a":"\ud800"}"#);
        let duplicate = message_of(r#"{"a":1,"a":2}"#);
        assert_eq!(surrogate, validation_message::NOT_WELL_FORMED);
        assert_eq!(duplicate, validation_message::DUPLICATE_MEMBER);
        assert_ne!(surrogate, duplicate);
    }

    #[test]
    fn text_nested_deeper_than_the_cap_is_not_json() {
        let arrays = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        let objects = |depth: usize| format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
        // Objects and arrays alternating, an object outermost.
        let mixed = |depth: usize| {
            let mut open = String::new();
            let mut close = Vec::new();
            for level in 0..depth {
                if level % 2 == 0 {
                    open.push_str("{\"a\":");
                    close.push('}');
                } else {
                    open.push('[');
                    close.push(']');
                }
            }
            close.reverse();
            format!("{open}1{}", close.into_iter().collect::<String>())
        };
        let over = MAX_JSON_DEPTH.saturating_add(1);
        for text in [
            arrays(MAX_JSON_DEPTH),
            objects(MAX_JSON_DEPTH),
            mixed(MAX_JSON_DEPTH),
        ] {
            assert_eq!(code_of(&text), None, "exactly the cap open is accepted");
        }
        for text in [arrays(over), objects(over), mixed(over)] {
            assert_eq!(
                parse_json_text(&text, &capsa_fault_code),
                Err(Refused::NotJson)
            );
        }
        // Brackets inside a string are not open arrays.
        let in_string = format!("{{\"a\":\"{}\"}}", "[".repeat(100));
        assert_eq!(code_of(&in_string), None);
        // A repeated name earlier in the text does not turn too-deep text into a fault.
        let too_deep = format!("{{\"a\":1,\"a\":2,\"b\":{}}}", arrays(over));
        assert_eq!(
            parse_json_text(&too_deep, &capsa_fault_code),
            Err(Refused::NotJson)
        );
        // The outer object is one of the open containers, so this is 64 open at the deepest.
        let deep_enough = format!(
            "{{\"a\":1,\"a\":2,\"b\":{}}}",
            arrays(MAX_JSON_DEPTH.saturating_sub(1))
        );
        assert_eq!(code_of(&deep_enough), Some(SuiteCode::ValidationError));
    }

    #[test]
    fn text_that_is_not_json_and_bytes_that_are_not_utf8() {
        assert_eq!(
            parse_json_text("{", &capsa_fault_code),
            Err(Refused::NotJson)
        );
        assert_eq!(
            parse_json_text("{} x", &capsa_fault_code),
            Err(Refused::NotJson)
        );
        assert_eq!(
            parse_json_body(&[b'"', 0xff, b'"'], &capsa_fault_code),
            Err(Refused::NotUtf8)
        );
        let value = parse_json_body(br#"{"a":[1,2.5,"x",null,true]}"#, &capsa_fault_code).unwrap();
        assert_eq!(value["a"][1], 2.5);
    }

    #[test]
    fn steps_compare_by_kind() {
        assert!(Step::Name("a".to_owned()).is_name("a"));
        assert!(!Step::Index(0).is_name("a"));
        assert!(Step::Index(3).is_index());
    }

    #[test]
    fn a_fault_in_text_that_is_not_one_json_value_is_not_json() {
        // The checks apply only to text that is exactly one JSON value.
        let any = |_: &[Step]| SuiteCode::ValidationError;
        for text in [
            r#"{"a":1,"a":2"#,
            r#"{"a":1,"a":2} x"#,
            r#"{"a":{"b":1,"b":2},"c":"#,
            r#"{"a":"\udc00""#,
            r#"{"a":"\udc00"} x"#,
            r#"{"a":"\ud800","b":}"#,
        ] {
            assert_eq!(parse_json_text(text, &any), Err(Refused::NotJson), "{text}");
        }
        // The same faults in complete text are faults.
        for text in [
            r#"{"a":1,"a":2}"#,
            r#" {"a":1,"a":2} "#,
            r#"{"a":"\udc00"}"#,
            r#"{"a":"\ud800","b":1}"#,
        ] {
            assert!(
                matches!(parse_json_text(text, &any), Err(Refused::Fault(_))),
                "{text}"
            );
        }
    }
}
