//! `jcs_canonicalize` — one JSON document to its RFC 8785 (JCS) bytes.
//!
//! v63.0.0 (item 9, for the Agent). The helper behind the module-level Python
//! function `ciris_persist.jcs_canonicalize(doc) -> bytes`. It takes no
//! engine, runtime, store or global state, so it is safe on every wheel target
//! (android and ios included) and from any thread. It replaces
//! `ciris_verify_jcs_canonicalize`, which CIRISVerify 24.0.0 deletes.
//!
//! # Contract
//!
//! - **Input**: the UTF-8 bytes of one JSON document (any value, not only an
//!   object). It is parsed with `serde_json` (features `arbitrary_precision`
//!   and `raw_value`, as everywhere in persist) into a `Value`, then
//!   serialized with `serde_jcs::to_vec`. It does NOT go through the epoch
//!   gate `ceg_produce_canonicalize` applies: the output is always JCS.
//! - **Output**: the raw RFC 8785 bytes: members sorted by UTF-16 code units,
//!   no whitespace, non-ASCII as literal UTF-8, so a literal character and its
//!   `\u` escape in the input give the same bytes.
//! - **Errors** ([`JcsInputError`]; the Python wrapper raises `ValueError`):
//!   input that is not valid UTF-8, input that is not one valid JSON document
//!   (this includes `NaN`, `Infinity`, `-Infinity`, a leading BOM, trailing
//!   text, a lone surrogate escape, and nesting deeper than serde_json's
//!   recursion limit of 128), and a canonicalization failure.
//! - **Duplicate object keys**: the last one wins (serde_json's `Map` replaces
//!   the earlier value), so `{"a":1,"a":2}` canonicalizes as `{"a":2}`.
//!   Pinned by tests.
//! - **Numbers**: what `serde_jcs` emits for the number as serde_json holds it
//!   (see `jcs_canonicalize_tests`: the edge values are pinned there against
//!   Verify 23.16.0's `jcs::canonicalize`, which the CIRISVerify C export
//!   called, and as literals).

use serde_json::Value;

/// Why a document did not canonicalize.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JcsInputError {
    /// The input is not valid UTF-8.
    #[error("jcs_canonicalize: input is not valid UTF-8: {0}")]
    InvalidUtf8(String),
    /// The input is not one valid JSON document.
    #[error("jcs_canonicalize: input is not valid JSON: {0}")]
    InvalidJson(String),
    /// The parsed value did not canonicalize.
    #[error("jcs_canonicalize: the value cannot be canonicalized: {0}")]
    Canonicalization(String),
}

/// Canonicalize one JSON document, given as UTF-8 bytes, to RFC 8785 bytes.
///
/// # Errors
/// [`JcsInputError`], see the module docs. Never panics.
pub fn jcs_canonicalize_bytes(input: &[u8]) -> Result<Vec<u8>, JcsInputError> {
    let text = std::str::from_utf8(input).map_err(|e| JcsInputError::InvalidUtf8(e.to_string()))?;
    let value: Value =
        serde_json::from_str(text).map_err(|e| JcsInputError::InvalidJson(e.to_string()))?;
    serde_jcs::to_vec(&value).map_err(|e| JcsInputError::Canonicalization(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn persist(json: &str) -> Vec<u8> {
        jcs_canonicalize_bytes(json.as_bytes()).expect("canonicalizes")
    }

    fn verify_23_16(json: &str) -> Vec<u8> {
        let v: Value = serde_json::from_str(json).unwrap();
        ciris_verify_core::jcs::canonicalize(&v).expect("verify canonicalizes")
    }

    /// Verify's edge values, as JSON text.
    const EDGES: &[&str] = &[
        "0",
        "-0.0",
        "-0",
        "1",
        "-1",
        "18446744073709551615",
        "-9223372036854775808",
        "9007199254740993",
        "9007199254740992",
        "1e21",
        "1e-7",
        "5e-324",
        "1.7976931348623157e308",
        "0.1",
        "-1.5e300",
        "100",
        "1.0",
        "123456789012345680000",
        "0.000001",
        "1e-6",
        "4.5",
        "2e-3",
    ];

    /// (1) Byte-identical to `ciris_verify_core::jcs::canonicalize` (the
    /// function the CIRISVerify C export called) on the edge values. When the
    /// re-pin drops Verify's encoder this test goes and
    /// `edge_values_are_pinned_as_literals` stays.
    #[test]
    fn edge_numbers_match_verify_23_16() {
        for e in EDGES {
            assert_eq!(
                persist(e),
                verify_23_16(e),
                "persist vs verify 23.16.0 on {e}: {} vs {}",
                String::from_utf8_lossy(&persist(e)),
                String::from_utf8_lossy(&verify_23_16(e)),
            );
        }
    }

    /// The RFC 8785 §3.2.2.3 (ECMAScript) renderings that are not in doubt.
    #[test]
    fn edge_values_are_pinned_as_literals() {
        for (input, want) in [
            ("0", "0"),
            ("-0.0", "0"),
            ("1", "1"),
            ("-1", "-1"),
            ("1e21", "1e+21"),
            ("1e-7", "1e-7"),
            ("5e-324", "5e-324"),
            ("1.7976931348623157e308", "1.7976931348623157e+308"),
            ("0.1", "0.1"),
            ("-1.5e300", "-1.5e+300"),
            ("100", "100"),
            ("1.0", "1"),
            ("0.000001", "0.000001"),
            ("1e-6", "0.000001"),
        ] {
            assert_eq!(
                String::from_utf8(persist(input)).unwrap(),
                want,
                "input {input}"
            );
        }
    }

    /// Every control character, a quote and a backslash, in a value and as a
    /// key: against Verify, and the short escapes by name.
    #[test]
    fn control_characters_match_verify_23_16() {
        for c in 0u32..0x20 {
            let ch = char::from_u32(c).unwrap();
            let doc = serde_json::json!({ format!("k{ch}"): format!("v{ch}\"\\") }).to_string();
            assert_eq!(persist(&doc), verify_23_16(&doc), "control U+{c:04X}");
        }
        assert_eq!(
            String::from_utf8(persist(r#""\b\t\n\f\r\u0001\u001f\"\\""#)).unwrap(),
            "\"\\b\\t\\n\\f\\r\\u0001\\u001f\\\"\\\\\"",
        );
    }

    /// UTF-16 code-unit key order: a non-BMP key (a surrogate pair, 0xD83D...)
    /// sorts BEFORE a BMP key above the surrogates (U+FFFD), though its code
    /// point is larger.
    #[test]
    fn key_order_is_utf16_and_matches_verify_23_16() {
        let doc = "{\"\u{FFFD}\":1,\"\u{1F600}\":2,\"a\":3,\"\u{E000}\":4,\"\u{10000}\":5}";
        assert_eq!(persist(doc), verify_23_16(doc));
        let s = String::from_utf8(persist(doc)).unwrap();
        assert!(
            s.find('\u{1F600}').unwrap() < s.find('\u{FFFD}').unwrap(),
            "a surrogate pair sorts before U+FFFD: {s}"
        );
        assert!(s.find('a').unwrap() < s.find('\u{1F600}').unwrap());
    }

    /// Nesting and mixed containers, against Verify.
    #[test]
    fn nesting_matches_verify_23_16() {
        let doc = r#"{"z":[1,{"b":[],"a":{}},[[],[[]]],null,true,"x"],"a":{"c":{"b":{"a":0.5}}}}"#;
        assert_eq!(persist(doc), verify_23_16(doc));
        assert_eq!(
            String::from_utf8(persist(doc)).unwrap(),
            r#"{"a":{"c":{"b":{"a":0.5}}},"z":[1,{"a":{},"b":[]},[[],[[]]],null,true,"x"]}"#
        );
    }

    /// A literal UTF-8 character and its `\u` escape give the same bytes, and
    /// the output carries the literal character.
    #[test]
    fn literal_and_escaped_characters_agree() {
        assert_eq!(persist("\"é\u{1F600}\""), persist(r#""é😀""#));
        assert_eq!(persist("\"é\""), "\"é\"".as_bytes());
        assert_eq!(persist("{\"é\":1}"), persist(r#"{"é":1}"#));
    }

    /// Duplicate keys: the last one wins (serde_json's `Map` insert replaces).
    #[test]
    fn duplicate_keys_last_wins() {
        assert_eq!(persist(r#"{"a":1,"a":2}"#), br#"{"a":2}"#);
        assert_eq!(
            persist(r#"{"a":1,"b":0,"a":{"c":1}}"#),
            br#"{"a":{"c":1},"b":0}"#
        );
    }

    /// Integers beyond 2^53 with `arbitrary_precision` on. What `serde_jcs`
    /// emits is pinned here and compared to Verify (which renders them through
    /// an f64, as ECMAScript does).
    #[test]
    fn integers_beyond_2_53_are_pinned() {
        for (input, want) in [
            ("9007199254740992", "9007199254740992"),
            ("9007199254740993", "9007199254740992"),
            ("18446744073709551615", "18446744073709552000"),
            ("-9223372036854775808", "-9223372036854776000"),
        ] {
            let got = String::from_utf8(persist(input)).unwrap();
            assert_eq!(got, want, "persist renders {input}");
            assert_eq!(
                got.as_bytes(),
                verify_23_16(input).as_slice(),
                "persist and verify 23.16.0 agree on {input}"
            );
        }
    }

    /// NaN and the infinities are not JSON: refused as invalid JSON, never
    /// canonicalized.
    #[test]
    fn non_finite_numbers_are_invalid_json() {
        for bad in ["NaN", "Infinity", "-Infinity", "[NaN]", r#"{"a":Infinity}"#] {
            assert!(
                matches!(
                    jcs_canonicalize_bytes(bad.as_bytes()),
                    Err(JcsInputError::InvalidJson(_))
                ),
                "{bad}"
            );
        }
    }

    /// The other refusals: never a panic, always a named error.
    #[test]
    fn bad_inputs_are_named_errors() {
        assert!(matches!(
            jcs_canonicalize_bytes(&[b'"', 0xff, b'"']),
            Err(JcsInputError::InvalidUtf8(_))
        ));
        for bad in [
            "",
            "{",
            "{not json",
            "[1,]",
            "1 2",
            "\u{feff}1",
            r#""\ud800""#,
            "{'a':1}",
        ] {
            assert!(
                matches!(
                    jcs_canonicalize_bytes(bad.as_bytes()),
                    Err(JcsInputError::InvalidJson(_))
                ),
                "{bad:?}"
            );
        }
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(matches!(
            jcs_canonicalize_bytes(deep.as_bytes()),
            Err(JcsInputError::InvalidJson(_))
        ));
        // Every error names the function.
        let e = jcs_canonicalize_bytes(b"{").unwrap_err().to_string();
        assert!(e.starts_with("jcs_canonicalize: "), "{e}");
    }

    /// A non-object document is canonicalized as it is.
    #[test]
    fn scalars_and_arrays_canonicalize() {
        assert_eq!(persist("  [ 3 , 1 ] "), b"[3,1]");
        assert_eq!(persist("null"), b"null");
        assert_eq!(persist("\"x\""), b"\"x\"");
    }

    fn arb_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<u64>().prop_map(|n| serde_json::json!(n)),
            any::<i64>().prop_map(|n| serde_json::json!(n)),
            any::<f64>()
                .prop_filter("finite", |f| f.is_finite())
                .prop_map(|f| serde_json::json!(f)),
            any::<String>().prop_map(Value::String),
        ];
        leaf.prop_recursive(4, 48, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                prop::collection::vec((any::<String>(), inner), 0..6)
                    .prop_map(|kv| Value::Object(kv.into_iter().collect())),
            ]
        })
    }

    proptest! {
        /// (1) Over arbitrary values, persist's bytes equal Verify 23.16.0's.
        #[test]
        fn arbitrary_values_match_verify_23_16(v in arb_value()) {
            let text = serde_json::to_string(&v).unwrap();
            let got = jcs_canonicalize_bytes(text.as_bytes()).unwrap();
            let want = ciris_verify_core::jcs::canonicalize(&v).unwrap();
            prop_assert_eq!(got, want);
        }

        /// The output is itself canonical: canonicalizing it again is a no-op.
        #[test]
        fn canonicalization_is_idempotent(v in arb_value()) {
            let text = serde_json::to_string(&v).unwrap();
            let once = jcs_canonicalize_bytes(text.as_bytes()).unwrap();
            let twice = jcs_canonicalize_bytes(&once).unwrap();
            prop_assert_eq!(once, twice);
        }
    }
}
