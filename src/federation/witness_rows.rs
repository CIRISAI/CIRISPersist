//! Test-only row builders shared by the in-library witnesses the mutation
//! scopes judge (the mutants build runs the lib only). Rows are built below
//! every door: the functions under test are pure or read held state.

use crate::federation::Attestation;

/// An attestation of `attestation_type` by `attester` about `subject`, whose
/// envelope is `envelope`, on the federation tier at a fixed instant.
pub(crate) fn attestation(
    id: &str,
    attester: &str,
    subject: &str,
    attestation_type: &str,
    envelope: serde_json::Value,
) -> Attestation {
    let at: chrono::DateTime<chrono::Utc> = "2026-06-01T00:00:00Z".parse().unwrap();
    Attestation {
        attestation_id: id.to_owned(),
        attesting_key_id: attester.to_owned(),
        attested_key_id: subject.to_owned(),
        attestation_type: attestation_type.to_owned(),
        weight: None,
        asserted_at: at,
        expires_at: None,
        attestation_envelope: envelope,
        original_content_hash: "00".repeat(32),
        scrub_signature_classical: "sig".to_owned(),
        scrub_signature_pqc: None,
        scrub_key_id: attester.to_owned(),
        scrub_timestamp: at,
        pqc_completed_at: None,
        persist_row_hash: format!("h-{id}"),
        subject_key_ids: Vec::new(),
        withdraws_admission_rule: None,
        cohort_scope: "federation".to_owned(),
        tier: "federation".to_owned(),
        promoted_at: None,
        additional_scrubs: Vec::new(),
    }
}

#[cfg(test)]
mod subject_id_witnesses {
    //! `validate_subject_key_ids`: one rule for every door, each clause by
    //! the words it refuses in.
    use crate::federation::{edition2::group_id::GROUP_REF_PREFIX, validate_subject_key_ids};
    use base64::Engine as _;

    fn segment() -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32])
    }

    fn refused<S: AsRef<str>>(ids: &[S]) -> String {
        let ids: Vec<String> = ids.iter().map(|s| s.as_ref().to_owned()).collect();
        validate_subject_key_ids(&ids).unwrap_err().to_string()
    }

    fn accepted<S: AsRef<str>>(ids: &[S]) {
        let ids: Vec<String> = ids.iter().map(|s| s.as_ref().to_owned()).collect();
        validate_subject_key_ids(&ids).expect("canonical ids");
    }

    #[test]
    fn a_plain_lowercase_id_is_canonical_and_the_empty_list_is() {
        accepted::<&str>(&[]);
        accepted(&["key-a", "node.b", "canonical", "c"]);
        assert!(refused(&[""]).contains("empty"));
        assert!(refused(&["a b"]).contains("whitespace"));
        assert!(refused(&["tab\tid"]).contains("whitespace"));
        assert!(refused(&["KeyA"]).contains("uppercase"));
        assert!(refused(&["fine", "fine-2", "Bad"]).contains("uppercase"));
        assert!(
            refused(&["Bad"]).contains("\"Bad\""),
            "the refusal names the id"
        );
    }

    #[test]
    fn a_group_ref_is_one_43_character_segment_and_keeps_its_case() {
        let ok = format!("{GROUP_REF_PREFIX}{}", segment());
        assert!(
            ok.bytes().any(|b| b.is_ascii_uppercase()),
            "the witness segment carries an uppercase character"
        );
        accepted(&[&ok]);
        accepted(&["x", &ok, "y"]);
        let said = refused(&[&format!("{GROUP_REF_PREFIX}short")]);
        assert!(said.contains("group-ref"), "{said}");
        let said = refused(&[&format!("{GROUP_REF_PREFIX}{}x", segment())]);
        assert!(said.contains("group-ref"), "{said}");
    }

    #[test]
    fn an_identity_ref_is_the_lowercase_prefix_and_one_43_character_segment() {
        let prefix = crate::federation::namespace::key_segment::IDENTITY_REF_PREFIX;
        let ok = format!("{prefix}{}", segment());
        accepted(&[&ok]);
        accepted(&["x", &ok]);
        let said = refused(&[&format!("{prefix}short")]);
        assert!(said.contains("identity-ref"), "{said}");
        let upper = format!("{}{}", prefix.to_uppercase(), segment());
        let said = refused(&[&upper]);
        assert!(
            said.contains("identity-ref"),
            "{said}: a prefix in another case"
        );
        // An id as long as the prefix, not under it, is judged as a plain id.
        accepted(&[&"a".repeat(prefix.len())]);
        assert!(refused(&[&"A".repeat(prefix.len())]).contains("uppercase"));
    }

    #[test]
    fn a_canonical_id_is_lowercase_sha256_and_64_lowercase_hex() {
        let hex64 = "ab".repeat(32);
        accepted(&[&format!("canonical:sha256:{hex64}")]);
        let said = refused(&[&format!("CANONICAL:sha256:{hex64}")]);
        assert!(said.contains("canonical prefix is not lowercase"), "{said}");
        let said = refused(&[&format!("Canonical:sha256:{hex64}")]);
        assert!(said.contains("canonical prefix is not lowercase"), "{said}");
        let said = refused(&[&format!("canonical:SHA256:{hex64}")]);
        assert!(said.contains("hash family is not lowercase"), "{said}");
        let said = refused(&[&format!("canonical:Sha256:{hex64}")]);
        assert!(said.contains("hash family is not lowercase"), "{said}");
        let said = refused(&[&format!("canonical:md5:{hex64}")]);
        assert!(said.contains("not sha256"), "{said}");
        let said = refused(&["canonical:sha25"]);
        assert!(said.contains("not sha256"), "{said}");
        let said = refused(&["canonical:"]);
        assert!(said.contains("not sha256"), "{said}");
        let said = refused(&[&format!("canonical:sha256:{}", "AB".repeat(32))]);
        assert!(said.contains("64 lowercase hex"), "{said}");
        let said = refused(&[&format!("canonical:sha256:{}", &hex64[1..])]);
        assert!(said.contains("64 lowercase hex"), "{said}");
        let said = refused(&[&format!("canonical:sha256:{}0", hex64)]);
        assert!(said.contains("64 lowercase hex"), "{said}");
        let said = refused(&[&format!("canonical:sha256:{}g", &hex64[1..])]);
        assert!(said.contains("64 lowercase hex"), "{said}");
        let digits = "0123456789".repeat(6) + "0123";
        accepted(&[&format!("canonical:sha256:{digits}")]);
        accepted(&[&format!("canonical:sha256:{}", "f".repeat(64))]);
        let said = refused(&[&format!("canonical:sha256:{}", "g".repeat(64))]);
        assert!(said.contains("64 lowercase hex"), "{said}");
    }
}

#[cfg(test)]
mod mirror_members_witnesses {
    use super::attestation;
    use crate::federation::admission::check_row_mirror_members_closed;
    use crate::federation::envelope::row_paths;
    use serde_json::json;

    #[test]
    fn the_signed_row_mirror_carries_only_its_seven_members() {
        let row = attestation("mm-1", "a", "s", "scores", json!({}));
        let mut ok = serde_json::Map::new();
        for m in row_paths::ALL {
            ok.insert(m.to_owned(), json!(null));
        }
        check_row_mirror_members_closed(&row, &serde_json::Value::Object(ok.clone()))
            .expect("every member is one of the seven");
        check_row_mirror_members_closed(&row, &json!({})).expect("no members");
        check_row_mirror_members_closed(&row, &json!(null))
            .expect("not an object: not this rule's");
        let mut extra = ok;
        extra.insert("bogus_member".into(), json!(1));
        let e =
            check_row_mirror_members_closed(&row, &serde_json::Value::Object(extra)).unwrap_err();
        let said = e.to_string();
        assert!(
            said.contains("bogus_member") && said.contains("mm-1"),
            "{said}"
        );
        assert!(
            said.contains("envelope_row_member_unknown") || said.contains("mirror member"),
            "{said}"
        );
    }
}

/// The two ledger leaves a node signs: a credits balance and an expertise
/// score, as `scores` rows below every door.
#[cfg(test)]
pub(crate) fn ledger_rows(node: &str) -> (Attestation, Attestation) {
    let credits = attestation(
        "lg-credits",
        node,
        "lg-contributor",
        "scores",
        serde_json::json!({
            "dimension": "credits:health:en:topic:v1",
            "balance": 2.5,
        }),
    );
    let expertise = attestation(
        "lg-expertise",
        node,
        "lg-contributor",
        "scores",
        serde_json::json!({
            "dimension": "expertise:health:en:v1",
            "expertise": 0.5,
            "is_active": true,
        }),
    );
    (credits, expertise)
}

#[cfg(test)]
mod ledger_value_witnesses {
    use crate::federation::ledger_projection::decimal_in_unit;

    fn n(s: &str) -> serde_json::Number {
        serde_json::from_str(s).expect("a number")
    }

    #[test]
    fn a_decimal_is_in_the_unit_interval_inclusive_and_exact() {
        for yes in ["0", "1", "0.5", "1.0", "0.0", "0.999999999999999999"] {
            assert!(decimal_in_unit(&n(yes)), "{yes}");
        }
        for no in ["-0.1", "2", "1.00000000000000001", "1.5", "-1"] {
            assert!(!decimal_in_unit(&n(no)), "{no}");
        }
    }
}
