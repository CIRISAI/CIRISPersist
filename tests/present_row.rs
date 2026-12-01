//! Lane ROW: building one `PRow` from held statements, and the kind helpers.

use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::federation::edition2::names::{Name, RowId};
use ciris_persist::present::kind::*;
use ciris_persist::present::row::PresentError;
use ciris_persist::present::PRow;
use ciris_verify_core::cde::Value;

const ROW: RowId = RowId([9; 32]);

fn t(s: &str) -> Value {
    Value::Text(s.into())
}

fn stmt(n: u8, iss: &str, author: Option<&str>, family: &str, sub: &str) -> AdmittedRow {
    AdmittedRow {
        row_id: ROW,
        statement_id: [n; 32],
        kid: [n + 100; 32],
        iss: iss.into(),
        sub: sub.into(),
        row_type: "scores".into(),
        family: family.into(),
        author: author.map(str::to_owned),
        asserted_at_ms: 1_700_000_000_123,
        payload: Value::Map(vec![(t("dimension"), t("membership:widening:v1"))]),
        names: vec![],
        role: None,
        bytes: vec![],
    }
}

fn key_of(n: u8) -> String {
    ciris_verify_core::edition2::identity_ref(&[n + 100; 32])
}

#[test]
fn counted_row_presents_least_statement_id() {
    let v = [
        stmt(5, "a", None, "membership:.stage", "g"),
        stmt(2, "b", None, "membership:.stage", "g"),
        stmt(7, "c", None, "membership:.stage", "g"),
    ];
    let r = PRow::from_voices(&v, &[None, None, None]).unwrap();
    assert_eq!(r.signer, key_of(2));
    assert_eq!(r.voices[0].statement_id, [2; 32]);
    assert!(is_counted(&r));
    assert_eq!(r.id, ROW);
    assert_eq!(r.asserted_at_ms, 1_700_000_000_123);
}

#[test]
fn voices_follow_presenting_in_statement_order() {
    let v = [
        stmt(7, "c", None, "f", "g"),
        stmt(2, "b", None, "f", "g"),
        stmt(5, "a", None, "f", "g"),
    ];
    let r = PRow::from_voices(&v, &[Some(7), Some(2), Some(5)]).unwrap();
    let ids: Vec<u8> = r.voices.iter().map(|x| x.statement_id[0]).collect();
    assert_eq!(ids, [2, 5, 7]);
    assert_eq!(r.voices[0].first_held_us, Some(2));
    assert_eq!(r.voices[2].first_held_us, Some(7));
    assert_eq!(r.voices[1].iat, Some(1_700_000_000));
}

#[test]
fn authored_row_presents_the_authors_statement() {
    let v = [
        stmt(
            1,
            "delegate",
            Some("owner"),
            "self:delegates_to",
            "delegate",
        ),
        stmt(9, "owner", Some("owner"), "self:delegates_to", "delegate"),
    ];
    let r = PRow::from_voices(&v, &[None, None]).unwrap();
    assert_eq!(r.signer, key_of(9));
    assert_eq!(r.voices[1].iss, "delegate");
    assert!(!is_counted(&r));
}

#[test]
fn authored_row_without_author_statement_errors() {
    let mut d = stmt(1, "delegate", Some("owner"), "f", "delegate");
    d.role = Some("delegate".into());
    let v = [d];
    assert_eq!(
        PRow::from_voices(&v, &[None]).unwrap_err(),
        PresentError::NoAuthorStatement
    );
}

#[test]
fn mismatched_row_ids_error() {
    let mut b = stmt(2, "b", None, "f", "g");
    b.row_id = RowId([1; 32]);
    let v = [stmt(1, "a", None, "f", "g"), b];
    assert_eq!(
        PRow::from_voices(&v, &[None, None]).unwrap_err(),
        PresentError::MixedRows
    );
    assert_eq!(
        PRow::from_voices(&[], &[]).unwrap_err(),
        PresentError::Empty
    );
    assert_eq!(
        PRow::from_voices(&v[..1], &[]).unwrap_err(),
        PresentError::HeldLength
    );
}

#[test]
fn names_flatten_dedupe_and_carry_the_attached_head() {
    let a = RowId([1; 32]);
    let b = RowId([2; 32]);
    let c = RowId([3; 32]);
    let nm = |role: &str, row| Name {
        role: role.into(),
        row,
    };
    let mut s1 = stmt(1, "a", None, "f", "g");
    s1.names = vec![nm("head", a), nm("also:cites", b), nm("prev", a)];
    s1.payload = Value::Map(vec![(
        t("attached_head_digest"),
        Value::Array(vec![Value::Nint(15), Value::Bytes(vec![3; 32])]),
    )]);
    let mut s2 = stmt(2, "b", None, "f", "g");
    s2.names = s1.names.clone();
    let r = PRow::from_voices(&[s1, s2], &[None, None]).unwrap();
    assert_eq!(r.names, vec![a, b, c]);
    assert_eq!(r.refs.len(), 3);
    assert_eq!(single_ref(&r, "head"), Some(&a));
    assert_eq!(single_ref(&r, "target"), None);
    assert_eq!(refs_role(&r, "also:cites").collect::<Vec<_>>(), vec![&b]);
}

#[test]
fn owner_binding_with_one_statement_is_incomplete() {
    let v = [stmt(
        1,
        "node",
        Some("owner"),
        "ownership:.relation:.target_kind:.version",
        "node",
    )];
    assert_eq!(
        PRow::from_voices(&v, &[None]).unwrap_err(),
        PresentError::Incomplete
    );
}

#[test]
fn owner_binding_with_the_owner_only_is_incomplete() {
    let v = [
        stmt(1, "owner", Some("owner"), "ownership:.r:.k:.v", "node"),
        stmt(2, "owner", Some("owner"), "ownership:.r:.k:.v", "node"),
    ];
    assert_eq!(
        PRow::from_voices(&v, &[None, None]).unwrap_err(),
        PresentError::Incomplete
    );
}

#[test]
fn owner_binding_with_two_presents_the_bound_node() {
    let v = [
        stmt(1, "owner", Some("owner"), "ownership:.r:.k:.v", "node"),
        stmt(9, "node", Some("owner"), "ownership:.r:.k:.v", "node"),
        stmt(5, "third", Some("owner"), "ownership:.r:.k:.v", "node"),
    ];
    let r = PRow::from_voices(&v, &[None, None, None]).unwrap();
    assert_eq!(r.signer, key_of(9));
    assert_eq!(r.voices.len(), 3);
    assert!(r.voices[1..].iter().any(|x| x.iss == "owner"));
}

#[test]
fn duplicate_statement_is_one_voice() {
    let v = [stmt(1, "a", None, "f", "g"), stmt(1, "a", None, "f", "g")];
    let r = PRow::from_voices(&v, &[None, None]).unwrap();
    assert_eq!(r.voices.len(), 1);
}

#[test]
fn registry_patterns() {
    assert_eq!(registry_pattern("membership:.stage"), "membership:{stage}");
    assert_eq!(registry_pattern("key:record"), "key:record");
    assert_eq!(
        registry_pattern("trust:.job:.version"),
        "trust:{job}:{version}"
    );
    assert_eq!(registry_pattern("a:.:b"), "a:*:b");
}

#[test]
fn dimension_splits() {
    let p = Value::Map(vec![(t("dimension"), t("membership:widening:v1"))]);
    let d = dimension(&p).unwrap();
    assert_eq!(leaf_and_version(d), (vec!["widening"], Some("v1")));
    assert_eq!(
        leaf_and_version("ownership:responsible_party:node:v2"),
        (vec!["responsible_party", "node"], Some("v2"))
    );
    assert_eq!(leaf_and_version("a:b"), (vec!["b"], None));
    assert_eq!(dimension(&Value::Map(vec![])), None);
}

#[test]
fn family_params() {
    assert_eq!(
        family_param("quarantine:.state", "quarantine:held:v1").as_deref(),
        Some("held")
    );
    assert_eq!(
        family_param("trust:.job:.version", "trust:confers:v1").as_deref(),
        Some("confers")
    );
    assert_eq!(family_param("key:record", "key:record"), None);
    assert_eq!(family_param("quarantine:.state", "quarantine"), None);
}

#[test]
fn typed_readers() {
    let p = Value::Map(vec![
        (t("s"), t("x")),
        (t("n"), Value::Uint(5)),
        (t("b"), Value::Bool(true)),
        (t("ks"), Value::Array(vec![t("k2"), t("k1"), t("k2")])),
    ]);
    assert_eq!(text_of(&p, "s"), Some("x"));
    assert_eq!(ms_of(&p, "n"), Some(5));
    assert_eq!(u64_of(&p, "s"), None);
    assert_eq!(bool_of(&p, "b"), Some(true));
    assert_eq!(bool_of(&p, "n"), None);
    assert_eq!(identity_refs_of(&p, "ks").len(), 2);
    assert!(identity_refs_of(&p, "none").is_empty());
}

#[test]
fn owner_binding_node_and_third_party_is_incomplete() {
    let v = [
        stmt(1, "third", Some("owner"), "ownership:.r:.k:.v", "node"),
        stmt(9, "node", Some("owner"), "ownership:.r:.k:.v", "node"),
    ];
    assert_eq!(
        PRow::from_voices(&v, &[None, None]).unwrap_err(),
        PresentError::Incomplete
    );
}

#[test]
fn rotation_presents_the_new_key_not_the_old() {
    // Both statements share the person's iss; the old key's carries a role.
    let new_key = key_of(8);
    let mut old = stmt(1, "person", Some("person"), "key:record", &new_key);
    old.role = Some("predecessor_key".into());
    let new = stmt(8, "person", Some("person"), "key:record", &new_key);
    let r = PRow::from_voices(&[old, new], &[None, None]).unwrap();
    assert_eq!(r.signer, new_key);
    assert_eq!(r.voices[1].statement_id, [1; 32]);
}

#[test]
fn key_record_requires_the_records_own_key() {
    let mut s = stmt(8, "person", Some("person"), "key:record", &key_of(3));
    s.role = None;
    assert_eq!(
        PRow::from_voices(&[s], &[None]).unwrap_err(),
        PresentError::NoAuthorStatement
    );
}

#[test]
fn occurrence_presents_the_authors_statement() {
    let id = stmt(9, "person", Some("person"), "identity:occurrence", "person");
    let dev = stmt(1, "node", Some("person"), "identity:occurrence", "person");
    let r = PRow::from_voices(&[dev, id], &[None, None]).unwrap();
    assert_eq!(r.signer, key_of(9));
}

#[test]
fn two_author_candidates_pick_the_least_statement_id() {
    // RULED (Kernel G2): `AmbiguousAuthor` is gone. Both orders, same row.
    let a = stmt(2, "o", Some("o"), "identity:occurrence", "x");
    let b = stmt(1, "o", Some("o"), "identity:occurrence", "x");
    let c = stmt(5, "dev", Some("o"), "identity:occurrence", "x");
    let r1 = PRow::from_voices(&[a.clone(), b.clone(), c.clone()], &[None; 3]).unwrap();
    let r2 = PRow::from_voices(&[c, b, a], &[None; 3]).unwrap();
    assert_eq!(r1.signer, key_of(1));
    assert_eq!(r1.signer, r2.signer);
    let ids = |r: &PRow| r.voices.iter().map(|v| v.statement_id).collect::<Vec<_>>();
    assert_eq!(ids(&r1), ids(&r2));
    assert_eq!(ids(&r1), vec![[1; 32], [2; 32], [5; 32]]);
}

#[test]
fn counted_row_is_identical_in_either_order() {
    let a = stmt(5, "a", None, "membership:.stage", "g");
    let b = stmt(2, "b", None, "membership:.stage", "g");
    let r1 = PRow::from_voices(&[a.clone(), b.clone()], &[Some(5), Some(2)]).unwrap();
    let r2 = PRow::from_voices(&[b, a], &[Some(2), Some(5)]).unwrap();
    assert_eq!(format!("{r1:?}"), format!("{r2:?}"));
    assert_eq!(r1.signer, key_of(2));
}
