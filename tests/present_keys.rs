//! The key lane over hand-built rows (`ciris_persist::present::keys`).

use ciris_persist::federation::edition2::names::{Name, RowId};
use ciris_persist::present::k5::key_end::KeyView;
use ciris_persist::present::k5::key_end::{
    conclude_rule, counts, counts_by, ended, live, successor, well_formed, EndRule, KeyEndRow,
};
use ciris_persist::present::k5::layers::{conclude, kept};
use ciris_persist::present::keys::{derive, key_reading, KeyCtx, KeyDeriveError};
use ciris_persist::present::{PRow, PVoice};
use ciris_verify_core::cde::Value;
use std::collections::BTreeSet;

fn id(n: u8) -> RowId {
    RowId([n; 32])
}

fn t(s: &str) -> Value {
    Value::Text(s.into())
}

fn voice(key: &str) -> PVoice {
    PVoice {
        statement_id: [9; 32],
        key: key.into(),
        iss: key.into(),
        iat: None,
        first_held_us: None,
    }
}

/// A row with the given payload members; every other fact default.
fn row(
    n: u8,
    family: &str,
    sub: &str,
    at: i64,
    voices: &[&str],
    members: Vec<(&str, Value)>,
) -> PRow {
    let payload = Value::Map(members.into_iter().map(|(k, v)| (t(k), v)).collect());
    PRow {
        id: id(n),
        signer: voices.first().copied().unwrap_or(sub).into(),
        names: vec![],
        refs: vec![],
        row_type: "attests".into(),
        family: family.into(),
        sub: sub.into(),
        author: None,
        asserted_at_ms: at,
        payload: Some(payload),
        voices: voices.iter().map(|k| voice(k)).collect(),
        seat: Default::default(),
        win: Default::default(),
        key: Default::default(),
        content: Default::default(),
        aud: Default::default(),
        standing: Default::default(),
        mls: Default::default(),
        grant: None,
    }
}

fn itype(words: &[&str]) -> (&'static str, Value) {
    (
        "identity_type",
        Value::Tag(
            258,
            Box::new(Value::Array(words.iter().map(|w| t(w)).collect())),
        ),
    )
}

fn vu(n: u64) -> (&'static str, Value) {
    ("valid_until", Value::Uint(n))
}

fn record(n: u8, key: &str, at: i64, ty: &[&str], extra: Vec<(&str, Value)>) -> PRow {
    let mut m = vec![itype(ty)];
    m.extend(extra);
    let mut r = row(n, "key:record", key, at, &[key], m);
    derive(&mut r, &KeyCtx::default()).unwrap();
    r
}

#[test]
fn user_record_must_not_state_an_end() {
    let r = record(1, "A", 10, &["user"], vec![]);
    let x = r.record().unwrap();
    assert_eq!(
        (x.key.as_str(), x.from, x.until, x.end),
        ("A", 10, None, EndRule::Forbidden)
    );
    assert!(well_formed(&r, 1000));
    let r = record(2, "A", 10, &["user"], vec![vu(50)]);
    assert!(
        !well_formed(&r, 1000),
        "a user record stating an end is refused"
    );
}

#[test]
fn accord_holder_forbids_an_end_too() {
    let r = record(1, "H", 10, &["accord_holder"], vec![]);
    assert_eq!(r.record().unwrap().end, EndRule::Forbidden);
}

#[test]
fn node_record_requires_an_end_and_reads_valid_until() {
    let r = record(1, "N", 10, &["node"], vec![vu(60)]);
    let x = r.record().unwrap();
    assert_eq!((x.from, x.until, x.end), (10, Some(60), EndRule::Required));
    assert_eq!(x.sigs, &["N".to_string()]);
    assert!(well_formed(&r, 100));
    assert!(
        !well_formed(&record(2, "N", 10, &["node"], vec![]), 100),
        "node with no end"
    );
    assert_eq!(
        record(3, "G", 10, &["agent"], vec![]).record().unwrap().end,
        EndRule::Required
    );
}

#[test]
fn a_record_carrying_room_may_state_an_end() {
    let r = record(1, "N", 10, &["node"], vec![("room", t("room-x"))]);
    assert_eq!(r.record().unwrap().end, EndRule::Optional);
    assert!(well_formed(&r, 100));
}

#[test]
fn other_identity_types_may_state_an_end() {
    assert_eq!(
        record(1, "O", 10, &["service"], vec![])
            .record()
            .unwrap()
            .end,
        EndRule::Optional
    );
    assert_eq!(
        record(2, "O", 10, &[], vec![]).record().unwrap().end,
        EndRule::Optional
    );
}

#[test]
fn rotation_takes_its_predecessor_from_the_context() {
    let mut r = row(
        2,
        "key:record",
        "B",
        20,
        &["B", "A"],
        vec![itype(&["user"])],
    );
    r.refs = vec![Name {
        role: "target".into(),
        row: id(1),
    }];
    r.names = vec![id(1)];
    derive(
        &mut r,
        &KeyCtx {
            predecessor_key: Some("A".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let x = r.record().unwrap();
    assert_eq!(x.succ_of.map(String::as_str), Some("A"));
    assert_eq!(
        x.at_old,
        Some(20),
        "the old key's statement over the same payload"
    );
    assert_eq!(x.sigs, &["B".to_string(), "A".to_string()]);
    assert!(well_formed(&r, 100));
}

#[test]
fn rotation_without_the_old_keys_voice_has_no_at_old() {
    let mut r = row(2, "key:record", "B", 20, &["B"], vec![itype(&["user"])]);
    r.refs = vec![Name {
        role: "target".into(),
        row: id(1),
    }];
    derive(
        &mut r,
        &KeyCtx {
            predecessor_key: Some("A".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.record().unwrap().at_old, None);
}

#[test]
fn a_row_naming_no_target_is_no_rotation_whatever_the_context() {
    let mut r = row(2, "key:record", "A", 20, &["A"], vec![itype(&["user"])]);
    derive(
        &mut r,
        &KeyCtx {
            predecessor_key: Some("Z".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.record().unwrap().succ_of, None);
}

#[test]
fn self_revocation_with_revoked_after() {
    let mut r = row(
        5,
        "key:revocation",
        "A",
        30,
        &["A"],
        vec![("revoked_after", Value::Uint(25))],
    );
    derive(&mut r, &KeyCtx::default()).unwrap();
    assert_eq!(
        r.revocation().map(|(k, a)| (k.as_str(), a)),
        Some(("A", Some(25)))
    );
    assert!(r.record().is_none() && r.statement().is_none());
}

#[test]
fn self_revocation_without_revoked_after_is_revoke_all() {
    let mut r = row(5, "key:revocation", "A", 30, &["A"], vec![]);
    derive(&mut r, &KeyCtx::default()).unwrap();
    assert_eq!(r.revocation().map(|(_, a)| a), Some(None));
    // no dimension: only the family id is read
    let mut v = row(6, "key:revocation:v1", "A", 30, &["A"], vec![]);
    derive(&mut v, &KeyCtx::default()).unwrap();
    assert!(v.revocation().is_none());
}

#[test]
fn instant_is_asserted_at_for_every_row() {
    let mut r = row(7, "membership:widening:v1", "A", 77, &["A"], vec![]);
    derive(&mut r, &KeyCtx::default()).unwrap();
    assert_eq!(r.instant(), Some(77));
    assert!(r.record().is_none() && r.revocation().is_none() && r.statement().is_none());
}

#[test]
fn cosigned_by_is_every_voice_but_the_presenting_one() {
    let mut r = row(
        8,
        "membership:widening:v1",
        "A",
        5,
        &["A", "B", "C"],
        vec![],
    );
    derive(&mut r, &KeyCtx::default()).unwrap();
    assert_eq!(r.cosigned_by(), &["B".to_string(), "C".to_string()]);
    let mut s = row(9, "membership:widening:v1", "A", 5, &["A"], vec![]);
    derive(&mut s, &KeyCtx::default()).unwrap();
    assert!(s.cosigned_by().is_empty());
}

#[test]
fn statement_and_roster_end_come_from_the_context_only() {
    let mut r = row(8, "membership:widening:v1", "A", 15, &["A"], vec![]);
    assert!(r.statement().is_none() && r.roster_end().is_none());
    derive(
        &mut r,
        &KeyCtx {
            cover: Some(id(1)),
            roster_end: Some("B".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.statement(), Some((15, &id(1))));
    assert_eq!(r.roster_end().map(String::as_str), Some("B"));
}

fn statement(n: u8, key: &str, at: i64, cover: u8, names: Vec<RowId>) -> PRow {
    let mut r = row(n, "membership:widening:v1", key, at, &[key], vec![]);
    r.names = names;
    derive(
        &mut r,
        &KeyCtx {
            cover: Some(id(cover)),
            ..Default::default()
        },
    )
    .unwrap();
    r
}

fn revocation(n: u8, key: &str, after: Option<u64>, names: Vec<RowId>) -> PRow {
    let m = after
        .map(|a| vec![("revoked_after", Value::Uint(a))])
        .unwrap_or_default();
    let mut r = row(n, "key:revocation", key, 100, &[key], m);
    r.names = names;
    derive(&mut r, &KeyCtx::default()).unwrap();
    r
}

/// Mirrors `key_end_counts.json`'s first case on the key lane alone: C revokes
/// itself after 2, naming nothing; a row of C signed at 3 is concurrent with
/// the revocation and after `revoked_after`, so its voice drops.
#[test]
fn end_to_end_a_voice_after_revoked_after_drops() {
    let rec = record(1, "C", 1, &["user"], vec![]);
    let late = statement(2, "C", 3, 1, vec![id(1)]);
    let rev = revocation(3, "C", Some(2), vec![]);
    let rows = vec![rec, late, rev];
    let c = conclude(kept(&rows, |_| true), conclude_rule, None);
    assert!(c.concluded(0) && c.concluded(1) && c.concluded(2));
    assert!(
        !counts_by(&c, 1, &"C".to_string()),
        "after revoked_after, outside its past"
    );
    assert!(!counts(&c, 1));
    // the same voice through the assembled key view
    let kv = key_reading(&c, None, BTreeSet::new(), BTreeSet::new());
    assert!(!kv.counts(&id(2), &"C".to_string()));
    assert!(kv.revoked(&"C".to_string(), &[id(1), id(2), id(3)]));
    // another key's voice on the same row is untouched
    assert!(kv.counts(&id(2), &"A".to_string()));
}

#[test]
fn end_to_end_a_row_the_revocation_names_before_its_instant_counts() {
    let rec = record(1, "C", 1, &["user"], vec![]);
    let early = statement(2, "C", 1, 1, vec![id(1)]);
    let rev = revocation(3, "C", Some(2), vec![id(2)]);
    let rows = vec![rec, early, rev];
    let c = conclude(kept(&rows, |_| true), conclude_rule, None);
    assert!(
        counts_by(&c, 1, &"C".to_string()),
        "in the end's past and before revoked_after"
    );
}

#[test]
fn end_to_end_revoke_all_cuts_every_instant_stated_row() {
    let rec = record(1, "C", 1, &["user"], vec![]);
    let early = statement(2, "C", 1, 1, vec![id(1)]);
    let rev = revocation(3, "C", None, vec![id(2)]);
    let rows = vec![rec, early, rev];
    let c = conclude(kept(&rows, |_| true), conclude_rule, None);
    assert!(
        !counts_by(&c, 1, &"C".to_string()),
        "revoke-all reaches every row that states an instant"
    );
}

#[test]
fn end_to_end_liveness_and_rotation_successor() {
    let a = record(1, "A", 1, &["node"], vec![vu(100)]);
    let mut b = row(
        2,
        "key:record",
        "B",
        20,
        &["B", "A"],
        vec![itype(&["node"]), vu(200)],
    );
    b.refs = vec![Name {
        role: "target".into(),
        row: id(1),
    }];
    b.names = vec![id(1)];
    derive(
        &mut b,
        &KeyCtx {
            predecessor_key: Some("A".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let rows = vec![a, b];
    let c = conclude(kept(&rows, |_| true), conclude_rule, None);
    assert!(
        c.concluded(1),
        "the old key's instant lies inside the record it names"
    );
    assert!(live(&c, &"A".to_string(), 50) && !ended(&c, &"A".to_string(), 50));
    assert!(ended(&c, &"A".to_string(), 100));
    assert_eq!(
        successor(&c, &"A".to_string(), None, &BTreeSet::new()),
        Some("B".to_string())
    );
}

fn renewal(n: u8, key: &str, at: i64, target: u8) -> PRow {
    let mut r = row(n, "key:record", key, at, &[key], vec![itype(&["user"])]);
    r.refs = vec![Name {
        role: "target".into(),
        row: id(target),
    }];
    r.names = vec![id(target)];
    derive(
        &mut r,
        &KeyCtx {
            predecessor_key: Some(key.into()),
            ..Default::default()
        },
    )
    .unwrap();
    r
}

#[test]
fn a_target_of_the_same_key_is_a_renewal() {
    let r = renewal(2, "A", 20, 1);
    let x = r.record().unwrap();
    assert_eq!((x.succ_of, x.at_old), (None, None));
    assert_eq!(r.names, vec![id(1)]);
}

#[test]
fn a_target_with_no_supplied_predecessor_is_an_error() {
    let mut r = row(2, "key:record", "A", 20, &["A"], vec![itype(&["user"])]);
    r.refs = vec![Name {
        role: "target".into(),
        row: id(1),
    }];
    assert_eq!(
        derive(&mut r, &KeyCtx::default()),
        Err(KeyDeriveError::UnresolvedTarget)
    );
}

#[test]
fn end_to_end_first_record_and_renewal_conclude() {
    let rows = vec![record(1, "A", 1, &["user"], vec![]), renewal(2, "A", 20, 1)];
    let c = conclude(kept(&rows, |_| true), conclude_rule, None);
    assert!(c.concluded(0) && c.concluded(1));
}
