//! v62.0.3 (pre12) — a row as the Kernel's `mls` readings see it
//! (`present::mls`): a leaf vouch's SIGNER is the device key and its AUTHOR is
//! the member; a Commit's names read from the roles the schema gives them.
#![cfg(feature = "sqlite")]

use ciris_persist::federation::edition2::names::{Name, RowId};
use ciris_persist::present::k5::mls::{CommitRow, LeafVouchRow};
use ciris_persist::present::k5::Row;
use ciris_persist::present::mls::derive;
use ciris_persist::present::PRow;
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;

fn rid(n: u8) -> RowId {
    RowId([n; 32])
}

fn name(role: &str, n: u8) -> Name {
    Name {
        role: role.into(),
        row: rid(n),
    }
}

fn row(family: &str, row_type: &str, signer: &str, author: Option<&str>, refs: Vec<Name>) -> PRow {
    let m = |k: &str, v: Value| (Value::Text(k.into()), v);
    PRow {
        id: rid(1),
        signer: signer.into(),
        names: refs.iter().map(|n| n.row).collect(),
        refs,
        row_type: row_type.into(),
        family: family_id(family),
        sub: author.unwrap_or(signer).into(),
        author: author.map(str::to_owned),
        asserted_at_ms: 2_000,
        payload: Some(Value::Map(vec![
            m("valid_from", Value::Uint(500)),
            m("valid_until", Value::Uint(9_000)),
        ])),
        voices: vec![],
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

#[test]
fn a_vouchs_signer_is_the_device_and_its_author_the_member() {
    let mut r = row(
        "mls:leaf_vouch",
        "scores",
        "the-device-key",
        Some("the-member"),
        vec![],
    );
    derive(&mut r);
    assert!(r.is_leaf_vouch());
    assert_eq!(
        Row::signer(&r),
        "the-device-key",
        "the signer is the device"
    );
    assert_eq!(
        r.vouch_member().map(String::as_str),
        Some("the-member"),
        "the author is the member, never the signer"
    );
    assert_eq!((r.vouch_from(), r.vouch_until()), (Some(500), Some(9_000)));
    assert!(!CommitRow::is_commit(&r));
}

#[test]
fn a_withdrawal_of_a_vouch_names_the_vouch_and_is_no_vouch() {
    let mut r = row(
        "mls:leaf_vouch",
        "withdraws",
        "the-device-key",
        None,
        vec![name("target", 9)],
    );
    derive(&mut r);
    assert!(!r.is_leaf_vouch());
    assert_eq!(r.vouch_withdraws(), Some(&rid(9)));
}

#[test]
fn a_commits_names_are_read_from_their_roles() {
    let mut r = row(
        "mls:commit",
        "scores",
        "dev",
        Some("m"),
        vec![
            name("head", 1),
            name("prev", 2),
            name("further_prev", 3),
            name("further_prev", 4),
            name("also:cites", 5),
        ],
    );
    derive(&mut r);
    assert!(CommitRow::is_commit(&r));
    assert!(!r.is_leaf_vouch());
    assert_eq!(r.commit_prev(), Some(&rid(2)));
    assert_eq!(r.commit_further_prev(), &[rid(3), rid(4)]);
    assert_eq!(r.commit_cites(), &[rid(5)]);
    assert_eq!(r.commit_leaves(), None, "no tree is derived from the row");
}

/// CC 5.1 / Kernel 0.6.22 `CommitRow::is_acceptance`: a `membership:acceptance`
/// row PLACED AS A ROW presents true; a decline, a withdrawal of an
/// acceptance, and any other row present false.
#[test]
fn an_acceptance_row_presents_as_an_acceptance() {
    let with_dimension = |family: &str, row_type: &str, dim: &str| {
        let mut r = row(family, row_type, "k", None, vec![]);
        if let Some(Value::Map(m)) = r.payload.as_mut() {
            m.push((Value::Text("dimension".into()), Value::Text(dim.into())));
        }
        derive(&mut r);
        r
    };
    let acceptance = with_dimension("membership:.stage", "scores", "membership:acceptance:v1");
    assert!(CommitRow::is_acceptance(&acceptance), "an acceptance row");
    assert!(
        !CommitRow::is_acceptance(&with_dimension(
            "membership:.stage",
            "scores",
            "membership:decline:v1"
        )),
        "a decline is no acceptance"
    );
    assert!(
        !CommitRow::is_acceptance(&with_dimension(
            "membership:.stage",
            "withdraws",
            "membership:acceptance:v1"
        )),
        "a withdrawal of an acceptance is no acceptance"
    );
    assert!(
        !CommitRow::is_acceptance(&with_dimension(
            "mls:commit",
            "scores",
            "membership:acceptance:v1"
        )),
        "a row of another family is not read as one"
    );
    assert!(!CommitRow::is_acceptance(&row(
        "mls:leaf_vouch",
        "scores",
        "k",
        None,
        vec![]
    )));
}
