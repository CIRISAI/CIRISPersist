//! Does a read of the accord's history apply a halt that this node holds and does not have in its latch (CIRISPersist#1389)?
//! The same on SQLite and on the CEG store, each by its type. `accord_history` is the first read after the loss, and what
//! it leaves is looked at afterwards and after one more start.
#![cfg(all(feature = "ceg-under-test", feature = "sqlite"))]

use ciris_persist::ask::accord::accord_history;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::fixture_genesis::{
    bundle_v2, install_ceremony_v2, install_v2, recover_v2, FAMILY_KEY_ID, HOLDER_SEEDS,
};
use ciris_persist::federation::edition2::halt::{
    checkpoint_fuse, halt_in_force, put_accord_row, FAMILY_CONSTITUTIONAL,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::{Backend, SqliteBackend};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::sign_row_statement;
use sha2::Digest as _;
use std::path::Path;
use std::time::Duration;

/// The first holder's halt.
fn halt() -> Vec<u8> {
    let t = |s: &str| Value::Text(s.into());
    let (s, at) = (bundle_v2(), chrono::Utc::now().timestamp_millis() as u64);
    let mut m = vec![
        (t("accord_root"), t(FAMILY_KEY_ID)),
        (t("asserted_at"), Value::Uint(at)),
        (t("author"), t(s.holder_identity_ref(0))),
        (t("invocation_id"), t("halt-history")),
        (t("nonce"), Value::Bytes(vec![7; 32])),
        (t("valid_until"), Value::Uint(at + 3_600_000)),
    ];
    m.sort_by_key(|(k, _)| cde::encode(k));
    let (key, iss) = (s.holder_key(0), s.holder_identity_ref(0));
    let (sub, family) = (FAMILY_KEY_ID, FAMILY_CONSTITUTIONAL);
    sign_row_statement(&key, iss, sub, "scores", family, &Value::Map(m), vec![]).unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Case {
    /// The halt's statement came by the door for all statements, and no halt was ever judged.
    NeverApplied,
    /// The latch is lost.
    Latch,
    /// The latch and the record that the halt was judged.
    LatchAndRecord,
    /// Its signer has no seat in a later bundle. The latch is lost.
    NoSeatLatch,
    /// The same, and the record too.
    NoSeatLatchAndRecord,
    /// The latch is lost and the statement is damaged.
    Damaged,
}
use Case::*;

const CASES: [Case; 6] = [
    NeverApplied,
    Latch,
    LatchAndRecord,
    NoSeatLatch,
    NoSeatLatchAndRecord,
    Damaged,
];

/// The halt comes, stands for a while, and its fuse is written down: so much of it is left then, in milliseconds.
async fn before(d: &dyn FederationDirectory, statement: &[u8], case: Case) -> Option<u64> {
    std::env::set_var("CIRIS_TESTING_MODE", "true");
    install_v2(d).await.expect("the genesis");
    let mut left = None;
    if case == NeverApplied {
        let row = decode_statement(statement).unwrap();
        assert!(d.put_edition2_statement(&row).await.unwrap());
    } else {
        put_accord_row(d, statement).await.expect("the halt");
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        let h = checkpoint_fuse(d, FAMILY_KEY_ID).await.unwrap();
        left = h.expect("it stands").remaining_ms;
    }
    if matches!(case, NoSeatLatch | NoSeatLatchAndRecord) {
        let later = recover_v2(bundle_v2(), HOLDER_SEEDS[0]);
        install_ceremony_v2(d, &later)
            .await
            .expect("a later bundle");
    }
    left
}

/// What there is after the loss: whether the history says that the halt is in force, whether a latch is written after that, so
/// much of the fuse that is left, and when the node says it got the halt.
async fn first_read(
    d: &dyn FederationDirectory,
    row: RowId,
) -> (Option<bool>, bool, bool, Option<u64>) {
    assert_eq!(d.get_halt_latch(FAMILY_KEY_ID).await.unwrap(), None);
    let history = accord_history(d, 0).await.expect("the history");
    let line = history
        .iter()
        .find(|e| e.row == row)
        .map(|e| e.in_force_here);
    let latch = d.get_halt_latch(FAMILY_KEY_ID).await.unwrap().is_some();
    let h = halt_in_force(d, FAMILY_KEY_ID, chrono::Utc::now())
        .await
        .unwrap();
    let left = h.as_ref().and_then(|h| h.remaining_ms);
    (line, latch, h.is_some(), left)
}

async fn on_sqlite(folder: &Path, statement: &[u8], case: Case) -> Vec<String> {
    let path = folder.join("node.db");
    let open = || async {
        let d = SqliteBackend::open(path.to_string_lossy()).await.unwrap();
        d.run_migrations().await.unwrap();
        d
    };
    let row = RowId::of_statement(statement).unwrap();
    let d = open().await;
    let left = before(&d, statement, case).await;
    drop(d);
    {
        let sql = rusqlite::Connection::open(&path).unwrap();
        let gone = sql.execute("DELETE FROM accord_active_halt", []).unwrap();
        assert_eq!(gone > 0, case != NeverApplied);
        if matches!(case, LatchAndRecord | NoSeatLatchAndRecord) {
            let of = "DELETE FROM ceg_fold_state WHERE row_id = ?1";
            assert_eq!(sql.execute(of, [&row.0[..]]).unwrap(), 1);
        }
        if case == Damaged {
            // the last byte, which is of the signature
            let mut bad = statement.to_vec();
            *bad.last_mut().unwrap() ^= 1;
            let of = "UPDATE ceg_statements SET bytes = ?1 WHERE row_id = ?2";
            assert_eq!(
                sql.execute(of, rusqlite::params![bad, &row.0[..]]).unwrap(),
                1
            );
        }
    }
    let d = open().await;
    let said = first_read(&d, row).await;
    drop(d);
    told(said, left, stands(&open().await).await)
}

async fn on_ceg(folder: &Path, statement: &[u8], case: Case) -> Vec<String> {
    let path = folder.join("node");
    let open = || async { CegBackend::open(&path).await.unwrap() };
    let row = RowId::of_statement(statement).unwrap();
    let d = open().await;
    let left = before(&d, statement, case).await;
    drop(d);
    let d = open().await;
    let latch = sha2::Sha256::digest(FAMILY_KEY_ID);
    if case != NeverApplied {
        assert!(d.for_tests().fact("HALTS", &latch).await.unwrap().is_some());
        d.for_tests().delete_fact("HALTS", &latch).await.unwrap();
    }
    if matches!(case, LatchAndRecord | NoSeatLatchAndRecord) {
        assert!(d.for_tests().fact("FOLD", &row.0).await.unwrap().is_some());
        d.for_tests().delete_fact("FOLD", &row.0).await.unwrap();
    }
    if case == Damaged {
        assert_eq!(d.for_tests().damage_row(&row.0).await.unwrap(), 1);
    }
    drop(d);
    let d = open().await;
    let said = first_read(&d, row).await;
    // the store's own list agrees with it
    let left_out = d.halts_not_applied().await.unwrap();
    assert_eq!(
        left_out.len(),
        usize::from(case == NoSeatLatchAndRecord),
        "{case:?}"
    );
    drop(d);
    told(said, left, stands(&open().await).await)
}

async fn stands(d: &dyn FederationDirectory) -> bool {
    let h = halt_in_force(d, FAMILY_KEY_ID, chrono::Utc::now()).await;
    h.unwrap().is_some()
}

fn told(
    (line, latch, halted, now): (Option<bool>, bool, bool, Option<u64>),
    before: Option<u64>,
    after_a_start: bool,
) -> Vec<String> {
    let fuse = match (before, now) {
        (_, None) => "no fuse",
        (Some(before), Some(now)) if now > before => "the fuse begins again",
        (Some(_), Some(_)) => "the fuse goes on",
        (None, Some(_)) => "the fuse runs",
    };
    println!("left before {before:?}, after the read {now:?}");
    vec![
        format!("in the history: {line:?}"),
        format!("the read wrote a latch: {latch}"),
        format!("halted: {halted}"),
        fuse.to_owned(),
        format!("halted after a start: {after_a_start}"),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn the_history_applies_a_held_halt_that_can_be_judged_and_no_other() {
    let statement = halt();
    for case in CASES {
        let folder = tempfile::tempdir().unwrap();
        let theirs = on_sqlite(folder.path(), &statement, case).await;
        let ours = on_ceg(folder.path(), &statement, case).await;
        println!("{case:?}\n  sqlite {theirs:?}\n  ceg    {ours:?}");
        let applied = !matches!(case, NoSeatLatchAndRecord | Damaged);
        let fuse = match case {
            NeverApplied => "the fuse runs",
            NoSeatLatchAndRecord | Damaged => "no fuse",
            _ => "the fuse begins again",
        };
        // a damaged row is not listed. On SQLite it is one whose signature is wrong
        let line = (case != Damaged).then_some(applied);
        for (sqlite, said) in [(true, &theirs), (false, &ours)] {
            let is = [
                format!("in the history: {:?}", line),
                format!("the read wrote a latch: {applied}"),
                format!("halted: {applied}"),
                fuse.to_owned(),
                format!("halted after a start: {applied}"),
            ];
            assert_eq!(said[..], is, "{case:?}, SQLite: {sqlite}");
        }
    }
}
