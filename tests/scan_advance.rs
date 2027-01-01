//! v62.5.1 — a kept scan ADVANCED over the rows that changed is the scan a
//! whole read gives, whatever happened to the store in between; and where the
//! store's change log cannot vouch for the kept scan (a diverged copy, a log
//! that no longer reaches back, too many changes at once) the store is read
//! whole. CC 2.7.10: "A node MAY keep its folded state and fold only the rows
//! it has not yet folded."
//!
//! Rows are really signed (a composite test key) and written with
//! `put_edition2_statement`; the store is a sqlite file so the test can
//! reach the log beside the engine. One test: the counters are the process's.
#![cfg(feature = "sqlite")]

use ciris_persist::ask::counters;
use ciris_persist::ask::rows::{decode_statement, Scan};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::sign_row_statement;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

const IDENT: &str = "urn:ietf:params:oauth:ckt:sha-256:identity";

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (t(k), v)).collect())
}

fn sign(seed: u8, iss: &str, sub: &str, family: &str, payload: &Value) -> Vec<u8> {
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    sign_row_statement(&key, iss, sub, "scores", family, payload, vec![]).expect("sign")
}

fn key_ref(seed: u8) -> String {
    let bytes = sign(
        seed,
        IDENT,
        IDENT,
        "device:label",
        &map(vec![("asserted_at", Value::Uint(1))]),
    );
    ciris_verify_core::edition2::identity_ref(&decode_statement(&bytes).unwrap().kid)
}

/// The bytes of row `n`, as signer `seed` voices it.
fn row(seed: u8, n: u64) -> Vec<u8> {
    let author = key_ref(0x31);
    sign(
        seed,
        &author,
        &author,
        "chat:general",
        &map(vec![
            ("asserted_at", Value::Uint(1_000 + n)),
            ("author", t(&author)),
            ("cohort_scope", t("federation")),
        ]),
    )
}

async fn put(d: &dyn FederationDirectory, bytes: &[u8]) -> RowId {
    let a = decode_statement(bytes).expect("decode");
    d.put_edition2_statement(&a).await.expect("put");
    a.row_id
}

/// The shared scan must be the whole read. Returns how many whole scans and
/// advances the SHARED read cost.
async fn same(d: &dyn FederationDirectory, what: &str) -> (u64, u64) {
    let before = counters();
    let shared = Scan::shared(d).await.expect("shared scan");
    let after = counters();
    let whole = Scan::of(d).await.expect("whole scan");
    assert_eq!(
        shared.rows, whole.rows,
        "{what}: the shared scan is the whole read"
    );
    // v62.6.0 — and its indexes are the whole read's.
    assert_eq!(*shared, whole, "{what}: the indexes too");
    let cost = (
        after.scans_built - before.scans_built,
        after.scans_advanced - before.scans_advanced,
    );
    println!(
        "SCAN {what}: {} rows; whole scans {}, advances {}",
        whole.rows.len(),
        cost.0,
        cost.1
    );
    cost
}

/// The store below its doors.
enum Below<'a> {
    Sqlite(rusqlite::Connection),
    /// Its list of changes is in memory only, so no other program can prune it, and a copy of a store always begins a
    /// new one. The answers have to be the same.
    #[cfg(feature = "ceg-under-test")]
    Ceg(&'a ciris_persist::store::ceg::CegBackend),
    #[cfg(not(feature = "ceg-under-test"))]
    #[allow(dead_code)]
    None(std::marker::PhantomData<&'a ()>),
}

impl<'a> Below<'a> {
    #[cfg_attr(not(feature = "ceg-under-test"), allow(unused_variables))]
    fn of(engine: &'a Engine, path: &std::path::Path) -> Self {
        #[cfg(feature = "ceg-under-test")]
        if let ciris_persist::BackendDispatch::Ceg(b) = engine.backend() {
            return Self::Ceg(b);
        }
        Self::Sqlite(rusqlite::Connection::open(path).expect("open the file"))
    }

    /// How many statements went.
    async fn delete_row(&self, row: &RowId) -> usize {
        match self {
            Self::Sqlite(sql) => {
                let delete = "DELETE FROM ceg_statements WHERE row_id = ?1";
                sql.execute(delete, [&row.0[..]]).expect("delete")
            }
            #[cfg(feature = "ceg-under-test")]
            Self::Ceg(b) => b.for_tests().erase_row(&row.0).await.expect("erase"),
            #[cfg(not(feature = "ceg-under-test"))]
            Self::None(_) => unreachable!(),
        }
    }

    fn diverge(&self) {
        match self {
            Self::Sqlite(sql) => {
                let new = "UPDATE ceg_changes SET token = randomblob(16)";
                sql.execute(new, []).expect("diverge");
            }
            #[cfg(feature = "ceg-under-test")]
            Self::Ceg(b) => b.for_tests().go_another_way(),
            #[cfg(not(feature = "ceg-under-test"))]
            Self::None(_) => unreachable!(),
        }
    }

    fn prune(&self) {
        match self {
            Self::Sqlite(sql) => {
                sql.execute("DELETE FROM ceg_changes", []).expect("prune");
            }
            #[cfg(feature = "ceg-under-test")]
            Self::Ceg(b) => b.for_tests().forget_changes(),
            #[cfg(not(feature = "ceg-under-test"))]
            Self::None(_) => unreachable!(),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_advanced_scan_is_the_whole_read() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = home.path().join("scan.db");
    let dsn = format!("sqlite:///{}", path.display());
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x62; 32]),
        "scan-advance".into(),
        None,
        None,
    ));
    let engine = Engine::with_signer(signer, &dsn).await.expect("engine");
    let dir = engine.federation_directory();
    let d = dir.as_ref();
    let below = Below::of(&engine, &path);

    let mut ids = Vec::new();
    for n in 0..10 {
        ids.push(put(d, &row(0x31, n)).await);
    }
    same(d, "the first read").await;

    // One new row, and a second voice of a held row: advanced, not re-read.
    put(d, &row(0x31, 10)).await;
    assert_eq!(same(d, "one new row").await, (0, 1));
    let voiced = put(d, &row(0x32, 3)).await;
    assert_eq!(same(d, "a statement by a second signer").await, (0, 1));
    if voiced == ids[3] {
        let again = Scan::shared(d).await.expect("scan");
        assert_eq!(
            again.rows[&ids[3]].keys.len(),
            2,
            "both voices' keys are folded"
        );
    }

    // A re-put of a held statement reads no whole scan.
    put(d, &row(0x31, 10)).await;
    assert_eq!(same(d, "a re-put of a held statement").await.0, 0);

    // A row removed (a purge deletes its statements): it leaves the scan.
    assert!(below.delete_row(&ids[5]).await >= 1);
    assert_eq!(same(d, "a row removed").await, (0, 1));
    assert!(!Scan::shared(d)
        .await
        .expect("scan")
        .rows
        .contains_key(&ids[5]));

    // A copy that diverged: the log's entry at the kept scan's place carries
    // another token. The kept scan is not advanced; the store is read whole.
    below.diverge();
    put(d, &row(0x31, 11)).await;
    assert_eq!(same(d, "a diverged log").await, (1, 0));

    // A log that no longer reaches back to the kept scan: read whole.
    put(d, &row(0x31, 12)).await;
    below.prune();
    put(d, &row(0x31, 13)).await;
    assert_eq!(same(d, "a pruned log").await, (1, 0));

    // More rows at once than an advance takes: read whole.
    for n in 100..180 {
        put(d, &row(0x31, n)).await;
    }
    assert_eq!(same(d, "eighty rows at once").await, (1, 0));

    let c = counters();
    assert!(
        c.scans_reread_unvouched >= 2 && c.scans_reread_many >= 1,
        "each whole read says why: {c:?}"
    );

    // And after each of those, the next single change advances again.
    put(d, &row(0x31, 200)).await;
    assert_eq!(same(d, "one more row").await, (0, 1));
}
