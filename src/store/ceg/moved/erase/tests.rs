use chrono::{DateTime, Utc};

use super::super::both::{
    an_old_store, columns_without_a_fact, facts_of, kept, lines_of, moved, set, takes_a_default_for,
};
use super::*;
use crate::federation::steward_purge::PurgePlane;
use crate::federation::FederationDirectory;
use crate::store::moving::facts::Given;
use crate::store::sqlite::SqliteBackend;

fn hx(n: u8) -> String {
    hex::encode([n; 32])
}

fn at(s: &str) -> DateTime<Utc> {
    s.parse().expect("a time")
}

fn header(n: u8, records: u64, basis: &str, finalized: bool) -> PurgeExecution {
    PurgeExecution {
        notice_id: hx(n),
        selection_digest: hx(0xd0),
        claimant_key_id: format!("claimant {n}"),
        legal_basis: basis.into(),
        record_count: records,
        notice_jcs: format!("{{\"n\":{n}}}"),
        cosignatures_json: format!("[{n}]"),
        executed_by: "node".into(),
        origin: ["local", "replicated"][usize::from(n % 2)].into(),
        executed_at: at("2026-01-02T03:04:05.123456789Z"),
        admitted_at: at("2001-01-01T00:00:00Z"),
        finalized_at: finalized.then(|| at("2026-01-02T03:04:06.987654321Z")),
    }
}

fn tomb(n: u8, ordinal: u64, plane: PurgePlane, record: &str) -> PurgeTombstone {
    PurgeTombstone {
        notice_id: hx(n),
        ordinal,
        plane,
        record_ref: record.into(),
        derived_from: (ordinal == 1).then(|| hx(0xAC)),
    }
}

const RECORDS: [(PurgePlane, &str); 5] = [
    (PurgePlane::Blob, "b"),
    (PurgePlane::Attestation, "b"),
    (PurgePlane::Trace, "a trace"),
    (PurgePlane::Blob, "of another"),
    (PurgePlane::Blob, "nobody named this"),
];

/// Every read of the three tables, for all that there is and for what there is not.
async fn answers(d: &dyn FederationDirectory) -> Vec<String> {
    let mut all = vec![];
    for n in 1..=6 {
        all.push(format!("{:?}", d.purge_execution(&hx(n)).await));
        all.push(format!("{:?}", d.purge_tombstones_of(&hx(n)).await));
        all.push(format!("{:?}", d.purge_row_stub(&hx(n)).await));
    }
    for (plane, name) in RECORDS {
        let plane = plane.as_str();
        all.push(format!("{:?}", d.purge_tombstoned(plane, name).await));
        let notices = d.purge_tombstone_notices(plane, name).await;
        all.push(format!("{notices:?}"));
    }
    let whole = d.list_purge_executions_since(None, 99).await;
    all.push(format!("{whole:?}"));
    // page by page, with the cursors a peer has
    for h in whole.unwrap_or_default() {
        let since = Some((h.admitted_at, h.notice_id));
        let page = d.list_purge_executions_since(since, 1).await;
        all.push(format!("{page:?}"));
    }
    all
}

/// SQLite's doors write: a purge that is done and one that is open, two tombstones with one ordinal, a withdrawal's cut, a word without a tombstone, a
/// tombstone under a notice that came before, stubs; and two headers of one microsecond, which no door makes.
async fn the_old_store() -> SqliteBackend {
    let d = an_old_store().await;
    fill(&d).await;
    d
}

/// The same in a store that is there, with the lines of the other parts.
pub(in crate::store::ceg) async fn fill(d: &SqliteBackend) {
    let put = async |h: PurgeExecution, t: &[PurgeTombstone]| {
        d.put_erasure_execution(&h, t).await.expect("put");
    };
    let blob = |n, ordinal, name| tomb(n, ordinal, PurgePlane::Blob, name);
    // the later name is kept first, so that the order of a hash or of a name is not theirs
    let first = [
        tomb(1, 0, PurgePlane::Trace, "a trace"),
        tomb(1, 1, PurgePlane::Attestation, "b"),
        blob(1, 1, "b"),
    ];
    put(header(1, 3, "steward_purge", true), &first).await;
    let open = header(2, 1, "community_standards", false);
    d.purge_put_execution(&open, &[blob(2, 0, "b")])
        .await
        .expect("put");
    let of_two = [blob(3, 0, "b"), blob(2, 7, "of another")];
    put(header(3, 1, "withdrawal_descent", true), &of_two).await;
    put(header(4, 0, "own_copy", true), &[]).await;
    put(header(5, 0, "own_copy", true), &[]).await;
    let one = "UPDATE purge_executions SET admitted_at = (SELECT admitted_at FROM purge_executions WHERE notice_id = ?1) WHERE notice_id = ?2";
    assert_eq!(set(d, one, &[hx(5).into(), hx(4).into()]), 1);
    for (row, notice) in [(1, 1), (6, 3)] {
        let stub = "INSERT INTO purge_row_stubs (row_id, notice_id, stub) VALUES (?1, ?2, ?3)";
        let of = [
            hx(row).into(),
            hx(notice).into(),
            format!("the kept set of {row}").into(),
        ];
        assert_eq!(set(d, stub, &of), 1);
    }
}

/// The moved facts give the answers of SQLite, and the next header comes behind all of them.
#[tokio::test]
async fn the_moved_facts_answer_as_sqlite() {
    let (old, given) = (the_old_store().await, Given::default());
    // 5 headers with their places, the newest place, a cut; 6 tombstones both ways; 2 stubs
    let facts = facts_of(&old, TABLES, &given);
    assert_eq!(facts.len(), 5 * 2 + 1 + 1 + 6 * 2 + 2);
    let new = moved(&old, TABLES, &given).await;
    let (was, is) = (answers(&old).await, answers(&new).await);
    assert!(was.iter().all(|a| a.starts_with("Ok")), "{was:?}");
    assert_eq!(was, is);
    let six = header(6, 0, "own_copy", true);
    new.put_erasure_execution(&six, &[]).await.expect("put");
    let all = new.list_purge_executions_since(None, 99).await;
    assert_eq!(all.expect("the list").last().expect("six").notice_id, hx(6));
    // the open one can still be closed, once
    for closes in [true, false] {
        let closed = new.purge_mark_finalized(&hx(2), Utc::now()).await;
        assert_eq!(closed.expect("close"), closes);
    }
}

/// The new store's own doors write the same facts for the same tombstones, so there is one encoding. But for the place of a header, which is given at the put.
#[tokio::test]
async fn the_facts_are_those_that_the_doors_write() {
    const OF: &[ceg_store::types::Space] = &[PURGE_NOTICES, TOMBSTONES, TOMBSTONED];
    let (old, given) = (the_old_store().await, Given::default());
    let own = super::super::super::CegBackend::open_in_memory()
        .await
        .expect("open");
    for n in 1..=5 {
        let h = old.purge_execution(&hx(n)).await.expect("read");
        let t = old.purge_tombstones_of(&hx(n)).await.expect("read");
        own.put_erasure_execution(&h.expect("held"), &t)
            .await
            .expect("put");
    }
    let (is, mut seen) = (kept(&own, OF).await, 0);
    for (key, value) in facts_of(&old, TABLES, &given) {
        let there = is.get(&key);
        match key {
            (PURGE_NOTICES, k) if k.len() == 32 => {
                let read = |b: &[u8]| -> PurgeExecution { serde_json::from_slice(b).expect("one") };
                let (is, was) = (read(there.expect("there")), read(&value));
                let admitted_at = was.admitted_at;
                assert_eq!(PurgeExecution { admitted_at, ..is }, was);
            }
            (PURGE_NOTICES, k) if k == LAST => continue,
            (PURGE_NOTICES | TOMBSTONES | TOMBSTONED, _) => assert_eq!(there, Some(&value)),
            _ => continue,
        }
        seen += 1;
    }
    assert_eq!(seen, 5 + 1 + 6 * 2);
}

/// Every column has a fact, and what does not read is an error.
#[tokio::test]
async fn every_column_counts() {
    let (old, given) = (the_old_store().await, Given::default());
    for table in ["purge_executions", "purge_tombstones", "purge_row_stubs"] {
        let without = columns_without_a_fact(&old, table, TABLES, &given);
        assert!(without.is_empty(), "{table}: {without:?}");
        let defaults = takes_a_default_for(&old, table, TABLES, &given);
        assert!(defaults.is_empty(), "{table}: {defaults:?}");
    }
    // a text that has a form
    for (table, column, wrong) in [
        ("purge_executions", "finalized_at", "soon"),
        ("purge_executions", "admitted_at", "1969-12-31T23:59:59Z"),
        ("purge_executions", "executed_at", "2026-01-02"),
        ("purge_executions", "notice_id", "not hex"),
        ("purge_tombstones", "plane", "another"),
        ("purge_row_stubs", "row_id", "AB"),
    ] {
        let sql = format!(
            "UPDATE {table} SET {column} = ?1 WHERE rowid = (SELECT min(rowid) FROM {table})"
        );
        let old = the_old_store().await;
        // some of them SQLite's own rules refuse, and then there is no such line
        let conn = old.conn_handle();
        let conn = conn.lock();
        conn.execute_batch("PRAGMA ignore_check_constraints = ON; PRAGMA foreign_keys = OFF")
            .expect("no rules");
        conn.execute(&sql, [wrong]).expect("set");
        let of = TABLES.iter().filter(|t| t.name == table);
        let wrong: Vec<_> = of
            .flat_map(|t| lines_of(&conn, t, &given))
            .filter_map(|(_, facts)| facts.err())
            .collect();
        assert!(
            wrong.contains(&NotRead(column)),
            "{table}.{column}: {wrong:?}"
        );
    }
}
