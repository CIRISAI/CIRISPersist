//! **The three tables of purges as facts of the CEG store** (CIRISPersist#1389, `design/ceg-store/step4/FACTS-ERASE.md`). SQLite's own doors write the
//! rows; each is made into facts from its columns as the list says; then every read of this part is asked on both stores. It is no mover: it shows
//! that the list is right, and what each fact is for.
#![cfg(feature = "ceg-under-test")]

use chrono::{DateTime, Utc};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::{Backend as _, SqliteBackend};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::sign_row_statement;
use rusqlite::Row;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

/// As `erase.rs` keeps a tombstone, the members in this order: the value is compared byte by byte.
#[derive(serde::Serialize)]
struct Kept {
    nth: u64,
    tombstone: PurgeTombstone,
}

/// And a stub.
#[derive(serde::Serialize)]
struct Stub {
    notice_id: String,
    stub: String,
}

/// Space, key, value.
type Fact = (&'static str, Vec<u8>, Vec<u8>);

fn hx(n: u8) -> String {
    hex::encode([n; 32])
}

fn id(hexed: &str) -> Vec<u8> {
    let id = hex::decode(hexed).expect("hex");
    assert_eq!(id.len(), 32);
    id
}

fn instant(s: &str) -> DateTime<Utc> {
    s.parse().expect("an instant, never a default")
}

/// A record in a key: SHA-256 over the plane and the record's name, each behind its length.
fn record(plane: &str, name: &str) -> Vec<u8> {
    let mut h = Sha256::new();
    for part in [plane, name] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().to_vec()
}

fn text(r: &Row, column: &str) -> String {
    r.get(column).expect(column)
}

/// One line of `purge_executions`. `takes_bytes`: a tombstone of this notice names bytes.
fn of_a_header(r: &Row, takes_bytes: bool) -> Vec<Fact> {
    let notice = id(&text(r, "notice_id"));
    let finalized: Option<String> = r.get("finalized_at").expect("finalized_at");
    let place = instant(&text(r, "admitted_at"));
    let basis = text(r, "legal_basis");
    let value = PurgeExecution {
        notice_id: text(r, "notice_id"),
        selection_digest: text(r, "selection_digest"),
        claimant_key_id: text(r, "claimant_key_id"),
        legal_basis: basis.clone(),
        record_count: r.get::<_, i64>("record_count").expect("a count") as u64,
        notice_jcs: text(r, "notice_jcs"),
        cosignatures_json: text(r, "cosignatures_json"),
        executed_by: text(r, "executed_by"),
        origin: text(r, "origin"),
        executed_at: instant(&text(r, "executed_at")),
        admitted_at: place,
        finalized_at: finalized.as_deref().map(instant),
    };
    let number = u64::try_from(place.timestamp_micros()).expect("a time after 1970");
    let mut facts = vec![
        (
            "PURGE_NOTICES",
            notice.clone(),
            serde_json::to_vec(&value).expect("json"),
        ),
        (
            "PURGE_ORDER",
            [&number.to_be_bytes()[..], &notice].concat(),
            vec![],
        ),
    ];
    if finalized.is_some() && takes_bytes && basis == "withdrawal_descent" {
        facts.push(("PURGE_NOTICES", [b"cut", &notice[..]].concat(), vec![]));
    }
    facts
}

/// One line of `purge_tombstones`. `nth`: so many lines of the same notice stand before it in the order of `rowid`.
fn of_a_tombstone(r: &Row, nth: u64) -> Vec<Fact> {
    let notice = id(&text(r, "notice_id"));
    let (plane, name) = (text(r, "plane"), text(r, "record_ref"));
    let record = record(&plane, &name);
    let tombstone = PurgeTombstone {
        notice_id: text(r, "notice_id"),
        ordinal: r.get::<_, i64>("ordinal").expect("an ordinal") as u64,
        plane: serde_json::from_value(json!(plane)).expect("a plane"),
        record_ref: name,
        derived_from: r.get("derived_from").expect("derived_from"),
    };
    let value = Kept { nth, tombstone };
    vec![
        (
            "TOMBSTONES",
            [&notice[..], &record].concat(),
            serde_json::to_vec(&value).expect("json"),
        ),
        ("TOMBSTONED", [&record[..], &notice].concat(), vec![]),
    ]
}

/// One line of `purge_row_stubs`.
fn of_a_stub(r: &Row) -> Vec<Fact> {
    let value = Stub {
        notice_id: text(r, "notice_id"),
        stub: text(r, "stub"),
    };
    vec![(
        "ROW_STUBS",
        id(&text(r, "row_id")),
        serde_json::to_vec(&value).expect("json"),
    )]
}

/// All three tables. `last` is made once, behind all headers.
fn facts_of(old: &SqliteBackend) -> Vec<Fact> {
    let conn = old.conn_handle();
    let sql = conn.lock();
    let mut facts = vec![];
    let mut newest: Option<DateTime<Utc>> = None;
    let mut lines = sql
        .prepare("SELECT *, EXISTS (SELECT 1 FROM purge_tombstones t WHERE t.notice_id = e.notice_id AND t.plane = 'blob') AS takes_bytes FROM purge_executions e")
        .expect("headers");
    let mut lines = lines.query([]).expect("headers");
    while let Some(r) = lines.next().expect("a line") {
        newest = newest.max(Some(instant(&text(r, "admitted_at"))));
        facts.extend(of_a_header(r, r.get("takes_bytes").expect("yes or no")));
    }
    if let Some(newest) = newest {
        let value = serde_json::to_vec(&newest).expect("json");
        facts.push(("PURGE_NOTICES", b"last".to_vec(), value));
    }
    let mut lines = sql
        .prepare("SELECT * FROM purge_tombstones ORDER BY notice_id, rowid")
        .expect("tombstones");
    let mut lines = lines.query([]).expect("tombstones");
    let mut nth: BTreeMap<String, u64> = BTreeMap::new();
    while let Some(r) = lines.next().expect("a line") {
        let before = nth.entry(text(r, "notice_id")).or_default();
        facts.extend(of_a_tombstone(r, *before));
        *before += 1;
    }
    let mut lines = sql.prepare("SELECT * FROM purge_row_stubs").expect("stubs");
    let mut lines = lines.query([]).expect("stubs");
    while let Some(r) = lines.next().expect("a line") {
        facts.extend(of_a_stub(r));
    }
    facts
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
        executed_at: instant("2026-01-02T03:04:05.123456789Z"),
        admitted_at: instant("2001-01-01T00:00:00Z"),
        finalized_at: finalized.then(|| instant("2026-01-02T03:04:06.987654321Z")),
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

/// SQLite's doors write: a purge that is done and one that is open, two tombstones with one ordinal, a withdrawal's cut, a word without a tombstone, a tombstone under
/// a notice that came before, stubs; and two headers of one microsecond, which no door makes.
async fn the_old_store() -> SqliteBackend {
    let d = SqliteBackend::open_in_memory().await.expect("open");
    d.run_migrations().await.expect("the tables");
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
    let (h, t) = (
        header(2, 1, "community_standards", false),
        [blob(2, 0, "b")],
    );
    d.purge_put_execution(&h, &t).await.expect("put");
    put(
        header(3, 1, "withdrawal_descent", true),
        &[blob(3, 0, "b"), blob(2, 7, "of another")],
    )
    .await;
    put(header(4, 0, "own_copy", true), &[]).await;
    put(header(5, 0, "own_copy", true), &[]).await;
    {
        let conn = d.conn_handle();
        let sql = conn.lock();
        let one = "UPDATE purge_executions SET admitted_at = (SELECT admitted_at FROM purge_executions WHERE notice_id = ?1) WHERE notice_id = ?2";
        assert_eq!(sql.execute(one, [hx(5), hx(4)]).expect("one instant"), 1);
        for (row, notice) in [(1, 1), (6, 3)] {
            let stub = "INSERT INTO purge_row_stubs (row_id, notice_id, stub) VALUES (?1, ?2, ?3)";
            let of = [hx(row), hx(notice), format!("the kept set of {row}")];
            assert_eq!(sql.execute(stub, of).expect("a stub"), 1);
        }
    }
    d
}

async fn moved(facts: &[Fact]) -> CegBackend {
    let d = CegBackend::open_in_memory().await.expect("open");
    for (space, key, value) in facts {
        let put = d.for_tests().put_fact(space, key, value).await;
        put.expect("a fact");
    }
    d
}

/// The moved facts give the answers of SQLite, and the next header comes behind all of them.
#[tokio::test]
async fn the_moved_facts_answer_as_sqlite() {
    let old = the_old_store().await;
    let facts = facts_of(&old);
    // 5 headers with their places, the newest place, a cut; 6 tombstones both ways; 2 stubs
    assert_eq!(facts.len(), 5 * 2 + 1 + 1 + 6 * 2 + 2);
    let new = moved(&facts).await;
    let (was, is) = (answers(&old).await, answers(&new).await);
    assert!(was.iter().all(|a| a.starts_with("Ok")), "{was:?}");
    for (was, is) in was.iter().zip(&is) {
        assert_eq!(was, is);
    }
    assert_eq!(was.len(), is.len());
    let six = header(6, 0, "own_copy", true);
    new.put_erasure_execution(&six, &[]).await.expect("put");
    let all = new.list_purge_executions_since(None, 99).await;
    let all = all.expect("the list");
    assert_eq!(all.last().expect("six").notice_id, hx(6));
    // the open one can still be closed, once
    for closes in [true, false] {
        let now = Utc::now();
        let closed = new.purge_mark_finalized(&hx(2), now).await;
        assert_eq!(closed.expect("close"), closes);
    }
}

/// The new store's own doors write the same facts for the same tombstones, so there is one encoding.
#[tokio::test]
async fn the_facts_are_those_that_the_doors_write() {
    let old = the_old_store().await;
    let facts = facts_of(&old);
    let own = CegBackend::open_in_memory().await.expect("open");
    for n in 1..=5 {
        let h = old.purge_execution(&hx(n)).await.expect("read");
        let t = old.purge_tombstones_of(&hx(n)).await.expect("read");
        own.put_erasure_execution(&h.expect("held"), &t)
            .await
            .expect("put");
    }
    let mut seen = 0;
    for (space, key, value) in &facts {
        let is = own.for_tests().fact(space, key).await.expect("read");
        match *space {
            "TOMBSTONES" | "TOMBSTONED" => assert_eq!(is.as_ref(), Some(value), "{space}"),
            // but for the place, which is given at the put
            "PURGE_NOTICES" if key.len() == 32 => {
                let read = |b: &[u8]| -> PurgeExecution { serde_json::from_slice(b).expect("one") };
                let (is, was) = (read(&is.expect("there")), read(value));
                let admitted_at = was.admitted_at;
                assert_eq!(PurgeExecution { admitted_at, ..is }, was);
            }
            "PURGE_NOTICES" if key.starts_with(b"cut") => assert_eq!(is.as_ref(), Some(value)),
            _ => continue,
        }
        seen += 1;
    }
    assert_eq!(seen, 5 + 1 + 6 * 2);

    // and of a row that goes, its stub
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[2; 32], &[3; 32]);
    let text = |s: &str| Value::Text(s.to_owned());
    let me = "urn:ietf:params:oauth:ckt:sha-256:me";
    let payload = Value::Map(vec![
        (text("asserted_at"), Value::Uint(1_000)),
        (text("author"), text(me)),
    ]);
    let st = sign_row_statement(&key, me, me, "scores", "chat:general", &payload, vec![]);
    let row = decode_statement(&st.expect("signed")).expect("decode");
    own.put_edition2_statement(&row).await.expect("put");
    let (row, notice, stub) = (row.row_id, hx(1), "what is kept");
    let gone = own.purge_drop_tombstoned_row(&row.0, "attestation", "b", &notice, Some(stub));
    assert_eq!(gone.await.expect("drop"), 1);
    let stub = Stub {
        notice_id: notice.clone(),
        stub: stub.into(),
    };
    let is = own.for_tests().fact("ROW_STUBS", &row.0).await;
    assert_eq!(is.expect("read"), serde_json::to_vec(&stub).ok());
}

/// Each fact taken out alone changes an answer, but for the two that no read of the three tables has.
#[tokio::test]
async fn each_fact_is_missed() {
    let old = the_old_store().await;
    let facts = facts_of(&old);
    let was = answers(&old).await;
    let mut silent = vec![];
    for out in 0..facts.len() {
        let mut left = facts.clone();
        let (space, key, _) = left.remove(out);
        if answers(&moved(&left).await).await == was {
            silent.push((space, key));
        }
    }
    silent.sort();
    let cut = [&b"cut"[..], &[3; 32]].concat();
    let expected = [("PURGE_NOTICES", cut), ("PURGE_NOTICES", b"last".to_vec())];
    assert_eq!(silent, expected);
}
