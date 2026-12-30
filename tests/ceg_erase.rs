//! What a store answers where rows are dropped, tombstoned and purged: the claims of
//! `design/ceg-store/step2/ERASE.md` that were run (CIRISPersist#1389).
//!
//! Each case takes any backend, so that the second one is held to the very answers SQLite gives.
#![cfg(feature = "sqlite")]

use chrono::{DateTime, Utc};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::fold::{lapse_short_counted_rows, FoldRecord};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
use ciris_persist::federation::{Error, FederationDirectory};
use ciris_persist::store::{Backend, SqliteBackend};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{row_ref, sign_row_statement};

#[cfg(feature = "ceg")]
#[path = "common/on_disk.rs"]
mod on_disk;

const ME: &str = "urn:ietf:params:oauth:ckt:sha-256:me";
const CHAT: &str = "chat:general";

/// An id in hex, with this byte 32 times.
fn hx(n: u8) -> String {
    hex::encode([n; 32])
}

fn at(s: &str) -> DateTime<Utc> {
    s.parse().expect("an instant")
}

/// The header of notice `n` over so many records.
fn header(n: u8, records: u64) -> PurgeExecution {
    PurgeExecution {
        notice_id: hx(n),
        selection_digest: hx(0xd0),
        claimant_key_id: "claimant".into(),
        legal_basis: "a basis".into(),
        record_count: records,
        notice_jcs: "{}".into(),
        cosignatures_json: "[]".into(),
        executed_by: "node".into(),
        origin: "local".into(),
        executed_at: at("2026-01-02T03:04:05.123456789Z"),
        admitted_at: at("2001-01-01T00:00:00Z"),
        finalized_at: Some(at("2026-01-02T03:04:06.987654321Z")),
    }
}

fn tomb(n: u8, ordinal: u64, plane: PurgePlane, record: &str) -> PurgeTombstone {
    PurgeTombstone {
        notice_id: hx(n),
        ordinal,
        plane,
        record_ref: record.into(),
        derived_from: (ordinal == 1).then(|| "blob:x".into()),
    }
}

async fn header_of(d: &dyn FederationDirectory, n: u8) -> Option<PurgeExecution> {
    d.purge_execution(&hx(n)).await.expect("execution")
}

async fn records_of(d: &dyn FederationDirectory, n: u8) -> Vec<(u64, String)> {
    let all = d.purge_tombstones_of(&hx(n)).await.expect("tombstones");
    all.into_iter().map(|t| (t.ordinal, t.record_ref)).collect()
}

async fn notices(d: &dyn FederationDirectory, plane: &str, record: &str) -> Vec<String> {
    let all = d.purge_tombstone_notices(plane, record).await;
    let all = all.expect("notices");
    let first = d.purge_tombstoned(plane, record).await.expect("tombstoned");
    assert_eq!(
        first.as_ref(),
        all.first(),
        "the first of them is the least"
    );
    all
}

/// Headers and tombstones: what is kept of what is given, and in which order it comes back.
async fn headers_and_tombstones(d: &dyn FederationDirectory) {
    use PurgePlane::{Attestation, Blob, Trace};
    let before = Utc::now();
    let two = [tomb(7, 1, Blob, "b"), tomb(7, 0, Trace, "a trace")];
    let put = d
        .purge_put_execution(&header(7, 2), &two)
        .await
        .expect("put");
    assert!(put.header_inserted);
    assert_eq!(put.tombstones_inserted, [true, true]);

    // The store gives the place in the order, cuts instants to microseconds, and a purge is never final at once.
    let h = header_of(d, 7).await.expect("held");
    assert!(
        h.admitted_at >= before - chrono::Duration::microseconds(1) && h.admitted_at <= Utc::now()
    );
    assert_eq!(h.executed_at, at("2026-01-02T03:04:05.123456Z"));
    assert_eq!(h.finalized_at, None);
    let same = PurgeExecution {
        executed_at: h.executed_at,
        admitted_at: h.admitted_at,
        finalized_at: None,
        ..header(7, 2)
    };
    assert_eq!(h, same);
    assert_eq!(
        records_of(d, 7).await,
        [(0, "a trace".into()), (1, "b".into())]
    );
    let full = d.purge_tombstones_of(&hx(7)).await.expect("tombstones");
    assert_eq!(full, [two[1].clone(), two[0].clone()]);

    // The same notice again: the first header stays, and only what is new of the tombstones is kept.
    let other = PurgeExecution {
        claimant_key_id: "another".into(),
        ..header(7, 3)
    };
    let three = [
        tomb(7, 9, Blob, "b"),
        tomb(7, 1, Attestation, "b"),
        tomb(7, 1, Attestation, "b"),
    ];
    let put = d.purge_put_execution(&other, &three).await.expect("put");
    assert!(!put.header_inserted);
    assert_eq!(put.tombstones_inserted, [false, true, false]);
    assert_eq!(header_of(d, 7).await, Some(same));
    // Two with one ordinal come in the order in which they were kept.
    let again = d.purge_tombstones_of(&hx(7)).await.expect("tombstones");
    let said: Vec<_> = again.iter().map(|t| (t.ordinal, t.plane)).collect();
    assert_eq!(said, [(0, Trace), (1, Blob), (1, Attestation)]);

    // Not in the order of a name or of a hash: with eight of one ordinal that would be seen.
    let eight = ["q", "c", "z", "a", "x", "e", "y", "d"];
    d.put_erasure_execution(&header(6, 0), &[])
        .await
        .expect("put");
    for name in eight {
        let one = [tomb(6, 5, Blob, name)];
        d.put_erasure_execution(&header(6, 0), &one)
            .await
            .expect("put");
    }
    let names: Vec<_> = records_of(d, 6).await.into_iter().map(|r| r.1).collect();
    assert_eq!(names, eight);

    // Another notice names the same record. The answer is in order of the notice, not of arrival.
    let one = [tomb(3, 0, Blob, "b")];
    d.put_erasure_execution(&header(3, 77), &one)
        .await
        .expect("put");
    assert_eq!(notices(d, "blob", "b").await, [hx(3), hx(7)]);
    assert_eq!(notices(d, "attestation", "b").await, [hx(7)]);
    assert!(notices(d, "trace", "b").await.is_empty());
    assert!(notices(d, "no plane", "b").await.is_empty());
    assert!(notices(d, "blob", "").await.is_empty());

    // An erasure's header is final as it is given, and nobody counts its tombstones. Later in the order.
    let h3 = header_of(d, 3).await.expect("held");
    assert_eq!(h3.finalized_at, Some(at("2026-01-02T03:04:06.987654Z")));
    assert_eq!(h3.record_count, 77);
    assert!(h3.admitted_at > h.admitted_at);
    // Given again it changes nothing, and it may have no tombstone at all.
    let again = PurgeExecution {
        finalized_at: None,
        ..header(3, 1)
    };
    d.put_erasure_execution(&again, &[]).await.expect("put");
    assert_eq!(header_of(d, 3).await, Some(h3));
    assert!(records_of(d, 200).await.is_empty());
    assert_eq!(header_of(d, 200).await, None);
    for odd in ["", "x", &hx(7).replace('0', "O"), &hx(0xab).to_uppercase()] {
        assert_eq!(d.purge_execution(odd).await.expect("asked"), None, "{odd}");
        assert!(d.purge_tombstones_of(odd).await.expect("asked").is_empty());
        assert_eq!(d.purge_row_stub(odd).await.expect("asked"), None);
        let now = Utc::now();
        assert!(!d.purge_mark_finalized(odd, now).await.expect("asked"));
    }

    // Closed once, and the instant of the first time stays.
    let (first, second) = (
        at("2026-02-01T00:00:00.000001999Z"),
        at("2026-03-01T00:00:00Z"),
    );
    assert!(d.purge_mark_finalized(&hx(7), first).await.expect("mark"));
    assert!(!d.purge_mark_finalized(&hx(7), second).await.expect("mark"));
    assert!(!d.purge_mark_finalized(&hx(3), second).await.expect("mark"));
    assert!(!d
        .purge_mark_finalized(&hx(200), second)
        .await
        .expect("mark"));
    let closed = header_of(d, 7).await.expect("held").finalized_at;
    assert_eq!(closed, Some(at("2026-02-01T00:00:00.000001Z")));

    // Numbers over the largest an SQL integer has are cut to that.
    let most = u64::try_from(i64::MAX).expect("fits");
    let large = [tomb(4, u64::MAX, Blob, "large")];
    d.put_erasure_execution(&header(4, u64::MAX), &large)
        .await
        .expect("put");
    assert_eq!(header_of(d, 4).await.expect("held").record_count, most);
    assert_eq!(records_of(d, 4).await, [(most, "large".into())]);
}

/// What is refused, and that nothing of it stays.
async fn a_refused_header_leaves_nothing(d: &dyn FederationDirectory) {
    let blob = |n, o, r: &str| tomb(n, o, PurgePlane::Blob, r);
    let backend = |e: Result<(), Error>, what: &str| {
        assert!(matches!(e, Err(Error::Backend(_))), "{what}: {e:?}");
    };
    // The set has to be whole, and all of this notice.
    for (h, t) in [
        (header(1, 2), vec![blob(1, 0, "x")]),
        (header(1, 1), vec![blob(2, 0, "x")]),
    ] {
        let e = d.purge_put_execution(&h, &t).await;
        assert!(matches!(e, Err(Error::InvalidArgument(_))), "{e:?}");
    }
    let bad: Vec<(&str, PurgeExecution)> = vec![
        (
            "notice",
            PurgeExecution {
                notice_id: "n".into(),
                ..header(1, 1)
            },
        ),
        (
            "notice in capitals",
            PurgeExecution {
                notice_id: hx(0xab).to_uppercase(),
                ..header(1, 1)
            },
        ),
        (
            "digest",
            PurgeExecution {
                selection_digest: "d".into(),
                ..header(1, 1)
            },
        ),
        (
            "claimant",
            PurgeExecution {
                claimant_key_id: String::new(),
                ..header(1, 1)
            },
        ),
        (
            "origin",
            PurgeExecution {
                origin: "elsewhere".into(),
                ..header(1, 1)
            },
        ),
        (
            "basis",
            PurgeExecution {
                legal_basis: String::new(),
                ..header(1, 1)
            },
        ),
    ];
    for (what, h) in &bad {
        let t = [PurgeTombstone {
            notice_id: h.notice_id.clone(),
            ..blob(1, 0, "x")
        }];
        backend(d.purge_put_execution(h, &t).await.map(|_| ()), what);
        backend(d.put_erasure_execution(h, &t).await, what);
        assert_eq!(
            d.purge_execution(&h.notice_id).await.expect("asked"),
            None,
            "{what}"
        );
    }
    // One bad tombstone takes the whole set and its header along.
    let t = [blob(1, 0, "x"), blob(1, 1, "")];
    backend(
        d.purge_put_execution(&header(1, 2), &t).await.map(|_| ()),
        "an empty record",
    );
    backend(
        d.put_erasure_execution(&header(1, 2), &t).await,
        "an empty record",
    );
    // A tombstone of a notice that is not held.
    let t = [blob(1, 0, "x"), blob(2, 0, "x")];
    backend(
        d.put_erasure_execution(&header(1, 2), &t).await,
        "a notice that is not held",
    );
    assert_eq!(header_of(d, 1).await, None);
    assert!(notices(d, "blob", "x").await.is_empty());

    // An erasure may name another notice that is held.
    d.put_erasure_execution(&header(2, 0), &[])
        .await
        .expect("put");
    d.put_erasure_execution(&header(1, 2), &t)
        .await
        .expect("put");
    assert_eq!(notices(d, "blob", "x").await, [hx(1), hx(2)]);
    // A header that is held is not looked at again by a purge, but by an erasure it is.
    let odd = PurgeExecution {
        legal_basis: String::new(),
        ..header(1, 1)
    };
    let put = d.purge_put_execution(&odd, &t[..1]).await.expect("put");
    assert!(!put.header_inserted);
    backend(
        d.put_erasure_execution(&odd, &[]).await,
        "a bad header that is held",
    );
}

/// Row `n` by `ME`, as the key of `seed` voices it, naming these.
fn statement(seed: u8, n: u64, names: &[(&str, RowId)]) -> Vec<u8> {
    saying(seed, n, names, "nothing")
}

/// The same with some words in it.
fn saying(seed: u8, n: u64, names: &[(&str, RowId)], words: &str) -> Vec<u8> {
    let t = |s: &str| Value::Text(s.to_owned());
    let key =
        ciris_crypto::composite::CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
    let mut payload = vec![
        (t("asserted_at"), Value::Uint(1_000 + n)),
        (t("author"), t(ME)),
        (t("words"), t(words)),
    ];
    if !names.is_empty() {
        let refs = names.iter().map(|(r, id)| (t(r), row_ref(&id.0))).collect();
        payload.push((t("refs"), Value::Map(refs)));
    }
    sign_row_statement(&key, ME, ME, "scores", CHAT, &Value::Map(payload), vec![]).expect("sign")
}

async fn put(d: &dyn FederationDirectory, bytes: &[u8]) -> RowId {
    let row = decode_statement(bytes).expect("decode");
    assert!(d.put_edition2_statement(&row).await.expect("put"));
    row.row_id
}

fn fold_record(row_id: RowId) -> FoldRecord {
    FoldRecord {
        row_id,
        family: CHAT.into(),
        tier: "local".into(),
        replicated: false,
        plane: "p".into(),
        slot: "s".into(),
        held: None,
        reads: [row_id.hex()].into(),
    }
}

async fn record(d: &dyn FederationDirectory, row_id: RowId, held: bool) {
    let record = FoldRecord {
        held: held.then(|| ("why".into(), "detail".into())),
        ..fold_record(row_id)
    };
    d.put_fold_record(&record).await.expect("fold record");
}

async fn voices(d: &dyn FederationDirectory, row: &RowId) -> usize {
    d.edition2_voices(row).await.expect("voices").len()
}

async fn has_record(d: &dyn FederationDirectory, row: &RowId) -> bool {
    d.fold_state(row).await.expect("fold state").is_some()
}

async fn stub(d: &dyn FederationDirectory, row: &RowId) -> Option<String> {
    d.purge_row_stub(&row.hex()).await.expect("stub")
}

async fn moves(d: &dyn FederationDirectory) -> u64 {
    let g = d.edition2_generation().await.expect("generation");
    g.expect("this store keeps one").seq
}

/// `purge_drop_tombstoned_row`.
async fn a_purged_row(d: &dyn FederationDirectory) {
    let row = put(d, &statement(1, 1, &[])).await;
    assert_eq!(put(d, &statement(2, 1, &[])).await, row);
    let beside = put(d, &statement(1, 2, &[])).await;
    record(d, row, false).await;
    let drop = |row: RowId, record: &'static str, notice: String, stub: Option<&'static str>| async move {
        d.purge_drop_tombstoned_row(&row.0, "blob", record, &notice, stub)
            .await
    };
    // No tombstone: nothing, not even the stub.
    assert_eq!(drop(row, "b", hx(1), Some("s")).await.expect("drop"), 0);
    assert_eq!((voices(d, &row).await, stub(d, &row).await), (2, None));

    let t = [tomb(1, 0, PurgePlane::Blob, "b")];
    d.put_erasure_execution(&header(1, 1), &t)
        .await
        .expect("put");
    // What cannot be kept of the stub stops the drop too.
    for (notice, s) in [(hx(1), ""), ("n".to_owned(), "s")] {
        let e = drop(row, "b", notice, Some(s)).await;
        assert!(matches!(e, Err(Error::Backend(_))), "{e:?}");
        assert_eq!((voices(d, &row).await, stub(d, &row).await), (2, None));
    }
    let from = moves(d).await;
    assert_eq!(drop(row, "b", hx(9), Some("first")).await.expect("drop"), 2);
    assert_eq!(moves(d).await, from + 2, "once for each voice");
    assert_eq!(
        (voices(d, &row).await, stub(d, &row).await),
        (0, Some("first".into()))
    );
    assert!(has_record(d, &row).await, "the fold record stays");
    assert_eq!(voices(d, &beside).await, 1);
    // Again: nothing is left to drop, and the first stub stays.
    assert_eq!(
        drop(row, "b", hx(1), Some("second")).await.expect("drop"),
        0
    );
    assert_eq!(stub(d, &row).await, Some("first".into()));
    // And none where none is given.
    assert_eq!(drop(beside, "b", hx(1), None).await.expect("drop"), 1);
    assert_eq!(
        (voices(d, &beside).await, stub(d, &beside).await),
        (0, None)
    );
    assert_eq!(moves(d).await, from + 3);
}

/// A drop writes a stub only of a row that goes. For one that is not held it writes none and moves no count of changes: whoever keeps a
/// reading that left the row out would not hear of the stub. By both writers there are, of a row that never came and of one that has gone.
///
/// SQLite and Postgres still wrote one by the purge at v63.9.0. Once their mend is here (step 3, 3184629d) this goes into `on_sqlite!` too.
#[cfg(feature = "ceg")]
async fn a_row_that_is_not_held_gets_no_stub(d: &dyn FederationDirectory) {
    let t = [tomb(1, 0, PurgePlane::Blob, "b")];
    d.put_erasure_execution(&header(1, 1), &t)
        .await
        .expect("put");
    let never = RowId([0x77; 32]);
    let gone = put(d, &statement(1, 1, &[])).await;
    let notice = hx(1);
    let purge = |row: RowId, stub| {
        let notice = &notice;
        async move {
            let n = d.purge_drop_tombstoned_row(&row.0, "blob", "b", notice, stub);
            n.await.expect("purge")
        }
    };
    assert_eq!(purge(gone, None).await, 1);
    for row in [never, gone] {
        // so that the door for withdrawals goes on too
        put(d, &statement(1, 2, &[("target", row)])).await;
        let from = moves(d).await;
        assert_eq!(purge(row, Some("a stub")).await, 0);
        assert_eq!(stub(d, &row).await, None, "by a purge");
        let by = RowId([0x42; 32]);
        let n = d.drop_erased_row(&row, &by, "a stub").await;
        assert_eq!(n.expect("drop"), 0);
        assert_eq!(stub(d, &row).await, None, "by a withdrawal");
        assert_eq!(moves(d).await, from, "nothing has changed");
    }
    // one that is held gets it by each
    for (n, by_purge) in [(3, true), (4, false)] {
        let row = put(d, &statement(1, n, &[])).await;
        put(d, &statement(1, n + 10, &[("target", row)])).await;
        let from = moves(d).await;
        let went = match by_purge {
            true => purge(row, Some("a stub")).await,
            false => {
                let n = d.drop_erased_row(&row, &never, "a stub").await;
                n.expect("drop")
            }
        };
        assert_eq!((went, moves(d).await), (1, from + 1));
        assert_eq!(stub(d, &row).await, Some("a stub".into()));
    }
}

/// `drop_erased_row`.
async fn an_erased_row(d: &dyn FederationDirectory) {
    let row = put(d, &statement(1, 1, &[])).await;
    assert_eq!(put(d, &statement(2, 1, &[])).await, row);
    record(d, row, true).await;
    let by = RowId([0x42; 32]);
    let drop =
        |row: RowId, stub: &'static str| async move { d.drop_erased_row(&row, &by, stub).await };
    // Nobody names it, or not as a target.
    assert_eq!(drop(row, "s").await.expect("drop"), 0);
    put(d, &statement(1, 5, &[("answers", row)])).await;
    assert_eq!(drop(row, "s").await.expect("drop"), 0);
    assert!(has_record(d, &row).await);

    // A row names it as its target. Whether that is `by`, and a withdrawal, is not asked.
    let namer = put(d, &statement(1, 6, &[("target", row)])).await;
    let e = drop(row, "").await;
    assert!(matches!(e, Err(Error::Backend(_))), "an empty stub: {e:?}");
    assert_eq!(
        (voices(d, &row).await, has_record(d, &row).await),
        (2, true)
    );
    let from = moves(d).await;
    assert_eq!(drop(row, "first").await.expect("drop"), 2);
    assert_eq!(moves(d).await, from + 2);
    assert_eq!(
        (voices(d, &row).await, stub(d, &row).await),
        (0, Some("first".into()))
    );
    assert!(!has_record(d, &row).await);
    assert_eq!(voices(d, &namer).await, 1);

    // Again: nothing to drop, and the stub stays. But the fold record goes, also of a row that is not held.
    record(d, row, true).await;
    assert_eq!(drop(row, "second").await.expect("drop"), 0);
    assert_eq!(stub(d, &row).await, Some("first".into()));
    assert!(!has_record(d, &row).await);
    let never = RowId([0x78; 32]);
    put(d, &statement(1, 7, &[("target", never)])).await;
    record(d, never, true).await;
    assert_eq!(
        drop(never, "")
            .await
            .expect("no row, so the stub is not looked at"),
        0
    );
    assert_eq!(
        (stub(d, &never).await, has_record(d, &never).await),
        (None, false)
    );

    // Once the namer has gone it names nothing.
    let last = put(d, &statement(1, 8, &[])).await;
    let namer = put(d, &statement(1, 9, &[("target", last)])).await;
    let over = put(d, &statement(1, 10, &[("target", namer)])).await;
    assert_eq!(drop(namer, "s").await.expect("drop"), 1);
    assert_eq!(drop(last, "s").await.expect("drop"), 0);
    assert_eq!((voices(d, &last).await, voices(d, &over).await), (1, 1));
    // Put again after its erasure it is held, and its stub is still there.
    assert_eq!(put(d, &statement(2, 1, &[])).await, row);
    assert_eq!(
        (voices(d, &row).await, stub(d, &row).await),
        (1, Some("first".into()))
    );
}

/// `drop_held_row`.
async fn a_held_row(d: &dyn FederationDirectory) {
    let row = put(d, &statement(1, 1, &[])).await;
    assert_eq!(d.drop_held_row(&row).await.expect("no record"), 0);
    record(d, row, false).await;
    assert_eq!(d.drop_held_row(&row).await.expect("concluded"), 0);
    record(d, row, true).await;
    assert_eq!(d.drop_held_row(&row).await.expect("held"), 1);
    assert_eq!(
        (voices(d, &row).await, has_record(d, &row).await),
        (0, false)
    );
    // A record alone is taken away too.
    record(d, row, true).await;
    assert_eq!(d.drop_held_row(&row).await.expect("a record alone"), 0);
    assert!(!has_record(d, &row).await);

    // Two voices, and the generation moves for each. Offered again it is a new row, held with its new record.
    let row = put(d, &statement(1, 5, &[])).await;
    assert_eq!(put(d, &statement(2, 5, &[])).await, row);
    record(d, row, true).await;
    let from = moves(d).await;
    assert_eq!(d.drop_held_row(&row).await.expect("held"), 2);
    assert_eq!(moves(d).await, from + 2);
    assert_eq!(stub(d, &row).await, None);
    assert_eq!(put(d, &statement(2, 5, &[])).await, row);
    assert_eq!(d.drop_held_row(&row).await.expect("no record"), 0);
    record(d, row, true).await;
    assert_eq!(
        (voices(d, &row).await, has_record(d, &row).await),
        (1, true)
    );
}

/// The one door that leads to `drop_held_row`, `lapse_short_counted_rows`: what waits for its count longer than its
/// window is dropped, and what waits for something else, or not so long, stays.
async fn a_short_count_lapses(d: &dyn FederationDirectory) {
    let mut rows = Vec::new();
    for (n, reason) in [(1, Some("count_short")), (2, Some("why")), (3, None)] {
        let row = put(d, &statement(1, n, &[])).await;
        put(d, &statement(2, n, &[])).await;
        let record = FoldRecord {
            held: reason.map(|r| (r.into(), "detail".into())),
            ..fold_record(row)
        };
        d.put_fold_record(&record).await.expect("fold record");
        rows.push(row);
    }
    // 72 hours, for a row that names no group
    let at = |hours| Utc::now() + chrono::Duration::hours(hours);
    let early = lapse_short_counted_rows(d, at(71)).await.expect("lapse");
    assert_eq!((early.examined, early.lapsed.len()), (1, 0));
    let late = lapse_short_counted_rows(d, at(73)).await.expect("lapse");
    assert_eq!((late.lapsed, late.statements), (vec![rows[0]], 2));
    for (row, left) in rows.iter().zip([0, 2, 2]) {
        assert_eq!(voices(d, row).await, left);
        assert_eq!(has_record(d, row).await, left > 0);
    }
    let again = lapse_short_counted_rows(d, at(99)).await.expect("lapse");
    assert_eq!(again.examined, 0);
}

/// `purge_delete_tombstoned_statements`, which nobody calls.
async fn the_one_nobody_calls(d: &dyn FederationDirectory) {
    let row = put(d, &statement(1, 2, &[])).await;
    let purge = |id: String| async move {
        d.purge_delete_tombstoned_statements(&id)
            .await
            .expect("purge")
    };
    assert_eq!((purge(row.hex()).await, purge("x".into()).await), (0, 0));
    let t = [tomb(1, 0, PurgePlane::Attestation, &row.hex())];
    d.put_erasure_execution(&header(1, 1), &t)
        .await
        .expect("put");
    // The id is read in capitals, but the tombstone is asked for with the text as it is.
    assert_eq!(purge(row.hex().to_uppercase()).await, 0);
    assert_eq!(purge(row.hex()).await, 1);
    assert_eq!((voices(d, &row).await, stub(d, &row).await), (0, None));
}

/// `list_purge_executions_since`.
async fn headers_in_order(d: &dyn FederationDirectory) {
    for n in [5, 1, 9] {
        d.put_erasure_execution(&header(n, 0), &[])
            .await
            .expect("put");
    }
    let page = |since: Option<(DateTime<Utc>, String)>, limit| async move {
        let page = d.list_purge_executions_since(since, limit).await;
        page.expect("page")
    };
    let all = page(None, 10).await;
    let ids: Vec<_> = all.iter().map(|h| h.notice_id.clone()).collect();
    assert_eq!(ids, [hx(5), hx(1), hx(9)], "in order of arrival");
    let from = |i: usize| Some((all[i].admitted_at, all[i].notice_id.clone()));
    assert_eq!(page(from(0), 1).await, all[1..2]);
    assert_eq!(page(from(0), 9).await, all[1..]);
    assert!(page(from(2), 9).await.is_empty() && page(None, 0).await.is_empty());
    // A smaller id at the same instant gives that one again.
    assert_eq!(page(Some((all[1].admitted_at, hx(0))), 9).await, all[1..]);
    // The id is a text: one that is no id is compared all the same, and the place counts in microseconds.
    for (id, first) in [("", 1), ("0", 1), ("z", 2), (&hx(1)[..63], 1)] {
        let since = all[1].admitted_at + chrono::Duration::nanoseconds(900);
        assert_eq!(
            page(Some((since, id.to_owned())), 9).await,
            all[first..],
            "{id}"
        );
    }
    assert_eq!(
        page(
            Some((DateTime::UNIX_EPOCH - chrono::Duration::days(1), hx(9))),
            9
        )
        .await,
        all
    );

    // More than are read at once: every page size gives the same walk.
    for n in 0..600u16 {
        let mut id = [0xee; 32];
        id[..2].copy_from_slice(&(n * 7 % 600).to_be_bytes());
        let h = PurgeExecution {
            notice_id: hex::encode(id),
            ..header(0, 0)
        };
        d.put_erasure_execution(&h, &[]).await.expect("put");
    }
    let all = page(None, u32::MAX).await;
    assert_eq!(all.len(), 603);
    let place = |h: &PurgeExecution| (h.admitted_at, h.notice_id.clone());
    assert!(all.windows(2).all(|w| place(&w[0]) < place(&w[1])));
    for limit in [1, 255, 256, 257, 602, 603, 604] {
        assert_eq!(
            page(None, limit).await,
            all[..603.min(limit as usize)],
            "{limit}"
        );
    }
    for size in [7, 256, 300] {
        let mut walked = Vec::new();
        loop {
            let next = page(walked.last().map(place), size).await;
            if next.is_empty() {
                break;
            }
            walked.extend(next);
        }
        assert_eq!(walked, all, "{size}");
    }
}

/// How many are under way at one time, and the most there were.
#[derive(Default)]
struct AtOnce {
    now: std::sync::atomic::AtomicUsize,
    most: std::sync::atomic::AtomicUsize,
}

impl AtOnce {
    async fn one<T>(&self, work: impl std::future::Future<Output = T>) -> T {
        use std::sync::atomic::Ordering::SeqCst;
        self.most
            .fetch_max(1 + self.now.fetch_add(1, SeqCst), SeqCst);
        let done = work.await;
        self.now.fetch_sub(1, SeqCst);
        done
    }

    /// Were there two at one time?
    fn met(&self) -> usize {
        usize::from(self.most.load(std::sync::atomic::Ordering::SeqCst) > 1)
    }
}

/// The same purge written by four at once: one of them is the one that kept it.
async fn one_of_four_keeps_it(d: &dyn FederationDirectory) {
    let mut met = [0; 3];
    for n in 0..60 {
        let (h, t) = (header(n, 1), [tomb(n, 0, PurgePlane::Blob, "b")]);
        let (puts, closes) = (AtOnce::default(), AtOnce::default());
        let put = || puts.one(d.purge_put_execution(&h, &t));
        let (a, b, c, e) = tokio::join!(put(), put(), put(), put());
        let all = [a, b, c, e].map(|put| put.expect("put"));
        let headers = all.iter().filter(|p| p.header_inserted).count();
        let tombs = all.iter().filter(|p| p.tombstones_inserted[0]).count();
        assert_eq!((headers, tombs), (1, 1));
        // of four that close it one does
        let (id, now) = (hx(n), Utc::now());
        let close = || closes.one(d.purge_mark_finalized(&id, now));
        let (a, b, c, e) = tokio::join!(close(), close(), close(), close());
        let all = [a, b, c, e].map(|done| done.expect("close"));
        assert_eq!(all.iter().filter(|done| **done).count(), 1);
        met[0] += puts.met();
        met[1] += closes.met();
    }
    // and by the other door, which does not say who was first: it is once in the order
    for n in 60..120 {
        let (h, t) = (header(n, 1), [tomb(n, 0, PurgePlane::Blob, "b")]);
        let puts = AtOnce::default();
        let put = || puts.one(d.put_erasure_execution(&h, &t));
        let (a, b, c, e) = tokio::join!(put(), put(), put(), put());
        for put in [a, b, c, e] {
            put.expect("put");
        }
        met[2] += puts.met();
    }
    // How often two of four calls are under way at once rests on how the threads of the machine meet, and on no draw: 26 to 60 of 60
    // in 16 runs on a busy one with 4 cores. Without a meeting (one call after another) it is 0.
    assert!(met.iter().all(|rounds| *rounds > 10), "{met:?} of 60 each");
    let all = d.list_purge_executions_since(None, 1000).await;
    assert_eq!(all.expect("list").len(), 120);
}

/// More tombstones of a notice, and more notices of a record, than are read at once.
async fn many_of_each(d: &dyn FederationDirectory) {
    for (n, many) in [(1u8, 255u64), (2, 256), (3, 257), (4, 600)] {
        // given with the last ordinal first
        let name = |i: u64| format!("{n} {i}");
        let given = (0..many)
            .rev()
            .map(|i| tomb(n, i, PurgePlane::Blob, &name(i)));
        let given: Vec<_> = given.collect();
        d.put_erasure_execution(&header(n, many), &given)
            .await
            .expect("put");
        let expected: Vec<_> = (0..many).map(|i| (i, name(i))).collect();
        assert_eq!(records_of(d, n).await, expected);
    }
    let mut expected = Vec::new();
    for i in 0..300u16 {
        let mut id = [0xff; 32];
        id[30..].copy_from_slice(&(i * 7 % 300).to_be_bytes());
        let notice_id = hex::encode(id);
        let h = PurgeExecution {
            notice_id: notice_id.clone(),
            ..header(0, 1)
        };
        let t = PurgeTombstone {
            notice_id: notice_id.clone(),
            ..tomb(0, 0, PurgePlane::Blob, "one record")
        };
        d.put_erasure_execution(&h, &[t]).await.expect("put");
        expected.push(notice_id);
    }
    expected.sort_unstable();
    assert_eq!(notices(d, "blob", "one record").await, expected);
}

macro_rules! on_sqlite {
    ($($case:ident),* $(,)?) => {
        mod sqlite {
            $(
                #[tokio::test(flavor = "multi_thread")]
                async fn $case() {
                    let store = super::SqliteBackend::open_in_memory().await.expect("open");
                    super::Backend::run_migrations(&store).await.expect("migrations");
                    super::$case(&store).await;
                }
            )*
        }
    };
}
on_sqlite!(
    one_of_four_keeps_it,
    many_of_each,
    headers_and_tombstones,
    a_refused_header_leaves_nothing,
    a_purged_row,
    an_erased_row,
    a_held_row,
    a_short_count_lapses,
    the_one_nobody_calls,
    headers_in_order,
);

/// The cases on the new store: all but those of functions that stay "not yet".
#[cfg(feature = "ceg")]
mod ceg {
    use ciris_persist::store::ceg::CegBackend;

    macro_rules! on_ceg {
        ($($case:ident),* $(,)?) => {$(
            #[tokio::test(flavor = "multi_thread")]
            async fn $case() {
                let store = CegBackend::open_in_memory().await.expect("open");
                super::$case(&store).await;
            }
        )*};
    }
    on_ceg!(
        a_held_row,
        a_short_count_lapses,
        headers_in_order,
        a_purged_row,
        an_erased_row,
        a_row_that_is_not_held_gets_no_stub,
        headers_and_tombstones,
        a_refused_header_leaves_nothing,
        many_of_each,
        one_of_four_keeps_it
    );

    /// **The runtime ends while many writes are asked for**, as where a host's test drops it. A write is one piece of blocking work. Those that
    /// wait for a thread by then are done before the drop returns, though nobody hears the answer; those that are asked for later never
    /// begin, and the caller panics ("blocking task cancelled by runtime shutdown"). So whoever had an answer finds it, none is half, nobody
    /// holds the store any more, and nothing is lost.
    #[test]
    fn a_runtime_that_ends_leaves_no_write_half() {
        use super::*;
        use sha2::Digest as _;
        use std::sync::{Arc, Mutex};
        /// So many wait for a thread; so many threads of the host ask, until so many of each were cancelled.
        const WAITING: usize = 300;
        const ASKING: usize = 4;
        const CANCELLED: usize = 25;
        const RECORDS: usize = 3;
        fn notice(n: usize) -> String {
            hex::encode(sha2::Sha256::digest(n.to_le_bytes()))
        }
        async fn write(d: Arc<CegBackend>, n: usize) {
            let h = PurgeExecution {
                notice_id: notice(n),
                ..header(0, RECORDS as u64)
            };
            let t: Vec<_> = (0..RECORDS)
                .map(|r| PurgeTombstone {
                    notice_id: notice(n),
                    ..tomb(0, r as u64, PurgePlane::Trace, &format!("{n} {r}"))
                })
                .collect();
            d.put_erasure_execution(&h, &t).await.expect("put");
        }
        let runtime = || {
            let mut b = tokio::runtime::Builder::new_multi_thread();
            let b = b.worker_threads(2).max_blocking_threads(2).enable_all();
            b.build().expect("a runtime")
        };
        let folder = tempfile::tempdir().expect("a folder");
        let path = folder.path().join("store");
        let (answered, cancelled) = (Arc::new(Mutex::new(vec![])), Arc::new(Mutex::new(vec![])));
        let first = runtime();
        let d = first.block_on(CegBackend::open(&path)).expect("open");
        let d = Arc::new(d);
        let threads: Vec<_> = (0..ASKING)
            .map(|thread| {
                let (d, runtime) = (Arc::clone(&d), first.handle().clone());
                let (answered, cancelled) = (Arc::clone(&answered), Arc::clone(&cancelled));
                std::thread::spawn(move || {
                    let mut left = CANCELLED;
                    for n in (WAITING + thread..).step_by(ASKING) {
                        let one = || runtime.block_on(write(Arc::clone(&d), n));
                        let one = std::panic::AssertUnwindSafe(one);
                        let Err(why) = std::panic::catch_unwind(one) else {
                            answered.lock().unwrap().push(n);
                            continue;
                        };
                        let why = why.downcast_ref::<String>().expect("a text");
                        assert!(why.contains("cancelled by runtime shutdown"), "{why}");
                        cancelled.lock().unwrap().push(n);
                        left -= 1;
                        if left == 0 {
                            return;
                        }
                    }
                })
            })
            .collect();
        while answered.lock().unwrap().len() < 50 {
            std::thread::yield_now();
        }
        for n in 0..WAITING {
            let (d, answered) = (Arc::clone(&d), Arc::clone(&answered));
            first.spawn(async move {
                write(d, n).await;
                answered.lock().unwrap().push(n);
            });
        }
        while !answered.lock().unwrap().iter().any(|n| *n < WAITING) {
            std::thread::yield_now();
        }
        drop(first);
        threads
            .into_iter()
            .for_each(|t| t.join().expect("a host's thread"));
        let d = Arc::into_inner(d).expect("nobody of the first runtime holds the store");
        drop(d);
        let (answered, cancelled) = (
            answered.lock().unwrap().clone(),
            cancelled.lock().unwrap().clone(),
        );
        runtime().block_on(async {
            let d = CegBackend::open(&path).await.expect("its lock is free");
            assert!(d.news().is_well(), "{:?}", d.news());
            let mut unheard = 0;
            let last = answered.iter().chain(&cancelled).max().expect("some");
            for n in 0..=*last {
                let id = notice(n);
                let header = d.purge_execution(&id).await.expect("read").is_some();
                let records = d.purge_tombstones_of(&id).await.expect("read").len();
                let there = match (header, records) {
                    (true, RECORDS) => true,
                    (false, 0) => false,
                    half => panic!("{n} is half: {half:?}"),
                };
                assert!(there || !answered.contains(&n), "{n} was answered");
                assert!(!there || !cancelled.contains(&n), "{n} never began");
                unheard += usize::from(there && !answered.contains(&n));
            }
            println!(
                "ANSWERED {} CANCELLED {} UNHEARD {unheard}",
                answered.len(),
                cancelled.len()
            );
            assert!(answered.len() >= 50 && unheard >= 50, "{unheard}");
            assert_eq!(cancelled.len(), ASKING * CANCELLED);
        });
    }

    /// Four threads that meet at each notice: it is once in the order, and of four that close it one does. So often that a missing
    /// lock is seen each time, also on a busy machine.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn four_threads_that_meet_keep_and_close_it_once() {
        use super::*;
        use sha2::Digest as _;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};
        const NOTICES: usize = 500;
        let d = Arc::new(CegBackend::open_in_memory().await.expect("open"));
        let meet = Arc::new(Barrier::new(4));
        let (closed, first) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let rounds = || (0..NOTICES).map(|_| AtOnce::default()).collect();
        let met: Arc<[Vec<AtOnce>; 2]> = Arc::new([rounds(), rounds()]);
        let runtime = tokio::runtime::Handle::current();
        let threads = (0..4).map(|_| {
            let (d, meet) = (Arc::clone(&d), Arc::clone(&meet));
            let (closed, first) = (Arc::clone(&closed), Arc::clone(&first));
            let (runtime, met) = (runtime.clone(), Arc::clone(&met));
            std::thread::spawn(move || {
                for n in 0..NOTICES {
                    let id = hex::encode(sha2::Sha256::digest(n.to_le_bytes()));
                    let h = PurgeExecution {
                        notice_id: id.clone(),
                        finalized_at: None,
                        ..header(0, 0)
                    };
                    meet.wait();
                    // the two doors by which a header comes, in turn
                    if n % 2 == 0 {
                        let put = runtime.block_on(met[0][n].one(d.put_erasure_execution(&h, &[])));
                        put.expect("put");
                    } else {
                        let put = runtime.block_on(met[0][n].one(d.purge_put_execution(&h, &[])));
                        let new = put.expect("put").header_inserted;
                        first.fetch_add(usize::from(new), Ordering::Relaxed);
                    }
                    meet.wait();
                    let done = d.purge_mark_finalized(&id, Utc::now());
                    let done = runtime.block_on(met[1][n].one(done));
                    closed.fetch_add(usize::from(done.expect("close")), Ordering::Relaxed);
                }
            })
        });
        let threads: Vec<_> = threads.collect();
        let join = move || {
            threads
                .into_iter()
                .for_each(|t| t.join().expect("a thread"))
        };
        tokio::task::spawn_blocking(join).await.expect("joined");
        assert_eq!(closed.load(Ordering::Relaxed), NOTICES);
        assert_eq!(first.load(Ordering::Relaxed), NOTICES / 2);
        let met = [0, 1].map(|of| met[of].iter().map(AtOnce::met).sum::<usize>());
        assert!(met.iter().all(|m| *m > NOTICES / 2), "{met:?} of {NOTICES}");
        let all = d.list_purge_executions_since(None, 9_999).await;
        assert_eq!(all.expect("list").len(), NOTICES);
    }

    /// The two drops, without what they do to a fold record: nothing keeps one here yet.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dropped_row_is_gone_and_its_stub_is_there() {
        use super::*;
        let d = &CegBackend::open_in_memory().await.expect("open");
        let row = put(d, &statement(1, 1, &[])).await;
        assert_eq!(put(d, &statement(2, 1, &[])).await, row);
        let by = RowId([0x42; 32]);
        let drop = |stub| async move { d.drop_erased_row(&row, &by, stub).await };
        // nobody names it, or not as a target
        put(d, &statement(1, 2, &[("answers", row)])).await;
        assert_eq!(drop("s").await.expect("drop"), 0);
        assert_eq!((voices(d, &row).await, stub(d, &row).await), (2, None));
        let namer = put(d, &statement(1, 3, &[("target", row)])).await;
        assert!(matches!(drop("").await, Err(Error::Backend(_))));
        assert_eq!((voices(d, &row).await, stub(d, &row).await), (2, None));
        let from = moves(d).await;
        assert_eq!(drop("first").await.expect("drop"), 2);
        assert_eq!(moves(d).await, from + 2);
        assert_eq!(
            (voices(d, &row).await, stub(d, &row).await),
            (0, Some("first".into()))
        );
        assert_eq!(
            drop("")
                .await
                .expect("no row, so the stub is not looked at"),
            0
        );

        // by a tombstone; a row that has gone gets no stub, and keeps the one it has
        let t = [tomb(1, 0, PurgePlane::Blob, "b")];
        let purge = |row: RowId, stub| async move {
            d.purge_drop_tombstoned_row(&row.0, "blob", "b", &hx(9), stub)
                .await
        };
        assert_eq!(purge(namer, Some("s")).await.expect("purge"), 0);
        assert_eq!((voices(d, &namer).await, stub(d, &namer).await), (1, None));
        d.put_erasure_execution(&header(1, 1), &t)
            .await
            .expect("put");
        assert!(matches!(
            purge(namer, Some("")).await,
            Err(Error::Backend(_))
        ));
        assert_eq!((voices(d, &namer).await, stub(d, &namer).await), (1, None));
        assert_eq!(purge(namer, None).await.expect("purge"), 1);
        assert_eq!((voices(d, &namer).await, stub(d, &namer).await), (0, None));
        assert_eq!(purge(namer, Some("late")).await.expect("purge"), 0);
        assert_eq!(purge(row, Some("second")).await.expect("purge"), 0);
        assert_eq!(stub(d, &namer).await, None);
        assert_eq!(stub(d, &row).await, Some("first".into()));

        // the namer has gone, so it names nothing any more. Put again the row is held, and its stub stays
        assert_eq!(put(d, &statement(2, 1, &[])).await, row);
        assert_eq!(drop("third").await.expect("drop"), 0);
        assert_eq!(
            (voices(d, &row).await, stub(d, &row).await),
            (1, Some("first".into()))
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn after_a_drop_the_words_are_in_no_file() {
        use super::on_disk::found_on_disk;
        use super::*;
        let home = tempfile::tempdir().expect("tempdir");
        let path = home.path().join("store");
        let (erased, purged, stays) = ("words to erase", "words to purge", "words that stay");
        let hits = |mark: &str| found_on_disk(&path, &[mark.as_bytes().to_vec()]).len();
        let d = CegBackend::open(&path).await.expect("open");
        // each said by two voices
        let mut rows = Vec::new();
        for (n, words) in [erased, purged, stays].into_iter().enumerate() {
            let n = n as u64;
            rows.push(put(&d, &saying(1, n, &[], words)).await);
            put(&d, &saying(2, n, &[], words)).await;
            assert!(
                hits(words) > 0,
                "the search finds {words} while they are held"
            );
        }
        put(&d, &statement(1, 9, &[("target", rows[0])])).await;
        let t = [tomb(1, 0, PurgePlane::Blob, "b")];
        d.put_erasure_execution(&header(1, 1), &t)
            .await
            .expect("put");
        let by = RowId([1; 32]);
        assert_eq!(
            d.drop_erased_row(&rows[0], &by, "s").await.expect("drop"),
            2
        );
        assert_eq!((hits(erased), hits(purged) > 0), (0, true));
        let notice = hx(1);
        let drop = d.purge_drop_tombstoned_row(&rows[1].0, "blob", "b", &notice, Some("s"));
        assert_eq!(drop.await.expect("drop"), 2);
        assert_eq!((hits(erased), hits(purged), hits(stays) > 0), (0, 0, true));
        // and after a close, which writes the index, and an open
        std::mem::drop(d);
        assert_eq!((hits(erased), hits(purged), hits(stays) > 0), (0, 0, true));
        let d = CegBackend::open(&path).await.expect("open again");
        assert_eq!((hits(erased), hits(purged), hits(stays) > 0), (0, 0, true));
        let mut left = Vec::new();
        for row in &rows {
            left.push((voices(&d, row).await, stub(&d, row).await.is_some()));
        }
        assert_eq!(left, [(0, true), (0, true), (2, false)]);
    }

    #[cfg(feature = "ceg-under-test")]
    fn copy(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).expect("folder");
        for entry in std::fs::read_dir(from).expect("folder") {
            let path = entry.expect("entry").path();
            let to = to.join(path.file_name().expect("name"));
            if path.is_dir() {
                copy(&path, &to);
            } else {
                std::fs::copy(&path, &to).expect("copy");
            }
        }
    }

    /// The machine dies inside `drop_held_row`: after the note, or after the text. The next open does the rest. No call
    /// could: the first half reads as before, but the second has a record and no row, which no sweep finds again.
    #[cfg(feature = "ceg-under-test")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_row_that_was_cut_is_dropped_at_the_next_open() {
        use super::on_disk::found_on_disk;
        use super::*;
        let words = "words that lapse";
        let home = tempfile::tempdir().expect("tempdir");
        let path = |name: &str| home.path().join(name);
        let hits = |name| found_on_disk(&path(name), &[words.as_bytes().to_vec()]).len();
        let d = CegBackend::open(path("store")).await.expect("open");
        let row = put(&d, &saying(1, 1, &[], words)).await;
        put(&d, &saying(2, 1, &[], words)).await;
        record(&d, row, true).await;
        for name in ["noted", "erased"] {
            let (from, to) = (path("store"), path(name));
            d.between_the_calls_of_a_drop(&row, move || copy(&from, &to));
        }
        assert_eq!(d.drop_held_row(&row).await.expect("drop"), 2);
        assert_eq!(
            (hits("store"), hits("erased"), hits("noted") > 0),
            (0, 0, true)
        );
        std::mem::drop(d);
        for name in ["noted", "erased", "store"] {
            let d = CegBackend::open(path(name)).await.expect("open the copy");
            assert_eq!(
                (voices(&d, &row).await, has_record(&d, &row).await),
                (0, false),
                "{name}"
            );
            assert_eq!(hits(name), 0, "{name}");
            assert_eq!(notes_kept(&d).await, None, "{name}");
        }
    }

    /// A note that a failed read left behind, in a store that went on: the row was concluded since, or came again with
    /// another voice. The next open takes the note away and leaves the row.
    #[cfg(feature = "ceg-under-test")]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_old_note_drops_no_row() {
        use super::*;
        let home = tempfile::tempdir().expect("tempdir");
        for (case, concluded, new_voice) in
            [("concluded", true, false), ("came again", false, true)]
        {
            let store = home.path().join(case);
            let d = CegBackend::open(&store).await.expect("open");
            // its first voice has the number 1
            let row = put(&d, &statement(1, 1, &[])).await;
            record(&d, row, !concluded).await;
            if new_voice {
                put(&d, &statement(2, 1, &[])).await;
            }
            d.for_tests()
                .put_fact("ROWS_DROPPING", &row.0, b"[1]")
                .await
                .expect("fact");
            std::mem::drop(d);
            let d = CegBackend::open(&store).await.expect("open again");
            let left = 1 + usize::from(new_voice);
            assert_eq!(
                (voices(&d, &row).await, has_record(&d, &row).await),
                (left, true),
                "{case}"
            );
            assert_eq!(notes_kept(&d).await, None, "{case}");
        }
    }

    #[cfg(feature = "ceg-under-test")]
    async fn notes_kept(d: &CegBackend) -> Option<usize> {
        let counts = d.for_tests().counts().await.expect("counts");
        counts.facts.get("ROWS_DROPPING").copied()
    }

    /// The machine dies between the two calls of a drop, or after them and before the caller hears of it. What its
    /// disk has then is the folder as it is at that moment. The next open and the same call again do the rest.
    #[cfg(feature = "ceg-under-test")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_drop_that_was_cut_is_finished_by_the_same_call() {
        use super::on_disk::found_on_disk;
        use super::*;
        let words = "words that must go";
        for purge in [false, true] {
            let home = tempfile::tempdir().expect("tempdir");
            let path = |name: &str| home.path().join(name);
            let hits = |name| found_on_disk(&path(name), &[words.as_bytes().to_vec()]).len();
            let d = CegBackend::open(path("store")).await.expect("open");
            let row = put(&d, &saying(1, 1, &[], words)).await;
            put(&d, &saying(2, 1, &[], words)).await;
            put(&d, &statement(1, 2, &[("target", row)])).await;
            let t = [tomb(1, 0, PurgePlane::Blob, "b")];
            d.put_erasure_execution(&header(1, 1), &t)
                .await
                .expect("put");
            d.for_tests()
                .put_fact("FOLD", &row.0, b"why")
                .await
                .expect("fact");
            let (by, notice) = (RowId([1; 32]), hx(1));
            let (by, notice) = (&by, &notice);
            let drop = |d: CegBackend, stub: &'static str| async move {
                let n = match purge {
                    false => d.drop_erased_row(&row, by, stub).await,
                    true => {
                        d.purge_drop_tombstoned_row(&row.0, "blob", "b", notice, Some(stub))
                            .await
                    }
                };
                (d, n.expect("drop"))
            };
            let (from, to) = (path("store"), path("between"));
            d.between_the_calls_of_a_drop(&row, move || copy(&from, &to));
            let (d, n) = drop(d, "first").await;
            assert_eq!(n, 2);
            copy(&path("store"), &path("after"));
            assert_eq!(
                (hits("store"), hits("after"), hits("between") > 0),
                (0, 0, true)
            );
            std::mem::drop(d);

            // a purge leaves the fold record, an erasure takes it
            let record = purge.then(|| b"why".to_vec());
            // between: the row is still held, whole, and its stub is there. After: the row has gone, and the stub is there
            for (name, voices_left) in [("between", 2), ("after", 0)] {
                let d = CegBackend::open(path(name)).await.expect("open the copy");
                assert_eq!(voices(&d, &row).await, voices_left, "{name}");
                assert_eq!(stub(&d, &row).await, Some("first".into()), "{name}");
                let fold = d.for_tests().fact("FOLD", &row.0).await.expect("fact");
                assert_eq!(fold, record, "{name}");
                let (d, n) = drop(d, "second").await;
                assert_eq!(n, voices_left as u64, "{name}");
                assert_eq!((voices(&d, &row).await, hits(name)), (0, 0), "{name}");
                assert_eq!(stub(&d, &row).await, Some("first".into()), "{name}");
                let fold = d.for_tests().fact("FOLD", &row.0).await.expect("fact");
                assert_eq!(fold, record, "{name}");
            }
        }
    }

    /// What `drop_erased_row` does with facts that no door of this backend writes yet.
    #[cfg(feature = "ceg-under-test")]
    #[tokio::test(flavor = "multi_thread")]
    async fn the_fold_record_goes_and_an_attestation_stops_the_drop() {
        use super::*;
        let d = &CegBackend::open_in_memory().await.expect("open");
        let facts = d.for_tests();
        let row = put(d, &statement(1, 1, &[])).await;
        let never = RowId([0x78; 32]);
        put(d, &statement(1, 2, &[("target", row)])).await;
        put(d, &statement(1, 3, &[("target", never)])).await;
        let by = RowId([1; 32]);
        for r in [row, never] {
            facts.put_fact("FOLD", &r.0, b"why").await.expect("fact");
        }
        let id = row.hex();
        facts
            .put_fact("ATTESTATIONS", id.as_bytes(), b"a")
            .await
            .expect("fact");
        assert_eq!(d.drop_erased_row(&row, &by, "s").await.expect("drop"), 0);
        assert_eq!((voices(d, &row).await, stub(d, &row).await), (1, None));
        assert!(facts.fact("FOLD", &row.0).await.expect("fact").is_some());
        facts
            .delete_fact("ATTESTATIONS", id.as_bytes())
            .await
            .expect("fact");
        assert_eq!(d.drop_erased_row(&row, &by, "s").await.expect("drop"), 1);
        assert_eq!(facts.fact("FOLD", &row.0).await.expect("fact"), None);
        // the record of a row that is not held goes too
        assert_eq!(d.drop_erased_row(&never, &by, "s").await.expect("drop"), 0);
        assert_eq!(facts.fact("FOLD", &never.0).await.expect("fact"), None);
    }

    /// Each read that finds nothing says "none"; how many answers of each may have been wrong until now.
    #[cfg(feature = "ceg-under-test")]
    async fn says_none(d: &CegBackend, held: &super::RowId) -> Vec<(&'static str, u64)> {
        use super::*;
        fn said<T>(answer: Result<T, Error>, none: impl Fn(&T) -> bool) -> bool {
            match answer {
                Ok(v) => {
                    assert!(none(&v), "it found something");
                    true
                }
                Err(e) => panic!("another error: {e:?}"),
            }
        }
        let notice = hx(1);
        let drop = d.purge_drop_tombstoned_row(&held.0, "blob", "x", &notice, Some("s"));
        let all = vec![
            (
                "purge_tombstoned",
                said(d.purge_tombstoned("blob", "x").await, Option::is_none),
            ),
            (
                "purge_tombstone_notices",
                said(d.purge_tombstone_notices("blob", "x").await, Vec::is_empty),
            ),
            (
                "purge_tombstones_of",
                said(d.purge_tombstones_of(&hx(8)).await, Vec::is_empty),
            ),
            (
                "purge_execution",
                said(d.purge_execution(&hx(8)).await, Option::is_none),
            ),
            (
                "purge_row_stub",
                said(d.purge_row_stub(&hx(8)).await, Option::is_none),
            ),
            ("purge_drop_tombstoned_row", said(drop.await, |n| *n == 0)),
            (
                "list_purge_executions_since",
                said(
                    d.list_purge_executions_since(
                        Some((at("2100-01-01T00:00:00Z"), String::new())),
                        9,
                    )
                    .await,
                    Vec::is_empty,
                ),
            ),
        ];
        all.into_iter()
            .map(|(read, none)| {
                assert!(none, "{read}");
                (read, d.for_tests().may_have_lacked(read))
            })
            .collect()
    }

    /// A store that has lost facts and does not know which: "there is none" is said and counted, and what is there is found.
    #[cfg(feature = "ceg-under-test")]
    #[tokio::test(flavor = "multi_thread")]
    async fn when_records_were_lost_none_is_counted() {
        use super::*;
        let home = tempfile::tempdir().expect("tempdir");
        let path = home.path().join("store");
        let mut d = CegBackend::open(&path).await.expect("open");
        let row = put(&d, &statement(1, 1, &[])).await;
        let one = |n, record| [tomb(n, 0, PurgePlane::Blob, record)];
        d.put_erasure_execution(&header(1, 1), &one(1, "b"))
            .await
            .expect("put");
        // the header of this one says more tombstones than there are
        d.put_erasure_execution(&header(2, 2), &one(2, "c"))
            .await
            .expect("put");
        let (dropped, notice) = (put(&d, &statement(1, 2, &[])).await, hx(1));
        let drop = d.purge_drop_tombstoned_row(&dropped.0, "blob", "b", &notice, Some("s"));
        drop.await.expect("the stub is kept");

        for lost in [false, true] {
            assert_eq!(d.for_tests().absence_is_sure(), !lost);
            for (read, given) in says_none(&d, &row).await {
                assert_eq!(given, u64::from(lost), "{read}");
            }
            assert_eq!((voices(&d, &row).await, voices(&d, &dropped).await), (1, 0));
            // what is there is found
            let first = d.purge_tombstoned("blob", "b").await.expect("found");
            assert_eq!(first, Some(hx(1)));
            assert!(header_of(&d, 1).await.is_some());
            assert_eq!(records_of(&d, 1).await.len(), 1);
            assert_eq!(stub(&d, &dropped).await, Some("s".into()));
            // and a list that may lack something is given and counted too
            for (read, found) in [
                (
                    "purge_tombstone_notices",
                    d.purge_tombstone_notices("blob", "b")
                        .await
                        .map(|l| l.len()),
                ),
                (
                    "purge_tombstones_of",
                    d.purge_tombstones_of(&hx(2)).await.map(|l| l.len()),
                ),
            ] {
                assert_eq!(found.expect(read), 1);
                let given = d.for_tests().may_have_lacked(read);
                assert_eq!(given, 2 * u64::from(lost), "{read}");
            }
            // the state is entered at an open, and lasts
            std::mem::drop(d);
            ciris_persist::store::ceg::for_tests::say_facts_were_lost(&path).expect("said");
            d = CegBackend::open(&path).await.expect("open again");
        }
    }

    #[cfg(feature = "ceg-under-test")]
    async fn receipts_kept(d: &CegBackend) -> Option<usize> {
        let counts = d.for_tests().counts().await.expect("counts");
        counts.facts.get("RECEIPTS").copied()
    }

    /// The machine dies inside the erasure of a row: its text has gone, and the receipts that were merged into it have
    /// not. The next open takes them away, and they are in no file.
    #[cfg(feature = "ceg-under-test")]
    #[tokio::test(flavor = "multi_thread")]
    async fn receipts_that_outlive_their_row_go_at_the_next_open() {
        use super::on_disk::found_on_disk;
        use super::*;
        use ciris_persist::federation::edition2::receipts::with_receipts;
        use ciris_verify_core::cde;
        let mark = vec![0xa7; 64];
        // the smallest thing the store takes for a receipt
        let proofs = Value::Map(vec![(
            Value::int(-1),
            Value::Array(vec![Value::Bytes(vec![7])]),
        )]);
        let receipt = cde::encode(&Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(vec![0xa0]),
                Value::Map(vec![(Value::int(396), proofs)]),
                Value::Null,
                Value::Bytes(mark.clone()),
            ])),
        ));
        let home = tempfile::tempdir().expect("tempdir");
        let path = |name: &str| home.path().join(name);
        let hits = |name: &str| found_on_disk(&path(name), std::slice::from_ref(&mark)).len();
        let d = CegBackend::open(path("store")).await.expect("open");
        let bytes = statement(1, 1, &[]);
        let row = put(&d, &bytes).await;
        let later = decode_statement(&with_receipts(&bytes, &[receipt]).expect("receipts"));
        let new = d.put_edition2_statement(&later.expect("decode")).await;
        assert!(!new.expect("put"), "the statement is held already");
        assert_eq!((receipts_kept(&d).await, hits("store")), (Some(1), 1));
        // the first of the two calls that erase a row, and no more
        assert_eq!(d.erase_only_the_text(&row).await.expect("erase"), 1);
        copy(&path("store"), &path("cut"));
        assert_eq!(hits("cut"), 1, "this is the half that a cut leaves");

        let d = CegBackend::open(path("cut")).await.expect("open the copy");
        assert_eq!((receipts_kept(&d).await, hits("cut")), (None, 0));
        assert_eq!(voices(&d, &row).await, 0);
        // put again the statement comes without them
        assert_eq!(put(&d, &bytes).await, row);
        let served = d.edition2_voices(&row).await.expect("voices");
        assert_eq!(served, [bytes]);
    }

    /// Change one byte of every place where these bytes are in the store's files, `at` bytes from their beginning.
    fn damage(folder: &std::path::Path, bytes: &[u8], at: usize) -> usize {
        let mut places = 0;
        for entry in std::fs::read_dir(folder).expect("folder") {
            let path = entry.expect("entry").path();
            let mut all = std::fs::read(&path).expect("read");
            let there = all.windows(bytes.len()).enumerate();
            let found: Vec<usize> = there.filter(|(_, w)| *w == bytes).map(|(i, _)| i).collect();
            for i in &found {
                all[i + at] ^= 1;
            }
            if !found.is_empty() {
                std::fs::write(&path, all).expect("write");
            }
            places += found.len();
        }
        places
    }

    /// One commit writes a header and its tombstones. **Can one be lost without the other?** Each block of 512 bytes of that
    /// commit is zeroed in turn, and the store opened: with its index, which still knows each key, and without, where it is
    /// made again from the log. How often each came is printed, since it tells how real the case is.
    #[cfg(feature = "ceg-under-test")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_header_and_its_tombstones_can_be_lost_apart() {
        use super::*;
        use sha2::{Digest as _, Sha256};
        use std::collections::BTreeMap;
        let home = tempfile::tempdir().expect("tempdir");
        let path = home.path().join("store");
        let d = CegBackend::open(&path).await.expect("open");
        let segment = || {
            let names = std::fs::read_dir(&path).expect("folder");
            let names = names.map(|e| e.expect("entry").path());
            let last = names.filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("own-0")
            });
            last.max().expect("a segment of facts")
        };
        let long = || std::fs::metadata(segment()).expect("length").len();
        let file = segment();
        let named = |i: u64| format!("a record {i}");
        // as a steward's purge: a header with the notice's text, and twenty records
        let mut bounds = Vec::new();
        for n in [1, 2, 3] {
            bounds.push(long());
            let h = PurgeExecution {
                notice_jcs: "x".repeat(8000),
                ..header(n, 20)
            };
            let all: Vec<_> = (0..20)
                .map(|i| tomb(n, i, PurgePlane::Blob, &named(i)))
                .collect();
            d.purge_put_execution(&h, &all).await.expect("put");
        }
        assert_eq!(segment(), file, "all in one file");
        std::mem::drop(d);
        // under which key it stands that this record is taken down by notice 2
        let key = |i: u64| {
            let mut h = Sha256::new();
            for part in ["blob", &named(i)] {
                h.update((part.len() as u64).to_be_bytes());
                h.update(part);
            }
            [&h.finalize()[..], &[2; 32]].concat()
        };
        let mut seen: BTreeMap<(bool, &str), usize> = BTreeMap::new();
        for index in [true, false] {
            for at in (bounds[1] / 512 * 512..bounds[2]).step_by(512) {
                let hurt = home.path().join(format!("{index}-{at}"));
                copy(&path, &hurt);
                let of_facts = hurt.join(file.file_name().expect("name"));
                let mut all = std::fs::read(&of_facts).expect("read");
                all.iter_mut()
                    .skip(at as usize)
                    .take(512)
                    .for_each(|b| *b = 0);
                std::fs::write(&of_facts, all).expect("write");
                if !index {
                    std::fs::remove_file(hurt.join("index")).expect("the index");
                }
                let d = CegBackend::open(&hurt).await.expect("open");
                let below = d.for_tests();
                // a fact that says "damaged" is there
                let header = !matches!(below.fact("PURGE_NOTICES", &[2; 32]).await, Ok(None));
                let mut tombstones = 0;
                for i in 0..20 {
                    let there = below.fact("TOMBSTONED", &key(i)).await;
                    tombstones += u64::from(!matches!(there, Ok(None)));
                }
                let what = match (header, tombstones) {
                    (true, 20) => "all there",
                    (true, _) => "the header alone is left, or with some",
                    (false, 0) => "all lost",
                    (false, _) => "tombstones without their header",
                };
                *seen.entry((index, what)).or_default() += 1;
                // the news has the worst case, and the store itself says that it lost something
                if header && tombstones < 20 {
                    assert!(!below.absence_is_sure(), "{index} {at}");
                }
                std::mem::drop(d);
                std::fs::remove_dir_all(&hurt).expect("remove");
            }
        }
        println!("{seen:#?}");
        let blocks =
            |index| -> usize { (seen.iter().filter(|s| s.0 .0 == index)).map(|s| s.1).sum() };
        // the commit has 35 of them
        assert!(blocks(true) >= 30 && blocks(false) >= 30, "{seen:?}");
        assert!(seen
            .keys()
            .all(|(index, what)| !index || *what == "all there"));
        assert!(seen.contains_key(&(false, "the header alone is left, or with some")));
    }

    /// A fact that is damaged is not "none": who reads it hears of the damage.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_damaged_fact_is_never_none() {
        use super::*;
        fn says_damaged<T: std::fmt::Debug>(answer: Result<T, Error>, read: &str) {
            let said = format!("{answer:?}");
            assert!(matches!(answer, Err(Error::Backend(_))), "{read}: {said}");
            assert!(said.contains("damaged"), "{read}: {said}");
        }
        let home = tempfile::tempdir().expect("tempdir");
        let path = home.path().join("store");
        let d = CegBackend::open(&path).await.expect("open");
        let (notice, record, words) = ("a notice's text", "a record's name", "a stub's text");
        for (n, h) in [(1, notice), (2, "sound")] {
            let h = PurgeExecution {
                notice_jcs: h.into(),
                ..header(n, 1)
            };
            let t = [tomb(
                n,
                0,
                PurgePlane::Trace,
                if n == 2 { record } else { "sound" },
            )];
            d.purge_put_execution(&h, &t).await.expect("put");
        }
        // of a withdrawal's cut one tombstone of two is there
        let cut = PurgeExecution {
            legal_basis: "withdrawal_descent".into(),
            ..header(8, 2)
        };
        d.put_erasure_execution(&cut, &[tomb(8, 0, PurgePlane::Blob, "c")])
            .await
            .expect("put");
        d.put_erasure_execution(&header(3, 1), &[tomb(3, 0, PurgePlane::Blob, "b")])
            .await
            .expect("put");
        let row = put(&d, &statement(1, 1, &[])).await;
        let by = hx(3);
        let drop = |stub| d.purge_drop_tombstoned_row(&row.0, "blob", "b", &by, Some(stub));
        assert_eq!(drop(words).await.expect("drop"), 1);
        for text in [notice, record, words] {
            assert_eq!(damage(&path, text.as_bytes(), 2), 1, "{text}");
        }
        says_damaged(d.purge_execution(&hx(1)).await, "a header");
        says_damaged(
            d.purge_mark_finalized(&hx(1), Utc::now()).await,
            "a header to close",
        );
        says_damaged(
            d.purge_tombstones_of(&hx(1)).await,
            "the tombstones of a damaged header",
        );
        says_damaged(d.purge_tombstones_of(&hx(2)).await, "a tombstone");
        says_damaged(d.purge_row_stub(&row.hex()).await, "a stub");
        // An act that is over closes without its tombstones: who carries one out has read them before, and heard of the damage.
        let closed = d.purge_mark_finalized(&hx(2), Utc::now()).await;
        assert!(closed.expect("a damaged tombstone keeps no purge open"));
        // the others are as they were, and that something is tombstoned stands in a key
        assert!(header_of(&d, 2).await.is_some());
        assert_eq!(records_of(&d, 3).await.len(), 1);
        assert_eq!(notices(&d, "trace", record).await, [hx(2)]);

        // What a host should look at: the damaged header, and the cut that lacks one. A damaged tombstone is there.
        use ciris_persist::store::ceg::{PurgeRemedy, PurgeTrouble};
        let look = d.purges_to_look_at().await.expect("read");
        let look: Vec<_> = look
            .iter()
            .map(|p| (hex::encode(p.notice), p.trouble, p.remedy))
            .collect();
        let lacks = PurgeTrouble::TombstonesMissing { said: 2, held: 1 };
        assert_eq!(
            look,
            [
                (hx(1), PurgeTrouble::HeaderDamaged, PurgeRemedy::NoDoorToday),
                (hx(8), lacks, PurgeRemedy::TheWithdrawalHolds)
            ]
        );

        // Who has the damaged header's purge to carry out again can: it is written anew where it was in the order, once. A
        // tombstone that is there is not a new one, and one that is not is.
        let places = |all: Vec<PurgeExecution>| -> Vec<String> {
            all.into_iter().map(|h| h.notice_id).collect()
        };
        let h = PurgeExecution {
            notice_jcs: notice.into(),
            ..header(1, 2)
        };
        let sound = |n| tomb(1, n, PurgePlane::Trace, ["sound", "more"][n as usize]);
        let again = d.purge_put_execution(&h, &[sound(0), sound(1)]).await;
        let again = again.expect("put again");
        assert_eq!(
            (again.header_inserted, again.tombstones_inserted),
            (false, vec![false, true])
        );
        assert_eq!(header_of(&d, 1).await.expect("held").notice_jcs, notice);
        let order = d.list_purge_executions_since(None, 9).await.expect("list");
        assert_eq!(places(order), [hx(1), hx(2), hx(8), hx(3)]);

        // A damaged stub does not keep its row alive: the row is held again and dropped again, with a stub made anew.
        assert_eq!(put(&d, &statement(1, 1, &[])).await, row);
        assert_eq!(drop("anew").await.expect("drop"), 1);
        assert_eq!(
            (voices(&d, &row).await, stub(&d, &row).await),
            (0, Some("anew".into()))
        );

        // Nor does the damaged word of the newest place stop every later header.
        let newest = header_of(&d, 3).await.expect("held").admitted_at;
        let instant = serde_json::to_vec(&newest).expect("json");
        assert_eq!(
            damage(&path, &instant, 3),
            2,
            "in the header, and the one that is meant"
        );
        d.put_erasure_execution(&header(4, 0), &[])
            .await
            .expect("a header after it");
        assert!(header_of(&d, 4).await.expect("held").admitted_at > newest);
        d.put_erasure_execution(&header(5, 0), &[])
            .await
            .expect("and one more");
    }

    /// A panic between the two calls of a drop, in a process that goes on: no open mends it, but the same call does.
    #[cfg(feature = "ceg-under-test")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_drop_that_panicked_is_finished_by_the_same_call() {
        use super::*;
        for purge in [false, true] {
            let shared = std::sync::Arc::new(CegBackend::open_in_memory().await.expect("open"));
            let d = shared.as_ref();
            let row = put(d, &statement(1, 1, &[])).await;
            put(d, &statement(2, 1, &[])).await;
            put(d, &statement(1, 2, &[("target", row)])).await;
            let t = [tomb(1, 0, PurgePlane::Blob, "b")];
            d.put_erasure_execution(&header(1, 1), &t)
                .await
                .expect("put");
            record(d, row, true).await;
            // each in a task of its own, so on another thread
            let drop = |stub: &'static str| {
                let d = shared.clone();
                tokio::spawn(async move {
                    match purge {
                        false => d.drop_erased_row(&row, &RowId([1; 32]), stub).await,
                        true => {
                            d.purge_drop_tombstoned_row(&row.0, "blob", "b", &hx(1), Some(stub))
                                .await
                        }
                    }
                })
            };
            d.between_the_calls_of_a_drop(&row, || panic!("planted between the two calls"));
            assert!(drop("first").await.expect_err("it panics").is_panic());
            assert_eq!(
                (voices(d, &row).await, stub(d, &row).await),
                (2, Some("first".into()))
            );
            assert_eq!(has_record(d, &row).await, purge);
            let from = moves(d).await;
            assert_eq!(drop("second").await.expect("no panic").expect("drop"), 2);
            assert_eq!(
                (voices(d, &row).await, stub(d, &row).await),
                (0, Some("first".into()))
            );
            assert_eq!(
                (moves(d).await, has_record(d, &row).await),
                (from + 2, purge)
            );
            // and others go on writing
            put(d, &statement(1, 3, &[])).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn they_are_there_after_a_close_and_an_open() {
        use super::*;
        let home = tempfile::tempdir().expect("tempdir");
        let path = home.path().join("store");
        let t = [tomb(1, 0, PurgePlane::Blob, "b")];
        let first = {
            let d = CegBackend::open(&path).await.expect("open");
            d.put_erasure_execution(&header(1, 1), &t)
                .await
                .expect("put");
            header_of(&d, 1).await.expect("held")
        };
        let d = CegBackend::open(&path).await.expect("open again");
        assert_eq!(header_of(&d, 1).await, Some(first.clone()));
        assert_eq!(d.purge_tombstones_of(&hx(1)).await.expect("read"), t);
        assert_eq!(notices(&d, "blob", "b").await, [hx(1)]);
        // the order goes on from where it was, also where the clock stands still or goes back
        d.put_erasure_execution(&header(2, 0), &[])
            .await
            .expect("put");
        assert!(header_of(&d, 2).await.expect("held").admitted_at > first.admitted_at);
    }
}

/// A row waits for its count, and one of its voices is damaged by now. Whether it is short rests on that voice too, so its window does not end
/// it, also after the index was made again. When the voice was offered again it lapses as any other.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread")]
async fn a_row_with_a_damaged_voice_does_not_lapse() {
    use ciris_persist::store::ceg::CegBackend;
    for index_again in [false, true] {
        let home = tempfile::tempdir().expect("tempdir");
        let path = home.path().join("store");
        let mut d = CegBackend::open(&path).await.expect("open");
        let row = put(&d, &statement(1, 1, &[])).await;
        let second = decode_statement(&statement(2, 1, &[])).expect("decode");
        d.put_edition2_statement(&second).await.expect("put");
        let record = FoldRecord {
            held: Some(("count_short".into(), "detail".into())),
            ..fold_record(row)
        };
        d.put_fold_record(&record).await.expect("fold record");
        let damaged = d.for_tests().damage_statement(&second.statement_id).await;
        damaged.expect("damaged");
        if index_again {
            let folder = d.for_tests().folder().to_owned();
            drop(d);
            std::fs::remove_file(folder.join("index")).expect("the index");
            d = CegBackend::open(&path).await.expect("open again");
        }
        let d = &d;
        let lapses = async || {
            let late = Utc::now() + chrono::Duration::hours(73);
            lapse_short_counted_rows(d, late).await
        };
        let lapsed = lapses().await.map(|l| l.lapsed);
        assert!(lapsed.is_err() || lapsed.is_ok_and(|l| l.is_empty()));
        assert!(has_record(d, &row).await && voices(d, &row).await == 1);
        let waiting = d.news().waiting;
        assert_eq!((waiting.len(), waiting[0].times), (1, 1), "{waiting:?}");
        assert!(waiting[0].read.starts_with("the lapse of a row"));
        d.put_edition2_statement(&second).await.expect("put again");
        assert_eq!(lapses().await.expect("lapse").lapsed, [row]);
    }
}
