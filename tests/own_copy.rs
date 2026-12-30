//! The author's own copy: a row withdrawn by its author stays on a device
//! that holds a key of the author's device list, and is deleted on every
//! other node, a home server the author owns included. The engine always
//! runs under a NODE key that is no key of the author's. SQLite and
//! PostgreSQL; the text is looked for on disk (SQLite) or in the tables
//! (PostgreSQL).

#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::ask::chunks::plan_file;
use ciris_persist::ask::own_copy::Answer;
use ciris_persist::ask::produce::{
    file_row, ContentFacts, FileAddress, FileBody, GroupKind, RoomVoice,
};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::{GoneBecause, OwnCopyReading};
use erase_scene::*;
use std::collections::BTreeSet;
#[cfg(feature = "ceg-under-test")]
use {
    ciris_verify_core::cde::Value,
    ciris_verify_core::edition2::{row_ref, sign_row_statement},
};

#[derive(Clone, Copy, Debug)]
enum K {
    /// The author's first key.
    A,
    /// A second device of the author (on the device list).
    D,
    /// A key that was offered and is on no list.
    Z,
    /// A key of another person.
    O,
}

struct Case {
    name: &'static str,
    keys: &'static [K],
    kept: bool,
}

const CASES: [Case; 5] = [
    Case {
        name: "the author's phone with their first key",
        keys: &[K::A],
        kept: true,
    },
    Case {
        name: "a second phone with a device key",
        keys: &[K::D],
        kept: true,
    },
    Case {
        name: "a key that was offered and is on no list",
        keys: &[K::Z],
        kept: false,
    },
    Case {
        name: "a home server with an empty set",
        keys: &[],
        kept: false,
    },
    Case {
        name: "the key of another person",
        keys: &[K::O],
        kept: false,
    },
];

struct Scene {
    a: Person,
    d: Person,
    z: Person,
    o: Person,
    n: Person,
}

async fn scene(s: u8, dsn_n: &str) -> Scene {
    let m = "sqlite::memory:";
    let sc = Scene {
        a: person(s, m).await,
        d: person(s + 1, m).await,
        z: person(s + 2, m).await,
        o: person(s + 3, m).await,
        n: person(s + 4, dsn_n).await,
    };
    for r in [&sc.a.record, &sc.o.record] {
        sc.n.engine
            .put_edition2_statement(r, None)
            .await
            .expect("the records are held on the node");
    }
    add_device_at(&sc.n.engine, &sc.a, &sc.d, 600, true, None).await;
    sc
}

fn keys_of(sc: &Scene, ks: &[K]) -> BTreeSet<String> {
    ks.iter()
        .map(|k| match k {
            K::A => sc.a.pen.iss.clone(),
            K::D => sc.d.pen.iss.clone(),
            K::Z => sc.z.pen.iss.clone(),
            K::O => sc.o.pen.iss.clone(),
        })
        .collect()
}

/// Puts the room and the row on the node; returns (row id, withdrawal).
async fn put_row(sc: &Scene, mark: &str, nonce: u8) -> (RowId, Vec<u8>) {
    let (fa, chat, head, _) = chat_in_room(&sc.a, &sc.a, mark, nonce).await;
    let w = withdraw_chat(&sc.a, &chat, &head).await;
    for (st, step) in [(&fa, "the founding"), (&chat, "the row")] {
        sc.n.engine
            .put_edition2_statement(st, None)
            .await
            .unwrap_or_else(|e| panic!("{step} is held: {e:?}"));
    }
    (RowId::of_statement(&chat).unwrap(), w)
}

async fn one_case(c: &Case, s: u8, dsn_n: &str, scan: Scan) {
    let sc = scene(s, dsn_n).await;
    let mark = format!("OWN-COPY-MARK-{s}");
    let (row, w) = put_row(&sc, &mark, 40 + s).await;
    sc.n.engine
        .set_local_device_keys(keys_of(&sc, c.keys))
        .await
        .expect("the sweep the keys start");
    // Ask first: the read-only answer, then withdraw, then compare.
    let asked =
        sc.n.engine
            .own_copy_after_withdrawal(&row)
            .await
            .expect("the question");
    sc.n.engine
        .put_edition2_statement(&w, None)
        .await
        .expect("the withdrawal is held");
    sc.n.engine
        .withdrawal_sweep()
        .await
        .expect("the sweep runs");
    let (_, left) = scan.count(mark.as_bytes()).await;
    if c.kept {
        assert!(left > 0, "{}: the copy stays ({asked:?})", c.name);
        assert!(
            matches!(
                asked,
                OwnCopyReading::Stays {
                    words_here: true,
                    ..
                }
            ),
            "{}: asked first, it said it would stay: {asked:?}",
            c.name
        );
    } else {
        assert_eq!(left, 0, "{}: the copy is cut ({asked:?})", c.name);
        assert_eq!(
            asked,
            OwnCopyReading::Gone(GoneBecause::NotADeviceOfTheAuthor),
            "{}: asked first, it said nothing would stay",
            c.name
        );
    }
}

/// Set never given: the author's withdrawal waits and is listed; once the
/// keys are given the sweep decides.
async fn never_given(s: u8, dsn_n: &str, scan: Scan, then: &'static [K], kept: bool) {
    let sc = scene(s, dsn_n).await;
    let mark = format!("NEVER-GIVEN-MARK-{s}");
    let (row, w) = put_row(&sc, &mark, 60 + s).await;
    let asked =
        sc.n.engine
            .own_copy_after_withdrawal(&row)
            .await
            .expect("ask");
    assert!(
        matches!(asked, OwnCopyReading::NotKnownYet(_)),
        "the keys were never given, so it is not known yet: {asked:?}"
    );
    sc.n.engine
        .put_edition2_statement(&w, None)
        .await
        .expect("the withdrawal is held");
    let swept = sc.n.engine.withdrawal_sweep().await.expect("sweep");
    let (_, left) = scan.count(mark.as_bytes()).await;
    assert!(left > 0, "never given: the copy stays for now: {swept:?}");
    assert_eq!(
        swept.waiting_for_device_keys, 1,
        "never given: counted as waiting for the keys: {swept:?}"
    );
    let waiting = sc.n.engine.own_copies_waiting().await.expect("list");
    assert_eq!(
        waiting.iter().map(|w| w.row).collect::<Vec<_>>(),
        vec![row],
        "never given: the row is listed with since when"
    );
    assert!(waiting[0].since_us.is_some(), "listed with an instant");
    // The call itself carries out the waiting withdrawals: no second sweep.
    let started =
        sc.n.engine
            .set_local_device_keys(keys_of(&sc, then))
            .await
            .expect("the sweep the keys start");
    assert_eq!(
        started.waiting_for_device_keys, 0,
        "once the keys are given nothing waits for them"
    );
    let (_, after) = scan.count(mark.as_bytes()).await;
    if kept {
        assert!(after > 0, "given {then:?}: the copy stays");
    } else {
        assert_eq!(after, 0, "given {then:?}: the copy is cut");
    }
    assert!(
        sc.n.engine.own_copies_waiting().await.unwrap().is_empty(),
        "nothing waits once the keys are given"
    );
}

/// Decided once: a copy kept stays when the keys change; the person's
/// delete cuts it; a row withdrawn after that is cut at once.
async fn decided_once(s: u8, dsn_n: &str, scan: Scan) {
    let sc = scene(s, dsn_n).await;
    let mark = format!("DECIDED-ONCE-MARK-{s}");
    let (row, w) = put_row(&sc, &mark, 80 + s).await;
    sc.n.engine
        .set_local_device_keys(keys_of(&sc, &[K::D]))
        .await
        .expect("the sweep the keys start");
    sc.n.engine
        .put_edition2_statement(&w, None)
        .await
        .expect("the withdrawal is held");
    let (_, kept) = scan.count(mark.as_bytes()).await;
    assert!(kept > 0, "on the list: the copy stays");
    // The device no longer holds a key of the list: the decision stands.
    sc.n.engine
        .set_local_device_keys(BTreeSet::new())
        .await
        .expect("the sweep the keys start");
    sc.n.engine.withdrawal_sweep().await.expect("sweep");
    let (_, still) = scan.count(mark.as_bytes()).await;
    assert!(
        still > 0,
        "decided once: a later sweep does not decide it again"
    );
    let done =
        sc.n.engine
            .own_copy_answer(&[row], Answer::Delete)
            .await
            .expect("the person's answer");
    assert_eq!(done.answered, 1, "{done:?}");
    let (_, gone) = scan.count(mark.as_bytes()).await;
    assert_eq!(gone, 0, "the person said delete: gone ({done:?})");
    // A new row withdrawn after the removal is an ordinary holder's.
    let mark2 = format!("AFTER-REMOVAL-MARK-{s}");
    let (_, w2) = put_row(&sc, &mark2, 100 + s).await;
    let (_, before) = scan.count(mark2.as_bytes()).await;
    assert!(before > 0, "the second row is held");
    sc.n.engine
        .put_edition2_statement(&w2, None)
        .await
        .expect("the second withdrawal is held");
    let (_, after) = scan.count(mark2.as_bytes()).await;
    assert_eq!(after, 0, "withdrawn after the removal: cut at once");
}

/// How big the file is, and so where its bytes live.
#[derive(Clone, Copy, Debug)]
enum Size {
    /// 8 KB: in the row.
    InRow,
    /// 200 KB: one blob.
    OneBlob,
    /// 3 MB: six chunks.
    Chunks,
}

fn stream_id(producer: &str, nonce: &[u8; 32]) -> String {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    h.update(b"ciris:file-stream:v1");
    h.update((producer.len() as u16).to_be_bytes());
    h.update(producer.as_bytes());
    h.update(nonce);
    format!("file-{}", hex::encode(h.finalize()))
}

/// The author's file of `size`, whose bytes carry `mark`, held on the node
/// with its bytes; returns (the file row, the author's withdrawal of it).
async fn put_file(sc: &Scene, size: Size, mark: &str, nonce: u8) -> (RowId, Vec<u8>) {
    use sha2::Digest as _;
    let (fa, _chat, head, founded) = chat_in_room(&sc.a, &sc.a, "the room", nonce).await;
    let len = match size {
        Size::InRow => 8 * 1024,
        Size::OneBlob => 200 * 1024,
        Size::Chunks => 3 * 1024 * 1024,
    };
    let bytes: Vec<u8> = format!("{mark} ")
        .into_bytes()
        .into_iter()
        .cycle()
        .take(len)
        .collect();
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &founded.group,
        head: &head,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: 2500,
    };
    let body = FileBody::Public {
        format: "application/octet-stream",
        name: "f.bin",
        codec: None,
    };
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&bytes)));
    let sid = stream_id(&sc.a.pen.iss, &[nonce; 32]);
    let plan = matches!(size, Size::Chunks)
        .then(|| plan_file(&sid, &bytes, 512 * 1024, None).expect("plan"));
    let draft = match (&size, &plan) {
        (Size::InRow, _) => file_row(
            &sc.a.pen,
            FileAddress::Digest(&digest),
            len as u64,
            Some(&bytes),
            &body,
            &facts,
        ),
        (Size::OneBlob, _) => file_row(
            &sc.a.pen,
            FileAddress::Digest(&digest),
            len as u64,
            None,
            &body,
            &facts,
        ),
        (Size::Chunks, Some(p)) => file_row(
            &sc.a.pen,
            FileAddress::Stream(&sid),
            p.size,
            None,
            &body,
            &facts,
        ),
        (Size::Chunks, None) => unreachable!("a plan is made for chunks"),
    }
    .expect("file row");
    let st = sc.a.engine.sign_draft(&draft.draft).await.expect("sign");
    let row = RowId::of_statement(&st).unwrap();
    let w = withdraw_chat(&sc.a, &st, &head).await;
    for (x, what) in [(&fa, "the founding"), (&st, "the file row")] {
        sc.n.engine
            .put_edition2_statement(x, None)
            .await
            .unwrap_or_else(|e| panic!("{what} is held: {e:?}"));
    }
    match (size, plan) {
        (Size::InRow, _) => {}
        (Size::OneBlob, _) => {
            let out =
                sc.n.engine
                    .put_file_bytes(&row, &bytes)
                    .await
                    .expect("bytes");
            assert!(
                matches!(out, ciris_persist::ask::blobs::PutOutcome::Stored(_)),
                "the blob is held: {out:?}"
            );
        }
        (Size::Chunks, Some(p)) => {
            let n = p.chunks.len() as u64;
            assert_eq!(n, 6, "3 MB in six chunks");
            let sth =
                sc.a.engine
                    .sign_stream_sth(&sid, &p.leaves(), n)
                    .await
                    .expect("the producer's head");
            sc.n.engine
                .put_file_manifest(&row, &p.manifest, &sth)
                .await
                .expect("manifest");
            for (i, c) in p.chunks.iter().enumerate() {
                sc.n.engine
                    .put_file_chunk(&row, i as u64, c)
                    .await
                    .expect("chunk");
            }
        }
        (Size::Chunks, None) => unreachable!("a plan is made for chunks"),
    }
    (row, w)
}

/// A file's bytes follow the one rule, whatever their size: they stay with
/// the author's own copy and are cut everywhere else.
async fn file_follows_the_row(size: Size, s: u8, dsn_n: &str, scan: Scan, keys: &[K], kept: bool) {
    let sc = scene(s, dsn_n).await;
    let mark = format!("OWN-FILE-MARK-{s}");
    sc.n.engine
        .set_local_device_keys(keys_of(&sc, keys))
        .await
        .expect("the sweep the keys start");
    let (row, w) = put_file(&sc, size, &mark, s.wrapping_add(110)).await;
    let (_, before) = scan.count(mark.as_bytes()).await;
    assert!(before > 0, "{size:?}: the file's bytes are held");
    let asked =
        sc.n.engine
            .own_copy_after_withdrawal(&row)
            .await
            .expect("ask");
    sc.n.engine
        .put_edition2_statement(&w, None)
        .await
        .expect("the withdrawal is held");
    sc.n.engine.withdrawal_sweep().await.expect("sweep");
    let (_, after) = scan.count(mark.as_bytes()).await;
    if kept {
        assert!(
            after > 0,
            "{size:?}: the author's copy of the bytes stays ({asked:?})"
        );
        assert!(
            matches!(asked, OwnCopyReading::Stays { .. }),
            "{size:?}: asked first, it would stay: {asked:?}"
        );
    } else {
        assert_eq!(
            after, 0,
            "{size:?}: every other node cuts the bytes ({asked:?})"
        );
        assert_eq!(
            asked,
            OwnCopyReading::Gone(GoneBecause::NotADeviceOfTheAuthor),
            "{size:?}: asked first, nothing would stay"
        );
    }
}

const SIZES: [Size; 3] = [Size::InRow, Size::OneBlob, Size::Chunks];

#[cfg(feature = "sqlite")]
fn disk(n: &str) -> (tempfile::TempDir, String, Scan) {
    let home = tempfile::tempdir().expect("home");
    let dsn = format!("sqlite:///{}", home.path().join(n).display());
    let scan = Scan::Disk(home.path().to_path_buf());
    (home, dsn, scan)
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_author_keeps_their_copy_where_a_device_key_is_held_on_sqlite() {
    for (i, c) in CASES.iter().enumerate() {
        let (_h, dsn, scan) = disk("other.db");
        one_case(c, 10 + 8 * u8::try_from(i).unwrap(), &dsn, scan).await;
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawal_waits_while_the_keys_were_never_given_on_sqlite() {
    let (_h, dsn, scan) = disk("other.db");
    never_given(60, &dsn, scan, &[], false).await;
    let (_h, dsn, scan) = disk("other.db");
    never_given(70, &dsn, scan, &[K::A], true).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_copy_is_decided_once_on_sqlite() {
    let (_h, dsn, scan) = disk("other.db");
    decided_once(120, &dsn, scan).await;
}

#[cfg(feature = "postgres")]
async fn on_pg<F, Fut>(f: F)
where
    F: FnOnce(String, Scan) -> Fut + 'static,
    Fut: std::future::Future<Output = ()> + 'static,
{
    let Some((admin, names, d)) = pg_dbs(1).await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let out = tokio::task::LocalSet::new()
        .run_until({
            let dsn = d[0].clone();
            async move {
                tokio::task::spawn_local(async move {
                    let scan = Scan::Tables(dsn.clone(), dsn.clone());
                    f(dsn, scan).await;
                })
                .await
            }
        })
        .await;
    drop_dbs(&admin, names).await;
    if let Err(e) = out {
        std::panic::resume_unwind(e.into_panic());
    }
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_author_keeps_their_copy_where_a_device_key_is_held_on_postgres() {
    for (i, c) in CASES.iter().enumerate() {
        let s = 10 + 8 * u8::try_from(i).unwrap();
        on_pg(move |dsn, scan| async move { one_case(&CASES[i], s, &dsn, scan).await }).await;
        let _ = c;
    }
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawal_waits_while_the_keys_were_never_given_on_postgres() {
    on_pg(|dsn, scan| async move { never_given(60, &dsn, scan, &[], false).await }).await;
    on_pg(|dsn, scan| async move { never_given(70, &dsn, scan, &[K::A], true).await }).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_copy_is_decided_once_on_postgres() {
    on_pg(|dsn, scan| async move { decided_once(120, &dsn, scan).await }).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_files_bytes_follow_the_one_rule_at_every_size_on_sqlite() {
    for (i, size) in SIZES.into_iter().enumerate() {
        let i = u8::try_from(i).unwrap();
        let (_h, dsn, scan) = disk("other.db");
        file_follows_the_row(size, 140 + 4 * i, &dsn, scan, &[K::A], true).await;
        let (_h, dsn, scan) = disk("other.db");
        file_follows_the_row(size, 142 + 4 * i, &dsn, scan, &[K::Z], false).await;
    }
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_files_bytes_follow_the_one_rule_at_every_size_on_postgres() {
    for (i, size) in SIZES.into_iter().enumerate() {
        let i = u8::try_from(i).unwrap();
        on_pg(move |dsn, scan| async move {
            file_follows_the_row(size, 140 + 4 * i, &dsn, scan, &[K::A], true).await;
        })
        .await;
        on_pg(move |dsn, scan| async move {
            file_follows_the_row(size, 142 + 4 * i, &dsn, scan, &[K::Z], false).await;
        })
        .await;
    }
}

// ----------------------------------------------------- safety of the rule

/// The cut asked outside any key scope knows no keys: it deletes nothing.
async fn outside_a_scope(s: u8, dsn_n: &str, scan: Scan) {
    use ciris_persist::ask::disclosures::{cut_if_withdrawn, Cut};
    let sc = scene(s, dsn_n).await;
    let mark = format!("NO-SCOPE-MARK-{s}");
    let (_row, w) = put_row(&sc, &mark, s.wrapping_add(30)).await;
    // The keys were never told, so the engine keeps the row too.
    sc.n.engine
        .put_edition2_statement(&w, None)
        .await
        .expect("the withdrawal is held");
    let (_, held) = scan.count(mark.as_bytes()).await;
    assert!(held > 0, "never told: the copy stays");
    let row = _row;
    let node = sc.n.engine.local_derived_key_id().await.expect("node key");
    let cut = if let Some(b) = sc.n.engine.sqlite_backend() {
        cut_if_withdrawn(b.as_ref(), &row, &node, chrono::Utc::now()).await
    } else {
        #[cfg(feature = "ceg")]
        if let ciris_persist::BackendDispatch::Ceg(b) = sc.n.engine.backend() {
            let cut = cut_if_withdrawn(b.as_ref(), &row, &node, chrono::Utc::now()).await;
            let cut = cut.expect("the cut is asked");
            assert!(
                !matches!(cut, Cut::Dropped { .. } | Cut::Tombstoned { .. }),
                "outside a key scope nothing is deleted: {cut:?}"
            );
            let (_, after) = scan.count(mark.as_bytes()).await;
            assert!(after > 0, "outside a key scope the copy stays: {cut:?}");
            return;
        }
        #[cfg(feature = "postgres")]
        {
            let b = sc.n.engine.postgres_backend().expect("postgres");
            cut_if_withdrawn(b.as_ref(), &row, &node, chrono::Utc::now()).await
        }
        #[cfg(not(feature = "postgres"))]
        unreachable!("no backend")
    }
    .expect("the cut is asked");
    assert!(
        !matches!(cut, Cut::Dropped { .. } | Cut::Tombstoned { .. }),
        "outside a key scope nothing is deleted: {cut:?}"
    );
    let (_, after) = scan.count(mark.as_bytes()).await;
    assert!(after > 0, "outside a key scope the copy stays: {cut:?}");
}

/// A row the person's second device signed and withdrew, whose own add this
/// device does not hold, is still the person's: the device that holds the
/// person's first key keeps its copy.
async fn second_devices_row(s: u8, dsn_n: &str, scan: Scan) {
    let sc = scene(s, dsn_n).await;
    // A third key of the person, added with a head this node does not hold.
    add_device_at(&sc.n.engine, &sc.a, &sc.z, 650, true, Some([0x77; 32])).await;
    sc.n.engine
        .set_local_device_keys(keys_of(&sc, &[K::D]))
        .await
        .expect("the sweep the keys start");
    let mark = format!("SECOND-DEVICE-ROW-{s}");
    let (fa, _c, head, founded) = chat_in_room(&sc.a, &sc.a, "the room", s.wrapping_add(50)).await;
    let pen = pen_of(&sc.z, &sc.a);
    let chat = chat_as(&sc.z, &pen, &founded, &head, &mark).await;
    let w = withdraw_chat_as(&sc.z, &pen, &chat, &head).await;
    for (st, what) in [(&fa, "the founding"), (&chat, "the row")] {
        sc.n.engine
            .put_edition2_statement(st, None)
            .await
            .unwrap_or_else(|e| panic!("{what} is held: {e:?}"));
    }
    let (_, before) = scan.count(mark.as_bytes()).await;
    assert!(before > 0, "the second device's row is held here");
    sc.n.engine
        .put_edition2_statement(&w, None)
        .await
        .expect("the withdrawal is held");
    sc.n.engine.withdrawal_sweep().await.expect("sweep");
    let (_, after) = scan.count(mark.as_bytes()).await;
    assert!(
        after > 0,
        "the person's first device keeps its copy of what the second device wrote"
    );
}

/// The engine exists and the host has not told its keys yet: nothing is
/// known, at the author's device and at a stranger's alike.
async fn before_the_keys_are_told(s: u8, dsn_n: &str, scan: Scan) {
    let sc = scene(s, dsn_n).await;
    let mark = format!("BEFORE-TOLD-MARK-{s}");
    let (row, _w) = put_row(&sc, &mark, s.wrapping_add(70)).await;
    let _ = &scan;
    let asked =
        sc.n.engine
            .own_copy_after_withdrawal(&row)
            .await
            .expect("ask");
    assert!(
        matches!(asked, OwnCopyReading::NotKnownYet(_)),
        "keys not told: not known yet, never Gone: {asked:?}"
    );
    assert_eq!(
        sc.n.engine.local_device_keys(),
        ciris_persist::LocalDeviceKeys::NeverTold
    );
    sc.n.engine
        .set_local_device_keys(BTreeSet::new())
        .await
        .expect("keys told");
    assert_eq!(
        sc.n.engine.local_device_keys(),
        ciris_persist::LocalDeviceKeys::Told(BTreeSet::new()),
        "an empty set is an answer"
    );
    let asked =
        sc.n.engine
            .own_copy_after_withdrawal(&row)
            .await
            .expect("ask");
    assert_eq!(
        asked,
        OwnCopyReading::Gone(GoneBecause::NotADeviceOfTheAuthor),
        "told empty: nothing would stay"
    );
}

/// The many form answers each row as the single form does, and a row that is
/// not held is `Gone(NotHeld)`.
async fn many_rows_at_once(s: u8, dsn_n: &str, scan: Scan) {
    let sc = scene(s, dsn_n).await;
    let _ = &scan;
    let (r1, _) = put_row(&sc, "MANY-ONE", s.wrapping_add(90)).await;
    let (r2, _) = put_row(&sc, "MANY-TWO", s.wrapping_add(91)).await;
    let unheld = RowId([0x5A; 32]);
    let rows = [r1, r2, unheld];
    let before =
        sc.n.engine
            .own_copy_after_withdrawal_many(&rows)
            .await
            .expect("many");
    assert!(
        before
            .iter()
            .take(2)
            .all(|(_, r)| matches!(r, OwnCopyReading::NotKnownYet(_))),
        "keys not told: not known yet for every held row: {before:?}"
    );
    sc.n.engine
        .set_local_device_keys(keys_of(&sc, &[K::A]))
        .await
        .expect("keys told");
    let many =
        sc.n.engine
            .own_copy_after_withdrawal_many(&rows)
            .await
            .expect("many");
    for (row, reading) in &many {
        let one =
            sc.n.engine
                .own_copy_after_withdrawal(row)
                .await
                .expect("one");
        assert_eq!(
            &one, reading,
            "the many form answers as the single form does"
        );
    }
    assert!(
        matches!(many[0].1, OwnCopyReading::Stays { .. }),
        "{many:?}"
    );
    assert!(
        matches!(many[1].1, OwnCopyReading::Stays { .. }),
        "{many:?}"
    );
    assert_eq!(many[2].1, OwnCopyReading::Gone(GoneBecause::NotHeld));
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_many_form_answers_as_the_single_form_on_sqlite() {
    let (_h, dsn, scan) = disk("other.db");
    many_rows_at_once(190, &dsn, scan).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_many_form_answers_as_the_single_form_on_postgres() {
    on_pg(|dsn, scan| async move { many_rows_at_once(190, &dsn, scan).await }).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rule_is_safe_on_sqlite() {
    let (_h, dsn, scan) = disk("other.db");
    outside_a_scope(160, &dsn, scan).await;
    let (_h, dsn, scan) = disk("other.db");
    second_devices_row(170, &dsn, scan).await;
    let (_h, dsn, scan) = disk("other.db");
    before_the_keys_are_told(180, &dsn, scan).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rule_is_safe_on_postgres() {
    on_pg(|dsn, scan| async move { outside_a_scope(160, &dsn, scan).await }).await;
    on_pg(|dsn, scan| async move { second_devices_row(170, &dsn, scan).await }).await;
    on_pg(|dsn, scan| async move { before_the_keys_are_told(180, &dsn, scan).await }).await;
}

/// CIRISPersist#1389: the author withdraws a row, the withdrawal waits for the device's keys, and the node goes down. Told
/// its keys at the next start it sweeps, and the row's words are cut. From the withdrawal on nobody gets them.
///
/// On the CEG store the log of facts really loses most of its records in between ([`after_a_loss`]).
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_withdrawal_is_carried_out_at_the_next_start() {
    const MARK: &str = "WAITS-OVER-A-START";
    // `more`: the record that says under which row the words came is lost too. SQLite loses nothing either time.
    for more in [false, true] {
        let (_home, dsn, scan) = disk("other.db");
        let mut sc = scene(200, &dsn).await;
        let (row, w) = put_row(&sc, MARK, 201).await;
        assert_eq!(who_gets(&sc, &row, MARK).await, ["the author", "a device"]);
        let put = sc.n.engine.put_edition2_statement(&w, None).await;
        put.expect("the withdrawal is held");
        assert_eq!(sc.n.engine.own_copies_waiting().await.unwrap().len(), 1);
        assert!(who_gets(&sc, &row, MARK).await.is_empty(), "the cut waits");
        // the node goes down, and starts again
        sc.n = person(204, "sqlite::memory:").await;
        #[cfg(feature = "ceg-under-test")]
        lose_facts(&_home.path().join("other.db.ceg"), &row);
        sc.n = person(204, &dsn).await;
        assert!(who_gets(&sc, &row, MARK).await.is_empty(), "after a start");
        #[cfg(feature = "ceg-under-test")]
        let left = after_a_loss(&sc, &scan, MARK, &row, more).await;
        #[cfg(not(feature = "ceg-under-test"))]
        let left = 0;
        let swept = sc.n.engine.set_local_device_keys(BTreeSet::new()).await;
        let swept = swept.expect("the sweep");
        assert_eq!(swept.failed, 0, "{swept:?}");
        let found = scan.count(MARK.as_bytes()).await.1;
        assert_eq!(found, left, "in the node's files, {more}");
        assert!(who_gets(&sc, &row, MARK).await.is_empty(), "after the cut");
        let opened = sc.n.engine.row_payload_opened(&row).await.expect("read");
        let opened = format!("{:?}", opened.expect("the row itself stays"));
        assert!(!opened.contains(MARK), "nobody reads the words: {opened}");
    }
}

/// A withdrawn claim is there until its cut has run, and after the cut nobody has it.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_its_cut_nobody_has_a_withdrawn_claim() {
    let (_home, dsn, _scan) = disk("other.db");
    let sc = scene(200, &dsn).await;
    let (row, st, w) = put_whole(&sc, Whole::Age).await;
    let node = &sc.n.engine;
    let put = node.put_edition2_statement(&w, None).await;
    put.expect("the withdrawal is held");
    let dir = node.federation_directory();
    let held = || async { dir.edition2_voices(&row).await.expect("read").len() };
    assert_eq!(held().await, 1);
    let swept = node.set_local_device_keys(BTreeSet::new()).await;
    assert_eq!(swept.expect("the sweep").failed, 0);
    assert_eq!(held().await, 0);
    assert!(given(&sc, &row, &st).await.is_empty());
}

/// Whom the node sends the row with its words.
#[cfg(feature = "sqlite")]
async fn who_gets(sc: &Scene, row: &RowId, mark: &str) -> Vec<&'static str> {
    let mut who = Vec::new();
    for (name, p) in [
        ("the author", &sc.a),
        ("a device", &sc.d),
        ("a stranger", &sc.o),
        ("the node", &sc.n),
    ] {
        let sent = sc.n.engine.statement_for_peer(&p.pen.iss, row).await;
        let sent = sent.expect("the door").unwrap_or_default();
        if sent.windows(mark.len()).any(|w| w == mark.as_bytes()) {
            who.push(name);
        }
    }
    who
}

/// The rows that wait for the person's word, as the store lists them.
#[cfg(feature = "ceg-under-test")]
async fn to_ask(node: &ciris_persist::Engine) -> Vec<RowId> {
    let waiting = node.words_to_ask().await.expect("the list");
    waiting.into_iter().map(|w| RowId(w.row)).collect()
}

/// A store that lost facts, and does not know which. On this node the row is another person's: there is no word of theirs here to
/// lose, so its cut goes on. In how many files the words are left at the end.
#[cfg(feature = "ceg-under-test")]
async fn after_a_loss(sc: &Scene, scan: &Scan, mark: &str, row: &RowId, more: bool) -> usize {
    use ciris_persist::store::ceg::WhyLeft;
    let node = &sc.n.engine;
    let ciris_persist::BackendDispatch::Ceg(b) = node.backend() else {
        panic!("the CEG store")
    };
    assert!(b.news().records_lost, "something was lost");
    if more {
        // the words are in a file whose name is their hash, and nothing names it any more
        let files = b.news().bytes_without_record.expect("known");
        let [(sha, _)] = files[..] else {
            panic!("one file without a record: {files:?}")
        };
        let (below, came) = (b.for_tests(), [sha, row.0].concat());
        let there = below.fact("BLOBS_RECEIVED", &came).await.expect("read");
        assert!(there.is_some(), "this record was not lost");
        let lost = below.delete_fact("BLOBS_RECEIVED", &came).await;
        lost.expect("now it is");
    }
    let swept = node.set_local_device_keys(BTreeSet::new()).await;
    assert_eq!(swept.expect("the sweep").failed, 0);
    assert!(to_ask(node).await.is_empty());
    // Without that record nobody knows that the words were this row's, so the sweep does not delete them. They are withheld,
    // and the store names the file and what takes it away.
    let left = node.bytes_left().await.expect("read");
    assert_eq!(left.len(), usize::from(more));
    assert_eq!(scan.count(mark.as_bytes()).await.1, usize::from(more));
    for file in left {
        assert_eq!((file.notices.len(), file.why), (1, WhyLeft::NoRecord));
        let gone = node.delete_bytes_left(&file.sha256).await;
        assert!(gone.expect("the remedy"));
        assert_eq!(scan.count(mark.as_bytes()).await.1, 0);
    }
    0
}

/// The families of a row whose content is all in the row itself.
#[cfg(feature = "sqlite")]
#[derive(Clone, Copy, Debug, PartialEq)]
enum Whole {
    Age,
    Place,
    File,
}

/// A row of the author that says all in its statement, held on the node: its id, its statement and the author's withdrawal.
#[cfg(feature = "sqlite")]
async fn put_whole(sc: &Scene, what: Whole) -> (RowId, Vec<u8>, Vec<u8>) {
    let (row, st, w) = put_whole_unasked(sc, what).await;
    // else "nobody is given it" says nothing later
    let first = given(sc, &row, &st).await;
    for door in ["gate", "row", "statement"] {
        let to_the_author = format!("author by the {door}");
        assert!(first.contains(&to_the_author), "{what:?}: {first:?}");
    }
    (row, st, w)
}

#[cfg(feature = "sqlite")]
async fn put_whole_unasked(sc: &Scene, what: Whole) -> (RowId, Vec<u8>, Vec<u8>) {
    use ciris_persist::ask::produce as p;
    let node = &sc.n.engine;
    let draft = match what {
        Whole::File => {
            let (row, w) = put_file(sc, Size::InRow, "ALL-IN-THE-ROW", 201).await;
            let dir = node.federation_directory();
            let held = dir.edition2_voices(&row).await.expect("read").remove(0);
            return (row, held, w);
        }
        Whole::Age => p::age_self_declared(&sc.a.pen, "adult", 3_000, None),
        Whole::Place => {
            let place = p::LocationProofFacts {
                cell_id: "8428309ffffffff",
                cell_resolution: 4,
                asserted_at_ms: 3_000,
                valid_until_ms: None,
                placement: p::LocationPlacement::Commons,
            };
            p::location_proof(&sc.a.pen, &place)
        }
    };
    let st = sc.a.engine.sign_draft(&draft.expect("a draft")).await;
    let st = st.expect("signed");
    let put = node.put_edition2_statement(&st, None).await;
    put.expect("the row is held");
    let w = p::claim_withdraw(&sc.a.pen, &st, None, 4_000).expect("a draft");
    let w = sc.a.engine.sign_draft(&w).await.expect("signed");
    (RowId::of_statement(&st).expect("a row"), st, w)
}

/// Who is given the row, and by which door: the gate, the row by its name, the statement by its own.
#[cfg(feature = "sqlite")]
async fn given(sc: &Scene, row: &RowId, st: &[u8]) -> Vec<String> {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    let node = &sc.n.engine;
    let dir = node.federation_directory();
    let id = decode_statement(st).expect("decode").statement_id;
    let mut to = Vec::new();
    for (who, p) in [("author", &sc.a), ("device", &sc.d), ("stranger", &sc.o)] {
        let peer = &p.pen.iss;
        let gate = may_receive(dir.as_ref(), row, peer).await;
        let by_row = node.statement_for_peer(peer, row).await.expect("a door");
        let by_id = node.statement_for_peer_by_statement(peer, &id).await;
        for (door, open) in [
            ("gate", matches!(gate, Ok(MayReceive::Yes))),
            ("row", by_row.is_some()),
            ("statement", by_id.expect("a door").is_some()),
        ] {
            if open {
                to.push(format!("{who} by the {door}"));
            }
        }
    }
    to
}

/// CIRISPersist#1389. **What waits is a deletion, never the withholding.** A row that says all in its statement is withdrawn, its cut
/// has not run, and the store loses facts. On a device of its person the row stays until the person has answered, and from
/// the first moment nobody is given it. On any other node it is cut as ever.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_that_waits_for_a_word_is_given_to_nobody() {
    for what in [Whole::Age, Whole::Place, Whole::File] {
        for keys in [&[K::D][..], &[K::O], &[]] {
            for answer in [Answer::Keep, Answer::Delete] {
                waits_and_is_withheld(what, keys, answer).await;
            }
        }
    }
}

#[cfg(feature = "sqlite")]
async fn waits_and_is_withheld(what: Whole, keys: &'static [K], answer: Answer) {
    let at = format!("{what:?} {keys:?} {answer:?}");
    let (home, dsn, _scan) = disk("other.db");
    let mut sc = scene(200, &dsn).await;
    let (row, st, w) = put_whole(&sc, what).await;
    let put = sc.n.engine.put_edition2_statement(&w, None).await;
    put.expect("the withdrawal is held");
    let own = matches!(keys, [K::D]);
    let held = |sc: &Scene| {
        let dir = sc.n.engine.federation_directory();
        async move { dir.edition2_voices(&row).await.expect("read").len() }
    };
    sc.n = person(204, "sqlite::memory:").await;
    let ceg = home.path().join("other.db.ceg");
    let lost = ceg.exists();
    #[cfg(feature = "ceg-under-test")]
    ciris_persist::store::ceg::for_tests::say_facts_were_lost(&ceg).expect("said");
    for start in 0..2 {
        if start == 1 {
            sc.n = person(204, "sqlite::memory:").await;
        }
        sc.n = person(204, &dsn).await;
        // no keys are told yet, so a row of anybody waits, if it was not cut at the start before
        #[cfg(feature = "ceg-under-test")]
        assert_eq!(
            to_ask(&sc.n.engine).await,
            vec![row; usize::from(own || start == 0)],
            "{at}"
        );
        // the first read after the open, before the sweep
        if lost {
            let first = given(&sc, &row, &st).await;
            assert!(first.is_empty(), "start {start}, {at}: {first:?}");
        }
        let told = sc.n.engine.set_local_device_keys(keys_of(&sc, keys)).await;
        let failed = told.expect("the sweep").failed > 0;
        assert_eq!(failed, lost && own, "start {start}, {at}");
        assert_eq!(held(&sc).await, usize::from(own), "start {start}, {at}");
        if lost || !own {
            let swept = given(&sc, &row, &st).await;
            assert!(swept.is_empty(), "start {start}, {at}: {swept:?}");
        }
        #[cfg(feature = "ceg-under-test")]
        assert_eq!(
            to_ask(&sc.n.engine).await,
            vec![row; usize::from(own)],
            "{at}"
        );
    }
    if !own {
        return;
    }
    let said = sc.n.engine.own_copy_answer(&[row], answer).await;
    assert_eq!(said.expect("the answer").answered, 1);
    let swept = sc.n.engine.withdrawal_sweep().await.expect("sweep");
    assert_eq!(swept.failed, 0, "{at}");
    #[cfg(feature = "ceg-under-test")]
    assert!(to_ask(&sc.n.engine).await.is_empty(), "{at}");
    match answer {
        // from here on it is a kept copy as any other
        Answer::Keep => assert_eq!(held(&sc).await, 1, "{at}"),
        Answer::Delete => {
            assert_eq!(held(&sc).await, 0, "{at}");
            assert!(given(&sc, &row, &st).await.is_empty(), "{at}");
        }
    }
}

/// **The very open that finds the loss, before it has written anything of it**: asked through the engine's doors, a row whose word may
/// be lost is given to nobody and is not cut, and the host is told. The same after a kill at that point, and through the sweep
/// that the keys start.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_waits_already_in_the_open_that_finds_the_loss() {
    for what in [Whole::Age, Whole::Place, Whole::File] {
        let (home, dsn, _scan) = disk("other.db");
        let mut sc = scene(200, &dsn).await;
        let (row, st, w) = put_whole(&sc, what).await;
        let put = sc.n.engine.put_edition2_statement(&w, None).await;
        put.expect("the withdrawal is held");
        assert!(to_ask(&sc.n.engine).await.is_empty(), "nothing is lost");
        sc.n = person(204, "sqlite::memory:").await;
        let ceg = home.path().join("other.db.ceg");
        ciris_persist::store::ceg::for_tests::say_facts_were_lost(&ceg).expect("said");

        let killed = home.path().join("killed.db");
        let after_a_kill = format!("sqlite:///{}", killed.display());
        for (kill, dsn) in [(false, &dsn), (true, &after_a_kill)] {
            let at = format!("{what:?}, after a kill: {kill}");
            sc.n = person(204, dsn).await;
            let e = &sc.n.engine;
            let ciris_persist::BackendDispatch::Ceg(b) = e.backend() else {
                panic!("the CEG store")
            };
            let noted = async || {
                let note = b.for_tests().fact("PURGE_NOTICES", b"lost").await;
                note.expect("read").is_some()
            };
            assert!(!noted().await, "{at}: nothing of the loss is on the disk");
            let first = given(&sc, &row, &st).await;
            assert!(first.is_empty(), "{at}: {first:?}");
            assert_eq!(to_ask(e).await, [row], "{at}");
            let dir = e.federation_directory();
            let held = async || dir.edition2_voices(&row).await.expect("read").len();
            assert_eq!(held().await, 1, "{at}");
            let lost = e
                .everything_lost()
                .await
                .expect("read")
                .expect("the CEG store");
            assert!(lost.records_lost && e.store_news().expect("news").records_lost);
            assert!(!noted().await, "{at}: and still nothing is");
            if !kill {
                // the power goes here: the files as they are now, with the node still up
                let to = killed.with_file_name("killed.db.ceg");
                std::fs::create_dir(&to).expect("folder");
                for file in std::fs::read_dir(&ceg).expect("the store") {
                    let file = file.expect("entry").path();
                    std::fs::copy(&file, to.join(file.file_name().unwrap())).expect("copy");
                }
            }
            // the first sweep of this open asks for the word, and waits
            let told = e.set_local_device_keys(keys_of(&sc, &[K::D])).await;
            assert!(told.expect("the sweep").failed > 0, "{at}");
            assert_eq!(held().await, 1, "{at}: not cut");
            let swept = given(&sc, &row, &st).await;
            assert!(swept.is_empty(), "{at}: {swept:?}");
        }
    }
}

/// While a row waits, nobody is given it, and **its own person reads it on this device**: they are to say whether it stays.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_that_waits_is_read_on_its_own_device() {
    const MARK: &str = "KEEP-OR-DELETE";
    // private words, then a file in its row, a file of one blob, a file in chunks
    let sizes = [
        None,
        Some(Size::InRow),
        Some(Size::OneBlob),
        Some(Size::Chunks),
    ];
    for (nonce, size) in (150_u8..).zip(sizes) {
        let (home, dsn, _scan) = disk("other.db");
        let mut sc = scene(200, &dsn).await;
        let (row, w) = match size {
            None => put_row(&sc, MARK, nonce).await,
            Some(size) => put_file(&sc, size, MARK, nonce).await,
        };
        let read = |sc: &Scene| {
            let node = sc.n.engine.clone();
            async move {
                let opened = node.row_payload_opened(&row).await.expect("read");
                let file = match size {
                    Some(Size::OneBlob) => {
                        // the bytes as `put_file` makes them
                        let words = format!("{MARK} ").into_bytes().into_iter();
                        let bytes: Vec<u8> = words.cycle().take(200 * 1024).collect();
                        let sha = <sha2::Sha256 as sha2::Digest>::digest(&bytes).into();
                        node.file_bytes(&sha).await.expect("read")
                    }
                    Some(Size::Chunks) => node.file_chunk(&row, 0).await.ok().flatten(),
                    _ => None,
                };
                // each door by which the device reads a file in chunks; by the wrong key the last says that it did not open
                let mut doors = vec![format!("{opened:?}")];
                if matches!(size, Some(Size::Chunks)) {
                    doors.extend([
                        format!(
                            "{:?}",
                            node.file_manifest(&row).await.expect("read").unwrap()
                        ),
                        format!("{:?}", node.file_head(&row).await.expect("read").unwrap()),
                        format!(
                            "{:?}",
                            node.file_holdings(&row).await.expect("read").unwrap()
                        ),
                        format!("{:?}", node.file_plan(&row).await.expect("read").unwrap()),
                        format!(
                            "{:?}",
                            node.file_chunks(&row, 0, 9).await.expect("read").unwrap()
                        ),
                        format!("{:?}", node.read_file(&row, &[]).await),
                    ]);
                    assert_ne!(doors[6], "Ok(None)");
                }
                (doors, file)
            }
        };
        // to whom of the author, a device and a stranger the words go, or the row of a public file, which has no private words
        let sent = |sc: &Scene| {
            use ciris_persist::ask::disclosures::Fetched;
            let node = sc.n.engine.clone();
            let peers = [&sc.a, &sc.d, &sc.o].map(|p| p.pen.iss.clone());
            async move {
                let mut sent = Vec::new();
                for (n, peer) in peers.iter().enumerate() {
                    let words = node.fetch_disclosures(peer, &row).await.expect("asked");
                    let words =
                        matches!(words, Fetched::Disclosed(set) if !set.disclosures.is_empty());
                    let file = node.statement_for_peer(peer, &row).await.expect("asked");
                    if words || size.is_some() && file.is_some() {
                        sent.push(n);
                    }
                }
                sent
            }
        };
        assert!(sent(&sc).await.contains(&0), "{size:?}: a control");
        let put = sc.n.engine.put_edition2_statement(&w, None).await;
        put.expect("the withdrawal is held");
        // what the device reads of a withdrawn row whose cut waits, with nothing lost
        let before = read(&sc).await;
        assert!(size.is_some() || before.0[0].contains(MARK));
        let has_a_file = matches!(size, Some(Size::OneBlob | Size::Chunks));
        assert_eq!(before.1.is_some(), has_a_file, "{size:?}");
        sc.n = person(204, "sqlite::memory:").await;
        let ceg = home.path().join("other.db.ceg");
        ciris_persist::store::ceg::for_tests::say_facts_were_lost(&ceg).expect("said");
        sc.n = person(204, &dsn).await;
        let told = sc.n.engine.set_local_device_keys(keys_of(&sc, &[K::D]));
        told.await.expect("the sweep");
        assert_eq!(to_ask(&sc.n.engine).await, [row]);
        assert_eq!(sent(&sc).await, [0; 0], "{size:?}");
        let after = read(&sc).await;
        for (door, (now, then)) in after.0.iter().zip(&before.0).enumerate() {
            assert!(now == then, "{size:?}, door {door}: {now:.200}");
        }
        assert!(after.1 == before.1, "{size:?}: the bytes");
    }
}

/// The doors by which the device reads its own file are not a way out: while a withdrawn file waits for its person's word, the
/// device has its bytes and each door that a host asks before it gives them to a peer refuses. Before the withdrawal the same
/// peer was given them.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_that_waits_is_offered_to_nobody() {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    use ciris_persist::ask::blobs::{may_offer_blob, may_serve, MayServe};
    use ciris_persist::federation::custody_ack::CustodyState;
    use ciris_persist::present::k5::copy::{LinkFacts, Want};
    use ciris_persist::present::k5::planes::LinkShaping;
    use sha2::Digest as _;
    for (nonce, size) in [(170, Size::OneBlob), (171, Size::Chunks)] {
        let (home, dsn, _scan) = disk("other.db");
        let mut sc = scene(200, &dsn).await;
        let (row, w) = put_file(&sc, size, "NOT-FOR-A-PEER", nonce).await;
        let sid = stream_id(&sc.a.pen.iss, &[nonce; 32]);
        // each blob of the file, as the device reads them
        let blobs = |node: ciris_persist::Engine| async move {
            let mut blobs = Vec::new();
            match size {
                Size::Chunks => {
                    let list = node.file_manifest(&row).await.expect("read");
                    blobs.push(list.expect("the device has the list").sha256);
                    for n in 0..6 {
                        let chunk = node.file_chunk(&row, n).await.expect("read");
                        let chunk = chunk.expect("the device has the chunk");
                        blobs.push(sha2::Sha256::digest(chunk).into());
                    }
                }
                _ => {
                    let bytes = b"NOT-FOR-A-PEER ".iter().copied().cycle();
                    let bytes: Vec<u8> = bytes.take(200 * 1024).collect();
                    let sha = sha2::Sha256::digest(&bytes).into();
                    let read = node.file_bytes(&sha).await.expect("read");
                    assert!(read.is_some_and(|b| b == bytes), "the device has it");
                    blobs.push(sha);
                }
            }
            blobs
        };
        let all = blobs(sc.n.engine.clone()).await;
        let whole = match size {
            Size::Chunks => plan_size(&sc.n.engine, &row).await,
            _ => 200 * 1024,
        };
        // the node says that it has them, as the offer asks for
        let its_key = sc.n.engine.put_edition2_statement(&sc.n.record, None).await;
        its_key.expect("the node's key is held");
        for blob in &all {
            let (here, voice) = (CustodyState::Here, RoomVoice::Public);
            let node = &sc.n;
            let said = match size {
                Size::Chunks => {
                    let r = node
                        .engine
                        .own_file_blob_receipt(&node.pen, &row, blob, here, voice, 2_600);
                    r.await.expect("a receipt")
                }
                _ => {
                    let held = node.engine.federation_directory();
                    let file = held.edition2_voices(&row).await.expect("read").remove(0);
                    let receipt = ciris_persist::ask::produce::Receipt {
                        file_statement: &file,
                        state: here,
                        voice,
                        asserted_at_ms: 2_600,
                    };
                    ciris_persist::ask::produce::custody_ack(&node.pen, &receipt)
                        .expect("a receipt")
                }
            };
            let said = node.engine.sign_draft(&said).await.expect("signed");
            let put = node.engine.put_edition2_statement(&said, None).await;
            put.expect("the receipt is held");
        }
        // what the doors say of each blob, to the author's first key and to another person
        let asked = |sc: &Scene, all: Vec<[u8; 32]>| {
            let (node, me, sid) = (sc.n.engine.clone(), sc.n.pen.iss.clone(), sid.clone());
            let peers = [&sc.a, &sc.o].map(|p| p.pen.iss.clone());
            async move {
                let dir = node.federation_directory();
                let held = dir.edition2_voices(&row).await.expect("read").remove(0);
                let id = decode_statement(&held).expect("decode").statement_id;
                let mut gives = Vec::new();
                for (n, peer) in peers.iter().enumerate() {
                    if matches!(
                        may_receive(dir.as_ref(), &row, peer).await,
                        Ok(MayReceive::Yes)
                    ) {
                        gives.push(format!("the gate, to {n}"));
                    }
                    let whole_row = node.statement_for_peer(peer, &row).await.expect("asked");
                    let by_id = node.statement_for_peer_by_statement(peer, &id).await;
                    if whole_row.is_some() || matches!(by_id, Ok(Some(_))) {
                        gives.push(format!("the row, to {n}"));
                    }
                    let link = LinkFacts {
                        attributed: Some(peer.clone()),
                        key_matches_row: true,
                        announced: false,
                        shaping: LinkShaping::None,
                        wants: Want::Bytes,
                        whole_size: whole,
                    };
                    for blob in &all {
                        let said = match size {
                            Size::Chunks => node
                                .may_offer_file_blob(&me, peer, &sid, blob, &link, true)
                                .await
                                .expect("asked")
                                .word(),
                            _ => may_offer_blob(dir.as_ref(), &me, peer, blob, &link, true)
                                .await
                                .expect("asked")
                                .word(),
                        };
                        if said == "go" {
                            gives.push(format!("the offer, to {n}"));
                        }
                        let served = may_serve(dir.as_ref(), peer, &row, blob).await;
                        if matches!(served, Ok(MayServe::Yes)) {
                            gives.push(format!("the serving, to {n}"));
                        }
                    }
                }
                gives
            }
        };
        let before = asked(&sc, all.clone()).await;
        // each blob is offered. The rule does not serve a file in chunks by `may_serve`, before or after
        let (blobs_of_it, served) = match size {
            Size::Chunks => (7, 0),
            _ => (1, 1),
        };
        for (door, times) in [
            ("the gate, to 0", 1),
            ("the row, to 0", 1),
            ("the offer, to 0", blobs_of_it),
            ("the serving, to 0", served),
        ] {
            let open = before.iter().filter(|g| *g == door).count();
            assert_eq!(open, times, "{size:?}, {door}: {before:?}");
        }
        let put = sc.n.engine.put_edition2_statement(&w, None).await;
        put.expect("the withdrawal is held");
        sc.n = person(204, "sqlite::memory:").await;
        let ceg = home.path().join("other.db.ceg");
        ciris_persist::store::ceg::for_tests::say_facts_were_lost(&ceg).expect("said");
        sc.n = person(204, &dsn).await;
        let told = sc.n.engine.set_local_device_keys(keys_of(&sc, &[K::D]));
        told.await.expect("the sweep");
        assert_eq!(to_ask(&sc.n.engine).await, [row]);
        assert_eq!(blobs(sc.n.engine.clone()).await, all, "the device has all");
        let gives = asked(&sc, all).await;
        assert!(gives.is_empty(), "{size:?}: {gives:?}");
    }
}

/// How large the file is as it is stored.
#[cfg(feature = "ceg-under-test")]
async fn plan_size(node: &ciris_persist::Engine, row: &RowId) -> u64 {
    let list = node.file_manifest(row).await.expect("read").expect("held");
    list.manifest.total_size
}

/// After a loss a withdrawal by somebody else takes no row from anybody.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_strangers_withdrawal_withholds_nothing_after_a_loss() {
    const MARK: &str = "NOT-THE-STRANGERS";
    let (home, dsn, _scan) = disk("other.db");
    let mut sc = scene(200, &dsn).await;
    let (row, _) = put_row(&sc, MARK, 201).await;
    // No producer makes it and the door refuses it, so it is put below the door.
    let text = |s: &str| Value::Text(s.to_owned());
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[7; 32], &[8; 32]);
    let payload = Value::Map(vec![
        (text("asserted_at"), Value::Uint(3_000)),
        (text("author"), text(&sc.o.pen.iss)),
        (
            text("refs"),
            Value::Map(vec![(text("target"), row_ref(&row.0))]),
        ),
    ]);
    let (who, family) = (&sc.o.pen.iss, "chat:message:.version");
    let w = sign_row_statement(&key, who, who, "withdraws", family, &payload, vec![]);
    let w = decode_statement(&w.expect("signed")).expect("decode");
    let dir = sc.n.engine.federation_directory();
    assert!(dir.put_edition2_statement(&w).await.expect("put"));
    drop(dir);
    let before = who_gets(&sc, &row, MARK).await;
    assert_eq!(before, ["the author", "a device"]);
    sc.n = person(204, "sqlite::memory:").await;
    let ceg = home.path().join("other.db.ceg");
    ciris_persist::store::ceg::for_tests::say_facts_were_lost(&ceg).expect("said");
    sc.n = person(204, &dsn).await;
    let news = sc.n.engine.store_news().expect("the CEG store");
    assert!(news.records_lost, "else there is no loss to be after");
    assert_eq!(who_gets(&sc, &row, MARK).await, before);
    let told = sc.n.engine.set_local_device_keys(keys_of(&sc, &[K::D]));
    told.await.expect("the sweep");
    assert_eq!(who_gets(&sc, &row, MARK).await, before);
    assert!(to_ask(&sc.n.engine).await.is_empty());
}

/// All that a word says is in its key. One that cannot be read is known all the same, and nothing waits.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_word_that_cannot_be_read_still_counts() {
    for answer in [Answer::Keep, Answer::Delete] {
        let (home, dsn, _scan) = disk("other.db");
        let sc = scene(200, &dsn).await;
        let (row, _, w) = put_whole(&sc, Whole::Place).await;
        let node = &sc.n.engine;
        let put = node.put_edition2_statement(&w, None).await;
        put.expect("the withdrawal is held");
        let dir = node.federation_directory();
        let at = chrono::Utc::now();
        let noted = ciris_persist::ask::own_copy::record(dir.as_ref(), &row, answer, "node", at);
        noted.await.expect("noted");
        // Some bytes of the header go bad, and not its key.
        let mut hurt = 0;
        for entry in std::fs::read_dir(home.path().join("other.db.ceg")).expect("the store") {
            let path = entry.expect("entry").path();
            if !path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("own-0")
            {
                continue;
            }
            let mut bytes = std::fs::read(&path).expect("read");
            let text = b"own_copy_decision";
            if let Some(at) = bytes.windows(text.len()).position(|w| w == text) {
                bytes[at] ^= 1;
                std::fs::write(&path, bytes).expect("write");
                hurt += 1;
            }
        }
        assert_eq!(hurt, 1);
        let swept = node.set_local_device_keys(BTreeSet::new()).await;
        assert_eq!(swept.expect("the sweep").failed, 0, "{answer:?}");
        let damaged = node.store_news().expect("the CEG store").damaged;
        assert_eq!(damaged[0].kind, "PURGE_NOTICES", "it was met");
        let held = dir.edition2_voices(&row).await.expect("read").len();
        assert_eq!(held, usize::from(matches!(answer, Answer::Keep)));
    }
}

/// One byte of each value that holds this text goes bad. How many did?
#[cfg(feature = "ceg-under-test")]
fn spoil(folder: &std::path::Path, text: &[u8]) -> usize {
    let mut hurt = 0;
    for entry in std::fs::read_dir(folder).expect("the store") {
        let path = entry.expect("entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.starts_with("own-0") {
            continue;
        }
        let mut bytes = std::fs::read(&path).expect("read");
        let places = bytes.windows(text.len()).enumerate();
        let places: Vec<usize> = places
            .filter(|(_, w)| *w == text)
            .map(|(at, _)| at)
            .collect();
        for at in &places {
            bytes[*at] ^= 1;
        }
        std::fs::write(&path, bytes).expect("write");
        hurt += places.len();
    }
    hurt
}

/// The header of a withdrawal's cut goes bad, and records are lost as well. All that it says is in its key and in the withdrawal, so
/// it stops nobody: a row that went whole is given to nobody, as before the damage. Of a row whose words alone went, the
/// statement stays and waits for a word if this device is its person's; "delete" ends that, and makes the header anew.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_whose_header_cannot_be_read_comes_to_an_end() {
    use ciris_persist::ask::audience::{may_receive, MayReceive};
    for whole in [true, false] {
        let (home, dsn, _scan) = disk("other.db");
        let mut sc = scene(200, &dsn).await;
        let (row, w) = match whole {
            true => {
                let (row, _, w) = put_whole(&sc, Whole::Place).await;
                (row, w)
            }
            false => put_row(&sc, "CUT-ONCE", 150).await,
        };
        let put = sc.n.engine.put_edition2_statement(&w, None).await;
        put.expect("the withdrawal is held");
        // the device is not told as the author's, so the cut goes on
        let stranger = keys_of(&sc, &[K::O]);
        let swept = sc.n.engine.set_local_device_keys(stranger).await;
        assert_eq!(swept.expect("the sweep").failed, 0);
        sc.n = person(204, "sqlite::memory:").await;
        let ceg = home.path().join("other.db.ceg");
        assert_eq!(spoil(&ceg, b"withdrawal_descent"), 1, "the cut's header");
        ciris_persist::store::ceg::for_tests::say_facts_were_lost(&ceg).expect("said");
        sc.n = person(204, &dsn).await;
        let own = keys_of(&sc, &[K::D]);
        let told = sc.n.engine.set_local_device_keys(own).await;
        told.expect("the sweep");
        let waits = vec![row; usize::from(!whole)];
        assert_eq!(to_ask(&sc.n.engine).await, waits);

        for word in [false, true] {
            if word {
                let said = sc.n.engine.own_copy_answer(&[row], Answer::Delete).await;
                assert_eq!(said.expect("the answer").answered, 1);
                assert!(to_ask(&sc.n.engine).await.is_empty());
            }
            let dir = sc.n.engine.federation_directory();
            for peer in [&sc.a, &sc.d, &sc.o].map(|p| &p.pen.iss) {
                let said = may_receive(dir.as_ref(), &row, peer).await;
                assert!(said.is_ok(), "{whole} {word}: {said:?}");
                if whole {
                    assert!(matches!(said, Ok(MayReceive::No)), "{word}: {said:?}");
                }
            }
        }
        // what went whole is not cut again, so there the header stays damaged, and nothing need be done
        let look = sc.n.engine.purges_to_look_at().await.expect("the list");
        let look: Vec<_> = look.iter().map(|p| (p.trouble, p.remedy)).collect();
        use ciris_persist::store::ceg::{PurgeRemedy, PurgeTrouble};
        let still = (PurgeTrouble::HeaderDamaged, PurgeRemedy::TheWithdrawalHolds);
        assert_eq!(look, vec![still; usize::from(whole)]);
    }
}

/// Most of the log of facts is spoilt, up to the last fact with this row in its key, and the index is gone.
#[cfg(feature = "ceg-under-test")]
fn lose_facts(folder: &std::path::Path, but: &RowId) {
    let file = folder.join("own-00000001");
    let mut bytes = std::fs::read(&file).expect("the facts");
    let used = bytes.iter().rposition(|b| *b != 0).expect("some");
    let last = bytes.windows(32).rposition(|w| w == but.0);
    // the head of its record goes before the key
    let end = last.map_or(used * 98 / 100, |at| at - 100);
    bytes[used / 50..end].fill(0);
    std::fs::write(&file, bytes).expect("write");
    std::fs::remove_file(folder.join("index")).expect("the index");
}
