//! The author's own copy: a row withdrawn by its author stays on a device
//! that holds a key of the author's device list, and is deleted on every
//! other node, a home server the author owns included. The engine always
//! runs under a NODE key that is no key of the author's. SQLite and
//! PostgreSQL; the text is looked for on disk (SQLite) or in the tables
//! (PostgreSQL).

#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::ask::own_copy::Answer;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::{GoneBecause, OwnCopyReading};
use erase_scene::*;
use std::collections::BTreeSet;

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
            .own_copy_answer(Some(&[row]), Answer::Delete)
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
