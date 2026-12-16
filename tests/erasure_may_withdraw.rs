//! Who a withdrawal can make count: a stranger's withdrawal, read in full,
//! is nobody's and holds nothing (also from a key whose named person is not
//! held, which reads as a stranger); one admitted withdrawal cuts the copy.
//! SQLite and PostgreSQL.

#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::ask::rows::{self, Loaded};
use ciris_persist::ask::withdrawals::{withdrawn_held, Withdrawn};
use ciris_persist::federation::edition2::names::RowId;
use erase_scene::*;

fn kind(w: &Withdrawn) -> &'static str {
    match w {
        Ok(None) => "not withdrawn",
        Ok(Some(_)) => "withdrawn",
        Err(_) => "waiting",
    }
}

async fn body(dsn_a: &str, dsn_d: &str, dsn_x: &str, scan: Scan) {
    let a = person(0xE5, dsn_a).await;
    let d = person(0xE6, dsn_d).await; // the author
    let s = person(0xE7, "sqlite::memory:").await; // a stranger, readable
    let u = person(0xE8, "sqlite::memory:").await; // a device whose person is not readable
    let x = person(0xE9, dsn_x).await;
    x.engine
        .set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    for r in [&d.record, &s.record] {
        x.engine
            .put_edition2_statement(r, None)
            .await
            .expect("step 1: the records are held");
    }
    add_device_at(&x.engine, &a, &u, 600, true, Some([0x77; 32])).await;
    let mark = "MAY-WITHDRAW-MARK";
    let (fa, chat, head, _) = chat_in_room(&d, &d, mark, 11).await;
    for (st, step) in [(&fa, "step 2: the founding"), (&chat, "step 3: the row")] {
        x.engine
            .put_edition2_statement(st, None)
            .await
            .unwrap_or_else(|e| panic!("{step} is held: {e:?}"));
    }
    let target = RowId::of_statement(&chat).unwrap();
    let dir = x.engine.federation_directory();
    let read = || async {
        let Loaded::Row(t) = rows::load_row(dir.as_ref(), &target).await.expect("load") else {
            panic!("the row is presented");
        };
        withdrawn_held(dir.as_ref(), &t).await.expect("read")
    };
    assert_eq!(
        kind(&read().await),
        "not withdrawn",
        "step 4: no withdrawal"
    );

    let by_s = withdraw_by_hand(&s, &d, &chat, &head).await;
    x.engine
        .put_edition2_statement(&by_s, None)
        .await
        .expect("step 5: a stranger's withdrawal is held");
    assert_eq!(
        kind(&read().await),
        "not withdrawn",
        "step 6: a stranger's withdrawal is read in full and holds nothing"
    );
    let by_u = withdraw_by_hand(&u, &d, &chat, &head).await;
    x.engine
        .put_edition2_statement(&by_u, None)
        .await
        .expect("step 7: the unreadable device's withdrawal is held");
    // A person named by a record that is not held reads as the key's own
    // person today, so it is a stranger like the first one.
    assert_eq!(
        kind(&read().await),
        "not withdrawn",
        "step 8: a key whose named person is not held reads as a stranger"
    );
    let (_, kept) = scan.count(mark.as_bytes()).await;
    assert!(
        kept > 0,
        "step 9: the strangers' withdrawals cut nothing: {kept}"
    );
    let by_d = withdraw_chat(&d, &chat, &head).await;
    x.engine
        .put_edition2_statement(&by_d, None)
        .await
        .expect("step 10: the author's withdrawal is held");
    assert_eq!(
        kind(&read().await),
        "withdrawn",
        "step 11: one admitted withdrawal is enough, whatever else waits"
    );
    let (_, after) = scan.count(mark.as_bytes()).await;
    if after != 0 {
        let places = scan.places(mark.as_bytes()).await;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let (_, later) = scan.count(mark.as_bytes()).await;
        let report = cut_report(&x.engine, &RowId::of_statement(&chat).unwrap()).await;
        eprintln!(
            "step 12: still held in {places}; two seconds later: {later}; the cuts asked now: {report}"
        );
    }
    assert_eq!(after, 0, "step 12: the copy is cut, with no sweep");
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_holds_nothing_an_unreadable_key_waits_one_admitted_is_enough() {
    let home = tempfile::tempdir().expect("home");
    let f = |n: &str| format!("sqlite:///{}", home.path().join(n).display());
    body(
        &f("a.db"),
        &f("device.db"),
        &f("other.db"),
        Scan::Disk(home.path().to_path_buf()),
    )
    .await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_holds_nothing_an_unreadable_key_waits_one_admitted_is_enough_on_postgres() {
    let Some((admin, names, d)) = pg_dbs(3).await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let out = tokio::task::LocalSet::new()
        .run_until({
            let d = d.clone();
            async move {
                tokio::task::spawn_local(async move {
                    body(
                        &d[0],
                        &d[1],
                        &d[2],
                        Scan::Tables(d[1].clone(), d[2].clone()),
                    )
                    .await
                })
                .await
            }
        })
        .await;
    drop_dbs(&admin, names).await;
    out.expect("the postgres leg ran");
}

/// The same case twenty times with a new scene each, to see how often a
/// deletion that is slower than the admission shows.
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_admission_deletes_at_once_twenty_times_on_postgres() {
    for _ in 0..20 {
        let Some((admin, names, d)) = pg_dbs(3).await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let out = tokio::task::LocalSet::new()
            .run_until({
                let d = d.clone();
                async move {
                    tokio::task::spawn_local(async move {
                        body(
                            &d[0],
                            &d[1],
                            &d[2],
                            Scan::Tables(d[1].clone(), d[2].clone()),
                        )
                        .await
                    })
                    .await
                }
            })
            .await;
        drop_dbs(&admin, names).await;
        out.expect("the postgres leg ran");
    }
}
