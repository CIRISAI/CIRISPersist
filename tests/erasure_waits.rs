//! A withdrawal cuts nothing while the identity record of the key that
//! signed the row is not held; once the record arrives, the sweep cuts.
//! SQLite and PostgreSQL.

#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use erase_scene::*;

/// `d` writes a row in a room and withdraws it; `x` is a stranger's node
/// that holds the room, the row and the withdrawal, and not `d`'s record yet.
async fn body(dsn_a: &str, dsn_d: &str, dsn_x: &str, scan: Scan) {
    let a = person(0xE1, dsn_a).await;
    let d = person(0xE2, dsn_d).await; // a device of `a`
    let x = person(0xE3, dsn_x).await;
    x.engine
        .set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    // The node holds the device's record as the person issued it, and not
    // the device's own record: it cannot yet say what kind of key signed.
    add_device_at(&x.engine, &a, &d, 600, true, None).await;
    let mark = "WAITING-WITHDRAWAL-MARK";
    let (fa, chat, head, _) = chat_in_room(&d, &d, mark, 7).await;
    let w = withdraw_chat(&d, &chat, &head).await;
    x.engine
        .put_edition2_statement(&fa, None)
        .await
        .expect("step 1: the founding is held");
    x.engine
        .put_edition2_statement(&chat, None)
        .await
        .expect("step 2: the row is held");
    let (_, before) = scan.count(mark.as_bytes()).await;
    assert!(
        before > 0,
        "step 4: the stranger's node holds the text: {before}"
    );
    x.engine
        .put_edition2_statement(&w, None)
        .await
        .expect("step 5: the withdrawal is held");
    x.engine
        .withdrawal_sweep()
        .await
        .expect("step 6: the sweep runs");
    let (_, waiting) = scan.count(mark.as_bytes()).await;
    assert!(
        waiting > 0,
        "step 6b: the signing key's own record is not held, so nothing is cut: {waiting}"
    );
    x.engine
        .put_edition2_statement(&d.record, None)
        .await
        .expect("step 6c: the signing key's own record is held");
    x.engine
        .withdrawal_sweep()
        .await
        .expect("step 6d: the sweep runs again");
    let (_, after) = scan.count(mark.as_bytes()).await;
    assert_eq!(
        after, 0,
        "step 7: the author's record is read, the stranger's node cuts its copy"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawal_waits_for_the_person_then_cuts() {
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
async fn a_withdrawal_waits_for_the_person_then_cuts_on_postgres() {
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

/// Two withdrawals, the first stuck on a record that is not held, the
/// second complete: the sweep carries out the second and says what it left.
async fn two_body(dsn_a: &str, dsn_d: &str, dsn_x: &str, scan: Scan) {
    let a = person(0xE4, dsn_a).await;
    let d = person(0xE5, dsn_d).await; // a device of `a`; its own record never arrives here
    let x = person(0xE6, dsn_x).await;
    x.engine
        .set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    add_device_at(&x.engine, &a, &d, 600, true, None).await;
    let e = person(0xE7, "sqlite::memory:").await; // a second author, complete
    let (fa, chat_d, head_d, _) = chat_in_room(&d, &d, "STUCK-ONE-MARK", 31).await;
    let (fe, chat_e, head_e, _) = chat_in_room(&e, &e, "GOES-THROUGH-MARK", 32).await;
    let (w_d, w_e) = (
        withdraw_chat(&d, &chat_d, &head_d).await,
        withdraw_chat(&e, &chat_e, &head_e).await,
    );
    x.engine
        .put_edition2_statement(&e.record, None)
        .await
        .expect("step 1: the second author's record is held");
    for (st, step) in [
        (&fa, "step 2: the first room"),
        (&chat_d, "step 3: the first row"),
        (&w_d, "step 4: the first withdrawal"),
        (&fe, "step 5: the second room"),
        (&chat_e, "step 6: the second row"),
        (&w_e, "step 7: the second withdrawal"),
    ] {
        x.engine
            .put_edition2_statement(st, None)
            .await
            .unwrap_or_else(|er| panic!("{step} is held: {er:?}"));
    }
    let swept = x
        .engine
        .withdrawal_sweep()
        .await
        .expect("step 8: the sweep runs");
    let (_, stuck) = scan.count(b"STUCK-ONE-MARK").await;
    let (_, through) = scan.count(b"GOES-THROUGH-MARK").await;
    assert!(
        stuck > 0,
        "step 9: the withdrawal that waits cuts nothing: {stuck} ({swept:?})"
    );
    assert_eq!(
        through, 0,
        "step 10: one stuck withdrawal does not stop the next ({swept:?})"
    );
    assert!(
        swept.read >= 2 && swept.settled >= 1 && swept.waiting >= 1,
        "step 11: the sweep says what it carried out and what waits: {swept:?}"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_stuck_withdrawal_does_not_stop_the_next() {
    let home = tempfile::tempdir().expect("home");
    let f = |n: &str| format!("sqlite:///{}", home.path().join(n).display());
    two_body(
        &f("a.db"),
        &f("device.db"),
        &f("other.db"),
        Scan::Disk(home.path().to_path_buf()),
    )
    .await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_stuck_withdrawal_does_not_stop_the_next_on_postgres() {
    let Some((admin, names, d)) = pg_dbs(3).await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let out = tokio::task::LocalSet::new()
        .run_until({
            let d = d.clone();
            async move {
                tokio::task::spawn_local(async move {
                    two_body(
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
