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
    let _a = person(0xE1, dsn_a).await;
    let d = person(0xE2, dsn_d).await;
    let x = person(0xE3, dsn_x).await;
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
        "step 6b: the author's record is not held, so nothing is cut: {waiting}"
    );
    x.engine
        .put_edition2_statement(&d.record, None)
        .await
        .expect("step 6c: the author's record is held");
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
