//! A withdrawal cuts nothing while the person who signed it cannot be read,
//! or while the node's own person cannot be read; once the row that names
//! the person arrives, it cuts. SQLite and PostgreSQL.

#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::federation::edition2::names::RowId;
use erase_scene::*;

/// `a` is a person, `d` a device the occurrence binds under `a` by naming
/// `a`'s record; `x` is a stranger's node that holds `d` and the occurrence
/// but not yet `a`'s record. `d` writes a row and withdraws it.
async fn body(dsn_a: &str, dsn_d: &str, dsn_x: &str, scan: Scan) {
    let a = person(0xE1, dsn_a).await;
    let d = person(0xE2, dsn_d).await;
    let x = person(0xE3, dsn_x).await;
    let a_record = RowId::of_statement(&a.record).unwrap().0;
    add_device_at(&x.engine, &a, &d, 600, true, Some(a_record)).await;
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
        "step 3: the stranger's node holds the text: {before}"
    );
    x.engine
        .put_edition2_statement(&w, None)
        .await
        .expect("step 4: the withdrawal is held");
    let (_, waiting) = scan.count(mark.as_bytes()).await;
    assert!(
        waiting > 0,
        "step 5: the person who withdrew cannot be read yet, so nothing is cut: {waiting}"
    );
    x.engine
        .withdrawal_sweep()
        .await
        .expect("step 6: the sweep runs");
    let (_, still) = scan.count(mark.as_bytes()).await;
    assert!(
        still > 0,
        "step 7: the sweep waits for the same row: {still}"
    );
    x.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("step 8: the person's record arrives");
    x.engine
        .withdrawal_sweep()
        .await
        .expect("step 9: the sweep runs again");
    let (_, after) = scan.count(mark.as_bytes()).await;
    assert_eq!(
        after, 0,
        "step 10: the person is read now, the stranger's node cuts its copy"
    );
}

/// The node's own key is a device under `a`, and the occurrence names `a`'s
/// record, which the node does not hold yet: the node cannot say whether it
/// is a device of the author, so a withdrawal by the author's other person
/// cuts nothing until it can.
async fn node_body(dsn_a: &str, dsn_d: &str, dsn_x: &str, scan: Scan) {
    let a = person(0xEA, dsn_a).await;
    let d = person(0xEB, dsn_d).await; // the author, a person of its own
    let x = person(0xEC, dsn_x).await; // the node
    let a_record = RowId::of_statement(&a.record).unwrap().0;
    add_device_at(&x.engine, &a, &x, 600, true, Some(a_record)).await;
    x.engine
        .put_edition2_statement(&d.record, None)
        .await
        .expect("step 1: the author's record is held");
    let mark = "NODE-UNREADABLE-MARK";
    let (fa, chat, head, _) = chat_in_room(&d, &d, mark, 8).await;
    let w = withdraw_chat(&d, &chat, &head).await;
    x.engine
        .put_edition2_statement(&fa, None)
        .await
        .expect("step 2: the founding is held");
    x.engine
        .put_edition2_statement(&chat, None)
        .await
        .expect("step 3: the row is held");
    x.engine
        .put_edition2_statement(&w, None)
        .await
        .expect("step 4: the withdrawal is held");
    let (_, waiting) = scan.count(mark.as_bytes()).await;
    assert!(
        waiting > 0,
        "step 5: the node's own person cannot be read, so nothing is cut: {waiting}"
    );
    x.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("step 6: the node's person arrives");
    x.engine
        .withdrawal_sweep()
        .await
        .expect("step 7: the sweep runs");
    let (_, after) = scan.count(mark.as_bytes()).await;
    assert_eq!(
        after, 0,
        "step 8: the node's person is read, a stranger's author is cut"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_whose_own_person_is_unread_cuts_nothing_then_cuts() {
    let home = tempfile::tempdir().expect("home");
    let f = |n: &str| format!("sqlite:///{}", home.path().join(n).display());
    node_body(
        &f("a.db"),
        &f("device.db"),
        &f("other.db"),
        Scan::Disk(home.path().to_path_buf()),
    )
    .await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_whose_own_person_is_unread_cuts_nothing_then_cuts_on_postgres() {
    let Some((admin, names, d)) = pg_dbs(3).await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let out = tokio::task::LocalSet::new()
        .run_until({
            let d = d.clone();
            async move {
                tokio::task::spawn_local(async move {
                    node_body(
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
