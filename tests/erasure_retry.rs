//! A deletion that fails when a withdrawal is admitted is asked again at
//! once: the words are gone without waiting for the daily sweep. SQLite and
//! PostgreSQL.

#![cfg(all(feature = "test-anchor", any(feature = "sqlite", feature = "postgres")))]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use erase_scene::*;

async fn body(dsn_x: &str, scan: Scan) {
    let m = "sqlite::memory:";
    let a = person(0xF1, m).await;
    let x = person(0xF2, dsn_x).await;
    x.engine
        .set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    x.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("the author's record is held");
    let mark = "RETRY-MARK";
    let (fa, chat, head, _) = chat_in_room(&a, &a, mark, 13).await;
    let w = withdraw_chat(&a, &chat, &head).await;
    for st in [&fa, &chat] {
        x.engine
            .put_edition2_statement(st, None)
            .await
            .expect("the room and the row are held");
    }
    assert!(
        scan.count(mark.as_bytes()).await.1 > 0,
        "the words are here"
    );
    // The first deletion fails.
    ciris_persist::ask::disclosures::fail_next_cuts(1);
    x.engine
        .put_edition2_statement(&w, None)
        .await
        .expect("the withdrawal is held");
    assert_eq!(
        scan.count(mark.as_bytes()).await.1,
        0,
        "the first deletion failed and was asked again at once: gone without a sweep"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_first_deletion_is_asked_again_on_sqlite() {
    let home = tempfile::tempdir().expect("home");
    body(
        &format!("sqlite:///{}", home.path().join("other.db").display()),
        Scan::Disk(home.path().to_path_buf()),
    )
    .await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_first_deletion_is_asked_again_on_postgres() {
    let Some((admin, names, d)) = pg_dbs(1).await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let out = tokio::task::LocalSet::new()
        .run_until({
            let d = d.clone();
            async move {
                tokio::task::spawn_local(async move {
                    body(&d[0], Scan::Tables(d[0].clone(), d[0].clone())).await
                })
                .await
            }
        })
        .await;
    drop_dbs(&admin, names).await;
    out.expect("the postgres leg ran");
}
