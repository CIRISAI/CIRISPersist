//! A withdrawal signed by an author's second device cuts nothing while that
//! device is not on the author's list; once the add arrives, the next sweep
//! cuts, without the withdrawal being delivered again. The same when the
//! words arrive only after the withdrawal and the add. A sweep goes on past a
//! withdrawal it cannot carry out. SQLite and PostgreSQL.

#![cfg(any(feature = "sqlite", feature = "postgres"))]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::federation::edition2::names::RowId;
use erase_scene::*;

/// `x` is a stranger's node. `a1` writes a row and its second device `d1`
/// withdraws it; `a2` writes a row and withdraws it itself.
async fn body(dsn_x: &str, scan: Scan) {
    let m = "sqlite::memory:";
    let a1 = person(0xE1, m).await;
    let d1 = person(0xE2, m).await; // a second device of `a1`
    let a2 = person(0xE3, m).await;
    let x = person(0xE4, dsn_x).await;
    x.engine
        .set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    let held = |mark: &'static str| {
        let scan = &scan;
        async move { scan.count(mark.as_bytes()).await.1 }
    };
    // 1. The authors' records, their rooms and their rows are held.
    for r in [&a1.record, &a2.record] {
        x.engine
            .put_edition2_statement(r, None)
            .await
            .expect("step 1: an author's record is held");
    }
    let (fa1, chat1, head1, _) = chat_in_room(&a1, &a1, "WAIT-MARK-FIRST", 7).await;
    let (fa2, chat2, head2, _) = chat_in_room(&a2, &a2, "WAIT-MARK-SECOND", 8).await;
    let w1 = withdraw_chat_as(&d1, &pen_of(&d1, &a1), &chat1, &head1).await;
    let w2 = withdraw_chat(&a2, &chat2, &head2).await;
    for (st, what) in [
        (&fa1, "the first room"),
        (&chat1, "the first row"),
        (&fa2, "the second room"),
        (&chat2, "the second row"),
    ] {
        x.engine
            .put_edition2_statement(st, None)
            .await
            .unwrap_or_else(|e| panic!("step 2: {what} is held: {e:?}"));
    }
    assert!(
        held("WAIT-MARK-FIRST").await > 0,
        "step 3: the first words are here"
    );
    assert!(
        held("WAIT-MARK-SECOND").await > 0,
        "step 3: the second words are here"
    );
    // 2. The second device's withdrawal arrives before its add: nothing of
    // the first is cut, not even after a sweep; the second author's own
    // withdrawal is carried out, and the sweep goes on past the first.
    for w in [&w1, &w2] {
        x.engine
            .put_edition2_statement(w, None)
            .await
            .expect("step 4: a withdrawal is held");
    }
    let swept = x
        .engine
        .withdrawal_sweep()
        .await
        .expect("step 5: the sweep runs");
    assert_eq!(swept.failed, 0, "step 5: nothing failed: {swept:?}");
    assert!(
        swept.settled >= 1,
        "step 5: the second withdrawal is carried out: {swept:?}"
    );
    assert_eq!(
        (swept.waiting_for_signer, swept.skipped),
        (1, 0),
        "step 5: the first withdrawal is undecided, not skipped: {swept:?}"
    );
    assert!(
        held("WAIT-MARK-FIRST").await > 0,
        "step 6: the device is not on the list yet, so the first words stay"
    );
    assert_eq!(
        held("WAIT-MARK-SECOND").await,
        0,
        "step 6: the second author's own withdrawal cut its words"
    );
    // 3. The add arrives; the next sweep cuts, with no second delivery.
    add_device_at(&x.engine, &a1, &d1, 600, true, None).await;
    let swept = x
        .engine
        .withdrawal_sweep()
        .await
        .expect("step 7: the sweep runs");
    assert_eq!(
        held("WAIT-MARK-FIRST").await,
        0,
        "step 8: the device is on the list now, the sweep cuts the first words ({swept:?})"
    );
    assert_eq!(
        swept.waiting_for_signer, 0,
        "step 8: the signer is known now: {swept:?}"
    );
    // 4. Words that arrive only after the withdrawal and the add are never kept.
    let (fa3, chat3, head3, _) = chat_in_room(&a1, &a1, "WAIT-MARK-LATE", 9).await;
    let w3 = withdraw_chat_as(&d1, &pen_of(&d1, &a1), &chat3, &head3).await;
    for (st, what) in [(&fa3, "the late room"), (&w3, "the late withdrawal")] {
        x.engine
            .put_edition2_statement(st, None)
            .await
            .unwrap_or_else(|e| panic!("step 9: {what} is held: {e:?}"));
    }
    let before = swept;
    let swept = x
        .engine
        .withdrawal_sweep()
        .await
        .expect("step 9: the sweep runs");
    assert_eq!(
        (
            swept.waiting - before.waiting,
            swept.settled - before.settled
        ),
        (1, 0),
        "step 9: the withdrawn row never arrived, so nothing is carried out yet: {before:?} {swept:?}"
    );
    let _ = x.engine.put_edition2_statement(&chat3, None).await;
    x.engine
        .withdrawal_sweep()
        .await
        .expect("step 10: the sweep runs");
    assert_eq!(
        held("WAIT-MARK-LATE").await,
        0,
        "step 11: words that arrive after their withdrawal are not kept"
    );
}

/// `Own`: the device also holds its own record; `Nobody`: a key on no list
/// with no record at all signs the withdrawal.
#[derive(Clone, Copy)]
enum Case {
    Own,
    Nobody,
}

async fn other_body(dsn_x: &str, scan: Scan, case: Case) {
    let m = "sqlite::memory:";
    let a = person(0xE5, m).await;
    let d = person(0xE6, m).await;
    let z = person(0xE7, m).await;
    let x = person(0xE8, dsn_x).await;
    x.engine
        .set_local_device_keys(Default::default())
        .await
        .expect("the sweep the keys start");
    x.engine
        .put_edition2_statement(&a.record, None)
        .await
        .expect("the author's record is held");
    let (fa, chat, head, _) = chat_in_room(&a, &a, "OTHER-WAIT-MARK", 12).await;
    for st in [&fa, &chat] {
        x.engine
            .put_edition2_statement(st, None)
            .await
            .expect("the room and the row are held");
    }
    let held = || async { scan.count(b"OTHER-WAIT-MARK").await.1 };
    assert!(held().await > 0, "the words are here");
    let w = match case {
        Case::Own => {
            add_device_at(&x.engine, &a, &d, 600, true, None).await;
            x.engine
                .put_edition2_statement(&d.record, None)
                .await
                .expect("the device's own record is held too");
            withdraw_chat_as(&d, &pen_of(&d, &a), &chat, &head).await
        }
        Case::Nobody => withdraw_by_hand(&z, &a, &chat, &head).await,
    };
    x.engine
        .put_edition2_statement(&w, None)
        .await
        .expect("the withdrawal is held");
    let swept = x.engine.withdrawal_sweep().await.expect("the sweep runs");
    if matches!(case, Case::Own) && held().await > 0 {
        let report = cut_report(&x.engine, &RowId::of_statement(&chat).unwrap()).await;
        eprintln!("both records: the cuts asked now: {report}");
        for (what, id) in [
            (
                "the device's own record",
                RowId::of_statement(&d.record).unwrap(),
            ),
            (
                "the author's record",
                RowId::of_statement(&a.record).unwrap(),
            ),
            ("the withdrawal", RowId::of_statement(&w).unwrap()),
            ("the row", RowId::of_statement(&chat).unwrap()),
        ] {
            let why = x.engine.edition2_held_reason(id.0).await;
            eprintln!(
                "both records: {what} {} held reason {why:?}",
                hex::encode(&id.0[..6])
            );
        }
    }
    match case {
        Case::Own => assert_eq!(
            held().await,
            0,
            "a device with both records: the words are gone ({swept:?})"
        ),
        Case::Nobody => {
            assert!(
                held().await > 0,
                "a key on no list with no record deletes nothing ({swept:?})"
            );
            assert_eq!(
                (swept.waiting_for_signer, swept.skipped),
                (1, 0),
                "its withdrawal is undecided, not skipped: {swept:?}"
            );
        }
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_with_both_records_and_a_key_with_none_on_sqlite() {
    for case in [Case::Own, Case::Nobody] {
        let home = tempfile::tempdir().expect("home");
        other_body(
            &format!("sqlite:///{}", home.path().join("other.db").display()),
            Scan::Disk(home.path().to_path_buf()),
            case,
        )
        .await;
    }
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_with_both_records_and_a_key_with_none_on_postgres() {
    for case in [Case::Own, Case::Nobody] {
        let Some((admin, names, d)) = pg_dbs(1).await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let out = tokio::task::LocalSet::new()
            .run_until({
                let d = d.clone();
                async move {
                    tokio::task::spawn_local(async move {
                        other_body(&d[0], Scan::Tables(d[0].clone(), d[0].clone()), case).await
                    })
                    .await
                }
            })
            .await;
        drop_dbs(&admin, names).await;
        out.expect("the postgres leg ran");
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_devices_withdrawal_cuts_once_its_add_arrives() {
    let home = tempfile::tempdir().expect("home");
    body(
        &format!("sqlite:///{}", home.path().join("other.db").display()),
        Scan::Disk(home.path().to_path_buf()),
    )
    .await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_devices_withdrawal_cuts_once_its_add_arrives_on_postgres() {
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
