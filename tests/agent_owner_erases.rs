//! An agent's row is withdrawn by the agent's owner: the owner who owns the
//! agent at the withdrawal's head deletes the row at a holder; a person who
//! does not own the agent deletes nothing and nothing waits. SQLite and
//! PostgreSQL (when `CIRIS_PERSIST_TEST_PG_URL` is set).

#![cfg(feature = "sqlite")]

#[path = "common/erase_scene.rs"]
mod erase_scene;

use ciris_persist::ask::produce::{claim_withdraw, further_voice, owner_binding, BindingScope};
use ciris_persist::federation::edition2::names::RowId;
use erase_scene::*;

#[derive(Clone, Copy, Debug)]
enum Case {
    /// The owner, the head where they own the agent.
    Owner,
    /// A person who does not own the agent.
    Stranger,
    /// The owner, a head that is not a row the agent's row stands on.
    OwnerOtherHead,
    /// The owner, whose binding of the agent has ended.
    OwnerEnded,
    /// The owner's second device signing as the owner.
    OwnerSecondDevice,
}

async fn body(dsn_x: &str, scan: Scan, case: Case) {
    let m = "sqlite::memory:";
    let ag = typed_person(0xD2, m, "agent").await;
    let ow = person(0xD3, m).await;
    let z = person(0xD4, m).await;
    let x = person(0xD5, dsn_x).await;
    x.engine
        .set_local_device_keys(Default::default())
        .await
        .expect("keys told");
    let d = owner_binding(
        &ow.pen,
        &ag.pen.iss,
        &["infra:serve".to_owned()],
        &BindingScope::Federation,
        500,
    )
    .expect("binding");
    let by_owner = ow.engine.sign_draft(&d).await.expect("owner signs");
    let by_agent = ag
        .engine
        .sign_draft(&further_voice(&by_owner, &ag.pen).expect("voice"))
        .await
        .expect("agent signs");
    let binding = RowId::of_statement(&by_agent).unwrap();
    // The agent founds a room whose founding stands on the binding, and writes.
    let (fa, chat, head, _) =
        chat_in_room_citing(&ag, &ag, "AGENT-OWNER-MARK", 31, &[binding.0]).await;
    for st in [
        &ow.record, &ag.record, &z.record, &by_owner, &by_agent, &fa, &chat,
    ] {
        x.engine
            .put_edition2_statement(st, None)
            .await
            .expect("held");
    }
    let held = || async { scan.count(b"AGENT-OWNER-MARK").await.1 };
    assert!(held().await > 0, "the words are here");
    let ow2 = person(0xD6, m).await;
    if matches!(case, Case::OwnerEnded) {
        let end = claim_withdraw(&ow.pen, &by_owner, Some(&binding.0), 900).expect("draft");
        let end = ow.engine.sign_draft(&end).await.expect("owner signs");
        x.engine
            .put_edition2_statement(&end, None)
            .await
            .expect("the owner ends the binding");
    }
    if matches!(case, Case::OwnerSecondDevice) {
        add_device_at(&x.engine, &ow, &ow2, 600, true, None).await;
    }
    let (by, at_head) = match case {
        Case::OwnerSecondDevice => (&ow2, binding.0),
        Case::OwnerEnded => (&ow, binding.0),
        Case::Owner => (&ow, binding.0),
        Case::Stranger => (&z, binding.0),
        Case::OwnerOtherHead => (&ow, head),
    };
    let pen = if matches!(case, Case::OwnerSecondDevice) {
        pen_of(&ow2, &ow)
    } else {
        by.pen.clone()
    };
    let w = withdraw_chat_as(by, &pen, &chat, &at_head).await;
    let put = x.engine.put_edition2_statement(&w, None).await;
    if matches!(case, Case::OwnerSecondDevice) {
        // Refused at the door or read as waiting: either way nothing is deleted.
        println!("{case:?}: the door answers {put:?}");
    } else {
        put.unwrap_or_else(|e| panic!("{case:?}: the withdrawal is held: {e:?}"));
    }
    let swept = x.engine.withdrawal_sweep().await.expect("sweep");
    println!("{case:?}: held {} after the sweep {swept:?}", held().await);
    match case {
        Case::Owner => {
            assert_eq!(
                held().await,
                0,
                "the owner's withdrawal deletes ({swept:?})"
            );
        }
        Case::Stranger => {
            assert!(held().await > 0, "a stranger deletes nothing ({swept:?})");
            assert_eq!(swept.waiting, 0, "and nothing waits ({swept:?})");
        }
        Case::OwnerOtherHead | Case::OwnerEnded | Case::OwnerSecondDevice => {
            assert!(held().await > 0, "{case:?}: nothing is deleted ({swept:?})");
        }
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agents_owner_deletes_the_agents_row_on_sqlite() {
    for case in [
        Case::Owner,
        Case::Stranger,
        Case::OwnerOtherHead,
        Case::OwnerEnded,
        Case::OwnerSecondDevice,
    ] {
        let home = tempfile::tempdir().expect("home");
        body(
            &format!("sqlite:///{}", home.path().join("other.db").display()),
            Scan::Disk(home.path().to_path_buf()),
            case,
        )
        .await;
    }
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agents_owner_deletes_the_agents_row_on_postgres() {
    for case in [
        Case::Owner,
        Case::Stranger,
        Case::OwnerOtherHead,
        Case::OwnerEnded,
        Case::OwnerSecondDevice,
    ] {
        let Some((admin, names, d)) = pg_dbs(1).await else {
            eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let out = tokio::task::LocalSet::new()
            .run_until({
                let d = d.clone();
                async move {
                    tokio::task::spawn_local(async move {
                        body(&d[0], Scan::Tables(d[0].clone(), d[0].clone()), case).await
                    })
                    .await
                }
            })
            .await;
        drop_dbs(&admin, names).await;
        out.expect("the postgres leg ran");
    }
}
