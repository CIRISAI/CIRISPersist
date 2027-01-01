//! What becomes of a record the agent forgot, where the row that says so is gone from a store (CIRISPersist#1389,
//! `design/ceg-store/step2/AGENT.md`, section 14). Each way by which that row goes outside a test, on both stores. The
//! tests hold what **is**.
#![cfg(all(feature = "sqlite", feature = "cirisgraph"))]

#[path = "common/agent_places.rs"]
#[allow(unused_imports)]
mod agent_places;
#[path = "common/agent_scene.rs"]
#[allow(unused_imports)]
mod agent_scene;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;
#[path = "common/forgetting.rs"]
mod forgetting;
#[path = "common/scene_clock.rs"]
mod scene_clock;

use agent_places::*;
use agent_scene::*;
use ciris_persist::ask::produce::{claim_withdraw, BindingScope};
use ciris_persist::federation::edition2::names::RowId;
use erase_scene::withdraw_by_hand_as;
use forgetting::*;

/// The agent's owner withdraws the row by its id. No door of the engine does that: `owner_agent_record_withdraw` leaves a
/// forgetting out. Any software with the owner's key can sign it.
async fn the_owner_withdraws(t: &Two, row: &RowId) {
    let w = &t.w;
    let said = voices(t.one(), row).await.remove(0);
    let binding = id_of(&w.agent_bound().await[0]);
    let gone = withdraw_by_hand_as(&w.p, &w.p.pen, &w.a, &said, &binding.0).await;
    hold(t.one(), &[gone]).await;
    assert!(voices(t.one(), row).await.is_empty(), "it is dropped");
}

/// While the forgetting is held, nothing brings the record back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn while_it_is_held_nothing_comes_back() {
    for second in [Second::Idle, Second::Wrote] {
        let t = Two::new(SQLITE).await;
        forgotten(&t, second).await;
        assert_eq!(shown(&t, 2).await, [None, None]);
        assert_eq!(shown_again(&t).await, [None, None]);
    }
}

/// Neither the owner's door nor the agent's own withdraws the forgetting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_door_withdraws_a_forgetting() {
    let t = Two::new(SQLITE).await;
    let row = forgotten(&t, Second::Wrote).await;
    let (w, name) = (&t.w, of_node("user/1"));
    hold(&w.p.engine, &w.records().await).await;
    hold(&w.p.engine, &w.agent_bound().await).await;
    hold(&w.p.engine, &voices(t.one(), &row).await).await;
    let done =
        w.p.engine
            .owner_agent_record_withdraw(&w.a.pen.iss, &name)
            .await;
    assert_eq!(done.expect("the owner's door"), 0);
    assert!(!voices(&w.p.engine, &row).await.is_empty());
    forget(t.one(), "user/1").await;
    assert_eq!(shown(&t, 2).await, [None, None]);
    assert!(!voices(t.one(), &row).await.is_empty());
}

/// The owner withdraws the forgetting: it does not count any more, and a version that was not withdrawn does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owner_withdraws_the_forgetting() {
    for (second, shows) in SHOWN {
        let t = Two::new(SQLITE).await;
        let row = forgotten(&t, second).await;
        the_owner_withdraws(&t, &row).await;
        assert_eq!(shown(&t, 1).await, shows, "{second:?}");
        assert_eq!(shown_again(&t).await, shows, "{second:?}");
    }
}

/// `owner` ends their binding of the agent, and `next` binds it. The binding of `next`.
async fn changes_owner(
    t: &Two,
    (owner, binding): (&erase_scene::Person, RowId),
    next: &erase_scene::Person,
) -> RowId {
    let dir = t.one().federation_directory();
    let binding = dir.edition2_voices(&binding).await.expect("read").remove(0);
    let end = claim_withdraw(&owner.pen, &binding, None, scene_clock::now_ms()).expect("the end");
    hold(t.one(), &[sign(owner, &end).await]).await;
    let bound = owns(next, &t.w.a, BindingScope::SelfScope, scene_clock::now_ms()).await;
    hold(t.one(), &bound).await;
    id_of(&bound[0])
}

/// The agent has another owner: the row is held, and what was forgotten is not shown. Then it has its first owner again. The
/// first place cannot open the forgetting any more, whose key went with the change, so it shows the version of the other
/// place and writes it again as its own. **Where that crosses before the other place looks at what came, the record is there
/// again for good**, else for one round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_agent_changes_its_owner_and_back() {
    for crosses_first in [false, true] {
        let t = Two::new(SQLITE).await;
        let row = forgotten(&t, Second::Wrote).await;
        let (w, one) = (&t.w, t.one());
        let first = id_of(&w.agent_bound().await[0]);
        let second = changes_owner(&t, (&w.p, first), &w.q).await;
        for _ in 0..2 {
            sync_all(one).await;
            assert_eq!(shows(one).await, None);
            t.cross().await;
        }
        changes_owner(&t, (&w.q, second), &w.p).await;
        t.cross().await;
        let done = sync_all(one).await;
        assert_eq!((done.sealed, done.taken_over), (1, 1), "{done:?}");
        assert_eq!(shows(one).await, Some(2));
        if crosses_first {
            assert_eq!(shown(&t, 2).await, [Some(2), Some(2)]);
        } else {
            sync_all(t.two()).await;
            assert_eq!(shown(&t, 2).await, [None, None]);
        }
        assert!(
            !voices(one, &row).await.is_empty(),
            "it was held all the time"
        );
    }
}

/// **The new store alone**: the disk damages the statement. It reads as not held, and the news names it. Offered again it
/// counts again, and a place that heard of it offers it when everything is offered again.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_disk_damages_the_forgetting() {
    use ciris_persist::engine::BackendDispatch;
    for (second, shows) in SHOWN {
        let home = tempfile::tempdir().unwrap();
        let at = |n: &str| format!("sqlite:///{}", home.path().join(n).display());
        let t = Two::new([&at("one"), &at("two")]).await;
        let row = forgotten(&t, second).await;
        let said = voices(t.one(), &row).await;
        let BackendDispatch::Ceg(store) = t.one().backend() else {
            panic!("the new store")
        };
        store.for_tests().damage_row(&row.0).await.unwrap();
        let heard = second == Second::Heard;
        assert_eq!(
            shown(&t, if heard { 0 } else { 2 }).await,
            shows,
            "{second:?}"
        );
        assert_eq!(store.news().damaged[0].kind, "statement");
        if heard {
            // the other place has it, and by what it offers the row is whole again
            assert!(voices(t.one(), &row).await.is_empty());
            assert_eq!(shown_again(&t).await, [None, None]);
            assert_eq!(voices(t.one(), &row).await, said);
        } else {
            hold(t.one(), &said).await;
        }
        assert_eq!(shown(&t, 0).await, [None, None], "{second:?}");
    }
}
