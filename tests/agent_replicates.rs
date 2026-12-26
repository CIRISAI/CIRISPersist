//! **Two places of one agent, each with its own store** (CC 5.2): what either
//! signs as the agent reaches the other as a person's `self` rows reach their
//! devices, by the answer a peer is served by (`ask::audience::may_receive`),
//! and both come to the same state.
#![cfg(feature = "sqlite")]

#[path = "common/agent_scene.rs"]
mod agent_scene;
#[path = "common/erase_scene.rs"]
mod erase_scene;

use agent_scene::*;
use ciris_persist::ask::agent_keys::keys_of_agent;
use ciris_persist::ask::audience::MayReceive;
use ciris_persist::ask::produce::claim_withdraw;
use ciris_persist::Engine;

/// Both ways until nothing new crosses, everything offered again.
async fn meet(w: &World) {
    let [one, two] = [&w.n1, &w.n2].map(|node| Place {
        store: &node.engine,
        node,
    });
    Wire::default().meet(one, two).await;
}

/// What both stores answer for `key`, which must be one answer.
async fn both(w: &World, key: &str) -> Set {
    let one = setting(&w.n1.engine, &w.a, key).await;
    let two = setting(&w.n2.engine, &w.a, key).await;
    assert_eq!(one, two, "{key}: the two places differ");
    one
}

/// The agent's first place knows the agent and its owner; the second starts
/// with the public records and the further key's own.
async fn two_places() -> (World, Vec<Vec<u8>>) {
    let w = world().await;
    let (one, two) = (&w.n1.engine, &w.n2.engine);
    w.settle(one).await;
    for w in [&w.p, &w.n1, &w.n2, &w.a2] {
        hold(two, std::slice::from_ref(&w.record)).await;
    }
    let nodes = w.records().await;
    hold(two, &nodes[7..11]).await;
    let added = w.added(one).await;
    hold(one, &added).await;
    (w, added)
}

async fn put(store: &Engine, st: &[u8]) {
    hold(store, &[st.to_vec()]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_places_come_to_the_same_state() {
    let (w, added) = two_places().await;
    let (one, two) = (&w.n1.engine, &w.n2.engine);
    let of_one = w.sets(one, &w.a, "of_one", ADDED + 1).await;
    put(one, &of_one).await;
    meet(&w).await;
    assert_eq!(both(&w, "of_one").await, Set::InForce(id_of(&of_one)));
    assert_eq!(signs_as(two, &w.a2).await, Some(w.a.pen.iss.clone()));

    // Each place writes while the other is away.
    let of_two = w.sets(two, &w.a2, "of_two", ADDED + 2).await;
    put(two, &of_two).await;
    let over = w
        .replaces(two, &w.a2, "of_one", Some(&of_one), ADDED + 3)
        .await;
    put(two, &over).await;
    let gone = w.sets(one, &w.a, "gone", ADDED + 2).await;
    put(one, &gone).await;
    meet(&w).await;
    assert_eq!(both(&w, "of_two").await, Set::InForce(id_of(&of_two)));
    assert_eq!(both(&w, "of_one").await, Set::InForce(id_of(&over)));
    assert_eq!(both(&w, "gone").await, Set::InForce(id_of(&gone)));

    // One place takes back what the other wrote.
    let pen = as_identity(&w.a2, &w.a);
    let d = claim_withdraw(&pen, &gone, None, ADDED + 4).expect("withdrawal");
    put(two, &sign(&w.a2, &d).await).await;
    meet(&w).await;
    assert_eq!(both(&w, "gone").await, Set::Nothing);

    // Nothing of it goes to a stranger's node.
    for st in [&added[1], &of_one, &of_two, &over] {
        for store in [one, two] {
            assert_eq!(served(store, &id_of(st), &w.z).await, MayReceive::No);
        }
    }
}

/// Both places set one key while apart: both then see the two rows beside each
/// other, and one row that names both settles it at both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setting_both_places_change_at_once() {
    let (w, added) = two_places().await;
    let (one, two) = (&w.n1.engine, &w.n2.engine);
    meet(&w).await;
    let here = w.sets(one, &w.a, "mode", ADDED + 1).await;
    let there = w.sets(two, &w.a2, "mode", ADDED + 1).await;
    put(one, &here).await;
    put(two, &there).await;
    meet(&w).await;
    let mut rows = vec![id_of(&here), id_of(&there)];
    rows.sort_unstable();
    assert_eq!(both(&w, "mode").await, Set::Beside(rows));

    let pen = as_identity(&w.a2, &w.a);
    let on = [id_of(&added[1]), id_of(&here)];
    let settled = config_on(&w.a2, &pen, "mode", Some(&there), &on, ADDED + 2).await;
    put(two, &settled).await;
    meet(&w).await;
    assert_eq!(both(&w, "mode").await, Set::InForce(id_of(&settled)));
}

/// The owner ends the key at one place: the other learns it, and what the
/// ended key writes there goes nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_key_writes_no_more_state() {
    let (w, added) = two_places().await;
    let (one, two) = (&w.n1.engine, &w.n2.engine);
    meet(&w).await;
    let kept = w.sets(two, &w.a2, "kept", ADDED + 1).await;
    put(two, &kept).await;
    meet(&w).await;
    let ends = end_key(one, (&w.p, &w.p.pen), &w.a, &w.a2, 3_000)
        .await
        .expect("ends");
    hold(one, &ends).await;
    let pen = as_identity(&w.a2, &w.a);
    let late = config_on(&w.a2, &pen, "late", None, &[id_of(&added[1])], 3_001).await;
    put(two, &late).await;
    meet(&w).await;
    assert_eq!(both(&w, "kept").await, Set::InForce(id_of(&kept)));
    assert_eq!(both(&w, "late").await, Set::Nothing);
    for store in [one, two] {
        let dir = store.federation_directory();
        let keys = keys_of_agent(dir.as_ref(), &w.a.pen.iss, 3_002)
            .await
            .expect("keys");
        assert!(keys.len() == 1 && !keys[0].live);
    }
}
