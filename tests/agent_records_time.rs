//! **What time does to an agent's records**: who gives a new key what is kept,
//! what becomes of replaced versions, and a key record that ends. One test: it
//! moves the clock of the whole binary. So this is also where nobody else
//! writes a row that the host hears of.
#![cfg(all(feature = "sqlite", feature = "cirisgraph"))]

#[path = "common/agent_places.rs"]
mod agent_places;
#[path = "common/agent_scene.rs"]
mod agent_scene;
#[path = "common/erase_scene.rs"]
mod erase_scene;
#[path = "common/scene_clock.rs"]
mod scene_clock;

use agent_places::*;
use agent_scene::*;
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::graph::GraphScope;
use ciris_persist::Engine;
use erase_scene::typed_person;
use serde_json::json;

const MINUTE_MS: i64 = 60 * 1000;
const HOUR_MS: i64 = 60 * MINUTE_MS;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn as_time_goes_by() {
    let t = Two::new(SQLITE).await;
    a_new_place_is_new_for_a_while(&t).await;
    a_place_that_is_added_again_is_as_new(&t).await;
    the_host_hears_of_new_rows(&Two::new(SQLITE).await).await;
    let t = Two::new(SQLITE).await;
    a_place_that_is_gone_is_stood_in_for(&t).await;
    replaced_versions_are_cleared(&t).await;
    a_place_that_comes_after_the_clearing(&t).await;
    an_edit_from_a_place_that_was_long_away(&t).await;
    what_a_place_that_is_gone_replaced_is_cleared(&t).await;
    an_end_after_the_clearing(&t).await;
    a_key_record_that_ends(&t).await;
    a_first_place_that_broke_stops_no_other(&t).await;
}

/// What a place makes while the agent's records are still coming in does not
/// stand against them. What it makes a while after it heard of them does, by
/// when it was made.
fn a_new_place_is_new_for_a_while(t: &Two) -> Step<'_, ()> {
    Box::pin(async move {
        let (one, two) = (t.one(), t.two());
        put(one, "channel/1", json!({"name": "garden"})).await;
        t.meet().await;
        for (id, stands) in [("config:new", 1), ("config:old", 2)] {
            put(one, id, json!({"value": 1})).await;
            put(two, id, json!({"value": 2})).await;
            t.meet().await;
            for e in [one, two] {
                assert_eq!(says(e, id).await, Some(json!({ "value": stands })));
            }
            scene_clock::later(16 * MINUTE_MS);
        }
    })
}

/// So does a place that was taken out and is added again, however long ago it
/// first heard of them.
fn a_place_that_is_added_again_is_as_new(t: &Two) -> Step<'_, ()> {
    Box::pin(async move {
        let (one, two) = (t.one(), t.two());
        t.ends_second(None).await;
        t.meet().await;
        put(one, "config:meanwhile", json!({"value": 1})).await;
        t.adds_second(scene_clock::now_ms()).await;
        t.cross().await;
        assert!(sync(two).await.sealed > 0, "it has not been given the keys");
        assert_eq!(says(two, "config:meanwhile").await, None);
        put(two, "config:meanwhile", json!({"value": 2})).await;
        t.meet().await;
        for e in [one, two] {
            let now = says(e, "config:meanwhile").await;
            assert_eq!(now, Some(json!({"value": 1})));
        }
    })
}

/// A host that runs a mesh is told when a row of the agent's was written, and
/// only then.
fn the_host_hears_of_new_rows(t: &Two) -> Step<'_, ()> {
    Box::pin(async move {
        let one = t.one();
        let mut rows = ciris_persist::agent_rows_written();
        let mut heard = move || {
            let news = rows.has_changed().expect("the counter is there");
            rows.mark_unchanged();
            news
        };
        put(one, "user/heard", json!({"name": "Ada"})).await;
        assert!(heard(), "a node was put");
        put(one, "user/heard", json!({"name": "Ada"})).await;
        sync_all(one).await;
        assert!(!heard(), "nothing was new");
        assert!(forget(one, "user/heard").await);
        assert!(heard(), "a node was forgotten");
    })
}

/// What the first place wrote is given to a new key by the second only when the
/// first had its time to: then it may be gone.
fn a_place_that_is_gone_is_stood_in_for(t: &Two) -> Step<'_, ()> {
    Box::pin(async move {
        put(t.one(), "user/1", json!({"n": 1})).await;
        t.meet().await;
        put(t.two(), "user/2", json!({"n": 2})).await;
        // The first place is not heard of again.
        let two = (t.two(), &t.w.n2);
        let third = typed_person(0x19, M, "agent").await;
        t.knows_the_nodes(&third).await;
        t.states_at(two.0, &third, scene_clock::now_ms()).await;
        let mut wire = Wire::default();
        bring_together(&mut wire, two, (&third.engine, &t.w.n1)).await;
        assert_eq!(says(&third.engine, "user/2").await, Some(json!({"n": 2})));
        assert_eq!(says(&third.engine, "user/1").await, None);
        assert_eq!(sync_all(&third.engine).await.sealed, 1);

        scene_clock::later(16 * MINUTE_MS);
        bring_together(&mut wire, two, (&third.engine, &t.w.n1)).await;
        assert_eq!(says(&third.engine, "user/1").await, Some(json!({"n": 1})));
        // The first is back, and all go on.
        t.meet().await;
        assert_eq!(says(t.one(), "user/2").await, Some(json!({"n": 2})));
    })
}

/// A replaced version is cleared by the place that replaced it a day later.
/// That is no forgetting: what was written over the cleared one, elsewhere and
/// before that was known, stands beside the version that counts.
fn replaced_versions_are_cleared(t: &Two) -> Step<'_, ()> {
    Box::pin(async move {
        let (one, two) = (t.one(), t.two());
        put(one, "user/3", json!({"a": 0, "b": 0, "w": "Quagga"})).await;
        t.meet().await;
        put(one, "user/3", json!({"a": 1, "b": 0})).await;
        assert!(quiet(&sync_all(one).await));
        assert_eq!(versions(one, "user/3").await.replaced.len(), 1);
        put(two, "user/3", json!({"a": 0, "b": 2, "w": "Quagga"})).await;

        scene_clock::later(25 * HOUR_MS);
        // Two is not heard of yet; only the place that replaced it clears it.
        sync_all(one).await;
        let v = versions(one, "user/3").await;
        assert_eq!((v.heads.len(), v.replaced.len()), (1, 0));
        assert!(v.gone.is_empty(), "{v:?}");
        assert_eq!(says(one, "user/3").await, Some(json!({"a": 1, "b": 0})));
        assert_eq!(has(one, "Quagga").await, Vec::<String>::new());

        t.meet().await;
        for e in [one, two] {
            assert_eq!(says(e, "user/3").await, Some(json!({"a": 1, "b": 2})));
            assert_eq!(versions(e, "user/3").await.heads.len(), 2);
        }
        // And forgetting still takes it all.
        assert!(forget(two, "user/3").await);
        t.meet().await;
        for e in [one, two] {
            assert_eq!(says(e, "user/3").await, None);
            assert_eq!(has(e, "user/3").await, Vec::<String>::new());
        }
    })
}

/// A place that comes when the older versions are gone everywhere reads the one
/// that counts all the same.
fn a_place_that_comes_after_the_clearing(t: &Two) -> Step<'_, ()> {
    Box::pin(async move {
        let one = t.one();
        for n in 0..3 {
            put(one, "user/5", json!({ "n": n })).await;
        }
        t.meet().await;
        scene_clock::later(25 * HOUR_MS);
        sync_all(one).await;
        t.meet().await;
        assert_eq!(versions(one, "user/5").await.replaced.len(), 0);
        assert_eq!(versions(t.two(), "user/5").await.replaced.len(), 0);

        let late = typed_person(0x1a, M, "agent").await;
        t.knows_the_nodes(&late).await;
        t.states(&late, scene_clock::now_ms()).await;
        let mut wire = Wire::default();
        bring_together(&mut wire, (one, &t.w.n1), (&late.engine, &t.w.n2)).await;
        assert_eq!(says(&late.engine, "user/5").await, Some(json!({"n": 2})));
    })
}

/// A forgetting reaches what a place writes that did not hear of it for days:
/// though the version it wrote over was cleared long before, and though the
/// agent has written of it again since.
fn an_edit_from_a_place_that_was_long_away(t: &Two) -> Step<'_, ()> {
    Box::pin(async move {
        let (one, two) = (t.one(), t.two());
        for id in ["user/6", "user/7"] {
            put(one, id, json!({"w": "Quagga"})).await;
        }
        t.meet().await;
        for id in ["user/6", "user/7"] {
            put(one, id, json!({"w": "Zebra"})).await;
        }
        scene_clock::later(25 * HOUR_MS);
        sync_all(one).await;
        for id in ["user/6", "user/7"] {
            assert_eq!(versions(one, id).await.replaced.len(), 0);
            assert!(forget(one, id).await);
        }
        scene_clock::later(25 * HOUR_MS);
        put(one, "user/7", json!({"w": "Okapi"})).await;
        sync_all(one).await;
        for id in ["user/6", "user/7"] {
            put(two, id, json!({"w": "Quagga", "n": 1})).await;
        }
        t.meet().await;
        for e in [one, two] {
            assert_eq!(says(e, "user/6").await, None);
            assert_eq!(says(e, "user/7").await, Some(json!({"w": "Okapi"})));
            assert_eq!(has(e, "Quagga").await, Vec::<String>::new());
        }
    })
}

/// A version is cleared by the place that replaced it; a day after its time was
/// up, by any.
fn what_a_place_that_is_gone_replaced_is_cleared(t: &Two) -> Step<'_, ()> {
    Box::pin(async move {
        let (one, two) = (t.one(), t.two());
        put(one, "user/8", json!({"n": 1})).await;
        t.meet().await;
        put(two, "user/8", json!({"n": 2})).await;
        t.meet().await;
        for (after, replaced) in [(25, 1), (24, 0)] {
            scene_clock::later(after * HOUR_MS);
            sync_all(one).await;
            assert_eq!(versions(one, "user/8").await.replaced.len(), replaced);
            assert_eq!(says(one, "user/8").await, Some(json!({"n": 2})));
        }
    })
}

/// The version that counts is one an end of its key does not hold good, and
/// what it replaced is cleared: nothing is left of the record, and the node
/// goes.
fn an_end_after_the_clearing(t: &Two) -> Step<'_, ()> {
    Box::pin(async move {
        let (one, two) = (t.one(), t.two());
        put(one, "user/9", json!({"n": 1})).await;
        t.meet().await;
        put(two, "user/9", json!({"n": 2})).await;
        t.meet().await;
        scene_clock::later(25 * HOUR_MS);
        sync_all(two).await;
        t.cross().await;
        t.ends_second(Some(&[])).await;
        sync(one).await;
        assert_eq!(says(one, "user/9").await, None);
    })
}

/// An agent renews its key record within a year. Where it has not, nothing it
/// signs would count, and it is told so.
fn a_key_record_that_ends(t: &Two) -> Step<'_, ()> {
    Box::pin(async move {
        let one = t.one();
        scene_clock::later(366 * 24 * HOUR_MS);
        assert_eq!(sync(one).await.not_ready, Some("key_record_ended"));
        let late = put_any(one, "user/4", json!({"n": 4})).await;
        assert_eq!(late.reason, Some("key_record_ended"));
        assert!(forget(one, "user/4").await, "it has no record");
        let no = one.agent_graph_forget_node("user/1", GraphScope::Local);
        let no = no.await.expect_err("it cannot be withdrawn");
        assert!(no.to_string().contains("key_record_ended"), "{no}");
        assert_eq!(says(one, "user/1").await, Some(json!({"n": 1})));
    })
}

/// The first place broke more than a year ago: nobody ended its key, and its
/// record ran out with nobody to renew it. A further place that renews its own
/// goes on writing as the agent, and what the first one wrote is still there.
fn a_first_place_that_broke_stops_no_other(t: &Two) -> Step<'_, ()> {
    Box::pin(async move {
        let two = t.two();
        assert_eq!(sync(two).await.not_ready, Some("key_record_ended"));
        let now = scene_clock::now_ms();
        let again = key_record_draft(&t.w.a2.key, &["agent"], now, None, None).expect("a record");
        hold(two, &[sign(&t.w.a2, &again).await]).await;
        scene_clock::later(MINUTE_MS);
        let done = sync_all(two).await;
        assert_eq!(done.not_ready, None, "{done:?}");
        assert_eq!(says(two, "user/1").await, says(t.one(), "user/1").await);
        let put = put_any(two, "user/5", json!({"n": 5})).await;
        assert!(put.recorded, "{put:?}");
        let head = versions(two, "user/5").await.head_ids()[0];
        assert_eq!(signs_as(two, &t.w.a2).await, Some(t.w.a.pen.iss.clone()));
        assert!(statement_is_the_agents(two, &head, &t.w.a).await);
    })
}

async fn statement_is_the_agents(e: &Engine, row: &RowId, agent: &erase_scene::Person) -> bool {
    let dir = e.federation_directory();
    let whose = ciris_persist::ask::party::speaker_of(dir.as_ref(), row).await;
    whose.expect("whose word it is").as_ref() == Some(&agent.pen.iss)
}
