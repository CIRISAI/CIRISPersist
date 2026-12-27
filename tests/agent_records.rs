//! **What an agent keeps, in two places it runs in** (`ask::agent_records` and
//! the Engine's verbs over it): each place has its own store and its own key,
//! and the rows cross as a person's `self` rows do, by the answer a peer is
//! served by. The other person's node is served none of it, and the owner's
//! nodes carry it without reading it.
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
use ciris_persist::ask::agent_records::{OwnersRecords, Standing};
use ciris_persist::ask::audience::MayReceive;
use ciris_persist::ask::produce::{
    deferral_request_citing, deferral_response, evict_device, identity_amendment,
    revoke_owner_binding, BindingScope, DeferralAnswer, DeferralCell, Eviction, GrantPlacement,
    KeyRevocation,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::graph::GraphScope;
use ciris_persist::{AgentPut, AgentRecordsError, Engine};
use erase_scene::{add_device_at, add_device_with, typed_person, withdraw_by_hand_as};
use serde_json::json;
use sha2::{Digest as _, Sha256};

const NOTHING: Vec<String> = Vec::new();

async fn what_one_place_keeps_the_other_has(on: On<'_>) {
    let t = Two::new(on).await;
    put(t.one(), "user/1", json!({"name": "Ada", "seen": 1})).await;
    assert_eq!(says(t.two(), "user/1").await, None);
    t.meet().await;
    let ada = json!({"name": "Ada", "seen": 1});
    assert_eq!(says(t.two(), "user/1").await, Some(ada.clone()));

    // The other place edits it, and it comes back.
    put(t.two(), "user/1", json!({"name": "Ada", "seen": 2})).await;
    t.meet().await;
    for e in [t.one(), t.two()] {
        let now = json!({"name": "Ada", "seen": 2});
        assert_eq!(says(e, "user/1").await, Some(now));
        assert_eq!(versions(e, "user/1").await.heads.len(), 1);
    }

    // The same again writes no new version.
    let before = versions(t.two(), "user/1").await;
    put(t.two(), "user/1", json!({"name": "Ada", "seen": 2})).await;
    assert_eq!(versions(t.two(), "user/1").await, before);
}

/// A host that keeps what it has read hears which nodes to read again: those a
/// sync wrote or deleted, and no others.
async fn a_sync_says_which_nodes_it_changed(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, two) = (t.one(), t.two());
    let changed = async || {
        t.cross().await;
        let nodes = sync(two).await.nodes.into_iter();
        let mut ids: Vec<_> = nodes.map(|n| (n.scope.as_sql_str(), n.node_id)).collect();
        ids.sort();
        ids
    };
    let at = |id: &str| ("LOCAL", id.to_owned());
    put(two, "user/3", json!({"n": 1})).await;
    put(one, "user/1", json!({"n": 1})).await;
    put(one, "user/2", json!({"n": 1})).await;
    put_edge(one, "user/1", "user/2").await;
    assert_eq!(changed().await, [at("user/1"), at("user/2")]);
    assert_eq!(changed().await, []);
    put(one, "user/2", json!({"n": 2})).await;
    assert_eq!(changed().await, [at("user/2")]);
    assert!(forget(one, "user/1").await);
    assert_eq!(changed().await, [at("user/1")]);
    assert_eq!(changed().await, []);
}

/// It says so whatever fails after a node is written, for a node that is as its
/// record says is not named again.
async fn a_sync_that_fails_names_what_it_changed(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, two) = (t.one(), t.two());
    t.meet().await;
    let steps = [
        "INSERT ON local_agent_record_views",
        "INSERT ON local_agent_record_feed",
        "UPDATE OF granted_to ON local_agent_records",
    ];
    for (n, step) in steps.into_iter().enumerate() {
        put(one, "user/1", json!({ "n": n })).await;
        t.cross().await;
        fails_at(two, step);
        let done = two.agent_graph_sync(false).await.expect("what it wrote");
        let named: Vec<_> = done.nodes.iter().map(|n| n.node_id.as_str()).collect();
        assert_eq!(named, ["user/1"], "{step}: {done:?}");
        assert!(done.failed > 0 && !done.more, "{step}: {done:?}");
        assert_eq!(done.places, Some(2), "{step}: {done:?}");
        assert_eq!(says(two, "user/1").await, Some(json!({ "n": n })), "{step}");
        works_again(two);
        let done = sync_all(two).await;
        assert_eq!((done.places, done.keyless), (Some(2), Some(0)));
        assert!(quiet(&sync(two).await));
        put(two, "user/1", json!({ "n": n, "by": "two" })).await;
        t.meet().await;
        assert_eq!(versions(one, "user/1").await.heads.len(), 1, "{step}");
    }
}

/// Both places change one node while apart: of each attribute the later value
/// stands, in both, and the next write leaves one version.
async fn edits_made_apart_come_together(on: On<'_>) {
    let t = Two::new(on).await;
    put(t.one(), "user/1", json!({"a": 0, "b": 0, "c": 0})).await;
    t.meet().await;
    put(t.one(), "user/1", json!({"a": 1, "b": 0, "c": 0})).await;
    put(t.one(), "user/1", json!({"a": 1, "b": 1})).await;
    put(t.two(), "user/1", json!({"a": 0, "b": 2, "c": 0, "d": 2})).await;
    t.meet().await;
    let both = json!({"a": 1, "b": 2, "d": 2});
    for e in [t.one(), t.two()] {
        assert_eq!(says(e, "user/1").await, Some(both.clone()));
        assert_eq!(versions(e, "user/1").await.heads.len(), 2);
    }
    put(t.one(), "user/1", json!({"a": 1, "b": 2, "d": 3})).await;
    t.meet().await;
    for e in [t.one(), t.two()] {
        let now = json!({"a": 1, "b": 2, "d": 3});
        assert_eq!(says(e, "user/1").await, Some(now));
        assert_eq!(versions(e, "user/1").await.heads.len(), 1);
    }
}

/// A node one place forgets is gone from both: the graph, the rows, their keys
/// and the name.
async fn what_one_place_forgets_goes_from_both(on: On<'_>) {
    let t = Two::new(on).await;
    put(t.one(), "user/zebra", json!({"name": "Quagga"})).await;
    put(t.one(), "user/other", json!({"name": "Okapi"})).await;
    t.meet().await;
    put(t.two(), "user/zebra", json!({"name": "Quagga", "n": 1})).await;
    t.meet().await;
    let row = versions(t.one(), "user/zebra").await.head_ids()[0];
    for e in [t.one(), t.two()] {
        assert!(!has(e, "Quagga").await.is_empty(), "the graph has it");
        assert!(has(e, "user/zebra")
            .await
            .contains(&"local_agent_records".to_owned()));
        for (store, to, answer) in [
            (e, &t.w.n1, MayReceive::Yes),
            (e, &t.w.n2, MayReceive::Yes),
            (e, &t.w.z, MayReceive::No),
        ] {
            assert_eq!(served(store, &row, to).await, answer);
        }
    }

    assert!(forget(t.two(), "user/zebra").await);
    assert_eq!(says(t.two(), "user/zebra").await, None);
    t.meet().await;
    for e in [t.one(), t.two()] {
        assert_eq!(says(e, "user/zebra").await, None);
        assert!(is_forgotten(e, "user/zebra").await);
        assert_eq!(has(e, "Quagga").await, NOTHING);
        assert_eq!(has(e, "user/zebra").await, NOTHING);
        assert_eq!(says(e, "user/other").await, Some(json!({"name": "Okapi"})));
    }
    assert!(!forget(t.two(), "user/zebra").await, "nothing is left");
}

/// One place forgets a node while the other, which cannot know, writes over
/// it: the edit carries what was to be forgotten, and goes too. What is written
/// once the forgetting is known stands.
async fn an_edit_that_did_not_know_of_it_is_forgotten_too(on: On<'_>) {
    let t = Two::new(on).await;
    put(t.one(), "user/1", json!({"name": "Quagga"})).await;
    t.meet().await;
    assert!(forget(t.one(), "user/1").await);
    put(t.two(), "user/1", json!({"name": "Quagga", "n": 1})).await;
    put(t.two(), "user/1", json!({"name": "Quagga", "n": 2})).await;
    t.meet().await;
    for e in [t.one(), t.two()] {
        assert_eq!(says(e, "user/1").await, None);
        assert!(is_forgotten(e, "user/1").await);
        assert_eq!(has(e, "Quagga").await, NOTHING);
    }
    put(t.two(), "user/1", json!({"name": "Okapi"})).await;
    t.meet().await;
    for e in [t.one(), t.two()] {
        assert_eq!(says(e, "user/1").await, Some(json!({"name": "Okapi"})));
    }
}

/// The statements of a held row, and of the grants of its key: as a peer has
/// them.
async fn statements(e: &Engine, row: &RowId) -> Vec<(RowId, Vec<u8>)> {
    let dir = e.federation_directory();
    let page = dir.edition2_statements_since(None, 1000);
    let mut out = Vec::new();
    for s in page.await.expect("the statements") {
        let of = id_of(&s.bytes);
        let names = |r: &RowId| s.bytes.windows(32).any(|w| w == r.0);
        if of == *row || (names(row) && s.bytes.windows(9).any(|w| w == b"key_grant")) {
            out.push((of, s.bytes));
        }
    }
    out
}

/// Put what `statements` gave into a store as a peer's rows are.
async fn arrives(e: &Engine, from: &erase_scene::Person, rows: &[(RowId, Vec<u8>)]) {
    for (row, bytes) in rows {
        e.apply_replicated_statement_from(bytes, &row.0, &from.pen.iss)
            .await
            .expect("the peer's door");
    }
}

/// Rows come in any order. A record that arrives after its withdrawal is not
/// kept, and neither is an older version that arrives after the newer one was
/// forgotten.
async fn a_version_that_comes_after_the_forgetting_is_not_kept(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, two) = (t.one(), t.two());
    put(one, "user/1", json!({"name": "Quagga"})).await;
    let first = versions(one, "user/1").await.head_ids()[0];
    let first = statements(one, &first).await;
    put(one, "user/1", json!({"name": "Quagga", "n": 1})).await;
    let second = versions(one, "user/1").await.head_ids()[0];
    let second = statements(one, &second).await;
    assert_eq!(
        (first.len(), second.len()),
        (2, 2),
        "a row and a grant each"
    );

    // The newer one alone, which place two shows, and then the forgetting.
    arrives(two, &t.w.n1, &second).await;
    sync(two).await;
    assert_eq!(
        says(two, "user/1").await,
        Some(json!({"name": "Quagga", "n": 1}))
    );
    assert!(forget(one, "user/1").await);
    t.meet().await;
    assert_eq!(says(two, "user/1").await, None);

    arrives(two, &t.w.n1, &first).await;
    arrives(two, &t.w.n1, &second).await;
    t.meet().await;
    sync_all(two).await;
    assert_eq!(says(two, "user/1").await, None);
    assert_eq!(has(two, "Quagga").await, NOTHING);
    assert_eq!(has(two, "user/1").await, NOTHING);
}

/// A key added later is given what the agent already keeps; one the owner has
/// ended is given nothing more, and what it writes stays where it is.
async fn a_new_key_is_given_what_is_kept_and_an_ended_one_nothing(on: On<'_>) {
    let t = Two::apart(on).await;
    put(t.one(), "user/1", json!({"n": 1})).await;
    put(t.one(), "user/2", json!({"n": 2})).await;
    t.meet().await;
    assert_eq!(says(t.two(), "user/1").await, None);
    t.adds_second(scene_clock::now_ms()).await;
    t.meet().await;
    assert_eq!(says(t.two(), "user/1").await, Some(json!({"n": 1})));
    assert_eq!(says(t.two(), "user/2").await, Some(json!({"n": 2})));

    t.ends_second(None).await;
    put(t.one(), "user/3", json!({"n": 3})).await;
    t.meet().await;
    assert_eq!(says(t.two(), "user/3").await, None);
    let late = put_any(t.two(), "user/4", json!({"n": 4})).await;
    assert!(!late.recorded, "{late:?}");
    t.meet().await;
    assert_eq!(says(t.one(), "user/4").await, None);
    // What it wrote and read before is as it was.
    assert_eq!(says(t.two(), "user/2").await, Some(json!({"n": 2})));
}

/// An end of a key names at most 64 rows. What a place already went by of the
/// key goes on there though the end does not name it, and is written again for
/// the others: a place that comes later has it.
async fn what_an_ended_key_wrote_stays_with_the_agent(on: On<'_>) {
    let t = Two::new(on).await;
    put(t.one(), "user/1", json!({"n": 1})).await;
    t.meet().await;
    put(t.two(), "user/1", json!({"n": 2})).await;
    put(t.two(), "user/2", json!({"n": 2})).await;
    put_edge(t.two(), "user/1", "user/2").await;
    let name = "claim/wakeup/1";
    let of_two = t.two().agent_record_put(name, b"two", &[]).await;
    of_two.expect("the record is put");
    t.meet().await;

    let as_many_as_it_can: Vec<RowId> = (0..64).map(|i| RowId([i; 32])).collect();
    t.ends_second(Some(&as_many_as_it_can)).await;
    let done = sync(t.one()).await;
    assert_eq!((done.taken_over, done.deleted), (4, 0), "{done:?}");

    let third = typed_person(0x19, M, "agent").await;
    t.knows_the_nodes(&third).await;
    t.states(&third, scene_clock::now_ms()).await;
    let mut wire = Wire::default();
    bring_together(&mut wire, (t.one(), &t.w.n1), (&third.engine, &t.w.n2)).await;
    for e in [t.one(), &third.engine] {
        for id in ["user/1", "user/2"] {
            assert_eq!(says(e, id).await, Some(json!({"n": 2})), "{id}");
            assert_eq!(edges(e, id).await, vec!["user/1->user/2"]);
            let heads = versions(e, id).await.heads;
            assert_eq!(heads.len(), 1);
            assert_eq!(heads[0].signer, t.w.a.pen.iss, "written again");
        }
        let v = e.agent_record_read(name).await.expect("read");
        assert_eq!(v.heads.len(), 1);
        assert_eq!(v.heads[0].content, b"two");
    }
}

/// An end that names fewer rows says of the others that they are not held good,
/// as for a key somebody else had: the agent goes back to what it had without
/// them.
async fn what_an_end_does_not_hold_good_goes(on: On<'_>) {
    let t = Two::new(on).await;
    put(t.one(), "user/1", json!({"n": 1})).await;
    put(t.one(), "user/3", json!({"n": 3})).await;
    t.meet().await;
    put(t.two(), "user/1", json!({"n": 2})).await;
    put(t.two(), "user/2", json!({"n": 2})).await;
    put_edge(t.two(), "user/1", "user/3").await;
    put(t.two(), "user/good", json!({"n": 0})).await;
    // What it replaced is kept for a day, for this.
    sync_all(t.two()).await;
    t.meet().await;
    let good = versions(t.one(), "user/good").await.head_ids();

    t.ends_second(Some(&good)).await;
    let done = sync(t.one()).await;
    assert_eq!((done.taken_over, done.deleted), (0, 2), "{done:?}");
    assert_eq!(says(t.one(), "user/1").await, Some(json!({"n": 1})));
    assert_eq!(says(t.one(), "user/2").await, None);
    assert_eq!(edges(t.one(), "user/1").await, NOTHING);
    assert_eq!(says(t.one(), "user/good").await, Some(json!({"n": 0})));
    // And it stays so.
    assert!(quiet(&sync_all(t.one()).await));
    assert_eq!(says(t.one(), "user/1").await, Some(json!({"n": 1})));
    put(t.one(), "user/2", json!({"n": 5})).await;
    assert_eq!(says(t.one(), "user/2").await, Some(json!({"n": 5})));
}

/// Edges are records of their own. One goes where its nodes go, and with either
/// of them, also where it was written without knowing that a node was
/// forgotten.
async fn edges_come_and_go_with_their_nodes(on: On<'_>) {
    let t = Two::new(on).await;
    for id in ["user/1", "user/2", "user/3"] {
        put(t.one(), id, json!({"id": id})).await;
    }
    let first = put_edge(t.one(), "user/1", "user/2").await;
    assert!(first.recorded, "{first:?}");
    t.meet().await;
    assert_eq!(edges(t.two(), "user/1").await, vec!["user/1->user/2"]);
    // The same edge from the other place is the same edge.
    let again = put_edge(t.two(), "user/1", "user/2").await;
    assert!(again.recorded, "{again:?}");
    t.meet().await;
    assert_eq!(edges(t.one(), "user/2").await, vec!["user/1->user/2"]);

    // Two forgets a node while one binds another to it.
    assert!(forget(t.two(), "user/2").await);
    put_edge(t.one(), "user/2", "user/3").await;
    t.meet().await;
    for e in [t.one(), t.two()] {
        assert_eq!(says(e, "user/2").await, None);
        for id in ["user/1", "user/2", "user/3"] {
            assert_eq!(edges(e, id).await, NOTHING, "{id}");
        }
        assert_eq!(has(e, "user/2").await, NOTHING);
        assert_eq!(says(e, "user/3").await, Some(json!({"id": "user/3"})));
    }

    // Nothing is bound to a node that is forgotten.
    let late = put_edge(t.one(), "user/1", "user/2").await;
    let why = AgentPut {
        version: 0,
        recorded: false,
        reason: Some("node_forgotten"),
    };
    assert_eq!(late, why);
    assert_eq!(edges(t.one(), "user/1").await, NOTHING);
}

/// A node that is no record, here one that is too large, can have edges that
/// are. They go with it all the same, one written elsewhere meanwhile too.
async fn edges_of_a_node_without_a_record_go_with_it(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, two) = (t.one(), t.two());
    put(one, "user/1", json!({"n": 1})).await;
    let large = json!({"text": "x".repeat(20_000)});
    assert!(!put_any(one, "user/large", large).await.recorded);
    assert!(put_edge(one, "user/1", "user/large").await.recorded);
    t.meet().await;
    assert_eq!(edges(two, "user/1").await.len(), 1);
    put(two, "user/2", json!({"n": 2})).await;
    assert!(put_edge(two, "user/2", "user/large").await.recorded);

    assert!(forget(one, "user/large").await);
    t.meet().await;
    for e in [one, two] {
        for id in ["user/1", "user/2", "user/large"] {
            assert_eq!(edges(e, id).await, NOTHING, "{id}");
        }
        assert_eq!(has(e, "user/large").await, NOTHING);
        assert_eq!(says(e, "user/2").await, Some(json!({"n": 2})));
    }
}

/// A graph from before there were records, in both places: nothing is recorded
/// until the agent has an owner, and then the host puts what it keeps again.
/// What the two had of one node comes together.
async fn a_graph_from_before_becomes_records(on: On<'_>) {
    let t = Two::unowned(on).await;
    let (one, two) = (t.one(), t.two());
    let early = put_any(one, "user/1", json!({"a": 1})).await;
    assert_eq!(early.reason, Some("agent_without_owner"));
    assert_eq!(sync(one).await.not_ready, Some("agent_without_owner"));
    put_any(one, "user/3", json!({"c": 1})).await;
    put_any(one, "user/gone", json!({})).await;
    assert!(forget(one, "user/gone").await, "it had no record");
    put_edge_unrecorded(one, "user/1", "user/3").await;
    let edge = put_edge(one, "user/1", "user/3").await;
    assert!(!edge.recorded, "{edge:?}");
    put_any(two, "user/1", json!({"b": 2})).await;
    put_any(two, "user/2", json!({"b": 2})).await;
    put_any(two, "user/3", json!({"d": 2})).await;

    t.owned().await;
    t.adds_second(ADDED).await;
    t.meet().await;
    assert_eq!(sync(one).await.not_ready, None);
    assert_eq!(says(two, "user/1").await, Some(json!({"b": 2})));

    // Each puts one of them before it has heard of the other's.
    for (e, id) in [(one, "user/1"), (two, "user/1"), (two, "user/2")] {
        let as_it_is = says(e, id).await.expect("the node");
        put(e, id, as_it_is).await;
    }
    // And one after it has: what it has is not written over before that.
    put(one, "user/3", json!({"c": 1})).await;
    let edge = put_edge(one, "user/1", "user/3").await;
    assert!(edge.recorded, "{edge:?}");
    t.meet().await;
    assert_eq!(says(two, "user/3").await, Some(json!({"d": 2})));
    assert_eq!(sync_all(two).await.unrecorded, 1);
    put(two, "user/3", json!({"d": 2})).await;
    t.meet().await;
    for e in [one, two] {
        assert_eq!(says(e, "user/1").await, Some(json!({"a": 1, "b": 2})));
        assert_eq!(says(e, "user/2").await, Some(json!({"b": 2})));
        assert_eq!(says(e, "user/3").await, Some(json!({"c": 1, "d": 2})));
        assert_eq!(edges(e, "user/3").await, vec!["user/1->user/3"]);
        assert_eq!(sync_all(e).await.unrecorded, 0);
    }
    // One id for the edge in both, whatever store each has.
    let ids = edge_ids(one, "user/3").await;
    assert_eq!(ids, edge_ids(two, "user/3").await);
}

/// A place that has just been set up has a graph of its own by the time the
/// agent's owner adds its key: what every new agent starts with. None of that
/// stands against what the agent says, however late it was written and whether
/// or not the place can read the agent's yet when it puts it again. What the
/// agent has nothing of is added, as old as it is; and what the place writes
/// once it is one of the agent's is an edit like any other.
async fn a_new_place_does_not_make_the_agent_new(on: On<'_>) {
    let t = Two::apart(on).await;
    let (one, two) = (t.one(), t.two());
    let datum = json!({"name": "Datum", "purpose": "to moderate", "learned": 7});
    put(one, "agent/identity", datum).await;
    put(one, "config:limit", json!({"value": 10})).await;
    put(one, "config:tone", json!({"value": "warm"})).await;

    let fresh = json!({"name": "New", "purpose": "to be set", "made_by": "setup"});
    for (id, has) in [
        ("agent/identity", &fresh),
        ("config:limit", &json!({"value": 3})),
        ("config:tone", &json!({"value": "plain"})),
        ("channel/2", &json!({"name": "home"})),
    ] {
        let put = put_any(two, id, has.clone()).await;
        assert_eq!(put.reason, Some("agent_without_owner"));
    }
    let home = node(two, "channel/2").await.expect("the node").updated_at;

    // The rows come before the keys of what they carry. The host puts what it
    // has, and the agent goes on in the new place.
    t.adds_second(ADDED).await;
    t.cross().await;
    let first = sync(two).await;
    assert_eq!((first.not_ready, first.sealed), (None, 3));
    for id in ["agent/identity", "channel/2"] {
        let as_it_is = says(two, id).await.expect("the node");
        put(two, id, as_it_is).await;
    }
    let edited = json!({"name": "New", "purpose": "to teach", "made_by": "setup"});
    put(two, "agent/identity", edited).await;
    t.meet().await;
    // And one it puts again only now, when it has read the agent's.
    assert_eq!(sync_all(two).await.unrecorded, 2);
    for id in ["config:limit", "config:tone"] {
        let as_it_is = says(two, id).await.expect("the node");
        put(two, id, as_it_is).await;
    }
    t.meet().await;

    let now = json!({
        "name": "Datum", "purpose": "to teach", "learned": 7, "made_by": "setup",
    });
    for e in [one, two] {
        assert_eq!(says(e, "agent/identity").await, Some(now.clone()));
        assert_eq!(says(e, "config:limit").await, Some(json!({"value": 10})));
        let tone = json!({"value": "warm"});
        assert_eq!(says(e, "config:tone").await, Some(tone));
        let kept = node(e, "channel/2").await.expect("the new place's own");
        assert_eq!(kept.attributes, json!({"name": "home"}));
        assert_eq!(kept.updated_at, home);
        assert_eq!(sync_all(e).await.unrecorded, 0);
    }

    // It has read what it changes now, though its clock is an hour behind.
    let version = node(two, "config:limit").await.expect("the node").version;
    let behind = scene_clock::now() - chrono::Duration::hours(1);
    let edit = a_node("config:limit", json!({"value": 11}), behind);
    let put = two.agent_graph_put_node(edit, version).await;
    assert!(put.expect("the node is put").recorded);
    t.meet().await;
    for e in [one, two] {
        assert_eq!(says(e, "config:limit").await, Some(json!({"value": 11})));
    }
}

/// A place that was an agent of its own, with records, is made a place of the
/// agent. Its host hears whose place it is now and puts what the graph has as
/// that agent's; nothing is left of it in rows of the agent it was, so what is
/// forgotten then is gone. Once its key is ended it is the agent it was again.
async fn a_place_that_was_an_agent_of_its_own_joins(on: On<'_>) {
    let t = Two::apart(on).await;
    let (one, two) = (t.one(), t.two());
    let (a, a2) = (&t.w.a.pen.iss, &t.w.a2.pen.iss);
    let bound = owns(&t.w.p, &t.w.a2, BindingScope::SelfScope, BOUND).await;
    hold(two, &bound).await;
    let grace = json!({"name": "Grace", "seen": 2});
    put(two, "user/7", json!({"name": "Grace", "seen": 1})).await;
    put(two, "user/7", grace.clone()).await;
    put(two, "user/8", json!({"name": "Hedy"})).await;
    assert_eq!(sync(two).await.agent.as_ref(), Some(a2));
    assert_eq!(sync(one).await.agent.as_ref(), Some(a));
    put(one, "user/1", json!({"name": "Ada"})).await;
    t.cross().await;
    let was: Vec<RowId> = [versions(two, "user/7").await, versions(two, "user/8").await]
        .iter()
        .flat_map(ciris_persist::ask::agent_records::Versions::held)
        .collect();
    assert_eq!(was.len(), 3);
    for row in &was {
        assert!(
            !statement(one, row).await.is_empty(),
            "the owner's nodes have it"
        );
    }

    t.adds_second(ADDED).await;
    t.cross().await;
    let first = sync(two).await;
    assert_eq!(
        (first.agent.as_ref(), first.failed),
        (Some(a), 0),
        "{first:?}"
    );
    assert_eq!(
        says(two, "user/7").await,
        Some(grace.clone()),
        "it is there"
    );
    for id in ["user/7", "user/8"] {
        assert_eq!(versions(two, id).await.held(), [], "not as the agent's");
        let as_it_is = says(two, id).await.expect("the node");
        put(two, id, as_it_is).await;
    }
    t.meet().await;
    assert_eq!(says(one, "user/7").await, Some(grace));
    assert_eq!(says(two, "user/1").await, Some(json!({"name": "Ada"})));
    for e in [one, two] {
        for row in &was {
            assert_eq!(statements(e, row).await, [], "the row it was in");
        }
    }

    assert!(forget(one, "user/7").await);
    t.meet().await;
    for e in [one, two] {
        assert!(is_forgotten(e, "user/7").await);
        assert_eq!(has(e, "Grace").await, NOTHING);
    }

    t.ends_second(None).await;
    t.meet().await;
    let alone = sync(two).await;
    assert_eq!(alone.agent.as_ref(), Some(a2), "{alone:?}");
    put(two, "user/9", json!({"name": "Mary"})).await;
    t.meet().await;
    assert_eq!(says(one, "user/9").await, None);
    assert_eq!(says(two, "user/8").await, Some(json!({"name": "Hedy"})));
}

/// Put a node again as the graph has it.
async fn put_as_it_is(e: &Engine, id: &str) {
    let node = node(e, id).await.expect("the node");
    let version = node.version;
    let put = e.agent_graph_put_node(node, version).await;
    assert!(put.expect("the node is put").recorded, "{id}");
}

/// A place is taken out of the agent, goes on as an agent of its own, and is
/// added again. What it did as that agent stands against nothing the agent
/// says, though it had read all of it: what it changed, what it forgot, and
/// what it makes before it hears what was written while it was away. What only
/// it has is added. A place that never left goes on as it was when its owner
/// states its key once more.
async fn a_place_that_left_comes_again(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, two) = (t.one(), t.two());
    let a2 = &t.w.a2.pen.iss;
    let lamp = json!({"said": "bring the lamp", "by": "one"});
    put(one, "notes/mill", lamp).await;
    put(one, "config:limit", json!({"value": 10})).await;
    for (id, name) in [("user/1", "Ada"), ("user/2", "Grace")] {
        put(one, id, json!({ "name": name })).await;
    }
    assert!(put_edge(one, "user/1", "user/2").await.recorded);
    t.meet().await;
    assert_eq!(edges(two, "user/1").await, ["user/1->user/2"]);

    t.ends_second(None).await;
    t.meet().await;
    let bound = owns(&t.w.p, &t.w.a2, BindingScope::SelfScope, BOUND).await;
    hold(two, &bound).await;
    assert_eq!(sync(two).await.agent.as_ref(), Some(a2));
    for id in ["notes/mill", "config:limit", "user/1", "user/2"] {
        put_as_it_is(two, id).await;
    }
    let mine = json!({"said": "I am my own", "seen": "two"});
    put(two, "notes/mill", mine).await;
    put(two, "config:limit", json!({"value": 3})).await;
    put(two, "notes/oil", json!({"said": "on the shelf"})).await;
    assert!(forget(two, "user/2").await);
    put(one, "config:limit", json!({"value": 12})).await;
    put(one, "notes/tide", json!({"said": "low at noon"})).await;
    t.meet().await;

    // The rows come before the keys of what they carry.
    t.adds_second(scene_clock::now_ms()).await;
    t.cross().await;
    assert_eq!(sync(two).await.failed, 0);
    put(two, "notes/tide", json!({"said": "a fresh start"})).await;
    for id in ["notes/mill", "config:limit", "notes/oil", "user/1"] {
        put_as_it_is(two, id).await;
    }
    t.meet().await;
    let mill = json!({"said": "bring the lamp", "by": "one", "seen": "two"});
    for (e, at) in [(one, "one"), (two, "two")] {
        for (id, now) in [
            ("notes/mill", &mill),
            ("config:limit", &json!({"value": 12})),
            ("notes/oil", &json!({"said": "on the shelf"})),
            ("notes/tide", &json!({"said": "low at noon"})),
            ("user/2", &json!({"name": "Grace"})),
        ] {
            assert_eq!(says(e, id).await.as_ref(), Some(now), "{id} at {at}");
        }
        assert_eq!(edges(e, "user/1").await, ["user/1->user/2"], "at {at}");
        assert_eq!(sync_all(e).await.unrecorded, 0);
    }

    // Changed here while no record could be made, say; it is an edit still.
    let version = node(two, "notes/mill").await.expect("the node").version;
    let shut = json!({"said": "the mill is shut"});
    let changed = a_node("notes/mill", shut.clone(), scene_clock::now());
    put_unrecorded(two, changed, version).await;
    t.adds_second(scene_clock::now_ms()).await;
    t.meet().await;
    put_as_it_is(two, "notes/mill").await;
    t.meet().await;
    for e in [one, two] {
        assert_eq!(says(e, "notes/mill").await, Some(shut.clone()));
    }
}

fn is_conflict<T: std::fmt::Debug>(r: Result<T, AgentRecordsError>) -> bool {
    r.is_err_and(|e| e.is_conflict())
}

/// A write that did not read the last version is refused, whichever place wrote
/// that; and so is one over a node that was deleted behind the records' back,
/// which is there again.
async fn a_write_that_did_not_read_the_last_is_refused(on: On<'_>) {
    let t = Two::new(on).await;
    let one = t.one();
    let write = |n: i32, version: i32| {
        let node = a_node("user/1", json!({ "n": n }), scene_clock::now());
        Box::pin(one.agent_graph_put_node(node, version))
    };
    put(one, "user/1", json!({"n": 1})).await;
    assert!(is_conflict(write(9, 0).await), "it is there");
    t.meet().await;
    let read = node(one, "user/1").await.expect("the node").version;
    put(t.two(), "user/1", json!({"n": 2})).await;
    t.meet().await;
    assert!(is_conflict(write(9, read).await), "the other place wrote");
    assert_eq!(says(one, "user/1").await, Some(json!({"n": 2})));

    delete_unrecorded(one, "user/1").await;
    assert!(is_conflict(write(9, 0).await), "the record is there");
    assert_eq!(says(one, "user/1").await, Some(json!({"n": 2})));
    let read = node(one, "user/1").await.expect("the node").version;
    let put = write(3, read).await.expect("the last one was read");
    assert!(put.recorded && put.version > read, "{put:?}");
}

/// What one row cannot carry stays on the node it was written on, and says so;
/// once it fits again it is brought together with what the other place wrote
/// meanwhile.
async fn what_is_too_large_stays_here(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, two) = (t.one(), t.two());
    put(one, "user/1", json!({"a": 1, "text": "short"})).await;
    t.meet().await;
    let long = json!({"a": 2, "text": "x".repeat(20_000)});
    let large = put_any(one, "user/1", long.clone()).await;
    assert_eq!((large.recorded, large.reason), (false, Some("too_large")));
    put(two, "user/1", json!({"a": 1, "text": "short", "b": 2})).await;
    t.meet().await;
    assert_eq!(says(one, "user/1").await, Some(long));
    assert_eq!(sync_all(one).await.unrecorded, 1);

    put(one, "user/1", json!({"a": 2, "text": "short"})).await;
    t.meet().await;
    for e in [one, two] {
        let both = json!({"a": 2, "b": 2, "text": "short"});
        assert_eq!(says(e, "user/1").await, Some(both));
    }
}

/// A record the host names itself: written over what was read or not at all,
/// and two places that write one at once find both.
async fn a_record_of_the_hosts_own(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, two) = (t.one(), t.two());
    let name = "claim/wakeup/2026-12-26";
    let by_one = one.agent_record_put(name, b"one", &[]).await.expect("put");
    let again = one.agent_record_put(name, b"again", &[]).await;
    assert!(is_conflict(again), "it is there");
    // The other has not heard of it.
    let by_two = two.agent_record_put(name, b"two", &[]).await.expect("put");
    t.meet().await;
    let mut both = vec![by_one, by_two];
    both.sort_unstable();
    for e in [one, two] {
        let v = e.agent_record_read(name).await.expect("read");
        assert_eq!(v.head_ids(), both);
    }
    let last = two.agent_record_put(name, b"two it is", &both).await;
    let last = last.expect("over both");
    t.meet().await;
    for e in [one, two] {
        let v = e.agent_record_read(name).await.expect("read");
        assert_eq!(v.head_ids(), vec![last]);
        assert_eq!(v.heads[0].content, b"two it is");
        assert_eq!(v.heads[0].signer, t.w.a2.pen.iss);
        assert_eq!(v.replaced.len(), 2);
    }

    use AgentRecordsError::{GraphsOwnName, TooLarge};
    let no = one.agent_record_put("graph/node/LOCAL/x", b"x", &[]).await;
    assert!(matches!(no, Err(GraphsOwnName)), "{no:?}");
    let no = one.agent_record_forget("graph/node/LOCAL/x").await;
    assert!(matches!(no, Err(GraphsOwnName)), "{no:?}");
    let no = one.agent_record_put("claim/large", &[0; 17_000], &[]).await;
    assert!(matches!(no, Err(TooLarge)), "{no:?}");
    assert!(one.agent_record_forget(name).await.expect("forget"));
    t.meet().await;
    for e in [one, two] {
        let v = e.agent_record_read(name).await.expect("read");
        assert_eq!((v.standing, v.head_ids()), (Standing::Forgotten, vec![]));
        assert_eq!(has(e, name).await, NOTHING);
    }
    assert!(!one.agent_record_forget(name).await.expect("forget"));
    // It can be written again, over nothing.
    two.agent_record_put(name, b"again", &[])
        .await
        .expect("put");
    t.meet().await;
    let v = one.agent_record_read(name).await.expect("read");
    assert_eq!(v.heads[0].content, b"again");
}

/// Everything offered again, and every record looked at again, changes nothing.
async fn everything_offered_again_changes_nothing(on: On<'_>) {
    let t = Two::new(on).await;
    for id in ["user/1", "user/2", "user/zebra"] {
        put(t.one(), id, json!({"id": id})).await;
    }
    put_edge(t.one(), "user/1", "user/2").await;
    t.meet().await;
    put(t.two(), "user/2", json!({"id": 2})).await;
    assert!(forget(t.two(), "user/zebra").await);
    t.meet().await;

    t.forget_what_crossed().await;
    t.cross().await;
    for e in [t.one(), t.two()] {
        let before = node(e, "user/2").await;
        assert!(quiet(&sync(e).await));
        assert!(quiet(&sync_all(e).await));
        assert_eq!(node(e, "user/2").await, before);
        assert_eq!(says(e, "user/2").await, Some(json!({"id": 2})));
        assert_eq!(edges(e, "user/1").await.len(), 1);
        assert_eq!(has(e, "user/zebra").await, NOTHING);
    }
}

/// The owner's binding of the agent ends, at the first place.
async fn ends_the_binding(t: &Two, at_ms: u64) {
    let w = &t.w;
    let ends = KeyRevocation {
        revoked_key: &w.a.pen.iss,
        revoked_after_ms: None,
        placement: GrantPlacement::SelfScope,
        cites: &[],
        trusted_through: &[],
        asserted_at_ms: at_ms,
    };
    let binding = id_of(&w.agent_bound().await[0]);
    let gone = revoke_owner_binding(&w.p.pen, &ends, &binding.0).expect("the owner's end");
    hold(t.one(), &[sign(&w.p, &gone).await]).await;
}

/// Two nodes, an edge between them, a record of the host's own, and a node
/// that was forgotten; both places have them.
async fn keeps_some(t: &Two) -> [RowId; 2] {
    let one = t.one();
    put(one, "user/1", json!({"n": 1})).await;
    put(t.two(), "user/2", json!({"n": 2})).await;
    put(one, "user/zebra", json!({"n": 3})).await;
    let put_own = one.agent_record_put(OWN, b"one", &[]).await;
    put_own.expect("the record is put");
    t.meet().await;
    assert!(forget(one, "user/zebra").await);
    let mut heads = Vec::new();
    for id in ["user/1", "user/2"] {
        heads.push(versions(one, id).await.head_ids()[0]);
    }
    [heads[0], heads[1]]
}

const OWN: &str = "claim/wakeup/1";

/// While nobody owns the agent its graph stays, and nothing can be withdrawn.
/// Bound anew by the same person it has what it had: the versions are written
/// again, under the new binding.
async fn an_agent_bound_anew_by_its_owner_keeps_what_it_knows(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, w) = (t.one(), &t.w);
    keeps_some(&t).await;
    ends_the_binding(&t, scene_clock::now_ms()).await;

    assert_eq!(sync(one).await.not_ready, Some("agent_without_owner"));
    let no = one.agent_graph_forget_node("user/1", GraphScope::Local);
    let no = no.await.expect_err("it cannot be withdrawn");
    assert!(no.to_string().contains("agent_without_owner"), "{no}");
    let no = one
        .agent_record_forget(OWN)
        .await
        .expect_err("nor can this");
    assert!(no.to_string().contains("agent_without_owner"), "{no}");
    assert_eq!(says(one, "user/1").await, Some(json!({"n": 1})));

    let now = scene_clock::now_ms();
    hold(one, &owns(&w.p, &w.a, BindingScope::SelfScope, now).await).await;
    let done = sync_all(one).await;
    // Two nodes, the host's own record, and that one was forgotten.
    assert_eq!((done.taken_over, done.deleted), (4, 0), "{done:?}");
    assert_eq!(done.of_another_owner, 0, "{done:?}");
    assert!(is_forgotten(one, "user/zebra").await);
    for (id, n) in [("user/1", 1), ("user/2", 2)] {
        assert_eq!(says(one, id).await, Some(json!({ "n": n })));
        assert_eq!(versions(one, id).await.head_ids().len(), 1);
    }
    assert!(quiet(&sync_all(one).await));
}

/// **Another owner is handed none of what the agent kept** (CC 6.1.5.3): it goes
/// from the graph and from the records, is not written again, and nothing is
/// withdrawn, so the former owner's nodes keep what they have. What the agent keeps
/// from then on is the new owner's.
async fn another_owner_gets_nothing_the_agent_kept(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, w) = (t.one(), &t.w);
    let old = keeps_some(&t).await;
    ends_the_binding(&t, scene_clock::now_ms()).await;
    // Changed while nobody owns it: still what the agent knew by the old one.
    let mut edited = node(one, "user/2").await.expect("the node");
    let had = edited.version;
    edited.version = had + 1;
    put_unrecorded(one, edited, had).await;

    let now = scene_clock::now_ms();
    hold(one, &owns(&w.q, &w.a, BindingScope::SelfScope, now).await).await;
    // Not to be read before the sync either, nor written over.
    let read = one.agent_record_read(OWN).await.expect("a read");
    assert!(read.heads.is_empty(), "{read:?}");
    let done = sync_all(one).await;
    assert!(done.of_another_owner >= 4, "{done:?}");
    assert_eq!((done.taken_over, done.given), (0, 0), "{done:?}");
    let mut went: Vec<&str> = done.nodes.iter().map(|n| n.node_id.as_str()).collect();
    went.sort_unstable();
    assert_eq!(went, ["user/1", "user/2"]);
    for id in ["user/1", "user/2", "user/zebra"] {
        assert_eq!(says(one, id).await, None, "{id}");
        assert!(versions(one, id).await.head_ids().is_empty(), "{id}");
    }
    // Nothing is withdrawn: the former owner's nodes keep what they have. From
    // here the rows go to nobody any more.
    for row in &old {
        assert!(
            !statements(one, row).await.is_empty(),
            "nothing is withdrawn"
        );
        assert_eq!(served(one, row, &w.n1).await, MayReceive::No);
        for (it, _) in statements(one, row).await {
            assert_eq!(
                served(one, &it, &w.z).await,
                MayReceive::No,
                "its key grants too"
            );
        }
    }
    // Looking at everything again opens none of it.
    let full = one.agent_graph_sync(true).await.expect("a full sync");
    assert_eq!((full.shown, full.of_another_owner), (0, 0), "{full:?}");
    assert_eq!(says(one, "user/1").await, None);

    put(one, "user/1", json!({"n": 10})).await;
    assert_eq!(says(one, "user/1").await, Some(json!({"n": 10})));
    let new = versions(one, "user/1").await.head_ids();
    assert_eq!(served(one, &new[0], &w.z).await, MayReceive::Yes);
    assert_eq!(served(one, &new[0], &w.n1).await, MayReceive::No);
    assert!(quiet(&sync_all(one).await));
    assert_eq!(says(one, "user/1").await, Some(json!({"n": 10})));
}

/// The host writes before it syncs: what it read is the former owner's, so the
/// write is refused and the node is gone.
async fn a_write_before_the_sync_carries_nothing_over(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, w) = (t.one(), &t.w);
    keeps_some(&t).await;
    let old = node(one, "user/1").await.expect("the node");
    let had = old.version;
    ends_the_binding(&t, scene_clock::now_ms()).await;
    let now = scene_clock::now_ms();
    hold(one, &owns(&w.q, &w.a, BindingScope::SelfScope, now).await).await;
    assert!(is_conflict(one.agent_graph_put_node(old, had).await));
    assert_eq!(says(one, "user/1").await, None);
}

/// A device of the owner's, with a store of its own and content keys, and the
/// way between it and the first place.
struct Phone<'a> {
    t: &'a Two,
    wire: Wire,
}

impl<'a> Phone<'a> {
    async fn of(t: &'a Two) -> Self {
        let (w, d) = (&t.w, &t.w.d);
        // Without a record of its own making: that would found a person's list.
        for of in [&w.p, &w.n1, &w.n2] {
            hold(&d.engine, std::slice::from_ref(&of.record)).await;
        }
        hold(&d.engine, &w.records().await[7..11]).await;
        let (x, m) = content_keys(&d.engine).await;
        add_device_with(t.one(), &w.p, d, 600, true, None, Some((&x, &m))).await;
        Self {
            t,
            wire: Wire::default(),
        }
    }

    fn store(&self) -> &'a Engine {
        &self.t.w.d.engine
    }

    /// What it and the first place have for each other crosses.
    async fn cross(&mut self) {
        let w = &self.t.w;
        let [a, b] = [(self.t.one(), &w.n1), (self.store(), &w.n2)]
            .map(|(store, node)| Place { store, node });
        self.wire.meet(a, b).await;
    }

    async fn all(&self) -> OwnersRecords {
        let read = self.store().owner_agent_records(&self.t.w.a.pen.iss).await;
        read.expect("the owner reads")
    }

    /// The names of the records it reads something in.
    async fn names(&self) -> Vec<String> {
        let all = self.all().await.records.into_iter();
        all.filter(|(_, v)| !v.heads.is_empty())
            .map(|r| r.0)
            .collect()
    }

    async fn says(&self, name: &str, what: &str) -> bool {
        let of = self
            .store()
            .owner_agent_record_read(&self.t.w.a.pen.iss, name);
        let versions = of.await.expect("the owner reads");
        let holds = |c: &[u8]| c.windows(what.len()).any(|w| w == what.as_bytes());
        versions.heads.iter().any(|v| holds(&v.content))
    }
}

fn named(id: &str) -> String {
    format!("graph/node/LOCAL/{id}")
}

/// **The owner's own device reads what the agent keeps**, by either place, also
/// what was kept before the device was there. It is no place of the agent, it
/// keeps nothing of the reading, and what the agent forgets is gone from it.
/// Nobody else reads any of it.
async fn the_owners_device_reads_what_the_agent_keeps(on: On<'_>) {
    let t = Two::new(on).await;
    put(t.one(), "user/1", json!({"name": "Quagga"})).await;
    t.meet().await;
    let mut phone = Phone::of(&t).await;
    phone.cross().await;
    let before = phone.all().await;
    assert!(before.records.is_empty() && before.sealed > 0, "{before:?}");

    let done = sync_all(t.one()).await;
    assert!(done.given > 0, "{done:?}");
    assert_eq!(done.places, Some(2), "a device is no place: {done:?}");
    phone.cross().await;
    assert_eq!(phone.all().await.sealed, 0);
    assert_eq!(phone.names().await, [named("user/1")]);
    assert!(phone.says(&named("user/1"), "Quagga").await);
    assert!(quiet(&sync_all(t.one()).await), "it is given once");

    // What is kept from now on, by either place.
    put(t.one(), "user/1", json!({"name": "Okapi"})).await;
    put(t.two(), "user/2", json!({"name": "Bongo"})).await;
    let own = t.one().agent_record_put(OWN, b"one", &[]).await;
    own.expect("the record is put");
    t.meet().await;
    phone.cross().await;
    assert!(phone.says(&named("user/1"), "Okapi").await);
    assert!(!phone.says(&named("user/1"), "Quagga").await);
    assert!(phone.says(OWN, "one").await);
    scene_clock_passes(&t).await;
    phone.cross().await;
    assert!(phone.says(&named("user/2"), "Bongo").await);

    // It writes none of it, and nobody else reads it.
    let put = put_any(phone.store(), "user/3", json!({"n": 3})).await;
    assert!(!put.recorded, "{put:?}");
    // Not even how much there is, where the rows are held.
    let q = &t.w.q;
    t.knows_the_nodes(q).await;
    let [a, b] =
        [(t.one(), &t.w.n1), (&q.engine, &t.w.n2)].map(|(store, node)| Place { store, node });
    Wire::default().meet(a, b).await;
    let row = versions(t.one(), "user/1").await.head_ids()[0];
    assert!(
        !statements(&q.engine, &row).await.is_empty(),
        "it has the row"
    );
    let other = q.engine.owner_agent_records(&t.w.a.pen.iss).await;
    assert_eq!(other.expect("a read"), OwnersRecords::default());

    assert!(forget(t.one(), "user/1").await);
    phone.cross().await;
    assert!(!phone.names().await.contains(&named("user/1")));
    for word in ["Quagga", "Okapi"] {
        assert_eq!(has(phone.store(), word).await, NOTHING, "{word}");
    }
}

/// The places bring their graphs to the records, and the keys go to whom they
/// are owed.
async fn scene_clock_passes(t: &Two) {
    t.meet().await;
    sync_all(t.two()).await;
    sync_all(t.one()).await;
    t.meet().await;
}

/// **What the owner takes away is gone in every place**, also what a place that
/// had not heard of it wrote of it meanwhile. The owner changes nothing else.
async fn the_owner_takes_a_record_away_for_good(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, two) = (t.one(), t.two());
    put(one, "user/1", json!({"name": "Quagga"})).await;
    put(one, "user/2", json!({"name": "Bongo"})).await;
    t.meet().await;
    let mut phone = Phone::of(&t).await;
    sync_all(one).await;
    phone.cross().await;

    let name = named("user/1");
    let gone = phone
        .store()
        .owner_agent_record_withdraw(&t.w.a.pen.iss, &name);
    assert!(gone.await.expect("the owner takes it away") > 0);
    // The second place has not heard of it.
    put(two, "user/1", json!({"name": "Quagga", "seen": "Okapi"})).await;
    phone.cross().await;
    sync_all(one).await;
    assert_eq!(says(one, "user/1").await, None);
    t.meet().await;
    for e in [one, two] {
        assert_eq!(says(e, "user/1").await, None);
        assert_eq!(says(e, "user/2").await, Some(json!({"name": "Bongo"})));
        for word in ["Quagga", "Okapi"] {
            assert_eq!(has(e, word).await, NOTHING, "{word}");
        }
    }
    // The agent may write of it again.
    put(two, "user/1", json!({"name": "Eland"})).await;
    t.meet().await;
    assert_eq!(says(one, "user/1").await, Some(json!({"name": "Eland"})));
}

/// **The agent's profile goes with it to another owner** (CC 3.3.6): the content
/// its owner approved, which a counted link of its chain names by digest. Not
/// what no link names, nor what one names whose approval is not held.
async fn the_profile_goes_to_another_owner(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, w) = (t.one(), &t.w);
    let kept: [(&str, &[u8]); 3] = [
        ("profile/1", b"calm, and curious"),
        ("profile/draft", b"never asked for"),
        ("profile/2", b"asked for, no answer held"),
    ];
    for (name, content) in kept {
        let put = one.agent_record_put(name, content, &[]).await;
        put.expect("the record is put");
    }
    let binding = id_of(&w.agent_bound().await[0]).0;
    let cell = DeferralCell::Steward;
    let mut prev = None;
    for (name, content) in [kept[0], kept[2]] {
        let ts = scene_clock::now_ms();
        let digest: [u8; 32] = Sha256::digest(content).into();
        let d = deferral_request_citing(&w.a.pen, name, &[7; 32], cell, ts, &[]);
        let request = sign(&w.a, &d.expect("request")).await;
        let answer = DeferralAnswer::Approved {
            amendment_digest: Some(&digest),
        };
        let (agent, of) = (&w.a.pen.iss, id_of(&request).0);
        let head = Some(&binding);
        let d = deferral_response(&w.p.pen, agent, &of, head, name, answer, cell, ts + 1);
        let response = sign(&w.p, &d.expect("response")).await;
        let by = id_of(&response).0;
        let d = identity_amendment(&w.a.pen, &digest, &by, prev.as_ref(), cell, ts + 2);
        let change = sign(&w.a, &d.expect("amendment")).await;
        prev = Some(id_of(&change).0);
        let rows = if name == "profile/1" {
            vec![request, response, change]
        } else {
            vec![request, change]
        };
        hold(one, &rows).await;
    }
    put(one, "user/1", json!({"n": 1})).await;

    ends_the_binding(&t, scene_clock::now_ms()).await;
    let now = scene_clock::now_ms();
    let by_q = owns(&w.q, &w.a, BindingScope::SelfScope, now).await;
    hold(one, &by_q).await;
    let done = sync_all(one).await;
    assert_eq!((done.taken_over, done.of_another_owner), (1, 3), "{done:?}");
    let read = async |name: &str| {
        let versions = one.agent_record_read(name).await.expect("a read");
        let heads = versions.heads.into_iter();
        heads.map(|v| (v.row, v.content)).collect::<Vec<_>>()
    };
    let profile = read(kept[0].0).await;
    assert_eq!(profile.len(), 1);
    assert_eq!(profile[0].1, kept[0].1);
    assert_eq!(served(one, &profile[0].0, &w.z).await, MayReceive::Yes);
    assert!(read(kept[1].0).await.is_empty());
    assert!(read(kept[2].0).await.is_empty());
    assert_eq!(says(one, "user/1").await, None);
    assert!(quiet(&sync_all(one).await));
}

/// The former owner's device goes on reading what it was given, and is given
/// nothing of what the agent keeps for another owner.
async fn a_former_owner_keeps_what_they_had(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, w) = (t.one(), &t.w);
    let mut phone = Phone::of(&t).await;
    put(one, "user/1", json!({"name": "Quagga"})).await;
    phone.cross().await;
    assert!(phone.says(&named("user/1"), "Quagga").await);
    ends_the_binding(&t, scene_clock::now_ms()).await;
    phone.cross().await;
    let now = scene_clock::now_ms();
    let by_q = owns(&w.q, &w.a, BindingScope::SelfScope, now).await;
    hold(one, &by_q).await;
    sync_all(one).await;
    let new = put_any(one, "user/2", json!({"name": "Okapi"})).await;
    assert!(new.recorded, "{new:?}");
    phone.cross().await;
    assert_eq!(phone.names().await, [named("user/1")]);
    assert!(phone.says(&named("user/1"), "Quagga").await);
}

/// The statement of a held row.
async fn statement(e: &Engine, row: &RowId) -> Vec<u8> {
    let voices = e.federation_directory().edition2_voices(row).await;
    voices.expect("the row").remove(0)
}

/// A withdrawal the agent signed says nothing of the record: the version that
/// replaced what it withdraws can still be on its way.
async fn a_withdrawal_alone_takes_nothing_from_the_graph(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, two, a) = (t.one(), t.two(), &t.w.a);
    for id in ["user/1", "user/2"] {
        put(one, id, json!({"n": 1})).await;
    }
    t.meet().await;
    let binding = id_of(&t.w.agent_bound().await[0]);
    let mut second = Vec::new();
    for id in ["user/1", "user/2"] {
        let first = versions(one, id).await.head_ids()[0];
        put(one, id, json!({"n": 2})).await;
        let last = versions(one, id).await.head_ids()[0];
        second.extend(statements(one, &last).await);
        let first = statement(one, &first).await;
        let gone = withdraw_by_hand_as(a, &a.pen, a, &first, &binding.0).await;
        arrives(two, &t.w.n1, &[(id_of(&gone), gone)]).await;
    }
    assert!(quiet(&sync(two).await));
    assert!(quiet(&sync_all(two).await));
    for id in ["user/1", "user/2"] {
        let v = versions(two, id).await;
        assert_eq!((v.standing, v.head_ids()), (Standing::Unknown, vec![]));
        assert_eq!(says(two, id).await, Some(json!({"n": 1})));
    }
    // Forgotten here before the newer version comes, it stays forgotten.
    assert!(forget(two, "user/2").await);
    arrives(two, &t.w.n1, &second).await;
    assert_eq!(sync(two).await.shown, 1);
    assert_eq!(says(two, "user/1").await, Some(json!({"n": 2})));
    assert_eq!(says(two, "user/2").await, None);
    assert!(is_forgotten(two, "user/2").await);
}

/// What the agent's owner withdraws of its records goes from both places, with
/// the older versions it had replaced: none of them comes back.
async fn what_the_owner_takes_away_goes_from_both(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, two, w) = (t.one(), t.two(), &t.w);
    put(one, "user/1", json!({"name": "Quagga"})).await;
    put(one, "user/1", json!({"name": "Quagga", "n": 1})).await;
    t.meet().await;
    let last = versions(one, "user/1").await.head_ids()[0];
    assert_eq!(versions(two, "user/1").await.replaced.len(), 1);
    let last = statement(one, &last).await;
    let binding = id_of(&w.agent_bound().await[0]);
    let gone = withdraw_by_hand_as(&w.p, &w.p.pen, &w.a, &last, &binding.0).await;
    hold(one, &[gone]).await;
    t.meet().await;
    for e in [one, two] {
        assert_eq!(says(e, "user/1").await, None);
        assert_eq!(has(e, "Quagga").await, NOTHING);
        assert_eq!(has(e, "user/1").await, NOTHING);
    }
    // The agent may write of it again.
    put(two, "user/1", json!({"name": "Okapi"})).await;
    t.meet().await;
    assert_eq!(says(one, "user/1").await, Some(json!({"name": "Okapi"})));
}

/// A node one place still has from before there were records, and that the agent
/// has forgotten elsewhere since, is not brought back when its host puts what
/// it keeps again.
async fn what_was_forgotten_elsewhere_is_not_put_again(on: On<'_>) {
    let t = Two::unowned(on).await;
    let (one, two) = (t.one(), t.two());
    for e in [one, two] {
        put_any(e, "user/1", json!({"name": "Quagga"})).await;
    }
    t.owned().await;
    t.adds_second(ADDED).await;
    t.meet().await;
    put(one, "user/1", json!({"name": "Quagga"})).await;
    assert!(forget(one, "user/1").await);
    t.meet().await;
    // Place two never had a record of it, and cannot tell which node it is.
    let before = node(two, "user/1").await.expect("as it was");
    let version = before.version;
    let again = two.agent_graph_put_node(before, version).await;
    assert!(is_conflict(again), "the agent has forgotten it");
    assert_eq!(says(two, "user/1").await, None);
    assert_eq!(has(two, "Quagga").await, NOTHING);
    // What is written of it from now on stands.
    put(two, "user/1", json!({"name": "Okapi"})).await;
    t.meet().await;
    assert_eq!(says(one, "user/1").await, Some(json!({"name": "Okapi"})));
}

/// A device of the owner's ends the second key: what that wrote goes. Then the
/// owner ends the device and does not stand by what it signed: the key is not
/// ended, and what it wrote is back. Both come as rows about the owner's keys,
/// not the agent's.
async fn what_an_end_took_is_back_when_the_end_falls(on: On<'_>) {
    let t = Two::new(on).await;
    let (one, two, w) = (t.one(), t.two(), &t.w);
    add_device_at(one, &w.p, &w.d, 600, true, None).await;
    put(two, "user/1", json!({"n": 1})).await;
    t.meet().await;
    assert_eq!(says(one, "user/1").await, Some(json!({"n": 1})));

    let now = scene_clock::now_ms();
    let device = as_identity(&w.d, &w.p);
    let by = (&w.d, &device);
    let end = end_key_trusting(one, by, &w.a, &w.a2, Some(&[]), now).await;
    hold(one, &end.expect("the owner's device ends the key")).await;
    assert_eq!(sync(one).await.deleted, 1);
    assert_eq!(says(one, "user/1").await, None);

    let end = evict_device(
        &w.p.pen,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &w.p.pen.iss,
            occurrence_key_id: &w.d.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: now,
            effective_at_ms: now,
            head: &id_of(&w.p.record).0,
            further_heads: &[],
            cites: &[id_of(&w.agent_bound().await[0]).0],
            trusted_through: &[],
            asserted_at_ms: now,
        },
    );
    hold(one, &[sign(&w.p, &end.expect("the owner's end")).await]).await;
    assert_eq!(sync(one).await.shown, 1);
    assert_eq!(says(one, "user/1").await, Some(json!({"n": 1})));
}

/// A home of the agent's starts again with its key and an empty store: it was
/// started over, or was given another database. It sets itself up as new before
/// it hears of the agent. None of that stands against what the agent says: not
/// in the other place, which is the first to hear of it, and not in its own.
/// What the agent has nothing of is added. It reads again what it wrote before,
/// and goes on as a place like any other.
///
/// What is changed in it before it hears of the agent stands where it is a
/// further place, which knows that it is one; the home with the agent's own
/// first key takes itself for a new agent.
async fn a_home_starts_again(on: On<'_>, first: bool) {
    let t = Two::new(on).await;
    let w = &t.w;
    let (gone, stays) = if first {
        (t.one(), t.two())
    } else {
        (t.two(), t.one())
    };
    put(t.one(), "channel/1", json!({"name": "garden"})).await;
    t.meet().await;
    let datum = json!({"name": "Datum", "purpose": "to moderate", "learned": 7});
    put(gone, "agent/identity", datum).await;
    put(gone, "config:limit", json!({"value": 10})).await;
    put(gone, "config:tone", json!({"value": "warm"})).await;
    put(gone, "user/1", json!({"name": "Ada"})).await;
    t.meet().await;
    put(stays, "config:limit", json!({"value": 12})).await;
    t.meet().await;

    let (seed, node, other) = if first {
        (0x16, &w.n1, &w.n2)
    } else {
        (0x17, &w.n2, &w.n1)
    };
    let again = typed_person(seed, M, "agent").await;
    let e = &again.engine;
    t.knows_the_nodes(&again).await;
    let unowned = put_any(e, "user/1", json!({"name": "nobody"})).await;
    assert_eq!(unowned.reason, Some("agent_without_owner"));
    hold(e, std::slice::from_ref(&w.a.record)).await;
    hold(e, &w.agent_bound().await).await;
    t.states_at(e, &again, scene_clock::now_ms()).await;
    let new = json!({"name": "New", "purpose": "to be set", "made_by": "setup"});
    put(e, "agent/identity", new).await;
    put(e, "config:limit", json!({"value": 3})).await;
    for tone in ["plain", "loud"] {
        put(e, "config:tone", json!({ "value": tone })).await;
    }
    put(e, "channel/2", json!({"name": "home"})).await;

    let is_the_agent = async |at: &Engine| {
        let datum = json!({
            "name": "Datum", "purpose": "to moderate", "learned": 7, "made_by": "setup",
        });
        assert_eq!(says(at, "agent/identity").await, Some(datum));
        assert_eq!(says(at, "config:limit").await, Some(json!({"value": 12})));
        let tone = if first { "warm" } else { "loud" };
        assert_eq!(
            says(at, "config:tone").await,
            Some(json!({ "value": tone }))
        );
        assert_eq!(says(at, "channel/2").await, Some(json!({"name": "home"})));
    };
    let mut wire = Wire::default();
    let here = Place { store: e, node };
    let there = Place {
        store: stays,
        node: other,
    };
    wire.meet(here, there).await;
    // Now it knows whom to give the keys of what it wrote.
    sync(e).await;
    wire.meet(here, there).await;
    sync(stays).await;
    is_the_agent(stays).await;
    bring_together(&mut wire, (e, node), (stays, other)).await;
    for at in [e, stays] {
        is_the_agent(at).await;
        assert_eq!(sync_all(at).await.sealed, 0);
    }
    // It puts again only now what it had before anybody owned the agent there.
    let as_it_is = says(e, "user/1").await.expect("the node");
    put(e, "user/1", as_it_is).await;

    put(e, "config:limit", json!({"value": 20})).await;
    bring_together(&mut wire, (e, node), (stays, other)).await;
    for at in [e, stays] {
        assert_eq!(says(at, "config:limit").await, Some(json!({"value": 20})));
        assert_eq!(versions(at, "config:limit").await.heads.len(), 1);
        assert_eq!(says(at, "user/1").await, Some(json!({"name": "Ada"})));
        assert_eq!(sync_all(at).await.unrecorded, 0);
    }
}

async fn the_first_home_starts_again(on: On<'_>) {
    a_home_starts_again(on, true).await;
}

async fn a_further_home_starts_again(on: On<'_>) {
    a_home_starts_again(on, false).await;
}

/// Two processes on one database, as an agent ran twice before there were
/// records: a key each, one graph. Until their owner makes them one agent they
/// are two, each with records of its own of what is in the graph. What one
/// changed stands when the other puts the node again, also what it took away;
/// and what one forgets, the other forgets too. Then they are one, and nothing
/// that either did is lost.
async fn two_agents_on_one_graph(on: On<'_>) {
    let t = Two::apart(on).await;
    let (one, two) = (t.one(), t.two());
    let (a, a2) = (&t.w.a.pen.iss, &t.w.a2.pen.iss);
    // One that has no owner yet keeps no records, and has the other forget.
    put(one, "user/0", json!({"name": "Ada"})).await;
    sync_all(one).await;
    assert!(forget(two, "user/0").await);
    sync(one).await;
    assert_eq!(says(one, "user/0").await, None);
    assert!(is_forgotten(one, "user/0").await);

    let bound = owns(&t.w.p, &t.w.a2, BindingScope::SelfScope, BOUND).await;
    hold(two, &bound).await;
    let sync_both = async || {
        for (e, agent) in [(one, a), (two, a2)] {
            assert_eq!(sync_all(e).await.agent.as_ref(), Some(agent));
        }
    };
    let ada = json!({"name": "Ada", "seen": 1});
    for id in ["user/1", "user/2", "user/3", "user/4"] {
        put(one, id, ada.clone()).await;
        put(two, id, ada.clone()).await;
    }
    for e in [one, two] {
        assert!(put_edge(e, "user/1", "user/2").await.recorded);
    }

    put(two, "user/1", json!({"seen": 2})).await;
    sync_both().await;
    put(one, "user/1", json!({"seen": 2})).await;
    assert_eq!(says(two, "user/1").await, Some(json!({"seen": 2})));

    assert!(forget(one, "user/2").await);
    sync_both().await;
    for e in [one, two] {
        assert_eq!(says(e, "user/2").await, None);
        assert_eq!(edges(e, "user/1").await, NOTHING);
        assert!(is_forgotten(e, "user/2").await);
    }

    // Forgotten and made again before the other has heard of it, which hears
    // of it by a sync or when it puts the node.
    assert!(forget(two, "user/3").await);
    put(two, "user/3", json!({"seen": 3})).await;
    assert_eq!(sync(one).await.failed, 0);
    assert!(forget(two, "user/4").await);
    put(one, "user/4", json!({"seen": 4})).await;
    sync_both().await;
    for (id, now) in [
        ("user/3", json!({"seen": 3})),
        ("user/4", json!({"seen": 4})),
    ] {
        assert_eq!(says(one, id).await, Some(now.clone()));
        put(one, id, now.clone()).await;
        put(two, id, now.clone()).await;
        assert_eq!(says(one, id).await, Some(now));
    }

    // The first agent runs elsewhere as well, and forgets there.
    let third = typed_person(0x19, M, "agent").await;
    let far = &third.engine;
    t.knows_the_nodes(&third).await;
    hold(far, std::slice::from_ref(&t.w.a.record)).await;
    t.states(&third, scene_clock::now_ms()).await;
    let mut wire = Wire::default();
    bring_together(&mut wire, (one, &t.w.n1), (far, &t.w.n2)).await;
    assert_eq!(says(far, "user/4").await, Some(json!({"seen": 4})));
    assert!(forget(far, "user/4").await);
    bring_together(&mut wire, (one, &t.w.n1), (far, &t.w.n2)).await;
    assert_eq!(says(two, "user/4").await, None);
    sync_both().await;
    for e in [one, two] {
        assert!(is_forgotten(e, "user/4").await);
    }

    // What the second agent did last, the first has no record of.
    put(two, "user/1", json!({"seen": 5})).await;
    put(two, "user/5", ada.clone()).await;
    t.adds_second(scene_clock::now_ms()).await;
    assert_eq!(sync(two).await.agent.as_ref(), Some(a));
    let now = [
        ("user/1", json!({"seen": 5})),
        ("user/3", json!({"seen": 3})),
        ("user/5", ada),
    ];
    for (id, _) in &now {
        let as_it_is = says(two, id).await.expect("the node");
        put(two, id, as_it_is).await;
    }
    for (id, now) in now {
        for e in [one, two] {
            assert_eq!(sync_all(e).await.unrecorded, 0);
            assert_eq!(says(e, id).await, Some(now.clone()));
            assert_eq!(versions(e, id).await.heads.len(), 1);
        }
    }
    assert!(forget(two, "user/5").await);
    assert!(is_forgotten(one, "user/5").await);
}

/// Each story in memory, and those that ask most of the store on PostgreSQL
/// too, where `CIRIS_PERSIST_TEST_PG_URL` names a server.
macro_rules! stories {
    (in_memory: $($story:ident)* ; on_postgres: $($on_pg:ident)*) => {
        mod in_memory {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
                async fn $story() {
                    super::$story(super::SQLITE).await;
                }
            )*
        }
        #[cfg(feature = "postgres")]
        mod on_postgres {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
                async fn $on_pg() {
                    super::on_databases(|[a, b]| async move {
                        super::$on_pg([&a, &b]).await;
                    })
                    .await;
                }
            )*
        }
    };
}

stories! {
    in_memory:
    what_one_place_keeps_the_other_has
    a_sync_says_which_nodes_it_changed
    a_sync_that_fails_names_what_it_changed
    edits_made_apart_come_together
    what_one_place_forgets_goes_from_both
    an_edit_that_did_not_know_of_it_is_forgotten_too
    a_version_that_comes_after_the_forgetting_is_not_kept
    a_new_key_is_given_what_is_kept_and_an_ended_one_nothing
    what_an_ended_key_wrote_stays_with_the_agent
    what_an_end_does_not_hold_good_goes
    edges_come_and_go_with_their_nodes
    edges_of_a_node_without_a_record_go_with_it
    a_graph_from_before_becomes_records
    a_new_place_does_not_make_the_agent_new
    a_place_that_was_an_agent_of_its_own_joins
    a_place_that_left_comes_again
    a_write_that_did_not_read_the_last_is_refused
    what_is_too_large_stays_here
    a_record_of_the_hosts_own
    everything_offered_again_changes_nothing
    an_agent_bound_anew_by_its_owner_keeps_what_it_knows
    another_owner_gets_nothing_the_agent_kept
    a_write_before_the_sync_carries_nothing_over
    the_owners_device_reads_what_the_agent_keeps
    the_owner_takes_a_record_away_for_good
    a_former_owner_keeps_what_they_had
    the_profile_goes_to_another_owner
    a_withdrawal_alone_takes_nothing_from_the_graph
    what_the_owner_takes_away_goes_from_both
    what_was_forgotten_elsewhere_is_not_put_again
    what_an_end_took_is_back_when_the_end_falls
    the_first_home_starts_again
    a_further_home_starts_again
    ;
    on_postgres:
    edits_made_apart_come_together
    what_one_place_forgets_goes_from_both
    a_version_that_comes_after_the_forgetting_is_not_kept
    a_new_key_is_given_what_is_kept_and_an_ended_one_nothing
    what_an_ended_key_wrote_stays_with_the_agent
    edges_come_and_go_with_their_nodes
    a_graph_from_before_becomes_records
    a_new_place_does_not_make_the_agent_new
    a_place_that_was_an_agent_of_its_own_joins
    a_place_that_left_comes_again
    a_record_of_the_hosts_own
    what_the_owner_takes_away_goes_from_both
    the_first_home_starts_again
    an_agent_bound_anew_by_its_owner_keeps_what_it_knows
    another_owner_gets_nothing_the_agent_kept
    the_owners_device_reads_what_the_agent_keeps
    the_owner_takes_a_record_away_for_good
}

mod on_one_database {
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_agents_on_one_sqlite_file() {
        let home = tempfile::tempdir().expect("a folder");
        let dsn = format!("sqlite:///{}", home.path().join("agent.db").display());
        super::two_agents_on_one_graph([&dsn, &dsn]).await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_agents_on_one_postgres() {
        super::on_databases(|[one, _]| async move {
            super::two_agents_on_one_graph([&one, &one]).await;
        })
        .await;
    }
}

/// Run a story on two databases of its own.
#[cfg(feature = "postgres")]
async fn on_databases<F>(story: impl FnOnce([String; 2]) -> F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let Some((admin, names, dsns)) = erase_scene::pg_dbs(2).await else {
        eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
        return;
    };
    let dsns = dsns.try_into().expect("two databases");
    let told = tokio::spawn(story(dsns)).await;
    erase_scene::drop_dbs(&admin, names).await;
    told.expect("the story on PostgreSQL");
}
