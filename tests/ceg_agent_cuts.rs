//! The power goes while an agent's records and its graph are written, and while a steward's purge is carried out and closed
//! (CIRISPersist#1389, `design/ceg-store/step2/CUTS.md`). As `ceg_door_cuts.rs`, in a file of its own: it moves the clock.
#![cfg(all(feature = "ceg-under-test", feature = "cirisgraph"))]

#[path = "common/agent_places.rs"]
#[allow(unused_imports)]
mod agent_places;
#[path = "common/agent_scene.rs"]
#[allow(unused_imports)]
mod agent_scene;
#[path = "common/door_cuts.rs"]
mod door_cuts;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;
#[path = "common/scene_clock.rs"]
mod scene_clock;

use agent_places::*;
use ceg_store::sim::SimFiles;
use ciris_persist::federation::at_rest_cascade::ContentMasterRow;
use ciris_persist::federation::BlobStorage;
use ciris_persist::graph::{GraphScope, GraphService};
use ciris_persist::{BackendDispatch, Engine};
use door_cuts::*;
use serde_json::json;

const M: &str = "ceg::memory:";

/// The agent's second place, as its host starts it.
fn place() -> Start {
    Box::new(|address| {
        Box::pin(async move {
            erase_scene::typed_person(0x17, &address, "agent")
                .await
                .engine
        })
    })
}

fn put_node(words: &'static str) -> Door {
    Box::new(move |e| {
        Box::pin(async move {
            let version = node(e, "user/1").await.map_or(0, |n| n.version);
            let new = a_node("user/1", json!({ "words": words }), scene_clock::now());
            let put = e.agent_graph_put_node(new, version).await;
            format!("{:?}", put.map(|p| (p.version, p.recorded)))
        })
    })
}

fn sync() -> Door {
    Box::new(|e| {
        Box::pin(async move {
            format!(
                "{:?}",
                e.agent_graph_sync(true)
                    .await
                    .map(|s| (s.failed, s.unrecorded))
            )
        })
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agents_node() {
    let files = SimFiles::new().deletes_are_safe();
    let named = Named::new(&files);
    let t = Two::new([M, &named.address()]).await;
    let one = put_node("WORDS-OF-ONE");
    one(t.one()).await;
    t.meet().await;
    let copy = files.disk();
    drop(t);
    let fresh = || SimFiles::from_disk(copy.clone(), true);
    let forget: Door = Box::new(|e| {
        Box::pin(async move {
            format!(
                "{:?}",
                e.agent_graph_forget_node("user/1", GraphScope::Local).await
            )
        })
    });
    let (put, again) = (put_node("OTHER-WORDS"), sync());
    let sweep_and_sync: Door = Box::new(|e| {
        Box::pin(async move {
            let swept = e.withdrawal_sweep().await.map(|_| ());
            let synced = e.agent_graph_sync(true).await.map(|s| s.failed);
            format!("{swept:?} {synced:?}")
        })
    });
    let all_three: Door = Box::new(|e| {
        Box::pin(async move {
            let forgot = e.agent_graph_forget_node("user/1", GraphScope::Local).await;
            let swept = e.withdrawal_sweep().await.map(|_| ());
            let synced = e.agent_graph_sync(true).await.map(|s| s.failed);
            format!("{forgot:?} {swept:?} {synced:?}")
        })
    });
    cut(
        "a node is put",
        &fresh(),
        &place(),
        &[],
        &put,
        &[("a sync", &again)],
    )
    .await
    .is(
        &[
            "replace_at_rest_grant",
            "put_edition2_statement",
            "agent_record_note",
            "put_edition2_statement",
            "agent_record_granted",
            "graph upsert_node",
            "set_agent_record_view",
        ],
        &[("+1 BLOB_GRANT", "+1-1 AGENT_NOTES, +1-1 AGENT_NOTES_GIVEN, +1-1 AGENT_NOTES_NAMED, +1-1 AGENT_VIEWS, +1 BLOB_GRANT, +1-1 file:.version, +1-1 key_grant:.axis")],
    );
    cut(
        "a node is forgotten",
        &fresh(),
        &place(),
        &[&put],
        &forget,
        &[
            ("the sweep and a sync", &sweep_and_sync),
            ("the door again, the sweep and a sync", &all_three),
        ],
    )
    .await
    .is(
        &[
            "replace_at_rest_grant",
            "put_edition2_statement",
            "agent_record_note",
            "put_edition2_statement",
            "agent_record_granted",
            "put_edition2_statement",
            "drop_erased_row",
            "put_edition2_statement",
            "drop_erased_row",
            "graph delete_node",
            "set_agent_record_view",
            "agent_record_gone",
            "agent_record_gone",
        ],
        // a key of bytes that never came, and one version more that says "forgotten"
        &[("+1 BLOB_GRANT", "+1-1 AGENT_NOTES, +1-1 AGENT_NOTES_GIVEN, +1-1 AGENT_NOTES_NAMED, +1-1 AGENT_VIEWS, +1 BLOB_GRANT, +2-2 ROW_STUBS, +3-3 file:.version, +1-1 key_grant:.axis"), ("+1 BLOB_GRANT, +1 file:.version", "+1-1 AGENT_NOTES, +1-1 AGENT_NOTES_GIVEN, +1-1 AGENT_NOTES_NAMED, +1-1 AGENT_VIEWS, +1 BLOB_GRANT, +2-2 ROW_STUBS, +3-2 file:.version, +1-1 key_grant:.axis")],
    );
    cut("a sync", &fresh(), &place(), &[], &again, &[])
        .await
        .is(&[], &[]);
}

/// A disk with an agent's records and a graph that takes more than one change to rename, whose content master was lost; and the copy
/// that the host had of the master, with its record.
async fn without_its_master(words: usize) -> (SimFiles, ContentMasterRow, Vec<u8>) {
    let files = SimFiles::new().deletes_are_safe();
    let named = Named::new(&files);
    let t = Two::new([M, &named.address()]).await;
    let (one, two) = (t.one(), t.two());
    for id in ["user/1", "user/2", "user/3"] {
        put(one, id, json!({"of": id})).await;
    }
    put_edge(one, "user/1", "user/2").await;
    t.meet().await;
    assert!(forget(two, "user/3").await);
    for n in 0..words {
        let id = format!("word/{n}");
        put_unrecorded(two, a_node(&id, json!({"of": id}), scene_clock::now()), 0).await;
    }
    let BackendDispatch::Ceg(ceg) = two.backend() else {
        panic!("the new store")
    };
    let copy = ceg.load_or_init_content_master_row().await.expect("a key");
    let tests = ceg.for_tests();
    let record = tests.fact("CONTENT_MASTER", &[0]).await.expect("read");
    let record = record.expect("a record");
    tests
        .delete_fact("CONTENT_MASTER", &[0])
        .await
        .expect("gone");
    drop(t);
    let mut disk = files.disk();
    disk.0
        .insert("facts-lost".into(), std::sync::Arc::new(vec![]));
    let files = SimFiles::from_disk(disk, true).deletes_are_safe();
    (files, copy, record)
}

/// **The power goes while the host's order for new content keys makes all names anew.** Until the new master is kept nothing is read:
/// an error, and no "none". Then the host orders again, or brings the old master back, and by either every node, edge and record is
/// found, and what is forgotten goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_names_are_made_anew() {
    const WORDS: usize = 9;
    let here = GraphScope::Local;
    let (files, copy, record) = without_its_master(WORDS).await;
    // whichever master counts now, all is found under it
    async fn all_is_found(e: &Engine) {
        for n in 0..WORDS {
            let id = format!("word/{n}");
            assert_eq!(says(e, &id).await, Some(json!({"of": id})), "{id}");
        }
        for id in ["user/1", "user/2"] {
            assert_eq!(says(e, id).await, Some(json!({"of": id})), "{id}");
            assert_eq!(edges(e, id).await, ["user/1->user/2"]);
            let v = versions(e, id).await;
            assert_eq!(v.heads.len() + v.waiting.len(), 1, "{id}");
        }
    }
    let is_missing = |e: &Engine| !e.store_news().expect("news").keys_missing.is_empty();
    let order: Door = Box::new(move |e| {
        Box::pin(async move {
            if is_missing(e) {
                let BackendDispatch::Ceg(ceg) = e.backend() else {
                    panic!("the new store")
                };
                for id in ["user/1", "word/0", "word/8"] {
                    ceg.get_node(id, here).await.expect_err("no key, no answer");
                }
                e.make_new_content_keys().await.expect("ordered");
            }
            all_is_found(e).await;
            "all is found".into()
        })
    });
    let copy = std::sync::Arc::new((copy, record));
    // the host brings the old one back; or its record reads whole again by itself, and the host brings it back all the same
    let others = [false, true].map(|by_itself| -> Door {
        let copy = copy.clone();
        Box::new(move |e| {
            let copy = copy.clone();
            Box::pin(async move {
                let (copy, record) = &*copy;
                if by_itself && is_missing(e) {
                    let BackendDispatch::Ceg(ceg) = e.backend() else {
                        panic!("the new store")
                    };
                    let tests = ceg.for_tests();
                    let put = tests.put_fact("CONTENT_MASTER", &[0], record);
                    put.await.expect("put");
                }
                let counts = e.bring_back_content_master(copy).await.expect("taken");
                all_is_found(e).await;
                for id in ["user/1", "word/7"] {
                    assert!(forget(e, id).await, "{id}");
                    assert_eq!(says(e, id).await, None);
                }
                format!("it counts: {counts}")
            })
        })
    });
    let start = place();
    cut_drawing(
        "new keys are ordered, and all names made anew",
        &files,
        &start,
        &[],
        &order,
        &[
            ("the old one", &others[0]),
            ("the old one, whole again", &others[1]),
        ],
        &["GRAPH_EDGES", "GRAPH_EDGES_AT", "AGENT_BESIDE"],
    )
    .await
    .is(&["make_new_content_keys"], &[]);
}
