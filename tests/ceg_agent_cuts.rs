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
use ciris_persist::graph::GraphScope;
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
