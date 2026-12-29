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

/// A record of the agent's is here and its key is not kept: the first read opens it, and keeps the key for the next time. On a device
/// of the owner's that is so when the record has just come; at the agent's other place only after a loss.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_is_read_for_the_first_time() {
    const NAME: &str = "claim/wakeup/1";
    let new = || SimFiles::new().deletes_are_safe();
    let (second, phone) = (new(), new());
    let (at_second, at_phone) = (Named::new(&second), Named::new(&phone));
    let mut t = Two::new([M, &at_second.address()]).await;
    t.w.d = erase_scene::person(0x18, &at_phone.address()).await;
    let (w, d) = (&t.w, &t.w.d);
    for of in [&w.p, &w.n1, &w.n2] {
        agent_scene::hold(&d.engine, std::slice::from_ref(&of.record)).await;
    }
    agent_scene::hold(&d.engine, &w.records().await[7..11]).await;
    let (x, m) = agent_scene::content_keys(&d.engine).await;
    let keys = Some((&x[..], &m[..]));
    erase_scene::add_device_with(t.one(), &w.p, d, 600, true, None, keys).await;
    let put = t.one().agent_record_put(NAME, b"WORDS-OF-ONE", &[]).await;
    put.expect("the record is put");
    sync()(t.one()).await;
    // The other place reads by what its sync noted, and the sync keeps the key too. So there the key is taken away again, as if its
    // record was lost
    t.meet().await;
    {
        let ciris_persist::BackendDispatch::Ceg(ceg) = t.two().backend() else {
            panic!("not the CEG store");
        };
        let look = everything(t.two());
        let kept: Vec<&String> = look.iter().filter(|l| kind(l) == "BLOB_GRANT").collect();
        assert_eq!(kept.len(), 1, "the key of the one record");
        let key = kept[0].split(' ').nth(2).expect("its place");
        let (key, tests) = (hex::decode(key).expect("hex"), ceg.for_tests());
        let gone = tests.delete_fact("BLOB_GRANT", &key).await;
        gone.expect("gone");
    }
    let at = |store, node| agent_scene::Place { store, node };
    let mut wire = agent_scene::Wire::default();
    wire.meet(at(t.one(), &w.n1), at(&d.engine, &w.n2)).await;
    let agent = w.a.pen.iss.clone();
    let copies = [second.disk(), phone.disk()];
    drop(t);

    let words = |v: &ciris_persist::ask::agent_records::Versions| {
        let read = v.heads.iter().any(|h| h.content == b"WORDS-OF-ONE");
        assert!(read, "whatever a cut left, it is read: {v:?}");
        "read".to_owned()
    };
    let by_the_agent: Door = Box::new(move |e| {
        Box::pin(async move { words(&e.agent_record_read(NAME).await.expect("asked")) })
    });
    let of = agent.clone();
    let one_by_the_owner: Door = Box::new(move |e| {
        let of = of.clone();
        Box::pin(async move { words(&e.owner_agent_record_read(&of, NAME).await.expect("asked")) })
    });
    let all_by_the_owner: Door = Box::new(move |e| {
        let of = agent.clone();
        Box::pin(async move {
            let all = e.owner_agent_records(&of).await.expect("asked");
            let one = all.records.iter().find(|(name, _)| name == NAME);
            words(&one.expect("the record").1)
        })
    });
    let agents = place();
    let owner: Start = Box::new(|address| {
        Box::pin(async move { erase_scene::person(0x18, &address).await.engine })
    });
    let [second, phone] = copies;
    // the key came to the owner's device with the row that grants it, so there is nothing to keep
    let keeps: &[&str] = &["replace_at_rest_grant"];
    for (name, copy, start, door, writes) in [
        ("agent_record_read", &second, &agents, &by_the_agent, keeps),
        (
            "owner_agent_record_read",
            &phone,
            &owner,
            &one_by_the_owner,
            &[],
        ),
        (
            "owner_agent_records",
            &phone,
            &owner,
            &all_by_the_owner,
            &[],
        ),
    ] {
        let files = SimFiles::from_disk(copy.clone(), true);
        cut(name, &files, start, &[], door, &[])
            .await
            .is(writes, &[]);
    }
}
