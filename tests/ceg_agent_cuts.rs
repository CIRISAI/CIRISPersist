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
use std::sync::atomic::{AtomicUsize, Ordering};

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
    // the disks on which: no master is there; the names were half made and the host brought the old one back; or ordered; all were right
    static MET: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];
    let met = |n: usize| MET[n].fetch_add(1, Ordering::Relaxed);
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
                met(0);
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
    // The host brings the old one back. Or its record reads whole again by itself, before the host orders new keys or brings the old one
    // back. Then the names are half made and the news says so, or every one is right. Never neither.
    let other = |by_itself: bool, orders: bool| -> Door {
        let copy = copy.clone();
        Box::new(move |e| {
            let copy = copy.clone();
            Box::pin(async move {
                let (copy, record) = &*copy;
                let BackendDispatch::Ceg(ceg) = e.backend() else {
                    panic!("the new store")
                };
                let half = || {
                    let news = ceg.news().unfinished.into_iter();
                    let mut half = news.filter(|u| u.work == "the names under a content key");
                    half.next().map(|u| u.first.expect("what ends it"))
                };
                if by_itself && is_missing(e) {
                    let tests = ceg.for_tests();
                    let put = tests.put_fact("CONTENT_MASTER", &[0], record);
                    put.await.expect("put");
                    match half() {
                        None => {
                            met(3);
                            all_is_found(e).await;
                        }
                        Some(ended_by) => {
                            met(1 + usize::from(orders));
                            assert!(ended_by.contains("Engine::make_new_content_keys"));
                            for id in ["user/1", "word/0", "word/8"] {
                                let read = ceg.get_node(id, here).await;
                                let why = read.expect_err("no name can be told").to_string();
                                assert!(why.contains("half made"), "{why}");
                            }
                            let read = e.agent_record_read(&of_node("user/1")).await;
                            read.expect_err("no name can be told");
                        }
                    }
                }
                if orders {
                    let half_made = half().is_some();
                    let made = e.make_new_content_keys().await;
                    assert!(made.is_ok() || !half_made, "{made:?}");
                } else {
                    e.bring_back_content_master(copy).await.expect("taken");
                }
                assert_eq!(half(), None);
                all_is_found(e).await;
                for id in ["user/1", "word/7"] {
                    assert!(forget(e, id).await, "{id}");
                    assert_eq!(says(e, id).await, None);
                }
                String::new()
            })
        })
    };
    let others = [other(false, false), other(true, false), other(true, true)];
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
            ("the old one, whole again, and an order", &others[2]),
        ],
        &["GRAPH_EDGES", "GRAPH_EDGES_AT", "AGENT_BESIDE"],
    )
    .await
    .is(&["make_new_content_keys"], &[]);
    // nothing above would fail where no cut had left the names half made
    let met = MET.each_ref().map(|n| n.load(Ordering::Relaxed));
    let enough = met.iter().zip([7, 6, 6, 1]).all(|(n, floor)| *n >= floor);
    assert!(enough, "{met:?}");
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
