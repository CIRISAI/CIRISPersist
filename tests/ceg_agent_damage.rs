//! What an agent keeps, on a disk that damaged some of it: through the engine's doors (`design/ceg-store/step2/AGENT.md`,
//! section 13, CIRISPersist#1389). One byte is changed in the store's file while it is open.
#![cfg(all(feature = "ceg-under-test", feature = "cirisgraph"))]

#[path = "common/agent_places.rs"]
#[allow(unused_imports)]
mod agent_places;
#[path = "common/agent_scene.rs"]
#[allow(unused_imports)]
mod agent_scene;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;
#[path = "common/scene_clock.rs"]
mod scene_clock;

use std::io::{Seek, SeekFrom, Write};

use agent_places::*;
use ciris_persist::engine::BackendDispatch;
use ciris_persist::federation::edition2::emit::family_of_statement;
use ciris_persist::federation::BlobStorage;
use ciris_persist::graph::{GraphScope, GraphService};
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::Engine;
use serde_json::json;

fn ceg(e: &Engine) -> &CegBackend {
    match e.backend() {
        BackendDispatch::Ceg(b) => b,
        _ => panic!("the new store"),
    }
}

/// Damage the facts of this space, or the one with this key. They stay damaged however often they are read.
async fn damage(e: &Engine, space: &str, only: Option<&[u8]>) {
    let t = ceg(e).for_tests();
    let mut keys = t.fact_keys(space).await.unwrap();
    keys.retain(|k| only.is_none_or(|o| o == k));
    assert!(!keys.is_empty(), "nothing is in {space}");
    for key in keys {
        let value = t.fact(space, &key).await.unwrap().expect("a fact");
        for file in std::fs::read_dir(t.folder()).unwrap() {
            let file = file.unwrap();
            if !file.file_name().to_string_lossy().starts_with("own-") {
                continue;
            }
            let bytes = std::fs::read(file.path()).unwrap();
            let found = bytes.windows(value.len()).position(|w| w == value);
            let Some(at) = found.map(|at| at + value.len() / 2) else {
                continue;
            };
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(file.path())
                .unwrap();
            file.seek(SeekFrom::Start(at as u64)).unwrap();
            file.write_all(&[bytes[at] ^ 1]).unwrap();
        }
        t.fact(space, &key).await.expect_err("damaged");
    }
}

/// The facts of this space that can be read, and all.
async fn whole(e: &Engine, space: &str) -> (usize, usize) {
    let t = ceg(e).for_tests();
    let keys = t.fact_keys(space).await.unwrap();
    let mut whole = 0;
    for key in &keys {
        whole += usize::from(t.fact(space, key).await.is_ok());
    }
    (whole, keys.len())
}

/// How often this read said something while a damaged fact was left out. No facts are lost in these scenes.
fn counted(e: &Engine, read: &str) -> u64 {
    ceg(e).for_tests().may_have_lacked(read)
}

/// The kinds that the news names as damaged.
fn named(e: &Engine) -> Vec<&'static str> {
    ceg(e).news().damaged.iter().map(|d| d.kind).collect()
}

/// Two places of the agent on the disk, which both show `user/1`, `user/2` and an edge between them.
async fn scene(home: &std::path::Path) -> Two {
    let at = |n: &str| format!("sqlite:///{}", home.join(n).display());
    let t = Two::new([&at("one"), &at("two")]).await;
    put(t.one(), "user/1", json!({"n": 1})).await;
    put(t.one(), "user/2", json!({"n": 1})).await;
    put_edge(t.one(), "user/1", "user/2").await;
    t.meet().await;
    t
}

async fn put_again(e: &Engine, n: i32) -> Result<(), String> {
    let version = node(e, "user/1").await.map_or(0, |n| n.version);
    let new = a_node("user/1", json!({ "n": n }), scene_clock::now());
    let put = e.agent_graph_put_node(new, version).await;
    put.map(|_| ()).map_err(|e| e.to_string())
}

async fn failed(e: &Engine, full: bool) -> u64 {
    e.agent_graph_sync(full).await.expect("a sync").failed
}

/// The versions of a record cannot be told while a note of one is damaged: no verb touches the record. A full sync opens the
/// rows again and writes the notes anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn damaged_notes_are_mended_by_a_full_sync() {
    let home = tempfile::tempdir().unwrap();
    let t = scene(home.path()).await;
    let two = t.two();
    damage(two, "AGENT_NOTES", None).await;
    let why = put_again(two, 2).await.unwrap_err();
    assert!(why.contains("damaged"), "{why}");
    let forgot = two.agent_graph_forget_node("user/1", GraphScope::Local);
    forgot.await.expect_err("damaged");
    assert_eq!(says(two, "user/1").await, Some(json!({"n": 1})));
    assert_eq!(failed(two, false).await, 0);
    assert_eq!(whole(two, "AGENT_NOTES").await, (0, 3));
    let news = ceg(two).news().damaged;
    assert_eq!((news[0].kind, news[0].met), ("AGENT_NOTES", 3));
    assert!(news[0]
        .mended_by
        .is_some_and(|by| by.starts_with("Engine::agent_graph_sync(true)")));

    assert_eq!(failed(two, true).await, 0);
    assert_eq!(whole(two, "AGENT_NOTES").await, (3, 3));
    put_again(two, 2).await.unwrap();
    assert!(forget(two, "user/1").await);
    t.meet().await;
    assert_eq!(says(t.one(), "user/1").await, None);
}

/// The second place holds the word that the agent forgot `user/1`, and the version from before is not withdrawn there. The
/// row of that word.
async fn forgotten_and_not_withdrawn(t: &Two) -> [u8; 32] {
    let all = async || {
        let d = t.one().federation_directory();
        let mut out = vec![];
        for id in d.edition2_statement_ids_since(None, 10_000).await.unwrap() {
            let mut raw = [0; 32];
            hex::decode_to_slice(id, &mut raw).unwrap();
            out.extend(d.edition2_statement(&raw).await.unwrap());
        }
        out
    };
    let (before, two) = (all().await, t.two());
    let noted = ceg(two).for_tests().fact_keys("AGENT_NOTES").await.unwrap();
    assert!(forget(t.one(), "user/1").await);
    for st in all().await {
        let kind = family_of_statement(&st).unwrap().1;
        if !before.contains(&st) && kind != "withdraws" {
            agent_scene::hold(two, &[st]).await;
        }
    }
    assert_eq!(failed(two, false).await, 0);
    assert_eq!(says(two, "user/1").await, None);
    let mut new = ceg(two).for_tests().fact_keys("AGENT_NOTES").await.unwrap();
    new.retain(|k| !noted.contains(k));
    let [row] = &new[..] else { panic!("{new:?}") };
    row[..].try_into().unwrap()
}

/// **What was forgotten does not come back while the note of the forgetting is damaged**, at no step until it is mended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_forgetting_lets_no_older_version_count() {
    let home = tempfile::tempdir().unwrap();
    let t = scene(home.path()).await;
    let row = forgotten_and_not_withdrawn(&t).await;
    let two = t.two();
    damage(two, "AGENT_NOTES", Some(&row)).await;
    let read = async || two.agent_record_read(&of_node("user/1")).await;
    read().await.expect_err("damaged");
    let why = put_again(two, 3).await.unwrap_err();
    assert!(why.contains("damaged"), "{why}");
    assert_eq!(failed(two, false).await, 0);
    assert_eq!(says(two, "user/1").await, None);
    read().await.expect_err("damaged");
    assert_eq!(failed(two, true).await, 0);
    assert_eq!(says(two, "user/1").await, None);
    use ciris_persist::ask::agent_records::Standing;
    assert_eq!(read().await.unwrap().standing, Standing::Forgotten);
}

/// Where the row of a forgetting is gone from the store, the version from before counts again, by the rules above the store.
/// **With its note damaged the record stays an error instead**, for nobody can tell any more what the note was, and no
/// sync can write it anew. Everything else of the agent goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forgetting_whose_row_is_gone() {
    for hurt in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let t = scene(home.path()).await;
        let row = forgotten_and_not_withdrawn(&t).await;
        let two = t.two();
        if hurt {
            damage(two, "AGENT_NOTES", Some(&row)).await;
        }
        assert!(ceg(two).for_tests().erase_row(&row).await.unwrap() > 0);
        for _ in 0..2 {
            assert_eq!(failed(two, true).await, u64::from(hurt));
        }
        let back = (!hurt).then(|| json!({"n": 1}));
        assert_eq!(says(two, "user/1").await, back);
        assert_eq!(put_again(two, 3).await.is_err(), hurt);
        put(two, "user/2", json!({"n": 2})).await;
        if hurt {
            let news = ceg(two).news().damaged;
            assert_eq!(news[0].keys, [row.to_vec()], "named by its row");
        }
    }
}

/// How far the agent has read, and where its records began: without them it goes on as if it began, and writes them anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_beginning_does_not_stop_the_agent() {
    for space in ["AGENT_FEED", "AGENT_ORIGIN"] {
        let home = tempfile::tempdir().unwrap();
        let t = scene(home.path()).await;
        let two = t.two();
        damage(two, space, None).await;
        assert_eq!(whole(two, space).await, (0, 1), "{space}");
        put_again(two, 2).await.unwrap();
        assert_eq!(failed(two, true).await, 0);
        assert_eq!(whole(two, space).await, (1, 1), "{space}");
        t.meet().await;
        assert_eq!(says(t.one(), "user/1").await, Some(json!({"n": 2})));
    }
}

/// Without what the graph showed of a record its node counts as one that was changed here. The agent can put it again, which
/// mends it, and forget it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_view_leaves_its_node_to_the_agent() {
    let home = tempfile::tempdir().unwrap();
    let t = scene(home.path()).await;
    let two = t.two();
    damage(two, "AGENT_VIEWS", None).await;
    let done = two.agent_graph_sync(true).await.unwrap();
    assert_eq!((done.failed, done.unrecorded), (0, 2), "{done:?}");
    assert_eq!(whole(two, "AGENT_VIEWS").await, (1, 3), "of the edge");
    put_again(two, 2).await.unwrap();
    assert_eq!(whole(two, "AGENT_VIEWS").await, (2, 3));
    assert!(forget(two, "user/2").await);
    t.meet().await;
    assert_eq!(says(t.one(), "user/1").await, Some(json!({"n": 2})));
    assert_eq!(says(t.one(), "user/2").await, None);
}

/// A damaged edge is not shown. Neither a sync nor the agent's own put writes it anew, for its record is as it was; the
/// graph's own put does. A damaged one goes with its node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_edge_is_mended_by_the_graphs_own_put() {
    let home = tempfile::tempdir().unwrap();
    let t = scene(home.path()).await;
    let two = t.two();
    let [id] = &edge_ids(two, "user/1").await[..] else {
        panic!("one edge")
    };
    damage(two, "GRAPH_EDGES", None).await;
    assert!(edges(two, "user/1").await.is_empty());
    assert_eq!(failed(two, true).await, 0);
    assert_eq!(whole(two, "GRAPH_EDGES").await, (0, 1), "no sync mends it");
    put_edge(two, "user/1", "user/2").await;
    assert!(edges(two, "user/1").await.is_empty());
    let mut anew = an_edge("user/1", "user/2");
    anew.edge_id.clone_from(id);
    ceg(two).upsert_edge(anew, false).await.unwrap();
    assert_eq!(edges(two, "user/1").await, ["user/1->user/2"]);
    damage(two, "GRAPH_EDGES", None).await;
    assert!(forget(two, "user/1").await);
    assert_eq!(whole(two, "GRAPH_EDGES").await, (0, 0));
}

/// A damaged node is an error to who reads it. The agent can forget it. Or the host deletes it from the graph alone, and a full
/// sync shows it again, without its edges.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_node_can_be_shown_again() {
    let home = tempfile::tempdir().unwrap();
    let t = scene(home.path()).await;
    let two = t.two();
    damage(two, "GRAPH_NODES", None).await;
    let here = GraphScope::Local;
    ceg(two)
        .get_node("user/1", here)
        .await
        .expect_err("damaged");
    assert_eq!(failed(two, true).await, 2);
    assert!(forget(two, "user/2").await);
    assert!(ceg(two).delete_node("user/1", here, true).await.unwrap());
    assert_eq!(failed(two, true).await, 0);
    assert_eq!(says(two, "user/1").await, Some(json!({"n": 1})));
    assert!(edges(two, "user/1").await.is_empty());
}

/// **After a change of owner a damaged note of the former owner's time stays damaged, and the node it was of stays in the graph**,
/// with a sync that counts nothing as failed. The agent can neither change nor forget that node. The host can delete it from the
/// graph alone, and then it stays away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_note_after_a_change_of_owner() {
    use agent_scene::{hold, owns, sign};
    use ciris_persist::ask::produce::{claim_withdraw, BindingScope};
    for hurt in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let t = scene(home.path()).await;
        let (w, one) = (&t.w, t.one());
        if hurt {
            damage(one, "AGENT_NOTES", None).await;
        }
        let binding = &w.agent_bound().await[0];
        let end = claim_withdraw(&w.p.pen, binding, None, scene_clock::now_ms()).unwrap();
        hold(one, &[sign(&w.p, &end).await]).await;
        let bound = owns(&w.q, &w.a, BindingScope::SelfScope, scene_clock::now_ms()).await;
        hold(one, &bound).await;
        for full in [false, true, true] {
            assert_eq!(failed(one, full).await, 0);
        }
        // the sync takes the former owner's nodes out by their notes, and only a note that it can read
        let left = hurt.then(|| json!({"n": 1}));
        assert_eq!(says(one, "user/1").await, left);
        assert_eq!(
            whole(one, "AGENT_NOTES").await,
            (0, if hurt { 3 } else { 0 })
        );
        assert_eq!(put_again(one, 9).await.is_err(), hurt);
        let forgot = one.agent_graph_forget_node("user/2", GraphScope::Local);
        assert_eq!(forgot.await.is_err(), hurt);
        if hurt {
            let here = GraphScope::Local;
            assert!(ceg(one).delete_node("user/1", here, true).await.unwrap());
            assert_eq!(failed(one, true).await, 0);
            assert_eq!(says(one, "user/1").await, None);
        }
    }
}

/// What the lead asked of each "none" for a damaged fact: it is counted by its read, and named with its remedy. **After the
/// mending the fact is whole, the news does not name it any more, and the count stands still.**
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_mended_is_named_no_more() {
    for (space, read, facts) in [
        ("AGENT_NOTES", "agent_record_noted", 3),
        ("AGENT_FEED", "agent_record_feed", 1),
        ("AGENT_ORIGIN", "agent_record_origin", 1),
        ("AGENT_VIEWS", "agent_record_view", 3),
        ("GRAPH_EDGES", "graph get_edges_for_node", 1),
    ] {
        let home = tempfile::tempdir().unwrap();
        let t = scene(home.path()).await;
        let two = t.two();
        let ids = edge_ids(two, "user/1").await;
        damage(two, space, None).await;
        assert_eq!((counted(two, read), named(two)), (0, vec![space]));
        let mended_by = ceg(two).news().damaged[0].mended_by;
        assert!(mended_by.is_some(), "{space}");

        assert_eq!(failed(two, true).await, 0);
        match space {
            "AGENT_VIEWS" => {
                for id in ["user/1", "user/2"] {
                    put(two, id, json!({"n": 5})).await;
                }
            }
            "GRAPH_EDGES" => {
                assert!(edges(two, "user/1").await.is_empty());
                let mut anew = an_edge("user/1", "user/2");
                anew.edge_id.clone_from(&ids[0]);
                ceg(two).upsert_edge(anew, false).await.unwrap();
            }
            _ => {}
        }
        assert_eq!(whole(two, space).await, (facts, facts), "{space}");
        assert!(named(two).is_empty(), "{space}: {:?}", named(two));
        let times = counted(two, read);
        assert!(times > 0, "{read}");
        let answers = ceg(two).news().answers;
        assert!(answers.iter().any(|a| a.read == read && a.given == times));
        assert_eq!(failed(two, true).await, 0);
        put(two, "user/1", json!({"n": 6})).await;
        assert_eq!(edges(two, "user/1").await.len(), 1);
        assert_eq!(counted(two, read), times, "{read}: it stands still");
    }
}

/// Without the key of this device's content nothing of the agent reads as "none", and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_content_master_the_agent_waits_for_the_host() {
    let home = tempfile::tempdir().unwrap();
    let t = scene(home.path()).await;
    put(t.two(), "user/1", json!({"name": "Quagga"})).await;
    t.meet().await;
    damage(t.two(), "CONTENT_MASTER", None).await;
    drop(t);
    let at = format!("sqlite:///{}", home.path().join("two").display());
    let two = erase_scene::typed_person(0x17, &at, "agent").await.engine;
    let (here, store) = (GraphScope::Local, ceg(&two));
    let facts = async || store.for_tests().counts().await.unwrap().facts;
    let before = facts().await;
    let new = a_node("user/3", json!({"n": 7}), scene_clock::now());
    let said = [
        store
            .get_node("user/1", here)
            .await
            .err()
            .map(|e| e.to_string()),
        two.agent_graph_sync(true)
            .await
            .err()
            .map(|e| e.to_string()),
        two.agent_record_read(&of_node("user/1"))
            .await
            .err()
            .map(|e| e.to_string()),
        two.agent_graph_forget_node("user/1", here)
            .await
            .err()
            .map(|e| e.to_string()),
        two.agent_graph_put_node(new, 0)
            .await
            .err()
            .map(|e| e.to_string()),
    ];
    for said in said {
        let said = said.expect("an error");
        assert!(said.contains("the content master is missing"), "{said}");
    }
    assert_eq!(facts().await, before, "nothing is written");
}

/// The host orders new keys: the nodes are found, they can be changed and forgotten, and a word that was forgotten is in no fact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_new_content_keys_the_agent_has_its_graph() {
    let home = tempfile::tempdir().unwrap();
    let t = scene(home.path()).await;
    put(t.two(), "user/1", json!({"name": "Quagga"})).await;
    put(t.two(), "user/3", json!({"name": "Okapi"})).await;
    t.meet().await;
    assert!(forget(t.two(), "user/3").await);
    damage(t.two(), "CONTENT_MASTER", None).await;
    drop(t);
    let at = format!("sqlite:///{}", home.path().join("two").display());
    let two = erase_scene::typed_person(0x17, &at, "agent").await.engine;
    // how many facts there are, and in how many the word stands
    let with_quagga = async || {
        let store = ceg(&two).for_tests();
        let (mut all, mut with) = (0, 0);
        for space in ["GRAPH_NODES", "GRAPH_EDGES", "AGENT_NOTES"] {
            for key in store.fact_keys(space).await.unwrap() {
                let value = store.fact(space, &key).await.unwrap().unwrap();
                all += 1;
                with += usize::from(String::from_utf8_lossy(&value).contains("Quagga"));
            }
        }
        (all, with)
    };
    assert_eq!(with_quagga().await, (8, 1), "before it is forgotten");
    ceg(&two).make_new_content_keys().await.expect("ordered");
    let sealed = async || two.agent_graph_sync(true).await.unwrap().sealed;
    assert_eq!(sealed().await, 3, "every key is shut");
    assert_eq!(says(&two, "user/1").await, Some(json!({"name": "Quagga"})));
    assert_eq!(edges(&two, "user/1").await, ["user/1->user/2"]);
    // the versions are known, and wait for their keys. That a record was forgotten is not known until then
    let known = versions(&two, "user/1").await;
    assert_eq!((known.waiting.len(), known.heads.len()), (2, 0));
    let forgotten = versions(&two, "user/3").await;
    assert_eq!(
        (forgotten.waiting.len(), forgotten.forgettings.len()),
        (0, 0)
    );
    put(&two, "user/2", json!({"n": 8})).await;
    assert_eq!(says(&two, "user/2").await, Some(json!({"n": 8})));
    assert!(forget(&two, "user/1").await);
    assert_eq!(says(&two, "user/1").await, None);
    assert_eq!(with_quagga().await, (4, 0));
}

/// The host orders new keys, and then the old master is found and brought back. The versions are opened again by a sync, also the
/// forgetting whose record's name nobody knew meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_old_master_back_the_versions_are_open() {
    let home = tempfile::tempdir().unwrap();
    let t = scene(home.path()).await;
    assert!(forget(t.two(), "user/1").await);
    let copy = ceg(t.two())
        .load_or_init_content_master_row()
        .await
        .unwrap();
    damage(t.two(), "CONTENT_MASTER", None).await;
    drop(t);
    let at = format!("sqlite:///{}", home.path().join("two").display());
    let two = erase_scene::typed_person(0x17, &at, "agent").await.engine;
    let store = ceg(&two);
    assert_eq!(counted(&two, "agent_record_versions"), 0);
    store.make_new_content_keys().await.expect("ordered");
    assert_eq!(counted(&two, "agent_record_versions"), 1, "a forgetting");
    use ciris_persist::ask::agent_records::Standing;
    let standing = async |id| versions(&two, id).await.standing;
    let sealed = async || two.agent_graph_sync(true).await.unwrap().sealed;
    assert!(sealed().await > 0);
    assert_eq!(standing("user/1").await, Standing::Unknown);
    assert_eq!(standing("user/2").await, Standing::Unknown);

    assert!(!store.bring_back_content_master(&copy).await.unwrap());
    assert_eq!(sealed().await, 0);
    assert_eq!(standing("user/1").await, Standing::Forgotten);
    assert_eq!(standing("user/2").await, Standing::Counts);
    assert_eq!(says(&two, "user/1").await, None);
    assert_eq!(says(&two, "user/2").await, Some(json!({"n": 1})));
}

/// An open that finds the names half made tells the host, by a signal and in the news. No read by a name is "none" while that stands,
/// and none is counted. After the host's call it is gone, at the next open too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_tells_of_names_that_are_half_made() {
    use ciris_persist::store::ceg::Signal;
    const NAMES: &str = "the names under a content key";
    let home = tempfile::tempdir().unwrap();
    let t = scene(home.path()).await;
    let copy = ceg(t.two())
        .load_or_init_content_master_row()
        .await
        .unwrap();
    drop(t);
    let at = format!("sqlite:///{}", home.path().join("two").display());
    let open = || async { erase_scene::typed_person(0x17, &at, "agent").await.engine };
    let half = |e: &Engine| -> Vec<&'static str> {
        ceg(e).news().unfinished.iter().map(|u| u.work).collect()
    };
    let here = GraphScope::Local;
    for orders in [false, true] {
        let two = open().await;
        assert!(half(&two).is_empty(), "{:?}", half(&two));
        // as a cut leaves it, with the old master there again
        let tests = ceg(&two).for_tests();
        tests.put_fact("NAMES_UNDER_WAY", &[0], &[]).await.unwrap();
        drop(two);
        let two = open().await;
        assert_eq!(half(&two), [NAMES]);
        let mut signals = two.store_signals().expect("this backend has signals");
        let said = std::iter::from_fn(|| signals.try_recv().ok());
        let it = Signal::Unfinished { work: NAMES };
        assert_eq!(said.filter(|s| *s == it).count(), 1);
        for _ in 0..2 {
            ceg(&two)
                .get_node("user/1", here)
                .await
                .expect_err("half made");
            let read = two.agent_record_read(&of_node("user/1")).await;
            read.expect_err("half made");
            two.agent_graph_sync(true).await.expect_err("half made");
        }
        assert_eq!(counted(&two, "graph get_node"), 0);
        if orders {
            let made = two.make_new_content_keys().await.expect("the names");
            assert!(made.is_empty(), "no key was missing: {made:?}");
        } else {
            assert!(two.bring_back_content_master(&copy).await.unwrap());
        }
        assert!(half(&two).is_empty());
        assert_eq!(failed(&two, true).await, 0);
        assert_eq!(says(&two, "user/1").await, Some(json!({"n": 1})));
        assert_eq!(edges(&two, "user/1").await.len(), 1);
    }
    let two = open().await;
    assert!(half(&two).is_empty());
    let again = two.make_new_content_keys().await;
    again.expect_err("no key is missing");
}
