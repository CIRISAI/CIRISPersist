//! What today's Persist does on SQLite with an agent's notes and its graph: the claims of
//! `design/ceg-store/step2/AGENT.md` that were run (CIRISPersist#1389). Each test holds what **is**, also where it looks
//! like a fault. Where a test plants something, it also runs without that and gets the other answer.
//!
//! The first tests run on the new store too (`ceg-under-test`), which has to do the same. Those in `on_sqlite` are about
//! SQLite itself: they take rows away with SQL, and look into its files.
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
use ciris_persist::ask::produce::{revoke_owner_binding, GrantPlacement, KeyRevocation};
use erase_scene::withdraw_by_hand_as;
use serde_json::json;

/// Where nobody can sign, a put over a node that was forgotten meanwhile brings it back: `upsert_node` writes a node that
/// is not there whatever version is expected, though its words say "mismatch -> Conflict".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_over_a_node_that_is_gone_brings_it_back() {
    let t = Two::apart(SQLITE).await;
    let two = t.two();
    let put = put_any(two, "user/1", json!({"name": "Ada"})).await;
    assert_eq!((put.version, put.recorded), (1, false));
    let over = || a_node("user/1", json!({"name": "Ada", "n": 2}), scene_clock::now());
    let conflict = two.agent_graph_put_node(over(), 3).await;
    assert!(conflict.expect_err("another version").is_conflict());
    assert!(forget(two, "user/1").await);
    let put = two.agent_graph_put_node(over(), 1).await;
    assert_eq!(put.expect("no conflict").version, 2);
    assert!(node(two, "user/1").await.is_some());
}

/// The graph's node is written, and then what it was written from is noted. Where the second fails, the node is one that
/// was "changed without a record" from then on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_whose_view_was_not_noted_follows_its_record_no_more() {
    for cut in [false, true] {
        let t = Two::new(SQLITE).await;
        let (one, two) = (t.one(), t.two());
        put(one, "user/1", json!({"n": 1})).await;
        t.cross().await;
        if cut {
            fails_at(two, "INSERT ON local_agent_record_views");
        }
        let done = two.agent_graph_sync(false).await.expect("what it wrote");
        assert_eq!(done.failed, u64::from(cut));
        if cut {
            works_again(two);
        }
        put(one, "user/1", json!({"n": 2})).await;
        t.cross().await;
        assert_eq!(sync_all(two).await.unrecorded, u64::from(cut));
        let now = if cut { 1 } else { 2 };
        assert_eq!(says(two, "user/1").await, Some(json!({ "n": now })));
        // Its host puts it again as it is, and the edit it had missed is there.
        put(two, "user/1", json!({ "n": now })).await;
        t.meet().await;
        for e in [one, two] {
            assert_eq!(says(e, "user/1").await, Some(json!({"n": 2})));
        }
    }
}

/// Two agents on one store: one that kept a record and never synced is not told what the other forgot.
async fn forgotten_beside(synced: bool) -> Option<serde_json::Value> {
    let home = tempfile::tempdir().expect("a folder");
    let dsn = format!("sqlite:///{}", home.path().join("agent.db").display());
    let t = Two::apart([&dsn, &dsn]).await;
    let (one, two) = (t.one(), t.two());
    put(one, "user/1", json!({"name": "Quagga"})).await;
    if synced {
        sync_all(one).await;
    }
    assert!(forget(two, "user/1").await);
    assert_eq!(says(one, "user/1").await, None);
    sync_all(one).await;
    says(one, "user/1").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_another_agent_forgot_comes_back_to_one_that_never_synced() {
    assert_eq!(forgotten_beside(true).await, None);
    let back = forgotten_beside(false).await;
    assert_eq!(back, Some(json!({"name": "Quagga"})));
}

/// The words of a record that was taken away stay in the graph where the place cannot sign for the agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_place_that_is_not_ready_keeps_in_the_graph_what_was_taken_away() {
    for owned in [true, false] {
        let t = Two::new(SQLITE).await;
        let (one, w) = (t.one(), &t.w);
        put(one, "user/1", json!({"name": "Quagga"})).await;
        let head = versions(one, "user/1").await.head_ids()[0];
        let voices = one.federation_directory().edition2_voices(&head).await;
        let statement = voices.expect("read").remove(0);
        let binding = id_of(&w.agent_bound().await[0]);
        let gone = withdraw_by_hand_as(&w.p, &w.p.pen, &w.a, &statement, &binding.0).await;
        hold(one, &[gone]).await;
        if !owned {
            let ends = KeyRevocation {
                revoked_key: &w.a.pen.iss,
                revoked_after_ms: None,
                placement: GrantPlacement::SelfScope,
                cites: &[],
                trusted_through: &[],
                asserted_at_ms: scene_clock::now_ms(),
            };
            let end = revoke_owner_binding(&w.p.pen, &ends, &binding.0).expect("an end");
            hold(one, &[sign(&w.p, &end).await]).await;
        }
        let done = sync_all(one).await;
        let there = has(one, "Quagga").await;
        if owned {
            assert_eq!((done.not_ready, there), (None, vec![]));
        } else {
            assert_eq!(done.not_ready, Some("agent_without_owner"));
            let graph = ["cirisgraph_nodes", "GRAPH_NODES"];
            assert!(
                there.iter().any(|t| graph.contains(&t.as_str())),
                "{there:?}"
            );
        }
    }
}

#[cfg(not(feature = "ceg-under-test"))]
mod on_sqlite {
    use super::*;
    use ciris_persist::ask::agent_records::Standing;
    use ciris_persist::graph::{sqlite::SqliteGraphBackend, GraphScope, GraphService};
    use ciris_persist::Engine;

    fn sql(e: &Engine, text: &str) {
        let done = sqlite(e).conn_handle().lock().execute_batch(text);
        done.expect("run");
    }

    fn count(e: &Engine, table: &str) -> i64 {
        let conn = sqlite(e).conn_handle();
        let conn = conn.lock();
        let n = conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0));
        n.expect("counted")
    }

    fn graph(e: &Engine) -> SqliteGraphBackend {
        SqliteGraphBackend::new(sqlite(e).conn_handle())
    }

    /// SQLite makes a new content master by itself where the old one is gone. **The graph's nodes are found all the same, and what
    /// is forgotten goes**, for their ids stand in clear there. The new store is another matter
    /// (`ceg_agent_damage.rs`, `without_the_content_master_the_agent_waits_for_the_host`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_content_master_hides_no_node() {
        let t = Two::new(SQLITE).await;
        let two = t.two();
        put(t.one(), "user/1", json!({"name": "Quagga"})).await;
        t.meet().await;
        sql(
            two,
            "DELETE FROM federation_content_master; DELETE FROM federation_content_kem_identity",
        );
        two.agent_graph_sync(true).await.expect("a sync");
        assert_eq!(count(two, "federation_content_master"), 1, "a new one");
        assert_eq!(says(two, "user/1").await, Some(json!({"name": "Quagga"})));
        assert!(forget(two, "user/1").await);
        assert_eq!(says(two, "user/1").await, None);
        assert!(!has(two, "Quagga")
            .await
            .contains(&"cirisgraph_nodes".to_owned()));
    }

    /// The hard delete of a node is two statements and no transaction.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_that_stops_in_the_middle_leaves_the_node_without_its_edges() {
        let t = Two::new(SQLITE).await;
        let one = t.one();
        for id in ["user/1", "user/2"] {
            put_unrecorded(one, a_node(id, json!({}), scene_clock::now()), 0).await;
        }
        put_edge_unrecorded(one, "user/1", "user/2").await;
        assert_eq!(edges(one, "user/1").await, ["user/1->user/2"]);
        fails_at(one, "DELETE ON cirisgraph_nodes");
        let graph = graph(one);
        let delete = || graph.delete_node("user/1", GraphScope::Local, true);
        assert!(delete().await.is_err());
        works_again(one);
        assert!(node(one, "user/1").await.is_some());
        assert_eq!(edges(one, "user/1").await, Vec::<String>::new());
        assert!(delete().await.expect("deleted"));
        assert!(node(one, "user/1").await.is_none());
    }

    /// "Mismatch -> Conflict", say the words at `upsert_node`. Not where there is no node.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_that_is_not_there_is_written_whatever_version_is_expected() {
        let t = Two::new(SQLITE).await;
        let one = t.one();
        let mut n = a_node("user/1", json!({}), scene_clock::now());
        n.version = 8;
        let graph = graph(one);
        let put = |expected| graph.upsert_node(n.clone(), expected, false);
        put(7).await.expect("written");
        assert_eq!(node(one, "user/1").await.map(|n| n.version), Some(8));
        let no = put(7).await.expect_err("now it is there");
        assert!(matches!(no, ciris_persist::graph::Error::Conflict(_)));
    }

    /// A text that was replaced in the graph, or went with an edge that was dropped by itself, is still in the -wal after the
    /// next write of the store, until something else erases.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_replaced_text_stays_in_the_wal_until_something_erases() {
        let home = tempfile::tempdir().expect("a folder");
        let dsn = format!("sqlite:///{}", home.path().join("agent.db").display());
        let t = Two::new([&dsn, M]).await;
        let one = t.one();
        // the ends of the names of the files that have it
        let found = |word: &str| -> Vec<String> {
            let hits = erase_scene::found_on_disk(home.path(), &[word.as_bytes().to_vec()]);
            let end = |(file, _): (String, String)| file.rsplit("agent.").next().map(Into::into);
            hits.into_iter().filter_map(end).collect()
        };
        put(one, "user/1", json!({"note": "Quagga-one"})).await;
        put(one, "user/1", json!({"note": "other"})).await;
        put(one, "user/2", json!({})).await;
        let mut edge = an_edge("user/1", "user/2");
        edge.attributes = json!({"since": "Okapi-two"});
        let (id, graph) = (edge.edge_id.clone(), graph(one));
        graph.upsert_edge(edge, false).await.expect("written");
        sql(
            one,
            &format!("DELETE FROM cirisgraph_edges WHERE edge_id = '{id}'"),
        );
        put(one, "user/3", json!({})).await;
        for word in ["Quagga-one", "Okapi-two"] {
            assert_eq!(found(word), ["db-wal"], "{word}");
        }

        assert!(forget(one, "user/2").await);
        put(one, "user/3", json!({"n": 1})).await;
        for word in ["Quagga-one", "Okapi-two"] {
            assert!(found(word).is_empty(), "{word}");
        }
    }

    // ---- what becomes of the agent where rows of this group are lost

    /// The notes and the feed are lost: a full look finds everything again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lost_notes_are_worked_out_again_by_a_full_look() {
        let t = Two::new(SQLITE).await;
        let (one, two) = (t.one(), t.two());
        put(one, "user/1", json!({"n": 1})).await;
        t.meet().await;
        put(two, "user/1", json!({"n": 2})).await;
        t.meet().await;
        for e in [one, two] {
            let before = versions(e, "user/1").await;
            let n = count(e, "local_agent_records");
            sql(
                e,
                "DELETE FROM local_agent_records; DELETE FROM local_agent_record_feed;",
            );
            assert_eq!(versions(e, "user/1").await.standing, Standing::Unknown);
            sync(e).await;
            assert_eq!(versions(e, "user/1").await, before);
            assert_eq!(count(e, "local_agent_records"), n);
        }
    }

    /// The notes are lost and the feed is not: nothing tells, and what a person has the agent forget comes back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn without_its_notes_a_place_does_not_forget() {
        let quagga = json!({"name": "Quagga"});
        for (lose, then) in [
            ("", None),
            ("DELETE FROM local_agent_records;", Some(quagga.clone())),
        ] {
            let t = Two::new(SQLITE).await;
            let one = t.one();
            put(one, "user/1", quagga.clone()).await;
            t.meet().await;
            sql(one, lose);
            sync(one).await;
            assert!(forget(one, "user/1").await, "it says that it did");
            assert_eq!(says(one, "user/1").await, None);
            sync_all(one).await;
            assert_eq!(says(one, "user/1").await, then);
        }
    }

    /// What the graph shows is lost: no node follows its record any more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn without_its_views_a_place_shows_no_edit_of_another() {
        for (lose, n) in [("", 2), ("DELETE FROM local_agent_record_views;", 1)] {
            let t = Two::new(SQLITE).await;
            let (one, two) = (t.one(), t.two());
            put(one, "user/1", json!({"n": 1})).await;
            t.meet().await;
            sql(two, lose);
            put(one, "user/1", json!({"n": 2})).await;
            t.cross().await;
            assert_eq!(sync_all(two).await.unrecorded, 2 - n);
            assert_eq!(says(two, "user/1").await, Some(json!({ "n": n })));
        }
    }

    /// Where the records began is lost at the home that began them: the next new record begins them again, until a full look.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn without_the_origin_the_first_home_begins_again() {
        let origin = |e: &Engine| -> Vec<u8> {
            let conn = sqlite(e).conn_handle();
            let conn = conn.lock();
            let o = conn.query_row("SELECT origin FROM local_agent_record_origins", [], |r| {
                r.get(0)
            });
            o.expect("an origin")
        };
        let t = Two::new(SQLITE).await;
        let one = t.one();
        put(one, "user/1", json!({"n": 1})).await;
        t.meet().await;
        let before = origin(one);
        put(one, "user/3", json!({})).await;
        assert_eq!(origin(one), before);
        sql(one, "DELETE FROM local_agent_record_origins;");
        scene_clock::later(1000);
        put(one, "user/2", json!({"n": 1})).await;
        assert_ne!(origin(one), before);
        sync_all(one).await;
        assert_eq!(origin(one), before);
    }

    /// The key of a version this place wrote is kept here alone: without it the place does not read its own word again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn without_the_kept_key_a_place_cannot_read_what_it_wrote() {
        let t = Two::new(SQLITE).await;
        let one = t.one();
        put(one, "user/1", json!({"n": 1})).await;
        t.meet().await;
        sql(
            one,
            "DELETE FROM federation_blob_key_grants; DELETE FROM local_agent_records; \
         DELETE FROM local_agent_record_feed;",
        );
        assert_eq!(sync(one).await.sealed, 1);
        assert_eq!(versions(one, "user/1").await.standing, Standing::Unknown);
    }
}
