//! An agent's notes and its graph beside SQLite: the same calls to both and the same answers, also after a close and an
//! open; and for this store alone, what is in its files, what damage does, and what a store that lost facts says.
//! What the words of this device's own rows are is made up: nothing here is a real node's.
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::json;

use super::{hash, spaces, CegBackend};
use crate::ask::agent_record_notes::{
    AgentRecordNotes, Heard, NameKey, Note, Origin, Seen, StoreMark, View, Writer,
};
use crate::federation::at_rest_cascade::{
    PERSIST_SELF_RECIPIENT, WRAP_ALGORITHM_CONTENT_MASTER as WRAP,
};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::StatementCursor;
use crate::federation::BlobStorage;
use crate::graph::records::DropEdge;
use crate::graph::sqlite::SqliteGraphBackend;
use crate::graph::{EdgeDirection, GraphEdge, GraphNode, GraphScope, GraphService};
use crate::store::SqliteBackend;

const AGENTS: [&str; 3] = ["agent-a", "agent-b", "agent-"];

fn id(n: u64) -> [u8; 32] {
    hash(&format!("id {n}"))
}

fn writer(n: u64) -> Writer {
    Writer {
        key: format!("key-{}", n % 3),
        store: StoreMark::of("x", &(n / 3 % 2).to_string()),
    }
}

fn note(row: u64, name: u64, by: u64) -> Note {
    let mut seen = Seen::default();
    seen.count_in(&writer(by), 100 + row);
    seen.count_in(&writer(by + 1), 7);
    Note {
        row: RowId(id(row)),
        name_key: id(1_000 + name),
        name: (!row.is_multiple_of(4)).then(|| format!("graph/node/LOCAL/user/Quagga-{name}")),
        by: writer(by),
        seen,
        origin: (!row.is_multiple_of(3)).then(|| Origin {
            since_ms: 5 + row,
            store: writer(by).store,
        }),
    }
}

fn view(rows: &[u64], graph_version: i32) -> View {
    View {
        shown: rows.iter().map(|n| RowId(id(*n))).collect(),
        graph_version,
    }
}

fn at(us: i64) -> DateTime<Utc> {
    // what is smaller than a microsecond is cut off by both
    DateTime::from_timestamp_micros(1_790_000_000_000_000 + us).unwrap()
        + TimeDelta::nanoseconds(999)
}

fn node(id: &str, scope: GraphScope, version: i32, us: i64, words: &str) -> GraphNode {
    GraphNode {
        node_id: id.into(),
        scope,
        node_type: "user".into(),
        attributes: json!({"note": words, "n": us, "list": [1, 2.50, null]}),
        version,
        updated_by: "test".into(),
        updated_at: at(us),
        created_at: at(us - 5),
        signature: (us % 2 == 0).then(|| "signed".into()),
        signing_key_id: None,
        signature_verified: us % 3 == 0,
    }
}

fn edge(id: &str, ends: (&str, &str), scope: GraphScope, us: i64) -> GraphEdge {
    GraphEdge {
        edge_id: id.into(),
        source_node_id: ends.0.into(),
        target_node_id: ends.1.into(),
        scope,
        relationship: ["KNOWS", "OWNS"][us as usize % 2].into(),
        weight: [None, Some(1.5), Some(f64::NAN), Some(f64::INFINITY)][us as usize % 4],
        attributes: json!({"since": us}),
        created_at: at(us),
    }
}

/// How often each thing happened that a random run is about. [`Self::at_least`] fails where one happened less often than the test says, so
/// a run that does nothing is no proof.
#[derive(Default)]
struct Tally(std::sync::Mutex<std::collections::BTreeMap<&'static str, usize>>);

impl Tally {
    fn count(&self, what: &'static str, happened: bool) {
        *self.0.lock().unwrap().entry(what).or_default() += usize::from(happened);
    }

    /// Every thing that is counted has its floor, and every floor its count.
    fn at_least(&self, floors: &[(&'static str, usize)]) {
        let met = self.0.lock().unwrap();
        let names: Vec<_> = met.keys().copied().collect();
        let mut floored: Vec<_> = floors.iter().map(|(what, _)| *what).collect();
        floored.sort_unstable();
        assert_eq!(names, floored, "{met:#?}");
        drop(met);
        self.these_at_least(floors);
    }

    /// Of a run that is about these alone.
    fn these_at_least(&self, floors: &[(&'static str, usize)]) {
        let met = self.0.lock().unwrap();
        let mut thin = floors.iter().filter(|(what, floor)| met[what] < *floor);
        assert!(thin.next().is_none(), "too seldom: {met:#?}");
    }
}

struct Pair {
    old: SqliteBackend,
    new: CegBackend,
    seen: Tally,
}

async fn open(folder: &Path) -> Pair {
    let old = SqliteBackend::open(folder.join("old.db").to_string_lossy())
        .await
        .unwrap();
    crate::store::Backend::run_migrations(&old).await.unwrap();
    let new = CegBackend::open(folder.join("new")).await.unwrap();
    let seen = Tally::default();
    Pair { old, new, seen }
}

impl Pair {
    fn graph(&self) -> SqliteGraphBackend {
        SqliteGraphBackend::new(self.old.conn_handle())
    }
}

/// **The arguments are worked out twice**, so nothing may be rolled in them. The same call to both, whose answers have to be the same; errors by their kind and words.
macro_rules! both {
    ($p:expr, $f:ident($($a:expr),*)) => {{
        let old = $p.old.$f($($a),*).await;
        let new = $p.new.$f($($a),*).await;
        assert_eq!(format!("{new:?}"), format!("{old:?}"), "{}", stringify!($f($($a),*)));
        new
    }};
    (graph $p:expr, $f:ident($($a:expr),*)) => {{
        let old = $p.graph().$f($($a),*).await;
        let new = $p.new.$f($($a),*).await;
        assert_eq!(format!("{new:?}"), format!("{old:?}"), "{}", stringify!($f($($a),*)));
        new
    }};
}

const SCOPES: [GraphScope; 2] = [GraphScope::Local, GraphScope::Identity];
const NODES: [&str; 5] = ["user/1", "user/2", "user/", "LOCAL user/1", ""];

/// Every read of both groups, over all that the runs below can write.
async fn every_read(p: &Pair) {
    both!(p, agent_record_readers()).unwrap();
    for n in 0..24 {
        both!(p, agent_record_noted(&RowId(id(n)))).unwrap();
        both!(p, get_at_rest_grant(&id(2_000 + n), PERSIST_SELF_RECIPIENT)).unwrap();
    }
    for a in AGENTS {
        let all = both!(p, agent_records_noted(a)).unwrap().len();
        p.seen.count("read: several notes", all > 1);
        let by = both!(p, agent_record_writers(a)).unwrap().len();
        p.seen.count("read: several writers", by > 1);
        let beside = both!(p, agent_records_forgotten_beside(a)).unwrap();
        p.seen.count("read: forgotten beside", !beside.is_empty());
        both!(p, agent_record_origin(a)).unwrap();
        both!(p, agent_record_feed(a)).unwrap();
        for n in 0..5 {
            let of = both!(p, agent_record_versions(a, &id(1_000 + n))).unwrap();
            p.seen.count("read: several versions", of.len() > 1);
            let view = both!(p, agent_record_view(a, &id(1_000 + n))).unwrap();
            p.seen.count("read: a view", view.is_some());
        }
        for by in 0..6 {
            for set in 0..3 {
                let mut whole = 0;
                for limit in [500, 3, 1, 0] {
                    let owed = (&writer(by), &id(3_000 + set));
                    let page = both!(p, agent_records_to_grant(a, owed.0, owed.1, limit));
                    let page = page.unwrap().len();
                    whole = whole.max(page);
                    p.seen
                        .count("read: owed, a page of more", page > 0 && page < whole);
                    let all = p.new.agent_records_noted(a).await.unwrap();
                    let his = all.iter().filter(|n| n.by == *owed.0).count();
                    p.seen.count(
                        "read: owed, and some given",
                        page > 0 && page == whole && whole < his,
                    );
                }
            }
        }
    }
    every_read_of_the_graph(p).await;
}

async fn every_read_of_the_graph(p: &Pair) {
    let owns = ["OWNS".to_owned()];
    for scope in SCOPES {
        for n in NODES {
            let node = both!(graph p, get_node(n, scope)).unwrap();
            p.seen.count("read: a node", node.is_some());
            for way in [
                EdgeDirection::Outgoing,
                EdgeDirection::Incoming,
                EdgeDirection::Both,
            ] {
                let mut whole = 0;
                for only in [None, Some(&owns[..]), Some(&[][..])] {
                    let some = both!(graph p, get_edges_for_node(n, scope, way, only));
                    let some = some.unwrap().len();
                    whole = whole.max(some);
                    p.seen.count("read: several edges", some > 1);
                    p.seen
                        .count("read: edges of one kind of more", some > 0 && some < whole);
                }
            }
        }
    }
}

/// Numbers that are the same at every run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % sides
    }
}

async fn a_step(p: &Pair, d: &mut Dice, step: i64) {
    let agent = AGENTS[d.roll(3) as usize];
    let row = RowId(id(d.roll(24)));
    let name: NameKey = id(1_000 + d.roll(5));
    match d.roll(14) {
        0 | 1 => {
            let n = note(d.roll(24), d.roll(5), d.roll(6));
            let held = p.old.agent_record_noted(&n.row).await.unwrap();
            both!(p, agent_record_note(agent, &n)).unwrap();
            p.seen.count("a note", held.is_none());
            p.seen
                .count("another note of a held row", held.is_some_and(|h| h != n));
        }
        2 | 3 => {
            let set = id(3_000 + d.roll(3));
            let held = p.old.agent_record_noted(&row).await.unwrap();
            both!(p, agent_record_granted(&row, &set)).unwrap();
            p.seen.count("given to a set", held.is_some());
            p.seen.count("given, and no note", held.is_none());
        }
        4 => {
            let address = id(2_000 + d.roll(24));
            let address = (d.roll(3) > 0).then_some(&address);
            let held = p.old.agent_record_noted(&row).await.unwrap().is_some();
            let mut key = false;
            if let Some(at) = address {
                let to = PERSIST_SELF_RECIPIENT;
                key = p.old.get_at_rest_grant(at, to).await.unwrap().is_some();
            }
            both!(p, agent_record_gone(&row, address)).unwrap();
            p.seen.count("a note goes", held);
            p.seen.count("a key goes", key);
            p.seen.count("nothing goes", !held && !key);
        }
        5 => {
            let at = id(2_000 + d.roll(24));
            let to = PERSIST_SELF_RECIPIENT;
            both!(
                p,
                replace_at_rest_grant(&at, to, WRAP, "wrapped", "self", None)
            )
            .unwrap();
        }
        6 | 7 => {
            let v = view(
                &[d.roll(9), d.roll(9)][..d.roll(3) as usize],
                d.roll(3) as i32 - 1,
            );
            let v = (d.roll(4) > 0).then_some(&v);
            let held = p.old.agent_record_view(agent, &name).await.unwrap();
            both!(p, set_agent_record_view(agent, &name, v)).unwrap();
            let beside = |v: &View| v.is_forgotten_beside();
            let (was, is) = (held.as_ref().is_some_and(beside), v.is_some_and(beside));
            p.seen
                .count("a view is replaced", held.is_some() && v.is_some());
            p.seen.count("a view goes", held.is_some() && v.is_none());
            p.seen.count("forgotten beside", !was && is);
            p.seen.count("forgotten beside no more", was && !is);
        }
        8 => {
            let heard = Heard {
                origin: Origin {
                    since_ms: d.roll(9),
                    store: writer(d.roll(6)).store,
                },
                at_us: d.roll(1 << 40) as i64,
            };
            let held = p.old.agent_record_origin(agent).await.unwrap();
            both!(p, set_agent_record_origin(agent, &heard)).unwrap();
            let is = p.old.agent_record_origin(agent).await.unwrap();
            p.seen.count("another origin", held.is_some() && is != held);
        }
        9 => {
            let read_to = StatementCursor {
                admitted_us: d.roll(99) as i64,
                statement_id: id(d.roll(9)),
            };
            let held = p.old.agent_record_feed(agent).await.unwrap();
            both!(p, set_agent_record_feed(agent, &read_to)).unwrap();
            let is = p.old.agent_record_feed(agent).await.unwrap();
            p.seen
                .count("read further or less far", held.is_some() && is != held);
        }
        10 | 11 => {
            let (n, scope) = (NODES[d.roll(5) as usize], SCOPES[d.roll(2) as usize]);
            let there = p.new.get_node(n, scope).await.unwrap();
            let held = there.as_ref().map_or(0, |n| n.version);
            // mostly the version that is there
            let expected = if d.roll(4) == 0 {
                d.roll(4) as i32 - 1
            } else {
                held
            };
            let version = d.roll(5) as i32;
            let put = both!(graph p, upsert_node(node(n, scope, version, step, "words"), expected, false));
            let there = there.is_some();
            p.seen.count("a new node", !there && put.is_ok());
            p.seen.count("a node changes", there && put.is_ok());
            p.seen.count("a conflict", there && put.is_err());
            p.seen.count(
                "a new node, another version expected",
                !there && expected != 0,
            );
        }
        12 => {
            let ends = (NODES[d.roll(5) as usize], NODES[d.roll(5) as usize]);
            let e = edge(
                &format!("edge-{}", d.roll(12)),
                ends,
                SCOPES[d.roll(2) as usize],
                step,
            );
            let held = keys_in(&p.new, &[spaces::GRAPH_EDGES]).await;
            both!(graph p, upsert_edge(e.clone(), false)).unwrap();
            let new = keys_in(&p.new, &[spaces::GRAPH_EDGES]).await > held;
            p.seen.count("a new edge", new);
            p.seen.count("an edge that is held", !new);
            p.seen.count("a new edge with no number as its weight", {
                new && e.weight.is_some_and(f64::is_nan)
            });
            p.seen
                .count("a new edge from a node to itself", new && ends.0 == ends.1);
        }
        _ if d.roll(2) == 0 => {
            let edge = format!("edge-{}", d.roll(12));
            let held = keys_in(&p.new, &[spaces::GRAPH_EDGES]).await;
            both!(graph p, drop_edge(&edge)).unwrap();
            let went = keys_in(&p.new, &[spaces::GRAPH_EDGES]).await < held;
            p.seen.count("an edge is dropped", went);
        }
        _ => {
            let (n, scope) = (NODES[d.roll(5) as usize], SCOPES[d.roll(2) as usize]);
            let held = keys_in(&p.new, &[spaces::GRAPH_EDGES]).await;
            let there = both!(graph p, delete_node(n, scope, true)).unwrap();
            let went = keys_in(&p.new, &[spaces::GRAPH_EDGES]).await < held;
            p.seen
                .count("a node is deleted with its edges", there && went);
            p.seen.count("no node, and its edges go", !there && went);
            p.seen.count("nothing to delete", !there && !went);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_answers_as_sqlite() {
    let folder = tempfile::tempdir().unwrap();
    let mut p = open(folder.path()).await;
    let mut d = Dice(crate::store::ceg::shifted(1389));
    // twice what the floors ask for, so that no seed misses one by chance
    for step in 0..3_000 {
        a_step(&p, &mut d, step).await;
        if step % 25 == 0 {
            every_read(&p).await;
        }
        if step % 300 == 299 {
            let seen = std::mem::take(&mut p.seen);
            drop(p);
            p = Pair {
                seen,
                ..open(folder.path()).await
            };
            every_read(&p).await;
        }
    }
    p.seen.at_least(&[
        ("a conflict", 45),
        ("a key goes", 25),
        ("a new edge", 40),
        ("a new edge from a node to itself", 10),
        ("a new edge with no number as its weight", 7),
        ("a new node", 30),
        ("a new node, another version expected", 10),
        ("a node changes", 70),
        ("a node is deleted with its edges", 10),
        ("a note", 60),
        ("a note goes", 50),
        ("a view goes", 25),
        ("a view is replaced", 65),
        ("an edge is dropped", 7),
        ("an edge that is held", 35),
        ("another note of a held row", 80),
        ("another origin", 55),
        ("forgotten beside", 30),
        ("forgotten beside no more", 25),
        ("given to a set", 75),
        ("given, and no note", 55),
        ("no node, and its edges go", 3),
        ("nothing goes", 15),
        ("nothing to delete", 6),
        ("read further or less far", 60),
        ("read: a node", 300),
        ("read: a view", 400),
        ("read: edges of one kind of more", 100),
        ("read: forgotten beside", 90),
        ("read: owed, a page of more", 250),
        ("read: owed, and some given", 300),
        ("read: several edges", 500),
        ("read: several notes", 100),
        ("read: several versions", 100),
        ("read: several writers", 100),
    ]);
}

/// The answers themselves, for what a run of both cannot say: that they are right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_answers() {
    let folder = tempfile::tempdir().unwrap();
    let p = open(folder.path()).await;
    let (a, key) = (AGENTS[0], id(1_001));
    let (first, second) = (note(1, 1, 0), note(2, 1, 0));
    for n in [&first, &second] {
        both!(p, agent_record_note(a, n)).unwrap();
    }
    // a row that has a note keeps it
    let other = Note {
        name: None,
        ..first.clone()
    };
    both!(p, agent_record_note(AGENTS[1], &other)).unwrap();
    let mut held = vec![first.clone(), second.clone()];
    held.sort_by_key(|n| n.row);
    assert_eq!(both!(p, agent_record_versions(a, &key)).unwrap(), held);
    assert_eq!(
        both!(p, agent_record_noted(&first.row)).unwrap(),
        Some(first.clone())
    );

    let (by, set) = (writer(0), id(3_000));
    let owed = both!(p, agent_records_to_grant(a, &by, &set, 9)).unwrap();
    assert_eq!(owed, held);
    both!(p, agent_record_granted(&first.row, &set)).unwrap();
    let owed = both!(p, agent_records_to_grant(a, &by, &set, 9)).unwrap();
    assert_eq!(owed, std::slice::from_ref(&second));

    let address = id(2_000);
    let to = PERSIST_SELF_RECIPIENT;
    both!(
        p,
        replace_at_rest_grant(&address, to, WRAP, "wrapped", "self", None)
    )
    .unwrap();
    both!(p, agent_record_gone(&first.row, Some(&address))).unwrap();
    assert_eq!(both!(p, agent_record_noted(&first.row)).unwrap(), None);
    assert_eq!(both!(p, get_at_rest_grant(&address, to)).unwrap(), None);

    let beside = view(&[1], View::FORGOTTEN_BESIDE);
    both!(p, set_agent_record_view(a, &key, Some(&beside))).unwrap();
    assert_eq!(both!(p, agent_records_forgotten_beside(a)).unwrap(), [key]);
    both!(p, set_agent_record_view(a, &key, None)).unwrap();
    assert_eq!(both!(p, agent_record_view(a, &key)).unwrap(), None);
    assert!(both!(p, agent_records_forgotten_beside(a))
        .unwrap()
        .is_empty());

    let here = GraphScope::Local;
    // a node that is not there is written whatever version is expected
    both!(graph p, upsert_node(node("user/1", here, 8, 1, "one"), 7, false)).unwrap();
    both!(graph p, upsert_node(node("user/1", here, 3, 2, "two"), 7, false)).unwrap_err();
    both!(graph p, upsert_node(node("user/1", here, 3, 3, "two"), 8, false)).unwrap();
    let n = both!(graph p, get_node("user/1", here)).unwrap().unwrap();
    // its version is one more than it was, and when it was made stays
    assert_eq!(
        (n.version, n.created_at),
        (
            9,
            node("", here, 1, 1, "").created_at - TimeDelta::nanoseconds(999)
        )
    );
    let large = "x".repeat(1 << 20);
    both!(graph p, upsert_node(node("large", here, 1, 1, &large), 0, false)).unwrap_err();
    both!(graph p, upsert_node(node("large", here, 1, 1, &large), 0, true)).unwrap();
    both!(graph p, upsert_edge(edge("loop", ("user/1", "user/1"), here, 1), false)).unwrap();
    both!(graph p, upsert_edge(edge("edge", ("user/1", "user/2"), here, 2), false)).unwrap();
    let either = EdgeDirection::Both;
    let ids = |edges: Vec<GraphEdge>| edges.into_iter().map(|e| e.edge_id).collect::<Vec<_>>();
    let edges = both!(graph p, get_edges_for_node("user/1", here, either, None)).unwrap();
    assert_eq!(ids(edges), ["edge", "loop"]);
    assert!(both!(graph p, delete_node("user/1", here, true)).unwrap());
    assert!(!both!(graph p, delete_node("user/1", here, true)).unwrap());
    let edges = both!(graph p, get_edges_for_node("user/2", here, either, None)).unwrap();
    assert!(edges.is_empty());
}

// ---- the files

fn files_with(folder: &Path, word: &[u8]) -> Vec<String> {
    let (mut found, mut folders, mut files) = (vec![], vec![folder.to_owned()], 0);
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            files += 1;
            if std::fs::read(&path)
                .unwrap()
                .windows(word.len())
                .any(|w| w == word)
            {
                found.push(path.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
    }
    assert!(files > 2, "the search looked into {files} files");
    found
}

/// A word that was replaced or taken away is in no file **when the call has returned**, with the store open, and nothing
/// is tidied for it. Nor is it there after a close and an open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_replaced_or_deleted_is_in_no_file_when_the_call_returns() {
    let folder = tempfile::tempdir().unwrap();
    let there = |word: &str| !files_with(folder.path(), word.as_bytes()).is_empty();
    let new = CegBackend::open(folder.path()).await.unwrap();
    let here = GraphScope::Local;
    new.upsert_node(node("user/1", here, 1, 1, "Zorilla"), 0, false)
        .await
        .unwrap();
    assert!(there("Zorilla"));
    new.upsert_node(node("user/1", here, 1, 2, "Okapi"), 1, false)
        .await
        .unwrap();
    assert!(!there("Zorilla") && there("Okapi"), "replaced");

    let mut tie = edge("tie", ("user/1", "user/2"), here, 1);
    tie.attributes = json!({"words": "Numbat"});
    new.upsert_edge(tie.clone(), false).await.unwrap();
    assert!(there("Numbat"));
    new.drop_edge("tie").await.unwrap();
    assert!(!there("Numbat"), "an edge by itself");
    new.upsert_edge(tie, false).await.unwrap();
    assert!(new.delete_node("user/1", here, true).await.unwrap());
    assert!(!there("Okapi") && !there("Numbat"), "a node with its edge");

    let n = note(1, 1, 0);
    new.agent_record_note(AGENTS[0], &n).await.unwrap();
    assert!(there("Quagga"));
    new.agent_record_granted(&n.row, &id(3_000)).await.unwrap();
    new.agent_record_gone(&n.row, None).await.unwrap();
    assert!(!there("Quagga"), "a note");
    drop(new);
    let _new = CegBackend::open(folder.path()).await.unwrap();
    for word in ["Zorilla", "Okapi", "Numbat", "Quagga"] {
        assert!(!there(word), "{word} after an open");
    }
}

/// A node's id is text in the value alone. What is left of it after a delete is a key, and that says nothing: it is
/// no hash that whoever knows the id could make.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_key_tells_a_nodes_id() {
    let folder = tempfile::tempdir().unwrap();
    let new = CegBackend::open(folder.path()).await.unwrap();
    let (who, here) = ("user/Wombat-4711", GraphScope::Local);
    new.upsert_node(node(who, here, 1, 1, ""), 0, false)
        .await
        .unwrap();
    new.upsert_edge(edge(who, (who, who), here, 1), false)
        .await
        .unwrap();
    let keys = new
        .store::<_, crate::graph::Error, _>("a test", |s| {
            let mut keys = vec![];
            for space in [
                spaces::GRAPH_NODES,
                spaces::GRAPH_EDGES,
                spaces::GRAPH_EDGES_AT,
            ] {
                keys.extend(s.facts(space, &[], 9)?);
            }
            Ok(keys)
        })
        .await
        .unwrap();
    assert_eq!(keys.len(), 3);
    // the keys of another device are other ones
    let elsewhere = CegBackend::open_in_memory().await.unwrap();
    elsewhere
        .upsert_node(node(who, here, 1, 1, ""), 0, false)
        .await
        .unwrap();
    let other = elsewhere
        .store::<_, crate::graph::Error, _>("a test", |s| {
            Ok(s.facts(spaces::GRAPH_NODES, &[], 9)?)
        })
        .await
        .unwrap();
    assert_ne!(other[0], keys[0], "a hash without a secret of the device");

    new.delete_node(who, here, true).await.unwrap();
    assert!(
        files_with(folder.path(), b"Wombat").is_empty(),
        "the id in plain"
    );
    assert!(
        !files_with(folder.path(), &keys[0]).is_empty(),
        "the key stays, as the store says"
    );
}

/// Without the content master there is no key, and no door of the graph answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_content_master_the_graph_is_an_error() {
    let new = CegBackend::open_in_memory().await.unwrap();
    let here = GraphScope::Local;
    new.upsert_node(node("user/1", here, 1, 1, ""), 0, false)
        .await
        .unwrap();
    let broken = br#"{"kind":"no such kind","key":null,"descriptor":"","made":""}"#;
    new.store::<_, crate::graph::Error, _>("a test", |s| {
        Ok(s.change(&[ceg_store::log::Change {
            space: spaces::CONTENT_MASTER,
            key: super::super::blobs::facts::ONLY,
            value: Some(broken),
        }])?)
    })
    .await
    .unwrap();
    let node = node("user/2", here, 1, 1, "");
    let tie = edge("tie", ("user/1", "user/2"), here, 1);
    let either = EdgeDirection::Both;
    let said = [
        new.get_node("user/1", here).await.map(|_| ()),
        new.upsert_node(node, 0, false).await,
        new.upsert_edge(tie, false).await,
        new.get_edges_for_node("user/1", here, either, None)
            .await
            .map(|_| ()),
        new.delete_node("user/1", here, true).await.map(|_| ()),
        new.drop_edge("tie").await,
    ];
    for (n, said) in said.into_iter().enumerate() {
        assert!(
            matches!(said, Err(crate::graph::Error::Backend(_))),
            "{n}: {said:?}"
        );
    }
}

// ---- damage and loss

/// How many keys these spaces have. A key without its fact is seen by no read.
async fn keys_in(new: &CegBackend, spaces: &[ceg_store::types::Space]) -> usize {
    let spaces = spaces.to_vec();
    let count = new.store::<_, crate::graph::Error, _>("a test", move |s| {
        let mut n = 0;
        for space in spaces {
            n += s.facts(space, &[], usize::MAX)?.len();
        }
        Ok(n)
    });
    count.await.unwrap()
}

/// Change one byte of the text that the store's facts have in this place. The store is closed.
fn damage(folder: &Path, text: &str) {
    let mut places = 0;
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if !path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("own-")
        {
            continue;
        }
        let mut bytes = std::fs::read(&path).unwrap();
        for i in 0..bytes.len().saturating_sub(text.len()) {
            if bytes[i..].starts_with(text.as_bytes()) {
                bytes[i] ^= 1;
                places += 1;
            }
        }
        std::fs::write(&path, bytes).unwrap();
    }
    assert!(places > 0, "{text} is in no fact");
}

/// A list serves what is left of it, the versions of a record are an error, and what is written anew by whoever finds none
/// counts as not there. Each damaged fact is told by its key. What was damaged can be deleted, and what is written anew is
/// whole again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_served_of_damaged_facts() {
    let folder = tempfile::tempdir().unwrap();
    let (a, here, either) = (AGENTS[0], GraphScope::Local, EdgeDirection::Both);
    let (hurt, whole) = (note(1, 1, 0), note(2, 2, 1));
    let read_to = StatementCursor {
        admitted_us: 77_001,
        statement_id: id(1),
    };
    let new = CegBackend::open(folder.path()).await.unwrap();
    for n in [&hurt, &whole] {
        new.agent_record_note(a, n).await.unwrap();
    }
    new.set_agent_record_feed(a, &read_to).await.unwrap();
    new.set_agent_record_view(a, &hurt.name_key, Some(&view(&[], 77_002)))
        .await
        .unwrap();
    let beside = view(&[1], View::FORGOTTEN_BESIDE);
    new.set_agent_record_view(a, &whole.name_key, Some(&beside))
        .await
        .unwrap();
    let heard = Heard {
        origin: hurt.origin.unwrap(),
        at_us: 77_003,
    };
    new.set_agent_record_origin(a, &heard).await.unwrap();
    new.upsert_node(node("user/1", here, 1, 1, "Zorilla"), 0, false)
        .await
        .unwrap();
    let mut tie = edge("tie", ("user/1", "user/2"), here, 1);
    tie.attributes = json!("Numbat");
    new.upsert_edge(tie, false).await.unwrap();
    let other = edge("other", ("user/2", "user/3"), here, 1);
    new.upsert_edge(other, false).await.unwrap();
    drop(new);
    let beside = format!(":{}", View::FORGOTTEN_BESIDE);
    for text in [
        "Quagga-1", "77001", "77002", "77003", "Zorilla", "Numbat", &beside,
    ] {
        damage(folder.path(), text);
    }
    let new = CegBackend::open(folder.path()).await.unwrap();
    assert!(new.absence().sure(), "each key is known");
    assert_eq!(new.agent_record_noted(&hurt.row).await.unwrap(), None);
    assert!(new.agent_record_versions(a, &hurt.name_key).await.is_err());
    let left = std::slice::from_ref(&whole);
    assert_eq!(new.agent_records_noted(a).await.unwrap(), left);
    assert_eq!(
        new.agent_record_writers(a).await.unwrap(),
        std::slice::from_ref(&whole.by)
    );
    let owed = async |n: &Note| {
        new.agent_records_to_grant(a, &n.by, &id(9), 1)
            .await
            .unwrap()
    };
    assert_eq!(owed(&hurt).await, []);
    assert_eq!(owed(&whole).await, left);
    assert!(new.agent_record_granted(&hurt.row, &id(9)).await.is_err());
    assert_eq!(new.agent_record_feed(a).await.unwrap(), None);
    assert!(new.agent_record_readers().await.unwrap().is_empty());
    assert_eq!(
        new.agent_record_view(a, &hurt.name_key).await.unwrap(),
        None
    );
    let beside = new.agent_record_view(a, &whole.name_key).await.unwrap();
    assert!(beside.is_some_and(|v| v.is_forgotten_beside()));
    assert_eq!(new.agent_record_origin(a).await.unwrap(), None);
    assert!(new.get_node("user/1", here).await.is_err());
    let edges = new.get_edges_for_node("user/2", here, either, None).await;
    assert_eq!(edges.unwrap().len(), 1, "the whole one");
    let told: Vec<_> = new
        .news()
        .damaged
        .into_iter()
        .map(|d| (d.kind, d.met))
        .collect();
    let once = [
        "AGENT_FEED",
        "AGENT_NOTES",
        "AGENT_ORIGIN",
        "AGENT_VIEWS",
        "GRAPH_EDGES",
        "GRAPH_NODES",
    ];
    let met = |k: &'static str| (k, 1 + usize::from(k == "AGENT_VIEWS"));
    assert_eq!(told, once.map(met));
    // each answer that lacked one is counted by its read, once, though no facts are lost
    for read in [
        "agent_record_noted",
        "agent_records_noted",
        "agent_record_writers",
        "agent_records_to_grant",
        "agent_record_feed",
        "agent_record_readers",
        "agent_record_view",
        "agent_record_origin",
        "graph get_edges_for_node",
    ] {
        assert_eq!(new.absence().given(read), 1, "{read}");
    }
    let mut anew = edge("tie", ("user/1", "user/2"), here, 1);
    anew.attributes = json!("Wombat");
    new.upsert_edge(anew, false).await.unwrap();
    let edges = new.get_edges_for_node("user/2", here, either, None).await;
    assert_eq!(edges.unwrap().len(), 2);
    let over = new
        .upsert_node(node("user/1", here, 1, 1, ""), 0, false)
        .await;
    assert!(over.is_err(), "its version is not known");
    assert_eq!(
        new.agent_record_noted(&whole.row).await.unwrap(),
        Some(whole.clone())
    );

    new.set_agent_record_feed(a, &read_to).await.unwrap();
    assert_eq!(new.agent_record_feed(a).await.unwrap(), Some(read_to));
    new.set_agent_record_origin(a, &heard).await.unwrap();
    assert_eq!(new.agent_record_origin(a).await.unwrap(), Some(heard));
    new.agent_record_note(a, &hurt).await.unwrap();
    assert_eq!(
        new.agent_record_noted(&hurt.row).await.unwrap(),
        Some(hurt.clone())
    );
    assert_eq!(new.agent_records_noted(a).await.unwrap().len(), 2);
    assert!(new.delete_node("user/1", here, true).await.unwrap());
    assert_eq!(new.get_node("user/1", here).await.unwrap(), None);
    let edges = new.get_edges_for_node("user/2", here, either, None).await;
    assert_eq!(edges.unwrap().len(), 1, "of another node");
    assert!(!new.delete_node("user/3", here, true).await.unwrap());
    let of_the_graph = [
        spaces::GRAPH_NODES,
        spaces::GRAPH_EDGES,
        spaces::GRAPH_EDGES_AT,
    ];
    assert_eq!(keys_in(&new, &of_the_graph).await, 0);
    for rest in ["orilla", "umbat"] {
        assert!(
            files_with(folder.path(), rest.as_bytes()).is_empty(),
            "{rest}"
        );
    }

    // a damaged note goes with the keys it is found by
    drop(new);
    damage(folder.path(), "Quagga-1");
    let new = CegBackend::open(folder.path()).await.unwrap();
    new.agent_record_gone(&hurt.row, None).await.unwrap();
    assert_eq!(
        new.agent_records_noted(a).await.unwrap(),
        std::slice::from_ref(&whole)
    );
    assert_eq!(new.agent_record_writers(a).await.unwrap(), [whole.by]);
    let of_notes = [
        spaces::AGENT_NOTES,
        spaces::AGENT_NOTES_NAMED,
        spaces::AGENT_NOTES_GIVEN,
    ];
    assert_eq!(keys_in(&new, &of_notes).await, 3, "of the whole one");
    assert!(files_with(folder.path(), b"uagga-1").is_empty());
}

/// A page of what is owed is full though a damaged note stands before the others, and their writer is still one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_note_is_not_in_the_way_of_the_next() {
    let folder = tempfile::tempdir().unwrap();
    let (a, hurt) = (AGENTS[0], note(1, 1, 0));
    let behind = (2..).map(|n| note(n, n, 0)).find(|n| n.row > hurt.row);
    let behind = behind.unwrap();
    let new = CegBackend::open(folder.path()).await.unwrap();
    for n in [&hurt, &behind] {
        new.agent_record_note(a, n).await.unwrap();
    }
    drop(new);
    damage(folder.path(), "Quagga-1\"");
    let new = CegBackend::open(folder.path()).await.unwrap();
    let owed = new.agent_records_to_grant(a, &hurt.by, &id(9), 1).await;
    assert_eq!(owed.unwrap(), [behind]);
    assert_eq!(new.agent_record_writers(a).await.unwrap(), [hurt.by]);
}

/// In a store that lost facts nobody knows of, each read that finds none goes on and is counted, and what is there is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_records_lost_counts() {
    let folder = tempfile::tempdir().unwrap();
    let (a, n, here) = (AGENTS[0], note(1, 1, 0), GraphScope::Local);
    let new = CegBackend::open(folder.path()).await.unwrap();
    new.agent_record_note(a, &n).await.unwrap();
    new.upsert_node(node("user/1", here, 1, 1, ""), 0, false)
        .await
        .unwrap();
    drop(new);
    super::super::lost::say(folder.path()).unwrap();
    let new = CegBackend::open(folder.path()).await.unwrap();
    macro_rules! counts {
        ($($read:literal: $call:expr),* $(,)?) => {$(
            assert_eq!(new.absence().given($read), 0, $read);
            $call.await.expect($read);
            assert_eq!(new.absence().given($read), 1, $read);
        )*};
    }
    let (row, either) = (RowId(id(9)), EdgeDirection::Both);
    counts![
        "agent_record_noted": new.agent_record_noted(&row),
        "agent_record_versions": new.agent_record_versions(a, &n.name_key),
        "agent_records_noted": new.agent_records_noted(a),
        "agent_record_writers": new.agent_record_writers(a),
        "agent_records_to_grant": new.agent_records_to_grant(a, &n.by, &id(9), 9),
        "agent_record_view": new.agent_record_view(a, &n.name_key),
        "agent_records_forgotten_beside": new.agent_records_forgotten_beside(a),
        "agent_record_origin": new.agent_record_origin(a),
        "agent_record_feed": new.agent_record_feed(a),
        "agent_record_readers": new.agent_record_readers(),
        "graph get_node": new.get_node("user/2", here),
        "graph get_edges_for_node": new.get_edges_for_node("user/1", here, either, None),
        "graph delete_node": new.delete_node("user/2", here, true),
    ];
    assert_eq!(new.agent_record_noted(&n.row).await.unwrap(), Some(n));
    assert!(new.get_node("user/1", here).await.unwrap().is_some());
}

/// Two writers at once: of two that expect one version one is refused, whoever is first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_writers_of_one_version_one_is_refused() {
    let new = CegBackend::open_in_memory().await.unwrap();
    let here = GraphScope::Local;
    let (under_way, mut at_once) = (AtomicUsize::new(0), 0);
    for version in 0..60 {
        let most = AtomicUsize::new(0);
        // each does its work on a thread of its own
        let put = async |us| {
            let others = under_way.fetch_add(1, Ordering::SeqCst);
            most.fetch_max(others + 1, Ordering::SeqCst);
            let done = new.upsert_node(node("user/1", here, 1, us, ""), version, false);
            let done = done.await;
            under_way.fetch_sub(1, Ordering::SeqCst);
            done
        };
        let (a, b, c, d) = tokio::join!(put(1), put(2), put(3), put(4));
        let kept = [a, b, c, d].iter().filter(|one| one.is_ok()).count();
        assert_eq!(kept, 1, "at version {version}");
        at_once += usize::from(most.into_inner() > 1);
    }
    assert!(at_once > 40, "two at one time in {at_once} rounds of 60");
}

// ---- another content master

/// The new master in the store's place for it, as its own record has it.
async fn keep_master(new: &CegBackend, master: [u8; 32]) {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode(master);
    let row = json!({"kind": "software", "key": text, "descriptor": "a test", "made": ""});
    new.store::<_, crate::graph::Error, _>("a test", move |s| {
        Ok(s.change(&[ceg_store::log::Change {
            space: spaces::CONTENT_MASTER,
            key: super::super::blobs::facts::ONLY,
            value: Some(row.to_string().as_bytes()),
        }])?)
    })
    .await
    .unwrap();
    assert_eq!(new.load_or_init_content_master().await.unwrap(), master);
}

/// All names are made anew under `master`, which is not kept yet.
async fn rename(new: &CegBackend, master: [u8; 32]) -> (usize, super::Renamed) {
    let renamed = new.statements::<_, crate::graph::Error, _>("a test", move |s| {
        let _alone = s.lock();
        let graph = super::super::graph::rename_all(s.store, &master)?;
        Ok((graph, super::rename_all(s.store, &master)?))
    });
    renamed.await.unwrap()
}

/// The graph answers as SQLite's after the master was changed, however often, and also where a change was cut off before the new
/// master was kept. No fact is left under an old name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn under_another_master_the_graph_is_the_same() {
    let folder = tempfile::tempdir().unwrap();
    let p = open(folder.path()).await;
    let mut d = Dice(crate::store::ceg::shifted(2026));
    let graph = [
        spaces::GRAPH_NODES,
        spaces::GRAPH_EDGES,
        spaces::GRAPH_EDGES_AT,
    ];
    // the reads are asked once in a round, and under some seeds no node has two edges just then
    for round in 1..16_u8 {
        for step in 0..150 {
            a_step(&p, &mut d, i64::from(round) * 1_000 + step).await;
        }
        let keys = keys_in(&p.new, &graph).await;
        if round % 2 == 0 {
            assert!(rename(&p.new, [100 + round; 32]).await.0 > 4, "and cut off");
        }
        assert!(rename(&p.new, [round; 32]).await.0 > 4);
        keep_master(&p.new, [round; 32]).await;
        every_read_of_the_graph(&p).await;
        assert_eq!(keys_in(&p.new, &graph).await, keys);
        assert_eq!(rename(&p.new, [round; 32]).await.0, 0, "all have it");
    }
    // each round has something to rename, and the reads after it something to find
    p.seen.these_at_least(&[
        ("a new node", 20),
        ("a node changes", 25),
        ("a node is deleted with its edges", 5),
        ("a new edge", 20),
        ("a new edge from a node to itself", 3),
        ("an edge is dropped", 5),
        ("read: a node", 25),
        ("read: several edges", 20),
        ("read: edges of one kind of more", 4),
    ]);
    for n in NODES {
        for scope in SCOPES {
            both!(graph p, delete_node(n, scope, true)).unwrap();
        }
    }
    assert_eq!(keys_in(&p.new, &graph).await, 0);
}

/// A record is found under its new name, with its forgettings, with what is shown of it and with the word that another agent forgot
/// it. A forgetting whose record's name nobody knows here goes, so that its row is opened again. A damaged note stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn under_another_master_the_records_are_found() {
    let folder = tempfile::tempdir().unwrap();
    let mut new = CegBackend::open(folder.path()).await.unwrap();
    let (old, master) = ([1; 32], [2; 32]);
    keep_master(&new, old).await;
    let names = [
        "graph/node/LOCAL/a",
        "graph/node/LOCAL/b",
        "graph/node/LOCAL/c",
    ];
    let a = AGENTS[0];
    for (agent, name) in [(a, names[0]), (AGENTS[1], names[1])] {
        let digest = crate::ask::agent_records::name_digest(agent, name);
        let theirs = crate::ask::agent_records::name_key(&new, &digest).await;
        assert_eq!(super::name_under(&old, agent, name), theirs.unwrap());
    }
    let at = |master: [u8; 32], n: usize| super::name_under(&master, a, names[n]);
    let of = |row, n: usize, says: bool| Note {
        name_key: at(old, n),
        name: says.then(|| names[n].to_owned()),
        ..note(row, 0, 0)
    };
    // the first record: a version, and a forgetting. Of the second only the forgetting is left. The third is damaged
    let notes = [
        of(1, 0, true),
        of(2, 0, false),
        of(3, 1, false),
        of(5, 2, true),
    ];
    for n in &notes {
        new.agent_record_note(a, n).await.unwrap();
    }
    new.agent_record_granted(&notes[0].row, &id(9))
        .await
        .unwrap();
    let shown = view(&[1], 88_001);
    new.set_agent_record_view(a, &at(old, 0), Some(&shown))
        .await
        .unwrap();
    let beside = view(&[5], View::FORGOTTEN_BESIDE);
    new.set_agent_record_view(a, &at(old, 2), Some(&beside))
        .await
        .unwrap();
    for hurt in [false, true] {
        if hurt {
            drop(new);
            damage(folder.path(), &format!(":{}", View::FORGOTTEN_BESIDE));
            new = CegBackend::open(folder.path()).await.unwrap();
        }
        let to = if hurt { [3; 32] } else { master };
        let done = rename(&new, to).await.1;
        assert_eq!((done.records, done.nameless), (2, usize::from(!hurt)));
        keep_master(&new, to).await;
        let mut both = new.agent_record_versions(a, &at(to, 0)).await.unwrap();
        both.sort_by_key(|n| n.name.is_none());
        let want = [0, 1].map(|n: usize| Note {
            name_key: at(to, 0),
            ..notes[n].clone()
        });
        assert_eq!(both, want);
        assert_eq!(new.agent_record_noted(&notes[2].row).await.unwrap(), None);
        assert_eq!(new.agent_records_noted(a).await.unwrap().len(), 3);
        let is = new.agent_record_view(a, &at(to, 0)).await.unwrap();
        assert_eq!(is, Some(shown.clone()));
        let is = new.agent_record_view(a, &at(to, 2)).await.unwrap();
        assert!(is.unwrap().is_forgotten_beside());
        let is = new.agent_records_forgotten_beside(a).await.unwrap();
        assert_eq!(is, [at(to, 2)]);
        // whom a version was given to stays with it
        let owed = new.agent_records_to_grant(a, &notes[0].by, &id(9), 9).await;
        assert_eq!(owed.unwrap().len(), 2);
        assert_eq!(keys_in(&new, &[spaces::AGENT_NOTES_NAMED]).await, 3);
        assert_eq!(keys_in(&new, &[spaces::AGENT_NOTES_GIVEN]).await, 3);
        assert_eq!(keys_in(&new, &[spaces::AGENT_VIEWS]).await, 2);
    }
    drop(new);
    damage(folder.path(), "graph/node/LOCAL/c");
    let new = CegBackend::open(folder.path()).await.unwrap();
    rename(&new, [4; 32]).await;
    assert_eq!(keys_in(&new, &[spaces::AGENT_NOTES]).await, 3);
    assert_eq!(new.news().damaged[0].kind, "AGENT_NOTES");
    // a damaged view that says nothing of another agent does not stop it, and nothing is shown
    drop(new);
    damage(folder.path(), "88001");
    let new = CegBackend::open(folder.path()).await.unwrap();
    assert_eq!(rename(&new, [5; 32]).await.1.records, 1);
    let is = new.agent_record_versions(a, &at([5; 32], 0)).await;
    assert_eq!(is.unwrap().len(), 2);
    let is = new.agent_record_view(a, &at([5; 32], 0)).await;
    assert_eq!(is.unwrap(), None);
}

/// A damaged edge goes with its node, and leaves no key at either end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_edge_goes_with_its_node() {
    let folder = tempfile::tempdir().unwrap();
    let here = GraphScope::Local;
    let new = CegBackend::open(folder.path()).await.unwrap();
    let put = new.upsert_node(node("user/1", here, 1, 1, ""), 0, false);
    put.await.unwrap();
    for (id, with, text) in [("tie", "user/1", "Numbat"), ("other", "user/3", "Wombat")] {
        let mut e = edge(id, (with, "user/2"), here, 1);
        e.attributes = json!(text);
        new.upsert_edge(e, false).await.unwrap();
    }
    drop(new);
    damage(folder.path(), "Numbat");
    let new = CegBackend::open(folder.path()).await.unwrap();
    let at = new.get_edges_for_node("user/2", here, EdgeDirection::Both, None);
    assert_eq!(at.await.unwrap().len(), 1, "the other can be read");
    assert!(new.delete_node("user/1", here, true).await.unwrap());
    assert_eq!(keys_in(&new, &[spaces::GRAPH_EDGES]).await, 1);
    assert_eq!(keys_in(&new, &[spaces::GRAPH_EDGES_AT]).await, 2);
    assert!(files_with(folder.path(), b"umbat").is_empty());
}

/// While the names are half made no door that finds by a name answers, each asked alone. What is found by its row is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn while_the_names_are_half_made_no_name_is_told() {
    let folder = tempfile::tempdir().unwrap();
    let new = CegBackend::open(folder.path()).await.unwrap();
    let (a, key) = ("agent/a", id(7));
    assert_eq!(new.agent_record_versions(a, &key).await.unwrap(), []);
    let half = new.statements::<_, crate::graph::Error, _>("a test", |s| {
        let _alone = s.lock();
        s.store.change(&[ceg_store::log::Change {
            space: spaces::NAMES_UNDER_WAY,
            key: &[0],
            value: Some(&[]),
        }])?;
        Ok(())
    });
    half.await.unwrap();
    let said = [
        new.agent_record_versions(a, &key).await.err(),
        new.agent_record_view(a, &key).await.err(),
        new.agent_records_forgotten_beside(a).await.err(),
    ];
    for (n, e) in said.into_iter().enumerate() {
        let why = e.unwrap_or_else(|| panic!("door {n} answers")).to_string();
        assert!(why.contains("Engine::make_new_content_keys"), "{why}");
    }
    assert_eq!(new.agent_records_noted(a).await.unwrap(), []);
}

/// How long the renaming takes, and how much is written. Run by hand: `--run-ignored only`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement"]
async fn how_long_a_large_graph_takes() {
    let folder = tempfile::tempdir().unwrap();
    let new = CegBackend::open(folder.path()).await.unwrap();
    keep_master(&new, [1; 32]).await;
    let n = 100_000;
    let put = new.statements::<_, crate::graph::Error, _>("a test", move |s| {
        let _alone = s.lock();
        super::super::graph::many_nodes(s.store, &[1; 32], n)?;
        Ok(())
    });
    put.await.unwrap();
    let size = || -> u64 {
        let files = std::fs::read_dir(folder.path()).unwrap();
        files.map(|f| f.unwrap().metadata().unwrap().len()).sum()
    };
    let (before, at) = (size(), crate::host::clock::current().monotonic());
    let (graph, _) = rename(&new, [2; 32]).await;
    println!(
        "{graph} renamed in {:?}; files {before} -> {}",
        crate::host::clock::current().monotonic() - at,
        size()
    );
    assert_eq!(graph, n + n / 10);
}
