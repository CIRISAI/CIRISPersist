//! Two places an agent runs in, for the tests of what it keeps: each has its
//! own store and its own key, on a node of the agent's owner's, and the rows
//! cross as a peer's do. Needs `agent_scene`, `erase_scene` and `scene_clock`
//! beside it.

#![allow(dead_code)]

use super::agent_scene::*;
use super::{erase_scene, scene_clock};
use chrono::{DateTime, Utc};
use ciris_persist::ask::agent_records::{Standing, Versions};
use ciris_persist::ask::occurrence_plan::OwedScope;
use ciris_persist::engine::BackendDispatch;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::graph::{
    sqlite::SqliteGraphBackend, EdgeDirection, GraphEdge, GraphNode, GraphScope, GraphService,
};
use ciris_persist::{AgentPut, AgentSync, Engine};
use serde_json::Value;

/// Two places of the agent `w.a`: the first writes with its first key on the
/// node `w.n1`, the second with `w.a2` on `w.n2`.
pub struct Two {
    pub w: Box<World>,
    pub wire: tokio::sync::Mutex<Wire>,
}

/// A step of a test, off its stack: a test runs on a thread with 2 MiB.
pub type Step<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// The stores of the two places.
pub type On<'a> = [&'a str; 2];
/// Both in memory.
pub const SQLITE: On<'static> = [M, M];

impl Two {
    pub fn one(&self) -> &Engine {
        &self.w.a.engine
    }

    pub fn two(&self) -> &Engine {
        &self.w.a2.engine
    }

    /// The first place knows the agent and its owner; the second starts with
    /// the records of the nodes and people. Both keys are added with their
    /// store's content keys, and what crosses has crossed.
    pub fn new<'a>(on: On<'a>) -> Step<'a, Self> {
        Box::pin(async move {
            let two = Self::apart(on).await;
            two.adds_second(ADDED).await;
            two.meet().await;
            two
        })
    }

    /// [`Two::new`] before the second key is added.
    pub fn apart<'a>(on: On<'a>) -> Step<'a, Self> {
        Box::pin(async move {
            let two = Self::unowned(on).await;
            two.owned().await;
            two
        })
    }

    /// [`Two::apart`] before anybody owns the agent.
    pub fn unowned<'a>(on: On<'a>) -> Step<'a, Self> {
        Box::pin(async move {
            scene_clock::now();
            let me = Self {
                w: Box::new(world_on(on).await),
                wire: tokio::sync::Mutex::default(),
            };
            hold(me.one(), &me.w.records().await).await;
            me.knows_the_nodes(&me.w.a2).await;
            me
        })
    }

    /// The owner binds the agent, and states its first key's content keys.
    pub fn owned(&self) -> Step<'_, ()> {
        Box::pin(async {
            hold(self.one(), &self.w.agent_bound().await).await;
            self.states(&self.w.a, ADDED - 1).await;
        })
    }

    /// The store of `place` has the records of the owner, their nodes and the
    /// place's own key, and the owner's bindings of the nodes.
    pub fn knows_the_nodes<'a>(&'a self, place: &'a erase_scene::Person) -> Step<'a, ()> {
        Box::pin(async move {
            let w = &self.w;
            for record in [&w.p, &w.n1, &w.n2, place] {
                hold(&place.engine, std::slice::from_ref(&record.record)).await;
            }
            hold(&place.engine, &w.records().await[7..11]).await;
        })
    }

    /// The owner states `key` as a key of the agent's, with its content keys,
    /// over what the first place holds.
    pub fn states<'a>(&'a self, key: &'a erase_scene::Person, ts: u64) -> Step<'a, ()> {
        self.states_at(self.one(), key, ts)
    }

    /// [`Two::states`] over what `store` holds.
    pub fn states_at<'a>(
        &'a self,
        store: &'a Engine,
        key: &'a erase_scene::Person,
        ts: u64,
    ) -> Step<'a, ()> {
        Box::pin(async move {
            let by = (&self.w.p, &self.w.p.pen);
            let content = content_keys(&key.engine).await;
            let at = OwedScope::SelfScope;
            hold(store, std::slice::from_ref(&key.record)).await;
            let rows = add_key_with(store, by, &self.w.a, key, &at, ts, Some(&content))
                .await
                .expect("the owner states the key");
            hold(store, &rows).await;
        })
    }

    pub fn adds_second(&self, ts: u64) -> Step<'_, ()> {
        self.states(&self.w.a2, ts)
    }

    /// The owner ends the second key, holding good `trusted` of it (everything
    /// where `None`), at the first place.
    pub fn ends_second<'a>(&'a self, trusted: Option<&'a [RowId]>) -> Step<'a, ()> {
        Box::pin(async move {
            let by = (&self.w.p, &self.w.p.pen);
            let (a, a2, at) = (&self.w.a, &self.w.a2, scene_clock::now_ms());
            let rows = end_key_trusting(self.one(), by, a, a2, trusted, at)
                .await
                .expect("the owner ends the key");
            hold(self.one(), &rows).await;
        })
    }

    /// Both ways until nothing new crosses, without either looking at it.
    pub fn cross(&self) -> Step<'_, ()> {
        Box::pin(async {
            let (one, two) = (&self.w.n1, &self.w.n2);
            let [one, two] =
                [(self.one(), one), (self.two(), two)].map(|(store, node)| Place { store, node });
            self.wire.lock().await.meet(one, two).await;
        })
    }

    /// Everything is offered again, as after the way between them was lost.
    pub async fn forget_what_crossed(&self) {
        *self.wire.lock().await = Wire::default();
    }

    /// What crosses crosses, and each place brings its graph to it, until
    /// neither has more to do.
    pub fn meet(&self) -> Step<'_, ()> {
        let wire = &self.wire;
        Box::pin(async move {
            let one = (self.one(), &self.w.n1);
            let two = (self.two(), &self.w.n2);
            bring_together(&mut *wire.lock().await, one, two).await;
        })
    }
}

/// What two stores have for each other crosses, and each brings its graph to
/// it, until neither has more to do.
pub fn bring_together<'a>(
    wire: &'a mut Wire,
    one: (&'a Engine, &'a erase_scene::Person),
    two: (&'a Engine, &'a erase_scene::Person),
) -> Step<'a, ()> {
    Box::pin(async move {
        let [a, b] = [one, two].map(|(store, node)| Place { store, node });
        for _ in 0..6 {
            wire.meet(a, b).await;
            if quiet(&sync(one.0).await) && quiet(&sync(two.0).await) {
                return;
            }
        }
        panic!("the two places do not settle");
    })
}

pub fn quiet(s: &AgentSync) -> bool {
    *s == AgentSync {
        not_ready: s.not_ready,
        agent: s.agent.clone(),
        unrecorded: s.unrecorded,
        sealed: s.sealed,
        places: s.places,
        keyless: s.keyless,
        ..AgentSync::default()
    }
}

pub fn sync(e: &Engine) -> Step<'_, AgentSync> {
    sync_of(e, false)
}

/// A sync that looks at every record.
pub fn sync_all(e: &Engine) -> Step<'_, AgentSync> {
    sync_of(e, true)
}

fn sync_of(e: &Engine, full: bool) -> Step<'_, AgentSync> {
    Box::pin(async move {
        let done = e.agent_graph_sync(full).await.expect("sync");
        assert_eq!(done.failed, 0, "{done:?}");
        done
    })
}

macro_rules! on_graph {
    ($e:expr, $g:ident => $what:expr) => {
        match $e.backend() {
            BackendDispatch::Sqlite(store) => {
                let $g = SqliteGraphBackend::new(store.conn_handle());
                $what
            }
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg($g) => $what,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres($g) => $what,
        }
    };
}

pub async fn node(e: &Engine, id: &str) -> Option<GraphNode> {
    on_graph!(e, g => g.get_node(id, GraphScope::Local).await).expect("the graph is read")
}

/// Write the node to the graph alone, as from before there were records.
pub async fn put_unrecorded(e: &Engine, node: GraphNode, version: i32) {
    on_graph!(e, g => g.upsert_node(node, version, false).await).expect("the node is written");
}

/// Delete the node from the graph alone.
pub async fn delete_unrecorded(e: &Engine, id: &str) {
    on_graph!(e, g => g.delete_node(id, GraphScope::Local, true).await).expect("deleted");
}

pub async fn says(e: &Engine, id: &str) -> Option<Value> {
    node(e, id).await.map(|n| n.attributes)
}

pub fn a_node(id: &str, attributes: Value, at: DateTime<Utc>) -> GraphNode {
    GraphNode {
        node_id: id.into(),
        scope: GraphScope::Local,
        node_type: "user".into(),
        attributes,
        version: 1,
        updated_by: "test".into(),
        updated_at: at,
        created_at: at,
        signature: None,
        signing_key_id: None,
        signature_verified: false,
    }
}

/// Put the node as the agent does: read it, change it, write it with the
/// version read. What the engine answers.
pub fn put_any<'a>(e: &'a Engine, id: &'a str, attributes: Value) -> Step<'a, AgentPut> {
    Box::pin(async move {
        let version = node(e, id).await.map_or(0, |n| n.version);
        let put = e
            .agent_graph_put_node(a_node(id, attributes, scene_clock::now()), version)
            .await
            .expect("the node is put");
        assert_eq!(node(e, id).await.map(|n| n.version), Some(put.version));
        put
    })
}

/// [`put_any`] of a node that gets a record.
pub fn put<'a>(e: &'a Engine, id: &'a str, attributes: Value) -> Step<'a, ()> {
    Box::pin(async move {
        let put = put_any(e, id, attributes).await;
        assert!(put.recorded, "{put:?}");
    })
}

pub fn forget<'a>(e: &'a Engine, id: &'a str) -> Step<'a, bool> {
    Box::pin(async move {
        e.agent_graph_forget_node(id, GraphScope::Local)
            .await
            .expect("the node is forgotten")
    })
}

/// The name of a node's record.
pub fn of_node(id: &str) -> String {
    format!("graph/node/LOCAL/{id}")
}

pub fn versions<'a>(e: &'a Engine, id: &'a str) -> Step<'a, Versions> {
    Box::pin(async move {
        e.agent_record_read(&of_node(id))
            .await
            .expect("the record is read")
    })
}

/// Whether the agent forgot the node, and no version of it is held here.
pub async fn is_forgotten(e: &Engine, id: &str) -> bool {
    let v = versions(e, id).await;
    v.standing == Standing::Forgotten && v.held().is_empty()
}

/// The edge `from -> to`, as the agent writes one.
pub fn an_edge(from: &str, to: &str) -> GraphEdge {
    GraphEdge {
        edge_id: format!("{from}->{to}->KNOWS"),
        source_node_id: from.into(),
        target_node_id: to.into(),
        scope: GraphScope::Local,
        relationship: "KNOWS".into(),
        weight: Some(1.0),
        attributes: serde_json::json!({"since": "today"}),
        created_at: scene_clock::now(),
    }
}

pub fn put_edge<'a>(e: &'a Engine, from: &'a str, to: &'a str) -> Step<'a, AgentPut> {
    Box::pin(async move {
        e.agent_graph_put_edge(an_edge(from, to))
            .await
            .expect("the edge is put")
    })
}

/// The edge `from -> to` in the graph alone, by the id the agent gives it, as
/// from before there were records. On Postgres the graph takes no such id.
#[allow(irrefutable_let_patterns)] // one kind of store without `postgres`
pub async fn put_edge_unrecorded(e: &Engine, from: &str, to: &str) {
    if let BackendDispatch::Sqlite(store) = e.backend() {
        let graph = SqliteGraphBackend::new(store.conn_handle());
        let put = graph.upsert_edge(an_edge(from, to), false).await;
        put.expect("the edge is written");
    }
    #[cfg(feature = "ceg")]
    if let BackendDispatch::Ceg(graph) = e.backend() {
        let put = graph.upsert_edge(an_edge(from, to), false).await;
        put.expect("the edge is written");
    }
}

async fn edges_of(e: &Engine, id: &str) -> Vec<GraphEdge> {
    let (scope, either) = (GraphScope::Local, EdgeDirection::Both);
    on_graph!(e, g => g.get_edges_for_node(id, scope, either, None).await)
        .expect("the graph is read")
}

/// The edges of a node, either way, each as `{source}->{target}`.
pub async fn edges(e: &Engine, id: &str) -> Vec<String> {
    let edge = |e: GraphEdge| format!("{}->{}", e.source_node_id, e.target_node_id);
    let mut out: Vec<String> = edges_of(e, id).await.into_iter().map(edge).collect();
    out.sort();
    out
}

/// Their ids.
pub async fn edge_ids(e: &Engine, id: &str) -> Vec<String> {
    let edges = edges_of(e, id).await.into_iter();
    let mut out: Vec<String> = edges.map(|e| e.edge_id).collect();
    out.sort();
    out
}

/// The tables of the store that have `text` in them.
pub fn has<'a>(e: &'a Engine, text: &'a str) -> Step<'a, Vec<String>> {
    Box::pin(async move {
        let mut tables = match e.backend() {
            BackendDispatch::Sqlite(store) => tables_with(&store.conn_handle().lock(), text),
            #[cfg(feature = "ceg-under-test")]
            BackendDispatch::Ceg(store) => ceg_places_with(store, text).await,
            #[cfg(all(feature = "ceg", not(feature = "ceg-under-test")))]
            BackendDispatch::Ceg(_) => panic!("no address here opens this backend"),
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(store) => {
                let client = store.pool().get().await.expect("a connection");
                let places = erase_scene::places_in(&client, text.as_bytes()).await;
                let table = |(place, _): (String, usize)| place.split('.').nth(1).map(Into::into);
                places.into_iter().filter_map(table).collect()
            }
        };
        tables.sort();
        tables.dedup();
        tables
    })
}

/// The spaces of the store with `text` in them, and beyond what is asked of SQLite the files: a text that no space has
/// any more must not be left in one. The notes go by the name of SQLite's table, for which a test asks.
#[cfg(feature = "ceg-under-test")]
async fn ceg_places_with(store: &ciris_persist::store::ceg::CegBackend, text: &str) -> Vec<String> {
    let below = store.for_tests();
    let held = below.places_with(text).await.expect("the store is read");
    let named = |space: &str| match space {
        "AGENT_NOTES" => "local_agent_records".to_owned(),
        other => other.to_owned(),
    };
    let mut places: Vec<String> = held.into_iter().map(named).collect();
    if places.is_empty() {
        let files =
            erase_scene::on_disk::found_on_disk(below.folder(), &[text.as_bytes().to_vec()]);
        places.extend(files.into_iter().map(|(file, _)| file));
    }
    places
}

/// Writing `what` fails on this in-memory store (`INSERT ON a_table`, `UPDATE OF
/// a_column ON a_table`), until [`works_again`].
pub fn fails_at(e: &Engine, what: &str) {
    #[cfg(feature = "ceg-under-test")]
    if let BackendDispatch::Ceg(store) = e.backend() {
        return store.for_tests().fails(match what {
            "INSERT ON local_agent_record_views" => "set_agent_record_view",
            "INSERT ON local_agent_record_feed" => "set_agent_record_feed",
            "UPDATE OF granted_to ON local_agent_records" => "agent_record_granted",
            other => panic!("ceg: no function is known for: {other}"),
        });
    }
    in_sqlite(
        e,
        &format!("CREATE TRIGGER planted BEFORE {what} BEGIN SELECT RAISE(ABORT, 'planted'); END"),
    );
}

pub fn works_again(e: &Engine) {
    #[cfg(feature = "ceg-under-test")]
    if let BackendDispatch::Ceg(store) = e.backend() {
        return store.for_tests().works_again();
    }
    in_sqlite(e, "DROP TRIGGER planted");
}

#[allow(irrefutable_let_patterns)] // the one backend, where it is built alone
fn in_sqlite(e: &Engine, sql: &str) {
    let BackendDispatch::Sqlite(store) = e.backend() else {
        panic!("an in-memory story");
    };
    store.conn_handle().lock().execute_batch(sql).expect("run");
}

fn tables_with(c: &rusqlite::Connection, text: &str) -> Vec<String> {
    let mut tables = c
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .expect("tables");
    let names: Vec<String> = tables
        .query_map([], |r| r.get(0))
        .expect("tables")
        .map(|r| r.expect("a name"))
        .collect();
    let mut out = Vec::new();
    for t in names {
        let mut rows = c.prepare(&format!("SELECT * FROM \"{t}\"")).expect("rows");
        let columns = rows.column_count();
        let mut found = rows.query([]).expect("rows");
        while let Some(r) = found.next().expect("row") {
            for i in 0..columns {
                use rusqlite::types::ValueRef;
                let bytes = match r.get_ref(i).expect("a value") {
                    ValueRef::Text(b) | ValueRef::Blob(b) => b,
                    _ => continue,
                };
                if bytes.windows(text.len()).any(|w| w == text.as_bytes()) {
                    out.push(t.clone());
                }
            }
        }
    }
    out
}
