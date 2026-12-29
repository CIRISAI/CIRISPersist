//! The steps and the reads of what stands on the genesis (builds, file trees,
//! the accord), and of the agent's graph.

use super::reads::{text, Ans, Read};
use super::side::Side;
use super::world::Op;
use ciris_persist::ask::accord::accord_history;
use ciris_persist::federation::edition2::fixture_genesis::FAMILY_KEY_ID;
use ciris_persist::federation::edition2::halt::{halt_in_force, put_accord_row};

/// A step of these; `None` when `op` is another one.
pub async fn act(side: &Side, op: &Op) -> Option<Ans> {
    let e = side.engine();
    Some(match op {
        Op::BuildBytes(row, b) => text(e.put_build_manifest_bytes(row, b).await),
        Op::TreeBytes(row, b) => text(e.put_file_tree_bytes(row, b).await),
        Op::Evict(budget) => text(e.evict_file_tree_cache(*budget).await),
        Op::Accord(b) => text(put_accord_row(side.dir(), b).await),
        Op::Node(..) | Op::Edge(_) | Op::Forget(..) => graph::act(side, op).await,
        _ => return None,
    })
}

/// `r`: a row; `k`: a project and a version, or a node of the graph and its scope.
pub const NAMES: [&str; 10] = [
    "halt_in_force",
    "halt_latch",
    "accord_history",
    "build_standing",
    "builds_of",
    "tree_standing",
    "trees_of",
    "tree_cache_bytes",
    "graph_node",
    "graph_edges",
];

/// Put `q`, one of [`NAMES`], to `side`. `now_ms` is the world's clock.
pub async fn ask(side: &Side, q: &Read, now_ms: i64) -> Ans {
    let (e, d) = (side.engine(), side.dir());
    let now = chrono::DateTime::from_timestamp_millis(now_ms).expect("an instant");
    match q.name {
        "halt_in_force" => text(halt_in_force(d, FAMILY_KEY_ID, now).await),
        "halt_latch" => text(d.get_halt_latch(FAMILY_KEY_ID).await),
        "accord_history" => text(accord_history(d, 0).await),
        "build_standing" => text(e.build_standing(&q.r[0]).await),
        "builds_of" => text(e.builds_of(&q.k[0], &q.k[1], None).await),
        "tree_standing" => text(e.file_tree_standing(&q.r[0]).await),
        "trees_of" => text(e.file_trees_of(&q.k[0], &q.k[1], None).await),
        "tree_cache_bytes" => text(e.file_tree_cache_held_bytes().await),
        "graph_node" | "graph_edges" => graph::ask(side, q).await,
        other => panic!("no read is called {other}"),
    }
}

#[cfg(feature = "cirisgraph")]
mod graph {
    use super::{text, Ans, Op, Read, Side};
    use ciris_persist::engine::BackendDispatch;
    use ciris_persist::graph::sqlite::SqliteGraphBackend;
    use ciris_persist::graph::types::{EdgeDirection, GraphEdge, GraphScope};
    use ciris_persist::graph::GraphService as _;

    fn scope(s: &str) -> GraphScope {
        serde_json::from_value(s.into()).expect("a scope")
    }

    pub async fn act(side: &Side, op: &Op) -> Ans {
        let e = side.engine();
        match op {
            Op::Node(n, expected) => {
                let n = serde_json::from_str(n).expect("a node");
                text(e.agent_graph_put_node(n, *expected).await)
            }
            Op::Edge(edge) => {
                let edge = serde_json::from_str(edge).expect("an edge");
                text(e.agent_graph_put_edge(edge).await)
            }
            Op::Forget(n, s) => text(e.agent_graph_forget_node(n, scope(s)).await),
            _ => unreachable!("not of the graph"),
        }
    }

    pub async fn ask(side: &Side, q: &Read) -> Ans {
        macro_rules! on_graph {
            ($g:ident => $e:expr) => {
                match side.engine().backend() {
                    BackendDispatch::Sqlite(b) => {
                        let $g = &SqliteGraphBackend::new(b.conn_handle());
                        $e
                    }
                    #[cfg(feature = "ceg")]
                    BackendDispatch::Ceg(b) => {
                        let $g = b.as_ref();
                        $e
                    }
                    #[allow(unreachable_patterns)]
                    _ => panic!("no store of this test"),
                }
            };
        }
        let (id, s) = (&q.k[0], scope(&q.k[1]));
        if q.name == "graph_node" {
            return text(on_graph!(g => g.get_node(id, s).await));
        }
        let edges = on_graph!(g => g.get_edges_for_node(id, s, EdgeDirection::Both, None).await);
        text(edges.map(|mut v: Vec<GraphEdge>| {
            // Edges of one instant have no order of their own in SQLite: see
            // `reads::HIDDEN`. The order of the instants is compared.
            for of_one in v.chunk_by_mut(|a, b| a.created_at == b.created_at) {
                of_one.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
            }
            v
        }))
    }
}

#[cfg(not(feature = "cirisgraph"))]
mod graph {
    use super::{Ans, Op, Read, Side};

    const WITHOUT: &str = "this test was built without the graph";

    pub async fn act(_: &Side, _: &Op) -> Ans {
        panic!("{WITHOUT}")
    }

    pub async fn ask(_: &Side, _: &Read) -> Ans {
        panic!("{WITHOUT}")
    }
}
