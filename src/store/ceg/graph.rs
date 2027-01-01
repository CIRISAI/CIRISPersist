//! The agent's graph (feature `cirisgraph`): its nodes and edges, which on SQLite are two tables of their own. The agent's
//! records are statements, and the graph shows them; it also has nodes that no record speaks of.
//!
//! **Only what `engine::agent_doors` asks is here**: one node, one edge, the edges at a node. Searches, counts, walks and the
//! mark "deleted" are the old way of asking, by SQL over JSON. Only the Python surface asks them, and they say "not yet"
//! (`design/ceg-store/step2/AGENT.md`, section 8).
//!
//! - **A node's id can name a person**, and a key stays readable after its fact was deleted. So a key is a hash with this
//!   device's content master in it. Without the master every function here is an error.
//! - Each write is one change of facts under the one writer's lock.
//!
//! It is no store trait, so `shell.py` does not know it: a new function is added here by hand.
use std::collections::BTreeMap;

use ceg_store::Error as StoreError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::blobs::facts::{encode, get, is_there, key, sha_at, under, Batch, Sha};
use super::fold::before;
use super::{not_yet, spaces, CegBackend, CegStore};
use crate::graph::records::DropEdge;
use crate::graph::types::{
    EdgeDirection, GraphEdge, GraphNode, GraphScope, KhopEntry, ListCursor, NodeFilter,
    NodeListPage, TraversalConfig,
};
use crate::graph::{Error, GraphService, DEFAULT_MAX_ATTRIBUTES_BYTES};

type Kept<T> = Result<T, StoreError>;

/// A node, as SQLite's row has it: the attributes and the times are the same texts.
#[derive(Serialize, Deserialize)]
pub(super) struct Node {
    pub(super) id: String,
    pub(super) scope: String,
    pub(super) kind: String,
    pub(super) attributes: String,
    pub(super) version: i32,
    pub(super) by: String,
    pub(super) updated: String,
    pub(super) created: String,
    pub(super) signature: Option<String>,
    pub(super) signer: Option<String>,
    pub(super) verified: bool,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Edge {
    pub(super) id: String,
    pub(super) from: String,
    pub(super) to: String,
    pub(super) scope: String,
    pub(super) relationship: String,
    /// The bits of the number, for JSON has no word for some of them.
    pub(super) weight: Option<u64>,
    pub(super) attributes: String,
    pub(super) created: String,
}

/// The secret in every key here.
#[derive(Clone, Copy)]
pub(super) struct Keyed(pub(super) [u8; 32]);

impl Keyed {
    /// Keyed inside and outside, as the key of a record's name is (`ask::agent_records::name_key`).
    fn hash(&self, kind: &str, scope: &str, id: &str) -> Sha {
        let of = |m: &[u8]| {
            Sha256::new()
                .chain_update(self.0)
                .chain_update(m)
                .finalize()
        };
        let what = Sha256::digest(format!("ceg:{kind}:v1 {scope} {id}"));
        of(&of(&what)).into()
    }

    pub(super) fn node(&self, scope: &str, id: &str) -> Sha {
        self.hash("graph-node", scope, id)
    }

    pub(super) fn edge(&self, id: &str) -> Sha {
        self.hash("graph-edge", "-", id)
    }

    /// The edge under each of its ends, once if it is a loop.
    pub(super) fn ends(&self, e: &Edge) -> Vec<Vec<u8>> {
        let at = |id: &str| key(&[&self.node(&e.scope, id), &self.edge(&e.id)]);
        let mut ends = vec![at(&e.from), at(&e.to)];
        ends.dedup();
        ends
    }
}

pub(super) fn attributes_text(
    attributes: &serde_json::Value,
    bulk_import: bool,
) -> Result<String, Error> {
    let text = serde_json::to_string(attributes)
        .map_err(|e| Error::Internal(format!("attributes serialize: {e}")))?;
    let cap = std::env::var("CIRIS_PERSIST_GRAPH_MAX_ATTRIBUTES_BYTES").ok();
    let cap = cap.and_then(|s| s.parse().ok());
    let cap = cap.unwrap_or(DEFAULT_MAX_ATTRIBUTES_BYTES);
    if !bulk_import && text.len() > cap {
        return Err(Error::AttributesTooLarge {
            bytes: text.len(),
            cap,
        });
    }
    Ok(text)
}

fn attributes_of(text: &str) -> Result<serde_json::Value, Error> {
    serde_json::from_str(text).map_err(|e| Error::Backend(format!("attributes JSON decode: {e}")))
}

pub(super) fn time_text(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn time_of(text: &str) -> Result<DateTime<Utc>, Error> {
    DateTime::parse_from_rfc3339(text)
        .map(|at| at.with_timezone(&Utc))
        .map_err(|e| Error::Backend(format!("datetime parse: {e} (raw={text})")))
}

fn scope_of(text: &str) -> Result<GraphScope, Error> {
    GraphScope::from_sql_str(text).ok_or_else(|| Error::Backend("unknown scope".into()))
}

impl Node {
    fn read(self) -> Result<GraphNode, Error> {
        Ok(GraphNode {
            scope: scope_of(&self.scope)?,
            attributes: attributes_of(&self.attributes)?,
            updated_at: time_of(&self.updated)?,
            created_at: time_of(&self.created)?,
            node_id: self.id,
            node_type: self.kind,
            version: self.version,
            updated_by: self.by,
            signature: self.signature,
            signing_key_id: self.signer,
            signature_verified: self.verified,
        })
    }
}

impl Edge {
    fn read(self) -> Result<GraphEdge, Error> {
        Ok(GraphEdge {
            scope: scope_of(&self.scope)?,
            attributes: attributes_of(&self.attributes)?,
            created_at: time_of(&self.created)?,
            edge_id: self.id,
            source_node_id: self.from,
            target_node_id: self.to,
            relationship: self.relationship,
            weight: self.weight.map(f64::from_bits),
        })
    }
}

/// The edge goes, from both its ends. One that cannot be read has to go too: its ends are looked for by its key.
fn forget_edge(store: &CegStore, batch: &mut Batch, keyed: &Keyed, edge: &Sha) -> Kept<()> {
    let ends = match get::<Edge>(store, spaces::GRAPH_EDGES, edge) {
        Ok(None) => return Ok(()),
        Ok(Some(e)) => keyed.ends(&e),
        Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => {
            let mut all = under(store, spaces::GRAPH_EDGES_AT, &[])?;
            all.retain(|k| k.ends_with(edge));
            all
        }
        Err(e) => return Err(e),
    };
    for end in ends {
        batch.delete(spaces::GRAPH_EDGES_AT, end);
    }
    batch.delete(spaces::GRAPH_EDGES, edge.to_vec());
    Ok(())
}

/// **Every node and edge gets the name it has under `master`.** A name has the content master in it, so under a new one none would
/// be found, and what is to be forgotten would stay. The values have the scope and the id, so the old master is not needed, and
/// whatever name a fact has now, this makes the right one. How many were renamed.
///
/// Each fact goes in one change with its old name, some hundred together. The caller has the lock, and keeps the new master
/// **after** this: a cut before that leaves the master missing, and the next order renames all of it again.
///
/// One that is damaged keeps its old name. No call finds it any more, and the news names it.
pub(super) fn rename_all(store: &CegStore, master: &[u8; 32]) -> Kept<usize> {
    // few in tests, so that there is more to cut
    const AT_ONCE: usize = if cfg!(feature = "ceg-under-test") {
        4
    } else {
        256
    };
    let (keyed, mut renamed) = (Keyed(*master), 0);
    for some in under(store, spaces::GRAPH_NODES, &[])?.chunks(AT_ONCE) {
        let (mut batch, before_it) = (Batch::default(), renamed);
        for old in some {
            let node = before(get::<Node>(store, spaces::GRAPH_NODES, old))?;
            let Some(node) = node else { continue };
            let new = keyed.node(&node.scope, &node.id);
            if old[..] != new {
                batch.delete(spaces::GRAPH_NODES, old.clone());
                batch.put(spaces::GRAPH_NODES, new.to_vec(), encode(&node)?);
                renamed += 1;
            }
        }
        if renamed > before_it {
            batch.write(store)?;
        }
    }
    let mut ends: BTreeMap<Sha, Vec<Vec<u8>>> = BTreeMap::new();
    for end in under(store, spaces::GRAPH_EDGES_AT, &[])? {
        ends.entry(sha_at(&end, 32)?).or_default().push(end);
    }
    for some in under(store, spaces::GRAPH_EDGES, &[])?.chunks(AT_ONCE) {
        let (mut batch, before_it) = (Batch::default(), renamed);
        for old in some {
            let edge = before(get::<Edge>(store, spaces::GRAPH_EDGES, old))?;
            let Some(edge) = edge else { continue };
            let new = keyed.edge(&edge.id);
            if old[..] != new {
                for end in ends.remove(&sha_at(old, 0)?).unwrap_or_default() {
                    batch.delete(spaces::GRAPH_EDGES_AT, end);
                }
                for end in keyed.ends(&edge) {
                    batch.put(spaces::GRAPH_EDGES_AT, end, vec![]);
                }
                batch.delete(spaces::GRAPH_EDGES, old.clone());
                batch.put(spaces::GRAPH_EDGES, new.to_vec(), encode(&edge)?);
                renamed += 1;
            }
        }
        if renamed > before_it {
            batch.write(store)?;
        }
    }
    Ok(renamed)
}

/// For a measurement: `n` nodes with 300 bytes of words each, and an edge for every tenth.
#[cfg(test)]
pub(super) fn many_nodes(store: &CegStore, master: &[u8; 32], n: usize) -> Kept<()> {
    let keyed = Keyed(*master);
    let name = |i: usize| format!("user/{i}");
    for from in (0..n).step_by(1_000) {
        let mut batch = Batch::default();
        for i in from..(from + 1_000).min(n) {
            let node = Node {
                id: name(i),
                scope: "LOCAL".into(),
                kind: "user".into(),
                attributes: format!("{{\"words\":\"{}\"}}", "w".repeat(300)),
                version: 1,
                by: "test".into(),
                updated: String::new(),
                created: String::new(),
                signature: None,
                signer: None,
                verified: false,
            };
            let at = keyed.node(&node.scope, &node.id);
            batch.put(spaces::GRAPH_NODES, at.to_vec(), encode(&node)?);
            if i % 10 == 0 {
                let edge = Edge {
                    id: format!("edge/{i}"),
                    from: name(i),
                    to: name(i + 1),
                    scope: "LOCAL".into(),
                    relationship: "KNOWS".into(),
                    weight: None,
                    attributes: "{}".into(),
                    created: String::new(),
                };
                for end in keyed.ends(&edge) {
                    batch.put(spaces::GRAPH_EDGES_AT, end, vec![]);
                }
                let at = keyed.edge(&edge.id).to_vec();
                batch.put(spaces::GRAPH_EDGES, at, encode(&edge)?);
            }
        }
        batch.write(store)?;
    }
    Ok(())
}

impl CegBackend {
    async fn keyed(&self) -> Result<Keyed, Error> {
        let master = self.load_or_init_content_master().await;
        let failed = |e| Error::Backend(format!("ceg: the key of the graph's names: {e}"));
        let keyed = Keyed(master.map_err(failed)?);
        self.store("the names of the graph", |store| {
            Ok(super::own_keys::all_named(store)?.map_err(Error::Backend)?)
        })
        .await?;
        Ok(keyed)
    }
}

impl DropEdge for CegBackend {
    async fn drop_edge(&self, edge_id: &str) -> Result<(), Error> {
        let keyed = self.keyed().await?;
        let edge = keyed.edge(edge_id);
        self.statements("graph drop_edge", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut batch = Batch::default();
            forget_edge(store, &mut batch, &keyed, &edge)?;
            Ok(batch.write(store)?)
        })
        .await
    }
}

impl GraphService for CegBackend {
    async fn upsert_node(
        &self,
        node: GraphNode,
        expected_version: i32,
        bulk_import: bool,
    ) -> Result<(), Error> {
        if expected_version < 0 {
            return Err(Error::InvalidArgument(
                "expected_version must be >= 0".into(),
            ));
        }
        if node.version < 1 {
            return Err(Error::InvalidArgument("node.version must be >= 1".into()));
        }
        let mut new = Node {
            attributes: attributes_text(&node.attributes, bulk_import)?,
            scope: node.scope.as_sql_str().to_owned(),
            updated: time_text(node.updated_at),
            created: time_text(node.created_at),
            id: node.node_id,
            kind: node.node_type,
            version: node.version,
            by: node.updated_by,
            signature: node.signature,
            signer: node.signing_key_id,
            verified: node.signature_verified,
        };
        let at = self.keyed().await?.node(&new.scope, &new.id);
        self.statements("graph upsert_node", move |s| {
            let (store, _alone) = (s.store, s.lock());
            // a node that is not there is written whatever version is expected, as SQLite does
            if let Some(held) = get::<Node>(store, spaces::GRAPH_NODES, &at)? {
                if held.version != expected_version {
                    let (id, scope) = (&new.id, &new.scope);
                    return Err(Error::Conflict(format!(
                        "version mismatch: expected_version={expected_version} did not match \
                         current row for ({id}, {scope})"
                    ))
                    .into());
                }
                new.version = held.version.saturating_add(1);
                new.created = held.created;
            }
            let mut batch = Batch::default();
            batch.put(spaces::GRAPH_NODES, at.to_vec(), encode(&new)?);
            Ok(batch.write(store)?)
        })
        .await
    }

    async fn upsert_edge(&self, edge: GraphEdge, bulk_import: bool) -> Result<(), Error> {
        let new = Edge {
            attributes: attributes_text(&edge.attributes, bulk_import)?,
            scope: edge.scope.as_sql_str().to_owned(),
            created: time_text(edge.created_at),
            id: edge.edge_id,
            from: edge.source_node_id,
            to: edge.target_node_id,
            relationship: edge.relationship,
            // SQLite has no such number and keeps none
            weight: edge.weight.filter(|w| !w.is_nan()).map(f64::to_bits),
        };
        let keyed = self.keyed().await?;
        self.statements("graph upsert_edge", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let at = keyed.edge(&new.id);
            // a damaged one is written anew
            if before(get::<Edge>(store, spaces::GRAPH_EDGES, &at))?.is_some() {
                return Ok(());
            }
            let mut batch = Batch::default();
            for end in keyed.ends(&new) {
                batch.put(spaces::GRAPH_EDGES_AT, end, vec![]);
            }
            batch.put(spaces::GRAPH_EDGES, at.to_vec(), encode(&new)?);
            Ok(batch.write(store)?)
        })
        .await
    }

    async fn delete_node(
        &self,
        node_id: &str,
        scope: GraphScope,
        hard: bool,
    ) -> Result<bool, Error> {
        if !hard {
            return not_yet("graph delete_node (only marked)");
        }
        let keyed = self.keyed().await?;
        let at = keyed.node(scope.as_sql_str(), node_id);
        let absence = self.absence();
        self.statements("graph delete_node", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let mut batch = Batch::default();
            for k in under(store, spaces::GRAPH_EDGES_AT, &at)? {
                forget_edge(store, &mut batch, &keyed, &sha_at(&k, 32)?)?;
            }
            let there = is_there(store, spaces::GRAPH_NODES, &at)?;
            if there {
                batch.delete(spaces::GRAPH_NODES, at.to_vec());
            }
            batch.write(store)?;
            if !there {
                absence.may_lack("graph delete_node");
            }
            Ok(there)
        })
        .await
    }

    async fn get_node(&self, node_id: &str, scope: GraphScope) -> Result<Option<GraphNode>, Error> {
        let at = self.keyed().await?.node(scope.as_sql_str(), node_id);
        let absence = self.absence();
        self.store("graph get_node", move |store| {
            let node = get::<Node>(store, spaces::GRAPH_NODES, &at)?;
            if node.is_none() {
                absence.may_lack("graph get_node");
            }
            Ok(node.map(Node::read).transpose()?)
        })
        .await
    }

    async fn get_edges_for_node(
        &self,
        node_id: &str,
        scope: GraphScope,
        direction: EdgeDirection,
        relationship_filter: Option<&[String]>,
    ) -> Result<Vec<GraphEdge>, Error> {
        let at = self.keyed().await?.node(scope.as_sql_str(), node_id);
        let node = node_id.to_owned();
        let only = relationship_filter.filter(|r| !r.is_empty());
        let only = only.map(<[String]>::to_vec);
        let absence = self.absence();
        self.store("graph get_edges_for_node", move |store| {
            absence.may_lack("graph get_edges_for_node");
            let mut edges = vec![];
            for k in under(store, spaces::GRAPH_EDGES_AT, &at)? {
                // one that went since its key was read is left out, and so is a damaged one
                let edge = get::<Edge>(store, spaces::GRAPH_EDGES, &sha_at(&k, 32)?);
                if matches!(edge, Err(ceg_store::Error::Damaged { .. })) {
                    absence.left_out("graph get_edges_for_node");
                }
                edges.extend(before(edge)?);
            }
            edges.retain(|e| {
                let that_way = match direction {
                    EdgeDirection::Outgoing => e.from == node,
                    EdgeDirection::Incoming => e.to == node,
                    EdgeDirection::Both => true,
                };
                that_way && only.as_ref().is_none_or(|r| r.contains(&e.relationship))
            });
            // The newest first. SQLite's words leave open what comes first at one time; here it is the id.
            edges.sort_by(|a, b| b.created.cmp(&a.created).then_with(|| a.id.cmp(&b.id)));
            let edges = edges.into_iter().map(Edge::read);
            Ok(edges.collect::<Result<_, _>>()?)
        })
        .await
    }

    async fn traverse_k_hop(
        &self,
        _: &str,
        _: GraphScope,
        _: TraversalConfig,
    ) -> Result<Vec<KhopEntry>, Error> {
        not_yet("graph traverse_k_hop")
    }

    async fn query_nodes(
        &self,
        _: NodeFilter,
        _: Option<ListCursor>,
        _: i64,
    ) -> Result<NodeListPage, Error> {
        not_yet("graph query_nodes")
    }

    async fn count_nodes(&self, _: NodeFilter) -> Result<u64, Error> {
        not_yet("graph count_nodes")
    }

    async fn count_edges(&self, _: GraphScope) -> Result<u64, Error> {
        not_yet("graph count_edges")
    }

    async fn count_nodes_by_type(
        &self,
        _: GraphScope,
    ) -> Result<std::collections::HashMap<String, u64>, Error> {
        not_yet("graph count_nodes_by_type")
    }
}
