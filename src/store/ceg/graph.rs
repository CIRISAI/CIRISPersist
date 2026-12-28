//! The agent's graph (feature `cirisgraph`). On SQLite and Postgres it is in two tables beside the store's. **It has no
//! place on this backend yet**, so every function answers "not yet". The records that the graph is shown from are
//! statements, and they are here like all others.
//!
//! It is no store trait, so `shell.py` does not know it: a new function is added here by hand.
use super::{not_yet, CegBackend};
use crate::graph::records::DropEdge;
use crate::graph::types::{
    EdgeDirection, GraphEdge, GraphNode, GraphScope, KhopEntry, ListCursor, NodeFilter,
    NodeListPage, TraversalConfig,
};
use crate::graph::{Error, GraphService};

impl DropEdge for CegBackend {
    async fn drop_edge(&self, _edge_id: &str) -> Result<(), Error> {
        not_yet("graph drop_edge")
    }
}

impl GraphService for CegBackend {
    async fn upsert_node(&self, _: GraphNode, _: i32, _: bool) -> Result<(), Error> {
        not_yet("graph upsert_node")
    }

    async fn upsert_edge(&self, _: GraphEdge, _: bool) -> Result<(), Error> {
        not_yet("graph upsert_edge")
    }

    async fn delete_node(&self, _: &str, _: GraphScope, _: bool) -> Result<bool, Error> {
        not_yet("graph delete_node")
    }

    async fn get_node(&self, _: &str, _: GraphScope) -> Result<Option<GraphNode>, Error> {
        not_yet("graph get_node")
    }

    async fn get_edges_for_node(
        &self,
        _: &str,
        _: GraphScope,
        _: EdgeDirection,
        _: Option<&[String]>,
    ) -> Result<Vec<GraphEdge>, Error> {
        not_yet("graph get_edges_for_node")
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
