//! CIRISPersist#1389 — **doors for a host, so that it names no backend.**
//!
//! A host used to ask for a backend by its name (`sqlite_backend()`, `postgres_backend()`, a `match` over
//! [`Engine::backend`]) and to build a service over what it found. On the new store those calls find nothing. Here is
//! each of them as a door of the Engine that works on every backend:
//!
//! - [`Engine::certificates`], [`Engine::service_token_revocations`] and [`Engine::graph`] give a value that is the service.
//!   Its type is its own, and no host can look inside it.
//! - [`EngineMaintenance`] and [`AuditDispatch`] are the service themselves: a host calls the trait on them.
//! - [`Engine::list_trace_summaries`], [`Engine::count_traces`], [`Engine::get_trace_summary`] and
//!   [`Engine::trace_events_page`] read the traces.
//! - [`Engine::content_encryption_pubkeys`] gives the public halves of this node's content keys.
//! - [`Engine::set_node_key_id`] tells the backend which key is this node's.
//!
//! The page `design/ceg-store/HOSTS.md` has each place of a host with the door that takes its place.

use std::sync::Arc;

#[cfg(feature = "cirisaudit")]
use super::AuditDispatch;
use super::{BackendDispatch, Engine, EngineMaintenance};
use crate::federation::{BlobError, BlobStorage as _, EncryptionPubkeys};
use crate::read::{ReadEngine as _, TraceCursor, TraceFilter, TraceListPage, TraceSummary};
use crate::scope::CallerScope;
use crate::store::types::TraceEventRow;
use crate::store::Backend as _;

/// Run `$e` with `$b` bound to the Engine's backend, as `piece_doors` does.
macro_rules! on_backend {
    ($s:expr, $b:ident => $e:expr) => {
        match &$s.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                let $b = arc.as_ref();
                $e
            }
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(arc) => {
                let $b = arc.as_ref();
                $e
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                let $b = arc.as_ref();
                $e
            }
        }
    };
}

/// Run `$e` with `$b` bound to what `$handle` holds, one arm for each backend.
macro_rules! each {
    ($v:expr, $handle:ident, $b:ident => $e:expr) => {
        match $v {
            #[cfg(feature = "sqlite")]
            $handle::Sqlite($b) => $e,
            #[cfg(feature = "ceg")]
            $handle::Ceg($b) => $e,
            #[cfg(feature = "postgres")]
            $handle::Postgres($b) => $e,
        }
    };
}

/// A service of the Engine's backend as a value of its own type, with a private enum inside that no host can match on.
/// It can be cloned and handed to other threads.
macro_rules! handle {
    ($(#[$words:meta])* $name:ident, $inside:ident, $sqlite:ty) => {
        $(#[$words])*
        #[derive(Clone)]
        pub struct $name($inside);

        #[derive(Clone)]
        enum $inside {
            #[cfg(feature = "sqlite")]
            Sqlite(Arc<$sqlite>),
            #[cfg(feature = "ceg")]
            Ceg(Arc<crate::store::ceg::CegBackend>),
            #[cfg(feature = "postgres")]
            Postgres(Arc<crate::store::PostgresBackend>),
        }

        impl $name {
            fn of(engine: &Engine) -> Self {
                Self(match &engine.backend {
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(b) => {
                        $inside::Sqlite(Arc::new(<$sqlite>::new(b.conn_handle())))
                    }
                    #[cfg(feature = "ceg")]
                    BackendDispatch::Ceg(b) => $inside::Ceg(b.clone()),
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(b) => $inside::Postgres(b.clone()),
                })
            }
        }
    };
}

// ---- the certificates of a host's sign-in

#[cfg(feature = "cirislens_wa_cert")]
handle! {
    /// The Wise-Authority certificates of this Engine's backend: a [`WaCertService`](crate::wa_cert::WaCertService).
    /// Each backend keeps them as SQLite's table does, and answers the same.
    EngineCertificates, Certificates, crate::wa_cert::sqlite::SqliteWaCertBackend
}

#[cfg(feature = "cirislens_wa_cert")]
impl crate::wa_cert::WaCertService for EngineCertificates {
    async fn upsert_wa_cert(
        &self,
        cert: crate::wa_cert::WaCert,
    ) -> Result<(), crate::wa_cert::Error> {
        each!(&self.0, Certificates, b => b.upsert_wa_cert(cert).await)
    }

    async fn get_wa_cert(
        &self,
        wa_id: &str,
    ) -> Result<Option<crate::wa_cert::WaCert>, crate::wa_cert::Error> {
        each!(&self.0, Certificates, b => b.get_wa_cert(wa_id).await)
    }

    async fn get_by_kid(
        &self,
        jwt_kid: &str,
    ) -> Result<Option<crate::wa_cert::WaCert>, crate::wa_cert::Error> {
        each!(&self.0, Certificates, b => b.get_by_kid(jwt_kid).await)
    }

    async fn get_by_oauth(
        &self,
        oauth_provider: &str,
        oauth_external_id: &str,
    ) -> Result<Option<crate::wa_cert::WaCert>, crate::wa_cert::Error> {
        each!(&self.0, Certificates, b => b.get_by_oauth(oauth_provider, oauth_external_id).await)
    }

    async fn list_by_role(
        &self,
        role: crate::wa_cert::WaRole,
        limit: i64,
    ) -> Result<Vec<crate::wa_cert::WaCert>, crate::wa_cert::Error> {
        each!(&self.0, Certificates, b => b.list_by_role(role, limit).await)
    }

    async fn set_active(&self, wa_id: &str, active: bool) -> Result<bool, crate::wa_cert::Error> {
        each!(&self.0, Certificates, b => b.set_active(wa_id, active).await)
    }

    async fn update_last_login(
        &self,
        wa_id: &str,
        login_time: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::wa_cert::Error> {
        each!(&self.0, Certificates, b => b.update_last_login(wa_id, login_time).await)
    }
}

// ---- the revoked service tokens

#[cfg(feature = "cirislens_service_token_revocation")]
handle! {
    /// The revoked service tokens of this Engine's backend: a
    /// [`ServiceTokenRevocationService`](crate::service_token_revocation::ServiceTokenRevocationService).
    EngineServiceTokenRevocations, Revocations,
    crate::service_token_revocation::sqlite::SqliteServiceTokenRevocationBackend
}

#[cfg(feature = "cirislens_service_token_revocation")]
use crate::service_token_revocation::ServiceTokenRevocationService;

#[cfg(feature = "cirislens_service_token_revocation")]
impl ServiceTokenRevocationService for EngineServiceTokenRevocations {
    async fn record_revocation(
        &self,
        revocation: crate::service_token_revocation::RevokedServiceToken,
    ) -> Result<(), crate::service_token_revocation::Error> {
        each!(&self.0, Revocations, b => ServiceTokenRevocationService::record_revocation(&**b, revocation).await)
    }

    async fn list_revocations(
        &self,
    ) -> Result<
        Vec<crate::service_token_revocation::RevokedServiceToken>,
        crate::service_token_revocation::Error,
    > {
        each!(&self.0, Revocations, b => ServiceTokenRevocationService::list_revocations(&**b).await)
    }

    async fn check_revocation(
        &self,
        token_hash: &str,
    ) -> Result<
        Option<crate::service_token_revocation::RevokedServiceToken>,
        crate::service_token_revocation::Error,
    > {
        each!(&self.0, Revocations, b => ServiceTokenRevocationService::check_revocation(&**b, token_hash).await)
    }
}

// ---- the graph

#[cfg(feature = "cirisgraph")]
handle! {
    /// The graph of this Engine's backend: a [`GraphService`](crate::graph::GraphService). What a backend does not answer
    /// yet it says with an error of its own, as it does when it is asked directly.
    EngineGraph, Graph, crate::graph::sqlite::SqliteGraphBackend
}

#[cfg(feature = "cirisgraph")]
impl crate::graph::GraphService for EngineGraph {
    async fn upsert_node(
        &self,
        node: crate::graph::GraphNode,
        expected_version: i32,
        bulk_import: bool,
    ) -> Result<(), crate::graph::Error> {
        each!(&self.0, Graph, b => b.upsert_node(node, expected_version, bulk_import).await)
    }

    async fn upsert_edge(
        &self,
        edge: crate::graph::GraphEdge,
        bulk_import: bool,
    ) -> Result<(), crate::graph::Error> {
        each!(&self.0, Graph, b => b.upsert_edge(edge, bulk_import).await)
    }

    async fn delete_node(
        &self,
        node_id: &str,
        scope: crate::graph::GraphScope,
        hard: bool,
    ) -> Result<bool, crate::graph::Error> {
        each!(&self.0, Graph, b => b.delete_node(node_id, scope, hard).await)
    }

    async fn get_node(
        &self,
        node_id: &str,
        scope: crate::graph::GraphScope,
    ) -> Result<Option<crate::graph::GraphNode>, crate::graph::Error> {
        each!(&self.0, Graph, b => b.get_node(node_id, scope).await)
    }

    async fn get_edges_for_node(
        &self,
        node_id: &str,
        scope: crate::graph::GraphScope,
        direction: crate::graph::EdgeDirection,
        relationship_filter: Option<&[String]>,
    ) -> Result<Vec<crate::graph::GraphEdge>, crate::graph::Error> {
        each!(&self.0, Graph, b => b
            .get_edges_for_node(node_id, scope, direction, relationship_filter)
            .await)
    }

    async fn traverse_k_hop(
        &self,
        start_node_id: &str,
        scope: crate::graph::GraphScope,
        cfg: crate::graph::TraversalConfig,
    ) -> Result<Vec<crate::graph::KhopEntry>, crate::graph::Error> {
        each!(&self.0, Graph, b => b.traverse_k_hop(start_node_id, scope, cfg).await)
    }

    async fn query_nodes(
        &self,
        filter: crate::graph::NodeFilter,
        cursor: Option<crate::graph::ListCursor>,
        limit: i64,
    ) -> Result<crate::graph::NodeListPage, crate::graph::Error> {
        each!(&self.0, Graph, b => b.query_nodes(filter, cursor, limit).await)
    }

    async fn count_nodes(
        &self,
        filter: crate::graph::NodeFilter,
    ) -> Result<u64, crate::graph::Error> {
        each!(&self.0, Graph, b => b.count_nodes(filter).await)
    }

    async fn count_edges(
        &self,
        scope: crate::graph::GraphScope,
    ) -> Result<u64, crate::graph::Error> {
        each!(&self.0, Graph, b => b.count_edges(scope).await)
    }

    async fn count_nodes_by_type(
        &self,
        scope: crate::graph::GraphScope,
    ) -> Result<std::collections::HashMap<String, u64>, crate::graph::Error> {
        each!(&self.0, Graph, b => b.count_nodes_by_type(scope).await)
    }
}

// ---- the maintenance and the audit

impl crate::maintenance::MaintenanceService for EngineMaintenance {
    async fn vacuum_substrate(
        &self,
    ) -> Result<crate::maintenance::VacuumReport, crate::maintenance::Error> {
        each!(self, EngineMaintenance, b => b.vacuum_substrate().await)
    }

    async fn archive_expired(
        &self,
        window: crate::maintenance::ArchiveWindow,
    ) -> Result<crate::maintenance::ArchiveReport, crate::maintenance::Error> {
        each!(self, EngineMaintenance, b => b.archive_expired(window).await)
    }

    async fn prune_audit_chain(
        &self,
        tenant: &str,
        before: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::maintenance::PruneReport, crate::maintenance::Error> {
        each!(self, EngineMaintenance, b => b.prune_audit_chain(tenant, before).await)
    }

    async fn maintain(
        &self,
    ) -> Result<crate::maintenance::MaintenanceReport, crate::maintenance::Error> {
        each!(self, EngineMaintenance, b => b.maintain().await)
    }

    async fn set_retention(
        &self,
        table_name: String,
        policy: crate::maintenance::RetentionPolicy,
    ) -> Result<(), crate::maintenance::Error> {
        each!(self, EngineMaintenance, b => b.set_retention(table_name, policy).await)
    }

    async fn get_retention(
        &self,
        table_name: &str,
    ) -> Result<Option<crate::maintenance::RetentionPolicy>, crate::maintenance::Error> {
        each!(self, EngineMaintenance, b => b.get_retention(table_name).await)
    }

    async fn list_retention(
        &self,
    ) -> Result<Vec<crate::maintenance::RetentionPolicyRow>, crate::maintenance::Error> {
        each!(self, EngineMaintenance, b => b.list_retention().await)
    }

    async fn run_retention(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<crate::maintenance::RetentionReport>, crate::maintenance::Error> {
        each!(self, EngineMaintenance, b => b.run_retention(now).await)
    }
}

#[cfg(feature = "cirisaudit")]
impl crate::audit::AuditService for AuditDispatch {
    async fn record_entry(
        &self,
        entry: crate::audit::AuditEntry,
    ) -> Result<(), crate::audit::Error> {
        each!(self, AuditDispatch, b => b.record_entry(entry).await)
    }

    async fn list_entries(
        &self,
        filter: crate::audit::AuditFilter,
        cursor: Option<crate::audit::types::AuditCursor>,
        limit: i64,
    ) -> Result<crate::audit::AuditListPage, crate::audit::Error> {
        each!(self, AuditDispatch, b => b.list_entries(filter, cursor, limit).await)
    }

    async fn verify_chain(
        &self,
        tenant_id: &str,
        from_sequence: i64,
        to_sequence: Option<i64>,
    ) -> Result<crate::audit::ChainVerification, crate::audit::Error> {
        each!(self, AuditDispatch, b => b.verify_chain(tenant_id, from_sequence, to_sequence).await)
    }

    async fn try_claim_event(
        &self,
        content_hash: [u8; 32],
        entry: crate::audit::AuditEntry,
        accessor: String,
    ) -> Result<crate::ClaimResult<crate::audit::AuditEventRef>, crate::audit::Error> {
        each!(self, AuditDispatch, b => b.try_claim_event(content_hash, entry, accessor).await)
    }

    async fn query_by_correlation_id(
        &self,
        tenant_id: &str,
        correlation_id: &str,
        filter: crate::audit::CorrelationQuery,
    ) -> Result<Vec<crate::audit::AuditEntry>, crate::audit::Error> {
        each!(self, AuditDispatch, b => b
            .query_by_correlation_id(tenant_id, correlation_id, filter)
            .await)
    }

    async fn next_chain_position(
        &self,
        tenant_id: &str,
    ) -> Result<crate::audit::ChainPosition, crate::audit::Error> {
        each!(self, AuditDispatch, b => b.next_chain_position(tenant_id).await)
    }

    async fn current_sth(
        &self,
        tenant_id: &str,
    ) -> Result<Option<ciris_verify_core::transparency::SignedTreeHead>, crate::audit::Error> {
        each!(self, AuditDispatch, b => b.current_sth(tenant_id).await)
    }
}

// ---- the doors of the Engine

impl Engine {
    /// **The Wise-Authority certificates**, on whichever backend this Engine has.
    #[cfg(feature = "cirislens_wa_cert")]
    #[must_use]
    pub fn certificates(&self) -> EngineCertificates {
        EngineCertificates::of(self)
    }

    /// **The revoked service tokens**, on whichever backend this Engine has.
    #[cfg(feature = "cirislens_service_token_revocation")]
    #[must_use]
    pub fn service_token_revocations(&self) -> EngineServiceTokenRevocations {
        EngineServiceTokenRevocations::of(self)
    }

    /// **The graph**, on whichever backend this Engine has.
    #[cfg(feature = "cirisgraph")]
    #[must_use]
    pub fn graph(&self) -> EngineGraph {
        EngineGraph::of(self)
    }

    /// The trace summaries that match, a page of them ([`ReadEngine::list_trace_summaries`](crate::read::ReadEngine)).
    ///
    /// # Errors
    /// [`crate::read::Error`], and on the new store the error that says the read is not written yet.
    pub async fn list_trace_summaries(
        &self,
        filter: TraceFilter,
        cursor: Option<TraceCursor>,
        limit: i64,
        scope: CallerScope,
    ) -> Result<TraceListPage, crate::read::Error> {
        on_backend!(self, b => b.list_trace_summaries(filter, cursor, limit, scope).await)
    }

    /// How many traces match ([`ReadEngine::count_traces`](crate::read::ReadEngine)).
    ///
    /// # Errors
    /// [`crate::read::Error`], and on the new store the error that says the read is not written yet.
    pub async fn count_traces(
        &self,
        filter: TraceFilter,
        scope: CallerScope,
    ) -> Result<i64, crate::read::Error> {
        on_backend!(self, b => b.count_traces(filter, scope).await)
    }

    /// One trace summary by its id, or `None` ([`ReadEngine::get_trace_summary`](crate::read::ReadEngine)).
    ///
    /// # Errors
    /// [`crate::read::Error`], and on the new store the error that says the read is not written yet.
    pub async fn get_trace_summary(
        &self,
        trace_id: &str,
        scope: CallerScope,
    ) -> Result<Option<TraceSummary>, crate::read::Error> {
        on_backend!(self, b => b.get_trace_summary(trace_id, scope).await)
    }

    /// **It takes no scope: the rows of every audience come back**, as the backend's own call gave them.
    ///
    /// A page of trace events after `after_event_id`, each with its id, for a reader that walks them
    /// ([`Backend::fetch_trace_events_page`](crate::store::Backend)).
    ///
    /// # Errors
    /// [`crate::store::Error`].
    pub async fn trace_events_page(
        &self,
        after_event_id: i64,
        limit: i64,
        agent_id_hash: Option<&str>,
    ) -> Result<Vec<(i64, TraceEventRow)>, crate::store::Error> {
        on_backend!(self, b => b.fetch_trace_events_page(after_event_id, limit, agent_id_hash).await)
    }

    /// **The public halves of this node's content keys**, as a peer wraps a content key to them. The keys are made at the
    /// first call, if they are not there.
    ///
    /// # Errors
    /// [`BlobError`], among them `ContentKeyMissing` where the node's content key is lost.
    pub async fn content_encryption_pubkeys(&self) -> Result<EncryptionPubkeys, BlobError> {
        let kem = on_backend!(self, b => b.load_or_init_content_kem_identity().await)?;
        Ok(EncryptionPubkeys {
            x25519_base64: kem.x25519_pubkey_b64,
            ml_kem_768_base64: kem.ml_kem_768_pubkey_b64,
        })
    }

    /// **Tell the backend which key is this node's.** Its readers of what the node minted and what it holds ask for it. A host
    /// whose Engine does not register the node's key itself sets it here.
    pub fn set_node_key_id(&self, key_id: &str) {
        self.set_backend_node_key_id(key_id);
    }
}
