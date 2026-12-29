//! The audit service.
#![allow(unused_variables)] // until the last "not yet" here has gone
use super::{not_yet, CegBackend};

/// The audit's entries go to a table of their own in SQLite, which are not CEG statements. This backend has none.
const NO_AUDIT: &str =
    "this store keeps no audit: its entries are not statements of the CEG (CIRISPersist#1389)";

impl CegBackend {
    // AuditService

    pub(crate) async fn record_entry(
        &self,
        entry: crate::audit::AuditEntry,
    ) -> Result<(), crate::audit::Error> {
        Err(crate::audit::Error::Backend(NO_AUDIT.into()))
    }

    pub(crate) async fn list_entries(
        &self,
        filter: crate::audit::AuditFilter,
        cursor: Option<crate::audit::types::AuditCursor>,
        limit: i64,
    ) -> Result<crate::audit::AuditListPage, crate::audit::Error> {
        not_yet("list_entries")
    }

    pub(crate) async fn verify_chain(
        &self,
        tenant_id: &str,
        from_sequence: i64,
        to_sequence: Option<i64>,
    ) -> Result<crate::audit::ChainVerification, crate::audit::Error> {
        not_yet("verify_chain")
    }

    pub(crate) async fn try_claim_event(
        &self,
        content_hash: [u8; 32],
        entry: crate::audit::AuditEntry,
        accessor: String,
    ) -> Result<crate::ClaimResult<crate::audit::AuditEventRef>, crate::audit::Error> {
        not_yet("try_claim_event")
    }

    pub(crate) async fn query_by_correlation_id(
        &self,
        tenant_id: &str,
        correlation_id: &str,
        filter: crate::audit::CorrelationQuery,
    ) -> Result<Vec<crate::audit::AuditEntry>, crate::audit::Error> {
        not_yet("query_by_correlation_id")
    }

    pub(crate) async fn next_chain_position(
        &self,
        tenant_id: &str,
    ) -> Result<crate::audit::service::ChainPosition, crate::audit::Error> {
        not_yet("next_chain_position")
    }

    pub(crate) async fn current_sth(
        &self,
        tenant_id: &str,
    ) -> Result<Option<ciris_verify_core::transparency::SignedTreeHead>, crate::audit::Error> {
        not_yet("current_sth")
    }
}

// What the engine asks and no trait has.
impl CegBackend {
    pub(crate) async fn archive_audit_range(
        &self,
        from_ts: chrono::DateTime<chrono::Utc>,
        to_ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::retention::ArchiveHandle, crate::retention::RetentionError> {
        if from_ts >= to_ts {
            return Err(crate::retention::RetentionError::InvalidArgument(format!(
                "from_ts ({from_ts}) must be < to_ts ({to_ts})"
            )));
        }
        // what SQLite answers where there is no entry in the range
        Ok(crate::retention::ArchiveHandle {
            archive_id: uuid::Uuid::nil(),
            from_ts,
            to_ts,
            rows_archived: 0,
            chain_anchor: [0; 32],
        })
    }

    pub(crate) async fn lookup_audit_archive(
        &self,
        archive_id: uuid::Uuid,
    ) -> Result<Option<Vec<u8>>, crate::retention::RetentionError> {
        // nothing was ever archived here
        Ok(None)
    }
}
