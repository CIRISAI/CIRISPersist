//! Dropping, tombstones and purge.
#![allow(unused_variables)] // until the last "not yet" here has gone
use super::{not_yet, CegBackend};

/// Before a statement of this row is put: finish a note that the row is being dropped (`drop_held_row`), or the next
/// open would take the new statement for the old one. `design/ceg-store/step2/ROWS.md`, section 6.
///
/// FOR THE PART "ERASE": nobody writes such a note yet, so there is nothing to finish.
pub(super) fn before_put(
    _statements: &super::held::Statements,
    _lock: &mut super::held::Lock,
    _row: &crate::federation::edition2::names::RowId,
) -> Result<(), ceg_store::Error> {
    Ok(())
}

impl CegBackend {
    // Backend

    pub(crate) async fn delete_traces_for_agent_id_hash(
        &self,
        agent_id_hash: &str,
    ) -> Result<crate::store::types::ErasureSummary, crate::store::Error> {
        not_yet("delete_traces_for_agent_id_hash")
    }

    // FederationDirectory

    pub(crate) async fn drop_erased_row(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
        withdrawal: &crate::federation::edition2::names::RowId,
        stub: &str,
    ) -> Result<u64, crate::federation::Error> {
        not_yet("drop_erased_row")
    }

    pub(crate) async fn drop_held_row(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<u64, crate::federation::Error> {
        not_yet("drop_held_row")
    }

    pub(crate) async fn purge_scan_attestations(
        &self,
        after_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("purge_scan_attestations")
    }

    pub(crate) async fn purge_trace_ids_for_llm_model(
        &self,
        model: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("purge_trace_ids_for_llm_model")
    }

    pub(crate) async fn purge_trace_ids_signed_by(
        &self,
        key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("purge_trace_ids_signed_by")
    }

    pub(crate) async fn purge_trace_row_counts(
        &self,
        trace_ids: &[String],
    ) -> Result<(u64, u64), crate::federation::Error> {
        not_yet("purge_trace_row_counts")
    }

    pub(crate) async fn purge_put_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<crate::federation::steward_purge::PurgePutOutcome, crate::federation::Error> {
        not_yet("purge_put_execution")
    }

    pub(crate) async fn purge_drop_tombstoned_row(
        &self,
        row_id: &[u8; 32],
        plane: &str,
        record_ref: &str,
        notice_id: &str,
        stub: Option<&str>,
    ) -> Result<u64, crate::federation::Error> {
        not_yet("purge_drop_tombstoned_row")
    }

    pub(crate) async fn purge_row_stub(
        &self,
        row_id_hex: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("purge_row_stub")
    }

    pub(crate) async fn purge_execution(
        &self,
        notice_id: &str,
    ) -> Result<Option<crate::federation::steward_purge::PurgeExecution>, crate::federation::Error>
    {
        not_yet("purge_execution")
    }

    pub(crate) async fn purge_tombstones_of(
        &self,
        notice_id: &str,
    ) -> Result<Vec<crate::federation::steward_purge::PurgeTombstone>, crate::federation::Error>
    {
        not_yet("purge_tombstones_of")
    }

    pub(crate) async fn put_erasure_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<(), crate::federation::Error> {
        not_yet("put_erasure_execution")
    }

    pub(crate) async fn purge_tombstoned(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("purge_tombstoned")
    }

    pub(crate) async fn purge_tombstone_notices(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("purge_tombstone_notices")
    }

    pub(crate) async fn list_purge_executions_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::steward_purge::PurgeExecution>, crate::federation::Error>
    {
        not_yet("list_purge_executions_since")
    }

    pub(crate) async fn purge_delete_tombstoned_attestation(
        &self,
        attestation_id: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("purge_delete_tombstoned_attestation")
    }

    pub(crate) async fn list_withdrawals_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedAttestation>, crate::federation::Error> {
        not_yet("list_withdrawals_since")
    }

    pub(crate) async fn purge_delete_tombstoned_statements(
        &self,
        attestation_id: &str,
    ) -> Result<u64, crate::federation::Error> {
        not_yet("purge_delete_tombstoned_statements")
    }

    pub(crate) async fn purge_delete_tombstoned_trace(
        &self,
        trace_id: &str,
    ) -> Result<(u64, u64), crate::federation::Error> {
        not_yet("purge_delete_tombstoned_trace")
    }

    pub(crate) async fn purge_mark_finalized(
        &self,
        notice_id: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("purge_mark_finalized")
    }

    // GroupPlaneStore

    pub(crate) async fn drop_group_projection_row(
        &self,
        link: crate::federation::group_plane::GroupRowLink,
        attestation_id: &str,
    ) -> Result<(), crate::federation::Error> {
        not_yet("drop_group_projection_row")
    }

    // DirectoryStore

    pub(crate) async fn store_purge_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<crate::federation::steward_purge::PurgePutOutcome, crate::federation::Error> {
        not_yet("store_purge_execution")
    }
}
