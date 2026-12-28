//! Fold records and their reads, the key projection, roster proposals.
#![allow(unused_variables)] // until the last "not yet" here has gone
use super::{not_yet, CegBackend};

impl CegBackend {
    // FederationDirectory

    pub(crate) async fn put_fold_record(
        &self,
        rec: &crate::federation::edition2::fold::FoldRecord,
    ) -> Result<(), crate::federation::Error> {
        not_yet("put_fold_record")
    }

    pub(crate) async fn fold_held(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::HeldReason>, crate::federation::Error>
    {
        not_yet("fold_held")
    }

    pub(crate) async fn fold_held_page(
        &self,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::fold::HeldReason>, crate::federation::Error> {
        not_yet("fold_held_page")
    }

    pub(crate) async fn fold_dependents(
        &self,
        read_keys: &[String],
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("fold_dependents")
    }

    pub(crate) async fn fold_state(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::FoldState>, crate::federation::Error>
    {
        not_yet("fold_state")
    }

    pub(crate) async fn put_fold_reason(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
        held: Option<(String, String)>,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("put_fold_reason")
    }

    pub(crate) async fn fold_slot_rows(
        &self,
        slot: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("fold_slot_rows")
    }

    pub(crate) async fn fold_slot_held(
        &self,
        slot: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("fold_slot_held")
    }

    pub(crate) async fn fold_slot_all_rows(
        &self,
        slot: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("fold_slot_all_rows")
    }

    pub(crate) async fn fold_any_refolding(&self) -> Result<bool, crate::federation::Error> {
        not_yet("fold_any_refolding")
    }

    pub(crate) async fn note_accord_skip(
        &self,
        feed: &crate::federation::edition2::accord_rescan::FeedPosition,
        at_ms: i64,
    ) -> Result<(), crate::federation::Error> {
        not_yet("note_accord_skip")
    }

    pub(crate) async fn accord_skips(
        &self,
    ) -> Result<
        Vec<crate::federation::edition2::accord_rescan::AccordRescan>,
        crate::federation::Error,
    > {
        not_yet("accord_skips")
    }

    pub(crate) async fn clear_accord_skip(
        &self,
        plane: &str,
        peer: &str,
        from_position: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("clear_accord_skip")
    }

    pub(crate) async fn clear_occurrence_projection(
        &self,
        identity_key_id: &str,
        occurrence_key_id: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("clear_occurrence_projection")
    }

    pub(crate) async fn unconclude_attestation(
        &self,
        attestation_id: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("unconclude_attestation")
    }

    pub(crate) async fn upsert_edition2_key_projection(
        &self,
        set: &crate::federation::edition2::projection::ProjectionSet,
    ) -> Result<(), crate::federation::Error> {
        not_yet("upsert_edition2_key_projection")
    }

    pub(crate) async fn key_edition(
        &self,
        key_id: &str,
    ) -> Result<Option<i16>, crate::federation::Error> {
        not_yet("key_edition")
    }

    pub(crate) async fn note_self_roster_proposal(
        &self,
        proposal_id: &str,
        identity_key_id: &str,
        received_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::self_roster::SelfRosterReceipt, crate::federation::Error> {
        not_yet("note_self_roster_proposal")
    }

    pub(crate) async fn vote_window_first_held(
        &self,
        action_id: &str,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::Error> {
        not_yet("vote_window_first_held")
    }

    pub(crate) async fn list_open_self_roster_proposals(
        &self,
        identity_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        not_yet("list_open_self_roster_proposals")
    }

    pub(crate) async fn list_settled_self_roster_proposals(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        not_yet("list_settled_self_roster_proposals")
    }

    pub(crate) async fn settle_self_roster_proposal(
        &self,
        proposal_id: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("settle_self_roster_proposal")
    }

    pub(crate) async fn note_edition2_roster_proposal(
        &self,
        row_id_hex: &str,
        identity_key_id: &str,
        received_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::self_roster::SelfRosterReceipt, crate::federation::Error> {
        not_yet("note_edition2_roster_proposal")
    }

    pub(crate) async fn list_open_edition2_roster_proposals(
        &self,
        identity_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        not_yet("list_open_edition2_roster_proposals")
    }

    pub(crate) async fn list_settled_edition2_roster_proposals(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        not_yet("list_settled_edition2_roster_proposals")
    }

    pub(crate) async fn edition2_roster_proposal(
        &self,
        row_id_hex: &str,
    ) -> Result<Option<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        not_yet("edition2_roster_proposal")
    }

    pub(crate) async fn settle_edition2_roster_proposal(
        &self,
        row_id_hex: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("settle_edition2_roster_proposal")
    }

    pub(crate) async fn cosign_receipt(
        &self,
        quorum_key: &str,
    ) -> Result<Option<crate::federation::cosign::CosignReceipt>, crate::federation::Error> {
        not_yet("cosign_receipt")
    }

    pub(crate) async fn list_open_cosign_receipts(
        &self,
    ) -> Result<Vec<crate::federation::cosign::CosignReceipt>, crate::federation::Error> {
        not_yet("list_open_cosign_receipts")
    }

    pub(crate) async fn settle_cosign_receipt(
        &self,
        quorum_key: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("settle_cosign_receipt")
    }

    pub(crate) async fn list_cosign_signatures(
        &self,
        quorum_key: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        not_yet("list_cosign_signatures")
    }

    pub(crate) async fn note_cosign_alias(
        &self,
        alias_attestation_id: &str,
        quorum_key: &str,
        held_attestation_id: &str,
    ) -> Result<(), crate::federation::Error> {
        not_yet("note_cosign_alias")
    }

    pub(crate) async fn list_cosign_aliases(
        &self,
        quorum_key: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        not_yet("list_cosign_aliases")
    }

    pub(crate) async fn cosign_alias(
        &self,
        attestation_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::Error> {
        not_yet("cosign_alias")
    }
}
