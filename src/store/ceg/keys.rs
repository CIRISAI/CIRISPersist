//! Keys, people, attestations, grants, the content keys.
#![allow(unused_variables)] // until the last "not yet" here has gone
use super::{not_yet, CegBackend};

impl CegBackend {
    // Backend

    pub(crate) async fn resolve_identity_for_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<String>, crate::store::Error> {
        not_yet("resolve_identity_for_occurrence")
    }

    pub(crate) async fn admission_family_key_ids(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<String>, crate::store::Error> {
        not_yet("admission_family_key_ids")
    }

    pub(crate) async fn admission_community_key_ids(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<String>, crate::store::Error> {
        not_yet("admission_community_key_ids")
    }

    // FederationDirectory

    pub(crate) async fn withdraws_admission_depth(
        &self,
        attestation_id: &str,
    ) -> Result<Option<usize>, crate::federation::Error> {
        not_yet("withdraws_admission_depth")
    }

    pub(crate) async fn trust_direction_held_among(
        &self,
        attestation_ids: &[String],
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("trust_direction_held_among")
    }

    pub(crate) async fn list_key_registration_history(
        &self,
        key_id: &str,
    ) -> Result<Vec<crate::federation::types::KeyRegistrationHistoryRow>, crate::federation::Error>
    {
        not_yet("list_key_registration_history")
    }

    pub(crate) async fn apply_replicated_key_record(
        &self,
        record: crate::federation::SignedKeyRecord,
    ) -> Result<crate::federation::register::ReplicatedKeyOutcome, crate::federation::Error> {
        not_yet("apply_replicated_key_record")
    }

    pub(crate) async fn put_public_key(
        &self,
        record: crate::federation::SignedKeyRecord,
    ) -> Result<(), crate::federation::Error> {
        not_yet("put_public_key")
    }

    pub(crate) async fn lookup_public_key(
        &self,
        key_id: &str,
    ) -> Result<Option<crate::federation::KeyRecord>, crate::federation::Error> {
        not_yet("lookup_public_key")
    }

    pub(crate) async fn lookup_keys_for_identity(
        &self,
        identity_ref: &str,
    ) -> Result<Vec<crate::federation::KeyRecord>, crate::federation::Error> {
        not_yet("lookup_keys_for_identity")
    }

    pub(crate) async fn list_keys_by_identity_type(
        &self,
        identity_type: &str,
    ) -> Result<Vec<crate::federation::KeyRecord>, crate::federation::Error> {
        not_yet("list_keys_by_identity_type")
    }

    pub(crate) async fn list_canonical_withdrawals(
        &self,
    ) -> Result<Vec<crate::federation::CanonicalWithdrawal>, crate::federation::Error> {
        not_yet("list_canonical_withdrawals")
    }

    pub(crate) async fn record_role_withdrawal(
        &self,
        role: &str,
        key_id: &str,
        superseded_by: Option<&str>,
        authority_decision_digest: &str,
    ) -> Result<(), crate::federation::Error> {
        not_yet("record_role_withdrawal")
    }

    pub(crate) async fn lookup_role_withdrawal(
        &self,
        role: &str,
        key_id: &str,
    ) -> Result<Option<crate::federation::admission::RoleWithdrawal>, crate::federation::Error>
    {
        not_yet("lookup_role_withdrawal")
    }

    pub(crate) async fn key_grant_held_owner(
        &self,
        axis: &crate::federation::key_grant::KeyGrantAxis,
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("key_grant_held_owner")
    }

    pub(crate) async fn execute_attestation_query(
        &self,
        q: &crate::federation::attestation_query::AttestationQuery,
    ) -> Result<crate::federation::attestation_query::QueryRows, crate::federation::Error> {
        not_yet("execute_attestation_query")
    }

    pub(crate) async fn list_attestations_referencing(
        &self,
        target_attestation_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_attestations_referencing")
    }

    pub(crate) async fn list_composers_referencing_any(
        &self,
        target_attestation_ids: &[String],
        attested_key_id: Option<&str>,
        attesting_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_composers_referencing_any")
    }

    pub(crate) async fn list_attestations_citing_by_dimension(
        &self,
        dimension: &str,
        evidence_ref: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_attestations_citing_by_dimension")
    }

    pub(crate) async fn list_attestations_by_dimension_citing(
        &self,
        attesting_key_id: &str,
        dimension: &str,
        evidence_ref: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_attestations_by_dimension_citing")
    }

    pub(crate) async fn list_consent_peers_for(
        &self,
        for_key_id: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        not_yet("list_consent_peers_for")
    }

    pub(crate) async fn list_consent_peers(
        &self,
        node_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("list_consent_peers")
    }

    pub(crate) async fn list_live_consent_grants_by(
        &self,
        node_key_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_live_consent_grants_by")
    }

    pub(crate) async fn list_live_consent_grants_for(
        &self,
        for_key_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_live_consent_grants_for")
    }

    pub(crate) async fn list_local_tier_attestations(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_local_tier_attestations")
    }

    pub(crate) async fn list_attestations_for_migration(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_attestations_for_migration")
    }

    pub(crate) async fn list_key_plane_wire_hashes_since(
        &self,
        family: &str,
        after_content_hash: Option<&str>,
        limit: u32,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("list_key_plane_wire_hashes_since")
    }

    pub(crate) async fn known_wire_hash_contains(
        &self,
        kind: &str,
        content_hash: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("known_wire_hash_contains")
    }

    pub(crate) async fn list_known_wire_hashes_since(
        &self,
        kind: &str,
        after_content_hash: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::KnownWireHash>, crate::federation::Error> {
        not_yet("list_known_wire_hashes_since")
    }

    pub(crate) async fn evict_known_wire_hashes(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
        bound: u64,
    ) -> Result<crate::federation::KnownHashEviction, crate::federation::Error> {
        not_yet("evict_known_wire_hashes")
    }

    pub(crate) async fn list_expired_attestation_ids(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("list_expired_attestation_ids")
    }

    pub(crate) async fn attestations_binding_content(
        &self,
        content_sha256: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("attestations_binding_content")
    }

    pub(crate) async fn attestations_binding_content_with_placements(
        &self,
        content_sha256: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("attestations_binding_content_with_placements")
    }

    pub(crate) async fn put_revocation(
        &self,
        revocation: crate::federation::SignedRevocation,
    ) -> Result<(), crate::federation::Error> {
        not_yet("put_revocation")
    }

    pub(crate) async fn revocations_for_subject(
        &self,
        revoked_key_sha256_ed25519_raw: &str,
    ) -> Result<Vec<crate::federation::Revocation>, crate::federation::Error> {
        not_yet("revocations_for_subject")
    }

    #[cfg(test)]
    pub(crate) async fn test_seam_put_identity_occurrence(
        &self,
        occurrence: crate::federation::IdentityOccurrence,
    ) -> Result<(), crate::federation::Error> {
        not_yet("test_seam_put_identity_occurrence")
    }

    pub(crate) async fn put_identity_occurrence_edition2(
        &self,
        bind: crate::federation::edition2::occurrence::OccurrenceBind,
        door: crate::federation::DoorToken,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("put_identity_occurrence_edition2")
    }

    pub(crate) async fn store_projected_trust(
        &self,
        row: crate::federation::TrustRow,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("store_projected_trust")
    }

    pub(crate) async fn retract_projected_trust(
        &self,
        key: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("retract_projected_trust")
    }

    pub(crate) async fn list_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        not_yet("list_identity_occurrences_for")
    }

    pub(crate) async fn list_signed_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::SignedIdentityOccurrence>, crate::federation::Error> {
        not_yet("list_signed_identity_occurrences_for")
    }

    pub(crate) async fn list_identity_occurrences_by_occurrence_key(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        not_yet("list_identity_occurrences_by_occurrence_key")
    }

    pub(crate) async fn list_identity_occurrence_history_by_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::OccurrenceAssertion>, crate::federation::Error> {
        not_yet("list_identity_occurrence_history_by_occurrence")
    }

    pub(crate) async fn lookup_identity_for_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        not_yet("lookup_identity_for_occurrence")
    }

    pub(crate) async fn lookup_family(
        &self,
        family_key_id: &str,
    ) -> Result<Option<crate::federation::Family>, crate::federation::Error> {
        not_yet("lookup_family")
    }

    pub(crate) async fn list_families_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<crate::federation::Family>, crate::federation::Error> {
        not_yet("list_families_for_member")
    }

    pub(crate) async fn list_lineage_head_cosigns_for(
        &self,
        lineage_key_id: &str,
    ) -> Result<Vec<crate::federation::lineage_witness::LineageHeadCosign>, crate::federation::Error>
    {
        not_yet("list_lineage_head_cosigns_for")
    }

    pub(crate) async fn lookup_signed_community(
        &self,
        community_key_id: &str,
    ) -> Result<Option<crate::federation::SignedCommunity>, crate::federation::Error> {
        not_yet("lookup_signed_community")
    }

    pub(crate) async fn lookup_community(
        &self,
        community_key_id: &str,
    ) -> Result<Option<crate::federation::Community>, crate::federation::Error> {
        not_yet("lookup_community")
    }

    pub(crate) async fn list_communities_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<crate::federation::Community>, crate::federation::Error> {
        not_yet("list_communities_for_member")
    }

    pub(crate) async fn put_identity_occurrence_revocation_edition2(
        &self,
        revocation: crate::federation::IdentityOccurrenceRevocation,
        door: crate::federation::DoorToken,
    ) -> Result<(), crate::federation::Error> {
        not_yet("put_identity_occurrence_revocation_edition2")
    }

    pub(crate) async fn read_group_plane_object(
        &self,
        link: &crate::federation::group_plane::GroupRowLink,
    ) -> Result<
        Option<(crate::federation::group_plane::GroupSigned, Option<String>)>,
        crate::federation::Error,
    > {
        not_yet("read_group_plane_object")
    }

    pub(crate) async fn list_identity_occurrence_revocations_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrenceRevocation>, crate::federation::Error>
    {
        not_yet("list_identity_occurrence_revocations_for")
    }

    pub(crate) async fn list_family_membership_revocations_for(
        &self,
        family_key_id: &str,
    ) -> Result<Vec<crate::federation::FamilyMembershipRevocation>, crate::federation::Error> {
        not_yet("list_family_membership_revocations_for")
    }

    pub(crate) async fn list_community_membership_revocations_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::CommunityMembershipRevocation>, crate::federation::Error>
    {
        not_yet("list_community_membership_revocations_for")
    }

    pub(crate) async fn list_family_membership_widenings_for(
        &self,
        family_key_id: &str,
    ) -> Result<Vec<crate::federation::FamilyMembershipWidening>, crate::federation::Error> {
        not_yet("list_family_membership_widenings_for")
    }

    pub(crate) async fn list_community_membership_widenings_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::CommunityMembershipWidening>, crate::federation::Error> {
        not_yet("list_community_membership_widenings_for")
    }

    pub(crate) async fn community_roster_signers(
        &self,
        community_key_id: &str,
    ) -> Result<crate::federation::CommunityRosterSigners, crate::federation::Error> {
        not_yet("community_roster_signers")
    }

    pub(crate) async fn family_roster_signers(
        &self,
        family_key_id: &str,
    ) -> Result<crate::federation::CommunityRosterSigners, crate::federation::Error> {
        not_yet("family_roster_signers")
    }

    pub(crate) async fn withdraw_location_proof(
        &self,
        proof: crate::federation::SignedLocationProof,
    ) -> Result<(), crate::federation::Error> {
        not_yet("withdraw_location_proof")
    }

    pub(crate) async fn list_location_proofs_for(
        &self,
        subject_key_id: &str,
    ) -> Result<Vec<crate::federation::LocationProof>, crate::federation::Error> {
        not_yet("list_location_proofs_for")
    }

    pub(crate) async fn list_consent_revocations(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("list_consent_revocations")
    }

    pub(crate) async fn communities_containing(
        &self,
        cell_id: &str,
    ) -> Result<Vec<crate::federation::Community>, crate::federation::Error> {
        not_yet("communities_containing")
    }

    pub(crate) async fn list_signed_families_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamily>, crate::federation::Error> {
        not_yet("list_signed_families_since")
    }

    pub(crate) async fn list_signed_communities_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunity>, crate::federation::Error> {
        not_yet("list_signed_communities_since")
    }

    pub(crate) async fn list_signed_location_proofs_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedLocationProof>, crate::federation::Error> {
        not_yet("list_signed_location_proofs_since")
    }

    pub(crate) async fn list_signed_family_membership_revocations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamilyMembershipRevocation>, crate::federation::Error>
    {
        not_yet("list_signed_family_membership_revocations_since")
    }

    pub(crate) async fn list_signed_community_membership_revocations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunityMembershipRevocation>, crate::federation::Error>
    {
        not_yet("list_signed_community_membership_revocations_since")
    }

    pub(crate) async fn list_signed_community_membership_widenings_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunityMembershipWidening>, crate::federation::Error>
    {
        not_yet("list_signed_community_membership_widenings_since")
    }

    pub(crate) async fn list_signed_family_membership_widenings_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamilyMembershipWidening>, crate::federation::Error>
    {
        not_yet("list_signed_family_membership_widenings_since")
    }

    pub(crate) async fn attestation_type_census(
        &self,
    ) -> Result<Vec<crate::federation::row_type::AttestationTypeCount>, crate::federation::Error>
    {
        not_yet("attestation_type_census")
    }

    pub(crate) async fn list_attestations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedAttestation>, crate::federation::Error> {
        not_yet("list_attestations_since")
    }

    pub(crate) async fn get_attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("get_attestation")
    }

    pub(crate) async fn lookup_trust(
        &self,
        key: &str,
    ) -> Result<Option<crate::federation::TrustRow>, crate::federation::Error> {
        not_yet("lookup_trust")
    }

    pub(crate) async fn list_trusted_keys(
        &self,
        filter: crate::federation::TrustFilter,
    ) -> Result<Vec<crate::federation::TrustRow>, crate::federation::Error> {
        not_yet("list_trusted_keys")
    }

    pub(crate) async fn update_peer_trust(
        &self,
        key_id: &str,
        trust: crate::federation::TrustClass,
    ) -> Result<(), crate::federation::Error> {
        not_yet("update_peer_trust")
    }

    // BlobStorage

    pub(crate) async fn put_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("put_at_rest_grant")
    }

    pub(crate) async fn replace_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
        grant_row: Option<&str>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("replace_at_rest_grant")
    }

    pub(crate) async fn get_at_rest_grant_row(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String, Option<String>)>, crate::federation::BlobError> {
        not_yet("get_at_rest_grant_row")
    }

    pub(crate) async fn stamp_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrapped_dek: &str,
        grant_row: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("stamp_at_rest_grant")
    }

    pub(crate) async fn get_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        not_yet("get_at_rest_grant")
    }

    pub(crate) async fn list_at_rest_grant_recipients(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("list_at_rest_grant_recipients")
    }

    pub(crate) async fn community_dek_key_grant_dirty(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("community_dek_key_grant_dirty")
    }

    pub(crate) async fn community_dek_key_grant_watermark(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("community_dek_key_grant_watermark")
    }

    pub(crate) async fn community_dek_mark_key_grant_emitted(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_mark_key_grant_emitted")
    }

    pub(crate) async fn community_dek_list_key_grant_dirty(
        &self,
        minter_key_id: &str,
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        not_yet("community_dek_list_key_grant_dirty")
    }

    pub(crate) async fn blob_key_grant_dirty(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("blob_key_grant_dirty")
    }

    pub(crate) async fn blob_key_grant_watermark(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("blob_key_grant_watermark")
    }

    pub(crate) async fn blob_mark_key_grant_emitted(
        &self,
        at_rest_sha256: &[u8; 32],
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("blob_mark_key_grant_emitted")
    }

    pub(crate) async fn blob_list_key_grant_dirty(
        &self,
        author_key_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        not_yet("blob_list_key_grant_dirty")
    }

    pub(crate) async fn key_grant_pending_put(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
        signer_key_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("key_grant_pending_put")
    }

    pub(crate) async fn key_grant_pending_list(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::BlobError> {
        not_yet("key_grant_pending_list")
    }

    pub(crate) async fn key_grant_pending_delete(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("key_grant_pending_delete")
    }

    pub(crate) async fn list_at_rest_grants(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        not_yet("list_at_rest_grants")
    }

    pub(crate) async fn community_dek_current_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("community_dek_current_epoch")
    }

    pub(crate) async fn community_dek_bump_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("community_dek_bump_epoch")
    }

    pub(crate) async fn community_dek_put_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wrapped_dek: &str,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_put_self_retention")
    }

    pub(crate) async fn community_dek_get_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<String>, crate::federation::BlobError> {
        not_yet("community_dek_get_self_retention")
    }

    pub(crate) async fn community_dek_minted_at(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("community_dek_minted_at")
    }

    pub(crate) async fn community_dek_put_member_grant(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("community_dek_put_member_grant")
    }

    pub(crate) async fn community_dek_put_member_grants(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        not_yet("community_dek_put_member_grants")
    }

    pub(crate) async fn community_dek_member_grant_recipients(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("community_dek_member_grant_recipients")
    }

    pub(crate) async fn stream_key_state(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamKeyState, crate::federation::BlobError> {
        not_yet("stream_key_state")
    }

    pub(crate) async fn stream_dek_list(
        &self,
        stream_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        not_yet("stream_dek_list")
    }

    pub(crate) async fn stream_dek_insert(
        &self,
        record: &crate::federation::StreamDekRecord,
    ) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
        not_yet("stream_dek_insert")
    }

    pub(crate) async fn stream_dek_evict_room_chunks(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        max_room_epoch: u64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("stream_dek_evict_room_chunks")
    }

    pub(crate) async fn stream_dek_close(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("stream_dek_close")
    }

    pub(crate) async fn stream_dek_put_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        not_yet("stream_dek_put_grants")
    }

    pub(crate) async fn stream_dek_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        not_yet("stream_dek_grants")
    }

    pub(crate) async fn stream_dek_grants_for_recipient(
        &self,
        stream_id: &str,
        epoch: u64,
        recipient_key_id: &str,
    ) -> Result<Vec<(String, crate::federation::GrantWrap)>, crate::federation::BlobError> {
        not_yet("stream_dek_grants_for_recipient")
    }

    pub(crate) async fn stream_dek_key_grant_watermark(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        not_yet("stream_dek_key_grant_watermark")
    }

    pub(crate) async fn stream_dek_mark_key_grant_emitted(
        &self,
        stream_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("stream_dek_mark_key_grant_emitted")
    }

    pub(crate) async fn stream_dek_list_key_grant_dirty(
        &self,
        owner_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        not_yet("stream_dek_list_key_grant_dirty")
    }

    pub(crate) async fn stream_dek_list_for_recipients(
        &self,
        recipients: &[String],
        cohort_scope: &str,
        group_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        not_yet("stream_dek_list_for_recipients")
    }

    pub(crate) async fn community_dek_member_grants_for_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        not_yet("community_dek_member_grants_for_epoch")
    }

    pub(crate) async fn community_dek_has_member_grant(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("community_dek_has_member_grant")
    }

    pub(crate) async fn community_dek_member_grant_wrap(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        not_yet("community_dek_member_grant_wrap")
    }

    pub(crate) async fn community_dek_bind_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_bind_blob_epoch")
    }

    pub(crate) async fn community_dek_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<crate::federation::DekKeyState>, crate::federation::BlobError> {
        not_yet("community_dek_key_state")
    }

    pub(crate) async fn community_dek_set_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        state: crate::federation::DekKeyState,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_set_key_state")
    }

    pub(crate) async fn community_dek_epoch_object_count(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<u64, crate::federation::BlobError> {
        not_yet("community_dek_epoch_object_count")
    }

    pub(crate) async fn community_dek_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Option<u64>, crate::federation::BlobError> {
        not_yet("community_dek_retain_past_epochs")
    }

    pub(crate) async fn community_dek_communities(
        &self,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("community_dek_communities")
    }

    pub(crate) async fn community_dek_set_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        retain: Option<u64>,
    ) -> Result<(), crate::federation::BlobError> {
        not_yet("community_dek_set_retain_past_epochs")
    }

    pub(crate) async fn community_dek_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Vec<(u64, crate::federation::DekKeyState)>, crate::federation::BlobError> {
        not_yet("community_dek_epochs")
    }

    pub(crate) async fn community_dek_blob_binding(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobEpochBinding>, crate::federation::BlobError> {
        not_yet("community_dek_blob_binding")
    }

    pub(crate) async fn minter_of_blob(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::BlobError> {
        not_yet("minter_of_blob")
    }

    pub(crate) async fn community_dek_minters_granting(
        &self,
        community_key_id: &str,
        epoch: u64,
        viewer_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        not_yet("community_dek_minters_granting")
    }

    pub(crate) async fn community_dek_member_grant_epochs(
        &self,
        community_key_id: &str,
        member_key_ids: &[String],
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        not_yet("community_dek_member_grant_epochs")
    }

    pub(crate) async fn rebind_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<usize, crate::federation::BlobError> {
        not_yet("rebind_stranded_blob_epochs")
    }

    pub(crate) async fn list_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::blobs::StrandedBlobEpoch>, crate::federation::BlobError>
    {
        not_yet("list_stranded_blob_epochs")
    }

    pub(crate) async fn rebind_blob_epoch_minter_cas(
        &self,
        at_rest_sha256: &[u8; 32],
        expected_minter_key_id: &str,
        new_minter_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        not_yet("rebind_blob_epoch_minter_cas")
    }

    pub(crate) async fn community_dek_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<(String, String, u64)>, crate::federation::BlobError> {
        not_yet("community_dek_blob_epoch")
    }

    pub(crate) async fn load_or_init_content_master(
        &self,
    ) -> Result<[u8; 32], crate::federation::BlobError> {
        not_yet("load_or_init_content_master")
    }

    pub(crate) async fn load_or_init_content_master_row(
        &self,
    ) -> Result<crate::federation::at_rest_cascade::ContentMasterRow, crate::federation::BlobError>
    {
        not_yet("load_or_init_content_master_row")
    }

    pub(crate) async fn load_or_init_content_kem_identity(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemIdentity,
        crate::federation::BlobError,
    > {
        not_yet("load_or_init_content_kem_identity")
    }

    pub(crate) async fn load_content_kem_private_halves(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemPrivate,
        crate::federation::BlobError,
    > {
        not_yet("load_content_kem_private_halves")
    }

    // AttestationStore

    pub(crate) async fn attesting_identity_type(
        &self,
        key_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("attesting_identity_type")
    }

    pub(crate) async fn composer_replay_held(
        &self,
        attestation_id: &str,
        original_content_hash: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("composer_replay_held")
    }

    pub(crate) async fn repair_withdraws_depth(
        &self,
        attestation_id: &str,
        depth: usize,
    ) -> Result<(), crate::federation::Error> {
        not_yet("repair_withdraws_depth")
    }

    pub(crate) async fn store_planned_local_attestation(
        &self,
        planned: crate::federation::attestation_admit::PlannedLocalAttestation,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_local_attestation")
    }

    pub(crate) async fn store_planned_hard_case(
        &self,
        planned: crate::federation::attestation_admit::PlannedHardCase,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_hard_case")
    }

    pub(crate) async fn trace_agent_id_hash(
        &self,
        trace_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("trace_agent_id_hash")
    }

    pub(crate) async fn delete_attestation(
        &self,
        attestation_id: &str,
        only_if_hash: Option<&str>,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("delete_attestation")
    }

    pub(crate) async fn set_aside_form_refused(
        &self,
        row: &crate::federation::Attestation,
        member: &str,
        value: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("set_aside_form_refused")
    }

    // GroupPlaneStore

    pub(crate) async fn group_plane_present(&self) -> Result<bool, crate::federation::Error> {
        not_yet("group_plane_present")
    }

    pub(crate) async fn read_group_object(
        &self,
        link: &crate::federation::group_plane::GroupRowLink,
    ) -> Result<Option<crate::federation::group_plane::GroupSigned>, crate::federation::Error> {
        not_yet("read_group_object")
    }

    pub(crate) async fn read_group_plane(
        &self,
        table: crate::federation::group_plane::GroupPlaneTable,
    ) -> Result<crate::federation::group_plane::GroupPlaneRead, crate::federation::Error> {
        not_yet("read_group_plane")
    }

    // SweepStore

    pub(crate) async fn read_expired_attestation_ids(
        &self,
        selection: crate::federation::sweep_plan::ExpiredSelection,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("read_expired_attestation_ids")
    }

    pub(crate) async fn evict_known_wire_hashes_before(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
    ) -> Result<(u64, u64), crate::federation::Error> {
        not_yet("evict_known_wire_hashes_before")
    }

    // ReadPlanStore

    pub(crate) async fn read_key_registration_history(
        &self,
        key_id: &str,
    ) -> Result<
        Vec<crate::federation::read_plan::StoredKeyRegistrationHistory>,
        crate::federation::Error,
    > {
        not_yet("read_key_registration_history")
    }

    pub(crate) async fn read_renditions(
        &self,
        original_sha256: [u8; 32],
    ) -> Result<Vec<crate::federation::renditions::Rendition>, crate::federation::Error> {
        not_yet("read_renditions")
    }

    // OccurrenceStore

    pub(crate) async fn store_planned_occurrence(
        &self,
        planned: crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<crate::federation::occurrence_admit::OccurrenceWrite, crate::federation::Error>
    {
        not_yet("store_planned_occurrence")
    }

    pub(crate) async fn store_planned_local_occurrence(
        &self,
        planned: crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_local_occurrence")
    }

    pub(crate) async fn store_edition2_occurrence(
        &self,
        planned: crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("store_edition2_occurrence")
    }

    // FamilyStore

    pub(crate) async fn store_planned_family(
        &self,
        row: crate::federation::types::Family,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_family")
    }

    pub(crate) async fn store_family_signature(
        &self,
        planned: crate::federation::family_admit::PlannedFamilySignature,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_family_signature")
    }

    pub(crate) async fn store_planned_family_revocation(
        &self,
        revocation: &crate::federation::SignedFamilyMembershipRevocation,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("store_planned_family_revocation")
    }

    pub(crate) async fn store_planned_family_widening(
        &self,
        widening: &crate::federation::SignedFamilyMembershipWidening,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_family_widening")
    }

    // ConsentStore

    pub(crate) async fn trust_granter(
        &self,
        key: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        not_yet("trust_granter")
    }

    pub(crate) async fn store_trust_revocation(
        &self,
        key: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_trust_revocation")
    }

    pub(crate) async fn store_planned_trust_grant(
        &self,
        row: crate::federation::TrustRow,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("store_planned_trust_grant")
    }

    pub(crate) async fn read_consent_peer_rows(
        &self,
        read: crate::federation::consent_admit::ConsentRead<'_>,
    ) -> Result<Vec<crate::federation::consent_admit::ConsentPeerRow>, crate::federation::Error>
    {
        not_yet("read_consent_peer_rows")
    }

    pub(crate) async fn read_live_consent_grant_candidates(
        &self,
        read: crate::federation::consent_admit::ConsentRead<'_>,
    ) -> Result<crate::federation::attestation_query::QueryRows, crate::federation::Error> {
        not_yet("read_live_consent_grant_candidates")
    }

    pub(crate) async fn read_consent_revocation_candidates(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        not_yet("read_consent_revocation_candidates")
    }

    // KeyPlaneStore

    pub(crate) async fn read_key_plane_wire_hashes(
        &self,
        read: crate::federation::key_plane::KeyPlaneHoldingsRead,
    ) -> Result<Vec<String>, crate::federation::Error> {
        not_yet("read_key_plane_wire_hashes")
    }

    // CommunityStore

    pub(crate) async fn store_planned_community(
        &self,
        planned: crate::federation::community_admit::CommunityInsert,
    ) -> Result<crate::federation::community_admit::StoredCommunity, crate::federation::Error> {
        not_yet("store_planned_community")
    }

    pub(crate) async fn store_planned_community_revocation(
        &self,
        planned: crate::federation::community_admit::PlannedCommunityRevocation,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_community_revocation")
    }

    pub(crate) async fn store_planned_community_widening(
        &self,
        planned: crate::federation::community_admit::PlannedCommunityWidening,
    ) -> Result<(), crate::federation::Error> {
        not_yet("store_planned_community_widening")
    }
}
