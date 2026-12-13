//! Test-only row builders shared by the in-library witnesses the mutation
//! scopes judge (the mutants build runs the lib only). Rows are built below
//! every door: the functions under test are pure or read held state.

use crate::federation::Attestation;

/// An attestation of `attestation_type` by `attester` about `subject`, whose
/// envelope is `envelope`, on the federation tier at a fixed instant.
pub(crate) fn attestation(
    id: &str,
    attester: &str,
    subject: &str,
    attestation_type: &str,
    envelope: serde_json::Value,
) -> Attestation {
    let at: chrono::DateTime<chrono::Utc> = "2026-06-01T00:00:00Z".parse().unwrap();
    Attestation {
        attestation_id: id.to_owned(),
        attesting_key_id: attester.to_owned(),
        attested_key_id: subject.to_owned(),
        attestation_type: attestation_type.to_owned(),
        weight: None,
        asserted_at: at,
        expires_at: None,
        attestation_envelope: envelope,
        original_content_hash: "00".repeat(32),
        scrub_signature_classical: "sig".to_owned(),
        scrub_signature_pqc: None,
        scrub_key_id: attester.to_owned(),
        scrub_timestamp: at,
        pqc_completed_at: None,
        persist_row_hash: format!("h-{id}"),
        subject_key_ids: Vec::new(),
        withdraws_admission_rule: None,
        cohort_scope: "federation".to_owned(),
        tier: "federation".to_owned(),
        promoted_at: None,
        additional_scrubs: Vec::new(),
    }
}
