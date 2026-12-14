//! v61 (CIRISPersist#934, S4a) — **the gated directory reads, decided once.**
//!
//! `list_scores`, `resolve_scores`, `list_attestation_log`,
//! `list_key_registration_history` and `list_derived_hex` were written twice,
//! in `store/{sqlite,postgres}.rs`, with the same refusals in the same order:
//! the #552 read log ahead of everything, the page bound, the caller-scope
//! gate, the cursor version, the quarantine serve consult, the trailing
//! cursor taken before that filter, the composer fold, the stored-token
//! decode, the hex decode. Each read is now one function here over a typed
//! read a backend answers ([`ReadPlanStore`]): the SQL and the row mapping.
//! It decides nothing.
//!
//! # Which instant each plan reads
//!
//! `resolve_scores` folds at the door's clock read (the verdict's `now`);
//! `list_attestation_log` consults the quarantine marker at its clock read.
//! The others read no instant.

use super::attestation_query::{
    placeholder, prefix_range_clause, Bind, Dialect, QueryRows, Statement,
};
use super::types::{
    AnnouncedOwnerState, Attestation, KeyRegistrationHistoryRow, KeyReplacementKind,
    OwnerBindingChange, ServePosition, ServedAttestation,
};
use super::{Error, FederationDirectory};
use crate::read::{AttestationCursor, AttestationFilter};
use crate::scope::CallerScope;

/// The largest page a scores or log read serves.
const MAX_PAGE: i64 = 10_000;

/// One `federation_key_registration_history` row as stored: the replacement
/// kind still its token.
#[derive(Debug, Clone)]
pub(crate) struct StoredKeyRegistrationHistory {
    /// The key the history is of.
    pub(crate) key_id: String,
    /// The replaced registration envelope, JSON text.
    pub(crate) registration_envelope: String,
    /// Its content hash, raw bytes.
    pub(crate) original_content_hash: Vec<u8>,
    /// The replaced classical scrub signature.
    pub(crate) scrub_signature_classical: String,
    /// The replaced PQC scrub signature.
    pub(crate) scrub_signature_pqc: Option<String>,
    /// The replaced scrub key.
    pub(crate) scrub_key_id: String,
    /// The replaced scrub instant.
    pub(crate) scrub_timestamp: chrono::DateTime<chrono::Utc>,
    /// When the row was replaced.
    pub(crate) replaced_at: chrono::DateTime<chrono::Utc>,
    /// The replacing record's hash.
    pub(crate) replaced_by_hash: String,
    /// The replaced row's `persist_row_hash`.
    pub(crate) replaced_row_hash: Option<String>,
    /// `replacement_kind`, the stored token.
    pub(crate) replacement_kind: String,
}

/// The read executor. Storage only: each method is the SQL for one typed
/// read, its rows in the read's order.
#[async_trait::async_trait]
pub(crate) trait ReadPlanStore: FederationDirectory + Sized {
    /// The key's registration history rows, oldest first.
    async fn read_key_registration_history(
        &self,
        key_id: &str,
    ) -> Result<Vec<StoredKeyRegistrationHistory>, Error>;

    /// The V149 rendition rows of `original_sha256`, by rendition hash.
    async fn read_renditions(
        &self,
        original_sha256: [u8; 32],
    ) -> Result<Vec<super::renditions::Rendition>, Error>;
}

/// The read: every backend's `list_key_registration_history`. A stored
/// replacement token this build does not know is a refusal, never a row.
pub(crate) async fn list_key_registration_history_planned(
    dir: &impl ReadPlanStore,
    key_id: &str,
) -> Result<Vec<KeyRegistrationHistoryRow>, Error> {
    dir.read_key_registration_history(key_id)
        .await?
        .into_iter()
        .map(|r| {
            let replacement =
                KeyReplacementKind::from_token(&r.replacement_kind).ok_or_else(|| {
                    Error::Backend(format!("history replacement_kind {:?}", r.replacement_kind))
                })?;
            Ok(KeyRegistrationHistoryRow {
                key_id: r.key_id,
                registration_envelope: serde_json::from_str(&r.registration_envelope)
                    .map_err(|e| Error::Backend(format!("history envelope: {e}")))?,
                original_content_hash: hex::encode(r.original_content_hash),
                scrub_signature_classical: r.scrub_signature_classical,
                scrub_signature_pqc: r.scrub_signature_pqc,
                scrub_key_id: r.scrub_key_id,
                scrub_timestamp: r.scrub_timestamp,
                replaced_at: r.replaced_at,
                replaced_by_hash: r.replaced_by_hash,
                replaced_row_hash: r.replaced_row_hash,
                replacement,
            })
        })
        .collect()
}

/// The read: every backend's `list_derived_hex` (v45.0.0, #871).
pub(crate) async fn list_derived_hex_planned(
    dir: &impl ReadPlanStore,
    original_sha256_hex: &str,
) -> Result<Vec<super::renditions::Rendition>, Error> {
    let original = super::renditions::decode_sha256_hex(original_sha256_hex)?;
    dir.read_renditions(original).await
}
