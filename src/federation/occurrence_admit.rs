//! v61 (CIRISPersist#934, S4b) — **the identity-occurrence writes, decided
//! once.**
//!
//! `put_identity_occurrence` (the signed door) and
//! `put_identity_occurrence_local` (the trusted-local self-write) were
//! written twice, in `store/{sqlite,postgres}.rs`, with the same gates in the
//! same order. Each door is now one function here; a backend implements
//! [`OccurrenceStore`]: the last-signed-wins upsert, the #930 history, the
//! pair's `identity:occurrence:v1` row, the serve position. It decides
//! nothing.
//!
//! # Which instant each plan reads
//!
//! None: the upsert is ordered by the record's own `asserted_at`.

use super::types::IdentityOccurrence;
use super::{Error, FederationDirectory};

/// An occurrence row the plan admitted: its hash derived and its columns
/// encoded.
#[derive(Debug, Clone)]
pub(crate) struct PlannedOccurrence {
    /// The row, `persist_row_hash` set.
    pub(crate) row: IdentityOccurrence,
    /// `pubkey_x25519_base64`.
    pub(crate) enc_x25519: Option<String>,
    /// `pubkey_ml_kem_768_base64`.
    pub(crate) enc_ml_kem: Option<String>,
    /// `transport_binding`, JSON text.
    pub(crate) transport_binding_json: Option<String>,
    /// The signature container (the signed door only).
    pub(crate) signed: Option<PlannedOccurrenceSignature>,
    /// v62.0.0 (wave O1; the CC 2.7 ruling) — an edition-2 bind's roster
    /// receipt, `(row id hex, identity)`: the transaction-level write
    /// records it LANDED (`lands_quorum`, first-settled wins), so the door's
    /// landing and the genesis import (a seat binding is landed by
    /// definition) both leave a receipt the next roster row's head can name.
    pub(crate) roster_row: Option<(String, String)>,
}

/// The signed door's container columns.
#[derive(Debug, Clone)]
pub(crate) struct PlannedOccurrenceSignature {
    /// `attesting_key_id`.
    pub(crate) attesting_key_id: String,
    /// The signed envelope as signed.
    pub(crate) signed_envelope: serde_json::Value,
    /// `signature`, JSON text.
    pub(crate) signature_json: String,
}

/// What the signed upsert did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OccurrenceWrite {
    /// The current-state upsert took the record (it is strictly newer).
    pub(crate) applied: bool,
    /// The pair's `identity:occurrence:v1` row, when applied and the key
    /// plane is present.
    pub(crate) row_id: Option<String>,
}

/// The occurrence executor. Storage only.
#[async_trait::async_trait]
pub(crate) trait OccurrenceStore: FederationDirectory + Sized {
    /// In ONE transaction: the last-signed-wins upsert (strictly newer
    /// `asserted_at` only, at a fresh serve position), the #930 history row
    /// whether or not it applied, the pair's `identity:occurrence:v1` row;
    /// then, when applied, the row's pointer.
    async fn store_planned_occurrence(
        &self,
        planned: PlannedOccurrence,
    ) -> Result<OccurrenceWrite, Error>;
}

/// The device-class and encryption-key gates, the row hash, the column
/// encodings, and the #446 route the binding projects.
fn plan_occurrence(
    mut row: IdentityOccurrence,
    signed: Option<PlannedOccurrenceSignature>,
) -> Result<(PlannedOccurrence, Option<super::TransportDestination>), Error> {
    super::check_device_class(&row.device_class)?;
    super::check_encryption_pubkeys(row.encryption_pubkeys.as_ref())?;
    row.persist_row_hash = super::types::compute_persist_row_hash(&row)?;
    let (enc_x25519, enc_ml_kem) = match &row.encryption_pubkeys {
        Some(k) => (
            Some(k.x25519_base64.clone()),
            Some(k.ml_kem_768_base64.clone()),
        ),
        None => (None, None),
    };
    let transport_binding_json = row
        .transport_binding
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| Error::Backend(format!("transport_binding: {e}")))?;
    // #446 — the binding's route is materialized into the
    // `transport_destinations` read model AFTER the write (only when it
    // applied, for the signed door).
    // v62.0.0 (wave O1; E8's finding) — an occurrence already out of its
    // half-open window at write projects no route (the read side filters
    // one that expires later: `transport_routes::fold_one_live_key`).
    // The end of the half-open window only: an assertion stamped within the
    // clock-skew tolerance ahead of now still projects.
    let now = crate::host::clock::now();
    let in_window = row.valid_until.is_none_or(|u| now < u);
    let projected_route = row
        .transport_binding
        .as_ref()
        .filter(|_| in_window)
        .map(|tb| tb.project_route(&row.occurrence_key_id, row.asserted_at))
        .transpose()?;
    Ok((
        PlannedOccurrence {
            row,
            enc_x25519,
            enc_ml_kem,
            transport_binding_json,
            signed,
            roster_row: None,
        },
        projected_route,
    ))
}
