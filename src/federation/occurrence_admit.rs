//! v61 (CIRISPersist#934, S4b) — **what an identity-occurrence write hands
//! a backend.**
//!
//! The doors that planned these rows had no caller and are gone
//! (CIRISPersist#1389, step 5). The import of a genesis bundle still writes
//! occurrences with them, in its own transaction: the last-signed-wins
//! upsert, ordered by the record's own `asserted_at`, the #930 history, the
//! pair's `identity:occurrence:v1` row.

use super::types::IdentityOccurrence;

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
