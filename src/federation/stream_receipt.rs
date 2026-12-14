//! Streaming delivery receipts — `delivery_receipt:{stream_id}`
//! (CIRISPersist#142 Cut C4, CEG 0.15 §10.5.4).
//!
//! A delivery receipt is a subscriber's **signed acknowledgement** that
//! they received chunk `K` under `(stream_id, epoch)`. Its verification
//! is a **JOIN, not a sig-check**: the signature is necessary but NOT
//! sufficient — the load-bearing check is that the receipt's
//! `chunk_root` is a **real published STH root** for the stream (a
//! `federation_stream_sth` row, C1b), at `tree_size >= K`. A subscriber
//! cannot acknowledge a root the producer never published.
//!
//! # Semantics (§10.5.4 + MISSION §1.4)
//!
//! Proof-of-**delivery**, not proof-of-consumption — the subscriber
//! received bytes committing to chunk K; it does NOT prove they
//! decrypted them (they may not hold the epoch DEK). Persist
//! **validates** (authenticates origin + JOINs against the published
//! root) but does NOT **adjudicate**: it composes no "delivered" /
//! "owes N" verdict and does NOT enforce community membership — those
//! are consumer policy.
//!
//! # Canonical signing bytes (§10.5.4 — V3 lock)
//!
//! Domain-separated + length-prefixed, matching the
//! [`SignedTreeHead::signing_bytes`](ciris_verify_core::transparency::SignedTreeHead::signing_bytes) discipline (u32 **little-endian**
//! length prefix; multi-byte integers little-endian). The byte layout
//! is the cross-impl interop surface — producer, substrate, and
//! consumer MUST agree byte-for-byte, so it lives in the single
//! [`receipt_signing_bytes`] function:
//!
//! ```text
//! b"ciris-delivery-receipt/v1"
//!   ‖ (len(subscriber_key) as u32 LE) ‖ subscriber_key
//!   ‖ (len(stream_id)      as u32 LE) ‖ stream_id
//!   ‖ epoch       (u64 LE)
//!   ‖ chunk_root  ([u8; 32])
//!   ‖ K           (u64 LE)
//! ```
//!
//! # Crypto routing (MISSION §1.4)
//!
//! The subscriber signature is verified via
//! `crate::verify::verify_hybrid_via_directory` (deleted v62.0.0) against the **pinned**
//! `federation_keys` key (never keys embedded in the signature) — the
//! same discipline C1b's `verify_stream_sth_signature` uses. No rolled
//! crypto.

/// A subscriber's signed delivery acknowledgement for one chunk.
///
/// `Serialize`/`Deserialize` is the FFI boundary shape (PyO3
/// `list_delivery_receipts_for` serves it as JSON). `chunk_root` serializes
/// as a 32-element byte array; `composite_signature` as standard base64.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeliveryReceipt {
    /// The stream this receipt is for (`log_id`-equivalent `stream:<id>`
    /// is the transparency log; `stream_id` here is the bare id).
    pub stream_id: String,
    /// The acknowledging subscriber's `federation_keys.key_id`.
    pub subscriber_key_id: String,
    /// Key-rotation epoch the chunk was sealed under (per-epoch
    /// entitlement / billing scope).
    pub epoch: u64,
    /// Chunk index acknowledged (the `K` in §10.5.4).
    pub k: u64,
    /// The committed STH root the subscriber saw at `tree_size >= k`.
    pub chunk_root: [u8; 32],
    /// v62.0.0 (VA-pair-carriers) — the subscriber's ONE composite
    /// signature (ML-DSA-65-Ed25519, CC 2.6.1.7, 3373 bytes): its
    /// `delivery_receipt:{stream_id}` statement's signature, verified by the
    /// edition-2 door. It replaces the earlier `signature`, a
    /// `ciris_crypto::HybridSignature` holding the two halves and the two
    /// public keys.
    #[serde(with = "crate::federation::serde_bytes_b64")]
    pub composite_signature: Vec<u8>,
}

/// v52.0.0 (CIRISPersist#953) — a receipt as the store HOLDS it: the signed
/// receipt and the instant this node stored it. `received_at` is the store's
/// fact, not the subscriber's, so it rides beside the receipt rather than in
/// it (the signing bytes do not change). It serializes flat: the receipt's
/// members plus `received_at`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StoredDeliveryReceipt {
    /// The receipt as the subscriber signed it.
    #[serde(flatten)]
    pub receipt: DeliveryReceipt,
    /// When this node's `put_delivery_receipt` stored it.
    pub received_at: chrono::DateTime<chrono::Utc>,
}

/// v62.0.0 (VA-pair-carriers) — a stored receipt's `signature_blob`: the
/// composite signature's raw bytes, held as they arrived. A blob of any
/// other length is refused (it is not a composite; the earlier layout held a
/// `HybridSignature`'s JSON, which no v62 store holds).
///
/// # Errors
/// [`BlobError::Backend`](crate::federation::BlobError::Backend) for a blob
/// that is not a composite signature.
pub fn stored_receipt_composite(bytes: Vec<u8>) -> Result<Vec<u8>, crate::federation::BlobError> {
    if bytes.len() != ciris_crypto::composite::SIGNATURE_LEN {
        return Err(crate::federation::BlobError::Backend(format!(
            "stored receipt signature is {} bytes, not a {}-byte composite",
            bytes.len(),
            ciris_crypto::composite::SIGNATURE_LEN
        )));
    }
    Ok(bytes)
}

// v62.0.0 (F0-cp5; RULINGS "composite signatures only") — the earlier
// receipt's bound-hybrid verify (`verify_receipt_signature`, Ed25519 +
// ML-DSA-65 by `subscriber_key_id` through `verify_hybrid_via_directory`) is
// DELETED with the earlier receipt door's admission: a receipt is a
// `delivery_receipt:{stream_id}` statement, verified by the edition-2 door.

/// A receipt field one byte longer than a `u32` length prefix can carry
/// (CIRISPersist#1132). Zero-filled, so the 4 GiB allocation maps the zero
/// page and costs no resident memory until something copies it — which
/// only a door that fails to refuse it does.
#[cfg(all(test, target_pointer_width = "64"))]
pub(crate) fn over_long_receipt_field() -> String {
    String::from_utf8(vec![0u8; u32::MAX as usize + 1]).expect("NUL is UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;
}
