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

/// Domain-separation tag for the receipt signing bytes (§10.5.4).
const RECEIPT_SIGNING_DOMAIN: &[u8] = b"ciris-delivery-receipt/v1";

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

/// v60.1.0 (CIRISPersist#1132, CC 5.3.3.6) — the `u32` little-endian
/// length prefix of one variable field, or a refusal: "a length MUST fit
/// u32 and is refused otherwise". The one place the receipt layout decides
/// whether a length fits.
fn length_prefix(field: &str, len: usize) -> Result<[u8; 4], crate::federation::BlobError> {
    u32::try_from(len).map(u32::to_le_bytes).map_err(|_| {
        crate::federation::BlobError::InvalidArgument(format!(
            "delivery receipt: {field} is {len} bytes; a length prefix MUST fit u32 \
             (CC 5.3.3.6)"
        ))
    })
}

/// v60.1.0 (CIRISPersist#1132) — the canonical signing bytes for a receipt,
/// refusing a `subscriber_key_id` or `stream_id` longer than `u32::MAX`
/// bytes ([`BlobError::InvalidArgument`](crate::federation::BlobError))
/// before any byte is copied. [`verify_receipt_signature`] builds its bytes
/// here.
pub fn try_receipt_signing_bytes(
    subscriber_key_id: &str,
    stream_id: &str,
    epoch: u64,
    chunk_root: &[u8; 32],
    k: u64,
) -> Result<Vec<u8>, crate::federation::BlobError> {
    let sub = subscriber_key_id.as_bytes();
    let sid = stream_id.as_bytes();
    let sub_len = length_prefix("subscriber_key_id", sub.len())?;
    let sid_len = length_prefix("stream_id", sid.len())?;
    let mut buf = Vec::with_capacity(
        RECEIPT_SIGNING_DOMAIN.len() + 4 + sub.len() + 4 + sid.len() + 8 + 32 + 8,
    );
    buf.extend_from_slice(RECEIPT_SIGNING_DOMAIN);
    buf.extend_from_slice(&sub_len);
    buf.extend_from_slice(sub);
    buf.extend_from_slice(&sid_len);
    buf.extend_from_slice(sid);
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(chunk_root);
    buf.extend_from_slice(&k.to_le_bytes());
    Ok(buf)
}

/// Build the canonical signing bytes for a receipt (§10.5.4 — the sole
/// place this cross-impl encoding lives). Matches
/// [`SignedTreeHead::signing_bytes`](ciris_verify_core::transparency::SignedTreeHead::signing_bytes): a `u32` little-endian length
/// prefix on each variable field, little-endian multi-byte integers.
///
/// A field longer than `u32::MAX` bytes has no canonical bytes (CC
/// 5.3.3.6): this infallible form clamps its prefix, and the bytes it
/// returns are ones no verifier accepts — [`verify_receipt_signature`]
/// refuses the receipt first. [`try_receipt_signing_bytes`] is the
/// refusing form.
pub fn receipt_signing_bytes(
    subscriber_key_id: &str,
    stream_id: &str,
    epoch: u64,
    chunk_root: &[u8; 32],
    k: u64,
) -> Vec<u8> {
    let sub = subscriber_key_id.as_bytes();
    let sid = stream_id.as_bytes();
    let mut buf = Vec::with_capacity(
        RECEIPT_SIGNING_DOMAIN.len() + 4 + sub.len() + 4 + sid.len() + 8 + 32 + 8,
    );
    buf.extend_from_slice(RECEIPT_SIGNING_DOMAIN);
    buf.extend_from_slice(&(u32::try_from(sub.len()).unwrap_or(u32::MAX)).to_le_bytes());
    buf.extend_from_slice(sub);
    buf.extend_from_slice(&(u32::try_from(sid.len()).unwrap_or(u32::MAX)).to_le_bytes());
    buf.extend_from_slice(sid);
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(chunk_root);
    buf.extend_from_slice(&k.to_le_bytes());
    buf
}

/// Canonical signing bytes for a [`DeliveryReceipt`].
pub fn receipt_signing_bytes_of(receipt: &DeliveryReceipt) -> Vec<u8> {
    receipt_signing_bytes(
        &receipt.subscriber_key_id,
        &receipt.stream_id,
        receipt.epoch,
        &receipt.chunk_root,
        receipt.k,
    )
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

    /// **I1411** (CIRISPersist#1132, CC 5.3.3.6) — a length prefix fits
    /// `u32` or is refused, and the refusing builder's bytes are the
    /// pinned layout's. Allocation-free on purpose: this is the mutation
    /// scope's witness, and a surviving mutant must not copy a 4 GiB field.
    #[test]
    fn i1411_a_length_prefix_fits_u32_or_is_refused() {
        assert_eq!(
            length_prefix("stream_id", 7).unwrap(),
            7u32.to_le_bytes(),
            "I1411: an in-range length is its u32 LE prefix"
        );
        assert_eq!(
            length_prefix("stream_id", u32::MAX as usize).unwrap(),
            u32::MAX.to_le_bytes(),
            "I1411: u32::MAX itself fits"
        );
        #[cfg(target_pointer_width = "64")]
        {
            let err = length_prefix("stream_id", u32::MAX as usize + 1).unwrap_err();
            let crate::federation::BlobError::InvalidArgument(m) = err else {
                panic!("I1411: an over-long length is InvalidArgument, got {err:?}");
            };
            assert!(
                m.contains("stream_id") && m.contains("MUST fit u32"),
                "I1411: the refusal names the field and the rule: {m}"
            );
        }
        assert_eq!(
            try_receipt_signing_bytes("sub-key", "stream-1", 3, &[0xAB; 32], 7).unwrap(),
            receipt_signing_bytes("sub-key", "stream-1", 3, &[0xAB; 32], 7),
            "I1411: the refusing builder writes the pinned layout"
        );
    }

    #[test]
    fn signing_bytes_layout_is_pinned() {
        let bytes = receipt_signing_bytes("sub-key", "stream-1", 3, &[0xAB; 32], 7);
        // domain tag first
        assert!(bytes.starts_with(RECEIPT_SIGNING_DOMAIN));
        let mut off = RECEIPT_SIGNING_DOMAIN.len();
        // u32 LE len(subscriber_key) = 7
        assert_eq!(&bytes[off..off + 4], &7u32.to_le_bytes());
        off += 4;
        assert_eq!(&bytes[off..off + 7], b"sub-key");
        off += 7;
        // u32 LE len(stream_id) = 8
        assert_eq!(&bytes[off..off + 4], &8u32.to_le_bytes());
        off += 4;
        assert_eq!(&bytes[off..off + 8], b"stream-1");
        off += 8;
        // epoch u64 LE
        assert_eq!(&bytes[off..off + 8], &3u64.to_le_bytes());
        off += 8;
        // chunk_root [32]
        assert_eq!(&bytes[off..off + 32], &[0xAB; 32]);
        off += 32;
        // K u64 LE
        assert_eq!(&bytes[off..off + 8], &7u64.to_le_bytes());
        off += 8;
        assert_eq!(off, bytes.len(), "no trailing bytes");

        // The refusing builder writes the same bytes ...
        assert_eq!(
            try_receipt_signing_bytes("sub-key", "stream-1", 3, &[0xAB; 32], 7).unwrap(),
            bytes
        );
        // ... and refuses a field whose length does not fit the u32 prefix
        // (#1132, CC 5.3.3.6), for either variable field.
        #[cfg(target_pointer_width = "64")]
        {
            let long = over_long_receipt_field();
            for (sub, sid, field) in [
                (long.as_str(), "stream-1", "subscriber_key_id"),
                ("sub-key", long.as_str(), "stream_id"),
            ] {
                match try_receipt_signing_bytes(sub, sid, 3, &[0xAB; 32], 7) {
                    Err(crate::federation::BlobError::InvalidArgument(m)) => {
                        assert!(m.contains(field) && m.contains("MUST fit u32"), "{m}")
                    }
                    other => panic!(
                        "over-long {field} must be refused, got {:?}",
                        other.map(|b| b.len())
                    ),
                }
            }
        }
    }

    #[test]
    fn distinct_fields_change_the_bytes() {
        let base = receipt_signing_bytes("s", "st", 1, &[1u8; 32], 1);
        assert_ne!(base, receipt_signing_bytes("s2", "st", 1, &[1u8; 32], 1));
        assert_ne!(base, receipt_signing_bytes("s", "st2", 1, &[1u8; 32], 1));
        assert_ne!(base, receipt_signing_bytes("s", "st", 2, &[1u8; 32], 1));
        assert_ne!(base, receipt_signing_bytes("s", "st", 1, &[2u8; 32], 1));
        assert_ne!(base, receipt_signing_bytes("s", "st", 1, &[1u8; 32], 2));
    }

    /// The receipt domain tag must differ from the STH signing domain so
    /// a subscriber receipt signature can never be replayed as a
    /// producer STH signature (or vice versa) — cross-protocol safety.
    #[test]
    fn receipt_domain_differs_from_sth_domain() {
        // The STH domain (ciris_verify_core) and the receipt domain are
        // distinct byte strings; a signature over one can't validate as
        // the other because the signed bytes begin with different tags.
        assert!(RECEIPT_SIGNING_DOMAIN.starts_with(b"ciris-delivery-receipt"));
        let receipt_bytes = receipt_signing_bytes("k", "s", 0, &[0u8; 32], 0);
        // An STH log_id-style prefix ("stream:") never appears at the
        // head of receipt bytes — the domain tag is first.
        assert!(!receipt_bytes.starts_with(b"stream:"));
        assert!(receipt_bytes.starts_with(RECEIPT_SIGNING_DOMAIN));
    }

    /// The FFI boundary serializes `DeliveryReceipt` as JSON; confirm a
    /// full round-trip preserves every field including the 32-byte root
    /// and the hybrid signature.
    #[test]
    fn delivery_receipt_json_round_trips() {
        let receipt = DeliveryReceipt {
            stream_id: "stream-x".to_owned(),
            subscriber_key_id: "sub-x".to_owned(),
            epoch: 9,
            k: 42,
            chunk_root: [0x5Au8; 32],
            composite_signature: vec![7u8; ciris_crypto::composite::SIGNATURE_LEN],
        };
        let json = serde_json::to_string(&receipt).unwrap();
        let back: DeliveryReceipt = serde_json::from_str(&json).unwrap();
        assert_eq!(back.stream_id, receipt.stream_id);
        assert_eq!(back.subscriber_key_id, receipt.subscriber_key_id);
        assert_eq!(back.epoch, receipt.epoch);
        assert_eq!(back.k, receipt.k);
        assert_eq!(back.chunk_root, receipt.chunk_root);
        assert_eq!(back.composite_signature, receipt.composite_signature);
        // v62.0.0 (VA-pair-carriers, I2126) — the wire carries the composite
        // as ONE base64 member, and no member of the earlier pair layout.
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            v["composite_signature"].as_str().map(str::len),
            Some(4 * ciris_crypto::composite::SIGNATURE_LEN.div_ceil(3)),
            "I2126: one base64 member"
        );
        assert!(
            v.get("signature").is_none(),
            "I2126: no earlier pair member"
        );
        // The canonical signing bytes survive the round-trip identically.
        assert_eq!(
            receipt_signing_bytes_of(&back),
            receipt_signing_bytes_of(&receipt)
        );
    }
}

#[cfg(test)]
mod signing_witnesses {
    use super::*;

    #[test]
    fn a_length_prefix_is_the_little_endian_u32_and_refuses_what_does_not_fit() {
        assert_eq!(length_prefix("f", 0).unwrap(), [0, 0, 0, 0]);
        assert_eq!(length_prefix("f", 258).unwrap(), [2, 1, 0, 0]);
        assert_eq!(
            length_prefix("f", u32::MAX as usize).unwrap(),
            [255, 255, 255, 255]
        );
        #[cfg(target_pointer_width = "64")]
        {
            let said = length_prefix("stream_id", u32::MAX as usize + 1)
                .unwrap_err()
                .to_string();
            assert!(
                said.contains("stream_id") && said.contains("MUST fit u32"),
                "{said}"
            );
        }
    }

    #[test]
    fn the_signing_bytes_are_the_domain_then_each_field_prefixed_then_the_scalars() {
        let root = [7u8; 32];
        let bytes = try_receipt_signing_bytes("sub", "stream-1", 3, &root, 9).unwrap();
        let mut want = Vec::new();
        want.extend_from_slice(RECEIPT_SIGNING_DOMAIN);
        want.extend_from_slice(&3u32.to_le_bytes());
        want.extend_from_slice(b"sub");
        want.extend_from_slice(&8u32.to_le_bytes());
        want.extend_from_slice(b"stream-1");
        want.extend_from_slice(&3u64.to_le_bytes());
        want.extend_from_slice(&root);
        want.extend_from_slice(&9u64.to_le_bytes());
        assert_eq!(bytes, want);
        let other = try_receipt_signing_bytes("sub", "stream-1", 3, &root, 10).unwrap();
        assert_ne!(bytes, other, "k is signed");
        let swapped = try_receipt_signing_bytes("stream-1", "sub", 3, &root, 9).unwrap();
        assert_ne!(bytes, swapped, "the two ids are not interchangeable");
    }
}
