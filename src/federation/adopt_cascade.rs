//! CIRISPersist#846 (`FSD/BLOB_REPLICATION.md` §3, §6) — **the adopt doors:
//! store a sealed blob received from a peer, verbatim, at the tier and under
//! the binding its provenance declares.**
//!
//! Every write door persist had was wrong for received ciphertext: `put_blob`
//! stored it as a plaintext-tier row, `put_blob_scoped` re-sealed (which
//! "sealed once, wrapped per recipient, never re-encoded" forbids), and
//! `store_blob_local` announced nothing. No sealed blob had ever been stored
//! by a node that did not seal it (§3). This is the receiver-side twin of
//! `serve_blob_to_peer`, and like it contains no `open(` — the from-disk gate
//! I45 holds that.
//!
//! The order is the FSD's: shape, tier, the WILL decision (`would_hold`,
//! which no longer exists as a function: no disk-pressure or party-to refusal
//! runs here today), then the floor. Nothing is written before the checks that
//! remain.
//!
//! # `aad` is carried, not recorded
//!
//! Associated data is the READER's fact: `read_blob_as` / `read_stream_chunk_as`
//! take it at open time and bind it into the tag (#831, I40). The at-rest row
//! stores no AAD (I40 — "bound into the seal and never stored"), so an adopt
//! has nothing to record; the parameter is accepted so a caller that received
//! the AAD beside the bytes has one call shape, and it is deliberately unused.

use crate::federation::at_rest_cascade::AtRestEnvelope;
use crate::federation::replication::hold::BlobProvenance;
use crate::federation::types::cohort_scope::CryptoTier;
use crate::federation::{BlobError, BlobStorage, EpochBinding, FederationDirectory, StorageFloor};

/// #846 (§6.1) — what an adopt returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptOutcome {
    /// The address: SHA-256 of the ciphertext as stored.
    pub sha256: [u8; 32],
    /// Whether a holding claim was emitted.
    pub announced: bool,
    /// Content-axis wraps projected from `KeyGrant` sets that arrived before
    /// the bytes and were signed by the author (§13; 0 when none waited).
    pub pending_wraps: usize,
}
