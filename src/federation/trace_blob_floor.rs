//! v62.0.0 (wave P7; I14) — **the trace blob's floor**: the one production
//! caller of the storage floor (`BlobStorage::store_blob_local`) outside the
//! sealing cascades, for a `trace:complete:v1` row's blob.
//!
//! I14 forbids a door that can place bytes under a cohort without sealing
//! them: the first scoped write door called the floor directly for
//! `self` / `family` and stored plaintext under a private cohort. A trace
//! blob cannot do that here, by construction:
//!
//! - the bytes are stored EXACTLY as the row names them (the row's
//!   `manifest.content_hash` / `evidence_refs` bind them; persist never
//!   re-encodes a trace blob, the CC "manifest form only" ruling);
//! - a sealed at-rest envelope (option A: the PRODUCER sealed it through the
//!   self/family cascade, `Engine::seal_trace` → `put_blob_scoped`) is
//!   recorded at the `InvisibleEncrypted` floor, and anything else at the
//!   `Plaintext` floor;
//! - [`StorageFloor::check_scope`] runs before the write and refuses the
//!   contradiction: a plaintext `self` / `family` blob, or a sealed commons
//!   one, is refused, never stored.
//!
//! It is listed beside the cascades in I14's Rust gate
//! (`blob_surface_gates::i14_the_storage_floor_has_no_door`) and in
//! `rules/i14-storage-floor.yml`'s `ignores`. Nothing else in this file may
//! call the floor.

use crate::federation::types::cohort_scope::CryptoTier;
use crate::federation::{BlobBody, BlobStorage, FederationDirectory, StorageFloor};
use crate::store::Error as StoreError;
