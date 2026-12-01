//! v47.2.0 (CIRISPersist#853, #862, `FSD/BYTES_PLANE_TOMBSTONE.md` §4) —
//! **CC 2.3 at the bytes plane**: a withdrawn reference stops the bytes on
//! every door that reads them, the stored admission rule is never consulted,
//! one live binding keeps the bytes, the resolver sees the pointer shape, and
//! `evict_blob` retracts before it deletes, and (v53.0.1, I149b) a custody
//! report is a holding fact, never a binding.

/// The I149–I153 bodies, one per backend runner (sqlite + postgres: the
/// memory backend has no blob storage).
#[cfg(all(
    any(test, feature = "test-anchor"),
    any(feature = "sqlite", feature = "postgres")
))]
pub mod bodies {
    use crate::federation::edition2::fixture_switch as e2;
    use crate::federation::tier_ingest::test_support as ts;
    use crate::federation::types::attestation_type;
    use crate::federation::{BlobError, BlobStorage, FederationDirectory};

    fn kind_of(r: &Result<Vec<u8>, BlobError>) -> &'static str {
        match r {
            Ok(_) => "ok",
            Err(e) => e.kind(),
        }
    }

    // v62 (E4): I150 ("the stored rule is not consulted") is deleted. Its
    // premise is a `withdraws` admitted AHEAD of its target and stored with
    // rule None; an edition-2 composer names its target by `refs.target` and
    // carries the target's family, so it waits until the target is held and
    // is never stored ahead of it. The fold's re-derivation is still
    // witnessed by I149 (a subject's withdraws) and I151.

    /// The at-rest sha of a plaintext body is its sha256 (the storage floor
    /// stores plaintext bytes verbatim).
    fn blake_free_sha(body: &[u8]) -> Box<[u8; 32]> {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(body);
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        Box::new(out)
    }
}
