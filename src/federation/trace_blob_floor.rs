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
use crate::federation::{BlobBody, StorageFloor};
use crate::store::Error as StoreError;

/// v62.0.5 — **the largest trace body persist stores**: 64 MiB, the same
/// bound as the whole-read door's [`crate::federation::chunk_dag_cascade::DAG_WHOLE_READ_CAP_BYTES`]
/// and for the same reason (a body is read whole inside a request handler).
/// A trace body at or under the deployment's inline cap (1 MiB by default) is
/// stored exactly as before; one over it, up to this bound, is stored as ONE
/// `Inline` row at its SHA-256 (so the row's `content_hash`, every reader's
/// `get_blob`/`has_blob`, the floor and a sealed envelope are unchanged); one
/// over this bound is refused [`TRACE_BLOB_TOO_LARGE`] before the blob or the
/// row is stored. The deployment's `inline_bytes_cap` is NOT changed for any
/// other blob.
pub const TRACE_BLOB_MAX_BYTES: usize = 64 * 1024 * 1024;

/// v62.0.5 — **Edge's `MAX_BLOB_LEN`**: the longest blob its wire carries,
/// 1 MiB + 4096. A trace body over it is held only where it was ingested:
/// persist plans and serves no trace body to a peer (`file_row_of` is `None`
/// and `may_serve` is `No` for a trace row), and replication of such a body
/// is post-roll.
pub const EDGE_MAX_BLOB_LEN: usize = 1024 * 1024 + 4096;

/// v62.0.5 — the named final refusal of a trace body over
/// [`TRACE_BLOB_MAX_BYTES`]. Surfaces as `IngestError::TraceRefused`.
pub const TRACE_BLOB_TOO_LARGE: &str = "trace_blob_too_large";

/// The size check a trace door makes BEFORE it stores the blob or the row:
/// `Err(detail)` when `len` exceeds `max`.
pub(crate) fn check_trace_blob_size(len: usize, max: usize) -> Result<(), String> {
    if len > max {
        return Err(format!(
            "the trace body is {len} bytes, over the {max}-byte bound a trace body is stored at"
        ));
    }
    Ok(())
}

/// **Store a trace blob** on the blob plane, shared by the sqlite and
/// postgres `Backend::store_trace_blob` overrides: the bytes as received,
/// `Inline`, under their SHA-256. The floor is chosen from the bytes (a
/// sealed envelope or not) and checked against `cohort_scope` before the
/// write. A blob already held is not written again.
///
/// v62.0.1 — restored: v62.0.0 deleted both overrides with the code around
/// them, so every row-form trace was refused `store_not_implemented`.
///
/// # Errors
/// The floor's refusal or the blob plane's error, as [`StoreError::Backend`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn store_trace_blob_on<D>(
    dir: &D,
    sha256: &[u8; 32],
    blob: Vec<u8>,
    cohort_scope: &str,
    group_key_id: Option<&str>,
    author_key_id: &str,
) -> Result<(), StoreError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    store_trace_blob_on_capped(
        dir,
        sha256,
        blob,
        cohort_scope,
        group_key_id,
        author_key_id,
        TRACE_BLOB_MAX_BYTES,
    )
    .await
}

/// [`store_trace_blob_on`] with the trace bound GIVEN (a test lowers it).
///
/// # Errors
/// As [`store_trace_blob_on`]; a body over `max` is refused here too
/// ([`TRACE_BLOB_TOO_LARGE`] led), though the door checks it first.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn store_trace_blob_on_capped<D>(
    dir: &D,
    sha256: &[u8; 32],
    blob: Vec<u8>,
    cohort_scope: &str,
    group_key_id: Option<&str>,
    author_key_id: &str,
    max: usize,
) -> Result<(), StoreError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    check_trace_blob_size(blob.len(), max)
        .map_err(|d| StoreError::Backend(format!("{TRACE_BLOB_TOO_LARGE}: {d}")))?;
    let tier = if crate::ingest::is_sealed_trace_blob(&blob) {
        CryptoTier::InvisibleEncrypted
    } else {
        CryptoTier::Plaintext
    };
    let floor = StorageFloor::resolved(tier);
    floor
        .check_scope(cohort_scope)
        .map_err(|e| StoreError::Backend(format!("trace blob floor: {e}")))?;
    if dir
        .has_blob(sha256)
        .await
        .map_err(|e| StoreError::Backend(format!("trace blob lookup: {e}")))?
    {
        return Ok(());
    }
    // v63.8.0 — the cut of somebody's withdrawn row takes nothing from a trace.
    let passed = crate::ask::takedown::passed_over(dir, None, sha256)
        .await
        .map_err(|e| StoreError::Backend(format!("trace blob tombstones: {e}")))?;
    crate::federation::blob_admit::store_blob_local_planned_capped(
        dir,
        sha256,
        BlobBody::Inline(blob),
        Some(crate::ingest::TRACE_BLOB_MEDIA_TYPE),
        cohort_scope,
        floor,
        Some(author_key_id),
        group_key_id,
        passed,
        max,
    )
    .await
    .map_err(|e| StoreError::Backend(format!("trace blob store: {e}")))
}

#[cfg(all(test, any(feature = "postgres", feature = "sqlite")))]
mod tests {
    use super::*;
    use crate::federation::{BlobBody, BlobStorage};
    use sha2::{Digest, Sha256};

    /// The bytes of a body of `n` bytes and its address.
    fn body(n: usize) -> (Vec<u8>, [u8; 32]) {
        let b: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        let sha: [u8; 32] = Sha256::digest(&b).into();
        (b, sha)
    }

    /// **I-trace-big** (v62.0.5, both backends): at the bound a body is
    /// stored as ONE inline row at its SHA-256 and reads back identical, one
    /// byte over the (lowered) bound is refused `trace_blob_too_large` with
    /// nothing stored, and a body at exactly the deployment cap + 1 (1 MiB + 1)
    /// is stored under the real bound.
    async fn witness<D>(dir: &D)
    where
        D: crate::federation::blob_admit::BlobWriteStore + BlobStorage,
    {
        // 1 MiB + 1: over the deployment cap, under the real bound: stored.
        let over_cap = dir.inline_bytes_cap() + 1;
        let (b, sha) = body(over_cap);
        store_trace_blob_on(dir, &sha, b.clone(), "federation", None, "ciris:key:a")
            .await
            .expect("1 MiB + 1 is stored");
        match dir.get_blob(&sha).await.unwrap() {
            Some(BlobBody::Inline(got)) => assert_eq!(got, b, "byte-identical"),
            other => panic!("one inline row at the digest: {other:?}"),
        }
        // The claim backlog (the one read that lists every held blob for a
        // holding claim) names the 1 MiB + 1 body and NOT one over the wire.
        let over_wire = EDGE_MAX_BLOB_LEN + 1;
        let (w, w_sha) = body(over_wire);
        store_trace_blob_on(dir, &w_sha, w, "federation", None, "ciris:key:a")
            .await
            .expect("a body over the wire limit is still stored locally");
        let mut after = None;
        let mut listed = Vec::new();
        loop {
            let win = dir
                .held_blob_claim_window(after, 64, "ciris:key:a")
                .await
                .unwrap();
            if win.is_empty() {
                break;
            }
            after = win.last().map(|(s, _)| *s);
            listed.extend(win.into_iter().map(|(s, _)| s));
        }
        assert!(
            listed.contains(&sha),
            "a body within the wire limit is listed for a claim"
        );
        assert!(
            !listed.contains(&w_sha),
            "a body over EDGE_MAX_BLOB_LEN is never listed: its holding is not advertised"
        );
        // A lowered bound: AT it stores, ONE OVER refuses by name.
        let (at, at_sha) = body(4096);
        store_trace_blob_on_capped(dir, &at_sha, at, "federation", None, "ciris:key:a", 4096)
            .await
            .expect("a body at the bound is stored");
        let (over, over_sha) = body(4097);
        let err = store_trace_blob_on_capped(
            dir,
            &over_sha,
            over,
            "federation",
            None,
            "ciris:key:a",
            4096,
        )
        .await
        .expect_err("a body over the bound is refused");
        assert!(
            err.to_string().contains(TRACE_BLOB_TOO_LARGE),
            "named: {err}"
        );
        assert!(
            !dir.has_blob(&over_sha).await.unwrap(),
            "nothing stored for the refused body"
        );
    }

    #[test]
    fn the_real_bounds() {
        assert_eq!(TRACE_BLOB_MAX_BYTES, 64 * 1024 * 1024);
        assert_eq!(
            TRACE_BLOB_MAX_BYTES as u64,
            crate::federation::chunk_dag_cascade::DAG_WHOLE_READ_CAP_BYTES
        );
        assert_eq!(EDGE_MAX_BLOB_LEN, 1024 * 1024 + 4096);
        assert!(check_trace_blob_size(TRACE_BLOB_MAX_BYTES, TRACE_BLOB_MAX_BYTES).is_ok());
        assert!(check_trace_blob_size(TRACE_BLOB_MAX_BYTES + 1, TRACE_BLOB_MAX_BYTES).is_err());
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_trace_body_over_the_cap_is_stored_up_to_its_bound_sqlite() {
        use crate::store::backend::Backend as _;
        let b = crate::store::sqlite::SqliteBackend::open_in_memory()
            .await
            .unwrap();
        b.run_migrations().await.unwrap();
        witness(&b).await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_trace_body_over_the_cap_is_stored_up_to_its_bound_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("trace_blob_floor postgres: no CIRIS_PERSIST_TEST_PG_URL, skipped");
            return;
        };
        use crate::store::backend::Backend as _;
        let b = crate::store::postgres::PostgresBackend::connect(&dsn)
            .await
            .unwrap();
        b.run_migrations().await.unwrap();
        witness(&b).await;
        eprintln!("trace_blob_floor postgres: RAN");
    }
}
