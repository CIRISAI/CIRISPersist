//! v60.0.0 (CIRISPersist#934 step 4) — **the sweeps' selections, decided
//! once.**
//!
//! A sweep is two halves: WHICH rows go (the selection) and the statement
//! that removes or reads them (the delete). Before v60 each backend wrote
//! both, so the selection lived in three places in two languages, and the
//! copies drifted:
//!
//! - the PQC sweep's selection (deleted in v62.0.0 with the cold path);
//! - the reaper's selection (`list_expired_attestation_ids`): the
//!   never-offered types spelled as a SQL literal twice and as a Rust
//!   predicate once; `ORDER BY expires_at` with no tie-break, so the
//!   reaper's OFFSET paging could skip or repeat rows that expired at the
//!   same instant;
//! - the known-hash eviction (`evict_known_wire_hashes`): the over-bound
//!   report computed three times;
//! - the community retention sweep's room leg
//!   (`stream_dek_evict_room_chunks`): the epoch predicate (scope, room
//!   bound, terminated, not yet evicted, no held manifest) as one SQL text
//!   per dialect.
//!
//! # The shape
//!
//! Each selection is one value here with the predicate as a method:
//! [`HybridPendingSelection`] and `ExpiredSelection` render ONE statement
//! per dialect (the `AttestationQuery::render_sql` precedent) and give the
//! memory backend the same predicate and order to evaluate;
//! [`RoomChunkEviction::selects`] is the epoch predicate the executor asks
//! of each epoch row INSIDE its delete transaction, so the selection and the
//! delete are one atomic step and the predicate is still written once.
//! `SweepStore` and [`RoomEvictionStore`] are what a backend implements: run
//! the statement, map the rows, delete. They decide nothing.
//!
//! Not moved here, by decision (the handoff lists them): `reap_expired_attestations`
//! (a trait default already, purging through the shared purge door);
//! `run_consent_sla_watch` (a trait default; its revocation read is
//! `consent_admit`'s fold); the observation prunes (their selection is
//! `retention::plan_observation_prune`, the retention module's own
//! plan, because their error type is the retention API's).

use chrono::{DateTime, Utc};

// ── the PQC sweep's selection ─────────────────────────────────────────

// ── the reaper's selection ────────────────────────────────────────────

// ── the known-hash eviction ───────────────────────────────────────────

// ── the community retention sweep's room leg ──────────────────────────

/// One room-stream epoch row as stored, with the one fact the selection
/// needs from elsewhere (`manifest_held`: a still-held DAG manifest relates
/// one of the epoch's chunks).
#[cfg_attr(not(any(feature = "postgres", feature = "sqlite")), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoomEpochRow {
    /// `stream_id`.
    pub(crate) stream_id: String,
    /// `epoch`.
    pub(crate) epoch: i64,
    /// `cohort_scope`.
    pub(crate) cohort_scope: String,
    /// `room_epoch`; `None` for a stream that is not a room's.
    pub(crate) room_epoch: Option<i64>,
    /// `terminated_at IS NOT NULL`.
    pub(crate) terminated: bool,
    /// `evicted_at IS NOT NULL`.
    pub(crate) evicted: bool,
    /// A held manifest relates one of the epoch's chunks.
    pub(crate) manifest_held: bool,
}

/// **The room leg's selection** (CIRISPersist#977, Codex r3/r4 on #1065):
/// the ROOM stream epochs `minter_key_id` sealed for `community_key_id`
/// whose `room_epoch` is at or below `max_room_epoch`.
#[cfg_attr(not(any(feature = "postgres", feature = "sqlite")), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoomChunkEviction {
    /// `group_key_id`.
    pub(crate) community_key_id: String,
    /// `owner_key_id`.
    pub(crate) minter_key_id: String,
    /// The retention bound.
    pub(crate) max_room_epoch: u64,
    /// The `evicted_at` stamp.
    pub(crate) now: DateTime<Utc>,
}

#[cfg_attr(not(any(feature = "postgres", feature = "sqlite")), allow(dead_code))]
impl RoomChunkEviction {
    /// Does the sweep evict this epoch? A community or affiliations ROOM
    /// epoch at or below the bound; TERMINATED (an open epoch still takes
    /// chunks under its DEK, and evicting it would stamp it and leave every
    /// later chunk outside the sweep — it goes once its terminator lands);
    /// not already evicted (a re-run deletes nothing and never re-stamps);
    /// and no still-held manifest relates its chunks (the bound applies to
    /// the DAG as advertised: its chunks go once its manifest has gone).
    #[must_use]
    pub(crate) fn selects(&self, row: &RoomEpochRow) -> bool {
        matches!(row.cohort_scope.as_str(), "community" | "affiliations")
            && row
                .room_epoch
                .and_then(|r| u64::try_from(r).ok())
                .is_some_and(|r| r <= self.max_room_epoch)
            && row.terminated
            && !row.evicted
            && !row.manifest_held
    }
}

/// The room leg's executor (sqlite and postgres; the memory backend has no
/// blob plane).
#[cfg_attr(not(any(feature = "postgres", feature = "sqlite")), allow(dead_code))]
#[async_trait::async_trait]
pub(crate) trait RoomEvictionStore: Send + Sync {
    /// In ONE transaction: read the minter's epoch rows for the community,
    /// keep those [`RoomChunkEviction::selects`], delete their stored chunk
    /// blobs and stamp them evicted (the epoch rows stay, a record). Returns
    /// the chunk rows deleted.
    async fn evict_selected_room_epochs(
        &self,
        eviction: RoomChunkEviction,
    ) -> Result<u64, super::BlobError>;
}

/// `stream_dek_evict_room_chunks`: the selection, run by the executor
/// inside its transaction.
#[cfg_attr(not(any(feature = "postgres", feature = "sqlite")), allow(dead_code))]
pub(crate) async fn evict_room_chunks_planned<B>(
    backend: &B,
    community_key_id: &str,
    minter_key_id: &str,
    max_room_epoch: u64,
    now: DateTime<Utc>,
) -> Result<u64, super::BlobError>
where
    B: RoomEvictionStore + ?Sized,
{
    backend
        .evict_selected_room_epochs(RoomChunkEviction {
            community_key_id: community_key_id.to_owned(),
            minter_key_id: minter_key_id.to_owned(),
            max_room_epoch,
            now,
        })
        .await
}
