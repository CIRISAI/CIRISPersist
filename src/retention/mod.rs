//! Engine retention primitives (v2.7.0, CIRISPersist#107).
//!
//! Three Rust-public substrate operations on [`Engine`](crate::Engine)
//! that CIRISLensCore#13 composes against for v0.4 RetentionPolicy
//! enforcement:
//!
//! 1. [`Engine::storage_summary`](crate::Engine::storage_summary) —
//!    read-only disk + row + age snapshot across the cohabitation
//!    store. Lens-core's eviction scheduler uses this to decide
//!    "do we need to evict, and how much".
//! 2. [`Engine::delete_traces_older_than`](crate::Engine::delete_traces_older_than) —
//!    bounded-batch DELETE for `trace_events` older than a threshold.
//!    Returns rows deleted; caller drives bounded-eviction loops
//!    ("delete 1000, sleep, delete 1000") with predictable
//!    transaction sizes.
//! 3. [`Engine::archive_audit_range`](crate::Engine::archive_audit_range) —
//!    chain-anchored archive blob + truncate of `audit_log` over a
//!    time range. The audit hash chain (V014; `prev_hash` linking
//!    adjacent rows by `entry_hash`) cannot tolerate a plain DELETE:
//!    the live row after the archived range keeps its `prev_hash`
//!    pointing at the (now-archived) last row, so verifiers can walk
//!    `seq[k+1]` -> `archive[seq_k]` without breaking the chain.
//!
//! Lens-core owns retention *policy* (max_disk_gb, max_age_days,
//! per-level retention); persist owns these *primitives* — same
//! ownership split as the v1.11.0 #89 ingest facade.
//!
//! # Why the chain-anchored archive matters
//!
//! Without preserving the chain anchor a delete would orphan
//! `seq[k+1].prev_hash` — it would reference a now-absent row, and a
//! verifier walking the live tail backwards would hit a wall at
//! "prev_hash references unknown entry". With the anchor, the
//! verifier can either:
//!
//! - Stop the walk at `seq[k+1]` (the oldest live row), trusting the
//!   archive blob as opaque chain-tail, or
//! - Retrieve `chain_anchor`'s archive blob via
//!   [`Engine::lookup_audit_archive`](crate::Engine::lookup_audit_archive)
//!   and continue the walk backwards through the archived rows.
//!
//! Either way the chain stays cryptographically intact.
#![allow(clippy::redundant_closure_call)]
// v3.14.0 (CIRISPersist#158) — inline-sync rewrite of all
// tokio::task::spawn_blocking sites uses (closure)() to invoke
// the closure inline. Clippy's redundant_closure_call lint flags
// this; we allow it because the mechanical transformation kept
// each closure's typed return signature load-bearing for error
// propagation and any other refactor would be a much larger diff.
// each closure's typed return signature load-bearing for error

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;

/// v2.7.0 (CIRISPersist#107) — snapshot of per-table disk + row + age
/// usage across the cohabitation store.
///
/// Returned by
/// [`Engine::storage_summary`](crate::Engine::storage_summary). Each
/// field is a [`TableUsage`] reporting bytes, row count, and
/// oldest/newest timestamp bounds for one table. Tables that aren't
/// part of the current cargo feature set surface as
/// [`TableUsage::default`] (zeros + `None`s) so the struct shape stays
/// stable across deployment configurations.
///
/// # SQLite per-table-bytes limitation
///
/// On SQLite the per-table `bytes` field is `0` unless the
/// `dbstat` virtual table is available at runtime. Persist's
/// release builds do **not** enable `SQLITE_ENABLE_DBSTAT_VTAB`
/// (it requires a custom compile-time flag on `rusqlite`); the
/// Postgres impl uses `pg_relation_size` for accurate per-table
/// reporting. SQLite consumers should treat per-table `bytes` as
/// `0` and consult [`StorageSummary::total_disk_bytes`] for the
/// whole-DB byte count (from `PRAGMA page_count * page_size`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageSummary {
    /// Per-table usage for `trace_events` (the trace ingest table).
    /// Timestamp column: `ts` (the event's broadcast wall-clock).
    pub trace_events: TableUsage,
    /// Per-table usage for `trace_llm_calls` (one row per LLM call,
    /// linked to a parent trace event). Timestamp column: `ts`.
    pub trace_llm_calls: TableUsage,
    /// Per-table usage for `cirislens_derived.detection_events` (lens-
    /// core detection signals). Timestamp column: `ts`. Returns
    /// [`TableUsage::default`] when the table isn't present.
    pub detection_events: TableUsage,
    /// Per-table usage for `audit_log` (V014 hash-chained audit log).
    /// Timestamp column: `recorded_at`. Returns [`TableUsage::default`]
    /// when the `cirisaudit` feature is off.
    pub audit_log: TableUsage,
    /// Per-table usage for `edge_outbound_queue` (V007 outbound
    /// dispatcher queue). Timestamp column: `enqueued_at`.
    pub edge_outbound_queue: TableUsage,
    /// Per-table usage for `federation_keys` (V004 federation
    /// directory). Timestamp column: `valid_from` (the key's
    /// validity-window start).
    pub federation_keys: TableUsage,
    /// v38.4.0 (CIRISPersist#767) — **every table in the store, by name.**
    ///
    /// The named fields above are a hand-maintained list, and a
    /// hand-maintained list of tables goes stale the day someone adds one.
    /// It did: a production node filled up while this summary reported a
    /// healthy, near-empty set of tables and 389 MB sat in
    /// `federation_attestations`, `signed_wire_index`,
    /// `attestation_subjects`, `transport_destinations` and
    /// `announced_peers` — none of which it named. The operator could see
    /// that bytes existed ([`Self::total_disk_bytes`]) and not WHERE.
    ///
    /// This is enumerated from the database catalogue, so a table cannot be
    /// added to the schema without appearing here — the named fields stay
    /// for their time-column readings and API compatibility, but coverage
    /// no longer depends on anyone remembering to extend them.
    ///
    /// `oldest_ts` / `newest_ts` are populated for tables whose time column
    /// this crate knows ([`ts_column_for`]); a projection or resolver table
    /// with no time column reports rows and bytes with both `None`.
    pub tables: std::collections::BTreeMap<String, TableUsage>,
    /// v38.4.0 (#767) — bytes the catalogue does not account for:
    /// `total_disk_bytes` minus the sum of every entry in [`Self::tables`]
    /// (freelist, WAL-adjacent pages, indexes attributed elsewhere).
    ///
    /// Non-zero is normal and small. LARGE is the reading that says the
    /// weight is somewhere this summary still cannot see — the question an
    /// operator could not previously ask at all. Meaningless when
    /// [`Self::bytes_measurable`] is false, since every table then reports
    /// zero bytes and the residual is simply the whole database.
    pub dark_bytes: u64,
    /// v38.4.0 (#767) — **were per-table bytes actually measurable?**
    ///
    /// SQLite needs the `dbstat` virtual table. This crate's bundled SQLite
    /// HAS it — measured, after six releases of a doc comment asserting the
    /// opposite and hardcoding `bytes: 0` on that belief. A build without
    /// it degrades to zeros, and this flag is what stops that degradation
    /// from being indistinguishable from an empty store. Always `true` on
    /// PostgreSQL.
    pub bytes_measurable: bool,
    /// CIRISPersist#1319 — the store's footprint on disk: the database file,
    /// its -wal and -shm. `total_disk_bytes` is `page_count * page_size`
    /// (the database's logical size) and leaves the -wal and -shm out.
    /// SQLite temporary files are not listed here (the routine reading stays
    /// cheap); `maintain`'s report lists them. Absent on an older payload.
    #[serde(default)]
    pub footprint: crate::maintenance::StoreFootprint,
    /// Whole-database disk usage in bytes. PG: `pg_database_size`.
    /// SQLite: `page_count * page_size`.
    pub total_disk_bytes: u64,
}

/// v38.4.0 (CIRISPersist#767) — the time-series column for a table the
/// catalogue walk finds, or `None` for tables that carry no instant.
///
/// Spelled once and consulted by both backends, so a table's "how old"
/// reading cannot differ between SQLite and PostgreSQL — the backend-
/// divergence class this crate treats as a defect on sight.
#[must_use]
pub fn ts_column_for(table: &str) -> Option<&'static str> {
    match table {
        // Both backend SPELLINGS (PR #769 review): SQLite flattens the
        // schema into the table name (`cirislens_derived_detection_events`)
        // while the PG catalogue walk passes the bare name
        // (`detection_events`). Matching only one silently dropped the other
        // backend's time bounds to `None` — a parity gap in the helper whose
        // whole purpose is that the two backends answer alike.
        "trace_events"
        | "trace_llm_calls"
        | "cirislens_derived_detection_events"
        | "detection_events" => Some("ts"),
        "cirislens_audit_log" | "audit_log" => Some("recorded_at"),
        "edge_outbound_queue" => Some("enqueued_at"),
        "federation_keys" => Some("valid_from"),
        // The five the incident exposed.
        "federation_attestations" => Some("asserted_at"),
        "announced_peers" => Some("last_seen_at"),
        "transport_destinations" => Some("asserted_at"),
        // Projection / resolver tables: weight and rows, no instant of
        // their own. Named explicitly rather than defaulted, so a new
        // table is a deliberate `None` instead of an accidental one.
        "attestation_subjects" | "signed_wire_index" => None,
        _ => None,
    }
}

/// v61 (CIRISPersist#1156) — [`ts_column_for`] for the SQLite catalogue
/// walk. SQLite flattens persist's schema into the table name, so the bare
/// PG spellings (`audit_log`, `detection_events`) are never persist's on
/// SQLite: on an embedded node they are the host's own tables, in a schema
/// persist does not own, and are counted with no instant.
#[must_use]
pub fn ts_column_for_sqlite(table: &str) -> Option<&'static str> {
    match table {
        "audit_log" | "detection_events" => None,
        other => ts_column_for(other),
    }
}

/// v2.7.0 (CIRISPersist#107) — one table's usage breakdown.
///
/// `bytes` is the on-disk size of the table including indexes/TOAST
/// (PG) or `0` on SQLite (see [`StorageSummary`] for the SQLite caveat).
/// `rows` is the exact row count via `SELECT count(*)`.
/// `oldest_ts` / `newest_ts` are `MIN` / `MAX` of the table's primary
/// time-series column (`ts` / `recorded_at` / `enqueued_at` /
/// `valid_from` depending on the table — see [`StorageSummary`]
/// field docs).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TableUsage {
    /// On-disk size in bytes. Includes indexes/TOAST on PG; `0` on
    /// SQLite (the dbstat virtual table is not compiled in by
    /// default — see [`StorageSummary`] docs).
    pub bytes: u64,
    /// Exact row count via `SELECT count(*)`.
    pub rows: u64,
    /// `MIN(<time_column>)` — the oldest row's timestamp. `None`
    /// when the table is empty.
    pub oldest_ts: Option<DateTime<Utc>>,
    /// `MAX(<time_column>)` — the newest row's timestamp. `None`
    /// when the table is empty.
    ///
    /// **This is the PRODUCER's assertion**, not this node's observation. For
    /// `trace_events` it is the component timestamp carried inside the signed
    /// `CompleteTrace`. Correct for retention and for ordering; wrong for
    /// liveness — see [`Self::newest_admitted_at`].
    pub newest_ts: Option<DateTime<Utc>>,
    /// v32.1.0 (CIRISPersist#606) — `MAX(admitted_at)`: **when THIS node last
    /// accepted a row, on its own clock.** `None` for tables that carry no
    /// admission instant, and for a table whose rows all predate V128.
    ///
    /// Two different questions, two fields. [`Self::newest_ts`] answers "how
    /// recent is the newest thing we hold"; this answers "is this node
    /// receiving" — and only the second is what a liveness band asks.
    ///
    /// Building the band on `newest_ts` meant the signal that says *arrival
    /// stopped* was derived from a number supplied by the party that stopped
    /// arriving. A slow producer clock pinned the plane dark while it was being
    /// actively fed; a fast one pinned it green through any subsequent silence;
    /// and a backfill of last month's traces was indistinguishable from
    /// liveness, because it moves `count(*)` and not `MAX(ts)`.
    ///
    /// `None` here is honest rather than merely absent: a node that upgraded
    /// never observed an admission instant for its history, and a synthesized
    /// value would be a fabricated observation.
    pub newest_admitted_at: Option<DateTime<Utc>>,
}

/// v2.7.0 (CIRISPersist#107) — handle returned by
/// [`Engine::archive_audit_range`](crate::Engine::archive_audit_range).
///
/// Identifies the archive blob written and carries the
/// `chain_anchor` — the `entry_hash` of the last archived row,
/// which is the value that the next live row's `prev_hash` already
/// references. The anchor lets verifiers walk the chain across the
/// archive: from the oldest live row, follow `prev_hash` into the
/// archive blob keyed by this `chain_anchor`.
///
/// On an archive of an EMPTY range (`rows_archived = 0`), the
/// `chain_anchor` is all-zero (`[0; 32]`) and no archive blob row
/// is written — the call is a no-op, returned for caller
/// idempotency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveHandle {
    /// Content-addressable archive identifier — SHA-256 of the
    /// archive bytes, packed into a UUID (first 16 bytes of the
    /// hash; the full SHA lives in the archive_bytes column itself).
    /// Empty-range archives return `Uuid::nil()`.
    pub archive_id: Uuid,
    /// Inclusive lower bound on `recorded_at` (the value passed to
    /// `archive_audit_range`).
    pub from_ts: DateTime<Utc>,
    /// Exclusive upper bound on `recorded_at`.
    pub to_ts: DateTime<Utc>,
    /// Number of rows captured into this archive (and deleted from
    /// the live `audit_log`).
    pub rows_archived: u64,
    /// `entry_hash` of the LAST archived row. The value the next
    /// live row's `prev_hash` references — the link that keeps the
    /// chain unbroken across the archive. All-zero on empty-range
    /// archives.
    pub chain_anchor: [u8; 32],
}

/// v2.7.0 (CIRISPersist#107) — errors from the retention primitives.
///
/// THREAT_MODEL.md AV-15: stable `kind()` tokens for telemetry / PyO3
/// sanitization.
#[derive(Debug, thiserror::Error)]
pub enum RetentionError {
    /// Caller passed invalid arguments — empty tenant_id, inverted
    /// time range, etc.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// `archive_audit_range` was called with a range spanning more
    /// than one `tenant_id`. The audit chain is per-tenant; archives
    /// MUST be single-tenant. Caller should issue one
    /// `archive_audit_range` per tenant.
    #[error("multi-tenant archive range: {0}")]
    MultiTenant(String),

    /// Backend-level error (DB connection, serialization).
    #[error("backend: {0}")]
    Backend(String),
}

/// v60.0.0 (CIRISPersist#934 step 4) — the two OBSERVATION tables a prune may
/// age out (v38.4.0, CIRISPersist#767 Ask 2). Not evidence: this node's
/// running notes about who it has heard from and where.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObservationTable {
    /// `announced_peers`.
    AnnouncedPeers,
    /// `transport_destinations`.
    TransportDestinations,
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
impl ObservationTable {
    /// The unqualified table name.
    #[must_use]
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::AnnouncedPeers => "announced_peers",
            Self::TransportDestinations => "transport_destinations",
        }
    }

    /// The rows the prune may NOT take, as the SQL conjunct every one of
    /// its rows must satisfy (`None`: every aged row is a note).
    ///
    /// `transport_destinations` (v38.7.0, CIRISPersist#776/#770) — age on
    /// `last_seen_at` ALONE, and only where it EXISTS: **only rows that were
    /// ever OBSERVED.**
    ///
    /// v38.7.0 (CIRISPersist#776) — **only rows that were ever OBSERVED.**
    ///
    /// The v38.4.0 form aged rows on `COALESCE(last_seen_at, asserted_at)`,
    /// so a row that was never a sighting still ran on a sighting's clock.
    /// Measured downstream: ALL 11,034 rows on their canonical have
    /// `last_seen_at IS NULL`, and a 30-day pass would have deleted 5,408
    /// of them. They withdrew the prune before shipping rather than lose
    /// authoritative routes.
    ///
    /// The rows it would have taken are the expensive ones. A
    /// quorum-authorized canonical address is written with
    /// `BindingProvenance::Rooted`, `last_seen_at: None` — an ASSERTION,
    /// not an observation. It is recreated only by another quorum, and an
    /// explicit-hash canonical cannot announce itself, so once the row is
    /// gone the node falls back to an obsolete bootstrap address or loses
    /// the route outright.
    ///
    /// The v38.4.0 signature exclusion did not save them either:
    /// `TransportDestination` has NO `signature` field, so
    /// `put_transport_destination` writes NULL for every locally asserted
    /// row and the exclusion protects replicated routes and nothing else.
    ///
    /// An asserted route is current until SUPERSEDED. It has no staleness
    /// clock, and this function is therefore not the tool for bounding
    /// asserted rows — that growth is an intake question
    /// (CIRISPersist#672), not a retention one. Requiring
    /// `last_seen_at IS NOT NULL` makes the function do exactly what its
    /// name says and makes it structurally incapable of aging an
    /// assertion.
    ///
    /// ## A contract this substrate CANNOT check, stated where it is read
    ///
    /// Even for observed rows, the caller must ensure `last_seen_at`
    /// advances on every CONFIRMING sighting. CIRISEdge#770 measured the
    /// opposite: `record_announced_peer` reaches its durable writes only
    /// when `newly_rooted_key` is `Some`, so a peer announcing every few
    /// seconds for a month without rotating its epoch has `last_seen_at`
    /// frozen at that rotation. Aging on a column that does not advance
    /// deletes the HEALTHIEST peers first, because a peer that never
    /// rotates is a peer that never refreshes. If your writer does not
    /// refresh on confirmation, this prune is not safe for you to call at
    /// any cutoff.
    ///
    /// v38.4.0 (PR #769 review) — **and only UNSIGNED, unretired rows.**
    ///
    /// Two different records share this table, and only one of them is
    /// an observation:
    ///
    /// - `signature IS NULL` — a trusted-LOCAL row. This node's running
    ///   note about where it last saw a peer. Prunable.
    /// - `signature IS NOT NULL` — a SIGNED, replicated route carrying
    ///   V105's `epoch`, the durable monotonic supersession counter.
    ///   Its epoch is what REFUSES older gossip: the upsert admits an
    ///   incoming route only when `excluded.epoch > stored.epoch`.
    ///   Deleting a live signed row deletes the number that does the
    ///   refusing, so a peer could then re-insert a stale LOWER-epoch
    ///   route into an empty slot and win. Never prunable.
    /// - `retired_at IS NOT NULL` — the replicated TOMBSTONE, kept for
    ///   the same reason: a route retired by a signed put stays retired
    ///   against older gossip.
    ///
    /// Both exclusions are the same principle: an epoch-versioned
    /// replicated record is not an observation, and ageing it out on an
    /// observation's clock destroys a convergence guarantee. Signed
    /// routes do not grow unboundedly anyway — V105 made the table one
    /// route per (peer, kind), superseded in place — so the unbounded
    /// growth this prune exists to bound is entirely in the unsigned
    /// rows it still removes.
    /// V105 (#443) makes `retired_at` a REPLICATED tombstone: a route
    /// retired by a signed act, kept so older signed route gossip cannot
    /// become authoritative again. Ageing it out on the same clock as an
    /// ordinary observation would delete the very record that refuses the
    /// stale route, and a peer could then reintroduce the pre-retirement
    /// destination. The tombstone outlives the observation by design, so
    /// this prune only ever removes rows that are still just notes.
    #[must_use]
    pub(crate) const fn keep_predicate(self) -> Option<&'static str> {
        match self {
            Self::AnnouncedPeers => None,
            Self::TransportDestinations => {
                Some("signature IS NULL AND retired_at IS NULL AND last_seen_at IS NOT NULL")
            }
        }
    }
}

/// v60.0.0 (CIRISPersist#934 step 4) — **a planned observation prune**:
/// the rows of [`ObservationTable`] not seen since `cutoff` that its
/// [`ObservationTable::keep_predicate`] admits, oldest `last_seen_at`
/// first, at most `limit`. One plan for both backends; each renders it
/// ([`Self::render`]) and executes the statement.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ObservationPrune {
    /// The table.
    pub(crate) table: ObservationTable,
    /// Rows whose `last_seen_at` is before this go.
    pub(crate) cutoff: DateTime<Utc>,
    /// The batch bound, at least 1.
    pub(crate) limit: i64,
}

/// Plan one bounded prune pass: `None` for an empty batch (`max_rows` 0),
/// refused when the batch does not fit the statement's `LIMIT`.
///
/// # Errors
///
/// [`RetentionError::InvalidArgument`] when `max_rows` exceeds `i64::MAX`.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) fn plan_observation_prune(
    table: ObservationTable,
    cutoff: DateTime<Utc>,
    max_rows: usize,
) -> Result<Option<ObservationPrune>, RetentionError> {
    if max_rows == 0 {
        return Ok(None);
    }
    let limit = i64::try_from(max_rows)
        .map_err(|_| RetentionError::InvalidArgument(format!("max_rows {max_rows} > i64::MAX")))?;
    Ok(Some(ObservationPrune {
        table,
        cutoff,
        limit,
    }))
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
impl ObservationPrune {
    /// The one statement, for `dialect`: binds `(cutoff, limit)` as
    /// `?1`/`$1`, `?2`/`$2`.
    ///
    /// Postgres bounds by `ctid` (one physical row identifier, the same SQL
    /// for both tables whatever their key shape; the first v38.4.0 shape
    /// reused a parenthesised composite key and postgres rejected it on
    /// every call) and RE-CHECKS the age and the keep predicate in the
    /// outer DELETE: between the sub-select's snapshot and the delete an
    /// announce can refresh `last_seen_at`, and without the re-check the
    /// delete would take a row that is no longer stale. Sqlite's statement
    /// runs under its one writer, so the sub-select is the whole check.
    #[must_use]
    pub(crate) fn render(&self, dialect: crate::federation::attestation_query::Dialect) -> String {
        use crate::federation::attestation_query::Dialect;
        let keep = self
            .table
            .keep_predicate()
            .map(|p| format!(" AND {p}"))
            .unwrap_or_default();
        let name = self.table.name();
        match dialect {
            Dialect::Sqlite => format!(
                "DELETE FROM {name} WHERE rowid IN ( \
                    SELECT rowid FROM {name} WHERE last_seen_at < ?1{keep} \
                     ORDER BY last_seen_at LIMIT ?2)"
            ),
            Dialect::Postgres => format!(
                "DELETE FROM cirislens.{name} WHERE ctid IN ( \
                    SELECT ctid FROM cirislens.{name} WHERE last_seen_at < $1{keep} \
                     ORDER BY last_seen_at LIMIT $2) \
                 AND last_seen_at < $1{keep}"
            ),
        }
    }
}

impl RetentionError {
    /// Stable string-token for telemetry / structured logging.
    pub fn kind(&self) -> &'static str {
        match self {
            RetentionError::InvalidArgument(_) => "retention_invalid_argument",
            RetentionError::MultiTenant(_) => "retention_multi_tenant",
            RetentionError::Backend(_) => "retention_backend",
        }
    }
}

/// v2.7.0 (CIRISPersist#107) — canonical serialization of the
/// archived `AuditEntry` rows.
///
/// JSON via `serde_json::to_vec` over the `Vec<AuditEntry>`. The
/// SHA-256 of these bytes IS the archive's content identity (the
/// first 16 bytes are packed into `archive_id`).
///
/// Stable: AuditEntry's wire shape is locked at v0.8.1; the archive
/// bytes are byte-stable across releases as long as that wire
/// shape doesn't change.
#[cfg(feature = "cirisaudit")]
pub(crate) fn canonical_archive_bytes(
    entries: &[crate::audit::AuditEntry],
) -> Result<Vec<u8>, RetentionError> {
    serde_json::to_vec(entries)
        .map_err(|e| RetentionError::Backend(format!("archive serialize: {e}")))
}

/// v2.7.0 (CIRISPersist#107) — deserialize archived rows from the
/// canonical bytes written by the `archive_audit_range` primitive.
/// Inverse of the crate-internal `canonical_archive_bytes`
/// serializer.
#[cfg(feature = "cirisaudit")]
pub fn decode_archive_bytes(bytes: &[u8]) -> Result<Vec<crate::audit::AuditEntry>, RetentionError> {
    serde_json::from_slice(bytes)
        .map_err(|e| RetentionError::Backend(format!("archive deserialize: {e}")))
}

/// v2.7.0 (CIRISPersist#107) — pack the archive's SHA-256 into a
/// UUID. Takes the first 16 bytes of the hash; the full SHA lives in
/// the archive_bytes themselves (so collisions are detectable by
/// re-hashing).
#[cfg(feature = "cirisaudit")]
pub(crate) fn archive_id_from_sha(sha: &[u8; 32]) -> Uuid {
    let mut id = [0u8; 16];
    id.copy_from_slice(&sha[..16]);
    Uuid::from_bytes(id)
}

#[cfg(test)]
// Test futures only: the lib-wide warn guards the futures persist hands out
// (`future_size_gate` measures those).
#[allow(clippy::large_futures)]
mod tests {
    use super::*;

    #[test]
    fn table_usage_default_is_empty() {
        let u = TableUsage::default();
        assert_eq!(u.bytes, 0);
        assert_eq!(u.rows, 0);
        assert!(u.oldest_ts.is_none());
        assert!(u.newest_ts.is_none());
        // v32.1.0 (#606) — a table with no admission instant reads `None`, not
        // a synthesized zero. "Never observed" and "observed nothing" are
        // different facts and a liveness band must be able to tell them apart.
        assert!(u.newest_admitted_at.is_none());
    }

    /// **CIRISPersist#606 — liveness must track ARRIVAL, not the producer's
    /// clock.**
    ///
    /// The trace plane's only liveness signal was `MAX(trace_events.ts)`, and
    /// `ts` is the producer's asserted component timestamp carried inside the
    /// signed `CompleteTrace`. So the signal saying *arrival stopped* was
    /// derived from a number supplied by the party that stopped arriving.
    ///
    /// This is the backfill leg, which is the sharpest of the issue's three
    /// failure modes because it is indistinguishable from silence on the old
    /// reading: a batch of **year-old** traces arriving RIGHT NOW moves
    /// `count(*)` and leaves `MAX(ts)` a year in the past. On the old signal a
    /// node being actively fed reads dark. The two fields must now disagree,
    /// and each must be right about its own question.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    async fn backfill_moves_admission_but_not_the_producer_timestamp_606() {
        use crate::engine::Engine;
        use crate::signing::LocalSigner;
        use crate::store::Backend as _;
        use ed25519_dalek::SigningKey;
        use std::sync::Arc;

        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x07; 32]),
            "test-606".into(),
            None,
            None,
        ));
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        // by the engine's backend, whichever it is
        let insert = |row: crate::store::TraceEventRow| {
            let backend = engine.backend().clone();
            async move {
                let rows = std::slice::from_ref(&row);
                match &backend {
                    crate::BackendDispatch::Sqlite(b) => b.insert_trace_events_batch(rows).await,
                    #[cfg(feature = "ceg")]
                    crate::BackendDispatch::Ceg(b) => b.insert_trace_events_batch(rows).await,
                    #[cfg(feature = "postgres")]
                    crate::BackendDispatch::Postgres(b) => b.insert_trace_events_batch(rows).await,
                }
            }
        };

        let before = chrono::Utc::now();

        // A YEAR-OLD trace, admitted now. This is the everyday case — a peer
        // catching up, or a replay — not an exotic one.
        let old_ts = chrono::DateTime::parse_from_rfc3339("2025-08-15T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let row = crate::store::TraceEventRow {
            trace_id: "tr-606".to_owned(),
            thought_id: "th-606".to_owned(),
            task_id: None,
            step_point: None,
            event_type: crate::schema::ReasoningEventType::ActionResult,
            attempt_index: 0,
            ts: old_ts,
            agent_name: None,
            agent_id_hash: "agent-606".to_owned(),
            cognitive_state: None,
            trace_level: crate::schema::TraceLevel::Generic,
            payload: serde_json::Map::new(),
            cost_llm_calls: None,
            cost_tokens: None,
            cost_usd: None,
            signature: "c2ln".to_owned(),
            signing_key_id: "k1".to_owned(),
            signature_verified: true,
            verification_source: crate::store::VerificationSource::Persist,
            schema_version: "2.7.0".to_owned(),
            pii_scrubbed: false,
            agent_role: None,
            agent_template: None,
            deployment_domain: None,
            deployment_type: None,
            deployment_region: None,
            deployment_trust_mode: None,
            original_content_hash: None,
            scrub_key_id: None,
            scrub_timestamp: None,
            // A caller-supplied instant, deliberately absurd: the backend must
            // overwrite it. If this value survives, a producer can assert when
            // this node received its bytes.
            admitted_at: Some(
                chrono::DateTime::parse_from_rfc3339("1999-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            ),
            scrub_ner_ran: None,
            scrub_applied_trace_level: None,
            scrub_model_digest: None,
            cohort_scope: "federation".to_owned(),
            cohort_target_id: None,
            signature_ml_dsa_65: None,
            pubkey_ml_dsa_65: None,
            pqc_key_id: None,
        };
        let rep = insert(row.clone()).await.expect("insert");
        assert_eq!(rep.inserted, 1);

        let s = engine.storage_summary().await.expect("summary");

        // The producer's claim is preserved exactly — `newest_ts` is still the
        // right answer for retention and ordering, and this change must not
        // have quietly redefined it.
        assert_eq!(
            s.trace_events.newest_ts,
            Some(old_ts),
            "newest_ts must remain the PRODUCER's assertion"
        );

        // The node's own observation is NOW, which is what a liveness band
        // asks. On the old signal this plane would have read a year stale
        // while actively receiving.
        let admitted = s
            .trace_events
            .newest_admitted_at
            .expect("newest_admitted_at populated after an insert");
        assert!(
            admitted >= before,
            "admission instant must be THIS node's clock at intake, got {admitted}"
        );

        // And the caller's value was overwritten. A producer — or anything
        // upstream that shaped these bytes — must not be able to assert when
        // this node received them, or the column re-imports the very
        // dependency it exists to remove.
        assert!(
            chrono::Datelike::year(&admitted) > 1999,
            "the backend must OVERWRITE a caller-supplied admitted_at, got {admitted}"
        );

        // A RE-DELIVERY IS NOT AN ARRIVAL. Re-inserting the same row conflicts,
        // and the stored instant must not move: letting a replay refresh it
        // would make a stuck producer look live, which is this issue's second
        // failure mode wearing a different hat.
        let rep2 = insert(row).await.expect("re-insert");
        assert_eq!(rep2.inserted, 0, "the re-delivery must conflict");
        assert_eq!(rep2.conflicted, 1);
        let s2 = engine.storage_summary().await.expect("summary 2");
        assert_eq!(
            s2.trace_events.newest_admitted_at, s.trace_events.newest_admitted_at,
            "a re-delivery must NOT advance the admission instant"
        );
    }

    /// v62.0.3 — an audit entry is ONE composite under its actor's live
    /// edition-2 key (v62.0.0 F0-cp8). An engine over `dsn` whose signer has
    /// both halves, with its own `key:record` held, so `seal_entry` signs
    /// entries `record_entry` admits.
    #[cfg(all(feature = "cirisaudit", any(feature = "sqlite", feature = "postgres")))]
    async fn audit_actor(
        dsn: &str,
    ) -> (
        crate::engine::Engine,
        std::sync::Arc<crate::signing::LocalSigner>,
    ) {
        use crate::federation::edition2::emit::key_record_draft;
        use crate::federation::edition2::produce::composite_public_key;
        use std::sync::Arc;
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        let mldsa = ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&seed, "retention-audit")
            .unwrap();
        let signer = Arc::new(crate::signing::LocalSigner::from_parts(
            ed25519_dalek::SigningKey::from_bytes(&seed),
            format!("retention-audit-{}", hex::encode(&seed[..4])),
            Some(Arc::new(mldsa)),
            Some("retention-audit".into()),
        ));
        let engine = crate::engine::Engine::with_signer_pre_genesis(signer.clone(), dsn)
            .await
            .expect("engine");
        let key = composite_public_key(&signer).await.expect("key");
        let rec = key_record_draft(&key, &["user"], 0, None, None).expect("record draft");
        let st = engine.sign_draft(&rec).await.expect("sign record");
        engine
            .put_edition2_statement(&st, None)
            .await
            .expect("record kept");
        (engine, signer)
    }

    #[test]
    fn retention_error_kind_tokens_stable() {
        assert_eq!(
            RetentionError::InvalidArgument("x".into()).kind(),
            "retention_invalid_argument"
        );
        assert_eq!(
            RetentionError::MultiTenant("x".into()).kind(),
            "retention_multi_tenant"
        );
        assert_eq!(
            RetentionError::Backend("x".into()).kind(),
            "retention_backend"
        );
    }

    // ── Chain-preservation tests (CIRISPersist#107 acceptance) ──
    //
    // Seed 10 audit entries (sequence 1..10); archive a middle range
    // (seq 3..6 inclusive); assert:
    //
    // 1. ArchiveHandle.chain_anchor == entry_hash(seq6).
    // 2. The archive blob contains seq3..6 in canonical form.
    // 3. Live audit_log retains seq1, 2, 7, 8, 9, 10.
    // 4. Live seq7.prev_hash == entry_hash(seq6) — chain unbroken;
    //    verifiers walk seq7 → seq6 via the archive blob.

    #[cfg(all(feature = "cirisaudit", feature = "sqlite"))]
    #[tokio::test]
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    async fn archive_audit_range_preserves_chain_sqlite() {
        use crate::audit::verify::truncate_to_micros;
        use crate::audit::{AuditEntry, AuditService, GENESIS_PREV_HASH};
        use crate::store::sqlite::SqliteBackend;
        use std::sync::Arc;
        use uuid::Uuid;

        let (engine, actor_signer) = audit_actor("sqlite::memory:").await;
        let backend_arc: Arc<SqliteBackend> = engine.sqlite_backend().expect("sqlite").clone();
        let audit = crate::audit::sqlite::SqliteAuditBackend::new(backend_arc.conn_handle());

        // Build + seal 10 chained entries under one tenant. recorded_at
        // is set deterministically so the archive range can target the
        // middle slice.
        let actor = String::new();
        let tenant = format!("retention-{}", Uuid::new_v4().simple());
        let base_ts = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);

        let mut entries: Vec<AuditEntry> = Vec::new();
        let mut prev_hash = GENESIS_PREV_HASH.to_vec();
        for seq in 1..=10i64 {
            let ts = base_ts + chrono::Duration::seconds(seq * 10);
            let entry = AuditEntry {
                entry_id: Uuid::new_v4().to_string(),
                sequence_number: seq,
                tenant_id: tenant.clone(),
                actor_id: actor.clone(),
                action_type: "handler_action_task_complete".into(),
                subject_kind: "task".into(),
                subject_id: format!("subj-{seq}"),
                payload: serde_json::json!({"seq": seq}),
                prev_hash: prev_hash.clone(),
                entry_hash: vec![],
                recorded_at: truncate_to_micros(ts),
                signature: String::new(),
            };
            let entry = crate::audit::verify::seal_entry(&actor_signer, entry)
                .await
                .expect("seal");
            audit.record_entry(entry.clone()).await.unwrap();
            prev_hash = entry.entry_hash.clone();
            entries.push(entry);
        }

        // Archive seq3..6: from = seq3.ts, to = seq7.ts (half-open).
        let from_ts = entries[2].recorded_at;
        let to_ts = entries[6].recorded_at;
        let handle = engine
            .archive_audit_range(from_ts, to_ts)
            .await
            .expect("archive_audit_range succeeds");
        assert_eq!(handle.rows_archived, 4, "seq3..6 = 4 rows");
        assert_eq!(
            handle.chain_anchor.as_slice(),
            entries[5].entry_hash.as_slice(),
            "chain_anchor == entry_hash(seq6) (last archived row)"
        );
        assert_eq!(handle.from_ts, from_ts);
        assert_eq!(handle.to_ts, to_ts);
        assert_ne!(handle.archive_id, Uuid::nil(), "non-empty archive id");

        // Archive blob round-trips: contains seq3..6.
        let bytes = engine
            .lookup_audit_archive(handle.archive_id)
            .await
            .expect("lookup")
            .expect("archive present");
        let archived: Vec<AuditEntry> = super::decode_archive_bytes(&bytes).unwrap();
        assert_eq!(archived.len(), 4);
        for (i, e) in archived.iter().enumerate() {
            assert_eq!(e.sequence_number, (i + 3) as i64);
            assert_eq!(e.entry_hash, entries[i + 2].entry_hash);
        }

        // Live audit_log retains seq 1, 2, 7, 8, 9, 10.
        let live_seqs: Vec<i64> = {
            let conn = backend_arc.conn_handle();
            let tenant_q = tenant.clone();
            (move || -> Vec<i64> {
                let guard = conn.lock();
                let mut stmt = guard
                    .prepare(
                        "SELECT sequence_number FROM cirislens_audit_log \
                         WHERE tenant_id = ?1 ORDER BY sequence_number",
                    )
                    .unwrap();
                let it = stmt
                    .query_map(rusqlite::params![tenant_q], |row| row.get::<_, i64>(0))
                    .unwrap();
                it.map(|r| r.unwrap()).collect()
            })()
        };
        assert_eq!(live_seqs, vec![1, 2, 7, 8, 9, 10]);

        // CRITICAL: seq7's prev_hash still equals entry_hash(seq6) —
        // chain unbroken. The verifier walks seq7 → seq6 via the
        // archive blob.
        let seq7_prev: Vec<u8> = {
            let conn = backend_arc.conn_handle();
            let tenant_q = tenant.clone();
            (move || -> Vec<u8> {
                let guard = conn.lock();
                guard
                    .query_row(
                        "SELECT prev_hash FROM cirislens_audit_log \
                         WHERE tenant_id = ?1 AND sequence_number = 7",
                        rusqlite::params![tenant_q],
                        |row| row.get::<_, Vec<u8>>(0),
                    )
                    .unwrap()
            })()
        };
        assert_eq!(
            seq7_prev, entries[5].entry_hash,
            "seq7.prev_hash == entry_hash(seq6); chain unbroken across archive"
        );
        assert_eq!(
            seq7_prev,
            handle.chain_anchor.to_vec(),
            "seq7.prev_hash == chain_anchor"
        );

        // Edge case: empty range returns a no-op handle.
        let empty = engine
            .archive_audit_range(
                base_ts - chrono::Duration::days(1),
                base_ts - chrono::Duration::hours(1),
            )
            .await
            .expect("empty range archive succeeds");
        assert_eq!(empty.rows_archived, 0);
        assert_eq!(empty.archive_id, Uuid::nil());
        assert_eq!(empty.chain_anchor, [0u8; 32]);
    }

    #[cfg(all(feature = "cirisaudit", feature = "postgres"))]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn archive_audit_range_preserves_chain_postgres() {
        use crate::audit::verify::truncate_to_micros;
        use crate::audit::{AuditEntry, AuditService, GENESIS_PREV_HASH};
        use uuid::Uuid;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };

        let (engine, actor_signer) = audit_actor(&dsn).await;
        let audit = engine.audit_service();

        // Each test run uses a unique tenant so concurrent runs / re-
        // runs don't tread on each other's rows.
        let actor = String::new();
        let tenant = format!("retention-pg-{}", Uuid::new_v4().simple());
        let base_ts = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc)
            + chrono::Duration::minutes(rand_minutes());

        let mut entries: Vec<AuditEntry> = Vec::new();
        let mut prev_hash = GENESIS_PREV_HASH.to_vec();
        for seq in 1..=10i64 {
            let ts = base_ts + chrono::Duration::seconds(seq * 10);
            let entry = AuditEntry {
                entry_id: Uuid::new_v4().to_string(),
                sequence_number: seq,
                tenant_id: tenant.clone(),
                actor_id: actor.clone(),
                action_type: "handler_action_task_complete".into(),
                subject_kind: "task".into(),
                subject_id: format!("subj-{seq}"),
                payload: serde_json::json!({"seq": seq}),
                prev_hash: prev_hash.clone(),
                entry_hash: vec![],
                recorded_at: truncate_to_micros(ts),
                signature: String::new(),
            };
            let entry = crate::audit::verify::seal_entry(&actor_signer, entry)
                .await
                .expect("seal");
            match &audit {
                crate::engine::AuditDispatch::Postgres(b) => {
                    b.record_entry(entry.clone()).await.unwrap();
                }
                #[cfg(feature = "sqlite")]
                crate::engine::AuditDispatch::Sqlite(_) => {
                    panic!("expected postgres dispatch");
                }
                #[cfg(feature = "ceg")]
                crate::engine::AuditDispatch::Ceg(_) => panic!("expected postgres dispatch"),
            }
            prev_hash = entry.entry_hash.clone();
            entries.push(entry);
        }

        let from_ts = entries[2].recorded_at;
        let to_ts = entries[6].recorded_at;
        let handle = engine
            .archive_audit_range(from_ts, to_ts)
            .await
            .expect("archive_audit_range succeeds");
        assert_eq!(handle.rows_archived, 4);
        assert_eq!(
            handle.chain_anchor.as_slice(),
            entries[5].entry_hash.as_slice()
        );

        let bytes = engine
            .lookup_audit_archive(handle.archive_id)
            .await
            .expect("lookup")
            .expect("archive present");
        let archived: Vec<AuditEntry> = super::decode_archive_bytes(&bytes).unwrap();
        assert_eq!(archived.len(), 4);
        for (i, e) in archived.iter().enumerate() {
            assert_eq!(e.sequence_number, (i + 3) as i64);
        }

        // Verify live rows + chain unbroken via PG client.
        let pg = engine.postgres_backend().expect("pg backend");
        let client = pg.checkout().await.unwrap();
        let live_seqs_rows = client
            .query(
                "SELECT sequence_number FROM cirislens.audit_log \
                 WHERE tenant_id = $1 ORDER BY sequence_number",
                &[&tenant],
            )
            .await
            .unwrap();
        let live_seqs: Vec<i64> = live_seqs_rows
            .iter()
            .map(|r| r.try_get::<_, i64>("sequence_number").unwrap())
            .collect();
        assert_eq!(live_seqs, vec![1, 2, 7, 8, 9, 10]);

        let seq7_prev: Vec<u8> = client
            .query_one(
                "SELECT prev_hash FROM cirislens.audit_log \
                 WHERE tenant_id = $1 AND sequence_number = 7",
                &[&tenant],
            )
            .await
            .unwrap()
            .try_get("prev_hash")
            .unwrap();
        assert_eq!(seq7_prev, entries[5].entry_hash);
        assert_eq!(seq7_prev, handle.chain_anchor.to_vec());
    }

    // Cheap pseudo-random offset so concurrent test runs don't share
    // a base_ts (avoids `recorded_at` collisions on PG `TIMESTAMPTZ`).
    // We don't want a fresh dep on `rand`; pull from
    // `SystemTime::now()`'s nanos.
    #[cfg(all(feature = "cirisaudit", feature = "postgres"))]
    fn rand_minutes() -> i64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        (nanos % 1_000_000) as i64
    }

    // ── delete_traces_older_than + storage_summary smoke tests ──

    #[cfg(feature = "sqlite")]
    /// v38.4.0 (CIRISPersist#767) — **the store is nameable, and its bytes
    /// are real.**
    ///
    /// The incident this closes: a node filled up while `StorageSummary`
    /// reported a healthy, near-empty set of tables, because the five
    /// tables holding the weight were not in its hand-maintained list and
    /// every per-table `bytes` was hardcoded `0` on a belief about SQLite
    /// that had never been probed.
    ///
    /// Asserted structurally rather than by naming the five: the catalogue
    /// must cover every table the schema has, so this cannot pass while a
    /// SIXTH unnamed table is invisible — which is the failure mode that
    /// produced the incident in the first place.
    #[tokio::test]
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "it asks SQLite itself, its tables or its plans (#1389)"
    )]
    async fn storage_summary_names_every_table_with_real_bytes_767() {
        use crate::engine::Engine;
        use crate::signing::LocalSigner;
        use ed25519_dalek::SigningKey;
        use std::sync::Arc;

        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x07; 32]),
            "test-summary-767".into(),
            None,
            None,
        ));
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        let sq = engine.sqlite_backend().expect("sqlite backend");
        let summary = crate::retention::sqlite::storage_summary_sqlite_with(sq, true)
            .await
            .expect("summary");

        // The CHEAP default must not walk pages — and must say so rather
        // than looking like an empty store (#775).
        let cheap = crate::retention::sqlite::storage_summary_sqlite(sq)
            .await
            .expect("cheap summary");
        assert!(
            !cheap.bytes_measurable,
            "#775: the routine summary does not collect per-table bytes, and reports that"
        );
        assert!(
            cheap.tables.values().all(|u| u.bytes == 0),
            "#775: no per-table bytes on the cheap path"
        );
        assert!(
            cheap.total_disk_bytes > 0,
            "#775: whole-DB bytes are still cheap and still reported"
        );
        assert_eq!(
            cheap.tables.len(),
            summary.tables.len(),
            "#775: the cheap path still NAMES every table — #767's blind spot stays closed"
        );

        // v38.7.0 (#775) — this now calls the DETAILED variant, because the
        // routine `storage_summary_sqlite` no longer walks pages: asking
        // "how many rows" must not cost O(database size). The #767 property
        // is unchanged and still asserted here — bytes ARE measurable when
        // asked for — it just is not the default any more.
        assert!(
            summary.bytes_measurable,
            "#767: per-table bytes must be measurable when REQUESTED — dbstat was probed \
             and answered"
        );

        // Every table the schema holds appears, keyed by bare name.
        let catalogue: std::collections::BTreeSet<String> = {
            let conn = sq.conn_handle();
            let guard = conn.lock();
            let mut stmt = guard
                .prepare(
                    "SELECT name FROM sqlite_master WHERE type='table' \
                     AND name NOT LIKE 'sqlite_%'",
                )
                .unwrap();
            let rows: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            rows.into_iter().collect()
        };
        let named: std::collections::BTreeSet<String> = summary.tables.keys().cloned().collect();
        assert_eq!(
            catalogue, named,
            "#767: every table in the schema must be nameable in the summary — the five \
             that held the weight were invisible, and a hand-maintained list is what made \
             them so"
        );

        // The five the incident exposed are covered by the rule above; named
        // here so a reader sees the concrete claim.
        for t in [
            "federation_attestations",
            "signed_wire_index",
            "attestation_subjects",
            "transport_destinations",
            "announced_peers",
        ] {
            assert!(summary.tables.contains_key(t), "#767: {t} must be visible");
        }

        // Real bytes: the store is non-empty (migrations ran), so at least
        // one table must carry weight. `bytes: 0` across the board was the
        // old, useless reading.
        assert!(
            summary.tables.values().any(|u| u.bytes > 0),
            "#767: at least one table must report REAL bytes — all-zero is the reading \
             that could not localise 389 MB"
        );
        assert!(
            summary.total_disk_bytes > 0,
            "#767: whole-DB bytes still reported"
        );
    }

    /// v61 (CIRISPersist#1156) — **a table persist does not own never
    /// fails the summary.** An embedded node's database is the host's: an old
    /// agent home carries its own `audit_log (id, ts)`, which `ts_column_for`
    /// mapped to `recorded_at`, and the one failing `MIN(recorded_at)` failed
    /// the whole aggregate every minute. The foreign table is counted with no
    /// instant, a table whose name needs quoting is counted too, and persist's
    /// own `cirislens_audit_log` keeps its bounds.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "it asks SQLite itself, its tables or its plans (#1389)"
    )]
    async fn storage_summary_counts_a_foreign_table_with_no_instant_1156_sqlite() {
        use crate::engine::Engine;
        use crate::signing::LocalSigner;
        use ed25519_dalek::SigningKey;
        use std::sync::Arc;

        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x56; 32]),
            "test-summary-1156".into(),
            None,
            None,
        ));
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        let sq = engine.sqlite_backend().expect("sqlite backend");
        {
            let conn = sq.conn_handle();
            let guard = conn.lock();
            guard
                .execute_batch(
                    "CREATE TABLE audit_log (id INTEGER PRIMARY KEY, ts TEXT); \
                     INSERT INTO audit_log (ts) VALUES ('yesterday'), ('today'); \
                     CREATE TABLE \"host \"\"odd\"\" name\" (x INTEGER); \
                     INSERT INTO \"host \"\"odd\"\" name\" (x) VALUES (1);",
                )
                .expect("host tables");
        }
        let summary = crate::retention::sqlite::storage_summary_sqlite(sq)
            .await
            .expect("#1156: a foreign table must not fail the summary");
        let foreign = summary
            .tables
            .get("audit_log")
            .expect("the host table is counted");
        assert_eq!(foreign.rows, 2, "#1156: the host table's rows are counted");
        assert_eq!(
            (foreign.oldest_ts, foreign.newest_ts),
            (None, None),
            "#1156: a table persist does not own carries no instant"
        );
        let odd = summary
            .tables
            .get("host \"odd\" name")
            .expect("#1156: a table whose name needs quoting is counted");
        assert_eq!(odd.rows, 1);
        #[cfg(feature = "cirisaudit")]
        assert!(
            summary.tables.contains_key("cirislens_audit_log"),
            "persist's own audit table is still walked"
        );
        assert_eq!(super::ts_column_for_sqlite("audit_log"), None);
        assert_eq!(
            super::ts_column_for_sqlite("cirislens_audit_log"),
            Some("recorded_at"),
            "persist's own spelling keeps its column"
        );
    }

    /// v61 (CIRISPersist#1156) — the PG walk: a host table in a schema
    /// persist does not own is keyed by its qualified name, carries no
    /// instant, and does not displace persist's own table of the same bare
    /// name.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn storage_summary_counts_a_foreign_schema_table_1156_postgres() {
        use crate::engine::Engine;
        use crate::signing::LocalSigner;
        use ed25519_dalek::SigningKey;
        use std::sync::Arc;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x57; 32]),
            "test-summary-1156-pg".into(),
            None,
            None,
        ));
        let engine = Engine::with_signer(signer, &dsn)
            .await
            .expect("construct PG engine");
        let pg = engine.postgres_backend().expect("pg backend");
        let schema = format!("host_1156_{}", uuid::Uuid::new_v4().simple());
        {
            let client = pg.checkout().await.unwrap();
            client
                .batch_execute(&format!(
                    "CREATE SCHEMA {schema}; \
                     CREATE TABLE {schema}.audit_log (id INTEGER, ts TEXT); \
                     INSERT INTO {schema}.audit_log VALUES (1, 'yesterday'), (2, 'today'); \
                     CREATE TABLE {schema}.federation_attestations (asserted_at TEXT); \
                     INSERT INTO {schema}.federation_attestations VALUES ('not an instant');"
                ))
                .await
                .expect("host schema");
        }
        let summary = crate::retention::postgres::storage_summary_pg(pg).await;
        {
            let client = pg.checkout().await.unwrap();
            client
                .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
                .await
                .expect("drop host schema");
        }
        let summary = summary.expect("#1156: a foreign table must not fail the summary");
        let foreign = summary
            .tables
            .get(&format!("{schema}.audit_log"))
            .expect("#1156: the host table is keyed by its qualified name");
        assert_eq!(foreign.rows, 2);
        assert_eq!((foreign.oldest_ts, foreign.newest_ts), (None, None));
        let shadow = summary
            .tables
            .get(&format!("{schema}.federation_attestations"))
            .expect("#1156: a host table sharing a persist name is its own entry");
        assert_eq!(shadow.rows, 1);
        assert_eq!(shadow.oldest_ts, None, "#1156: a text column is no instant");
        assert!(
            summary.tables.contains_key("federation_attestations"),
            "#1156: persist's own table keeps its bare key"
        );
    }

    /// v61 (CIRISPersist#1156) — [`postgres::PERSIST_SCHEMAS`] is every
    /// schema persist's PG migrations create, read from disk, so a new schema
    /// cannot be counted as a host's.
    #[cfg(feature = "postgres")]
    #[test]
    fn persist_schemas_are_every_schema_the_migrations_create_1156() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/postgres/lens");
        let mut created = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(dir).expect("migrations dir") {
            let path = entry.expect("entry").path();
            let sql = std::fs::read_to_string(&path).expect("read migration");
            for line in sql.lines() {
                let code = line.split("--").next().unwrap_or("");
                if let Some(rest) = code.trim().strip_prefix("CREATE SCHEMA IF NOT EXISTS ") {
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    created.insert(name);
                }
            }
        }
        let declared: std::collections::BTreeSet<String> = super::postgres::PERSIST_SCHEMAS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(declared, created);
    }

    /// v38.7.0 (CIRISPersist#776/#770) — **an ASSERTION is not a stale
    /// observation, and the prune must not age it as one.**
    ///
    /// The v38.4.0 form aged rows on `COALESCE(last_seen_at, asserted_at)`.
    /// Downstream measured the consequence on production data: all 11,034
    /// rows had `last_seen_at IS NULL`, and a 30-day pass would have deleted
    /// 5,408 authoritative routes — quorum-authorized canonical addresses
    /// that only another quorum can recreate. Both consumers withdrew the
    /// prune rather than call it.
    ///
    /// This pins the distinction directly: a row that was never observed
    /// survives any cutoff, and a row that WAS observed and went stale is
    /// removed. Without it the function's name is a lie about what it ages.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn transport_prune_spares_assertions_and_takes_stale_observations_776() {
        use crate::engine::Engine;
        use crate::signing::LocalSigner;
        use ed25519_dalek::SigningKey;
        use std::sync::Arc;

        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x11; 32]),
            "test-776".into(),
            None,
            None,
        ));
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        // The CEG store has no table to write to: the same two routes, by the doors.
        #[cfg(feature = "ceg-under-test")]
        if let crate::BackendDispatch::Ceg(store) = engine.backend() {
            let d = engine.federation_directory();
            let day = |s: &str| s.parse::<chrono::DateTime<chrono::Utc>>().unwrap();
            let old = day("2026-01-01T00:00:00Z");
            // No door lists the routes any more, so what is kept of them is looked at below every door. The first of the
            // two is the one that stays.
            let kept = || async {
                let of = store.for_tests().fact_keys("ROUTES").await.unwrap();
                of.into_iter().filter(|k| k.len() > 1).collect::<Vec<_>>()
            };
            let mut expected = vec![];
            for (key, to, seen) in [
                ("assert-key", "dest-assert", None),
                ("seen-key", "dest-seen", Some(old)),
            ] {
                let route = crate::federation::TransportDestination {
                    occurrence_key_id: key.into(),
                    transport_kind: "reticulum".into(),
                    destination: to.into(),
                    asserted_at: old,
                    last_seen_at: seen,
                    transport_ed25519_pubkey_base64: None,
                    transport_x25519_pubkey_base64: None,
                    binding_provenance: Default::default(),
                    epoch: 0,
                    retired_at: None,
                };
                d.put_transport_destination(&route).await.unwrap();
                if seen.is_none() {
                    expected = kept().await;
                }
            }
            assert_eq!(kept().await.len(), expected.len() + 1);
            let cutoff = day("2026-06-01T00:00:00Z");
            let n = engine
                .prune_transport_destinations_not_seen_since(cutoff, 100)
                .await;
            assert_eq!(n.expect("prune"), 1, "#776: the stale observation alone");
            assert_eq!(kept().await, expected, "#776");
            return;
        }
        let sq = engine.sqlite_backend().expect("sqlite backend");

        // v62.0.3 — whatever the store holds at open (v59's baked genesis
        // seeded the serve nodes' routes here; v62's bundle door writes no
        // route projection) must survive beside the test's own assertion.
        let at_open: Vec<String> = {
            let conn = sq.conn_handle();
            let guard = conn.lock();
            let mut stmt = guard
                .prepare("SELECT occurrence_key_id FROM transport_destinations")
                .unwrap();
            let rows: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            rows
        };
        let old = "2026-01-01T00:00:00+00:00";
        {
            let conn = sq.conn_handle();
            let guard = conn.lock();
            // An ASSERTION: never observed. `last_seen_at` is NULL and
            // `asserted_at` is ancient — exactly the shape of a
            // quorum-authorized canonical address.
            guard
                .execute(
                    "INSERT INTO transport_destinations \
                     (occurrence_key_id, transport_kind, destination, asserted_at, last_seen_at, \
                      admitted_at) \
                     VALUES ('assert-key', 'reticulum', 'dest-assert', ?1, NULL, ?1)",
                    rusqlite::params![old],
                )
                .expect("seed assertion");
            // A stale OBSERVATION: seen once, long ago.
            guard
                .execute(
                    "INSERT INTO transport_destinations \
                     (occurrence_key_id, transport_kind, destination, asserted_at, last_seen_at, \
                      admitted_at) \
                     VALUES ('seen-key', 'reticulum', 'dest-seen', ?1, ?1, ?1)",
                    rusqlite::params![old],
                )
                .expect("seed observation");
        }

        let cutoff = chrono::DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let n = engine
            .prune_transport_destinations_not_seen_since(cutoff, 100)
            .await
            .expect("prune");
        assert_eq!(
            n, 1,
            "#776: exactly the stale OBSERVATION is removed — not the assertion beside it"
        );

        let survivors: Vec<String> = {
            let conn = sq.conn_handle();
            let guard = conn.lock();
            let mut stmt = guard
                .prepare("SELECT occurrence_key_id FROM transport_destinations ORDER BY 1")
                .unwrap();
            let rows: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            rows
        };
        let mut expected: Vec<String> = at_open
            .into_iter()
            .chain(std::iter::once("assert-key".to_string()))
            .collect();
        expected.sort();
        expected.dedup();
        assert_eq!(
            survivors, expected,
            "#776: a route that was never a sighting has no staleness clock — it is current \
             until SUPERSEDED, and only another quorum can recreate it. Ageing it on an \
             observation's clock is how 5,408 authoritative routes would have been deleted."
        );
    }

    /// v38.4.0 (CIRISPersist#767 Ask 2) — the observation prunes are bounded
    /// and age-ordered, and they leave rows the cutoff does not cover.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn observation_prunes_are_bounded_and_age_ordered_767() {
        use crate::engine::Engine;
        use crate::signing::LocalSigner;
        use ed25519_dalek::SigningKey;
        use std::sync::Arc;

        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x09; 32]),
            "test-prune-767".into(),
            None,
            None,
        ));
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        // The CEG store has no table to write to: the same ten peers, by the door.
        #[cfg(feature = "ceg")]
        if let crate::BackendDispatch::Ceg(_) = engine.backend() {
            let d = engine.federation_directory();
            let day = |n: usize| {
                let day = format!("2026-01-{n:02}T00:00:00Z");
                day.parse::<chrono::DateTime<chrono::Utc>>().unwrap()
            };
            for i in 0..10 {
                let (id, seen) = (format!("peer-{i}"), day(i + 1));
                let noted = d.record_announced_peer(&id, "cHVia2V5", None, None, seen);
                noted.await.unwrap();
            }
            // the last one seen comes first
            let left = || async {
                let all = d.list_announced_peers().await.unwrap();
                all.into_iter().map(|p| p.key_id).collect::<Vec<_>>()
            };
            let from = |n: usize| {
                let ids = (n..10).rev().map(|i| format!("peer-{i}"));
                ids.collect::<Vec<_>>()
            };
            for (batch, gone, first_left) in [(3, 3, 3), (100, 2, 5), (0, 0, 5)] {
                let n = engine
                    .prune_announced_peers_not_seen_since(day(6), batch)
                    .await;
                assert_eq!(n.expect("prune"), gone, "#767: a batch of {batch}");
                assert_eq!(left().await, from(first_left), "#767: the oldest go first");
            }
            return;
        }
        let sq = engine.sqlite_backend().expect("sqlite backend");

        {
            let conn = sq.conn_handle();
            let guard = conn.lock();
            for i in 0..10 {
                guard
                    .execute(
                        "INSERT INTO announced_peers \
                         (key_id, pubkey_ed25519_base64, first_seen_at, last_seen_at) \
                         VALUES (?1, 'cHVia2V5', ?2, ?2)",
                        rusqlite::params![
                            format!("peer-{i}"),
                            chrono::DateTime::parse_from_rfc3339(&format!(
                                "2026-01-{:02}T00:00:00Z",
                                i + 1
                            ))
                            .unwrap()
                            .with_timezone(&chrono::Utc)
                            .to_rfc3339()
                        ],
                    )
                    .expect("seed announced_peers");
            }
        }

        let cutoff = chrono::DateTime::parse_from_rfc3339("2026-01-06T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);

        // Bounded: 3 of the 5 eligible rows.
        let n =
            crate::retention::sqlite::prune_announced_peers_not_seen_since_sqlite(sq, cutoff, 3)
                .await
                .expect("prune");
        assert_eq!(n, 3, "#767: the batch bound is honoured");

        // Age-ordered: the OLDEST went first.
        let survivors: Vec<String> = {
            let conn = sq.conn_handle();
            let guard = conn.lock();
            let mut stmt = guard
                .prepare("SELECT key_id FROM announced_peers ORDER BY key_id")
                .unwrap();
            let rows: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            rows
        };
        assert!(
            !survivors.iter().any(|k| k == "peer-0"),
            "#767: the oldest row is pruned first — a prune that skips the oldest rows is \
             the one shape that lets a table grow forever while reporting progress"
        );

        // The remainder drains; rows newer than the cutoff are untouched.
        let n2 =
            crate::retention::sqlite::prune_announced_peers_not_seen_since_sqlite(sq, cutoff, 100)
                .await
                .expect("prune rest");
        assert_eq!(n2, 2, "#767: exactly the remaining eligible rows");
        let left: i64 = {
            let conn = sq.conn_handle();
            let guard = conn.lock();
            guard
                .query_row("SELECT count(*) FROM announced_peers", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(
            left, 5,
            "#767: rows at or after the cutoff survive — a prune is not a truncate"
        );

        // Zero batch is a no-op, never a full sweep.
        assert_eq!(
            crate::retention::sqlite::prune_announced_peers_not_seen_since_sqlite(sq, cutoff, 0)
                .await
                .unwrap(),
            0
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    async fn delete_traces_older_than_caps_rows_sqlite() {
        use crate::engine::Engine;
        use crate::signing::LocalSigner;
        use ed25519_dalek::SigningKey;
        use std::sync::Arc;

        let signer = Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x03; 32]),
            "test-delete".into(),
            None,
            None,
        ));
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        let sq = engine.sqlite_backend().expect("sqlite backend");

        // Seed 20 trace_events rows by hand (the schema requires only
        // trace_id / thought_id / event_type / trace_level / payload
        // / ts as NOT NULL).
        let conn = sq.conn_handle();
        (move || {
            let guard = conn.lock();
            for i in 0..20 {
                guard
                    .execute(
                        "INSERT INTO trace_events (\
                            trace_id, thought_id, event_type, attempt_index, \
                            ts, trace_level, payload\
                         ) VALUES (?1, ?2, 'observation', 0, ?3, 'generic', '{}')",
                        rusqlite::params![
                            format!("tr-{i}"),
                            format!("th-{i}"),
                            format!("2026-01-01T00:00:{:02}.000000Z", i),
                        ],
                    )
                    .unwrap();
            }
        })();

        // Delete with threshold > newest_ts and max_rows=5 → exactly 5.
        let threshold = chrono::DateTime::parse_from_rfc3339("2026-12-31T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let n = engine
            .delete_traces_older_than(threshold, 5)
            .await
            .expect("delete succeeds");
        assert_eq!(n, 5, "max_rows cap respected");

        // Storage summary after partial delete: 15 rows.
        let summary = engine
            .storage_summary()
            .await
            .expect("storage_summary succeeds");
        assert_eq!(summary.trace_events.rows, 15);
        // v38.7.0 (#775) — bytes come from the DETAILED variant now; the
        // routine summary deliberately skips the page walk, so this asserts
        // the #767 property where it still lives rather than where it used
        // to.
        let detailed = engine
            .storage_summary_with_table_bytes()
            .await
            .expect("detailed summary succeeds");
        // v38.4.0 (#767) — per-table bytes are REAL on SQLite.
        //
        // This assertion previously PINNED the defect: `bytes == 0`, on the
        // belief that dbstat is not compiled in. It is, and the pin is why
        // six releases of "why can I not see where the bytes are" never
        // surfaced as a test failure — the suite agreed with the bug.
        assert!(
            detailed.trace_events.bytes > 0,
            "#767: a populated table must report real bytes, not the hardcoded 0 this \
             assertion used to pin"
        );
        // total_disk_bytes is >0 (in-memory DB still has pages).
        assert!(summary.total_disk_bytes > 0);

        // Idempotent: another delete with max_rows=100 wipes the
        // remaining 15.
        let n2 = engine
            .delete_traces_older_than(threshold, 100)
            .await
            .expect("second delete");
        assert_eq!(n2, 15);

        let summary2 = engine.storage_summary().await.expect("storage_summary 2");
        assert_eq!(summary2.trace_events.rows, 0);
        assert!(summary2.trace_events.oldest_ts.is_none());
        assert!(summary2.trace_events.newest_ts.is_none());
    }

    #[cfg(all(feature = "cirisaudit", feature = "sqlite"))]
    #[tokio::test]
    #[cfg_attr(
        feature = "ceg-under-test",
        ignore = "the CEG store refuses it: a table of traces that goes with SQLite (#1389)"
    )]
    async fn archive_audit_range_rejects_multi_tenant_sqlite() {
        use crate::audit::verify::truncate_to_micros;
        use crate::audit::{AuditEntry, AuditService, GENESIS_PREV_HASH};
        use uuid::Uuid;

        let (engine, actor_signer) = audit_actor("sqlite::memory:").await;
        let audit = engine.audit_service();

        let actor = String::new();
        let base_ts = chrono::DateTime::parse_from_rfc3339("2026-02-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        for tenant in &["tnt-a", "tnt-b"] {
            let entry = AuditEntry {
                entry_id: Uuid::new_v4().to_string(),
                sequence_number: 1,
                tenant_id: (*tenant).to_owned(),
                actor_id: actor.clone(),
                action_type: "handler_action_task_complete".into(),
                subject_kind: "task".into(),
                subject_id: "subj-1".into(),
                payload: serde_json::json!({"t": *tenant}),
                prev_hash: GENESIS_PREV_HASH.to_vec(),
                entry_hash: vec![],
                recorded_at: truncate_to_micros(base_ts),
                signature: String::new(),
            };
            let entry = crate::audit::verify::seal_entry(&actor_signer, entry)
                .await
                .expect("seal");
            match &audit {
                crate::engine::AuditDispatch::Sqlite(b) => b.record_entry(entry).await,
                #[cfg(feature = "ceg")]
                crate::engine::AuditDispatch::Ceg(b) => b.record_entry(entry).await,
                #[cfg(feature = "postgres")]
                crate::engine::AuditDispatch::Postgres(b) => b.record_entry(entry).await,
            }
            .unwrap();
        }

        // Both tenants' genesis rows have the same recorded_at —
        // archiving the whole window pulls in both → MultiTenant.
        let from_ts = base_ts - chrono::Duration::hours(1);
        let to_ts = base_ts + chrono::Duration::hours(1);
        let err = engine
            .archive_audit_range(from_ts, to_ts)
            .await
            .expect_err("multi-tenant range must error");
        assert!(matches!(err, RetentionError::MultiTenant(_)), "got {err:?}");
    }
}
