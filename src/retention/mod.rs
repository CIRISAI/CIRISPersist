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
