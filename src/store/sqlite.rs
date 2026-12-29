//! SQLite backend (Phase 1 parity, v0.1.21+).
//!
//! # Mission alignment (MISSION.md §2 — `store/`)
//!
//! Same Backend trait surface as the in-memory and Postgres backends.
//! The SQLite-specific bits — synchronous `rusqlite::Connection`s behind
//! the `read`/`write` dispatcher below, ISO-8601 TEXT timestamps,
//! TEXT-as-JSON payload column, single-file or `:memory:` storage —
//! live behind the trait, not through it.
//!
//! # Why SQLite (FSD §7 #7)
//!
//! Sovereign-mode lens deployments don't need Postgres + TimescaleDB.
//! A single agent + lens running on a Pi-class node can land traces
//! directly into SQLite with the same `Backend` trait the multi-tenant
//! lens uses against Postgres. The SQL writer adapts row → SQL the
//! same way; the only difference is the substrate.
//!
//! # Implementation notes
//!
//! - **Connection model** (CIRISPersist#829,
//!   `FSD/SQLITE_CONNECTION_MODEL.md`): **one writer connection plus a
//!   pool of N read-only connections under WAL.** The writer is the
//!   `Arc<Mutex<Connection>>` this file has always had — migrations, the
//!   PRAGMA block, and every transaction that writes run there. Reads run
//!   on a reader from [`crate::store::sqlite_conn_model::ReadPool`]; WAL
//!   serves concurrent readers alongside the one writer, so a long scan no
//!   longer holds every other caller. `open_in_memory` has zero readers
//!   (a private `:memory:` database is invisible to a second connection)
//!   and reads fall back to the writer.
//!
//!   The premise this replaced — "one ingest writer per process,
//!   contention on the mutex is structurally negligible" — was true for a
//!   lens landing traces and false for every node that serves a read API
//!   off the same engine: CIRISServer#575 measured a 700× p50 stall on
//!   `GET /v1/identity` behind a filtered `list_attestations`, and
//!   CIRISEdge#547 a node that never recovered.
//! - **Async adapter**: every call goes through
//!   [`SqliteBackend::read`] / [`SqliteBackend::write`], which run the
//!   closure — *and its wait for a connection* — on tokio's blocking pool
//!   via `spawn_blocking` **when a runtime is current**, and inline
//!   otherwise. The inline arm is CIRISPersist#158's property, kept: a
//!   cohabiting consumer's statically-linked copy of persist may run on a
//!   worker whose tokio thread-local is unset, and `spawn_blocking` there
//!   panics where `Handle::try_current()` merely returns `Err`.
//!   The from-disk gate in `sqlite_conn_model` (I4) holds every fn in
//!   this file that touches a connection to its class — nothing here
//!   locks a connection directly.
//! - **Migrations**: `refinery` against the `migrations/sqlite/lens/`
//!   directory. Same migration file naming as postgres
//!   (`V001__trace_events.sql`, `V003__scrub_envelope.sql`) so refinery
//!   tracks them in a parallel `__refinery_schema_history` table.
//! - **Batch insert**: parameterized
//!   `INSERT INTO … VALUES (…), (…), … ON CONFLICT DO NOTHING`. SQLite
//!   3.24+ supports `ON CONFLICT` clauses; the bundled rusqlite ships a
//!   recent-enough libsqlite3.
//! - **Idempotency**: the sharded `trace_events_dedup_sharded` UNIQUE index
//!   in `V094__trace_events_dedup_shard.sql` (CIRISPersist#226) is the
//!   conflict target — same shape as the postgres index (THREAT_MODEL.md
//!   AV-9, includes `agent_id_hash`; #226 prefixes `shard_key`, a pure
//!   function of the key, to spread concurrent inserts across shards).
#![allow(clippy::redundant_closure_call)]
// v3.14.0 (CIRISPersist#158) — inline-sync rewrite of all
// tokio::task::spawn_blocking sites uses (closure)() to invoke
// the closure inline. Clippy's redundant_closure_call lint flags
// this; we allow it because the mechanical transformation kept
// each closure's typed return signature load-bearing for error
// propagation and any other refactor would be a much larger diff.
// each closure's typed return signature load-bearing for error

use std::sync::Arc;

use parking_lot::Mutex;
use rusqlite::{params_from_iter, types::Value as SqlValue, Connection, OptionalExtension};

use super::backend::{Backend, InsertReport, KeepBlobWhere};
use super::types::{TraceEventRow, TraceLlmCallRow};
use super::Error;
use crate::schema::ReasoningEventType;
// CIRISPersist#1238 — every write transaction begins IMMEDIATE.
use crate::store::sqlite_conn_model::write_tx;

/// v62.0.0 (WASM_NODE FSD §6.2, P7) — the `SingleProcess` writer's pragma
/// block. Order is load-bearing: `locking_mode = EXCLUSIVE` is the first
/// statement on the connection. The rest is the native block's set.
pub(crate) const SQLITE_SINGLE_PROCESS_PRAGMAS: &str = "PRAGMA locking_mode = EXCLUSIVE;\n\
     PRAGMA journal_mode = WAL;\n\
     PRAGMA synchronous = NORMAL;\n\
     PRAGMA foreign_keys = ON;\n\
     PRAGMA busy_timeout = 30000;\n\
     PRAGMA wal_autocheckpoint = 1000;\n\
     PRAGMA journal_size_limit = 67108864;\n\
     PRAGMA secure_delete = ON;";

/// SQLite-backed [`Backend`] impl.
///
/// Construct via [`SqliteBackend::open`] for a file-backed database
/// or [`SqliteBackend::open_in_memory`] for tests. Run migrations once
/// after construction via [`Backend::run_migrations`].
pub struct SqliteBackend {
    /// **The writer.** `Arc<Mutex<…>>` so blocking closures can take
    /// ownership of a clone without moving `&self`. The only connection that
    /// writes, migrates, or sets a database-level PRAGMA
    /// (FSD/SQLITE_CONNECTION_MODEL.md §3.4). Reach it through
    /// [`Self::write`]; nothing in this file locks it directly.
    conn: Arc<Mutex<Connection>>,
    /// **The readers** (CIRISPersist#829). `N` read-only connections under
    /// WAL, or an empty pool for `open_in_memory` / `from_conn_handle`, in
    /// which case [`Self::read`] falls back to the writer. Reach it through
    /// [`Self::read`].
    readers: Arc<crate::store::sqlite_conn_model::ReadPool>,
    /// v2.3 (CIRISPersist#103) — inline-byte cap for the BlobStorage
    /// trait's `put_blob`. Defaults to
    /// [`crate::federation::DEFAULT_INLINE_BYTES_CAP`]; an Engine
    /// builder may override via [`SqliteBackend::with_inline_bytes_cap`].
    inline_bytes_cap: std::sync::atomic::AtomicUsize,
    /// v2.5.0 (CIRISPersist#102 Ask 4) — per-axis envelope-schema
    /// resolver. The default is
    /// [`crate::federation::NoOpSchemaResolver`], which makes the
    /// admission hook a no-op (existing `put_attestation` callers
    /// don't break). Override via [`SqliteBackend::set_schema_resolver`].
    schema_resolver: std::sync::RwLock<std::sync::Arc<dyn crate::federation::SchemaResolver>>,
    /// v30.2.0 (CIRISPersist#607) — this node's own federation key id, set by
    /// the host via `set_node_key_id`. `None` until told, and gates that need
    /// it MUST fail secure rather than invent one.
    node_key_id: std::sync::RwLock<Option<String>>,
    /// v50.0.0 (CIRISPersist#928, review H2) — the delegation depth this
    /// node's `withdraws` write gate walks: the CC 4.1.1 default (5) unless
    /// the host opts in, up to the 16 ceiling (`set_withdraws_delegation_depth`).
    withdraws_delegation_depth: std::sync::atomic::AtomicUsize,
    /// #848 (I66) — set once [`Self::repair_minter_sentinel`] has run to
    /// completion on this backend; an `Engine` built over a shared backend
    /// (`from_shared*`) resolves lazily at its first DEK-plane door when
    /// this is still false (CIRISPersist#850 review).
    minter_sentinel_resolved: std::sync::atomic::AtomicBool,
    /// v62.0.0 (slice E2b) — what this backend's open found of an earlier
    /// store and did about it ([`crate::store::edition_upgrade`]).
    edition_upgrade_report: std::sync::Mutex<Option<crate::store::edition_upgrade::UpgradeReport>>,
    /// v3.4.0 (CIRISPersist#123) — trust-weighted admission gate.
    /// `None` = no gate (bootstrap-permissive). See
    /// [`SqliteBackend::set_admission_gate`].
    admission_gate: std::sync::RwLock<Option<crate::federation::AdmissionGate>>,
    /// v22.0.0 (CIRISPersist#543 / AV-77) — this node's OWN federation key_id,
    /// installed by the host at open time. It is the only thing that lets the
    /// substrate tell "a de-admission I authored" from "a de-admission someone
    /// else authored about a third party" — de-admission is scoped to the
    /// emitting node's own corpus, so without knowing which rows are ours the
    /// set is empty and the gate is vacuous (correct, not fail-open: a node
    /// that has not declared an identity has authored no de-admissions).
    self_key_id: std::sync::RwLock<Option<String>>,
    /// v22.0.0 (CIRISPersist#543 finding 4, AV-76) — per-peer attestation
    /// write quota. Scoped to *this* backend instance (the
    /// [`Self::repo_stats_cache`] precedent) rather than a process global:
    /// the quota is node-local admission state, and a global would leak
    /// one engine's traffic into another's budget. Always on — the limit
    /// is a substrate constant, not an operator knob.
    peer_write_quota: crate::federation::replication::admission::PeerWriteQuota,
    /// v3.6.0 (CIRISPersist#134) — perceptual-hash matcher for the
    /// `put_blob_signing` admission hook. `None` = no hook (default).
    perceptual_hash_matcher: std::sync::RwLock<Option<crate::federation::SharedMatcher>>,
    /// v4.0 (CIRISConformance#11 round 2) — per-backend-instance
    /// repository-statistics cache (§7.1). Scoped to *this* backend so a
    /// SQLite engine never serves an entry a prior Postgres engine wrote
    /// (cross-backend poisoning) and `reset_engine` drops it with the
    /// backend. `Arc` so the engine layer / FFI `cache_stats()` can hold
    /// a handle to the same cache.
    repo_stats_cache: std::sync::Arc<crate::ceg::aggregates::repository::RepositoryStatsCache>,
    /// v5.3.0 (CIRISPersist#195) — per-backend-instance scoring-factors
    /// cache (§7.1), at parity with [`Self::repo_stats_cache`]. Scoped to
    /// *this* backend so a SQLite engine never serves an entry a prior
    /// Postgres engine wrote and `reset_engine` drops it with the backend.
    scoring_factors_cache: std::sync::Arc<crate::ceg::aggregates::scoring::ScoringFactorsCache>,
    /// v54.0.0 (Codex on PR #1050) — the per-record stripe a
    /// `signed_wire_index` re-index holds from its read of the stored bytes
    /// through the replacement ([`crate::store::record_locks`]).
    wire_index_locks: crate::store::record_locks::RecordLocks,
    /// v62.0.5 — the writer's identity for the erasure floor's owed mark
    /// ([`crate::store::sqlite_erasure_floor`]): the address of the writer's
    /// handle, shared by every view [`Self::from_handles`] builds over it.
    erasure_key: usize,
    /// The writes this store's door has seen, shared by every view over the
    /// same writer: the -wal's size is read on every 64th of them
    /// ([`crate::store::sqlite_erasure_floor::wal_tick`]).
    wal_tick: Arc<std::sync::atomic::AtomicU64>,
    /// v50.0.0 (PR #921 review) — test-only hooks inside this backend's doors.
    #[cfg(test)]
    test_hooks: crate::store::test_hooks::TestHooks,
}

/// #848 — parse an instant this backend stores as TEXT: RFC 3339 (what every
/// writer in this crate stamps) or the bare `YYYY-MM-DD HH:MM:SS[.SSS]` a
/// column DEFAULT produced (V145's `minted_at` backfill copies `created_at`,
/// which was defaulted). Both are UTC. `None` if neither shape parses.
pub(crate) fn parse_sqlite_instant(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    if let Ok(d) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(d.with_timezone(&chrono::Utc));
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(s, fmt) {
            return Some(naive.and_utc());
        }
    }
    None
}

impl SqliteBackend {
    /// v50.0.0 (PR #921 review) — the test-only hook table (see
    /// [`crate::store::test_hooks`]).
    #[cfg(test)]
    pub(crate) fn test_hooks(&self) -> &crate::store::test_hooks::TestHooks {
        &self.test_hooks
    }

    /// v61 (CIRISPersist#991) — test-only: one integer a SQL statement
    /// selects, read straight off the database (the from-disk count a rehome
    /// witness checks, independent of the executor it witnesses).
    #[cfg(test)]
    pub(crate) async fn test_count(&self, sql: &str) -> i64 {
        let sql = sql.to_owned();
        self.read(move |conn| conn.query_row(&sql, [], |r| r.get::<_, i64>(0)))
            .await
            .expect("test_count")
    }

    /// v57.0.0 (CIRISPersist#988, I960/I961) — run raw SQL on the writer: the
    /// projection witnesses tamper with a live table to prove the gate red.
    #[cfg(test)]
    pub(crate) async fn test_execute(&self, sql: &str) {
        let sql = sql.to_owned();
        self.write(move |conn| conn.execute_batch(&sql))
            .await
            .expect("test_execute");
    }

    /// #848 (`BLOB_REPLICATION.md` §16, I66) — **resolve the V145 minter
    /// sentinel to this node's own key.**
    ///
    /// V145 re-keys every community-DEK table on `minter_key_id` and backfills
    /// the sentinel `__this_node__` where SQL cannot know the minter — every
    /// existing key-state row on a node was minted by that node, but the
    /// node's derived federation key lives in the signer, not the database.
    /// This runs from the Engine's construction path the moment the backend
    /// and the signer exist together (beside `run_v31_migration_at_boot`,
    /// which needs the signer for the same reason), BEFORE any read.
    ///
    /// Idempotent and cheap: a no-op on every boot but the first. A sentinel
    /// that survives — because the UPDATE could not apply — ABORTS THE BOOT: a
    /// minter of nobody is a key nobody can be asked for, and a read that
    /// dispatched on it would name an epoch that belongs to no one. Returns
    /// the rows resolved.
    ///
    /// `node_key_id = None` — the Engine could not derive a key (no Ed25519
    /// identity): nothing is resolved, but a sentinel that exists still
    /// aborts. Fail-secure both ways.
    pub(crate) async fn repair_minter_sentinel(
        &self,
        node_key_id: Option<&str>,
    ) -> Result<usize, Error> {
        let node = node_key_id.map(str::to_owned);
        let n = self.write(move |conn| -> Result<usize, rusqlite::Error> {
            let tx = write_tx(conn)?;
            let mut n = 0usize;
            if let Some(node) = &node {
                for table in [
                    "federation_community_dek_epoch",
                    "federation_community_dek",
                    "federation_community_dek_member_grants",
                    "federation_community_blob_epoch",
                ] {
                    n += tx.execute(
                        &format!(
                            "UPDATE {table} SET minter_key_id = ?1 WHERE minter_key_id = ?2"
                        ),
                        rusqlite::params![node, crate::federation::key_grant::MINTER_SENTINEL],
                    )?;
                }
            }
            let remaining: i64 = tx.query_row(
                "SELECT (SELECT COUNT(*) FROM federation_community_dek_epoch WHERE minter_key_id = ?1) \
                      + (SELECT COUNT(*) FROM federation_community_dek WHERE minter_key_id = ?1) \
                      + (SELECT COUNT(*) FROM federation_community_dek_member_grants WHERE minter_key_id = ?1) \
                      + (SELECT COUNT(*) FROM federation_community_blob_epoch WHERE minter_key_id = ?1)",
                rusqlite::params![crate::federation::key_grant::MINTER_SENTINEL],
                |r| r.get(0),
            )?;
            if remaining != 0 {
                return Err(rusqlite::Error::ToSqlConversionFailure(
                    format!(
                        "{remaining} community-DEK row(s) still carry the V145 minter sentinel \
                         after resolution to {node:?} (None = no Ed25519 identity to resolve \
                         to); a minter of nobody cannot be served \
                         (CIRISPersist#848, BLOB_REPLICATION.md §16)"
                    )
                    .into(),
                ));
            }
            tx.commit()?;
            Ok(n)
        })
        .await
        .map_err(|e| Error::Migration {
            sqlstate: None,
            detail: format!("sqlite minter-sentinel resolution (#848): {e}"),
        })?;
        self.minter_sentinel_resolved
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(n)
    }

    /// v61 (the canonical's read storm) — **planner statistics at open.**
    /// Nothing ever ran ANALYZE, so every node planned on SQLite's heuristics
    /// alone. When `sqlite_stat1` does not exist (a store never analyzed:
    /// every node upgrading to v61, and every fresh store) this runs ANALYZE
    /// ONCE, bounded by `analysis_limit` (rows sampled per index, so the cost
    /// does not grow with the store), then `PRAGMA optimize` on every open,
    /// which re-analyzes only what SQLite judges stale. Hygiene, not the fix:
    /// the storm's statements are pinned with INDEXED BY, because statistics
    /// did not move them (measured on a copy of the live store). A failure
    /// here is logged and the open proceeds — statistics are advisory.
    pub(crate) async fn plan_statistics_at_open(&self) {
        let r = self
            .write(|conn| -> Result<bool, rusqlite::Error> {
                let analyzed: i64 = conn.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_stat1'",
                    [],
                    |r| r.get(0),
                )?;
                let first = analyzed == 0;
                if first {
                    conn.execute_batch(
                        "PRAGMA analysis_limit = 1000; ANALYZE; PRAGMA analysis_limit = 0;",
                    )?;
                }
                conn.execute_batch("PRAGMA optimize;")?;
                Ok(first)
            })
            .await;
        match r {
            Ok(true) => tracing::info!("sqlite: first ANALYZE ran (analysis_limit 1000)"),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(error = %e, "sqlite: planner statistics at open failed; open proceeds")
            }
        }
    }

    /// Shared WRITER handle. Used by sibling modules
    /// (cirisgraph SQLite impl in v0.8.4+) that ride on the same
    /// underlying SQLite file/in-memory connection.
    ///
    /// # Cross-binary lock hazard (v61.4.0)
    ///
    /// The handle is a `parking_lot::Mutex`. Code compiled into another
    /// binary (a consumer wheel that links persist as an rlib) must never
    /// lock it: that binary's `parking_lot` keeps its own global table of
    /// parked threads, so a waiter it parks is never woken by persist's
    /// unlock, and vice versa — a permanent hang. Only code inside persist's
    /// own binary may hold this handle; a cross-binary consumer reaches the
    /// store through the ops capsules
    /// (`crate::ffi::directory_capsule::build_ops_directory_proxy`).
    pub fn conn_handle(&self) -> std::sync::Arc<parking_lot::Mutex<Connection>> {
        self.conn.clone()
    }

    /// v53.1.0 (#979) — TEST SEAM: drop the V176 relation of a manifest (a
    /// DAG from before V176) or add one row of it (a chunk shared by two DAGs,
    /// which two real streams never produce: each seal encrypts its own bytes).
    #[cfg(test)]
    pub(crate) async fn test_dag_link(
        &self,
        manifest: &[u8; 32],
        add: Option<(u64, [u8; 32], &str)>,
    ) {
        let manifest = manifest.to_vec();
        let add = add.map(|(seq, chunk, stream)| (seq as i64, chunk.to_vec(), stream.to_owned()));
        self.write(move |conn| -> Result<usize, rusqlite::Error> {
            match add {
                None => conn.execute(
                    "DELETE FROM federation_dag_chunks WHERE manifest_sha256 = ?1",
                    rusqlite::params![manifest],
                ),
                Some((seq, chunk, stream)) => conn.execute(
                    "INSERT INTO federation_dag_chunks (manifest_sha256, seq, chunk_sha256, stream_id) \
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![manifest, seq, chunk, stream],
                ),
            }
        })
        .await
        .expect("test_dag_link");
    }

    /// v54.0.0 (#994) — TEST SEAM: drop one stream chunk row (a stream that
    /// no longer holds exactly its manifest's chunks).
    #[cfg(test)]
    pub(crate) async fn test_drop_stream_chunk_row(&self, stream_id: &str, seq: u64) {
        let stream = stream_id.to_owned();
        self.write(move |conn| {
            conn.execute(
                "DELETE FROM federation_stream_chunks WHERE stream_id = ?1 AND seq = ?2",
                rusqlite::params![stream, seq as i64],
            )
        })
        .await
        .expect("drop stream row");
    }

    /// CIRISPersist#829 — the read pool, the way [`Self::conn_handle`] is the
    /// writer. A sibling view that should read through the pool is built
    /// with [`Self::from_handles`]; readers are shared, never re-opened per
    /// view (FSD/SQLITE_CONNECTION_MODEL.md §4).
    pub fn read_pool_handle(&self) -> Arc<crate::store::sqlite_conn_model::ReadPool> {
        self.readers.clone()
    }

    /// CIRISPersist#829 — **the read door.** Runs `f` on a reader connection
    /// (or on the writer when the pool is empty — in-memory, or a view over
    /// a borrowed handle), off the async runtime when one is current and
    /// inline otherwise. See [`crate::host::rt::dispatch_blocking`].
    ///
    /// Readers are `SQLITE_OPEN_READ_ONLY`: a closure that writes here gets
    /// `SQLITE_READONLY`, loudly. That is the point.
    pub async fn read<R, F>(&self, f: F) -> R
    where
        R: Send + 'static,
        F: FnOnce(&Connection) -> R + Send + 'static,
    {
        if self.readers.size() == 0 {
            let conn = self.conn.clone();
            return crate::host::rt::dispatch_blocking(move || {
                let guard = conn.lock();
                f(&guard)
            })
            .await;
        }
        let readers = self.readers.clone();
        crate::host::rt::dispatch_blocking(move || {
            let guard = readers.acquire();
            f(&guard)
        })
        .await
    }

    /// CIRISPersist#1319 — [`Self::read`] that gives up: `None` when every
    /// reader is still busy after `wait`, where `read` would queue. For
    /// monitoring reads that must never pile up behind a slow query. A store
    /// with no reader pool (in memory) falls back to `read`.
    pub async fn read_within<R, F>(&self, wait: std::time::Duration, f: F) -> Option<R>
    where
        R: Send + 'static,
        F: FnOnce(&Connection) -> R + Send + 'static,
    {
        if self.readers.size() == 0 {
            return Some(self.read(f).await);
        }
        let readers = self.readers.clone();
        crate::host::rt::dispatch_blocking(move || {
            let guard = readers.try_acquire_for(wait)?;
            Some(f(&guard))
        })
        .await
    }

    /// CIRISPersist#1014 — [`Self::read`], returning beside `f`'s result the
    /// `attestation_envelope` TEXT bytes `sqlite_row_to_attestation` decoded on
    /// the reader while `f` ran: the `bytes` an attestation door reports to
    /// [`crate::observe::record_read`].
    pub(crate) async fn read_measured<R, F>(&self, f: F) -> (R, u64)
    where
        R: Send + 'static,
        F: FnOnce(&Connection) -> R + Send + 'static,
    {
        self.read(move |conn| {
            let _ = crate::observe::take_decoded_bytes();
            let out = f(conn);
            (out, crate::observe::take_decoded_bytes())
        })
        .await
    }

    /// CIRISPersist#829 — **the write door.** Runs `f` on the writer under
    /// its mutex, off the async runtime when one is current and inline
    /// otherwise. Every transaction that writes, every migration, every
    /// PRAGMA that changes the database goes through here
    /// (FSD/SQLITE_CONNECTION_MODEL.md §3.4).
    pub async fn write<R, F>(&self, f: F) -> R
    where
        R: Send + 'static,
        F: FnOnce(&mut Connection) -> R + Send + 'static,
    {
        let conn = self.conn.clone();
        let key = self.erasure_key;
        let tick = self.wal_tick.clone();
        crate::host::rt::dispatch_blocking(move || {
            let mut guard = conn.lock();
            let out = f(&mut guard);
            // v62.0.5 — the erasure floor: a write through
            // [`Self::write_erasing`], or an earlier erasure whose truncation
            // a reader blocked, truncates the WAL once `f` has committed.
            // CIRISPersist#1319 — the same step bounds the -wal: it
            // truncates a log past the ceiling (read on every 64th write)
            // and retries a blocked truncation at most every few seconds.
            super::sqlite_erasure_floor::after_write(key, &guard, &tick);
            out
        })
        .await
    }

    /// v62.0.5 — **the erasure write.** [`Self::write`], owing the store a
    /// `PRAGMA wal_checkpoint(TRUNCATE)` that the write door runs once `f`
    /// has committed, so the
    /// bytes `f` deleted leave the -wal as well as the table. With
    /// `secure_delete = ON` (the writer's pragma block) the checkpoint
    /// copies pages whose freed cells are zeroed and the truncation drops
    /// the old images, so no file under the store's directory keeps the
    /// erased bytes. A checkpoint a reader's snapshot blocks is not lost:
    /// the store is marked and [`Self::write`] retries after its next write
    /// ([`Self::erasure_floor_pending`] reads the mark).
    ///
    /// Every SQLite write that erases withdrawn, taken-down or purged
    /// content goes through here.
    pub async fn write_erasing<R, F>(&self, f: F) -> R
    where
        R: Send + 'static,
        F: FnOnce(&mut Connection) -> R + Send + 'static,
    {
        super::sqlite_erasure_floor::owe(self.erasure_key);
        self.write(f).await
    }

    /// v62.0.5 — `true` while an erasure's WAL truncation is still owed on
    /// this store: a reader's snapshot blocked it, and the next write
    /// retries ([`Self::write_erasing`]).
    pub fn erasure_floor_pending(&self) -> bool {
        super::sqlite_erasure_floor::owed(self.erasure_key)
    }

    /// v4.7.0 (CIRISPersist#177) — SQLite twin of
    /// [`PostgresBackend::register_accord_public_key`]. Inserts
    /// `ON CONFLICT (key_id) DO NOTHING`; on a no-op reads the stored
    /// pubkey on the same locked connection and classifies via the
    /// shared [`crate::store::classify_key_registration`]. Returns a
    /// typed [`KeyRegistrationOutcome`](crate::store::KeyRegistrationOutcome);
    /// a rotation collision is a normal return, not an error.
    pub async fn register_accord_public_key(
        &self,
        key_id: &str,
        public_key_base64: &str,
        algorithm: &str,
        description: Option<&str>,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
        added_by: Option<&str>,
    ) -> Result<crate::store::KeyRegistrationOutcome, Error> {
        let key_id = key_id.to_owned();
        let pubkey = public_key_base64.to_owned();
        let algorithm = algorithm.to_owned();
        let description = description.map(str::to_owned);
        let expires_text: Option<String> = expires_at.map(|t| t.to_rfc3339());
        let added_by = added_by.map(str::to_owned);
        self.write(
            move |conn| -> Result<crate::store::KeyRegistrationOutcome, rusqlite::Error> {
                let inserted = conn.execute(
                    "INSERT INTO accord_public_keys \
                    (key_id, public_key_base64, algorithm, description, expires_at, added_by) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT (key_id) DO NOTHING",
                    rusqlite::params![
                        key_id,
                        pubkey,
                        algorithm,
                        description,
                        expires_text,
                        added_by
                    ],
                )?;
                if inserted == 1 {
                    return Ok(crate::store::KeyRegistrationOutcome::Registered);
                }
                let existing: Option<String> = conn
                    .query_row(
                        "SELECT public_key_base64 FROM accord_public_keys WHERE key_id = ?1",
                        [&key_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                Ok(crate::store::classify_key_registration(
                    false,
                    existing.as_deref(),
                    &pubkey,
                ))
            },
        )
        .await
        .map_err(|e| Error::Backend(format!("register_accord_public_key: {e}")))
    }

    /// v2.1 (CIRISPersist#101) — construct a `SqliteBackend` from an
    /// existing connection handle (e.g. one shared with the cirisnode
    /// substrate). Used internally by `cirisnode::sqlite` to compose
    /// a `FederationDirectory` view over the same connection without
    /// reopening the file. NO pragmas are applied — the caller has
    /// already initialized the connection via
    /// [`SqliteBackend::open`] / [`SqliteBackend::open_in_memory`].
    ///
    /// CIRISPersist#829 — a view built this way has **no readers**; its
    /// reads fall back to the writer it was given (FSD §4). A view that
    /// should read through the owning backend's pool takes
    /// [`Self::from_handles`].
    ///
    /// # Cross-binary lock hazard (v61.4.0)
    ///
    /// The handle is a `parking_lot::Mutex`. Code compiled into another
    /// binary (a consumer wheel that links persist as an rlib) must never
    /// lock it: that binary's `parking_lot` keeps its own global table of
    /// parked threads, so a waiter it parks is never woken by persist's
    /// unlock, and vice versa — a permanent hang. Only code inside persist's
    /// own binary may hold this handle; a cross-binary consumer reaches the
    /// store through the ops capsules
    /// (`crate::ffi::directory_capsule::build_ops_directory_proxy`).
    pub fn from_conn_handle(conn: std::sync::Arc<parking_lot::Mutex<Connection>>) -> Self {
        Self::from_handles(conn, crate::store::sqlite_conn_model::ReadPool::empty())
    }

    /// CIRISPersist#829 — [`Self::from_conn_handle`] with the owning
    /// backend's read pool ([`Self::read_pool_handle`]) so the view's reads
    /// run on readers. NO pragmas are applied, no connections are opened.
    pub fn from_handles(
        conn: std::sync::Arc<parking_lot::Mutex<Connection>>,
        readers: Arc<crate::store::sqlite_conn_model::ReadPool>,
    ) -> Self {
        Self {
            erasure_key: Arc::as_ptr(&conn) as usize,
            wal_tick: super::sqlite_erasure_floor::wal_tick(Arc::as_ptr(&conn) as usize),
            conn,
            readers,
            inline_bytes_cap: std::sync::atomic::AtomicUsize::new(
                crate::federation::DEFAULT_INLINE_BYTES_CAP,
            ),
            schema_resolver: std::sync::RwLock::new(std::sync::Arc::new(
                crate::federation::NoOpSchemaResolver,
            )),
            node_key_id: std::sync::RwLock::new(None),
            withdraws_delegation_depth: std::sync::atomic::AtomicUsize::new(
                crate::federation::topology::DEFAULT_DELEGATION_DEPTH,
            ),
            minter_sentinel_resolved: std::sync::atomic::AtomicBool::new(false),
            edition_upgrade_report: std::sync::Mutex::new(None),
            admission_gate: std::sync::RwLock::new(None),
            self_key_id: std::sync::RwLock::new(None),
            peer_write_quota: crate::federation::replication::admission::PeerWriteQuota::new(),
            perceptual_hash_matcher: std::sync::RwLock::new(None),
            repo_stats_cache: std::sync::Arc::new(crate::cache::Cache::new()),
            scoring_factors_cache: std::sync::Arc::new(crate::cache::Cache::new()),
            wire_index_locks: Default::default(),
            #[cfg(test)]
            test_hooks: Default::default(),
        }
    }

    /// v4.0 (CIRISConformance#11 round 2) — this backend's
    /// repository-statistics cache (§7.1). The engine / FFI
    /// `cache_stats()` accessor reads from here so observability reports
    /// *this* backend's cache, not a process global.
    pub fn repo_stats_cache(
        &self,
    ) -> &std::sync::Arc<crate::ceg::aggregates::repository::RepositoryStatsCache> {
        &self.repo_stats_cache
    }

    /// v5.3.0 (CIRISPersist#195) — this backend's scoring-factors cache
    /// (§7.1). The engine / FFI `cache_stats()` accessor reads from here
    /// so observability reports *this* backend's cache, not a process
    /// global. Parity with [`Self::repo_stats_cache`].
    pub fn scoring_factors_cache(
        &self,
    ) -> &std::sync::Arc<crate::ceg::aggregates::scoring::ScoringFactorsCache> {
        &self.scoring_factors_cache
    }

    /// v3.4.0 (CIRISPersist#123) — install the trust-weighted
    /// [`AdmissionGate`](crate::federation::AdmissionGate). Passing
    /// `None` clears the gate (bootstrap-permissive).
    pub fn set_admission_gate(&self, gate: Option<crate::federation::AdmissionGate>) {
        *self
            .admission_gate
            .write()
            .unwrap_or_else(|p| p.into_inner()) = gate;
    }

    /// v22.0.0 (CIRISPersist#543 / AV-77) — declare this node's own federation
    /// key_id, enabling the de-admission gate ([`crate::federation::admission::check_peer_deadmission`]).
    /// Mirrors [`Self::set_admission_gate`]'s install-at-open shape.
    pub fn set_self_key_id(&self, key_id: Option<String>) {
        *self.self_key_id.write().expect("self_key_id lock") = key_id;
    }

    /// This node's declared own key_id, if the host installed one.
    pub fn self_key_id(&self) -> Option<String> {
        self.self_key_id.read().expect("self_key_id lock").clone()
    }

    /// Snapshot of the currently-installed admission gate, if any.
    pub fn admission_gate(&self) -> Option<crate::federation::AdmissionGate> {
        self.admission_gate
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// v3.6.0 (CIRISPersist#134) — install the perceptual-hash matcher
    /// consulted by `put_blob_signing` for inline-body writes. `None`
    /// removes the hook (the default state).
    pub fn set_perceptual_hash_matcher(&self, matcher: Option<crate::federation::SharedMatcher>) {
        *self
            .perceptual_hash_matcher
            .write()
            .unwrap_or_else(|p| p.into_inner()) = matcher;
    }

    /// v2.5.0 (CIRISPersist#102 Ask 4) — install a per-axis
    /// envelope-schema resolver for the `put_attestation` admission
    /// hook.
    pub fn set_schema_resolver(
        &self,
        resolver: std::sync::Arc<dyn crate::federation::SchemaResolver>,
    ) {
        *self
            .schema_resolver
            .write()
            .unwrap_or_else(|p| p.into_inner()) = resolver;
    }

    /// Snapshot the currently-installed schema resolver.
    pub fn schema_resolver(&self) -> std::sync::Arc<dyn crate::federation::SchemaResolver> {
        self.schema_resolver
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// v50.0.0 (CIRISPersist#928, review H2) — the host's explicit opt-in to
    /// a deeper `withdraws` proxy walk (CC 4.1.1 "configurable"), clamped at
    /// the 16 ceiling. The depth is recorded with every `withdraws` admitted
    /// under it, and the read-time re-derivation walks at the ROW's depth.
    pub fn set_withdraws_delegation_depth(&self, depth: usize) {
        self.withdraws_delegation_depth.store(
            crate::federation::effective_delegation_depth(Some(depth)),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// v30.2.0 (CIRISPersist#607) — tell this backend which federation key IS
    /// this node.
    ///
    /// Required before any reserved-prefix rule carrying a
    /// `required_delegation_scope` can admit: resolving "does THIS NODE trust
    /// the root that conferred the emitter's role" needs an identity to ask on
    /// behalf of, and asking on behalf of the ATTESTER is answered by rows the
    /// attester signs itself.
    ///
    /// Set by the host (`Engine`), never inferred here. A backend that guesses
    /// its own identity is a backend that can be told the wrong one.
    pub fn set_node_key_id(&self, key_id: impl Into<String>) {
        *self.node_key_id.write().expect("node_key_id lock") = Some(key_id.into());
    }

    /// Test seam (#984 row 9) — a handle no Engine has told its key: what a
    /// host's own handle looks like under a signer that answers asynchronously.
    #[cfg(test)]
    pub(crate) fn forget_node_key_id(&self) {
        *self.node_key_id.write().expect("node_key_id lock") = None;
    }

    /// v62.0.0 (slice E2b) — what this backend's open found of an earlier
    /// (edition-1) store and did about it; `None` when the open did not look
    /// (an in-memory store, a view over another backend's handles).
    pub fn last_edition_upgrade(&self) -> Option<crate::store::edition_upgrade::UpgradeReport> {
        self.edition_upgrade_report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// #848 — has [`Self::repair_minter_sentinel`] completed on this backend?
    pub fn minter_sentinel_resolved(&self) -> bool {
        self.minter_sentinel_resolved
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// v2.3 (CIRISPersist#103) — override the default inline-byte cap
    /// for the [`crate::federation::BlobStorage`] trait's `put_blob`.
    /// Callers larger than the cap on the `Inline` arm receive
    /// [`crate::federation::BlobError::InlineSizeExceeded`].
    pub fn with_inline_bytes_cap(self, cap: usize) -> Self {
        self.inline_bytes_cap
            .store(cap, std::sync::atomic::Ordering::Relaxed);
        self
    }

    /// v52.0.0 (#954) — set the inline cap on a SHARED backend (an Engine's
    /// `Arc`), which [`Self::with_inline_bytes_cap`] cannot reach. A test
    /// shrinks it to exercise the nested manifest without gigabytes.
    pub fn set_inline_bytes_cap(&self, cap: usize) {
        self.inline_bytes_cap
            .store(cap, std::sync::atomic::Ordering::Relaxed);
    }

    /// Open (or create) a file-backed SQLite database with the default
    /// reader count ([`crate::store::sqlite_conn_model::default_reader_count`]:
    /// `available_parallelism().clamp(2, 8)`, or `CIRIS_PERSIST_SQLITE_READERS`).
    ///
    /// Path is passed verbatim to `rusqlite::Connection::open`. Use
    /// [`SqliteBackend::open_in_memory`] for ephemeral tests.
    pub async fn open(path: impl Into<String>) -> Result<Self, Error> {
        Self::open_with_readers(
            path,
            crate::store::sqlite_conn_model::default_reader_count(),
        )
        .await
    }

    /// CIRISPersist#829 — [`Self::open`] with an explicit reader count.
    /// `0` means no pool: reads fall back to the writer (still off the
    /// runtime). The writer opens first and sets WAL; readers open after,
    /// read-only (FSD/SQLITE_CONNECTION_MODEL.md §3.1).
    ///
    /// A path that names an in-memory database (`:memory:`, or a `file:`
    /// URI carrying `mode=memory`) gets no readers whatever `readers` says:
    /// a second connection to a private in-memory database is a second,
    /// empty database.
    pub async fn open_with_readers(path: impl Into<String>, readers: usize) -> Result<Self, Error> {
        let path = path.into();
        // CIRISPersist#1246 — resolved before anything opens, so a malformed
        // CIRIS_PERSIST_SQLITE_MMAP_BYTES / _CACHE_KIB refuses the open
        // instead of running on a default nobody asked for.
        let tuning = crate::store::sqlite_conn_model::tuning_from_env()
            .map_err(|e| Error::Backend(format!("sqlite open: {e}")))?;
        let in_memory = path == ":memory:"
            || path.is_empty()
            || (path.starts_with("file:") && path.contains("mode=memory"));
        // v62.0.0 (slice E2b) — BEFORE the first connection opens: an
        // edition-1 store at `path` is guarded, counted, deleted and replaced
        // by a fresh edition-2 store carrying the record of its deletion
        // (`store::edition_upgrade`). A live legal hold, or a database
        // persist did not create, refuses the open and deletes nothing.
        let upgrade = if in_memory || path.starts_with("file:") {
            None
        } else {
            let p = path.clone();
            Some(
                crate::host::rt::dispatch_blocking(move || {
                    crate::store::edition_upgrade::sqlite::upgrade(
                        &p,
                        crate::store::edition_upgrade::UpgradeMode::Delete,
                    )
                })
                .await?,
            )
        };
        let writer = Self::open_writer(&path, crate::store::HostStoreProfile::Native)?;
        if !in_memory {
            crate::store::sqlite_conn_model::apply_tuning(&writer, &tuning)
                .map_err(|e| Error::Backend(format!("sqlite open tuning: {e}")))?;
        }
        let pool = if in_memory || readers == 0 {
            crate::store::sqlite_conn_model::ReadPool::empty()
        } else {
            // CIRISPersist#1261 — the writer creates -wal/-shm first: Apple's
            // SQLite will not let a read-only reader create them.
            crate::store::sqlite_conn_model::materialize_wal(&writer)
                .map_err(|e| Error::Backend(format!("sqlite open materialize wal: {e}")))?;
            crate::store::sqlite_conn_model::ReadPool::open(&path, readers, &tuning)
                .map_err(|e| Error::Backend(format!("sqlite open readers: {e}")))?
        };
        let backend = Self::from_handles(Arc::new(Mutex::new(writer)), pool);
        *backend
            .edition_upgrade_report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = upgrade;
        Ok(backend)
    }

    /// v62.0.0 (WASM_NODE FSD §6.2, P7) — open with the profile the HOST
    /// declares ([`crate::store::HostStoreProfile`]). `Native` is
    /// [`Self::open`], unchanged. `SingleProcess` opens the writer alone:
    /// `PRAGMA locking_mode = EXCLUSIVE` first, then WAL, zero readers, no
    /// mmap / cache tuning and no environment knob read.
    pub async fn open_on_host(
        path: impl Into<String>,
        host: crate::store::HostStoreProfile,
    ) -> Result<Self, Error> {
        match host {
            crate::store::HostStoreProfile::Native => Self::open(path).await,
            crate::store::HostStoreProfile::SingleProcess => {
                let writer = Self::open_writer(&path.into(), host)?;
                // v62.0.0 (slice E2b) — this host cannot delete files: an
                // edition-1 (or foreign) store refuses the open, deleting
                // nothing. Read on the writer, after its pragma block (no
                // second connection, nothing prepared before EXCLUSIVE).
                crate::store::edition_upgrade::sqlite::refuse_on_single_process(&writer)?;
                Ok(Self::from_handles(
                    Arc::new(Mutex::new(writer)),
                    crate::store::sqlite_conn_model::ReadPool::empty(),
                ))
            }
        }
    }

    /// The writer connection: open the file, then the profile's pragma
    /// block, with nothing prepared in between (under `SingleProcess` the
    /// block's first statement must be the connection's first).
    fn open_writer(path: &str, host: crate::store::HostStoreProfile) -> Result<Connection, Error> {
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut writer =
            Connection::open(path).map_err(|e| Error::Backend(format!("sqlite open: {e}")))?;
        #[cfg(test)]
        crate::store::sqlite_conn_model::profile_witness::on_writer_open(&mut writer);
        Self::apply_host_connection_settings(writer, host)
    }

    /// Open an in-memory SQLite database (for tests + sovereign-mode
    /// dev scratch). No readers (FSD §4): a private `:memory:` database is
    /// invisible to a second connection, so reads fall back to the writer.
    pub async fn open_in_memory() -> Result<Self, Error> {
        let conn = Connection::open_in_memory()
            .map_err(|e| Error::Backend(format!("sqlite open in-memory: {e}")))?;
        let conn = Self::apply_connection_settings(conn)?;
        Ok(Self::from_handles(
            Arc::new(Mutex::new(conn)),
            crate::store::sqlite_conn_model::ReadPool::empty(),
        ))
    }

    /// Apply the pragmas every SqliteBackend WRITER connection runs at boot.
    /// Centralized so file-backed and in-memory share the same shape. Reader
    /// connections get their own, smaller block in
    /// [`crate::store::sqlite_conn_model::ReadPool::open`].
    pub(crate) fn apply_connection_settings(conn: Connection) -> Result<Connection, Error> {
        Self::apply_host_connection_settings(conn, crate::store::HostStoreProfile::Native)
    }

    /// v62.0.0 (WASM_NODE FSD §6.2, P7) — the writer's pragma block for the
    /// host's profile. `Native` is the block below, unchanged. `SingleProcess`
    /// puts `locking_mode = EXCLUSIVE` FIRST: with no shared memory (OPFS
    /// sahpool has no `xShmMap`), WAL works only on the heap wal-index an
    /// exclusive lock allows, any prepare on a WAL-format file before it
    /// fails with "unable to open database file", and without it
    /// `journal_mode = WAL` silently stays `delete` (FSD §6.2, measured).
    pub(crate) fn apply_host_connection_settings(
        conn: Connection,
        host: crate::store::HostStoreProfile,
    ) -> Result<Connection, Error> {
        if host == crate::store::HostStoreProfile::SingleProcess {
            return (move || -> Result<Connection, rusqlite::Error> {
                conn.execute_batch(SQLITE_SINGLE_PROCESS_PRAGMAS)?;
                crate::federation::key_digest::register_sqlite_fn(&conn)?;
                Ok(conn)
            })()
            .map_err(|e| Error::Backend(format!("sqlite pragmas: {e}")));
        }
        (move || -> Result<Connection, rusqlite::Error> {
            // Foreign keys are off by default in SQLite for backwards
            // compat — turn them on so any future FK constraints we
            // declare actually fire. None today, but good hygiene.
            //
            // v0.8.4: `busy_timeout = 30000` (ms) matches the
            // CIRISAgent iOS connection-open default. Per the
            // hard-won-victory lesson in
            // `ciris_engine/logic/persistence/db/core.py` —
            // contended SQLite operations should wait up to 30s
            // for the lock rather than fail-fast with SQLITE_BUSY.
            // Applies universally (not iOS-specific) — good
            // hygiene on Pi-class deployments + dev laptops with
            // background indexers touching the WAL.
            conn.execute_batch(
                "PRAGMA foreign_keys = ON;\n\
                 PRAGMA journal_mode = WAL;\n\
                 PRAGMA synchronous = NORMAL;\n\
                 PRAGMA busy_timeout = 30000;\n\
                 PRAGMA wal_autocheckpoint = 1000;\n\
                 PRAGMA journal_size_limit = 67108864;\n\
                 PRAGMA secure_delete = ON;",
                // v62.0.5 — **the erasure floor.** `secure_delete` zeroes a
                // deleted cell and a freed page in the page itself, so an
                // erased row's bytes do not linger in the main file's free
                // space after a checkpoint. It does not reach the -wal: the
                // old page images stay there until the WAL is truncated,
                // which is `erasure_checkpoint`'s job after an erasure
                // commits (Server's erasure_floor_v62 witness).
                // v38.4.0 (CIRISPersist#768) — **the WAL bound, which was
                // ours by omission.** We set `journal_mode = WAL` here and
                // never set a checkpoint threshold or issued one, so the
                // -wal file grew unbounded next to the store: 218 MB
                // against a 1.26 GB database on one production node, 280 MB
                // against 388 MB on another — 72% of that node's footprint
                // in a file nobody was accounting for. No consumer could
                // reasonably fix this: persist opens the database and owns
                // its pragmas, so a checkpoint policy is not something a
                // caller can be expected to know it must supply.
                //
                // **`wal_autocheckpoint` alone does NOT bound the file, and
                // saying so was wrong** (PR #769 review; probed rather than
                // argued). SQLite's default autocheckpoint is ALREADY 1000
                // pages — the 218 MB WAL grew with that setting active — and
                // a passive checkpoint RECYCLES the WAL's pages rather than
                // shrinking the file, so an already-expanded `-wal` stays
                // expanded. It is kept here as an explicit statement of the
                // threshold, not as the bound.
                //
                // `journal_size_limit` is the bound: it truncates the WAL
                // back down after each checkpoint instead of leaving it at
                // its high-water mark. The default is -1 — UNLIMITED, which
                // is precisely how a `-wal` reaches 72% of a store's
                // footprint. 64 MiB is a working ceiling well above normal
                // transaction volume and far below the observed 218/280 MB.
                //
                // Neither pragma can force a checkpoint past a long-running
                // reader; a reader that never yields still defers one. That
                // is a liveness property of the reader, not something a
                // pragma can fix, and it is stated here so the next person
                // does not read this block as a guarantee it is not.
            )?;
            // #784 — the key digest in SQL (queries only; see `key_digest`).
            crate::federation::key_digest::register_sqlite_fn(&conn)?;
            Ok(conn)
        })()
        .map_err(|e| Error::Backend(format!("sqlite pragmas: {e}")))
    }
}

/// The migration whose one statement marks every row without an address
/// ([`crate::federation::edition2::index_reads::fill_addresses_sqlite`]).
const V_MARKS_UNADDRESSED: i32 = 316;

/// v63.4.1 -- run the migrations with the row work of V316 done before it, in
/// small transactions. A process killed at any point goes on from there at the
/// next open: each migration and each batch commits by itself.
pub(crate) fn migrate_in_pieces(
    conn: &mut Connection,
) -> Result<Vec<i32>, crate::store::migration_runner::MigrationError> {
    use crate::store::migration_runner::{run_sqlite, sqlite_migrations, MigrationError};
    let all = sqlite_migrations();
    let now = &crate::host::clock::now;
    let mut versions = Vec::new();
    let step = |e: crate::federation::Error| MigrationError::Apply {
        version: V_MARKS_UNADDRESSED,
        name: "before local_blob_received".to_owned(),
        detail: e.to_string(),
        sqlstate: None,
    };
    if !is_applied(conn, V_MARKS_UNADDRESSED)? {
        versions = run_sqlite(conn, &all, Some(V_MARKS_UNADDRESSED - 1), now)?.versions();
        crate::federation::edition2::index_reads::backfill_sqlite(conn).map_err(step)?;
        crate::federation::edition2::index_reads::fill_addresses_sqlite(conn, None)
            .map_err(step)?;
    }
    versions.extend(run_sqlite(conn, &all, None, now)?.versions());
    Ok(versions)
}

/// Whether migration `version` is in the store's history.
fn is_applied(
    conn: &Connection,
    version: i32,
) -> Result<bool, crate::store::migration_runner::MigrationError> {
    let hist =
        |e: rusqlite::Error| crate::store::migration_runner::MigrationError::History(e.to_string());
    let table: bool = conn
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'refinery_schema_history')",
            [],
            |r| r.get(0),
        )
        .map_err(hist)?;
    if !table {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM refinery_schema_history WHERE version = ?1)",
        [version],
        |r| r.get(0),
    )
    .map_err(hist)
}

impl Backend for SqliteBackend {
    /// v62.0.5 — see [`Backend::trace_blob_held`].
    async fn trace_blob_held(&self, sha256: &[u8; 32]) -> Result<bool, Error> {
        crate::federation::BlobStorage::has_blob(self, sha256)
            .await
            .map_err(|e| Error::Backend(format!("trace_blob_held: {e}")))
    }

    /// v62.0.5 — see [`Backend::discard_trace_blob`].
    async fn discard_trace_blob(&self, sha256: &[u8; 32]) -> Result<(), Error> {
        self.delete_blob_guarded(sha256, KeepBlobWhere::Stated)
            .await
            .map(|_| ())
            .map_err(|e| Error::Backend(format!("discard_trace_blob: {e}")))
    }

    /// v62.0.1 — a trace blob on the blob plane
    /// (`crate::federation::trace_blob_floor::store_trace_blob_on`); restored
    /// after v62.0.0 deleted it, which refused every row-form trace.
    async fn store_trace_blob(
        &self,
        sha256: &[u8; 32],
        blob: Vec<u8>,
        cohort_scope: &str,
        group_key_id: Option<&str>,
        author_key_id: &str,
    ) -> Result<(), Error> {
        crate::federation::trace_blob_floor::store_trace_blob_on(
            self,
            sha256,
            blob,
            cohort_scope,
            group_key_id,
            author_key_id,
        )
        .await
    }

    /// v4.0 (CIRISPersist#160, FSD §4.4) — delegate to the
    /// `FederationDirectory` occurrence→identity lookup; `None` means
    /// the singleton-identity fallback (occurrence == identity).
    async fn resolve_identity_for_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<String>, Error> {
        // ACTIVE binding only (PR #761 review) — a revoked occurrence falls
        // back to its singleton identity, severing inherited membership.
        // v62.0.0 (v62 P5c) — else the key's OWNER: a node or an agent is
        // never an occurrence of a person (CC rc21 3.3.6).
        let human = crate::federation::self_collective::human_of(self, occurrence_key_id)
            .await
            .map_err(|e| Error::Backend(format!("resolve_identity_for_occurrence: {e}")))?;
        Ok(human)
    }

    /// v4.0 (CIRISPersist#160, FSD §4.6) — family-half of the writer
    /// admission for the write-path cohort_scope gate.
    async fn admission_family_key_ids(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<String>, Error> {
        use crate::federation::FederationDirectory;
        // v38.2.0 (#757 follow-on) — the ACTIVE fold, not raw containment:
        // see `FederationDirectory::active_community_key_ids_for`.
        self.active_family_key_ids_for(member_identity_key_id)
            .await
            .map_err(|e| Error::Backend(format!("admission_family_key_ids: {e}")))
    }

    /// v4.0 (CIRISPersist#160, FSD §4.6) — community-half of the writer
    /// admission for the write-path cohort_scope gate.
    async fn admission_community_key_ids(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<String>, Error> {
        use crate::federation::FederationDirectory;
        // v38.2.0 (#757 follow-on) — same ONE fold as the write gate.
        self.active_community_key_ids_for(member_identity_key_id)
            .await
            .map_err(|e| Error::Backend(format!("admission_community_key_ids: {e}")))
    }

    async fn insert_trace_events_batch(
        &self,
        rows: &[TraceEventRow],
    ) -> Result<InsertReport, Error> {
        if rows.is_empty() {
            return Ok(InsertReport::default());
        }
        // Materialize the parameter vector before crossing the
        // spawn_blocking boundary so the closure is `'static`.
        let owned: Vec<TraceEventRow> = rows.to_vec();
        let total = owned.len();

        let inserted = self
            .write(move |conn| -> Result<usize, rusqlite::Error> {
                let tx = write_tx(conn)?;
                let mut inserted = 0usize;

                // v32.1.0 (CIRISPersist#606) — ONE admission instant for the whole
                // batch, allocated inside this transaction.
                //
                // One per batch, not one per row: the rows of a batch arrived
                // together, so they were admitted together, and a per-row instant
                // would invent an ordering the arrival did not have.
                //
                // Through `monotonic_admission_instant` rather than a bare
                // `Utc::now()`, because `MAX(admitted_at)` is the liveness reading.
                // Under a backward clock step a bare now() writes values BELOW the
                // existing max, so the max freezes and the plane reads dark while
                // traces are actively landing — the same false-outage this issue
                // exists to remove, re-introduced from the other side. Reading the
                // max inside the transaction is what makes the allocation
                // race-free against a concurrent batch.
                let last_admitted: Option<String> = tx
                    .query_row("SELECT MAX(admitted_at) FROM trace_events", [], |r| {
                        r.get(0)
                    })
                    .optional()?
                    .flatten();
                let last_admitted = last_admitted
                    .as_deref()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|d| d.with_timezone(&chrono::Utc));
                let admitted_at = crate::federation::types::monotonic_admission_instant(
                    crate::host::clock::now(),
                    last_admitted,
                );
                let admitted_at_str =
                    admitted_at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

                // Single-row prepared INSERT inside a transaction. SQLite
                // optimizes this case well (parsed once, executed N times)
                // and the per-row branching for audit-anchor extraction
                // is simpler than building a multi-row VALUES list with
                // varying NULLs.
                const SQL: &str = "INSERT INTO trace_events (\
                trace_id, thought_id, task_id, step_point, event_type, \
                attempt_index, ts, agent_name, agent_id_hash, cognitive_state, \
                trace_level, payload, cost_llm_calls, cost_tokens, cost_usd, \
                signature, signing_key_id, signature_verified, schema_version, \
                pii_scrubbed, audit_sequence_number, audit_entry_hash, audit_signature, \
                original_content_hash, scrub_key_id, scrub_timestamp, \
                agent_role, agent_template, deployment_domain, \
                deployment_type, deployment_region, deployment_trust_mode, \
                verification_source, cohort_scope, cohort_target_id, \
                pqc_key_id, \
                shard_key, \
                scrub_ner_ran, scrub_applied_trace_level, scrub_model_digest, \
                admitted_at\
                ) VALUES (\
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, \
                ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, \
                ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, \
                ?38, ?39, ?40, ?41\
                ) ON CONFLICT (shard_key, agent_id_hash, trace_id, thought_id, \
                event_type, attempt_index, ts) DO NOTHING";

                {
                    let mut stmt = tx.prepare(SQL)?;
                    for row in &owned {
                        let (audit_seq, audit_hash, audit_sig): (
                            Option<i64>,
                            Option<String>,
                            Option<String>,
                        ) = if row.event_type == ReasoningEventType::ActionResult {
                            let seq = row
                                .payload
                                .get("audit_sequence_number")
                                .and_then(|v| v.as_i64());
                            let hash = row
                                .payload
                                .get("audit_entry_hash")
                                .and_then(|v| v.as_str())
                                .map(str::to_owned);
                            let sig = row
                                .payload
                                .get("audit_signature")
                                .and_then(|v| v.as_str())
                                .map(str::to_owned);
                            (seq, hash, sig)
                        } else {
                            (None, None, None)
                        };

                        let payload_text =
                            serde_json::to_string(&serde_json::Value::Object(row.payload.clone()))
                                .map_err(|e| {
                                    rusqlite::Error::ToSqlConversionFailure(Box::new(
                                        std::io::Error::new(std::io::ErrorKind::InvalidData, e),
                                    ))
                                })?;

                        let attempt_index_i64 = i64::from(row.attempt_index);
                        // #226 — app-level dedup shard (V094). Same FNV the
                        // postgres path binds; a true duplicate maps to the same
                        // shard and still collides on the sharded UNIQUE index.
                        let shard_key = i64::from(super::decompose::trace_dedup_shard_key(row));

                        let params: [SqlValue; 41] = [
                            SqlValue::Text(row.trace_id.clone()),
                            SqlValue::Text(row.thought_id.clone()),
                            opt_text(row.task_id.as_deref()),
                            opt_text(row.step_point.as_deref()),
                            SqlValue::Text(row.event_type.as_str().to_owned()),
                            SqlValue::Integer(attempt_index_i64),
                            SqlValue::Text(row.ts.to_rfc3339()),
                            opt_text(row.agent_name.as_deref()),
                            SqlValue::Text(row.agent_id_hash.clone()),
                            opt_text(row.cognitive_state.as_deref()),
                            SqlValue::Text(trace_level_str(row.trace_level).to_owned()),
                            SqlValue::Text(payload_text),
                            opt_int(row.cost_llm_calls),
                            opt_int(row.cost_tokens),
                            opt_real(row.cost_usd),
                            SqlValue::Text(row.signature.clone()),
                            SqlValue::Text(row.signing_key_id.clone()),
                            SqlValue::Integer(i64::from(row.signature_verified)),
                            SqlValue::Text(row.schema_version.clone()),
                            SqlValue::Integer(i64::from(row.pii_scrubbed)),
                            opt_i64(audit_seq),
                            opt_text(audit_hash.as_deref()),
                            opt_text(audit_sig.as_deref()),
                            opt_text(row.original_content_hash.as_deref()),
                            opt_text(row.scrub_key_id.as_deref()),
                            opt_text(
                                row.scrub_timestamp
                                    .as_ref()
                                    .map(|t| t.to_rfc3339())
                                    .as_deref(),
                            ),
                            // v0.3.4 deployment_profile (V006).
                            opt_text(row.agent_role.as_deref()),
                            opt_text(row.agent_template.as_deref()),
                            opt_text(row.deployment_domain.as_deref()),
                            opt_text(row.deployment_type.as_deref()),
                            opt_text(row.deployment_region.as_deref()),
                            opt_text(row.deployment_trust_mode.as_deref()),
                            // v2.0 verification_source (V044, #91).
                            SqlValue::Text(row.verification_source.as_wire_str().to_owned()),
                            // v4.0 cohort_scope + target (V060, #160). NOT
                            // NULL column with DEFAULT 'federation'; we
                            // always pass the row's value (the ingest
                            // pipeline resolved the self-target already).
                            SqlValue::Text(row.cohort_scope.clone()),
                            opt_text(row.cohort_target_id.as_deref()),
                            // CIRISPersist#789 — `signature_ml_dsa_65` and
                            // `pubkey_ml_dsa_65` are NO LONGER written here.
                            //
                            // Both were stored at the wrong cardinality: the
                            // signature is thought-scoped (7,264 distinct across
                            // 106,258 rows) and the pubkey is key-scoped (321),
                            // so the per-event copies were 679 MB of an 898 MB
                            // table. The signature now lives once per thought in
                            // `trace_thought_signatures`, written by
                            // `put_thought_signature`; the pubkey is resolved
                            // from the directory by `pqc_key_id`, which is the
                            // column that stays.
                            opt_text(row.pqc_key_id.as_deref()),
                            // #226 — shard_key (V094).
                            SqlValue::Integer(shard_key),
                            // v32.0.0 (#690, V127) — the scrub TREATMENT claims
                            // (v62.0.5: the scrub signature that once covered them
                            // is retired; the column is no longer written).
                            // SQLite has no BOOLEAN; 0/1 INTEGER is this schema's
                            // convention and `Option<bool>` maps straight onto it.
                            match row.scrub_ner_ran {
                                Some(b) => SqlValue::Integer(i64::from(b)),
                                None => SqlValue::Null,
                            },
                            opt_text(row.scrub_applied_trace_level.as_deref()),
                            opt_text(row.scrub_model_digest.as_deref()),
                            // v32.1.0 (#606) — the batch's admission instant. NOT
                            // `row.admitted_at`: the backend stamps this, so a
                            // caller cannot assert when this node received its
                            // bytes. `ON CONFLICT DO NOTHING` below leaves an
                            // existing row's value alone — a re-delivery is not an
                            // arrival, and letting a replay refresh the instant
                            // would make a stuck producer look live.
                            SqlValue::Text(admitted_at_str.clone()),
                        ];

                        let n = stmt.execute(params_from_iter(params.iter()))?;
                        inserted += n;
                    }
                }

                // CIRISPersist#789 — the thought-scoped signature, written ONCE
                // per thought, in the SAME transaction as the events it covers.
                //
                // Same transaction is the point: a crash between the two writes
                // would leave events whose signature was never stored, and that
                // signature is recoverable from nowhere else.
                //
                // `DO NOTHING` on conflict because the signature is a total
                // function of `thought_id` — every event of a thought carries the
                // same one, so the first write wins and the rest are identical
                // bytes. A DIFFERING signature for one thought would be a
                // producer bug, and it is refused loudly by the V135 backfill's
                // PRIMARY KEY rather than silently overwritten here.
                {
                    let mut sig_stmt = tx.prepare(
                        "INSERT INTO trace_thought_signatures \
                         (thought_id, signature_ml_dsa_65, pqc_key_id) \
                     VALUES (?1, ?2, ?3) \
                     ON CONFLICT (thought_id) DO NOTHING",
                    )?;
                    for row in &owned {
                        // Bound before the call: `as_deref` refuses nothing, so it
                        // does not belong inside a `?`-propagated expression — the
                        // parity gate asks what each call on that path refuses,
                        // and "nothing" is the wrong answer to have to give.
                        let key = row.pqc_key_id.as_deref();
                        let sig = row.signature_ml_dsa_65.as_deref();
                        if let Some(sig) = sig {
                            sig_stmt.execute(rusqlite::params![row.thought_id, sig, key])?;
                        }
                    }
                }

                tx.commit()?;
                Ok(inserted)
            })
            .await
            .map_err(|e| Error::Backend(format!("insert trace_events: {e}")))?;

        Ok(InsertReport {
            inserted,
            conflicted: total.saturating_sub(inserted),
        })
    }

    async fn insert_trace_llm_calls_batch(&self, rows: &[TraceLlmCallRow]) -> Result<usize, Error> {
        if rows.is_empty() {
            return Ok(0);
        }
        let owned: Vec<TraceLlmCallRow> = rows.to_vec();
        let inserted = self
            .write(move |conn| -> Result<usize, rusqlite::Error> {
                let tx = write_tx(conn)?;
                let mut inserted = 0usize;

                const SQL: &str = "INSERT INTO trace_llm_calls (\
                trace_id, thought_id, task_id, parent_event_id, parent_event_type, \
                parent_attempt_index, attempt_index, ts, duration_ms, handler_name, \
                service_name, model, base_url, response_model, prompt_tokens, \
                completion_tokens, prompt_bytes, completion_bytes, cost_usd, status, \
                error_class, attempt_count, retry_count, prompt_hash, prompt, \
                response_text\
                ) VALUES (\
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, \
                ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26\
                )";

                {
                    let mut stmt = tx.prepare(SQL)?;
                    for r in &owned {
                        let params: [SqlValue; 26] = [
                            SqlValue::Text(r.trace_id.clone()),
                            SqlValue::Text(r.thought_id.clone()),
                            opt_text(r.task_id.as_deref()),
                            opt_i64(r.parent_event_id),
                            SqlValue::Text(r.parent_event_type.as_str().to_owned()),
                            SqlValue::Integer(i64::from(r.parent_attempt_index)),
                            SqlValue::Integer(i64::from(r.attempt_index)),
                            SqlValue::Text(r.ts.to_rfc3339()),
                            SqlValue::Real(r.duration_ms),
                            SqlValue::Text(r.handler_name.clone()),
                            SqlValue::Text(r.service_name.clone()),
                            opt_text(r.model.as_deref()),
                            opt_text(r.base_url.as_deref()),
                            opt_text(r.response_model.as_deref()),
                            opt_int(r.prompt_tokens),
                            opt_int(r.completion_tokens),
                            opt_int(r.prompt_bytes),
                            opt_int(r.completion_bytes),
                            opt_real(r.cost_usd),
                            SqlValue::Text(llm_status_str(r.status).to_owned()),
                            opt_text(r.error_class.as_deref()),
                            opt_int(r.attempt_count),
                            opt_int(r.retry_count),
                            opt_text(r.prompt_hash.as_deref()),
                            opt_text(r.prompt.as_deref()),
                            opt_text(r.response_text.as_deref()),
                        ];
                        let n = stmt.execute(params_from_iter(params.iter()))?;
                        inserted += n;
                    }
                }

                tx.commit()?;
                Ok(inserted)
            })
            .await
            .map_err(|e| Error::Backend(format!("insert trace_llm_calls: {e}")))?;
        Ok(inserted)
    }

    async fn run_migrations(&self) -> Result<(), Error> {
        // v62.0.0 (slice E2b) — an EDITION-1 store never reaches here through
        // an open: `open*` deletes it first (`store::edition_upgrade`). A
        // connection handed in some other way that carries edition-1 history
        // is refused by the runner (`MigrationError::EditionOneHistory`).
        //
        // SQLite has no advisory-lock equivalent to postgres's
        // `pg_advisory_lock`; the node is single-writer, and the runner's
        // `CREATE TABLE IF NOT EXISTS` history table covers a second opener.
        //
        // v3.12.x (CIRISPersist#156) — the migration-timing diagnostic
        // (silently no-ops without the env var). See
        // `crate::store::migration_timing` for the format.
        self.write(
            move |conn| -> Result<(), crate::store::migration_runner::MigrationError> {
                crate::store::sqlite_temp::use_a_temporary_directory(conn);
                let timing =
                    crate::store::migration_timing::MigrationTiming::from_run("sqlite", || {
                        // v62.0.0 (P6) — persist's runner; the instant is
                        // the caller's (the Clock seam wires it).
                        migrate_in_pieces(conn)
                    })?;
                crate::store::migration_timing::append(&timing);
                Ok(())
            },
        )
        .await
        .map_err(|e| Error::Migration {
            sqlstate: None,
            detail: format!("sqlite migrations: {e}"),
        })?;

        // #226 (V094) — backfill shard_key for legacy rows, before the
        // engine serves any write. See `backfill_trace_dedup_shard_keys`.
        self.backfill_trace_dedup_shard_keys().await?;
        // #784 (V163) — every revocation's subject digest, before any read.
        self.backfill_revocation_subject_digests().await?;
        // v62.7.0 (V309; CIRISPersist#1330) — the scan columns of rows held
        // before them, before any read.
        self.backfill_scan_columns().await?;
        // v63.7.0 (V318) — the rooms' membership records held before the index.
        self.fill_room_rows().await?;
        // v62.0.0 (wave G0 v4; CC 2.7.3) — a re-fold interrupted between
        // taking a row out of its typed table and recording why (`refolding`)
        // is repaired before anything serves. One indexed probe when none is.
        // v61 (the canonical's read storm) — planner statistics, last.
        self.plan_statistics_at_open().await;
        Ok(())
    }

    async fn delete_traces_for_agent_id_hash(
        &self,
        agent_id_hash: &str,
    ) -> Result<super::types::ErasureSummary, Error> {
        // v62.0.0 — every trace of the agent erased in ONE transaction, each
        // by the purge's own steps (`sqlite_erase_trace_in_tx`).
        let agent = agent_id_hash.to_owned();
        let ((events, calls), buckets) = self
            .write_erasing(
                move |conn| -> Result<((u64, u64), Vec<String>), rusqlite::Error> {
                    let tx = write_tx(conn)?;
                    let ids: Vec<String> = {
                        let mut stmt = tx.prepare(
                            "SELECT DISTINCT trace_id FROM trace_events WHERE agent_id_hash = ?1",
                        )?;
                        let rows = stmt.query_map([&agent], |r| r.get::<_, String>(0))?;
                        rows.collect::<Result<_, _>>()?
                    };
                    let (mut events, mut calls, mut buckets) = (0u64, 0u64, Vec::new());
                    for id in &ids {
                        let ((e, c), b) = sqlite_erase_trace_in_tx(&tx, id)?;
                        events += e;
                        calls += c;
                        buckets.extend(b);
                    }
                    tx.commit()?;
                    Ok(((events, calls), buckets))
                },
            )
            .await
            .map_err(|e| Error::Backend(format!("delete_traces_for_agent_id_hash: {e}")))?;
        for bucket in buckets {
            let ms = parse_rfc3339(&bucket).timestamp_millis();
            self.scoring_factors_cache.invalidate_write(ms);
            self.repo_stats_cache.invalidate_write(ms);
        }
        Ok(super::types::ErasureSummary {
            trace_events: events,
            trace_llm_calls: calls,
            detection_events_tombstoned: 0,
            erased_at: crate::host::clock::now(),
        })
    }

    async fn fetch_trace_events_page(
        &self,
        after_event_id: i64,
        limit: i64,
        agent_id_hash: Option<&str>,
    ) -> Result<Vec<(i64, TraceEventRow)>, Error> {
        let agent = agent_id_hash.map(str::to_owned);
        self.read(move |conn| -> Result<Vec<(i64, TraceEventRow)>, Error> {
            let cols = "event_id, trace_id, thought_id, task_id, step_point, event_type, \
                        attempt_index, ts, agent_name, agent_id_hash, cognitive_state, \
                        trace_level, payload, cost_llm_calls, cost_tokens, cost_usd, \
                        signature, signing_key_id, signature_verified, schema_version, \
                        pii_scrubbed, audit_sequence_number, audit_entry_hash, \
                        audit_signature, original_content_hash, \
                        scrub_key_id, scrub_timestamp, \
                        scrub_ner_ran, scrub_applied_trace_level, scrub_model_digest, \
                        admitted_at, \
                        agent_role, agent_template, \
                        deployment_domain, deployment_type, deployment_region, \
                        deployment_trust_mode, verification_source, \
                        cohort_scope, cohort_target_id, \
                        (SELECT s.signature_ml_dsa_65 \
                           FROM trace_thought_signatures s \
                          WHERE s.thought_id = trace_events.thought_id \
                            AND trace_events.pqc_key_id IS NOT NULL) \
                          AS signature_ml_dsa_65, \
                        (SELECT k.pubkey_ml_dsa_65_base64 \
                           FROM federation_keys k \
                          WHERE k.key_id = trace_events.pqc_key_id) \
                          AS pubkey_ml_dsa_65, \
                        pqc_key_id";
            let (sql, rows) = match agent {
                Some(h) => {
                    let sql = format!(
                        "SELECT {cols} FROM trace_events \
                         WHERE event_id > ?1 AND agent_id_hash = ?2 \
                         ORDER BY event_id ASC LIMIT ?3"
                    );
                    let mut stmt = conn
                        .prepare(&sql)
                        .map_err(|e| Error::Backend(format!("prepare: {e}")))?;
                    let rows = stmt
                        .query_map(
                            rusqlite::params![after_event_id, h, limit],
                            sqlite_row_to_event_row,
                        )
                        .map_err(|e| Error::Backend(format!("query_map: {e}")))?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| Error::Backend(format!("row map: {e}")))?;
                    (sql, rows)
                }
                None => {
                    let sql = format!(
                        "SELECT {cols} FROM trace_events \
                         WHERE event_id > ?1 \
                         ORDER BY event_id ASC LIMIT ?2"
                    );
                    let mut stmt = conn
                        .prepare(&sql)
                        .map_err(|e| Error::Backend(format!("prepare: {e}")))?;
                    let rows = stmt
                        .query_map(
                            rusqlite::params![after_event_id, limit],
                            sqlite_row_to_event_row,
                        )
                        .map_err(|e| Error::Backend(format!("query_map: {e}")))?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| Error::Backend(format!("row map: {e}")))?;
                    (sql, rows)
                }
            };
            let _ = sql; // hold for diagnostics if needed
            Ok(rows)
        })
        .await
    }

    // ─── v8.0.0 — fountain content primitive (CIRISPersist#227) ─────

    async fn put_fountain_content(
        &self,
        manifest: &crate::fountain::FountainManifestV1,
        symbols: &[crate::fountain::FountainSymbolV1],
    ) -> Result<(), Error> {
        super::backend_plan::put_fountain_content_planned(self, manifest, symbols).await
    }

    async fn evict_fountain_content_to_tier(
        &self,
        content_id: &str,
        corpus_kind: &str,
        tier: crate::fountain::FountainTier,
    ) -> Result<u64, Error> {
        let Some(manifest) = self.fountain_manifest_row(content_id, corpus_kind).await? else {
            return Ok(0);
        };
        let keep = tier.keep_count(&manifest) as i64;
        let content_id = content_id.to_owned();
        let evicted = self
            .write(move |conn| -> Result<u64, rusqlite::Error> {
                // Keep the lowest retention_priority (keep-longest), symbol_id
                // ASC tie-break; evict the rest.
                let n = conn.execute(
                    "DELETE FROM content_symbols \
                 WHERE content_id = ?1 AND symbol_id IN ( \
                   SELECT symbol_id FROM ( \
                     SELECT symbol_id, ROW_NUMBER() OVER ( \
                       ORDER BY retention_priority ASC, symbol_id ASC) AS rn \
                     FROM content_symbols WHERE content_id = ?1 \
                   ) WHERE rn > ?2 )",
                    rusqlite::params![content_id, keep],
                )?;
                Ok(n as u64)
            })
            .await
            .map_err(|e| Error::Backend(format!("evict_fountain_content_to_tier: {e}")))?;
        Ok(evicted)
    }

    async fn evict_fountain_content_hard_delete(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<u64, Error> {
        // Manifest stays (EnvelopeOnly provenance); unknown content ⇒ no-op.
        if self
            .fountain_manifest_row(content_id, corpus_kind)
            .await?
            .is_none()
        {
            return Ok(0);
        }
        let content_id = content_id.to_owned();
        let dropped = self
            .write_erasing(move |conn| -> Result<u64, rusqlite::Error> {
                // Drop ALL symbols — never consults retention_priority (N5:
                // revocation dominates rarity; the §8.1.11.3 deletion-SLA wins).
                let n = conn.execute(
                    "DELETE FROM content_symbols WHERE content_id = ?1",
                    rusqlite::params![content_id],
                )?;
                Ok(n as u64)
            })
            .await
            .map_err(|e| Error::Backend(format!("evict_fountain_content_hard_delete: {e}")))?;
        Ok(dropped)
    }

    async fn get_fountain_content(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<Option<crate::fountain::FountainContent>, Error> {
        let Some(manifest) = self.fountain_manifest_row(content_id, corpus_kind).await? else {
            return Ok(None);
        };
        let content_id_owned = content_id.to_owned();
        let symbols = self
            .read(
                move |conn| -> Result<Vec<crate::fountain::FountainSymbolV1>, rusqlite::Error> {
                    let mut stmt = conn.prepare(
                        "SELECT content_id, symbol_id, retention_priority, symbol_bytes \
                 FROM content_symbols WHERE content_id = ?1 ORDER BY symbol_id ASC",
                    )?;
                    let rows = stmt
                        .query_map(rusqlite::params![content_id_owned], |row| {
                            let cid: String = row.get(0)?;
                            let sym_id: i64 = row.get(1)?;
                            let priority: i64 = row.get(2)?;
                            let bytes: Vec<u8> = row.get(3)?;
                            Ok((cid, sym_id, priority, bytes))
                        })?
                        .collect::<Result<Vec<_>, _>>()?;
                    let mut out = Vec::with_capacity(rows.len());
                    for (cid, sym_id, priority, bytes) in rows {
                        out.push(crate::fountain::FountainSymbolV1 {
                            content_id: cid,
                            symbol_id: u32::try_from(sym_id)
                                .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, sym_id))?,
                            retention_priority: u8::try_from(priority).map_err(|_| {
                                rusqlite::Error::IntegralValueOutOfRange(2, priority)
                            })?,
                            symbol_bytes: bytes,
                        });
                    }
                    Ok(out)
                },
            )
            .await
            .map_err(|e| Error::Backend(format!("read content_symbols: {e}")))?;
        Ok(Some(super::fountain_read::assemble_fountain_content(
            manifest, symbols,
        )?))
    }

    // #227 — publisher-facing held fountain-content enumerator.
    async fn list_held_fountain_content(
        &self,
        publisher_key_id: &str,
    ) -> Result<Vec<crate::fountain::FountainHeldMeta>, Error> {
        let publisher = publisher_key_id.to_owned();
        self.read(
            move |conn| -> Result<Vec<crate::fountain::FountainHeldMeta>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT m.content_id, m.corpus_kind, m.pqc_key_id, \
                        m.original_content_length, m.n_source, m.k_repair, \
                        m.min_viable_symbols, m.symbol_size, m.admitted_at, \
                        (SELECT COUNT(*) FROM content_symbols s \
                         WHERE s.content_id = m.content_id) AS held, \
                        m.envelope \
                 FROM content_manifest m WHERE m.pqc_key_id = ?1 \
                 ORDER BY m.admitted_at DESC, m.content_id ASC",
                )?;
                let rows = stmt
                    .query_map(rusqlite::params![publisher], |row| {
                        let min_viable: i64 = row.get(6)?;
                        let held: i64 = row.get(9)?;
                        let symbol_size = u32::try_from(row.get::<_, i64>(7)?).unwrap_or(0);
                        // cohort_scope: #349 — read from the signed envelope; a
                        // parse fault or a missing key yields None (unscoped).
                        let envelope_text: String = row.get(10)?;
                        let cohort_scope =
                            serde_json::from_str::<serde_json::Value>(&envelope_text)
                                .ok()
                                .and_then(|v| crate::fountain::cohort_scope_from_envelope(&v));
                        Ok(crate::fountain::FountainHeldMeta {
                            content_id: row.get(0)?,
                            corpus_kind: row.get(1)?,
                            pqc_key_id: row.get(2)?,
                            original_content_length: u64::try_from(row.get::<_, i64>(3)?)
                                .unwrap_or(0),
                            n_source: u32::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                            k_repair: u32::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                            min_viable_symbols: u32::try_from(min_viable).unwrap_or(0),
                            symbol_size,
                            held_symbols: u32::try_from(held).unwrap_or(0),
                            content_bytes: u64::try_from(held).unwrap_or(0)
                                * u64::from(symbol_size),
                            cohort_scope,
                            recoverable: held >= min_viable,
                            admitted_at: row.get(8)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            },
        )
        .await
        .map_err(|e| Error::Backend(format!("list_held_fountain_content: {e}")))
    }

    // ─── v13.0.0 — §Q pin-INSTALL surface (CIRISPersist#370) ─────────

    async fn put_installed_storage_budget(
        &self,
        budget: &crate::fountain::storage_contention::InstalledStorageBudget,
    ) -> Result<bool, Error> {
        let revision = i64::try_from(budget.revision)
            .map_err(|_| Error::Backend("storage budget revision exceeds i64".into()))?;
        let scopes = serde_json::to_string(&budget.scopes)
            .map_err(|e| Error::Backend(format!("serialize budget scopes: {e}")))?;
        let pinned_class = serde_json::to_string(&budget.pinned_class)
            .map_err(|e| Error::Backend(format!("serialize budget pinned_class: {e}")))?;
        let node_id = budget.node_id.clone();
        let epoch_id = budget.epoch_id.clone();
        let wire_json = budget.wire_json.clone();
        let installed_at = budget.installed_at.to_rfc3339();
        self.write(move |conn| -> Result<bool, rusqlite::Error> {
            // §Q B3 anti-rollback, ATOMIC at the row: the DO UPDATE only
            // fires when the incoming revision is STRICTLY higher;
            // changed-rows == 0 ⇒ refused (the Engine surfaces
            // RevisionRollback). Identical semantics to the PG dialect.
            let n = conn.execute(
                "INSERT INTO storage_budget_installed (\
                     node_id, revision, epoch_id, scopes, pinned_class, wire, installed_at\
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7) \
                 ON CONFLICT (node_id) DO UPDATE SET \
                     revision = excluded.revision, \
                     epoch_id = excluded.epoch_id, \
                     scopes = excluded.scopes, \
                     pinned_class = excluded.pinned_class, \
                     wire = excluded.wire, \
                     installed_at = excluded.installed_at \
                 WHERE storage_budget_installed.revision < excluded.revision",
                rusqlite::params![
                    node_id,
                    revision,
                    epoch_id,
                    scopes,
                    pinned_class,
                    wire_json,
                    installed_at
                ],
            )?;
            Ok(n > 0)
        })
        .await
        .map_err(|e| Error::Backend(format!("put_installed_storage_budget: {e}")))
    }

    async fn get_installed_storage_budget(
        &self,
        node_id: &str,
    ) -> Result<Option<crate::fountain::storage_contention::InstalledStorageBudget>, Error> {
        let node_id = node_id.to_owned();
        let row = self
            .read(
                move |conn| -> Result<Option<InstalledBudgetColumns>, rusqlite::Error> {
                    let mut stmt = conn.prepare(
                "SELECT node_id, revision, epoch_id, scopes, pinned_class, wire, installed_at \
                 FROM storage_budget_installed WHERE node_id = ?1",
            )?;
                    let mut rows =
                        stmt.query_map(rusqlite::params![node_id], sqlite_installed_budget_row)?;
                    rows.next().transpose()
                },
            )
            .await
            .map_err(|e| Error::Backend(format!("get_installed_storage_budget: {e}")))?;
        row.map(decode_installed_storage_budget).transpose()
    }

    async fn list_installed_storage_budgets(
        &self,
    ) -> Result<Vec<crate::fountain::storage_contention::InstalledStorageBudget>, Error> {
        let rows = self
            .read(
                move |conn| -> Result<Vec<InstalledBudgetColumns>, rusqlite::Error> {
                    let mut stmt = conn.prepare(
                "SELECT node_id, revision, epoch_id, scopes, pinned_class, wire, installed_at \
                 FROM storage_budget_installed ORDER BY node_id ASC",
            )?;
                    let rows = stmt
                        .query_map([], sqlite_installed_budget_row)?
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(rows)
                },
            )
            .await
            .map_err(|e| Error::Backend(format!("list_installed_storage_budgets: {e}")))?;
        rows.into_iter()
            .map(decode_installed_storage_budget)
            .collect()
    }

    // #227 (residual) — consent-decay clock enumerator (disk-independent).
    async fn list_fountain_decay_candidates(
        &self,
    ) -> Result<Vec<crate::fountain::FountainDecayCandidate>, Error> {
        self.read(
            move |conn| -> Result<Vec<crate::fountain::FountainDecayCandidate>, Error> {
                let mut stmt = conn
                    .prepare(
                        "SELECT content_id, corpus_kind, envelope, admitted_at \
                     FROM content_manifest",
                    )
                    .map_err(|e| Error::Backend(format!("list_fountain_decay_candidates: {e}")))?;
                let rows = stmt
                    .query_map([], |row| {
                        let content_id: String = row.get(0)?;
                        let corpus_kind: String = row.get(1)?;
                        let envelope_text: String = row.get(2)?;
                        let admitted_at_text: String = row.get(3)?;
                        Ok((content_id, corpus_kind, envelope_text, admitted_at_text))
                    })
                    .map_err(|e| Error::Backend(format!("list_fountain_decay_candidates: {e}")))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| Error::Backend(format!("list_fountain_decay_candidates: {e}")))?;
                let mut out = Vec::with_capacity(rows.len());
                for (content_id, corpus_kind, envelope_text, admitted_at_text) in rows {
                    let envelope: serde_json::Value = serde_json::from_str(&envelope_text)
                        .map_err(|e| Error::Backend(format!("decay candidate envelope: {e}")))?;
                    let admitted_at = chrono::DateTime::parse_from_rfc3339(&admitted_at_text)
                        .map_err(|e| Error::Backend(format!("decay candidate admitted_at: {e}")))?
                        .with_timezone(&chrono::Utc);
                    out.push(crate::fountain::FountainDecayCandidate {
                        content_id,
                        corpus_kind,
                        envelope,
                        admitted_at,
                    });
                }
                Ok(out)
            },
        )
        .await
    }

    // ─── v8.3.0 — §19.7 inter-object aggregation (CIRISPersist#230) ──

    async fn put_aggregated_tier(
        &self,
        manifest: &crate::fountain::FountainManifestV1,
        symbols: &[crate::fountain::FountainSymbolV1],
        agg: &crate::fountain::AggregationMetaV1,
        aggregated_at_unix_ms: i64,
    ) -> Result<(), Error> {
        super::backend_plan::put_aggregated_tier_planned(
            self,
            manifest,
            symbols,
            agg,
            aggregated_at_unix_ms,
        )
        .await
    }

    async fn get_aggregation(
        &self,
        aggregate_content_id: &str,
    ) -> Result<Option<crate::fountain::AggregationRecordV1>, Error> {
        let aggregate_content_id = aggregate_content_id.to_owned();
        let row = self
            .read(
                move |conn| -> Result<Option<RawAggregationRow>, rusqlite::Error> {
                    conn.query_row(
                "SELECT aggregate_content_id, source_corpus_kind, aggregation_level, fan_in, \
                 member_commitment, aggregation_meta, aggregated_at_unix_ms \
                 FROM content_aggregation WHERE aggregate_content_id = ?1",
                rusqlite::params![aggregate_content_id],
                Self::raw_aggregation_row,
            )
            .optional()
                },
            )
            .await
            .map_err(|e| Error::Backend(format!("read content_aggregation: {e}")))?;
        row.map(Self::aggregation_record_from_raw).transpose()
    }

    async fn list_aggregations_at_level(
        &self,
        level: i64,
        limit: i64,
    ) -> Result<Vec<crate::fountain::AggregationRecordV1>, Error> {
        let limit = limit.max(0);
        let rows = self
            .read(
                move |conn| -> Result<Vec<RawAggregationRow>, rusqlite::Error> {
                    let mut stmt = conn.prepare(
                "SELECT aggregate_content_id, source_corpus_kind, aggregation_level, fan_in, \
                 member_commitment, aggregation_meta, aggregated_at_unix_ms \
                 FROM content_aggregation WHERE aggregation_level = ?1 \
                 ORDER BY aggregated_at_unix_ms ASC, aggregate_content_id ASC LIMIT ?2",
            )?;
                    let out = stmt
                        .query_map(rusqlite::params![level, limit], Self::raw_aggregation_row)?
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(out)
                },
            )
            .await
            .map_err(|e| Error::Backend(format!("list content_aggregation: {e}")))?;
        rows.into_iter()
            .map(Self::aggregation_record_from_raw)
            .collect()
    }
}

/// v8.3.0 (CIRISPersist#230) — raw `content_aggregation` row carrier
/// (avoids a tuple closure return; `aggregation_meta` stays opaque bytes).
struct RawAggregationRow {
    aggregate_content_id: String,
    source_corpus_kind: String,
    aggregation_level: i64,
    fan_in: i64,
    member_commitment: String,
    aggregation_meta: Vec<u8>,
    aggregated_at_unix_ms: i64,
}

// ─── Pipeline read+write surface (v1.5.8, CIRISPersist#57) ─────────
//
// Inherent methods on `SqliteBackend` for reading + writing the V023
// pipeline TEXT-as-JSON columns (`extracted_features`,
// `classifications`). Mirrors `PostgresBackend`'s v0.6.0-α5 read
// surface (postgres.rs read_features / read_classifications) and adds
// public write methods so the agent's AdaptiveFilter output can
// round-trip through persist without leaning on the internal pipeline
// classify-stage UPDATE.
//
// V023 stores all three columns as nullable TEXT (vs. PG JSONB). The
// json1 extension reads TEXT as JSON natively; on decode we go
// through `serde_json::from_str` rather than tokio-postgres'
// JSONB→serde_json::Value decode. Wire shape matches PG byte-for-byte.

impl SqliteBackend {
    /// #226 (V094) — assign `shard_key` to legacy `trace_events` rows that
    /// predate the sharded dedup index (their `shard_key` is `NULL`).
    ///
    /// Computes the byte-identical FNV shard the insert path binds
    /// ([`super::decompose::trace_dedup_shard_key_parts`]) so a
    /// post-migration re-ingest of the same trace still collides on the
    /// V094 `trace_events_dedup_sharded` UNIQUE index — dedup semantics are
    /// preserved across the migration, not just for new rows.
    ///
    /// Idempotent + batched. The V094 `trace_events_shard_backfill` partial
    /// index makes the `WHERE shard_key IS NULL` probe O(1) and empties as
    /// this runs; every new insert writes a non-`NULL` shard, so after the
    /// one-time backfill this is a near-free empty-index probe on each boot.
    /// Runs inside `run_migrations`, BEFORE the engine serves any write.
    /// v52.0.0 (CIRISPersist#784, V163) — fill `revoked_key_sha256_ed25519_raw`
    /// on revocations written before the column existed. SQLite has no
    /// SHA-256, so V163 could not; the connection's registered
    /// [`crate::federation::key_digest::SQLITE_FN`] can. Every such row names a
    /// held key (V004's FK held until V163). A row left without a digest is
    /// invisible to every reader, which key on it, so the open is REFUSED
    /// rather than served with a revocation nobody can see.
    async fn backfill_revocation_subject_digests(&self) -> Result<(), Error> {
        let left = self
            .write(move |conn| -> Result<i64, rusqlite::Error> {
                conn.execute(
                    &format!(
                        "UPDATE federation_revocations \
                            SET revoked_key_sha256_ed25519_raw = \
                                (SELECT {f}(k.pubkey_ed25519_base64) FROM federation_keys k \
                                  WHERE k.key_id = federation_revocations.revoked_key_id) \
                          WHERE revoked_key_sha256_ed25519_raw IS NULL",
                        f = crate::federation::key_digest::SQLITE_FN
                    ),
                    [],
                )?;
                conn.query_row(
                    "SELECT COUNT(*) FROM federation_revocations \
                      WHERE revoked_key_sha256_ed25519_raw IS NULL",
                    [],
                    |r| r.get(0),
                )
            })
            .await
            .map_err(|e| Error::Migration {
                sqlstate: None,
                detail: format!("V163 revocation subject backfill: {e}"),
            })?;
        if left != 0 {
            return Err(Error::Migration {
                sqlstate: None,
                detail: format!(
                    "V163: {left} revocation(s) name no held key with a decodable Ed25519 \
                     pubkey, so their subject digest cannot be computed; every revocation \
                     reader keys on it (CIRISPersist#784)"
                ),
            });
        }
        Ok(())
    }

    /// v62.7.0 (V309; CIRISPersist#1330) — read every statement held before
    /// the V309 columns for them and for its attached-head name
    /// ([`crate::federation::edition2::index_reads::backfill_sqlite`]).
    /// Idempotent and batched; one empty partial-index probe once done.
    async fn backfill_scan_columns(&self) -> Result<(), Error> {
        self.write(crate::federation::edition2::index_reads::backfill_sqlite)
            .await
            .map(|_| ())
            .map_err(|e| Error::Migration {
                sqlstate: None,
                detail: format!("V309 scan-column backfill: {e}"),
            })
    }

    /// v63.7.0 (V318) — index the rooms' membership records held before it
    /// ([`crate::federation::edition2::index_reads::fill_room_rows_sqlite`]).
    async fn fill_room_rows(&self) -> Result<(), Error> {
        self.write(crate::federation::edition2::index_reads::fill_room_rows_sqlite)
            .await
            .map(|_| ())
            .map_err(|e| Error::Migration {
                sqlstate: None,
                detail: format!("V318 room-row fill: {e}"),
            })
    }

    async fn backfill_trace_dedup_shard_keys(&self) -> Result<(), Error> {
        const BATCH: i64 = 5_000;
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            loop {
                // Collect a batch of rows still needing a shard.
                let batch: Vec<(i64, Option<String>, String, String, String, i64)> = {
                    let mut stmt = conn.prepare(
                        "SELECT event_id, agent_id_hash, trace_id, thought_id, \
                         event_type, attempt_index \
                         FROM trace_events WHERE shard_key IS NULL LIMIT ?1",
                    )?;
                    let rows = stmt.query_map([BATCH], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, i64>(5)?,
                        ))
                    })?;
                    rows.collect::<Result<Vec<_>, _>>()?
                };
                if batch.is_empty() {
                    break;
                }
                let tx = write_tx(conn)?;
                {
                    let mut up =
                        tx.prepare("UPDATE trace_events SET shard_key = ?1 WHERE event_id = ?2")?;
                    for (
                        event_id,
                        agent_id_hash,
                        trace_id,
                        thought_id,
                        event_type,
                        attempt_index,
                    ) in &batch
                    {
                        let shard = i64::from(super::decompose::trace_dedup_shard_key_parts(
                            agent_id_hash.as_deref().unwrap_or(""),
                            trace_id,
                            thought_id,
                            event_type,
                            u32::try_from(*attempt_index).unwrap_or(0),
                        ));
                        up.execute(rusqlite::params![shard, event_id])?;
                    }
                }
                tx.commit()?;
            }
            Ok(())
        })
        .await
        .map_err(|e| Error::Backend(format!("backfill trace shard_key: {e}")))?;
        Ok(())
    }

    /// v8.0.0 (CIRISPersist#227) — read the `content_manifest` row for
    /// `(content_id, corpus_kind)` back into a
    /// [`FountainManifestV1`](crate::fountain::FountainManifestV1).
    /// Shared by the fountain evict + read trait methods. `Ok(None)` when
    /// there is no manifest.
    async fn fountain_manifest_row(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<Option<crate::fountain::FountainManifestV1>, Error> {
        let content_id = content_id.to_owned();
        let corpus_kind = corpus_kind.to_owned();
        // Raw row carrier — avoids a 13-tuple closure return (clippy
        // `type_complexity`). Field-for-field with the SELECT below.
        struct RawManifestRow {
            content_id: String,
            corpus_kind: String,
            manifest_version: i64,
            n_source: i64,
            k_repair: i64,
            symbol_size: i64,
            original_content_length: i64,
            min_viable: i64,
            symbol_hashes_text: String,
            envelope_text: String,
            signature: String,
            signature_ml_dsa_65: String,
            pqc_key_id: String,
        }
        let row = self
            .read(
                move |conn| -> Result<Option<RawManifestRow>, rusqlite::Error> {
                    conn.query_row(
                        "SELECT content_id, corpus_kind, manifest_version, n_source, k_repair, \
                 symbol_size, original_content_length, min_viable_symbols, \
                 symbol_hashes, envelope, signature, signature_ml_dsa_65, pqc_key_id \
                 FROM content_manifest WHERE content_id = ?1 AND corpus_kind = ?2",
                        rusqlite::params![content_id, corpus_kind],
                        |r| {
                            Ok(RawManifestRow {
                                content_id: r.get(0)?,
                                corpus_kind: r.get(1)?,
                                manifest_version: r.get(2)?,
                                n_source: r.get(3)?,
                                k_repair: r.get(4)?,
                                symbol_size: r.get(5)?,
                                original_content_length: r.get(6)?,
                                min_viable: r.get(7)?,
                                symbol_hashes_text: r.get(8)?,
                                envelope_text: r.get(9)?,
                                signature: r.get(10)?,
                                signature_ml_dsa_65: r.get(11)?,
                                pqc_key_id: r.get(12)?,
                            })
                        },
                    )
                    .optional()
                },
            )
            .await
            .map_err(|e| Error::Backend(format!("read content_manifest: {e}")))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let symbol_hashes: Vec<String> = serde_json::from_str(&row.symbol_hashes_text)
            .map_err(|e| Error::Backend(format!("parse symbol_hashes: {e}")))?;
        let envelope: serde_json::Value = serde_json::from_str(&row.envelope_text)
            .map_err(|e| Error::Backend(format!("parse envelope: {e}")))?;
        Ok(Some(crate::fountain::FountainManifestV1 {
            content_id: row.content_id,
            corpus_kind: row.corpus_kind,
            manifest_version: u16::try_from(row.manifest_version)
                .map_err(|_| Error::Backend("manifest_version out of u16 range".into()))?,
            n_source: u32::try_from(row.n_source)
                .map_err(|_| Error::Backend("n_source out of u32 range".into()))?,
            k_repair: u32::try_from(row.k_repair)
                .map_err(|_| Error::Backend("k_repair out of u32 range".into()))?,
            symbol_size: u32::try_from(row.symbol_size)
                .map_err(|_| Error::Backend("symbol_size out of u32 range".into()))?,
            original_content_length: u64::try_from(row.original_content_length)
                .map_err(|_| Error::Backend("original_content_length out of u64 range".into()))?,
            min_viable_symbols: u32::try_from(row.min_viable)
                .map_err(|_| Error::Backend("min_viable_symbols out of u32 range".into()))?,
            symbol_hashes,
            envelope,
            signature: row.signature,
            signature_ml_dsa_65: row.signature_ml_dsa_65,
            pqc_key_id: row.pqc_key_id,
        }))
    }

    /// v8.3.0 (CIRISPersist#230) — `content_aggregation` rusqlite row →
    /// [`RawAggregationRow`]. `aggregation_meta` is read as opaque bytes.
    fn raw_aggregation_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawAggregationRow> {
        Ok(RawAggregationRow {
            aggregate_content_id: r.get(0)?,
            source_corpus_kind: r.get(1)?,
            aggregation_level: r.get(2)?,
            fan_in: r.get(3)?,
            member_commitment: r.get(4)?,
            aggregation_meta: r.get(5)?,
            aggregated_at_unix_ms: r.get(6)?,
        })
    }

    /// v8.3.0 (CIRISPersist#230) — [`RawAggregationRow`] →
    /// [`AggregationRecordV1`](crate::fountain::AggregationRecordV1).
    fn aggregation_record_from_raw(
        row: RawAggregationRow,
    ) -> Result<crate::fountain::AggregationRecordV1, Error> {
        Ok(crate::fountain::AggregationRecordV1 {
            aggregate_content_id: row.aggregate_content_id,
            source_corpus_kind: row.source_corpus_kind,
            aggregation_level: u64::try_from(row.aggregation_level)
                .map_err(|_| Error::Backend("aggregation_level out of u64 range".into()))?,
            fan_in: u64::try_from(row.fan_in)
                .map_err(|_| Error::Backend("fan_in out of u64 range".into()))?,
            member_commitment: row.member_commitment,
            aggregation_meta: row.aggregation_meta,
            aggregated_at_unix_ms: row.aggregated_at_unix_ms,
        })
    }

    /// v1.5.8 (CIRISPersist#57) — SQLite parity for
    /// `read_classifications`. Read per-component classification matches
    /// for a `(trace_id, thought_id)` pair from
    /// `trace_events.classifications` (V023 column).
    ///
    /// Returns an empty vec when:
    /// - The trace/thought pair has no rows, OR
    /// - The pipeline hasn't yet run (`classifications IS NULL`).
    ///
    /// Outer vec is per-component (in the order the pipeline classify
    /// stage emitted); inner vec is per-match within that component.
    #[cfg(feature = "classify")]
    pub async fn read_classifications(
        &self,
        trace_id: &str,
        thought_id: &str,
    ) -> Result<Vec<Vec<crate::pipeline::classify::ContentClassMatch>>, Error> {
        let trace_id = trace_id.to_owned();
        let thought_id = thought_id.to_owned();
        let row_opt = self
            .read(move |conn| -> Result<Option<String>, rusqlite::Error> {
                conn.query_row(
                    "SELECT classifications \
                     FROM trace_events \
                     WHERE trace_id = ?1 AND thought_id = ?2 \
                       AND classifications IS NOT NULL \
                     LIMIT 1",
                    rusqlite::params![trace_id, thought_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()
            })
            .await
            .map_err(|e| Error::Backend(format!("read_classifications: {e}")))?;
        match row_opt {
            None => Ok(Vec::new()),
            Some(text) => {
                let parsed: Vec<Vec<crate::pipeline::classify::ContentClassMatch>> =
                    serde_json::from_str(&text)
                        .map_err(|e| Error::Backend(format!("classifications TEXT decode: {e}")))?;
                Ok(parsed)
            }
        }
    }

    /// v1.5.8 (CIRISPersist#57) — write the V023 `classifications`
    /// column for a `(trace_id, thought_id)` pair. Public write path
    /// for the agent's AdaptiveFilter output → persist round-trip.
    ///
    /// Caller contract: "set this if the row exists." If no
    /// `trace_events` row matches `(trace_id, thought_id)`, the UPDATE
    /// affects 0 rows and we return `Ok(())` (matches the canonical
    /// pipeline classify-stage UPDATE semantics on PG — the row must
    /// already be in the table; this method does not insert).
    #[cfg(feature = "classify")]
    pub async fn write_classifications(
        &self,
        trace_id: &str,
        thought_id: &str,
        classifications: &Vec<Vec<crate::pipeline::classify::ContentClassMatch>>,
    ) -> Result<(), Error> {
        let cls_json = serde_json::to_string(classifications)
            .map_err(|e| Error::Backend(format!("write_classifications encode: {e}")))?;
        let trace_id = trace_id.to_owned();
        let thought_id = thought_id.to_owned();
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "UPDATE trace_events \
                 SET classifications = ?1 \
                 WHERE trace_id = ?2 AND thought_id = ?3",
                rusqlite::params![cls_json, trace_id, thought_id],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| Error::Backend(format!("write_classifications: {e}")))?;
        Ok(())
    }
}

// ─── Helpers ───────────────────────────────────────────────────────

/// #370 — raw `storage_budget_installed` column tuple
/// (`node_id, revision, epoch_id, scopes, pinned_class, wire, installed_at`).
type InstalledBudgetColumns = (String, i64, String, String, String, String, String);

/// #370 — map one `storage_budget_installed` row to its raw column tuple
/// (`node_id, revision, epoch_id, scopes, pinned_class, wire, installed_at`).
fn sqlite_installed_budget_row(
    row: &rusqlite::Row<'_>,
) -> Result<InstalledBudgetColumns, rusqlite::Error> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ))
}

/// #370 — decode the raw column tuple into an
/// [`InstalledStorageBudget`](crate::fountain::storage_contention::InstalledStorageBudget).
fn decode_installed_storage_budget(
    (node_id, revision, epoch_id, scopes, pinned_class, wire, installed_at): InstalledBudgetColumns,
) -> Result<crate::fountain::storage_contention::InstalledStorageBudget, Error> {
    Ok(
        crate::fountain::storage_contention::InstalledStorageBudget {
            node_id,
            revision: u64::try_from(revision)
                .map_err(|_| Error::Backend("installed budget revision negative".into()))?,
            epoch_id,
            scopes: serde_json::from_str(&scopes)
                .map_err(|e| Error::Backend(format!("decode budget scopes: {e}")))?,
            pinned_class: serde_json::from_str(&pinned_class)
                .map_err(|e| Error::Backend(format!("decode budget pinned_class: {e}")))?,
            wire_json: wire,
            installed_at: chrono::DateTime::parse_from_rfc3339(&installed_at)
                .map_err(|e| Error::Backend(format!("decode budget installed_at: {e}")))?
                .with_timezone(&chrono::Utc),
        },
    )
}

/// #377 — decode one `canonical_role_withdrawal` row (V095) into a
/// [`CanonicalWithdrawal`](crate::federation::CanonicalWithdrawal). Column order:
/// `key_id, withdrawn_at, authority_decision_digest, superseded_by,
/// persist_row_hash`.
fn sqlite_row_to_canonical_withdrawal(
    row: &rusqlite::Row<'_>,
) -> Result<crate::federation::CanonicalWithdrawal, rusqlite::Error> {
    let withdrawn_at_text: String = row.get(1)?;
    let withdrawn_at = chrono::DateTime::parse_from_rfc3339(&withdrawn_at_text)
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
        })?
        .with_timezone(&chrono::Utc);
    Ok(crate::federation::CanonicalWithdrawal {
        key_id: row.get(0)?,
        withdrawn_at,
        authority_decision_digest: row.get(2)?,
        superseded_by: row.get(3)?,
        persist_row_hash: row.get(4)?,
    })
}

/// v16.0.0 (#424) — SQLite row → the generic V104 [`RoleWithdrawal`]
/// (`role, key_id, withdrawn_at, authority_decision_digest, superseded_by,
/// persist_row_hash` column order).
///
/// [`RoleWithdrawal`]: crate::federation::admission::RoleWithdrawal
fn sqlite_row_to_role_withdrawal(
    row: &rusqlite::Row<'_>,
) -> Result<crate::federation::admission::RoleWithdrawal, rusqlite::Error> {
    let withdrawn_at_text: String = row.get(2)?;
    let withdrawn_at = chrono::DateTime::parse_from_rfc3339(&withdrawn_at_text)
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
        })?
        .with_timezone(&chrono::Utc);
    Ok(crate::federation::admission::RoleWithdrawal {
        role: row.get(0)?,
        key_id: row.get(1)?,
        withdrawn_at,
        authority_decision_digest: row.get(3)?,
        superseded_by: row.get(4)?,
        persist_row_hash: row.get(5)?,
    })
}

fn opt_text(v: Option<&str>) -> SqlValue {
    match v {
        Some(s) => SqlValue::Text(s.to_owned()),
        None => SqlValue::Null,
    }
}

fn opt_int(v: Option<i32>) -> SqlValue {
    match v {
        Some(i) => SqlValue::Integer(i64::from(i)),
        None => SqlValue::Null,
    }
}

fn opt_i64(v: Option<i64>) -> SqlValue {
    match v {
        Some(i) => SqlValue::Integer(i),
        None => SqlValue::Null,
    }
}

fn opt_real(v: Option<f64>) -> SqlValue {
    match v {
        Some(f) => SqlValue::Real(f),
        None => SqlValue::Null,
    }
}

fn trace_level_str(t: crate::schema::TraceLevel) -> &'static str {
    match t {
        crate::schema::TraceLevel::Generic => "generic",
        crate::schema::TraceLevel::Detailed => "detailed",
        crate::schema::TraceLevel::FullTraces => "full_traces",
    }
}

fn llm_status_str(s: crate::schema::LlmCallStatus) -> &'static str {
    match s {
        crate::schema::LlmCallStatus::Ok => "ok",
        crate::schema::LlmCallStatus::Timeout => "timeout",
        crate::schema::LlmCallStatus::RateLimited => "rate_limited",
        crate::schema::LlmCallStatus::ModelNotAvailable => "model_not_available",
        crate::schema::LlmCallStatus::InstructorRetry => "instructor_retry",
        crate::schema::LlmCallStatus::OtherError => "other_error",
    }
}

// ─── FederationDirectory impl (v0.2.0) ─────────────────────────────
//
// SQLite-backed federation directory. Same logical surface as the
// memory + postgres backends; differences are sqlite-isms:
//   - Timestamps are TEXT (RFC 3339) — chrono's ToSql/FromSql via the
//     rusqlite chrono feature handles this transparently.
//   - JSONB → TEXT — we serialize the Value before INSERT and parse
//     on read.
//   - BLOB columns for original_content_hash + scrub_signature take
//     raw bytes; the wire shape uses hex/base64 strings, decoded at
//     the persist boundary.
//   - UUID columns are TEXT — rusqlite passes UUID strings as TEXT.

impl SqliteBackend {
    /// v31.4.0 (CIRISPersist#682) — allocate THIS node's next admission
    /// position on `federation_keys` (V126).
    ///
    /// Every door that inserts a key row calls this, so the three of them
    /// cannot drift: `seed_genesis_accord_holders`, `put_public_key`,
    /// `add_peer_record`.
    ///
    /// The value is **not** the producer's `scrub_timestamp`. That is their
    /// assertion about when they signed, and a record signed in January,
    /// replicated late and admitted here in February, would sort under January
    /// — behind every consumer whose cursor has passed it, permanently (#682).
    /// It is not the bare wall clock either: a backward step (NTP correction,
    /// VM restore) would stamp a later row below a position already handed out,
    /// and `> since` would skip it just as permanently. So it is allocated
    /// strictly after the last position issued; see
    /// [`monotonic_admission_instant`](crate::federation::types::monotonic_admission_instant).
    ///
    /// **The MAX is taken over [`KEY_SERVE_POSITION_SQLITE`], the same
    /// expression the serve cursor orders by and the same one the V131 index
    /// is built on.** This dialect leaves `admitted_at` nullable — SQLite
    /// cannot alter nullability in place — so a row that reached the table
    /// without a stamp has an effective position of its `scrub_timestamp`,
    /// and v36.0.0 (#707) a row rewritten through a mutating door has one of
    /// its `mutated_at`. A bare `MAX(admitted_at)` is blind to both, and
    /// would happily allocate *below* them, re-opening the very gap this
    /// closes. The allocator must read the position the reader reads.
    ///
    /// Taken under the connection lock, which serializes writers on this
    /// backend; callers must not already hold it (`parking_lot::Mutex` is not
    /// reentrant). Doors that already hold the lock call
    /// [`sqlite_next_key_serve_position`] directly inside their closure.
    pub(crate) async fn next_key_admission_position(
        &self,
    ) -> Result<chrono::DateTime<chrono::Utc>, crate::federation::Error> {
        self.read(sqlite_next_key_serve_position)
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("last serve position: {e}")))
    }

    /// v54.1.0 (CIRISPersist#1040) — TEST SEAM: store `identity_type` on a
    /// held key row as if the role had been conferred at its door (the
    /// conferral itself is the canonical gate's, witnessed by I190 and the
    /// #372 tests). Nothing else moves.
    #[cfg(any(test, feature = "test-anchor"))]
    pub async fn test_seam_set_key_identity_type(
        &self,
        key_id: &str,
        identity_type: &str,
    ) -> Result<(), crate::federation::Error> {
        let (k, it) = (key_id.to_owned(), identity_type.to_owned());
        self.write(move |conn| {
            conn.execute(
                "UPDATE federation_keys SET identity_type = ?2 WHERE key_id = ?1",
                rusqlite::params![k, it],
            )
        })
        .await
        .map(|_| ())
        .map_err(|e| crate::federation::Error::Backend(e.to_string()))
    }

    /// v54.1.0 (Codex on PR #1057) — TEST SEAM: run the lazy rollup refresh
    /// from the stored watermark, as a fleet read would.
    #[cfg(test)]
    pub async fn test_seam_refresh_factor_rollup(&self) -> Result<(), crate::read::Error> {
        self.refresh_factor_rollup(None).await
    }

    /// v54.1.0 (Codex on PR #1057) — TEST SEAM: `trace_count` of every
    /// `trace_events_factor_rollup_1h` row of `agent_id_hash`, by bucket.
    #[cfg(test)]
    pub async fn test_seam_factor_rollup_trace_counts(
        &self,
        agent_id_hash: &str,
    ) -> Result<Vec<i64>, crate::federation::Error> {
        let agent = agent_id_hash.to_owned();
        self.read(move |conn| -> Result<Vec<i64>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT trace_count FROM trace_events_factor_rollup_1h \
                 WHERE agent_id_hash = ?1 ORDER BY bucket_start",
            )?;
            let rows = stmt.query_map([&agent], |r| r.get::<_, i64>(0))?;
            rows.collect()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(e.to_string()))
    }

    /// v54.1.0 (Codex on PR #1057) — TEST SEAM: drop one stored tombstone of
    /// a notice, reproducing a header whose set is partial (the state the
    /// pre-fix, non-atomic write could leave). Nothing else moves.
    #[cfg(test)]
    pub async fn test_seam_drop_purge_tombstone(
        &self,
        notice_id: &str,
        plane: &str,
        record_ref: &str,
    ) -> Result<(), crate::federation::Error> {
        let (n, p, r) = (
            notice_id.to_owned(),
            plane.to_owned(),
            record_ref.to_owned(),
        );
        self.write(move |conn| {
            conn.execute(
                "DELETE FROM purge_tombstones \
                 WHERE notice_id = ?1 AND plane = ?2 AND record_ref = ?3",
                rusqlite::params![n, p, r],
            )
        })
        .await
        .map(|_| ())
        .map_err(|e| crate::federation::Error::Backend(e.to_string()))
    }
}

#[async_trait::async_trait]
impl crate::federation::FederationDirectory for SqliteBackend {
    async fn stream_named_digests(
        &self,
        stream_id: &str,
    ) -> Result<Option<([u8; 32], Vec<[u8; 32]>)>, crate::federation::Error> {
        crate::ask::chunks::named_digests(self, stream_id)
            .await
            .map(|n| n.map(|n| (n.manifest, n.chunks)))
            .map_err(|e| {
                crate::federation::Error::Backend(format!("stream {stream_id}: named digests: {e}"))
            })
    }

    fn as_dyn_directory(&self) -> &dyn crate::federation::FederationDirectory {
        self
    }

    async fn edition2_statements_about(
        &self,
        family: &str,
        sub: &str,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        let (family, sub) = (family.to_owned(), sub.to_owned());
        self.read(move |conn| {
            crate::federation::edition2::store::statements_about_sqlite(conn, &family, &sub)
        })
        .await
    }

    async fn edition2_rows_authored_in_family(
        &self,
        family: &str,
        author: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let (family, author) = (family.to_owned(), author.to_owned());
        self.read(move |conn| {
            crate::federation::edition2::store::rows_authored_sqlite(conn, &family, &author)
        })
        .await
    }

    async fn edition2_rows_of_key(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let (key, after) = (key.to_owned(), after.copied());
        self.read(move |conn| {
            crate::federation::edition2::store::rows_of_key_sqlite(
                conn,
                &key,
                after.as_ref(),
                limit,
            )
        })
        .await
    }

    async fn edition2_rows_open_of_key(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let (key, after) = (key.to_owned(), after.copied());
        self.read(move |conn| {
            crate::federation::edition2::store::rows_open_of_key_sqlite(
                conn,
                &key,
                after.as_ref(),
                limit,
            )
        })
        .await
    }

    async fn edition2_rows_addressed_to(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let (key, after) = (key.to_owned(), after.copied());
        self.read(move |conn| {
            crate::federation::edition2::store::rows_addressed_to_sqlite(
                conn,
                &key,
                after.as_ref(),
                limit,
            )
        })
        .await
    }

    async fn edition2_changed_since(
        &self,
        from: &crate::federation::edition2::store::Generation,
    ) -> Result<crate::federation::edition2::store::Changed, crate::federation::Error> {
        let from = *from;
        self.read(move |conn| crate::federation::edition2::store::changed_since_sqlite(conn, &from))
            .await
    }

    async fn edition2_generation(
        &self,
    ) -> Result<Option<crate::federation::edition2::store::Generation>, crate::federation::Error>
    {
        self.read(|conn| crate::federation::edition2::store::generation_sqlite(conn).map(Some))
            .await
    }

    async fn edition2_rows_of_family(
        &self,
        family: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let family = family.to_owned();
        self.read(move |conn| {
            crate::federation::edition2::store::rows_of_family_sqlite(conn, &family)
        })
        .await
    }

    async fn edition2_subs_of_family(
        &self,
        family: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let (family, after) = (family.to_owned(), after.map(str::to_owned));
        self.read(move |conn| {
            crate::federation::edition2::store::subs_of_family_sqlite(
                conn,
                &family,
                after.as_deref(),
                limit,
            )
        })
        .await
    }

    async fn edition2_rows_at_address(
        &self,
        family: &str,
        address: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        use crate::federation::edition2::index_reads as ix;
        use crate::federation::edition2::store::rows_at_address_sqlite;
        // v63.4.0 — a statement an older persist wrote after the open has no
        // address yet: it is read for its columns first, as `row_heads` does.
        let (family, address) = (family.to_owned(), address.to_owned());
        let again = (family.clone(), address.clone());
        let first = self
            .read(move |conn| {
                if ix::guard_sqlite(conn)? {
                    return Ok(None);
                }
                rows_at_address_sqlite(conn, &family, &address).map(Some)
            })
            .await?;
        if let Some(r) = first {
            return Ok(r);
        }
        self.write(ix::backfill_sqlite).await?;
        self.read(move |conn| {
            ix::guard_sqlite(conn)?;
            rows_at_address_sqlite(conn, &again.0, &again.1)
        })
        .await
    }

    async fn edition2_row_heads(
        &self,
        ids: &[crate::federation::edition2::names::RowId],
    ) -> Result<
        std::collections::BTreeMap<
            crate::federation::edition2::names::RowId,
            crate::federation::edition2::index_reads::RowHead,
        >,
        crate::federation::Error,
    > {
        use crate::federation::edition2::index_reads as ix;
        // v62.7.0 (review) — a statement an older persist wrote after the open
        // (`index_v = 0`) is read for its columns first; an undecodable one
        // refuses the read.
        let ids = ids.to_vec();
        let again = ids.clone();
        let first = self
            .read(move |conn| {
                if ix::guard_sqlite(conn)? {
                    return Ok(None);
                }
                ix::row_heads_sqlite(conn, &ids).map(Some)
            })
            .await?;
        if let Some(h) = first {
            return Ok(h);
        }
        self.write(ix::backfill_sqlite).await?;
        self.read(move |conn| {
            ix::guard_sqlite(conn)?;
            ix::row_heads_sqlite(conn, &again)
        })
        .await
    }

    async fn edition2_rows_where(
        &self,
        selector: &crate::federation::edition2::index_reads::RowSelector,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        use crate::federation::edition2::index_reads as ix;
        let selector = selector.clone();
        let again = selector.clone();
        let first = self
            .read(move |conn| {
                if ix::guard_sqlite(conn)? {
                    return Ok(None);
                }
                ix::rows_where_sqlite(conn, &selector).map(Some)
            })
            .await?;
        if let Some(r) = first {
            return Ok(r);
        }
        self.write(ix::backfill_sqlite).await?;
        self.read(move |conn| {
            ix::guard_sqlite(conn)?;
            ix::rows_where_sqlite(conn, &again)
        })
        .await
    }

    async fn edition2_objects(&self, typ: &str) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        let typ = typ.to_owned();
        self.read(move |conn| crate::federation::edition2::store::objects_of_sqlite(conn, &typ))
            .await
    }

    async fn put_edition2_object(
        &self,
        object: &crate::federation::edition2::store::HeldObject,
    ) -> Result<bool, crate::federation::Error> {
        let object = object.clone();
        self.write(move |conn| {
            let be = |e: rusqlite::Error| {
                crate::federation::Error::Backend(format!("ceg_statements: {e}"))
            };
            let tx = crate::store::sqlite_conn_model::write_tx(conn).map_err(be)?;
            let new = crate::federation::edition2::store::put_object_sqlite(&tx, &object)?;
            tx.commit().map_err(be)?;
            Ok(new)
        })
        .await
    }

    async fn edition2_rows_naming(
        &self,
        named: &crate::federation::edition2::names::RowId,
        role: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let (named, role) = (*named, role.to_owned());
        self.read(move |conn| {
            crate::federation::edition2::store::rows_naming_sqlite(conn, &named, &role)
        })
        .await
    }

    async fn edition2_voices(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Vec<Vec<u8>>, crate::federation::Error> {
        let row_id = *row_id;
        self.read(move |conn| crate::federation::edition2::store::voices_of_sqlite(conn, &row_id))
            .await
    }

    async fn blob_received_under(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let sha = sha256.to_vec();
        self.read(move |conn| {
            let be = |e: rusqlite::Error| {
                crate::federation::Error::Backend(format!("blob_received_under: {e}"))
            };
            let mut stmt = conn
                .prepare("SELECT row_id FROM local_blob_received WHERE sha256 = ?1 ORDER BY row_id")
                .map_err(be)?;
            let rows = stmt
                .query_map([sha], |r| r.get::<_, Vec<u8>>(0))
                .map_err(be)?;
            let mut out = Vec::new();
            for r in rows {
                if let Ok(id) = <[u8; 32]>::try_from(r.map_err(be)?) {
                    out.push(crate::federation::edition2::names::RowId(id));
                }
            }
            Ok(out)
        })
        .await
    }

    async fn voice_proofs(&self, rules: &str) -> Result<Vec<[u8; 32]>, crate::federation::Error> {
        let rules = rules.to_owned();
        self.read(move |conn| {
            let be = |e: rusqlite::Error| {
                crate::federation::Error::Backend(format!("voice_proofs: {e}"))
            };
            let mut stmt = conn
                .prepare("SELECT statement_id FROM local_voice_proofs WHERE rules = ?1")
                .map_err(be)?;
            let rows = stmt
                .query_map([rules], |r| r.get::<_, Vec<u8>>(0))
                .map_err(be)?;
            let mut out = Vec::new();
            for r in rows {
                out.extend(<[u8; 32]>::try_from(r.map_err(be)?).ok());
            }
            Ok(out)
        })
        .await
    }

    async fn note_voice_proofs(
        &self,
        statement_ids: &[[u8; 32]],
        rules: &str,
    ) -> Result<(), crate::federation::Error> {
        let (ids, rules) = (statement_ids.to_vec(), rules.to_owned());
        self.write(move |conn| {
            let be = |e: rusqlite::Error| {
                crate::federation::Error::Backend(format!("note_voice_proofs: {e}"))
            };
            let tx = crate::store::sqlite_conn_model::write_tx(conn).map_err(be)?;
            {
                let mut stmt = tx
                    .prepare(
                        "INSERT INTO local_voice_proofs (statement_id, rules) \
                         SELECT ?1, ?2 WHERE EXISTS \
                         (SELECT 1 FROM ceg_statements WHERE statement_id = ?1) \
                         ON CONFLICT (statement_id) DO UPDATE SET rules = excluded.rules",
                    )
                    .map_err(be)?;
                for id in &ids {
                    stmt.execute(rusqlite::params![&id[..], rules])
                        .map_err(be)?;
                }
            }
            tx.commit().map_err(be)
        })
        .await
    }

    async fn trace_id_of_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::Error> {
        use crate::federation::{BlobBody, BlobStorage};
        match BlobStorage::get_blob(self, sha256).await {
            Ok(Some(BlobBody::Inline(b))) => Ok(crate::ingest::trace_id_of_bytes(&b)),
            Ok(_) => Ok(None),
            Err(e) => Err(crate::federation::Error::Backend(format!(
                "trace_id_of_blob: {e}"
            ))),
        }
    }

    async fn held_blob_is_a_disclosure(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<bool>, crate::federation::Error> {
        use rusqlite::OptionalExtension as _;
        let sha = sha256.to_vec();
        let held: Option<Option<Vec<u8>>> = self
            .read(move |conn| -> Result<_, rusqlite::Error> {
                conn.prepare_cached(
                    "SELECT CASE WHEN storage_kind = 'inline' \
                                  AND substr(bytes_inline, 1, 2) IN (x'8250', x'8350') \
                                 THEN bytes_inline END \
                       FROM federation_blobs WHERE sha256 = ?1",
                )?
                .query_row([sha], |r| r.get(0))
                .optional()
            })
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("held_blob_is_a_disclosure: {e}"))
            })?;
        Ok(held.map(|b| b.is_some_and(|b| crate::federation::erasable::is_a_disclosure(&b))))
    }

    async fn first_row_stating(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        use rusqlite::OptionalExtension as _;
        let d = digest.to_vec();
        let id: Option<Vec<u8>> = self
            .read(move |conn| -> Result<_, rusqlite::Error> {
                conn.query_row(
                    "SELECT row_id FROM ceg_statements \
                      WHERE row_type IS NOT NULL AND instr(bytes, ?1) > 0 \
                      ORDER BY first_held_us, statement_id LIMIT 1",
                    [d],
                    |r| r.get(0),
                )
                .optional()
            })
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("first_row_stating: {e}")))?;
        Ok(id
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
            .map(crate::federation::edition2::names::RowId))
    }

    async fn note_blob_received(
        &self,
        sha256: &[u8; 32],
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<(), crate::federation::Error> {
        let (sha, row) = (sha256.to_vec(), row.0.to_vec());
        self.write(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO local_blob_received (sha256, row_id) \
                 SELECT ?1, ?2 WHERE EXISTS (SELECT 1 FROM federation_blobs WHERE sha256 = ?1)",
                rusqlite::params![sha, row],
            )
            .map(|_| ())
            .map_err(|e| crate::federation::Error::Backend(format!("note_blob_received: {e}")))
        })
        .await
    }

    async fn root_edges_carried(
        &self,
        ids: &[crate::federation::edition2::names::RowId],
    ) -> Result<
        std::collections::BTreeSet<crate::federation::edition2::names::RowId>,
        crate::federation::Error,
    > {
        let wanted = ids.to_vec();
        self.read(move |conn| {
            let mut stmt = conn
                .prepare("SELECT 1 FROM local_root_edges_carried WHERE edge_row_id = ?1")
                .map_err(|e| {
                    crate::federation::Error::Backend(format!("root_edges_carried: {e}"))
                })?;
            let mut out = std::collections::BTreeSet::new();
            for r in &wanted {
                if stmt.exists(rusqlite::params![r.0.to_vec()]).map_err(|e| {
                    crate::federation::Error::Backend(format!("root_edges_carried: {e}"))
                })? {
                    out.insert(*r);
                }
            }
            Ok(out)
        })
        .await
    }

    async fn edition2_first_held_each(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Vec<([u8; 32], i64)>, crate::federation::Error> {
        let row_id = *row_id;
        self.read(move |conn| {
            crate::federation::edition2::store::first_held_each_sqlite(conn, &row_id)
        })
        .await
    }

    async fn edition2_first_held_us(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<i64>, crate::federation::Error> {
        let row_id = *row_id;
        self.read(move |conn| {
            crate::federation::edition2::store::first_held_us_sqlite(conn, &row_id)
        })
        .await
    }

    async fn put_edition2_statement(
        &self,
        row: &crate::federation::edition2::door::AdmittedRow,
    ) -> Result<bool, crate::federation::Error> {
        let row = row.clone();
        self.write(move |conn| {
            let tx = crate::store::sqlite_conn_model::write_tx(conn)
                .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
            let new = crate::federation::edition2::store::put_row_sqlite(&tx, &row)?;
            tx.commit()
                .map_err(|e| crate::federation::Error::Backend(format!("ceg_statements: {e}")))?;
            Ok(new)
        })
        .await
    }

    async fn put_fold_record(
        &self,
        rec: &crate::federation::edition2::fold::FoldRecord,
    ) -> Result<(), crate::federation::Error> {
        // v62.0.0 (wave G0; CC 2.7.3) — one write transaction.
        let rec = rec.clone();
        self.write(move |conn| crate::federation::edition2::fold::put_record_sqlite(conn, &rec))
            .await
    }

    async fn fold_held(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::HeldReason>, crate::federation::Error>
    {
        let row_id = *row_id;
        self.read(move |conn| crate::federation::edition2::fold::held_sqlite(conn, &row_id))
            .await
    }

    async fn fold_held_page(
        &self,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::fold::HeldReason>, crate::federation::Error> {
        let after = after.copied();
        self.read(move |conn| {
            crate::federation::edition2::fold::held_page_sqlite(conn, after.as_ref(), limit)
        })
        .await
    }

    async fn fold_dependents(
        &self,
        read_keys: &[String],
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let keys = read_keys.to_vec();
        self.read(move |conn| crate::federation::edition2::fold::dependents_sqlite(conn, &keys))
            .await
    }

    async fn fold_state(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::FoldState>, crate::federation::Error>
    {
        let row_id = *row_id;
        self.read(move |conn| crate::federation::edition2::fold::state_sqlite(conn, &row_id))
            .await
    }

    async fn drop_erased_row(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
        withdrawal: &crate::federation::edition2::names::RowId,
        stub: &str,
    ) -> Result<u64, crate::federation::Error> {
        // v62.0.3 — one write transaction, gated in the statement.
        let (row_id, withdrawal, stub) = (*row_id, *withdrawal, stub.to_owned());
        self.write_erasing(move |conn| {
            crate::federation::edition2::fold::drop_erased_row_sqlite(
                conn,
                &row_id,
                &withdrawal,
                &stub,
            )
        })
        .await
    }

    async fn drop_held_row(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<u64, crate::federation::Error> {
        // v62.0.0 (KR-fix20) — one write transaction, gated in the statement.
        let row_id = *row_id;
        self.write(move |conn| {
            crate::federation::edition2::fold::drop_held_row_sqlite(conn, &row_id)
        })
        .await
    }

    async fn fold_slot_rows(
        &self,
        slot: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let slot = slot.to_owned();
        self.read(move |conn| crate::federation::edition2::fold::slot_rows_sqlite(conn, &slot))
            .await
    }

    async fn fold_slot_held(&self, slot: &str) -> Result<bool, crate::federation::Error> {
        let slot = slot.to_owned();
        self.read(move |conn| crate::federation::edition2::fold::slot_held_sqlite(conn, &slot))
            .await
    }

    async fn fold_slot_all_rows(
        &self,
        slot: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let slot = slot.to_owned();
        self.read(move |conn| crate::federation::edition2::fold::slot_all_rows_sqlite(conn, &slot))
            .await
    }

    async fn note_accord_skip(
        &self,
        feed: &crate::federation::edition2::accord_rescan::FeedPosition,
        at_ms: i64,
    ) -> Result<(), crate::federation::Error> {
        let feed = feed.clone();
        self.write(move |conn| {
            crate::federation::edition2::accord_rescan::note_skip_sqlite(conn, &feed, at_ms)
        })
        .await
    }

    async fn accord_skips(
        &self,
    ) -> Result<
        Vec<crate::federation::edition2::accord_rescan::AccordRescan>,
        crate::federation::Error,
    > {
        self.read(crate::federation::edition2::accord_rescan::skips_sqlite)
            .await
    }

    async fn clear_accord_skip(
        &self,
        plane: &str,
        peer: &str,
        from_position: &str,
    ) -> Result<bool, crate::federation::Error> {
        let (plane, peer, from) = (plane.to_owned(), peer.to_owned(), from_position.to_owned());
        self.write(move |conn| {
            crate::federation::edition2::accord_rescan::clear_skip_sqlite(
                conn, &plane, &peer, &from,
            )
        })
        .await
    }

    async fn put_dial_hints(
        &self,
        hints: &crate::federation::edition2::contact::DialHints,
    ) -> Result<(), crate::federation::Error> {
        let hints = hints.clone();
        self.write(move |conn| crate::federation::edition2::contact::put_sqlite(conn, &hints))
            .await
    }

    async fn dial_hints_for(
        &self,
        node: &str,
    ) -> Result<Option<crate::federation::edition2::contact::DialHints>, crate::federation::Error>
    {
        let node = node.to_owned();
        self.read(move |conn| crate::federation::edition2::contact::get_sqlite(conn, &node))
            .await
    }

    async fn list_dial_hints(
        &self,
    ) -> Result<Vec<crate::federation::edition2::contact::DialHints>, crate::federation::Error>
    {
        self.read(crate::federation::edition2::contact::list_sqlite)
            .await
    }

    async fn remove_dial_hints(&self, node: &str) -> Result<bool, crate::federation::Error> {
        let node = node.to_owned();
        self.write(move |conn| crate::federation::edition2::contact::remove_sqlite(conn, &node))
            .await
    }

    async fn put_edition2_genesis(
        &self,
        write: &crate::federation::edition2::genesis::GenesisWrite,
    ) -> Result<Vec<bool>, crate::federation::Error> {
        // v62.0.0 (slice C1) — one write transaction: the named rows, the
        // placed keys' read models, the bundle voices; all or nothing.
        let write = write.clone();
        self.write(move |conn| {
            let be = |e: rusqlite::Error| {
                crate::federation::Error::Backend(format!("edition-2 genesis: {e}"))
            };
            let tx = write_tx(conn).map_err(be)?;
            for row in &write.rows {
                crate::federation::edition2::store::put_row_sqlite(&tx, row)?;
            }
            for key in &write.keys.keys {
                sqlite_upsert_edition2_key(&tx, key)?;
            }
            for rev in &write.keys.revocations {
                sqlite_insert_edition2_revocation(&tx, rev)?;
            }
            let mut applied = Vec::with_capacity(write.occurrences.len());
            for planned in &write.occurrences {
                // Wave O1's tx-level write (no inner transaction).
                applied.push(sqlite_store_edition2_occurrence(&tx, planned)?);
            }
            for sid in &write.drop_voices {
                crate::federation::edition2::store::drop_object_sqlite(&tx, sid)?;
            }
            for object in &write.objects {
                crate::federation::edition2::store::put_object_sqlite(&tx, object)?;
            }
            if write.fault == crate::federation::edition2::genesis::WriteFault::BeforeCommit {
                // Dropping `tx` uncommitted rolls every write above back.
                return Err(crate::federation::Error::Backend(
                    "edition-2 genesis: injected fault before commit".to_owned(),
                ));
            }
            tx.commit().map_err(be)?;
            Ok(applied)
        })
        .await
    }

    async fn upsert_edition2_key_projection(
        &self,
        set: &crate::federation::edition2::projection::ProjectionSet,
    ) -> Result<(), crate::federation::Error> {
        let set = set.clone();
        self.write(move |conn| {
            let be = |e: rusqlite::Error| {
                crate::federation::Error::Backend(format!("edition-2 projection: {e}"))
            };
            let tx = write_tx(conn).map_err(be)?;
            for key in &set.keys {
                sqlite_upsert_edition2_key(&tx, key)?;
            }
            for rev in &set.revocations {
                sqlite_insert_edition2_revocation(&tx, rev)?;
            }
            tx.commit().map_err(be)?;
            Ok(())
        })
        .await
    }

    async fn key_edition(&self, key_id: &str) -> Result<Option<i16>, crate::federation::Error> {
        let key_id = key_id.to_owned();
        self.read(move |conn| -> Result<Option<i16>, rusqlite::Error> {
            conn.query_row(
                "SELECT edition FROM federation_keys WHERE key_id = ?1",
                [&key_id],
                |r| r.get(0),
            )
            .optional()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("key_edition: {e}")))
    }

    async fn edition2_statements_since(
        &self,
        cursor: Option<&crate::federation::edition2::store::StatementCursor>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::store::ServedStatement>, crate::federation::Error>
    {
        let cursor = cursor.copied();
        self.read(move |conn| {
            crate::federation::edition2::store::statements_since_sqlite(
                conn,
                cursor.as_ref(),
                limit,
            )
        })
        .await
    }

    async fn edition2_statement(
        &self,
        statement_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::federation::Error> {
        let id = *statement_id;
        self.read(move |conn| crate::federation::edition2::store::statement_by_id_sqlite(conn, &id))
            .await
    }

    async fn edition2_statement_ids_since(
        &self,
        after: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let after = after.copied();
        self.read(move |conn| {
            crate::federation::edition2::store::statement_ids_since_sqlite(
                conn,
                after.as_ref(),
                limit,
            )
        })
        .await
    }

    fn manifest_blobs_surface(&self) -> Option<&dyn crate::federation::blobs::ManifestBlobs> {
        Some(self)
    }

    // ── v54.1.0 (CIRISPersist#1046) — the steward purge plane (V187) ──────

    async fn purge_scan_attestations(
        &self,
        after_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        let after = after_id.map(str::to_owned);
        self.read(
            move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT attestation_id, attesting_key_id, attested_key_id, attestation_type, \
                    weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
                    subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, \
                    additional_scrubs \
                 FROM federation_attestations \
                 WHERE (?1 IS NULL OR attestation_id > ?1) \
                 ORDER BY attestation_id ASC LIMIT ?2",
                )?;
                let rows =
                    stmt.query_map(rusqlite::params![after, limit], sqlite_row_to_attestation)?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge_scan_attestations: {e}")))
    }

    async fn purge_trace_ids_for_llm_model(
        &self,
        model: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let model = model.to_owned();
        self.read(move |conn| -> Result<Vec<String>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT trace_id FROM trace_llm_calls WHERE model = ?1 ORDER BY trace_id",
            )?;
            let rows = stmt.query_map([&model], |r| r.get::<_, String>(0))?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("purge_trace_ids_for_llm_model: {e}"))
        })
    }

    async fn purge_trace_ids_signed_by(
        &self,
        key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let key = key_id.to_owned();
        self.read(move |conn| -> Result<Vec<String>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT trace_id FROM trace_events WHERE signing_key_id = ?1 \
                 ORDER BY trace_id",
            )?;
            let rows = stmt.query_map([&key], |r| r.get::<_, String>(0))?;
            rows.collect()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge_trace_ids_signed_by: {e}")))
    }

    async fn purge_put_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<crate::federation::steward_purge::PurgePutOutcome, crate::federation::Error> {
        crate::federation::directory_admit::purge_put_execution_planned(self, execution, tombstones)
            .await
    }

    async fn purge_drop_tombstoned_row(
        &self,
        row_id: &[u8; 32],
        plane: &str,
        record_ref: &str,
        notice_id: &str,
        stub: Option<&str>,
    ) -> Result<u64, crate::federation::Error> {
        // v62.0.3 — the door's own gate, in the statement: only while a
        // tombstone on `plane` names `record_ref`.
        let (row, plane, record_ref) = (row_id.to_vec(), plane.to_owned(), record_ref.to_owned());
        let (row_hex, notice, stub) = (
            hex::encode(row_id),
            notice_id.to_owned(),
            stub.map(str::to_owned),
        );
        self.write_erasing(move |conn| -> Result<usize, rusqlite::Error> {
            let tx = write_tx(conn)?;
            let gated: bool = tx
                .query_row(
                    "SELECT 1 FROM purge_tombstones WHERE plane = ?1 AND record_ref = ?2",
                    [&plane, &record_ref],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            if !gated {
                return Ok(0);
            }
            if let Some(stub) = &stub {
                tx.execute(
                    "INSERT INTO purge_row_stubs (row_id, notice_id, stub) VALUES (?1, ?2, ?3) \
                     ON CONFLICT (row_id) DO NOTHING",
                    rusqlite::params![row_hex, notice, stub],
                )?;
            }
            let n = tx.execute("DELETE FROM ceg_statements WHERE row_id = ?1", [&row])?;
            tx.execute("DELETE FROM ceg_row_names WHERE row_id = ?1", [&row])?;
            tx.execute("DELETE FROM ceg_room_content WHERE row_id = ?1", [&row])?;
            tx.commit()?;
            Ok(n)
        })
        .await
        .map(|n| n as u64)
        .map_err(|e| crate::federation::Error::Backend(format!("purge_drop_tombstoned_row: {e}")))
    }

    async fn purge_row_stub(
        &self,
        row_id_hex: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let id = row_id_hex.to_owned();
        self.read(move |conn| {
            conn.query_row(
                "SELECT stub FROM purge_row_stubs WHERE row_id = ?1",
                [&id],
                |r| r.get::<_, String>(0),
            )
            .optional()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge_row_stub: {e}")))
    }

    async fn purge_execution(
        &self,
        notice_id: &str,
    ) -> Result<Option<crate::federation::steward_purge::PurgeExecution>, crate::federation::Error>
    {
        let id = notice_id.to_owned();
        self.read(move |conn| {
            conn.query_row(
                &format!("{PURGE_EXECUTION_SELECT} WHERE notice_id = ?1"),
                [&id],
                sqlite_row_to_purge_execution,
            )
            .optional()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge_execution: {e}")))
    }

    async fn purge_tombstones_of(
        &self,
        notice_id: &str,
    ) -> Result<Vec<crate::federation::steward_purge::PurgeTombstone>, crate::federation::Error>
    {
        let id = notice_id.to_owned();
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT notice_id, plane, record_ref, ordinal, derived_from \
                 FROM purge_tombstones WHERE notice_id = ?1 ORDER BY ordinal ASC",
            )?;
            let rows = stmt.query_map([&id], sqlite_row_to_purge_tombstone)?;
            rows.collect()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge_tombstones_of: {e}")))
    }

    async fn put_erasure_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<(), crate::federation::Error> {
        let (e, t) = (execution.clone(), tombstones.to_vec());
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            let tx = crate::store::sqlite_conn_model::write_tx(conn)?;
            sqlite_put_erasure_execution(&tx, &e, &t)?;
            tx.commit()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("put_erasure_execution: {e}")))
    }

    async fn put_disclosure_seal(
        &self,
        digest: &[u8; 32],
        at_rest_sha256: &[u8; 32],
        row_id: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
    ) -> Result<(), crate::federation::Error> {
        let (d, a, r, w, s) = (
            digest.to_vec(),
            at_rest_sha256.to_vec(),
            row_id.to_owned(),
            wrapped_dek.to_owned(),
            cohort_scope.to_owned(),
        );
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            let tx = crate::store::sqlite_conn_model::write_tx(conn)?;
            tx.execute(
                "INSERT INTO federation_blob_key_grants \
                    (at_rest_sha256, recipient_key_id, wrap_algorithm, wrapped_dek, cohort_scope) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT (at_rest_sha256, recipient_key_id) DO NOTHING",
                rusqlite::params![
                    a,
                    crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT,
                    crate::federation::at_rest_cascade::WRAP_ALGORITHM_CONTENT_MASTER,
                    w,
                    s
                ],
            )?;
            tx.execute(
                "INSERT INTO disclosure_seals (digest, at_rest_sha256, row_id) \
                 VALUES (?1, ?2, ?3) ON CONFLICT (digest) DO UPDATE \
                    SET at_rest_sha256 = excluded.at_rest_sha256, row_id = excluded.row_id \
                  WHERE NOT EXISTS (SELECT 1 FROM federation_blobs b \
                                     WHERE b.sha256 = disclosure_seals.at_rest_sha256)",
                rusqlite::params![d, a, r],
            )?;
            tx.commit()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("put_disclosure_seal: {e}")))
    }

    async fn disclosure_seal_of(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, crate::federation::Error> {
        let d = digest.to_vec();
        let got: Option<Vec<u8>> = self
            .read(move |conn| -> Result<Option<Vec<u8>>, rusqlite::Error> {
                use rusqlite::OptionalExtension as _;
                conn.query_row(
                    "SELECT at_rest_sha256 FROM disclosure_seals WHERE digest = ?1",
                    [d],
                    |r| r.get(0),
                )
                .optional()
            })
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("disclosure_seal_of: {e}")))?;
        Ok(got.and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok()))
    }

    async fn disclosure_seal_rows_at(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::Error> {
        let a = at_rest_sha256.to_vec();
        self.read(move |conn| -> Result<Vec<String>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT row_id FROM disclosure_seals WHERE at_rest_sha256 = ?1 ORDER BY row_id",
            )?;
            let out = stmt
                .query_map([a], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            Ok(out)
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("disclosure_seal_rows_at: {e}")))
    }

    async fn list_disclosure_seals(
        &self,
    ) -> Result<Vec<([u8; 32], [u8; 32], String)>, crate::federation::Error> {
        let rows: Vec<(Vec<u8>, Vec<u8>, String)> = self
            .read(
                move |conn| -> Result<Vec<(Vec<u8>, Vec<u8>, String)>, rusqlite::Error> {
                    let mut stmt = conn.prepare(
                        "SELECT digest, at_rest_sha256, row_id FROM disclosure_seals \
                         ORDER BY row_id, digest",
                    )?;
                    let out = stmt
                        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(out)
                },
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("list_disclosure_seals: {e}"))
            })?;
        Ok(rows
            .into_iter()
            .filter_map(|(d, a, r)| {
                Some((
                    <[u8; 32]>::try_from(d.as_slice()).ok()?,
                    <[u8; 32]>::try_from(a.as_slice()).ok()?,
                    r,
                ))
            })
            .collect())
    }

    async fn purge_tombstoned(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let (plane, record_ref) = (plane.to_owned(), record_ref.to_owned());
        self.read(move |conn| -> Result<Option<String>, rusqlite::Error> {
            conn.query_row(
                "SELECT MIN(notice_id) FROM purge_tombstones WHERE plane = ?1 AND record_ref = ?2",
                rusqlite::params![plane, record_ref],
                |r| r.get::<_, Option<String>>(0),
            )
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge_tombstoned: {e}")))
    }

    async fn purge_tombstone_notices(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let (plane, record_ref) = (plane.to_owned(), record_ref.to_owned());
        self.read(move |conn| -> Result<Vec<String>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT notice_id FROM purge_tombstones \
                 WHERE plane = ?1 AND record_ref = ?2 ORDER BY notice_id",
            )?;
            let rows = stmt.query_map(rusqlite::params![plane, record_ref], |r| r.get(0))?;
            rows.collect()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("purge_tombstone_notices: {e}")))
    }

    async fn list_purge_executions_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::steward_purge::PurgeExecution>, crate::federation::Error>
    {
        let since_at = since.as_ref().map(|(t, _)| purge_instant_text(*t));
        let since_id = since.as_ref().map(|(_, id)| id.clone());
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            let mut stmt = conn.prepare(&format!(
                "{PURGE_EXECUTION_SELECT} \
                 WHERE (?1 IS NULL OR admitted_at > ?1 OR (admitted_at = ?1 AND notice_id > ?2)) \
                 ORDER BY admitted_at ASC, notice_id ASC LIMIT ?3"
            ))?;
            let rows = stmt.query_map(
                rusqlite::params![since_at, since_id, limit],
                sqlite_row_to_purge_execution,
            )?;
            rows.collect()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("list_purge_executions_since: {e}")))
    }

    async fn purge_delete_tombstoned_trace(
        &self,
        trace_id: &str,
    ) -> Result<(u64, u64), crate::federation::Error> {
        let id = trace_id.to_owned();
        let (deleted, buckets) = self
            .write_erasing(
                move |conn| -> Result<((u64, u64), Vec<String>), rusqlite::Error> {
                    let tx = write_tx(conn)?;
                    let tombstoned: bool = tx
                        .query_row(
                            "SELECT 1 FROM purge_tombstones WHERE plane = 'trace' \
                             AND record_ref = ?1 LIMIT 1",
                            [&id],
                            |_| Ok(true),
                        )
                        .optional()?
                        .unwrap_or(false);
                    if !tombstoned {
                        return Ok(((0, 0), Vec::new()));
                    }
                    // INTERIM (Codex round 4 on PR #1057) — a trace a person
                    // signed arrived after the tombstone: the tombstone is
                    // void for it, and this door never deletes it.
                    let person_signed: bool = tx.query_row(
                        &format!(
                            "SELECT EXISTS (SELECT 1 FROM trace_events te \
                               JOIN federation_keys k ON k.key_id = te.signing_key_id \
                               WHERE te.trace_id = ?1 AND {})",
                            crate::federation::steward_purge::person_identity_sql(
                                "k.identity_type"
                            )
                        ),
                        [&id],
                        |r| r.get(0),
                    )?;
                    if person_signed {
                        return Ok(((0, 0), Vec::new()));
                    }
                    let out = sqlite_erase_trace_in_tx(&tx, &id)?;
                    tx.commit()?;
                    Ok(out)
                },
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("purge_delete_tombstoned_trace: {e}"))
            })?;
        // The aggregate caches hold the purged trace until their TTL; evict
        // every window holding one of its buckets.
        for bucket in buckets {
            let ms = parse_rfc3339(&bucket).timestamp_millis();
            self.scoring_factors_cache.invalidate_write(ms);
            self.repo_stats_cache.invalidate_write(ms);
        }
        Ok(deleted)
    }

    async fn purge_mark_finalized(
        &self,
        notice_id: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::federation::Error> {
        let id = notice_id.to_owned();
        let at = purge_instant_text(at);
        self.write(move |conn| -> Result<usize, rusqlite::Error> {
            conn.execute(
                "UPDATE purge_executions SET finalized_at = ?2 \
                 WHERE notice_id = ?1 AND finalized_at IS NULL",
                rusqlite::params![id, at],
            )
        })
        .await
        .map(|n| n > 0)
        .map_err(|e| crate::federation::Error::Backend(format!("purge_mark_finalized: {e}")))
    }

    fn withdraws_delegation_depth(&self) -> usize {
        self.withdraws_delegation_depth
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn node_key_id(&self) -> Option<String> {
        self.node_key_id.read().expect("node_key_id lock").clone()
    }
    // v13.0.1 (CIRISPersist#375) — expose the #371 upgrade-aware apply on
    // the trait so `Arc<dyn FederationDirectory>` holders (CIRISEdge's
    // anti-entropy bridge) reach the real path, not `put_public_key`'s
    // DO-NOTHING. v60.0.0 (CIRISPersist#934 step 3): both doors are the
    // shared plan's (`key_plane::key_record_write_planned`,
    // `key_plane::apply_replicated_key_record_planned`).
    // v62.0.0 (json-cut C5): the `adopt_scrub_upgrade` door is deleted; the
    // self-signed→scrubbed upgrade is the replicated apply's Upgrade arm.

    async fn apply_replicated_key_record(
        &self,
        _record: crate::federation::SignedKeyRecord,
    ) -> Result<crate::federation::register::ReplicatedKeyOutcome, crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "apply_replicated_key_record",
        })
    }

    async fn put_public_key(
        &self,
        _record: crate::federation::SignedKeyRecord,
    ) -> Result<(), crate::federation::Error> {
        // v62.0.4 — retired like its siblings: it answered Ok and stored
        // nothing. A key arrives as an edition-2 statement.
        Err(crate::federation::Error::Unsupported {
            method: "put_public_key",
        })
    }

    async fn lookup_public_key(
        &self,
        key_id: &str,
    ) -> Result<Option<crate::federation::KeyRecord>, crate::federation::Error> {
        let key_id = key_id.to_owned();
        self.read(move |conn| -> Result<Option<crate::federation::KeyRecord>, rusqlite::Error> {
                conn.query_row(
                    "SELECT key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64, algorithm, \
                        identity_type, identity_ref, valid_from, valid_until, registration_envelope, \
                        original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                        scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, roles, \
                        attestation_evidence, consent_role, additional_scrubs \
                     FROM federation_keys WHERE key_id = ?1",
                    [&key_id],
                    sqlite_row_to_key_record,
                )
                .optional()
            }).await
        .map_err(|e| crate::federation::Error::Backend(format!("lookup federation_keys: {e}")))
    }

    /// v2.6.0 (CIRISPersist#105) — enumerate `federation_keys` rows
    /// by `identity_type` column. `ORDER BY key_id` for stable lex
    /// order; V004's composite index `(identity_type, identity_ref)`
    /// already covers the `WHERE identity_type = ?` lookup.
    async fn list_keys_by_identity_type(
        &self,
        identity_type: &str,
    ) -> Result<Vec<crate::federation::KeyRecord>, crate::federation::Error> {
        let identity_type = identity_type.to_owned();
        self.read(move |conn| -> Result<Vec<crate::federation::KeyRecord>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64, algorithm, \
                        identity_type, identity_ref, valid_from, valid_until, registration_envelope, \
                        original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                        scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, roles, \
                        attestation_evidence, consent_role, additional_scrubs \
                     FROM federation_keys WHERE identity_type = ?1 \
                     ORDER BY key_id",
                )?;
                let rows = stmt.query_map([&identity_type], sqlite_row_to_key_record)?;
                rows.collect()
            }).await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("list_keys_by_identity_type: {e}"))
        })
    }

    /// v13.1.0 (CIRISPersist#377) — all V095 withdrawal tombstones, stable-sorted
    /// by `key_id`. Backend-symmetric.
    async fn list_canonical_withdrawals(
        &self,
    ) -> Result<Vec<crate::federation::CanonicalWithdrawal>, crate::federation::Error> {
        self.read(
            move |conn| -> Result<Vec<crate::federation::CanonicalWithdrawal>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT key_id, withdrawn_at, authority_decision_digest, superseded_by, \
                        persist_row_hash \
                     FROM canonical_role_withdrawal ORDER BY key_id",
                )?;
                let rows = stmt.query_map([], sqlite_row_to_canonical_withdrawal)?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("list_canonical_withdrawals: {e}")))
    }

    /// v16.0.0 (CIRISPersist#424) — consult the V104 tombstone for
    /// `(role, key_id)` (the gate consult). Backend-symmetric.
    async fn lookup_role_withdrawal(
        &self,
        role: &str,
        key_id: &str,
    ) -> Result<Option<crate::federation::admission::RoleWithdrawal>, crate::federation::Error>
    {
        let role = role.to_owned();
        let key_id = key_id.to_owned();
        self.read(
            move |conn| -> Result<
                Option<crate::federation::admission::RoleWithdrawal>,
                rusqlite::Error,
            > {
                conn.query_row(
                    "SELECT role, key_id, withdrawn_at, authority_decision_digest, superseded_by, \
                        persist_row_hash \
                     FROM federation_role_withdrawals WHERE role = ?1 AND key_id = ?2",
                    [&role, &key_id],
                    sqlite_row_to_role_withdrawal,
                )
                .optional()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("lookup_role_withdrawal: {e}")))
    }

    /// v56.0.0 (CIRISPersist#1001) — the shared plan's one statement
    /// ([`render_sql`](crate::federation::attestation_query::render_sql)),
    /// on a reader.
    async fn execute_attestation_query(
        &self,
        q: &crate::federation::attestation_query::AttestationQuery,
    ) -> Result<crate::federation::attestation_query::QueryRows, crate::federation::Error> {
        use crate::federation::attestation_query::{render_sql, Dialect};
        let stmt = render_sql(
            q,
            Dialect::Sqlite,
            "federation_attestations",
            SQLITE_ATTESTATION_COLUMNS,
        );
        let binds = sqlite_binds(stmt.binds);
        let sql = stmt.sql;
        let (read, bytes) = self
            .read_measured(
                move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
                    let mut stmt = conn.prepare_cached(&sql)?;
                    let rows =
                        stmt.query_map(params_from_iter(binds.iter()), sqlite_row_to_attestation)?;
                    rows.collect()
                },
            )
            .await;
        let rows = read.map_err(|e| {
            crate::federation::Error::Backend(format!("execute_attestation_query: {e}"))
        })?;
        Ok(crate::federation::attestation_query::QueryRows {
            rows,
            bytes,
            backend: crate::observe::StoreBackend::Sqlite,
        })
    }

    async fn list_attestations_referencing(
        &self,
        target_attestation_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        // v47.2.0 (#853) — keyed on the envelope's `references_attestation_id`.
        // v53.1.7 — served by V181's `federation_attestations_reference_seek`
        // (V107's `composer_ref` carries the extraction too, but leads with the
        // attester this read never pins, so it scanned the table).
        let target = target_attestation_id.to_owned();
        // The DISCRIMINATOR rides beside the reference (CC 4.5.1.1 op-separation):
        // only the three structural composers, named by the emitting ops.
        use crate::federation::types::attestation_type;
        let composers = [
            attestation_type::WITHDRAWS,
            attestation_type::RECANTS,
            attestation_type::SUPERSEDES,
        ];
        let sql = sqlite_attestations_referencing_sql();
        let (read, bytes) = self
            .read_measured(
                move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
                    let mut stmt = conn.prepare_cached(&sql)?;
                    let rows = stmt.query_map(
                        rusqlite::params![target, composers[0], composers[1], composers[2]],
                        sqlite_row_to_attestation,
                    )?;
                    rows.collect()
                },
            )
            .await;
        read.map_err(|e| {
            crate::federation::Error::Backend(format!("list_attestations_referencing: {e}"))
        })
        .inspect(|rows| {
            crate::observe::record_read(
                crate::observe::StoreBackend::Sqlite,
                crate::observe::Door::ListAttestationsReferencing,
                target_attestation_id,
                rows,
                bytes,
            )
        })
    }

    /// v53.1.5 — `list_attestations_referencing` for a SET of ids (one
    /// `json_each` bind), with the attested / attesting axes the folds pin so
    /// V178's `(attested_key_id, attestation_type, ref)` or V107's attesting
    /// twin serves it as a seek.
    async fn list_composers_referencing_any(
        &self,
        target_attestation_ids: &[String],
        attested_key_id: Option<&str>,
        attesting_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        if target_attestation_ids.is_empty() {
            return Ok(Vec::new());
        }
        use crate::federation::types::attestation_type;
        let ids_json = serde_json::to_string(target_attestation_ids).map_err(|e| {
            crate::federation::Error::Backend(format!("list_composers_referencing_any ids: {e}"))
        })?;
        let mut binds: Vec<SqlValue> = vec![
            SqlValue::Text(ids_json),
            SqlValue::Text(attestation_type::WITHDRAWS.to_owned()),
            SqlValue::Text(attestation_type::RECANTS.to_owned()),
            SqlValue::Text(attestation_type::SUPERSEDES.to_owned()),
        ];
        if let Some(k) = attested_key_id {
            binds.push(SqlValue::Text(k.to_owned()));
        }
        if let Some(k) = attesting_key_id {
            binds.push(SqlValue::Text(k.to_owned()));
        }
        let sql = sqlite_composers_referencing_any_sql(
            attested_key_id.is_some(),
            attesting_key_id.is_some(),
        );
        let (read, bytes) = self
            .read_measured(
                move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
                    let mut stmt = conn.prepare(&sql)?;
                    let rows =
                        stmt.query_map(params_from_iter(binds.iter()), sqlite_row_to_attestation)?;
                    rows.collect()
                },
            )
            .await;
        read.map_err(|e| {
            crate::federation::Error::Backend(format!("list_composers_referencing_any: {e}"))
        })
        .inspect(|rows| {
            crate::observe::record_read(
                crate::observe::StoreBackend::Sqlite,
                crate::observe::Door::ListComposersReferencingAny,
                attested_key_id.or(attesting_key_id).unwrap_or("*"),
                rows,
                bytes,
            )
        })
    }

    /// v53.1.6 — V180's `(attesting_key_id, dimension, evidence_refs[0])`
    /// seek; the expression is spelled exactly as the index is.
    /// v55.0.0 (CIRISPersist#989) — V190's `(dimension, evidence_refs[0])`
    /// seek: every attester's rows on one dimension citing one blob.
    async fn list_attestations_citing_by_dimension(
        &self,
        dimension: &str,
        evidence_ref: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        let binds: Vec<SqlValue> = vec![
            SqlValue::Text(dimension.to_owned()),
            SqlValue::Text(evidence_ref.to_owned()),
        ];
        let sql = format!(
            "SELECT {SQLITE_ATTESTATION_COLUMNS} FROM federation_attestations \
             WHERE dimension = ?1 \
               AND json_extract(attestation_envelope, '$.evidence_refs[0]') = ?2 \
               AND tier = 'federation' \
             ORDER BY asserted_at DESC"
        );
        let (read, bytes) = self
            .read_measured(
                move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
                    let mut stmt = conn.prepare(&sql)?;
                    let rows =
                        stmt.query_map(params_from_iter(binds.iter()), sqlite_row_to_attestation)?;
                    rows.collect()
                },
            )
            .await;
        read.map_err(|e| {
            crate::federation::Error::Backend(format!("list_attestations_citing_by_dimension: {e}"))
        })
        .inspect(|rows| {
            crate::observe::record_read(
                crate::observe::StoreBackend::Sqlite,
                crate::observe::Door::ListAttestationsByDimensionCiting,
                dimension,
                rows,
                bytes,
            )
        })
    }

    /// v53.1.6 — V150's `(cohort_scope, cohort_target)` seek over the
    /// generated column, then the dimension prefix.
    async fn list_targeted_by_dimension_prefix(
        &self,
        cohort_scopes: &[&str],
        cohort_target: &str,
        dimension_prefix: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        if cohort_scopes.is_empty() {
            return Ok(Vec::new());
        }
        let mut binds: Vec<SqlValue> = vec![SqlValue::Text(cohort_target.to_owned())];
        let prefix_sql = sqlite_dimension_prefix_clause(dimension_prefix, &mut binds);
        let scope_phs: Vec<String> = cohort_scopes
            .iter()
            .map(|sc| {
                binds.push(SqlValue::Text((*sc).to_owned()));
                format!("?{}", binds.len())
            })
            .collect();
        let sql = format!(
            "SELECT {SQLITE_ATTESTATION_COLUMNS} FROM federation_attestations \
             WHERE cohort_scope IN ({scopes}) AND cohort_target = ?1 AND tier = 'federation' \
               AND {prefix_sql} \
             ORDER BY asserted_at DESC",
            scopes = scope_phs.join(", "),
        );
        let (read, bytes) = self
            .read_measured(
                move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
                    let mut stmt = conn.prepare(&sql)?;
                    let rows =
                        stmt.query_map(params_from_iter(binds.iter()), sqlite_row_to_attestation)?;
                    rows.collect()
                },
            )
            .await;
        read.map_err(|e| {
            crate::federation::Error::Backend(format!("list_targeted_by_dimension_prefix: {e}"))
        })
        .inspect(|rows| {
            crate::observe::record_read(
                crate::observe::StoreBackend::Sqlite,
                crate::observe::Door::ListTargetedByDimensionPrefix,
                cohort_target,
                rows,
                bytes,
            )
        })
    }

    async fn list_consent_peers(
        &self,
        node_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        // v60.0.0 (CIRISPersist#934 step 4) — one fold over the typed read.
        let peers =
            crate::federation::consent_admit::list_consent_peers_planned(self, node_key_id).await?;
        Ok(peers)
    }

    /// v21.2.0 (CIRISPersist#509 FLOOR) — `node_key_id`'s LIVE
    /// `consent:replication:v1` self-grants: candidate rows filtered by
    /// `attesting_key_id` + an `EXISTS` against `consent_peer_set`
    /// (already revocation-folded at write time — see
    /// `sqlite_project_consent_peer_set`); the dimension is then
    /// confirmed in Rust (`federation_attestations` has no `dimension`
    /// column — it lives inside the JSON envelope).
    async fn list_live_consent_grants_by(
        &self,
        node_key_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        // v60.0.0 (CIRISPersist#934 step 4) — one fold over the typed read.
        let rows = crate::federation::consent_admit::live_consent_grants_planned(
            self,
            crate::federation::consent_admit::ConsentRead::Node(node_key_id),
        )
        .await?;
        Ok(rows)
    }

    /// v21.2.0 (CIRISPersist#509 FLOOR) — the `promote_consented_backlog`
    /// sweep's page source: a plain ascending-`attestation_id` keyset
    /// cursor over `local`-tier rows.
    async fn list_local_tier_attestations(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        let after = after_attestation_id.map(str::to_owned);
        let limit = i64::from(limit);
        let (read, bytes) = self.read_measured(move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT attestation_id, attesting_key_id, attested_key_id, attestation_type, \
                    weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
                    subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
                 FROM federation_attestations \
                 WHERE tier = 'local' AND (?1 IS NULL OR attestation_id > ?1) \
                 ORDER BY attestation_id ASC LIMIT ?2",
            )?;
            let rows =
                stmt.query_map(rusqlite::params![after, limit], sqlite_row_to_attestation)?;
            rows.collect()
        }).await;
        read.map_err(|e| {
            crate::federation::Error::Backend(format!("list_local_tier_attestations: {e}"))
        })
        .inspect(|rows| {
            crate::observe::record_read(
                crate::observe::StoreBackend::Sqlite,
                crate::observe::Door::ListLocalTierAttestations,
                after_attestation_id.unwrap_or("*"),
                rows,
                bytes,
            )
        })
    }

    /// v21.12.0 (CIRISPersist#530) — the repair sweep's page source: the
    /// stranded rows (`tier = 'federation'` with a suppressed
    /// `cohort_scope`). Structural twin of `list_local_tier_attestations`;
    /// only the `WHERE` predicate differs (`tier = 'federation'` +
    /// `cohort_scope IN ('self','family')` — the two
    /// `is_structurally_invisible` scopes, spelled literally to keep the
    /// index-friendly SQL self-contained). v50.0.0 (CIRISPersist#919) —
    /// stranded rows only: a row whose envelope names a cohort target was
    /// placed there and is excluded by
    /// [`crate::federation::admission::sqlite_envelope_names_no_cohort_target`],
    /// inside the `LIMIT`, so the keyset walk never ends on an excluded page.
    async fn list_widening_candidates(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        let after = after_attestation_id.map(str::to_owned);
        let limit = i64::from(limit);
        // TA-prod1 — the composer probe compares `= +a.attestation_id`: a
        // bare TEXT column's affinity makes `composer_ref`'s expression
        // column ineligible, so the seek stopped at (attester, type) and
        // walked every composer of that type by that attester per candidate.
        let unplaced = crate::federation::admission::sqlite_envelope_names_no_cohort_target(
            "a.attestation_envelope",
        );
        let (read, bytes) = self.read_measured(move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
            let mut stmt = conn.prepare(&format!(
                "SELECT attestation_id, attesting_key_id, attested_key_id, attestation_type, \
                    weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
                    subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
                 FROM federation_attestations a \
                 WHERE a.tier = 'federation' AND a.cohort_scope IN ('self', 'family') \
                   AND {unplaced} \
                   AND (?1 IS NULL OR a.attestation_id > ?1) \
                   AND NOT EXISTS (SELECT 1 FROM federation_attestations s \
                                   WHERE s.attestation_type = ?3 \
                                     AND s.attesting_key_id = a.attesting_key_id \
                                     AND json_extract(s.attestation_envelope, \
                                                      '$.references_attestation_id') \
                                         = +a.attestation_id) \
                   AND NOT EXISTS (SELECT 1 FROM federation_attestations e \
                                   WHERE e.tier = 'federation' \
                                     AND e.cohort_scope NOT IN ('self', 'family') \
                                     AND e.attestation_type = ?4 \
                                     AND a.attestation_type = ?4 \
                                     AND e.attesting_key_id = a.attesting_key_id \
                                     AND e.attested_key_id = a.attested_key_id \
                                     AND json_extract(e.attestation_envelope, '$.dimension') \
                                         = json_extract(a.attestation_envelope, '$.dimension')) \
                 ORDER BY a.attestation_id ASC LIMIT ?2",
            ))?;
            // The pointer read names its DISCRIMINATOR in the same breath: the
            // composer is bound from the closed constant, never a hand-typed
            // literal (CC 4.5.1.1 op-separation —
            // `supersets::tests::every_pointer_read_is_discriminator_guarded`).
            let composer = crate::federation::types::attestation_type::SUPERSEDES;
            // v41.1.0 (#807) — the equivalence arm is restricted to
            // `delegates_to`, where `(attester, attested, dimension)` IDENTIFIES
            // the edge (one attester's binding of one key on one dimension; the
            // owner seat counts each attester once). It must NOT be generalized:
            // two `scores` or `chat:` rows share all four and are different
            // claims, so a wider one settles nothing about the others.
            let edge = crate::federation::types::attestation_type::DELEGATES_TO;
            let rows = stmt.query_map(
                rusqlite::params![after, limit, composer, edge],
                sqlite_row_to_attestation,
            )?;
            rows.collect()
        }).await;
        read.map_err(|e| {
            crate::federation::Error::Backend(format!("list_widening_candidates: {e}"))
        })
        .inspect(|rows| {
            crate::observe::record_read(
                crate::observe::StoreBackend::Sqlite,
                crate::observe::Door::ListWideningCandidates,
                after_attestation_id.unwrap_or("*"),
                rows,
                bytes,
            )
        })
    }

    /// v31.0.0 (CIRISPersist#650) — the unfiltered corpus enumerator.
    /// Structural twin of `list_local_tier_attestations` with the tier
    /// predicate REMOVED: a fold that runs over a tier partition is a fold that
    /// can resurrect the half it could not see.
    async fn list_attestations_for_migration(
        &self,
        after_attestation_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        let after = after_attestation_id.map(str::to_owned);
        let limit = i64::from(limit);
        let (read, bytes) = self.read_measured(move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT attestation_id, attesting_key_id, attested_key_id, attestation_type, \
                    weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
                    subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
                 FROM federation_attestations \
                 WHERE (?1 IS NULL OR attestation_id > ?1) \
                 ORDER BY attestation_id ASC LIMIT ?2",
            )?;
            let rows =
                stmt.query_map(rusqlite::params![after, limit], sqlite_row_to_attestation)?;
            rows.collect()
        }).await;
        read.map_err(|e| {
            crate::federation::Error::Backend(format!("list_attestations_for_migration: {e}"))
        })
        .inspect(|rows| {
            crate::observe::record_read(
                crate::observe::StoreBackend::Sqlite,
                crate::observe::Door::ListAttestationsForMigration,
                after_attestation_id.unwrap_or("*"),
                rows,
                bytes,
            )
        })
    }

    /// v31.0.0 (CIRISPersist#650) — hard-delete one attestation row.
    /// `attestation_subjects` follows via `ON DELETE CASCADE` (V106).
    /// v38.7.0 (CIRISPersist#780) — index-only hash page for one kind.
    async fn list_key_plane_wire_hashes_since(
        &self,
        family: &str,
        after_content_hash: Option<&str>,
        limit: u32,
    ) -> Result<Vec<String>, crate::federation::Error> {
        // v60.0.0 (CIRISPersist#1105) — one shared read plan.
        let hashes = crate::federation::key_plane::list_key_plane_wire_hashes_planned(
            self,
            family,
            after_content_hash,
            limit,
        )
        .await?;
        Ok(hashes)
    }

    async fn dag_streams_naming(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<String>>, crate::federation::Error> {
        let sha = sha256.to_vec();
        let streams: Vec<String> = self
            .read(move |conn| -> Result<Vec<String>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT stream_id FROM federation_dag_chunks WHERE chunk_sha256 = ?1 \
                     UNION \
                     SELECT stream_id FROM federation_dag_chunks WHERE manifest_sha256 = ?1 \
                     ORDER BY 1",
                )?;
                let it = stmt.query_map(rusqlite::params![sha], |r| r.get(0))?;
                it.collect()
            })
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("dag_streams_naming: {e}")))?;
        Ok(Some(streams))
    }

    async fn dag_manifests_of_chunk(
        &self,
        chunk_sha256: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, crate::federation::Error> {
        // v53.1.0 (#979) — V176 (chunk → manifest) and V160 (child → root).
        let sha = chunk_sha256.to_vec();
        let rows: Vec<Vec<u8>> = self
            .read(move |conn| -> Result<Vec<Vec<u8>>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT manifest_sha256 FROM federation_dag_chunks WHERE chunk_sha256 = ?1 \
                     UNION \
                     SELECT root_sha256 FROM federation_manifest_children WHERE child_sha256 = ?1",
                )?;
                let it = stmt.query_map(rusqlite::params![sha], |r| r.get(0))?;
                it.collect()
            })
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("dag_manifests_of_chunk: {e}"))
            })?;
        rows.into_iter()
            .map(|v| {
                <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
                    crate::federation::Error::Backend(
                        "dag_manifests_of_chunk: a 32-byte sha".into(),
                    )
                })
            })
            .collect()
    }

    async fn attestations_binding_content(
        &self,
        content_sha256: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        // v8.7.2 (CIRISPersist#233 follow-on, CEG RC27 §11.10) — the
        // content-establishing `scores` rows that bind `content_sha256`
        // in their envelope `evidence_refs` array. SQLite has no native
        // JSON-array `contains`, so the SQL prefilters to federation-tier
        // `scores` rows whose envelope mentions the hash via a substring
        // LIKE (cheap, false-positive-tolerant), then the exact
        // `evidence_refs` set-membership is confirmed in Rust against the
        // parsed envelope. No new index — the V054 index is on
        // `cirisnode_contributions.media_content_sha256`, a different
        // table; this scan is over `federation_attestations`.
        let sha = content_sha256.to_owned();
        let like = format!("%{sha}%");
        let (read, bytes) = self.read_measured(move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT attestation_id, attesting_key_id, attested_key_id, attestation_type, \
                        weight, asserted_at, expires_at, attestation_envelope, \
                        original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                        scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
                        subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
                     FROM federation_attestations \
                     WHERE attestation_type = 'scores' AND tier = 'federation' \
                        AND attestation_envelope LIKE ?1 \
                     ORDER BY asserted_at DESC",
            )?;
            let rows = stmt.query_map([&like], sqlite_row_to_attestation)?;
            rows.collect::<Result<Vec<_>, _>>()
        }).await;
        read.map(|atts| {
            atts.into_iter()
                .filter(|a| {
                    crate::federation::admission::envelope_binds_content(
                        &a.attestation_envelope,
                        &sha,
                    )
                })
                .collect::<Vec<_>>()
        })
        .map_err(|e| {
            crate::federation::Error::Backend(format!("attestations_binding_content: {e}"))
        })
        .inspect(|rows| {
            crate::observe::record_read(
                crate::observe::StoreBackend::Sqlite,
                crate::observe::Door::AttestationsBindingContent,
                content_sha256,
                rows,
                bytes,
            )
        })
    }

    async fn put_revocation(
        &self,
        _revocation: crate::federation::SignedRevocation,
    ) -> Result<(), crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "put_revocation",
        })
    }

    async fn revocations_for_subject(
        &self,
        revoked_key_sha256_ed25519_raw: &str,
    ) -> Result<Vec<crate::federation::Revocation>, crate::federation::Error> {
        let digest = revoked_key_sha256_ed25519_raw.to_owned();
        self.read(
            move |conn| -> Result<Vec<crate::federation::Revocation>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT revocation_id, revoked_key_id, revoking_key_id, reason, \
                        revoked_at, effective_at, revocation_envelope, \
                        original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                        scrub_key_id, scrub_timestamp, pqc_completed_at, observed_region, \
                        revoked_after, persist_row_hash, revoked_key_sha256_ed25519_raw \
                     FROM federation_revocations \
                     WHERE revoked_key_sha256_ed25519_raw = ?1 \
                     ORDER BY effective_at DESC",
                )?;
                let rows = stmt.query_map([&digest], sqlite_row_to_revocation)?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("revocations_for_subject: {e}")))
    }

    // ── CEG 0.7 identity_occurrence + family (v3.12.0, #153) ───────

    async fn put_delivery_receipt_edition2(
        &self,
        receipt: crate::federation::stream_receipt::DeliveryReceipt,
    ) -> Result<(), crate::federation::Error> {
        // v62.0.0 (wave T2) — the signature is the edition-2 door's; the
        // JOIN and equivocation steps are the receipt door's own.
        crate::federation::blob_admit::put_delivery_receipt_edition2_planned(self, receipt)
            .await
            .map_err(|e| match e {
                crate::federation::BlobError::InvalidArgument(m) => {
                    crate::federation::Error::InvalidArgument(m)
                }
                other => crate::federation::Error::Backend(other.to_string()),
            })
    }

    async fn list_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        let key = identity_key_id.to_owned();
        self.read(
            move |conn| -> Result<Vec<crate::federation::IdentityOccurrence>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT identity_key_id, occurrence_key_id, device_class, \
                        hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                        pubkey_x25519_base64, pubkey_ml_kem_768_base64, transport_binding \
                     FROM federation_identity_occurrences \
                     WHERE identity_key_id = ?1 \
                     ORDER BY occurrence_key_id ASC",
                )?;
                let rows = stmt.query_map([&key], sqlite_row_to_identity_occurrence)?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("list_identity_occurrences_for: {e}"))
        })
    }

    async fn list_signed_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::SignedIdentityOccurrence>, crate::federation::Error> {
        let key = identity_key_id.to_owned();
        self
            .read(
                move |conn| -> Result<
                    Vec<crate::federation::SignedIdentityOccurrence>,
                    rusqlite::Error,
                > {
                    // #418 replication read: only rows that were signed-put carry the
                    // signature container; trusted-local rows (NULL sig cols) are omitted.
                    let mut stmt = conn.prepare(
                        "SELECT identity_key_id, occurrence_key_id, device_class, \
                        hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                        pubkey_x25519_base64, pubkey_ml_kem_768_base64, transport_binding, \
                        attesting_key_id, signed_envelope, signature \
                     FROM federation_identity_occurrences \
                     WHERE identity_key_id = ?1 \
                       AND attesting_key_id IS NOT NULL \
                       AND signed_envelope IS NOT NULL \
                       AND (signature IS NOT NULL \
                            OR json_extract(signed_envelope, '$.ceg_statement') IS NOT NULL) \
                     ORDER BY occurrence_key_id ASC",
                    )?;
                    let rows = stmt.query_map([&key], sqlite_row_to_signed_identity_occurrence)?;
                    rows.collect()
                },
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!(
                    "list_signed_identity_occurrences_for: {e}"
                ))
            })
    }

    async fn list_identity_occurrences_by_occurrence_key(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        #[cfg(test)]
        self.test_hooks
            .fail_if_armed("list_identity_occurrences_by_occurrence_key")?;
        let key = occurrence_key_id.to_owned();
        self.read(
            move |conn| -> Result<Vec<crate::federation::IdentityOccurrence>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT identity_key_id, occurrence_key_id, device_class, \
                        hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                        pubkey_x25519_base64, pubkey_ml_kem_768_base64, transport_binding \
                     FROM federation_identity_occurrences \
                     WHERE occurrence_key_id = ?1 ORDER BY identity_key_id",
                )?;
                let rows = stmt.query_map([&key], sqlite_row_to_identity_occurrence)?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!(
                "list_identity_occurrences_by_occurrence_key: {e}"
            ))
        })
    }

    async fn lookup_identity_for_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<crate::federation::IdentityOccurrence>, crate::federation::Error> {
        let key = occurrence_key_id.to_owned();
        self.read(
            move |conn| -> Result<Option<crate::federation::IdentityOccurrence>, rusqlite::Error> {
                conn.query_row(
                    "SELECT identity_key_id, occurrence_key_id, device_class, \
                        hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                        pubkey_x25519_base64, pubkey_ml_kem_768_base64, transport_binding \
                     FROM federation_identity_occurrences \
                     WHERE occurrence_key_id = ?1 \
                     ORDER BY (identity_key_id = occurrence_key_id) ASC, \
                              asserted_at DESC, identity_key_id ASC \
                     LIMIT 1",
                    [&key],
                    sqlite_row_to_identity_occurrence,
                )
                .optional()
            },
        )
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("lookup_identity_for_occurrence: {e}"))
        })
    }

    // #249 Cut G2 — supersede + versioning (CIRISServer #249 §3/§8).

    // v62.0.0 (wave T1; CC 2.7.8) — a merge's tips leave the tip store.

    // #249 Cut G2 (§8) — full version chain: history rows + the live current.

    async fn lookup_family(
        &self,
        family_key_id: &str,
    ) -> Result<Option<crate::federation::Family>, crate::federation::Error> {
        let key = family_key_id.to_owned();
        self.read(
            move |conn| -> Result<Option<crate::federation::Family>, rusqlite::Error> {
                conn.query_row(
                    "SELECT family_key_id, family_name, members, founded_at, \
                        consensus_protocol, consensus_protocol_entrenched, dissolved_at, prev_head_digest, charter_digest, persist_row_hash \
                     FROM federation_families WHERE family_key_id = ?1",
                    [&key],
                    sqlite_row_to_family,
                )
                .optional()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("lookup_family: {e}")))
    }

    async fn list_families_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<crate::federation::Family>, crate::federation::Error> {
        // v49.0.0 (CIRISPersist#910) — containment in the family's HISTORY:
        // on the record, or named by a widening. Still raw (a removed member
        // is listed); the `_active` readers fold.
        // sqlite full-scan with members membership check via json_each.
        // EXISTS subquery against json_each unrolls the array and matches
        // any entry whose key_id == the target.
        let key = member_identity_key_id.to_owned();
        self.read(
            move |conn| -> Result<Vec<crate::federation::Family>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT family_key_id, family_name, members, founded_at, \
                        consensus_protocol, consensus_protocol_entrenched, dissolved_at, prev_head_digest, charter_digest, persist_row_hash \
                     FROM federation_families \
                     WHERE EXISTS ( \
                         SELECT 1 FROM json_each(federation_families.members) \
                         WHERE json_extract(value, '$.key_id') = ?1 \
                     ) OR family_key_id IN ( \
                         SELECT family_key_id \
                         FROM federation_family_membership_widenings \
                         WHERE member_key_id = ?1 \
                     ) \
                     ORDER BY family_key_id ASC",
                )?;
                let rows = stmt.query_map([&key], sqlite_row_to_family)?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("list_families_for_member: {e}")))
    }

    async fn lookup_community(
        &self,
        community_key_id: &str,
    ) -> Result<Option<crate::federation::Community>, crate::federation::Error> {
        let key = community_key_id.to_owned();
        self.read(
            move |conn| -> Result<Option<crate::federation::Community>, rusqlite::Error> {
                conn.query_row(
                    "SELECT community_key_id, community_name, members, founded_at, \
                        consensus_protocol, policy_blob, prev_head_digest, charter_digest, persist_row_hash \
                     FROM federation_communities WHERE community_key_id = ?1",
                    [&key],
                    sqlite_row_to_community,
                )
                .optional()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("lookup_community: {e}")))
    }

    async fn list_communities_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<crate::federation::Community>, crate::federation::Error> {
        // sqlite full-scan with members membership check via json_each.
        // EXISTS subquery against json_each unrolls the array and matches
        // any entry whose key_id == the target.
        let key = member_identity_key_id.to_owned();
        self.read(
            move |conn| -> Result<Vec<crate::federation::Community>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT community_key_id, community_name, members, founded_at, \
                        consensus_protocol, policy_blob, prev_head_digest, charter_digest, persist_row_hash \
                     FROM federation_communities \
                     WHERE EXISTS ( \
                         SELECT 1 FROM json_each(federation_communities.members) \
                         WHERE json_extract(value, '$.key_id') = ?1 \
                     ) OR community_key_id IN ( \
                         SELECT community_key_id \
                         FROM federation_community_membership_widenings \
                         WHERE member_key_id = ?1 \
                     ) \
                     ORDER BY community_key_id ASC",
                )?;
                let rows = stmt.query_map([&key], sqlite_row_to_community)?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("list_communities_for_member: {e}")))
    }

    async fn set_active_halt(
        &self,
        family_key_id: &str,
        active_halt_id: &str,
        latch_json: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        let fam = family_key_id.to_owned();
        let halt = active_halt_id.to_owned();
        let latch = latch_json.map(str::to_owned);
        let now = crate::host::clock::now().to_rfc3339();
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            // v62.0.0 (HALT-235) — the latch is written with the row; a
            // re-store of the SAME halt keeps its receipt instant (`set_at`, a
            // report: the fuse is the latch's counted `elapsed_ms`).
            conn.execute(
                "INSERT INTO accord_active_halt \
                    (family_key_id, active_halt_id, set_at, latch_json) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(family_key_id) DO UPDATE SET \
                    set_at = CASE WHEN accord_active_halt.active_halt_id = \
                        excluded.active_halt_id THEN accord_active_halt.set_at \
                        ELSE excluded.set_at END, \
                    active_halt_id = excluded.active_halt_id, \
                    latch_json = excluded.latch_json",
                rusqlite::params![fam, halt, now, latch],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("set_active_halt: {e}")))?;
        Ok(())
    }

    async fn get_active_halt(
        &self,
        family_key_id: &str,
    ) -> Result<Option<crate::federation::types::ActiveHalt>, crate::federation::Error> {
        let fam = family_key_id.to_owned();
        self.read(
            move |conn| -> Result<Option<crate::federation::types::ActiveHalt>, rusqlite::Error> {
                conn.query_row(
                    "SELECT family_key_id, active_halt_id, set_at, latch_json \
                     FROM accord_active_halt \
                     WHERE family_key_id = ?1 AND active_halt_id <> ''",
                    [&fam],
                    sqlite_row_to_active_halt,
                )
                .optional()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("get_active_halt: {e}")))
    }

    async fn get_halt_latch(
        &self,
        family_key_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let fam = family_key_id.to_owned();
        self.read(move |conn| -> Result<Option<String>, rusqlite::Error> {
            conn.query_row(
                "SELECT latch_json FROM accord_active_halt WHERE family_key_id = ?1",
                [&fam],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map(Option::flatten)
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("get_halt_latch: {e}")))
    }

    async fn clear_active_halt(
        &self,
        family_key_id: &str,
        active_halt_id: &str,
    ) -> Result<(), crate::federation::Error> {
        let fam = family_key_id.to_owned();
        let halt = active_halt_id.to_owned();
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            // Clear only the matching halt — a replayed resume against a stale
            // halt id is a no-op (0 rows).
            conn.execute(
                "DELETE FROM accord_active_halt \
                 WHERE family_key_id = ?1 AND active_halt_id = ?2",
                rusqlite::params![fam, halt],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("clear_active_halt: {e}")))?;
        Ok(())
    }

    // ─── v4.8.0 (CIRISPersist#161, CEG §11.7.1) — membership revocations.

    async fn settle_self_roster_proposal(
        &self,
        proposal_id: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        let (id, outcome) = (proposal_id.to_owned(), outcome.to_owned());
        let at = first_held_instant_text(settled_at);
        self.write(move |conn| {
            conn.execute(
                "UPDATE federation_self_roster_proposals SET settled_at = ?2, outcome = ?3 \
                  WHERE attestation_id = ?1 AND settled_at IS NULL",
                rusqlite::params![id, at, outcome],
            )
        })
        .await
        .map(|_| ())
        .map_err(|e| crate::federation::Error::Backend(format!("self-roster settle: {e}")))
    }

    // ─── v62.0.0 (wave O1, S1) — edition-2 self-roster receipts.

    async fn list_open_edition2_roster_proposals(
        &self,
        identity_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        let identity = identity_key_id.map(str::to_owned);
        let rows = self
            .read(move |conn| -> Result<Vec<SelfRosterRow>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT row_id, identity_key_id, received_at, settled_at, outcome \
                       FROM ceg_roster_proposals \
                      WHERE settled_at IS NULL AND (?1 IS NULL OR identity_key_id = ?1) \
                      ORDER BY received_at, row_id",
                )?;
                let rows = stmt.query_map(rusqlite::params![identity], self_roster_row)?;
                rows.collect()
            })
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("edition-2 roster receipts: {e}"))
            })?;
        rows.into_iter().map(SelfRosterRow::into_receipt).collect()
    }

    async fn list_settled_edition2_roster_proposals(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        let identity = identity_key_id.to_owned();
        let rows = self
            .read(move |conn| -> Result<Vec<SelfRosterRow>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT row_id, identity_key_id, received_at, settled_at, outcome \
                       FROM ceg_roster_proposals \
                      WHERE settled_at IS NOT NULL AND identity_key_id = ?1 \
                      ORDER BY settled_at, row_id",
                )?;
                let rows = stmt.query_map(rusqlite::params![identity], self_roster_row)?;
                rows.collect()
            })
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("edition-2 roster settled: {e}"))
            })?;
        rows.into_iter().map(SelfRosterRow::into_receipt).collect()
    }

    async fn settle_edition2_roster_proposal(
        &self,
        row_id_hex: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        let (id, outcome) = (row_id_hex.to_owned(), outcome.to_owned());
        let at = first_held_instant_text(settled_at);
        self.write(move |conn| {
            conn.execute(
                "UPDATE ceg_roster_proposals SET settled_at = ?2, outcome = ?3 \
                  WHERE row_id = ?1 AND settled_at IS NULL",
                rusqlite::params![id, at, outcome],
            )
        })
        .await
        .map(|_| ())
        .map_err(|e| crate::federation::Error::Backend(format!("edition-2 roster settle: {e}")))
    }

    // ─── v61.3.0 (CIRISPersist#1252, V214) — the cosign hold's ledgers.

    async fn list_open_cosign_receipts(
        &self,
    ) -> Result<Vec<crate::federation::cosign::CosignReceipt>, crate::federation::Error> {
        let rows = self
            .read(move |conn| -> Result<Vec<CosignRow>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT quorum_key, group_kind, group_key_id, proposer_key_id, received_at, \
                            settled_at, outcome \
                       FROM federation_cosign_pending WHERE settled_at IS NULL \
                      ORDER BY received_at, quorum_key",
                )?;
                let rows = stmt.query_map([], cosign_row)?;
                rows.collect()
            })
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("cosign receipts: {e}")))?;
        rows.into_iter().map(CosignRow::into_receipt).collect()
    }

    async fn list_cosign_signatures(
        &self,
        quorum_key: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        let qk = quorum_key.to_owned();
        self.read(
            move |conn| -> Result<Vec<(String, String)>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT attestation_id, signer_key_id FROM federation_cosign_signatures \
                  WHERE quorum_key = ?1 ORDER BY signer_key_id",
                )?;
                let rows = stmt.query_map(rusqlite::params![qk], |r| Ok((r.get(0)?, r.get(1)?)))?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("cosign signatures: {e}")))
    }

    async fn list_cosign_aliases(
        &self,
        quorum_key: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        let q = quorum_key.to_owned();
        self.read(
            move |conn| -> Result<Vec<(String, String)>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                "SELECT alias_attestation_id, held_attestation_id FROM federation_cosign_aliases \
                  WHERE quorum_key = ?1 ORDER BY alias_attestation_id",
            )?;
                let rows = stmt.query_map(rusqlite::params![q], |r| Ok((r.get(0)?, r.get(1)?)))?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("cosign aliases: {e}")))
    }

    async fn cosign_alias(
        &self,
        attestation_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::Error> {
        let a = attestation_id.to_owned();
        self.read(
            move |conn| -> Result<Option<(String, String)>, rusqlite::Error> {
                conn.query_row(
                    "SELECT quorum_key, held_attestation_id FROM federation_cosign_aliases \
                  WHERE alias_attestation_id = ?1",
                    rusqlite::params![a],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("cosign alias: {e}")))
    }

    async fn list_identity_occurrence_revocations_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::IdentityOccurrenceRevocation>, crate::federation::Error>
    {
        let key = identity_key_id.to_owned();
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT identity_key_id, occurrence_key_id, revoked_at, effective_at, \
                        reason, witness_set, persist_row_hash \
                     FROM federation_identity_occurrence_revocations \
                     WHERE identity_key_id = ?1 ORDER BY occurrence_key_id ASC",
            )?;
            let rows = stmt.query_map([&key], sqlite_row_to_identity_occurrence_revocation)?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!(
                "list_identity_occurrence_revocations_for: {e}"
            ))
        })
    }

    async fn list_community_membership_revocations_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::CommunityMembershipRevocation>, crate::federation::Error>
    {
        let key = community_key_id.to_owned();
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT community_key_id, removed_identity_key_id, removed_at, effective_at, \
                        reason, witness_set, persist_row_hash \
                     FROM federation_community_membership_revocations \
                     WHERE community_key_id = ?1 ORDER BY removed_identity_key_id ASC",
            )?;
            let rows = stmt.query_map([&key], sqlite_row_to_community_membership_revocation)?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!(
                "list_community_membership_revocations_for: {e}"
            ))
        })
    }

    async fn list_community_membership_widenings_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::CommunityMembershipWidening>, crate::federation::Error> {
        let key = community_key_id.to_owned();
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT community_key_id, member_key_id, joined_at, effective_at, role, \
                        persist_row_hash \
                     FROM federation_community_membership_widenings \
                     WHERE community_key_id = ?1 \
                     ORDER BY member_key_id ASC, effective_at ASC",
            )?;
            let rows = stmt.query_map([&key], sqlite_row_to_community_membership_widening)?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!(
                "list_community_membership_widenings_for: {e}"
            ))
        })
    }

    // ─── v4.10.0 (CIRISPersist#154, CEG 0.8 §0.8.1) — location proofs.

    // ─── v4.10.0 (CIRISPersist#154, CEG 0.8 §0.8.1) — location proofs.

    // ── Shared-instance leases (CIRISPersist#210) ──────────────────

    // ── transport_destination (CIRISPersist#183, CEG §5.6.8.8.1) ───

    async fn put_transport_destination(
        &self,
        destination: &crate::federation::TransportDestination,
    ) -> Result<(), crate::federation::Error> {
        // v61 (CIRISPersist#934) — the decision is the shared plan's.
        crate::federation::transport_admit::put_transport_destination_planned(self, destination)
            .await
    }

    async fn put_signed_transport_destination(
        &self,
        _signed: &crate::federation::SignedTransportDestination,
    ) -> Result<crate::federation::TransportDestinationApplyOutcome, crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "put_signed_transport_destination",
        })
    }

    async fn list_signed_transport_destinations_for(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::SignedTransportDestination>, crate::federation::Error> {
        let occ = occurrence_key_id.to_owned();
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            // #443 replication read: only signed-put rows carry the signature
            // container; trusted-local rows (NULL sig cols) are omitted.
            // RETIRED rows are INCLUDED — tombstones must gossip.
            let mut stmt = conn.prepare(
                "SELECT occurrence_key_id, transport_kind, destination, asserted_at, last_seen_at, \
                    transport_ed25519_pubkey_base64, transport_x25519_pubkey_base64, \
                    binding_provenance, epoch, retired_at, \
                    attesting_key_id, signed_envelope, signature \
                 FROM transport_destinations \
                 WHERE occurrence_key_id = ?1 \
                   AND attesting_key_id IS NOT NULL \
                   AND signed_envelope IS NOT NULL \
                   AND signature IS NOT NULL \
                 ORDER BY transport_kind",
            )?;
            let rows = stmt.query_map([&occ], sqlite_row_to_signed_transport_destination)?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!(
                "list_signed_transport_destinations_for: {e}"
            ))
        })
    }

    // ── freshness_floor (CIRISPersist#519 item 2a-iii) ─────────────

    async fn freshness_floor(
        &self,
        target_key_id: &str,
        target_kind: &str,
    ) -> Result<Option<crate::federation::types::FreshnessFloor>, crate::federation::Error> {
        let target_key_id = target_key_id.to_owned();
        let target_kind = target_kind.to_owned();
        self
            .read(
                move |conn| -> Result<
                    Option<crate::federation::types::FreshnessFloor>,
                    rusqlite::Error,
                > {
                    use rusqlite::OptionalExtension;
                    conn.query_row(
                        "SELECT target_key_id, target_kind, fresh_as_of, cohort_scope \
                     FROM freshness_floor WHERE target_key_id = ?1 AND target_kind = ?2",
                        rusqlite::params![target_key_id, target_kind],
                        sqlite_row_to_freshness_floor,
                    )
                    .optional()
                },
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("freshness_floor: {e}")))
    }

    // ── hard_case:* emission surface (CIRISPersist#146 Ask 3) ──────

    async fn record_hard_case(
        &self,
        event: crate::federation::HardCaseEvent,
    ) -> Result<(), crate::federation::Error> {
        // v57.0.0 (CIRISPersist#988 item 2) — a `hard_case:{kind}:v1` row on
        // the plane, decided once (`plan_hard_case_row`); `hard_case_events`
        // is its projection, written in the same transaction.
        crate::federation::attestation_admit::record_hard_case_planned(self, event).await
    }

    /// CIRISServer#356 — this backend DOES charge peer writes
    /// (`peer_write_quota.check_write` on the `put_attestation` path), so it
    /// answers rather than taking the `None` default.
    fn peer_quota_observation(
        &self,
    ) -> Option<crate::federation::replication::admission::PeerQuotaObservation> {
        Some(self.peer_write_quota.observe())
    }

    async fn list_hard_case_events(
        &self,
        filter: crate::federation::HardCaseFilter,
    ) -> Result<Vec<crate::federation::HardCaseEvent>, crate::federation::Error> {
        let kind = filter.kind.clone();
        let since_s = filter.since.map(|t| t.to_rfc3339());
        let emitter = filter.emitter_key_id.clone();
        self.read(
            move |conn| -> Result<Vec<crate::federation::HardCaseEvent>, rusqlite::Error> {
                let mut sql = String::from(
                    "SELECT event_id, kind, target_key_id, subject_key_id, detail, emitted_at, \
                        emitter_key_id \
                 FROM hard_case_events",
                );
                let mut conds: Vec<String> = Vec::new();
                let mut vals: Vec<rusqlite::types::Value> = Vec::new();
                if let Some(k) = kind {
                    vals.push(k.into());
                    conds.push(format!("kind = ?{}", vals.len()));
                }
                if let Some(s) = since_s {
                    vals.push(s.into());
                    conds.push(format!("emitted_at >= ?{}", vals.len()));
                }
                if let Some(e) = emitter {
                    vals.push(e.into());
                    conds.push(format!("emitter_key_id = ?{}", vals.len()));
                }
                if !conds.is_empty() {
                    sql.push_str(" WHERE ");
                    sql.push_str(&conds.join(" AND "));
                }
                sql.push_str(" ORDER BY emitted_at DESC, event_id DESC");
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(
                    rusqlite::params_from_iter(vals.iter()),
                    sqlite_row_to_hard_case_event,
                )?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("list_hard_case_events: {e}")))
    }

    // ─── v8.2.0 (CEG 1.0-RC11 §19.1) — WholenessWitness corpus. ─────

    async fn list_consent_revocations(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        // v60.0.0 (CIRISPersist#934 step 4) — one fold over the typed read.
        let rows =
            crate::federation::consent_admit::consent_revocations_planned(self, since).await?;
        Ok(rows)
    }

    // ─── v21.0.0 (CIRISPersist#504 FLOOR) — bulk signed-since reads for the
    //     5 E4 keyless-declaration planes (edge advertise/serve bridge).
    //     Signed-only: `AND authority_key_id IS NOT NULL AND authority_key_id
    //     <> ''` excludes `put_family_local` genesis-bake (and any other
    //     legitimately-unsigned) rows — serving one would hand the edge
    //     responder empty signature bytes.

    async fn list_signed_families_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamily>, crate::federation::Error> {
        let since_at = since.as_ref().map(|(t, _)| t.to_rfc3339());
        let since_id = since.as_ref().map(|(_, id)| id.clone());
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            let mut stmt = conn.prepare(&format!(
                "SELECT *, {pos} AS _pos FROM federation_families \
                 WHERE (?1 IS NULL OR {pos} > ?1 OR ({pos} = ?1 AND family_key_id > ?2)) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY {pos} ASC, family_key_id ASC LIMIT ?3",
                pos = POS_FOUNDED,
            ))?;
            let rows = stmt.query_map(rusqlite::params![since_at, since_id, limit], |row| {
                let pos: String = row.get("_pos")?;
                Ok(crate::federation::ServedFamily {
                    family: sqlite_row_to_signed_family(row)?,
                    admitted_at: parse_rfc3339(&pos),
                })
            })?;
            rows.collect()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("list_signed_families_since: {e}")))
    }

    async fn list_signed_location_proofs_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedLocationProof>, crate::federation::Error> {
        let since_at = since.as_ref().map(|(t, _)| t.to_rfc3339());
        // The row-unique tie-break is (subject_key_id, persist_row_hash) —
        // the table PK is (subject_key_id, asserted_at), one subject holds
        // many proofs. Compared tuple-wise, so a malformed token can only
        // resume EARLY (duplicates), never skip.
        let (since_subj, since_hash) = match since.as_ref() {
            Some((_, id)) => {
                let [a, b] = crate::federation::types::split_resume_id::<2>(id);
                (Some(a.to_owned()), Some(b.to_owned()))
            }
            None => (None, None),
        };
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            let mut stmt = conn.prepare(&format!(
                "SELECT *, {pos} AS _pos FROM federation_location_proofs \
                 WHERE (?1 IS NULL OR {pos} > ?1 OR ({pos} = ?1 AND \
                        (subject_key_id > ?2 OR (subject_key_id = ?2 AND persist_row_hash > ?3)))) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY {pos} ASC, subject_key_id ASC, persist_row_hash ASC LIMIT ?4",
                pos = POS_ASSERTED,
            ))?;
            let rows = stmt.query_map(
                rusqlite::params![since_at, since_subj, since_hash, limit],
                |row| {
                    let pos: String = row.get("_pos")?;
                    Ok(crate::federation::ServedLocationProof {
                        proof: sqlite_row_to_signed_location_proof(row)?,
                        admitted_at: parse_rfc3339(&pos),
                    })
                },
            )?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("list_signed_location_proofs_since: {e}"))
        })
    }

    async fn list_signed_family_membership_revocations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamilyMembershipRevocation>, crate::federation::Error>
    {
        let since_at = since.as_ref().map(|(t, _)| t.to_rfc3339());
        // v49.0.0 (#910.1) — the resume id is the three-part PK.
        let (since_a, since_b, since_c) = match since.as_ref() {
            Some((_, id)) => {
                let [a, b, c] = crate::federation::types::split_resume_id::<3>(id);
                (Some(a.to_owned()), Some(b.to_owned()), Some(c.to_owned()))
            }
            None => (None, None, None),
        };
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            let mut stmt = conn.prepare(&format!(
                "SELECT *, {pos} AS _pos FROM federation_family_membership_revocations \
                 WHERE (?1 IS NULL OR {pos} > ?1 OR ({pos} = ?1 AND \
                        (family_key_id > ?2 OR (family_key_id = ?2 \
                         AND (removed_identity_key_id > ?3 OR (removed_identity_key_id = ?3 \
                         AND effective_at > ?4)))))) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY {pos} ASC, family_key_id ASC, removed_identity_key_id ASC, effective_at ASC \
                 LIMIT ?5",
                pos = POS_REMOVED,
            ))?;
            let rows = stmt.query_map(
                rusqlite::params![since_at, since_a, since_b, since_c, limit],
                |row| {
                    let pos: String = row.get("_pos")?;
                    Ok(crate::federation::ServedFamilyMembershipRevocation {
                        revocation: sqlite_row_to_signed_family_membership_revocation(row)?,
                        admitted_at: parse_rfc3339(&pos),
                    })
                },
            )?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!(
                "list_signed_family_membership_revocations_since: {e}"
            ))
        })
    }

    async fn list_signed_community_membership_revocations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunityMembershipRevocation>, crate::federation::Error>
    {
        let since_at = since.as_ref().map(|(t, _)| t.to_rfc3339());
        // v48.0.0 (#860) — the resume id is the three-part PK.
        let (since_a, since_b, since_c) = match since.as_ref() {
            Some((_, id)) => {
                let [a, b, c] = crate::federation::types::split_resume_id::<3>(id);
                (Some(a.to_owned()), Some(b.to_owned()), Some(c.to_owned()))
            }
            None => (None, None, None),
        };
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            let mut stmt = conn.prepare(&format!(
                "SELECT *, {pos} AS _pos FROM federation_community_membership_revocations \
                 WHERE (?1 IS NULL OR {pos} > ?1 OR ({pos} = ?1 AND \
                        (community_key_id > ?2 OR (community_key_id = ?2 \
                         AND (removed_identity_key_id > ?3 OR (removed_identity_key_id = ?3 \
                         AND effective_at > ?4)))))) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY {pos} ASC, community_key_id ASC, removed_identity_key_id ASC, effective_at ASC \
                 LIMIT ?5",
                pos = POS_REMOVED,
            ))?;
            let rows = stmt.query_map(
                rusqlite::params![since_at, since_a, since_b, since_c, limit],
                |row| {
                    let pos: String = row.get("_pos")?;
                    Ok(crate::federation::ServedCommunityMembershipRevocation {
                        revocation: sqlite_row_to_signed_community_membership_revocation(row)?,
                        admitted_at: parse_rfc3339(&pos),
                    })
                },
            )?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!(
                "list_signed_community_membership_revocations_since: {e}"
            ))
        })
    }

    async fn list_signed_community_membership_widenings_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedCommunityMembershipWidening>, crate::federation::Error>
    {
        let since_at = since.as_ref().map(|(t, _)| t.to_rfc3339());
        let (since_a, since_b, since_c) = match since.as_ref() {
            Some((_, id)) => {
                let [a, b, c] = crate::federation::types::split_resume_id::<3>(id);
                (Some(a.to_owned()), Some(b.to_owned()), Some(c.to_owned()))
            }
            None => (None, None, None),
        };
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            let mut stmt = conn.prepare(&format!(
                "SELECT *, {pos} AS _pos FROM federation_community_membership_widenings \
                 WHERE (?1 IS NULL OR {pos} > ?1 OR ({pos} = ?1 AND \
                        (community_key_id > ?2 OR (community_key_id = ?2 \
                         AND (member_key_id > ?3 OR (member_key_id = ?3 \
                         AND effective_at > ?4)))))) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY {pos} ASC, community_key_id ASC, member_key_id ASC, effective_at ASC \
                 LIMIT ?5",
                pos = POS_JOINED,
            ))?;
            let rows = stmt.query_map(
                rusqlite::params![since_at, since_a, since_b, since_c, limit],
                |row| {
                    let pos: String = row.get("_pos")?;
                    Ok(crate::federation::ServedCommunityMembershipWidening {
                        widening: sqlite_row_to_signed_community_membership_widening(row)?,
                        admitted_at: parse_rfc3339(&pos),
                    })
                },
            )?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!(
                "list_signed_community_membership_widenings_since: {e}"
            ))
        })
    }

    async fn list_signed_family_membership_widenings_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedFamilyMembershipWidening>, crate::federation::Error>
    {
        let since_at = since.as_ref().map(|(t, _)| t.to_rfc3339());
        let (since_a, since_b, since_c) = match since.as_ref() {
            Some((_, id)) => {
                let [a, b, c] = crate::federation::types::split_resume_id::<3>(id);
                (Some(a.to_owned()), Some(b.to_owned()), Some(c.to_owned()))
            }
            None => (None, None, None),
        };
        self.read(move |conn| -> Result<Vec<_>, rusqlite::Error> {
            let mut stmt = conn.prepare(&format!(
                "SELECT *, {pos} AS _pos FROM federation_family_membership_widenings \
                 WHERE (?1 IS NULL OR {pos} > ?1 OR ({pos} = ?1 AND \
                        (family_key_id > ?2 OR (family_key_id = ?2 \
                         AND (member_key_id > ?3 OR (member_key_id = ?3 \
                         AND effective_at > ?4)))))) \
                   AND authority_key_id IS NOT NULL AND authority_key_id <> '' \
                 ORDER BY {pos} ASC, family_key_id ASC, member_key_id ASC, effective_at ASC \
                 LIMIT ?5",
                pos = POS_JOINED,
            ))?;
            let rows = stmt.query_map(
                rusqlite::params![since_at, since_a, since_b, since_c, limit],
                |row| {
                    let pos: String = row.get("_pos")?;
                    Ok(crate::federation::ServedFamilyMembershipWidening {
                        widening: sqlite_row_to_signed_family_membership_widening(row)?,
                        admitted_at: parse_rfc3339(&pos),
                    })
                },
            )?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!(
                "list_signed_family_membership_widenings_since: {e}"
            ))
        })
    }

    // ─── v21.1.0 (CIRISPersist#507c) — bulk signed-since reads for the 5
    //     PRIMARY signed planes.

    async fn list_attestations_since(
        &self,
        _since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        _limit: u32,
    ) -> Result<Vec<crate::federation::ServedAttestation>, crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "list_attestations_since",
        })
    }

    // ─── v21.1.0 (CIRISPersist#507b) — the shared signed-wire content-hash
    //     index (V111 `signed_wire_index`).

    async fn get_attestation(
        &self,
        attestation_id: &str,
    ) -> Result<Option<crate::federation::Attestation>, crate::federation::Error> {
        let id = attestation_id.to_owned();
        let (read, bytes) = self.read_measured(move |conn| -> Result<Option<crate::federation::Attestation>, rusqlite::Error> {
            conn.query_row(
                "SELECT attestation_id, attesting_key_id, attested_key_id, attestation_type, \
                    weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
                    subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
                 FROM federation_attestations WHERE attestation_id = ?1",
                [&id],
                sqlite_row_to_attestation,
            )
            .optional()
        }).await;
        read.map_err(|e| crate::federation::Error::Backend(format!("get_attestation: {e}")))
            .inspect(|row| {
                crate::observe::record_read(
                    crate::observe::StoreBackend::Sqlite,
                    crate::observe::Door::GetAttestation,
                    attestation_id,
                    row.as_slice(),
                    bytes,
                )
            })
    }

    async fn record_announced_peer(
        &self,
        key_id: &str,
        pubkey_ed25519_base64: &str,
        pubkey_ml_dsa_65_base64: Option<&str>,
        claimed_identity_type: Option<&str>,
        last_seen: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        use crate::federation::Error;
        if key_id.is_empty() || pubkey_ed25519_base64.is_empty() {
            return Err(Error::InvalidArgument(
                "record_announced_peer: key_id and pubkey_ed25519_base64 must be non-empty".into(),
            ));
        }
        let key_id = key_id.to_owned();
        let pubkey = pubkey_ed25519_base64.to_owned();
        let pqc = pubkey_ml_dsa_65_base64.map(str::to_owned);
        let claimed = claimed_identity_type.map(str::to_owned);
        let seen = last_seen.to_rfc3339();
        self.write(move |conn| -> Result<(), Error> {
            // #469 invariant 3 — idempotent refresh, Conflict on pubkey change.
            // The caller (edge) verified announce self-consistency, so a repeat
            // announce with a DIFFERENT pubkey for the same key_id is a genuine
            // identity conflict (LAN key substitution), not a refresh.
            let existing: Option<String> = conn
                .query_row(
                    "SELECT pubkey_ed25519_base64 FROM announced_peers WHERE key_id = ?1",
                    rusqlite::params![key_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| Error::Backend(format!("record_announced_peer lookup: {e}")))?;
            match existing {
                Some(prior) if prior != pubkey => Err(Error::Conflict(format!(
                    "announced peer {key_id}: pubkey differs from the recorded announce \
                     (identity conflict, not a refresh)"
                ))),
                Some(_) => {
                    // Refresh liveness; enrich the PQC half / claimed type when
                    // the new announce carries them (never blank an old value).
                    conn.execute(
                        "UPDATE announced_peers SET \
                             last_seen_at = ?2, \
                             announce_count = announce_count + 1, \
                             pubkey_ml_dsa_65_base64 = COALESCE(?3, pubkey_ml_dsa_65_base64), \
                             claimed_identity_type = COALESCE(?4, claimed_identity_type) \
                         WHERE key_id = ?1",
                        rusqlite::params![key_id, seen, pqc, claimed],
                    )
                    .map_err(|e| Error::Backend(format!("record_announced_peer refresh: {e}")))?;
                    Ok(())
                }
                None => {
                    conn.execute(
                        "INSERT INTO announced_peers (\
                             key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64, \
                             claimed_identity_type, first_seen_at, last_seen_at, announce_count\
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?5, 1)",
                        rusqlite::params![key_id, pubkey, pqc, claimed, seen],
                    )
                    .map_err(|e| Error::Backend(format!("record_announced_peer insert: {e}")))?;
                    Ok(())
                }
            }
        })
        .await
    }

    async fn list_announced_peers(
        &self,
    ) -> Result<Vec<crate::federation::types::AnnouncedPeer>, crate::federation::Error> {
        use crate::federation::Error;
        self.read(
            move |conn| -> Result<Vec<crate::federation::types::AnnouncedPeer>, Error> {
                // #469 invariant 4 — anti-join federation_keys: a bookmark whose
                // key_id has since been ADMITTED for real is superseded by the
                // rooted row (read-side; no hook in the admission gate).
                let mut stmt = conn
                    .prepare(
                        "SELECT ap.key_id, ap.pubkey_ed25519_base64, \
                                ap.pubkey_ml_dsa_65_base64, ap.claimed_identity_type, \
                                ap.first_seen_at, ap.last_seen_at, ap.announce_count \
                         FROM announced_peers ap \
                         WHERE NOT EXISTS (\
                             SELECT 1 FROM federation_keys fk WHERE fk.key_id = ap.key_id\
                         ) \
                         ORDER BY ap.last_seen_at DESC",
                    )
                    .map_err(|e| Error::Backend(format!("list_announced_peers prepare: {e}")))?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, i64>(6)?,
                        ))
                    })
                    .map_err(|e| Error::Backend(format!("list_announced_peers query: {e}")))?;
                let mut out = Vec::new();
                for row in rows {
                    let (key_id, pubkey, pqc, claimed, first, last, count) =
                        row.map_err(|e| Error::Backend(format!("list_announced_peers row: {e}")))?;
                    let parse_ts = |s: &str, field: &str| {
                        chrono::DateTime::parse_from_rfc3339(s)
                            .map(|t| t.with_timezone(&chrono::Utc))
                            .map_err(|e| {
                                Error::Backend(format!("list_announced_peers {field}: {e}"))
                            })
                    };
                    out.push(crate::federation::types::AnnouncedPeer {
                        key_id,
                        pubkey_ed25519_base64: pubkey,
                        pubkey_ml_dsa_65_base64: pqc,
                        claimed_identity_type: claimed,
                        first_seen_at: parse_ts(&first, "first_seen_at")?,
                        last_seen_at: parse_ts(&last, "last_seen_at")?,
                        announce_count: count,
                    });
                }
                Ok(out)
            },
        )
        .await
    }

    // ── Trust grants (v1.3.0, CIRISPersist#46 + #47) ───────────────

    // ── Goals: the projection's reads (v60.0.0, CIRISPersist#988 item 4) ──

    // ── Peer-mutation surface (v3.1.0, CIRISPersist#117) ───────────

    async fn remove_peer_record(
        &self,
        key_id: &str,
        hard: bool,
        reason: &str,
        acting_under_delegation_id: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        // v38.0.0 (#721) — a removal is an attributed act; an unrecorded one
        // is the defect (the check_admin_action_attribution discipline).
        if reason.trim().is_empty() {
            return Err(crate::federation::Error::InvalidArgument(
                "remove_peer_record: a removal is an attributed act — `reason` is required \
                 (CIRISPersist#721)"
                    .into(),
            ));
        }
        let key_id_owned = key_id.to_owned();
        let reason_owned = reason.to_owned();
        let delegation_owned = acting_under_delegation_id.map(str::to_owned);
        let now = crate::host::clock::now();
        let now_str = now.to_rfc3339();
        // v57.0.0 (CIRISPersist#988 item 2) — the record's attester, read
        // before the transaction; asked for only once the removal's own
        // refusals have had their say (an act: no attester, no removal).
        let attester = crate::federation::attestation_admit::hard_case_attester(self).await;

        let outcome = self
            .write(
                move |conn| -> Result<Result<(), crate::federation::Error>, rusqlite::Error> {
                    let tx = write_tx(conn)?;

                    // Live-row gate. removed_at TEXT — IS NULL means live.
                    let live: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM federation_peer_metadata \
                         WHERE key_id = ?1 AND removed_at IS NULL",
                            [&key_id_owned],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if live.is_none() {
                        return Ok(Err(crate::federation::Error::PeerNotFound {
                            key_id: key_id_owned.clone(),
                        }));
                    }

                    if hard {
                        // v58.0.0 (CIRISPersist#991) — the key's own
                        // `key:record:v1` claim is the key, not an attestation
                        // that depends on it: not counted, and it leaves with
                        // the key.
                        let count: i64 = tx.query_row(
                            "SELECT COUNT(*) FROM federation_attestations \
                         WHERE (attesting_key_id = ?1 OR attested_key_id = ?1 OR scrub_key_id = ?1) \
                           AND NOT (attesting_key_id = ?1 AND attested_key_id = ?1 \
                                    AND dimension IS ?2)",
                            rusqlite::params![
                                &key_id_owned,
                                crate::federation::key_plane::KEY_RECORD_DIMENSION
                            ],
                            |r| r.get(0),
                        )?;
                        if count > 0 {
                            return Ok(Err(
                                crate::federation::Error::HardRemoveWithActiveAttestations {
                                    key_id: key_id_owned.clone(),
                                    attestation_count: count as usize,
                                },
                            ));
                        }
                        sqlite_drop_key_record_rows(&tx, &key_id_owned)?;
                        // DELETE federation_keys — FK ON DELETE CASCADE on
                        // federation_peer_metadata cleans up the sibling.
                        tx.execute(
                            "DELETE FROM federation_keys WHERE key_id = ?1",
                            [&key_id_owned],
                        )?;
                    } else {
                        // Soft-remove: bump removed_at + updated_at +
                        // recompute persist_row_hash from the mutated row.
                        let row = tx.query_row(
                            "SELECT key_id, alias, trust, notes, policy_blob, \
                                transport_identity, inserted_at \
                         FROM federation_peer_metadata WHERE key_id = ?1",
                            [&key_id_owned],
                            |r| {
                                Ok((
                                    r.get::<_, String>(0)?,
                                    r.get::<_, Option<String>>(1)?,
                                    r.get::<_, String>(2)?,
                                    r.get::<_, Option<String>>(3)?,
                                    r.get::<_, Option<String>>(4)?,
                                    r.get::<_, Option<String>>(5)?,
                                    r.get::<_, String>(6)?,
                                ))
                            },
                        )?;
                        let new_row = sqlite_row_tuple_to_peer_metadata(row, Some(now), now)
                            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                        let new_hash = crate::federation::types::compute_persist_row_hash(&new_row)
                            .map_err(|e| {
                                rusqlite::Error::ToSqlConversionFailure(Box::new(
                                    std::io::Error::other(format!("hash: {e}")),
                                ))
                            })?;
                        tx.execute(
                            "UPDATE federation_peer_metadata SET \
                            removed_at = ?2, updated_at = ?2, persist_row_hash = ?3 \
                         WHERE key_id = ?1",
                            rusqlite::params![key_id_owned, now_str, new_hash],
                        )?;
                        // v38.0.0 (#721, the #707-class third face): the soft
                        // removal changes the SERVED SET (cohort-scoped listing
                        // filters on removed_at) while the sibling key row's serve
                        // position stood still — a synced peer never re-reads it.
                        // Stamp mutated_at through the same allocator every other
                        // mutation door uses, so the cursor planes re-serve.
                        let mutated_at = sqlite_next_key_serve_position(&tx)?;
                        tx.execute(
                            "UPDATE federation_keys SET mutated_at = ?2 WHERE key_id = ?1",
                            rusqlite::params![key_id_owned, mutated_at.to_rfc3339()],
                        )?;
                    }
                    // v38.0.0 (#721) — the removal is ANNOUNCED inside the same
                    // transaction, both faces, exactly like the DSAR sibling: an
                    // admin_action:peer_removal hard_case row carrying the
                    // attribution (delegation_id + reason, the admin_field keys).
                    let event = crate::federation::HardCaseEvent {
                        event_id: uuid::Uuid::new_v4().to_string(),
                        kind: crate::federation::hard_case::admin_action_kind(
                            crate::federation::hard_case::admin_op::PEER_REMOVAL,
                        ),
                        target_key_id: Some(key_id_owned.clone()),
                        subject_key_id: None,
                        detail: serde_json::json!({
                            crate::federation::hard_case::admin_field::DELEGATION_ID: delegation_owned,
                            crate::federation::hard_case::admin_field::REASON: reason_owned,
                            "hard": hard,
                        }),
                        emitted_at: now,
                        emitter_key_id: String::new(),
                    };
                    let plan = || -> Result<_, crate::federation::Error> {
                        let planned = crate::federation::attestation_admit::plan_hard_case_row(
                            &event,
                            &attester?,
                            crate::federation::attestation_admit::PlanInstants {
                                fold_at: now,
                                received_at: now,
                            },
                        )?;
                        Ok(planned)
                    };
                    let planned = match plan() {
                        Ok(p) => p,
                        // Refused: the transaction is dropped, nothing stands.
                        Err(e) => return Ok(Err(e)),
                    };
                    sqlite_store_hard_case(&tx, &planned)?;
                    tx.commit()?;
                    Ok(Ok(()))
                },
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("remove_peer_record sqlite: {e}"))
            })?;
        outcome
    }

    // ─── v10.0.0 — fountain holdings/eviction surface (CIRISPersist#270) ──
    // Delegate to the inherent `Backend` methods of the SAME NAME via
    // fully-qualified syntax (a bare `self.<name>` would re-dispatch to
    // this trait method ⇒ infinite recursion), then map `store::Error`
    // onto `federation::Error::Backend`.

    async fn list_held_fountain_content(
        &self,
        publisher_key_id: &str,
    ) -> Result<Vec<crate::fountain::FountainHeldMeta>, crate::federation::Error> {
        <Self as crate::store::Backend>::list_held_fountain_content(self, publisher_key_id)
            .await
            .map_err(|e| crate::federation::Error::Backend(e.to_string()))
    }

    async fn evict_fountain_content_to_tier(
        &self,
        content_id: &str,
        corpus_kind: &str,
        tier: crate::fountain::FountainTier,
    ) -> Result<u64, crate::federation::Error> {
        <Self as crate::store::Backend>::evict_fountain_content_to_tier(
            self,
            content_id,
            corpus_kind,
            tier,
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(e.to_string()))
    }

    async fn evict_fountain_content_hard_delete(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<u64, crate::federation::Error> {
        <Self as crate::store::Backend>::evict_fountain_content_hard_delete(
            self,
            content_id,
            corpus_kind,
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(e.to_string()))
    }
}

// ─── Peer-metadata update helpers (v3.1.0, CIRISPersist#117) ───────

/// Row-tuple shape read from `federation_peer_metadata` for the
/// canonical-hash hydrator. Order: `key_id, alias, trust, notes,
/// policy_blob, transport_identity, inserted_at`.
type PeerMetadataRowTuple = (
    String,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
);

/// Hydrate a row-tuple read from federation_peer_metadata into a
/// [`crate::federation::PeerMetadataRow`] suitable for canonical-bytes
/// hashing. `removed_at_override` lets the soft-remove path stamp the
/// new `removed_at` without a second SELECT after UPDATE.
fn sqlite_row_tuple_to_peer_metadata(
    row: PeerMetadataRowTuple,
    removed_at_override: Option<chrono::DateTime<chrono::Utc>>,
    updated_at: chrono::DateTime<chrono::Utc>,
) -> Result<crate::federation::PeerMetadataRow, crate::federation::Error> {
    let (key_id, alias, trust_str, notes, policy_text, transport_identity, inserted_at_text) = row;
    let trust = crate::federation::TrustClass::from_wire_str(&trust_str).ok_or_else(|| {
        crate::federation::Error::Backend(format!(
            "federation_peer_metadata.trust has unrecognized value {trust_str:?} \
             (CHECK constraint bypass — direct SQL write?)"
        ))
    })?;
    let policy_blob = match policy_text {
        Some(text) => Some(crate::federation::PeerPolicyBlob(
            serde_json::from_str(&text).map_err(|e| {
                crate::federation::Error::Backend(format!("policy_blob JSON decode: {e}"))
            })?,
        )),
        None => None,
    };
    let inserted_at = chrono::DateTime::parse_from_rfc3339(&inserted_at_text)
        .map_err(|e| crate::federation::Error::Backend(format!("inserted_at parse: {e}")))?
        .with_timezone(&chrono::Utc);
    Ok(crate::federation::PeerMetadataRow {
        key_id,
        alias,
        trust,
        notes,
        policy_blob,
        transport_identity,
        removed_at: removed_at_override,
        inserted_at,
        updated_at,
        persist_row_hash: String::new(),
    })
}

// ─── BlobStorage impl (v2.3, CIRISPersist#103) ─────────────────────
//
// Content-addressable byte storage. See `crate::federation::blobs` for
// the trait + types. SQLite uses BLOB for sha256/bytes_inline and TEXT
// JSON-string for the attestation envelope. The holder attestation is
// emitted inside the same transaction as the blob INSERT so a holder-
// attestation FK violation rolls back the blob row too (atomic
// put_blob semantic).

/// v9.1.0 (CIRISPersist#243, FSD §2.4) — a raw `federation_scope_blobs`
/// row as read from rusqlite, before fixed-width length validation.
struct ScopeBlobRow {
    symbol_index: i64,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    tag: Vec<u8>,
    group_dek_epoch: i64,
}

/// rusqlite row mapper for the `symbol_index, nonce, ciphertext, tag,
/// group_dek_epoch` projection.
fn scope_blob_row_from_sqlite(r: &rusqlite::Row<'_>) -> Result<ScopeBlobRow, rusqlite::Error> {
    Ok(ScopeBlobRow {
        symbol_index: r.get::<_, i64>(0)?,
        nonce: r.get::<_, Vec<u8>>(1)?,
        ciphertext: r.get::<_, Vec<u8>>(2)?,
        tag: r.get::<_, Vec<u8>>(3)?,
        group_dek_epoch: r.get::<_, i64>(4)?,
    })
}

/// Length-check the fixed-width columns and build the typed
/// [`crate::federation::ScopeBlobSymbol`].
fn scope_blob_symbol_from_sqlite_row(
    row: ScopeBlobRow,
) -> Result<crate::federation::ScopeBlobSymbol, crate::federation::BlobError> {
    let symbol_index = u16::try_from(row.symbol_index).map_err(|_| {
        crate::federation::BlobError::Backend(format!(
            "federation_scope_blobs.symbol_index out of u16 range: {}",
            row.symbol_index
        ))
    })?;
    let nonce: [u8; 24] = row.nonce.as_slice().try_into().map_err(|_| {
        crate::federation::BlobError::Backend(format!(
            "federation_scope_blobs.nonce is {} bytes, expected 24",
            row.nonce.len()
        ))
    })?;
    let tag: [u8; 16] = row.tag.as_slice().try_into().map_err(|_| {
        crate::federation::BlobError::Backend(format!(
            "federation_scope_blobs.tag is {} bytes, expected 16",
            row.tag.len()
        ))
    })?;
    Ok(crate::federation::ScopeBlobSymbol {
        symbol_index,
        nonce,
        ciphertext: row.ciphertext,
        tag,
        group_dek_epoch: row.group_dek_epoch.max(0) as u64,
    })
}

/// #848 §14 (V146) — the ledger's TEXT instant, byte-compatible with the
/// grant tables' `created_at` default (`strftime('%Y-%m-%d %H:%M:%f','now')`,
/// millisecond precision) so `<=` in SQL compares what the watermark read.
/// v53.0.0 (CIRISPersist#969) — the `federation_stream_deks` projection
/// every stream-DEK read shares, joined to the epoch's V165 count.
const SQLITE_STREAM_DEK_SELECT: &str = "SELECT d.stream_id, d.epoch, d.owner_key_id, \
    d.cohort_scope, d.group_key_id, d.self_retention_wrap, COALESCE(c.chunk_count, 0), \
    d.closed_at IS NOT NULL, d.terminated_at IS NOT NULL, d.supplied, d.room_epoch \
    FROM federation_stream_deks d \
    LEFT JOIN federation_stream_epoch_counts c ON c.stream_id = d.stream_id AND c.epoch = d.epoch";

fn sqlite_stream_dek_row(
    r: &rusqlite::Row<'_>,
) -> Result<crate::federation::StreamDekRecord, rusqlite::Error> {
    Ok(crate::federation::StreamDekRecord {
        stream_id: r.get(0)?,
        epoch: u64::try_from(r.get::<_, i64>(1)?).unwrap_or_default(),
        owner_key_id: r.get(2)?,
        cohort_scope: r.get(3)?,
        group_key_id: r.get(4)?,
        self_retention_wrap: r.get(5)?,
        chunk_count: u64::try_from(r.get::<_, i64>(6)?).unwrap_or_default(),
        closed: r.get(7)?,
        terminated: r.get(8)?,
        supplied: r.get(9)?,
        room_epoch: r
            .get::<_, Option<i64>>(10)?
            .map(|e| u64::try_from(e).unwrap_or_default()),
    })
}

fn format_ledger_instant(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%Y-%m-%d %H:%M:%S%.3f").to_string()
}

fn parse_ledger_instant(t: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S%.f")
        .ok()
        .map(|n| n.and_utc())
}

/// v45.0.0 (CIRISPersist#871, FSD §5) — what the placement gate asks: the
/// cohort this node holds a blob under, from the blob row the write NAMED.
impl crate::federation::renditions::HeldBlobScope for SqliteBackend {
    // v62.0.0 (T2-fix7) — this node's own claims are told apart by its node
    // key (the key its holding claims are signed by).
    fn own_holder_key_id(&self) -> Option<String> {
        crate::federation::FederationDirectory::node_key_id(self)
    }

    async fn held_blob_cohort_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::Error> {
        use crate::federation::BlobStorage as _;
        self.blob_cohort_scope(sha256)
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("held blob cohort_scope: {e}")))
    }

    async fn held_claim_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::holding_claim::ClaimScope>, crate::federation::Error>
    {
        crate::federation::holding_claim::content_claim_scope(self, sha256)
            .await
            .map_err(|e| match e {
                crate::federation::BlobError::InvalidArgument(m) => {
                    crate::federation::Error::InvalidArgument(m)
                }
                other => crate::federation::Error::Backend(format!("held claim scope: {other}")),
            })
    }
}

impl crate::federation::BlobStorage for SqliteBackend {
    fn inline_bytes_cap(&self) -> usize {
        self.inline_bytes_cap
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn perceptual_hash_matcher(&self) -> Option<crate::federation::SharedMatcher> {
        self.perceptual_hash_matcher
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    // v3.9.2 (CIRISPersist#153 Ask 5, CEG 0.7 §10.1.4) — store blob
    // bytes WITHOUT a holding claim (the sealing cascades' floor; they
    // announce through `emit_holding_claim` at the content's scope). Same
    // byte-validation as put_blob; no attestation, no admission gate (local
    // content is the operator's own data — #149 anti-rec).
    async fn blob_cohort_scope(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::BlobError> {
        let sha_vec = sha256.to_vec();
        self.read(move |conn| -> Result<Option<String>, rusqlite::Error> {
            conn.query_row(
                "SELECT cohort_scope FROM federation_blobs WHERE sha256 = ?1",
                rusqlite::params![sha_vec],
                |r| r.get::<_, String>(0),
            )
            .optional()
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("blob_cohort_scope: {e}")))
    }

    async fn blob_crypto_tier(
        &self,
        sha256: &[u8; 32],
    ) -> Result<
        Option<crate::federation::types::cohort_scope::CryptoTier>,
        crate::federation::BlobError,
    > {
        let sha_vec = sha256.to_vec();
        let raw = self
            .read(move |conn| -> Result<Option<String>, rusqlite::Error> {
                conn.query_row(
                    "SELECT crypto_tier FROM federation_blobs WHERE sha256 = ?1",
                    rusqlite::params![sha_vec],
                    |r| r.get::<_, String>(0),
                )
                .optional()
            })
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("blob_crypto_tier: {e}")))?;
        raw.map(|t| {
            crate::federation::types::cohort_scope::CryptoTier::parse_str(&t).ok_or_else(|| {
                crate::federation::BlobError::Backend(format!(
                    "blob_crypto_tier: row carries unknown tier {t:?}"
                ))
            })
        })
        .transpose()
    }

    async fn delete_blob(&self, sha256: &[u8; 32]) -> Result<bool, crate::federation::BlobError> {
        SqliteBackend::delete_blob(self, sha256).await
    }

    async fn announce_held_blob(
        &self,
        sha256: &[u8; 32],
        author_key_id: &str,
        floor: crate::federation::StorageFloor,
    ) -> Result<(), crate::federation::BlobError> {
        // v62.0.0 (E8-fix2) — the sealed-floor announce (I27 / I28).
        crate::federation::blob_admit::announce_held_blob_planned(
            self,
            sha256,
            author_key_id,
            floor,
        )
        .await
    }

    // v4.14.0 (CIRISPersist#152) — at-rest self/family DEK cascade grants.

    // v62.0.3 — restored (v4.14.0, CIRISPersist#152): the at-rest grant row.
    async fn put_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
    ) -> Result<(), crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let recipient = recipient_key_id.to_owned();
        let wrap_alg = wrap_algorithm.to_owned();
        let wrapped = wrapped_dek.to_owned();
        let scope = cohort_scope.to_owned();
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "INSERT INTO federation_blob_key_grants (\
                    at_rest_sha256, recipient_key_id, wrap_algorithm, wrapped_dek, cohort_scope\
                 ) VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT (at_rest_sha256, recipient_key_id) DO NOTHING",
                rusqlite::params![sha_vec, recipient, wrap_alg, wrapped, scope],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("put_at_rest_grant: {e}")))
    }

    async fn replace_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
        cohort_scope: &str,
        grant_row: Option<&str>,
    ) -> Result<(), crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let recipient = recipient_key_id.to_owned();
        let wrap_alg = wrap_algorithm.to_owned();
        let wrapped = wrapped_dek.to_owned();
        let scope = cohort_scope.to_owned();
        let row = grant_row.map(str::to_owned);
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "INSERT INTO federation_blob_key_grants (\
                    at_rest_sha256, recipient_key_id, wrap_algorithm, wrapped_dek, \
                    cohort_scope, grant_row\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT (at_rest_sha256, recipient_key_id) DO UPDATE SET \
                    wrap_algorithm = excluded.wrap_algorithm, \
                    wrapped_dek = excluded.wrapped_dek, \
                    cohort_scope = excluded.cohort_scope, \
                    grant_row = excluded.grant_row",
                rusqlite::params![sha_vec, recipient, wrap_alg, wrapped, scope, row],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("replace_at_rest_grant: {e}")))
    }

    async fn get_at_rest_grant_row(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String, Option<String>)>, crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let recipient = recipient_key_id.to_owned();
        self.read(
            move |conn| -> Result<Option<(String, String, Option<String>)>, rusqlite::Error> {
                conn.query_row(
                    "SELECT wrap_algorithm, wrapped_dek, grant_row \
                     FROM federation_blob_key_grants \
                     WHERE at_rest_sha256 = ?1 AND recipient_key_id = ?2",
                    rusqlite::params![sha_vec, recipient],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .optional()
            },
        )
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("get_at_rest_grant_row: {e}")))
    }

    async fn stamp_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
        wrapped_dek: &str,
        grant_row: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let recipient = recipient_key_id.to_owned();
        let wrapped = wrapped_dek.to_owned();
        let row = grant_row.to_owned();
        self.write(move |conn| -> Result<bool, rusqlite::Error> {
            let n = conn.execute(
                "UPDATE federation_blob_key_grants SET grant_row = ?4 \
                 WHERE at_rest_sha256 = ?1 AND recipient_key_id = ?2 \
                   AND wrapped_dek = ?3 AND grant_row IS NULL",
                rusqlite::params![sha_vec, recipient, wrapped, row],
            )?;
            Ok(n > 0)
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("stamp_at_rest_grant: {e}")))
    }

    async fn get_at_rest_grant(
        &self,
        at_rest_sha256: &[u8; 32],
        recipient_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let recipient = recipient_key_id.to_owned();
        let row = self
            .read(
                move |conn| -> Result<Option<(String, String)>, rusqlite::Error> {
                    conn.query_row(
                        "SELECT wrap_algorithm, wrapped_dek FROM federation_blob_key_grants \
                 WHERE at_rest_sha256 = ?1 AND recipient_key_id = ?2",
                        rusqlite::params![sha_vec, recipient],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                    )
                    .optional()
                },
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("get_at_rest_grant: {e}"))
            })?;
        Ok(row)
    }

    async fn list_at_rest_grant_recipients(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let sentinel = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT.to_owned();
        let out = self
            .read(move |conn| -> Result<Vec<String>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT recipient_key_id FROM federation_blob_key_grants \
                 WHERE at_rest_sha256 = ?1 AND recipient_key_id != ?2 \
                 ORDER BY recipient_key_id",
                )?;
                let rows = stmt
                    .query_map(rusqlite::params![sha_vec, sentinel], |r| {
                        r.get::<_, String>(0)
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("list_at_rest_grant_recipients: {e}"))
            })?;
        Ok(out)
    }

    async fn community_dek_key_grant_dirty(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<bool, crate::federation::BlobError> {
        let (c, m, e) = (
            community_key_id.to_owned(),
            minter_key_id.to_owned(),
            epoch as i64,
        );
        self.read(move |conn| -> Result<bool, rusqlite::Error> {
            // Dirty: a grant exists AND (never emitted OR a grant is NEWER than
            // the stamped watermark). The stamp IS the snapshot's newest
            // `created_at`, so equality means "carried"; a grant landing in
            // that same millisecond after the snapshot is the one window the
            // ledger cannot see — its own door emits (PR #850, round three).
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM federation_community_dek_member_grants g \
                               WHERE g.community_key_id = d.community_key_id \
                                 AND g.minter_key_id = d.minter_key_id AND g.epoch = d.epoch) \
                        AND (d.key_grant_emitted_at IS NULL \
                             OR d.key_grant_emitted_at < (SELECT MAX(g.created_at) \
                                 FROM federation_community_dek_member_grants g \
                                WHERE g.community_key_id = d.community_key_id \
                                  AND g.minter_key_id = d.minter_key_id AND g.epoch = d.epoch)) \
                   FROM federation_community_dek d \
                  WHERE d.community_key_id = ?1 AND d.minter_key_id = ?2 AND d.epoch = ?3",
                rusqlite::params![c, m, e],
                |r| r.get::<_, bool>(0),
            )
            .optional()
            .map(|v| v.unwrap_or(false))
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("community_dek_key_grant_dirty: {e}"))
        })
    }

    async fn community_dek_key_grant_watermark(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        let (c, m, e) = (
            community_key_id.to_owned(),
            minter_key_id.to_owned(),
            epoch as i64,
        );
        self.read(move |conn| -> Result<Option<String>, rusqlite::Error> {
            conn.query_row(
                "SELECT MAX(created_at) FROM federation_community_dek_member_grants \
                  WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3",
                rusqlite::params![c, m, e],
                |r| r.get::<_, Option<String>>(0),
            )
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("community_dek_key_grant_watermark: {e}"))
        })
        .map(|t| t.and_then(|t| parse_ledger_instant(&t)))
    }

    async fn community_dek_mark_key_grant_emitted(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        let (c, m, e) = (
            community_key_id.to_owned(),
            minter_key_id.to_owned(),
            epoch as i64,
        );
        let w = format_ledger_instant(watermark);
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "UPDATE federation_community_dek \
                    SET key_grant_emitted_at = ?4 \
                  WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3 \
                    AND (key_grant_emitted_at IS NULL OR key_grant_emitted_at < ?4)",
                rusqlite::params![c, m, e, w],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!(
                "community_dek_mark_key_grant_emitted: {e}"
            ))
        })
    }

    async fn community_dek_list_key_grant_dirty(
        &self,
        minter_key_id: &str,
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        let m = minter_key_id.to_owned();
        self.read(move |conn| -> Result<Vec<(String, u64)>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT d.community_key_id, d.epoch FROM federation_community_dek d \
                  WHERE d.minter_key_id = ?1 \
                    AND EXISTS(SELECT 1 FROM federation_community_dek_member_grants g \
                                WHERE g.community_key_id = d.community_key_id \
                                  AND g.minter_key_id = d.minter_key_id AND g.epoch = d.epoch) \
                    AND (d.key_grant_emitted_at IS NULL \
                         OR d.key_grant_emitted_at < (SELECT MAX(g.created_at) \
                             FROM federation_community_dek_member_grants g \
                            WHERE g.community_key_id = d.community_key_id \
                              AND g.minter_key_id = d.minter_key_id AND g.epoch = d.epoch)) \
                  ORDER BY d.community_key_id, d.epoch",
            )?;
            let rows = stmt.query_map(rusqlite::params![m], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
            })?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!(
                "community_dek_list_key_grant_dirty: {e}"
            ))
        })
    }

    async fn blob_key_grant_dirty(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let sentinel = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT.to_owned();
        self.read(move |conn| -> Result<bool, rusqlite::Error> {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM federation_blob_key_grants g \
                               WHERE g.at_rest_sha256 = b.sha256 AND g.recipient_key_id != ?2) \
                        AND (b.key_grant_emitted_at IS NULL \
                             OR b.key_grant_emitted_at < (SELECT MAX(g.created_at) \
                                 FROM federation_blob_key_grants g \
                                WHERE g.at_rest_sha256 = b.sha256 AND g.recipient_key_id != ?2)) \
                   FROM federation_blobs b WHERE b.sha256 = ?1",
                rusqlite::params![sha_vec, sentinel],
                |r| r.get::<_, bool>(0),
            )
            .optional()
            .map(|v| v.unwrap_or(false))
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("blob_key_grant_dirty: {e}")))
    }

    async fn blob_key_grant_watermark(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let sentinel = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT.to_owned();
        self.read(move |conn| -> Result<Option<String>, rusqlite::Error> {
            conn.query_row(
                "SELECT MAX(created_at) FROM federation_blob_key_grants \
                  WHERE at_rest_sha256 = ?1 AND recipient_key_id != ?2",
                rusqlite::params![sha_vec, sentinel],
                |r| r.get::<_, Option<String>>(0),
            )
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("blob_key_grant_watermark: {e}"))
        })
        .map(|t| t.and_then(|t| parse_ledger_instant(&t)))
    }

    async fn blob_mark_key_grant_emitted(
        &self,
        at_rest_sha256: &[u8; 32],
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let w = format_ledger_instant(watermark);
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "UPDATE federation_blobs \
                    SET key_grant_emitted_at = ?2 \
                  WHERE sha256 = ?1 \
                    AND (key_grant_emitted_at IS NULL OR key_grant_emitted_at < ?2)",
                rusqlite::params![sha_vec, w],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("blob_mark_key_grant_emitted: {e}"))
        })
    }

    async fn blob_list_key_grant_dirty(
        &self,
        author_key_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        let author = author_key_id.to_owned();
        let sentinel = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT.to_owned();
        self.read(move |conn| -> Result<Vec<[u8; 32]>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT b.sha256 FROM federation_blobs b \
                  WHERE b.author_key_id = ?1 AND b.crypto_tier = 'invisible_encrypted' \
                    AND EXISTS(SELECT 1 FROM federation_blob_key_grants g \
                                WHERE g.at_rest_sha256 = b.sha256 AND g.recipient_key_id != ?2) \
                    AND (b.key_grant_emitted_at IS NULL \
                         OR b.key_grant_emitted_at < (SELECT MAX(g.created_at) \
                             FROM federation_blob_key_grants g \
                            WHERE g.at_rest_sha256 = b.sha256 AND g.recipient_key_id != ?2)) \
                  ORDER BY b.sha256",
            )?;
            let rows = stmt.query_map(rusqlite::params![author, sentinel], |r| {
                let v: Vec<u8> = r.get(0)?;
                Ok(v)
            })?;
            let mut out = Vec::new();
            for v in rows {
                let v = v?;
                if let Ok(a) = <[u8; 32]>::try_from(v.as_slice()) {
                    out.push(a);
                }
            }
            Ok(out)
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("blob_list_key_grant_dirty: {e}"))
        })
    }

    async fn key_grant_pending_put(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
        signer_key_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let (scope, id, signer) = (
            cohort_scope.to_owned(),
            attestation_id.to_owned(),
            signer_key_id.to_owned(),
        );
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "INSERT INTO federation_key_grant_pending \
                    (at_rest_sha256, cohort_scope, attestation_id, signer_key_id) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT (at_rest_sha256, cohort_scope, attestation_id) DO NOTHING",
                rusqlite::params![sha_vec, scope, id, signer],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("key_grant_pending_put: {e}")))
    }

    async fn key_grant_pending_list(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let scope = cohort_scope.to_owned();
        self.read(move |conn| -> Result<Vec<(String, String)>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT attestation_id, signer_key_id FROM federation_key_grant_pending \
                  WHERE at_rest_sha256 = ?1 AND cohort_scope = ?2 ORDER BY created_at, attestation_id",
            )?;
            let it = stmt.query_map(rusqlite::params![sha_vec, scope], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            it.collect()
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("key_grant_pending_list: {e}")))
    }

    async fn key_grant_pending_delete(
        &self,
        at_rest_sha256: &[u8; 32],
        cohort_scope: &str,
        attestation_id: &str,
    ) -> Result<(), crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let (scope, id) = (cohort_scope.to_owned(), attestation_id.to_owned());
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "DELETE FROM federation_key_grant_pending \
                  WHERE at_rest_sha256 = ?1 AND cohort_scope = ?2 AND attestation_id = ?3",
                rusqlite::params![sha_vec, scope, id],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("key_grant_pending_delete: {e}"))
        })
    }

    async fn list_at_rest_grants(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let sentinel = crate::federation::at_rest_cascade::PERSIST_SELF_RECIPIENT.to_owned();
        self.read(
            move |conn| -> Result<Vec<crate::federation::GrantWrap>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT recipient_key_id, wrap_algorithm, wrapped_dek \
                       FROM federation_blob_key_grants \
                      WHERE at_rest_sha256 = ?1 AND recipient_key_id != ?2 \
                      ORDER BY recipient_key_id",
                )?;
                let rows = stmt
                    .query_map(rusqlite::params![sha_vec, sentinel], |r| {
                        Ok(crate::federation::GrantWrap {
                            recipient_key_id: r.get(0)?,
                            wrap_algorithm: r.get(1)?,
                            wrapped_dek: r.get(2)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            },
        )
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("list_at_rest_grants: {e}")))
    }

    // ── v9.0.0 G5 (CC 4.4.3.2.1 / 4.4.3.2.2) community DEK cascade ──
    // #848 (BLOB_REPLICATION.md §11, §16) — every floor here is keyed on the
    // MINTER: an epoch belongs to the occurrence whose cascade minted it, so
    // `(community, epoch)` names nothing without `minter_key_id`.
    async fn community_dek_current_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let epoch = self
            .read(move |conn| -> Result<Option<i64>, rusqlite::Error> {
                conn.query_row(
                    "SELECT epoch FROM federation_community_dek_epoch \
                     WHERE community_key_id = ?1 AND minter_key_id = ?2",
                    rusqlite::params![community, minter],
                    |r| r.get::<_, i64>(0),
                )
                .optional()
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_current_epoch: {e}"))
            })?;
        Ok(epoch.unwrap_or(0).max(0) as u64)
    }

    async fn community_dek_bump_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<u64, crate::federation::BlobError> {
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let new_epoch = self
            .write(move |conn| -> Result<i64, rusqlite::Error> {
                // Upsert: epoch 0 → first bump yields 1; subsequent bumps +1.
                conn.execute(
                    "INSERT INTO federation_community_dek_epoch \
                        (community_key_id, minter_key_id, epoch, rotated_at) \
                     VALUES (?1, ?2, 1, strftime('%Y-%m-%d %H:%M:%f', 'now')) \
                     ON CONFLICT (community_key_id, minter_key_id) DO UPDATE SET \
                        epoch = epoch + 1, rotated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')",
                    rusqlite::params![community, minter],
                )?;
                conn.query_row(
                    "SELECT epoch FROM federation_community_dek_epoch \
                     WHERE community_key_id = ?1 AND minter_key_id = ?2",
                    rusqlite::params![community, minter],
                    |r| r.get::<_, i64>(0),
                )
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_bump_epoch: {e}"))
            })?;
        Ok(new_epoch.max(0) as u64)
    }

    async fn community_dek_put_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wrapped_dek: &str,
    ) -> Result<(), crate::federation::BlobError> {
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = epoch as i64;
        let wrapped = wrapped_dek.to_owned();
        let alg = crate::federation::at_rest_cascade::WRAP_ALGORITHM_CONTENT_MASTER.to_owned();
        // #848 (§15) — `minted_at` is stamped HERE, as RFC 3339, so the
        // rotation compare reads one format on every row this crate writes.
        let minted_at = crate::host::clock::now().to_rfc3339();
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "INSERT INTO federation_community_dek (\
                    community_key_id, minter_key_id, epoch, wrap_algorithm, wrapped_dek, minted_at\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT (community_key_id, minter_key_id, epoch) DO NOTHING",
                rusqlite::params![community, minter, ep, alg, wrapped, minted_at],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("community_dek_put_self_retention: {e}"))
        })?;
        Ok(())
    }

    async fn community_dek_get_self_retention(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<String>, crate::federation::BlobError> {
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = epoch as i64;
        let row = self
            .read(
                move |conn| -> Result<Option<Option<String>>, rusqlite::Error> {
                    conn.query_row(
                        "SELECT wrapped_dek FROM federation_community_dek \
                         WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3",
                        rusqlite::params![community, minter, ep],
                        |r| r.get::<_, Option<String>>(0),
                    )
                    .optional()
                },
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_get_self_retention: {e}"
                ))
            })?;
        Ok(row.flatten())
    }

    async fn community_dek_minted_at(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = epoch as i64;
        let raw = self
            .read(move |conn| -> Result<Option<String>, rusqlite::Error> {
                conn.query_row(
                    "SELECT minted_at FROM federation_community_dek \
                     WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3",
                    rusqlite::params![community, minter, ep],
                    |r| r.get::<_, String>(0),
                )
                .optional()
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_minted_at: {e}"))
            })?;
        raw.map(|s| {
            crate::store::sqlite::parse_sqlite_instant(&s).ok_or_else(|| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_minted_at: {s:?} is neither RFC 3339 nor a SQLite instant"
                ))
            })
        })
        .transpose()
    }

    async fn community_dek_put_member_grant(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
        wrap_algorithm: &str,
        wrapped_dek: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = epoch as i64;
        let member = member_key_id.to_owned();
        let alg = wrap_algorithm.to_owned();
        let wrapped = wrapped_dek.to_owned();
        let inserted = self
            .write(move |conn| -> Result<usize, rusqlite::Error> {
                conn.execute(
                    "INSERT INTO federation_community_dek_member_grants (\
                        community_key_id, minter_key_id, epoch, member_key_id, wrap_algorithm, wrapped_dek\
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                     ON CONFLICT (community_key_id, minter_key_id, epoch, member_key_id) DO NOTHING",
                    rusqlite::params![community, minter, ep, member, alg, wrapped],
                )
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_put_member_grant: {e}"
                ))
            })?;
        Ok(inserted > 0)
    }

    async fn community_dek_put_member_grants(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = epoch as i64;
        let wraps = wraps.to_vec();
        self.write(move |conn| -> Result<usize, rusqlite::Error> {
            // #848 (§13) — ONE transaction, a UNION: every row is
            // `DO NOTHING` on the key, so nothing already admitted is
            // touched and a re-applied set writes zero rows.
            let tx = write_tx(conn)?;
            let mut inserted = 0usize;
            for w in &wraps {
                inserted += tx.execute(
                    "INSERT INTO federation_community_dek_member_grants (\
                        community_key_id, minter_key_id, epoch, member_key_id, wrap_algorithm, wrapped_dek\
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                     ON CONFLICT (community_key_id, minter_key_id, epoch, member_key_id) DO NOTHING",
                    rusqlite::params![
                        community,
                        minter,
                        ep,
                        w.recipient_key_id,
                        w.wrap_algorithm,
                        w.wrapped_dek
                    ],
                )?;
            }
            tx.commit()?;
            Ok(inserted)
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("community_dek_put_member_grants: {e}"))
        })
    }

    async fn community_dek_member_grant_recipients(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = epoch as i64;
        let out = self
            .read(move |conn| -> Result<Vec<String>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT member_key_id FROM federation_community_dek_member_grants \
                     WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3 \
                     ORDER BY member_key_id",
                )?;
                let rows = stmt
                    .query_map(rusqlite::params![community, minter, ep], |r| {
                        r.get::<_, String>(0)
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_member_grant_recipients: {e}"
                ))
            })?;
        Ok(out)
    }

    // ── v53.0.0 (CIRISPersist#969) — the stream-epoch DEK (V168) ─────────

    async fn stream_key_state(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamKeyState, crate::federation::BlobError> {
        let sid = stream_id.to_owned();
        self.read(
            move |conn| -> Result<crate::federation::StreamKeyState, rusqlite::Error> {
                let latest = conn
                    .query_row(
                        &format!("{SQLITE_STREAM_DEK_SELECT} WHERE d.stream_id = ?1 ORDER BY d.epoch DESC LIMIT 1"),
                        rusqlite::params![sid],
                        sqlite_stream_dek_row,
                    )
                    .optional()?;
                let has_chunks: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM federation_stream_chunks WHERE stream_id = ?1)",
                    rusqlite::params![sid],
                    |r| r.get(0),
                )?;
                let owner_key_id: Option<String> = conn
                    .query_row(
                        "SELECT owner_key_id FROM federation_streams WHERE stream_id = ?1",
                        rusqlite::params![sid],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                Ok(crate::federation::StreamKeyState {
                    latest,
                    has_chunks,
                    owner_key_id,
                })
            },
        )
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("stream_key_state: {e}")))
    }

    async fn stream_dek_list(
        &self,
        stream_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        let sid = stream_id.to_owned();
        self.read(
            move |conn| -> Result<Vec<crate::federation::StreamDekRecord>, rusqlite::Error> {
                let mut st = conn.prepare(&format!(
                    "{SQLITE_STREAM_DEK_SELECT} WHERE d.stream_id = ?1 ORDER BY d.epoch"
                ))?;
                let rows = st.query_map(rusqlite::params![sid], sqlite_stream_dek_row)?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("stream_dek_list: {e}")))
    }

    async fn stream_dek_insert(
        &self,
        record: &crate::federation::StreamDekRecord,
    ) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
        crate::federation::blob_admit::stream_dek_insert_planned(self, record).await
    }

    async fn stream_dek_evict_room_chunks(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        max_room_epoch: u64,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, crate::federation::BlobError> {
        // v60.0.0 (CIRISPersist#934 step 4) — the selection is shared; the
        // executor runs it inside its delete transaction.
        let n = crate::federation::sweep_plan::evict_room_chunks_planned(
            self,
            community_key_id,
            minter_key_id,
            max_room_epoch,
            now,
        )
        .await?;
        Ok(n)
    }

    async fn stream_dek_close(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        let sid = stream_id.to_owned();
        let ep = epoch as i64;
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "UPDATE federation_stream_deks \
                    SET closed_at = strftime('%Y-%m-%d %H:%M:%f', 'now') \
                  WHERE stream_id = ?1 AND epoch = ?2 AND closed_at IS NULL",
                rusqlite::params![sid, ep],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("stream_dek_close: {e}")))
    }

    async fn stream_dek_put_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        crate::federation::blob_admit::stream_dek_put_grants_planned(
            self,
            stream_id,
            epoch,
            sealer_key_id,
            cohort_scope,
            wraps,
        )
        .await
    }

    async fn stream_dek_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        let (sid, sealer) = (stream_id.to_owned(), sealer_key_id.to_owned());
        let ep = epoch as i64;
        self.read(
            move |conn| -> Result<Vec<crate::federation::GrantWrap>, rusqlite::Error> {
                let mut st = conn.prepare(
                    "SELECT recipient_key_id, wrap_algorithm, wrapped_dek \
                       FROM federation_stream_dek_grants \
                      WHERE stream_id = ?1 AND epoch = ?2 AND sealer_key_id = ?3 \
                      ORDER BY recipient_key_id",
                )?;
                let rows = st.query_map(rusqlite::params![sid, ep, sealer], |r| {
                    Ok(crate::federation::GrantWrap {
                        recipient_key_id: r.get(0)?,
                        wrap_algorithm: r.get(1)?,
                        wrapped_dek: r.get(2)?,
                    })
                })?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("stream_dek_grants: {e}")))
    }

    async fn stream_dek_grants_for_recipient(
        &self,
        stream_id: &str,
        epoch: u64,
        recipient_key_id: &str,
    ) -> Result<Vec<(String, crate::federation::GrantWrap)>, crate::federation::BlobError> {
        let (sid, rcpt) = (stream_id.to_owned(), recipient_key_id.to_owned());
        let ep = epoch as i64;
        self.read(
            move |conn| -> Result<Vec<(String, crate::federation::GrantWrap)>, rusqlite::Error> {
                let mut st = conn.prepare(
                    "SELECT sealer_key_id, recipient_key_id, wrap_algorithm, wrapped_dek \
                       FROM federation_stream_dek_grants \
                      WHERE stream_id = ?1 AND epoch = ?2 AND recipient_key_id = ?3 \
                      ORDER BY sealer_key_id",
                )?;
                let rows = st.query_map(rusqlite::params![sid, ep, rcpt], |r| {
                    Ok((
                        r.get(0)?,
                        crate::federation::GrantWrap {
                            recipient_key_id: r.get(1)?,
                            wrap_algorithm: r.get(2)?,
                            wrapped_dek: r.get(3)?,
                        },
                    ))
                })?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("stream_dek_grants_for_recipient: {e}"))
        })
    }

    async fn stream_dek_key_grant_watermark(
        &self,
        stream_id: &str,
        epoch: u64,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::BlobError> {
        let sid = stream_id.to_owned();
        let ep = epoch as i64;
        self.read(move |conn| -> Result<Option<String>, rusqlite::Error> {
            conn.query_row(
                "SELECT MAX(g.created_at) FROM federation_stream_dek_grants g \
                   JOIN federation_stream_deks d \
                     ON d.stream_id = g.stream_id AND d.epoch = g.epoch \
                    AND d.owner_key_id = g.sealer_key_id \
                  WHERE g.stream_id = ?1 AND g.epoch = ?2",
                rusqlite::params![sid, ep],
                |r| r.get::<_, Option<String>>(0),
            )
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("stream_dek_key_grant_watermark: {e}"))
        })
        .map(|t| t.and_then(|t| parse_ledger_instant(&t)))
    }

    async fn stream_dek_mark_key_grant_emitted(
        &self,
        stream_id: &str,
        epoch: u64,
        watermark: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::BlobError> {
        let sid = stream_id.to_owned();
        let ep = epoch as i64;
        let w = format_ledger_instant(watermark);
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "UPDATE federation_stream_deks SET key_grant_emitted_at = ?3 \
                  WHERE stream_id = ?1 AND epoch = ?2 \
                    AND (key_grant_emitted_at IS NULL OR key_grant_emitted_at < ?3)",
                rusqlite::params![sid, ep, w],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("stream_dek_mark_key_grant_emitted: {e}"))
        })
    }

    async fn stream_dek_list_key_grant_dirty(
        &self,
        owner_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        let owner = owner_key_id.to_owned();
        self.read(
            move |conn| -> Result<Vec<crate::federation::StreamDekRecord>, rusqlite::Error> {
                let mut st = conn.prepare(&format!(
                    "{SQLITE_STREAM_DEK_SELECT} \
                      WHERE d.owner_key_id = ?1 \
                        AND EXISTS(SELECT 1 FROM federation_stream_dek_grants g \
                                    WHERE g.stream_id = d.stream_id AND g.epoch = d.epoch \
                                      AND g.sealer_key_id = d.owner_key_id) \
                        AND (d.key_grant_emitted_at IS NULL \
                             OR d.key_grant_emitted_at < (SELECT MAX(g.created_at) \
                                 FROM federation_stream_dek_grants g \
                                WHERE g.stream_id = d.stream_id AND g.epoch = d.epoch \
                                  AND g.sealer_key_id = d.owner_key_id)) \
                      ORDER BY d.stream_id, d.epoch"
                ))?;
                let rows = st.query_map(rusqlite::params![owner], sqlite_stream_dek_row)?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("stream_dek_list_key_grant_dirty: {e}"))
        })
    }

    async fn stream_dek_list_for_recipients(
        &self,
        recipients: &[String],
        cohort_scope: &str,
        group_key_id: &str,
    ) -> Result<Vec<crate::federation::StreamDekRecord>, crate::federation::BlobError> {
        if recipients.is_empty() {
            return Ok(Vec::new());
        }
        let recipients = recipients.to_vec();
        let scope = cohort_scope.to_owned();
        let group = group_key_id.to_owned();
        self.read(
            move |conn| -> Result<Vec<crate::federation::StreamDekRecord>, rusqlite::Error> {
                let marks = (0..recipients.len())
                    .map(|i| format!("?{}", i + 3))
                    .collect::<Vec<_>>()
                    .join(", ");
                // #984 (row 1) — the GROUP bounds the set: a recipient in two
                // families holds both families' epochs.
                let mut st = conn.prepare(&format!(
                    "{SQLITE_STREAM_DEK_SELECT} \
                      WHERE d.cohort_scope = ?1 AND d.group_key_id = ?2 \
                        AND EXISTS(SELECT 1 FROM federation_stream_dek_grants g \
                                    WHERE g.stream_id = d.stream_id AND g.epoch = d.epoch \
                                      AND g.sealer_key_id = d.owner_key_id \
                                      AND g.recipient_key_id IN ({marks})) \
                      ORDER BY d.stream_id, d.epoch"
                ))?;
                let mut params: Vec<SqlValue> = vec![SqlValue::Text(scope), SqlValue::Text(group)];
                params.extend(recipients.into_iter().map(SqlValue::Text));
                let rows = st.query_map(params_from_iter(params), sqlite_stream_dek_row)?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("stream_dek_list_for_recipients: {e}"))
        })
    }

    async fn community_dek_member_grants_for_epoch(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::GrantWrap>, crate::federation::BlobError> {
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = epoch as i64;
        self.read(
            move |conn| -> Result<Vec<crate::federation::GrantWrap>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT member_key_id, wrap_algorithm, wrapped_dek \
                       FROM federation_community_dek_member_grants \
                      WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3 \
                      ORDER BY member_key_id",
                )?;
                let rows = stmt
                    .query_map(rusqlite::params![community, minter, ep], |r| {
                        Ok(crate::federation::GrantWrap {
                            recipient_key_id: r.get(0)?,
                            wrap_algorithm: r.get(1)?,
                            wrapped_dek: r.get(2)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            },
        )
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!(
                "community_dek_member_grants_for_epoch: {e}"
            ))
        })
    }

    async fn community_dek_has_member_grant(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = epoch as i64;
        let member = member_key_id.to_owned();
        let found = self
            .read(move |conn| -> Result<bool, rusqlite::Error> {
                conn.query_row(
                    "SELECT 1 FROM federation_community_dek_member_grants \
                     WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3 \
                       AND member_key_id = ?4",
                    rusqlite::params![community, minter, ep, member],
                    |_| Ok(()),
                )
                .optional()
                .map(|o| o.is_some())
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_has_member_grant: {e}"
                ))
            })?;
        Ok(found)
    }

    async fn community_dek_member_grant_wrap(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        member_key_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::BlobError> {
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = epoch as i64;
        let member = member_key_id.to_owned();
        self.read(
            move |conn| -> Result<Option<(String, String)>, rusqlite::Error> {
                conn.query_row(
                    "SELECT wrap_algorithm, wrapped_dek FROM federation_community_dek_member_grants \
                     WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3 \
                       AND member_key_id = ?4",
                    rusqlite::params![community, minter, ep, member],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()
            },
        )
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("community_dek_member_grant_wrap: {e}"))
        })
    }

    async fn community_dek_bind_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<(), crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let community = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = i64::try_from(epoch).unwrap_or(i64::MAX);
        let (inserted, already) = self.write(move |conn| -> Result<(usize, bool), rusqlite::Error> {
            // v43.0.0 (§11.4) — BIND IS CONDITIONAL ON `enabled`, in the same
            // statement. The other half of the bind/destroy exclusion.
            // #848 — against the MINTER's own key state and pointer.
            let n = conn.execute(
                "INSERT INTO federation_community_blob_epoch \
                    (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                 SELECT ?1, ?2, ?3, ?4 \
                  WHERE EXISTS (SELECT 1 FROM federation_community_dek \
                                 WHERE community_key_id = ?2 AND minter_key_id = ?3 AND epoch = ?4 \
                                   AND key_state = 'enabled') \
                   AND ?4 = COALESCE((SELECT epoch FROM federation_community_dek_epoch \
                                       WHERE community_key_id = ?2 AND minter_key_id = ?3), 0) \
                 ON CONFLICT (at_rest_sha256) DO NOTHING",
                rusqlite::params![sha_vec, community, minter, ep],
            )?;
            let already: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM federation_community_blob_epoch WHERE at_rest_sha256 = ?1)",
                rusqlite::params![sha_vec],
                |r| r.get(0),
            )?;
            Ok((n, already))
        }).await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("community_dek_bind_blob_epoch: {e}"))
        })?;
        if inserted == 0 && !already {
            return Err(crate::federation::BlobError::EpochNotCurrent {
                community_key_id: community_key_id.to_owned(),
                epoch,
            });
        }
        Ok(())
    }

    async fn community_dek_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<Option<crate::federation::DekKeyState>, crate::federation::BlobError> {
        let comm = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = i64::try_from(epoch).unwrap_or(i64::MAX);
        let raw = self
            .read(move |conn| -> Result<Option<String>, rusqlite::Error> {
                conn.query_row(
                    "SELECT key_state FROM federation_community_dek \
                     WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3",
                    rusqlite::params![comm, minter, ep],
                    |r| r.get::<_, String>(0),
                )
                .optional()
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_key_state: {e}"))
            })?;
        raw.map(|s| crate::federation::DekKeyState::parse_str(&s))
            .transpose()
    }

    async fn community_dek_set_key_state(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
        state: crate::federation::DekKeyState,
    ) -> Result<(), crate::federation::BlobError> {
        use crate::federation::DekKeyState;
        let comm = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = i64::try_from(epoch).unwrap_or(i64::MAX);
        let token = state.as_str();
        let destroying = state == DekKeyState::Destroyed;
        let enabling = state == DekKeyState::Enabled;
        let applied = self.write_erasing(move |conn| -> Result<bool, rusqlite::Error> {
            let tx = write_tx(conn)?;
            let n = if destroying {
                // v43.0.0 (§11.4) — DESTROY IS ONE STATEMENT, CONDITIONED ON
                // ZERO BOUND OBJECTS, AND IT DELETES THE KEY. The NOT EXISTS
                // is what makes bind-vs-destroy mutually exclusive by
                // statement: a bind that committed first makes this UPDATE
                // match zero rows, and this UPDATE committing first makes the
                // bind's own EXISTS(enabled) fail. No lock spans a
                // check/seal/bind sequence because the check IS the write.
                // #833 (I31) — "bound" means a LIVE binding: one the sweep
                // kept as an eviction record is not an object. This is the
                // same predicate as `community_dek_epoch_object_count`; the
                // count is the friendly message, this statement is the guard.
                // #848 — all of it on the MINTER's `(community, minter, epoch)`.
                tx.execute(
                    "UPDATE federation_community_dek \
                        SET key_state = 'destroyed', wrapped_dek = NULL \
                      WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3 \
                        AND key_state <> 'destroyed' \
                        AND epoch <> COALESCE((SELECT epoch FROM federation_community_dek_epoch \
                                                WHERE community_key_id = ?1 AND minter_key_id = ?2), 0) \
                        AND NOT EXISTS ( \
                            SELECT 1 FROM federation_community_blob_epoch \
                             WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3 \
                               AND evicted_at IS NULL)",
                    rusqlite::params![comm, minter, ep],
                )?
            } else {
                tx.execute(
                    "UPDATE federation_community_dek SET key_state = ?4 \
                      WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3 \
                        AND key_state <> 'destroyed' \
                        AND (?5 OR epoch <> COALESCE((SELECT epoch FROM federation_community_dek_epoch \
                                                       WHERE community_key_id = ?1 AND minter_key_id = ?2), 0))",
                    rusqlite::params![comm, minter, ep, token, enabling],
                )?
            };
            if n == 0 {
                tx.rollback()?;
                return Ok(false);
            }
            if destroying {
                // Every wrap goes with the state, in the same transaction.
                // #848 (I67) — this is the ONE production DELETE on the grant
                // table: the epoch-destroy sweep. Nothing else un-grants.
                tx.execute(
                    "DELETE FROM federation_community_dek_member_grants \
                      WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3",
                    rusqlite::params![comm, minter, ep],
                )?;
            }
            tx.commit()?;
            Ok(true)
        }).await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("community_dek_set_key_state: {e}"))
        })?;
        if applied {
            return Ok(());
        }
        // Zero rows: say which of the causes, for the caller.
        let current_epoch = self
            .community_dek_current_epoch(community_key_id, minter_key_id)
            .await?;
        match self
            .community_dek_key_state(community_key_id, minter_key_id, epoch)
            .await?
        {
            None => Err(crate::federation::BlobError::InvalidArgument(format!(
                "no community DEK at ({community_key_id:?}, minter {minter_key_id:?}, epoch {epoch})"
            ))),
            Some(DekKeyState::Destroyed) => {
                Err(crate::federation::BlobError::InvalidArgument(format!(
                    "community {community_key_id:?} epoch {epoch} is destroyed; the key \
                     material is gone and no state transition brings it back"
                )))
            }
            Some(_) if !enabling && epoch == current_epoch => {
                Err(crate::federation::BlobError::InvalidArgument(format!(
                    "refusing to move community {community_key_id:?} epoch {epoch} to \
                     {state:?}: it is the CURRENT epoch — rotate first \
                     (BLOB_ENCRYPTION_AT_REST.md §11.4)"
                )))
            }
            Some(_) if destroying => {
                let n = self
                    .community_dek_epoch_object_count(community_key_id, minter_key_id, epoch)
                    .await?;
                Err(crate::federation::BlobError::InvalidArgument(format!(
                    "refusing to destroy community {community_key_id:?} epoch {epoch}: {n} \
                     object(s) on this node are still sealed under it. Destroying the DEK \
                     would ORPHAN them, not erase them — re-seal or evict first \
                     (BLOB_ENCRYPTION_AT_REST.md §11.4)"
                )))
            }
            Some(_) => Ok(()),
        }
    }

    async fn community_dek_epoch_object_count(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<u64, crate::federation::BlobError> {
        let comm = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let ep = i64::try_from(epoch).unwrap_or(i64::MAX);
        let n = self
            .read(move |conn| -> Result<i64, rusqlite::Error> {
                // Served by V145's federation_community_blob_epoch_by_community_epoch.
                // #833 (I31) — a binding the sweep kept as an eviction record is
                // not an object; only live bindings hold the count above zero.
                conn.query_row(
                    "SELECT COUNT(*) FROM federation_community_blob_epoch \
                     WHERE community_key_id = ?1 AND minter_key_id = ?2 AND epoch = ?3 \
                       AND evicted_at IS NULL",
                    rusqlite::params![comm, minter, ep],
                    |r| r.get::<_, i64>(0),
                )
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_epoch_object_count: {e}"
                ))
            })?;

        Ok(u64::try_from(n).unwrap_or(0))
    }

    async fn community_dek_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Option<u64>, crate::federation::BlobError> {
        let comm = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let v = self
            .read(
                move |conn| -> Result<Option<Option<i64>>, rusqlite::Error> {
                    conn.query_row(
                        "SELECT retain_past_epochs FROM federation_community_dek_epoch \
                         WHERE community_key_id = ?1 AND minter_key_id = ?2",
                        rusqlite::params![comm, minter],
                        |r| r.get::<_, Option<i64>>(0),
                    )
                    .optional()
                },
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "community_dek_retain_past_epochs: {e}"
                ))
            })?;
        Ok(v.flatten().and_then(|n| u64::try_from(n).ok()))
    }

    async fn community_dek_communities(&self) -> Result<Vec<String>, crate::federation::BlobError> {
        self.read(move |conn| -> Result<Vec<String>, rusqlite::Error> {
            let mut st = conn.prepare(
                // v52.0.1 (#967) — the key state too: a room that never
                // rotated has DEK rows but no pointer row.
                "SELECT community_key_id FROM federation_community_dek \
                 UNION SELECT community_key_id FROM federation_community_dek_epoch \
                 ORDER BY community_key_id",
            )?;
            let out: Vec<String> = st
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(out)
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("community_dek_communities: {e}"))
        })
    }

    async fn community_dek_set_retain_past_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        retain: Option<u64>,
    ) -> Result<(), crate::federation::BlobError> {
        let comm = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let v: Option<i64> = retain.and_then(|n| i64::try_from(n).ok());
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "INSERT INTO federation_community_dek_epoch \
                    (community_key_id, minter_key_id, epoch, retain_past_epochs) \
                 VALUES (?1, ?2, 0, ?3) \
                 ON CONFLICT (community_key_id, minter_key_id) \
                 DO UPDATE SET retain_past_epochs = excluded.retain_past_epochs",
                rusqlite::params![comm, minter, v],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!(
                "community_dek_set_retain_past_epochs: {e}"
            ))
        })
    }

    async fn community_dek_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
    ) -> Result<Vec<(u64, crate::federation::DekKeyState)>, crate::federation::BlobError> {
        let comm = community_key_id.to_owned();
        let minter = minter_key_id.to_owned();
        let rows = self
            .read(move |conn| -> Result<Vec<(i64, String)>, rusqlite::Error> {
                let mut st = conn.prepare(
                    "SELECT epoch, key_state FROM federation_community_dek \
                     WHERE community_key_id = ?1 AND minter_key_id = ?2 ORDER BY epoch ASC",
                )?;
                let out = st
                    .query_map(rusqlite::params![comm, minter], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(out)
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_epochs: {e}"))
            })?;
        rows.into_iter()
            .map(|(e, s)| {
                crate::federation::DekKeyState::parse_str(&s)
                    .map(|st| (u64::try_from(e).unwrap_or(0), st))
            })
            .collect()
    }

    async fn community_dek_blob_binding(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobEpochBinding>, crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        type Row = (String, String, i64, Option<String>);
        let row = self
            .read(move |conn| -> Result<Option<Row>, rusqlite::Error> {
                conn.query_row(
                    "SELECT community_key_id, minter_key_id, epoch, evicted_at \
                       FROM federation_community_blob_epoch WHERE at_rest_sha256 = ?1",
                    rusqlite::params![sha_vec],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Option<String>>(3)?,
                        ))
                    },
                )
                .optional()
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_blob_binding: {e}"))
            })?;
        let Some((community_key_id, minter_key_id, epoch, evicted)) = row else {
            return Ok(None);
        };
        // A stamp this backend wrote (`to_rfc3339`) that does not parse is
        // corruption, not "live": refuse rather than report the blob as
        // never evicted.
        let evicted_at = evicted
            .map(|s| {
                chrono::DateTime::parse_from_rfc3339(&s)
                    .map(|d| d.with_timezone(&chrono::Utc))
                    .map_err(|e| {
                        crate::federation::BlobError::Backend(format!(
                            "community_dek_blob_binding: evicted_at {s:?} is not RFC 3339: {e}"
                        ))
                    })
            })
            .transpose()?;
        Ok(Some(crate::federation::BlobEpochBinding {
            community_key_id,
            minter_key_id,
            epoch: u64::try_from(epoch).unwrap_or(0),
            evicted_at,
        }))
    }

    /// v46.3.0 (#884, FSD/SELF_COLLECTIVE_TRANSFER.md §3 R4) — the minter of
    /// the bytes: the community binding's, else the content-axis key-grant
    /// row's attester (v55.0.0, #989).
    async fn minter_of_blob(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::BlobError> {
        if let Some((_c, minter, _e)) = self.community_dek_blob_epoch(at_rest_sha256).await? {
            return Ok(Some(minter));
        }
        let hex = hex::encode(at_rest_sha256);
        // v55.0.0 (#989) — the content-axis key-grant ROW's sealer (a
        // `scores` row on `key_grant:content:v1`); a retired SET is not read.
        let ty = crate::federation::key_grant::KEY_GRANT_CONTENT_DIMENSION.to_owned();
        self.read(move |conn| -> Result<Option<String>, rusqlite::Error> {
            conn.query_row(
                "SELECT attesting_key_id FROM federation_attestations \
                  WHERE attestation_type = 'scores' AND dimension = ?1 \
                    AND json_extract(attestation_envelope, '$.at_rest_sha256') = ?2 \
                  ORDER BY asserted_at ASC LIMIT 1",
                rusqlite::params![ty, hex],
                |r| r.get::<_, String>(0),
            )
            .optional()
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("minter_of_blob: {e}")))
    }

    /// v46.0.0 (#876, FSD/EPOCH_MINTER.md §2) — the derivation input: the
    /// minters of every admitted set that granted `viewer_key_id` a wrap at
    /// `(community, epoch)`. DISTINCT and ordered, so two backends cannot
    /// disagree on what "exactly one" means.
    async fn community_dek_minters_granting(
        &self,
        community_key_id: &str,
        epoch: u64,
        viewer_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        let (c, e, v) = (
            community_key_id.to_owned(),
            epoch as i64,
            viewer_key_id.to_owned(),
        );
        self.read(move |conn| -> Result<Vec<String>, rusqlite::Error> {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT minter_key_id FROM federation_community_dek_member_grants \
                  WHERE community_key_id = ?1 AND epoch = ?2 AND member_key_id = ?3 \
                  ORDER BY minter_key_id ASC",
            )?;
            let rows: Result<Vec<String>, rusqlite::Error> = stmt
                .query_map(rusqlite::params![c, e, v], |r| r.get::<_, String>(0))?
                .collect();
            rows
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("community_dek_minters_granting: {e}"))
        })
    }

    /// v50.0.0 (#916, FSD/SECOND_DEVICE.md §3) — what a member holds: the
    /// DISTINCT `(minter, epoch)` pairs of the community on which any of the
    /// member's occurrences holds a grant, ordered.
    async fn community_dek_member_grant_epochs(
        &self,
        community_key_id: &str,
        member_key_ids: &[String],
    ) -> Result<Vec<(String, u64)>, crate::federation::BlobError> {
        if member_key_ids.is_empty() {
            return Ok(Vec::new());
        }
        let c = community_key_id.to_owned();
        let members = member_key_ids.to_vec();
        self.read(move |conn| -> Result<Vec<(String, u64)>, rusqlite::Error> {
            let placeholders = (0..members.len())
                .map(|i| format!("?{}", i + 2))
                .collect::<Vec<_>>()
                .join(", ");
            let mut stmt = conn.prepare(&format!(
                "SELECT DISTINCT minter_key_id, epoch FROM federation_community_dek_member_grants \
                  WHERE community_key_id = ?1 AND member_key_id IN ({placeholders}) \
                  ORDER BY minter_key_id ASC, epoch ASC"
            ))?;
            let mut params: Vec<&dyn rusqlite::ToSql> = vec![&c];
            params.extend(members.iter().map(|m| m as &dyn rusqlite::ToSql));
            let rows: Result<Vec<(String, u64)>, rusqlite::Error> = stmt
                .query_map(params.as_slice(), |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u64))
                })?
                .collect();
            rows
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("community_dek_member_grant_epochs: {e}"))
        })
    }

    /// v46.0.0 (#876, FSD/EPOCH_MINTER.md §3) — the repair. A binding whose
    /// recorded minter holds neither DEK state nor a grant at this
    /// `(community, epoch)` is STRANDED — it can never authorize anyone —
    /// and rebinds onto the minter that just proved it holds the epoch. A
    /// row whose minter DOES hold state is left alone.
    ///
    /// #1271 — and only onto a minter that acts for the row's
    /// author: the one body both backends run.
    async fn rebind_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        minter_key_id: &str,
        epoch: u64,
    ) -> Result<usize, crate::federation::BlobError> {
        crate::federation::epoch_minter::rebind_stranded_for_authors(
            self,
            community_key_id,
            minter_key_id,
            epoch,
        )
        .await
    }

    /// #1271 — the stranded rows at `(community, epoch)` with
    /// their authors. The v46 stranded predicate, unchanged, as a SELECT.
    async fn list_stranded_blob_epochs(
        &self,
        community_key_id: &str,
        epoch: u64,
    ) -> Result<Vec<crate::federation::blobs::StrandedBlobEpoch>, crate::federation::BlobError>
    {
        type StrandedRow = (Vec<u8>, String, Option<String>);
        let (c, e) = (community_key_id.to_owned(), epoch as i64);
        let rows = self
            .read(move |conn| -> Result<Vec<StrandedRow>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT be.at_rest_sha256, be.minter_key_id, b.author_key_id \
                           FROM federation_community_blob_epoch be \
                           LEFT JOIN federation_blobs b ON b.sha256 = be.at_rest_sha256 \
                          WHERE be.community_key_id = ?1 AND be.epoch = ?2 \
                            AND NOT EXISTS (SELECT 1 FROM federation_community_dek d \
                                             WHERE d.community_key_id = be.community_key_id \
                                               AND d.minter_key_id = be.minter_key_id \
                                               AND d.epoch = be.epoch) \
                            AND NOT EXISTS (SELECT 1 FROM federation_community_dek_member_grants g \
                                             WHERE g.community_key_id = be.community_key_id \
                                               AND g.minter_key_id = be.minter_key_id \
                                               AND g.epoch = be.epoch) \
                          ORDER BY be.at_rest_sha256 ASC",
                )?;
                let rows: Result<Vec<_>, rusqlite::Error> = stmt
                    .query_map(rusqlite::params![c, e], |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    })?
                    .collect();
                rows
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("list_stranded_blob_epochs: {e}"))
            })?;
        rows.into_iter()
            .map(|(sha, minter, author)| {
                let sha: [u8; 32] = sha.as_slice().try_into().map_err(|_| {
                    crate::federation::BlobError::Backend(format!(
                        "list_stranded_blob_epochs: at_rest_sha256 is {} bytes, not 32",
                        sha.len()
                    ))
                })?;
                Ok((sha, minter, author))
            })
            .collect()
    }

    /// #1271 — re-point one binding, compare-and-set on the
    /// recorded minter. One guarded UPDATE on the writer.
    async fn rebind_blob_epoch_minter_cas(
        &self,
        at_rest_sha256: &[u8; 32],
        expected_minter_key_id: &str,
        new_minter_key_id: &str,
    ) -> Result<bool, crate::federation::BlobError> {
        let (sha, old, new) = (
            at_rest_sha256.to_vec(),
            expected_minter_key_id.to_owned(),
            new_minter_key_id.to_owned(),
        );
        let n = self
            .write(move |conn| -> Result<usize, rusqlite::Error> {
                conn.execute(
                    "UPDATE federation_community_blob_epoch \
                        SET minter_key_id = ?3 \
                      WHERE at_rest_sha256 = ?1 AND minter_key_id = ?2",
                    rusqlite::params![sha, old, new],
                )
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("rebind_blob_epoch_minter_cas: {e}"))
            })?;
        Ok(n == 1)
    }

    async fn community_dek_blob_epoch(
        &self,
        at_rest_sha256: &[u8; 32],
    ) -> Result<Option<(String, String, u64)>, crate::federation::BlobError> {
        let sha_vec = at_rest_sha256.to_vec();
        let row = self
            .read(
                move |conn| -> Result<Option<(String, String, i64)>, rusqlite::Error> {
                    conn.query_row(
                        "SELECT community_key_id, minter_key_id, epoch \
                           FROM federation_community_blob_epoch WHERE at_rest_sha256 = ?1",
                        rusqlite::params![sha_vec],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, i64>(2)?,
                            ))
                        },
                    )
                    .optional()
                },
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("community_dek_blob_epoch: {e}"))
            })?;
        Ok(row.map(|(c, m, e)| (c, m, e.max(0) as u64)))
    }

    // ── v9.1.0 (CC 1.13.3 / FSD §2.4, CIRISPersist#243) scope-blob store ──

    async fn put_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
        tag: [u8; 16],
        group_dek_ref: crate::federation::GroupDekRef,
    ) -> Result<(), crate::federation::BlobError> {
        let record_id_vec = record_id.to_vec();
        let symbol_index_i64 = symbol_index as i64;
        let nonce_vec = nonce.to_vec();
        let tag_vec = tag.to_vec();
        let epoch_i64 = i64::try_from(group_dek_ref.epoch).map_err(|_| {
            crate::federation::BlobError::InvalidArgument(
                "group_dek_epoch exceeds i64 — federation_scope_blobs.group_dek_epoch is INTEGER"
                    .into(),
            )
        })?;
        // SQLite has no DEFAULT NOW(); the application supplies the
        // wall-clock (the federation_blobs V053 discipline).
        let now_iso = crate::host::clock::now().to_rfc3339();
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            // First-write-wins on (record_id, symbol_index): a re-put of the
            // same symbol is a no-op (no LRU clock reset on a redundant write).
            conn.execute(
                "INSERT INTO federation_scope_blobs (\
                    record_id, symbol_index, nonce, ciphertext, tag, group_dek_epoch, \
                    admitted_at, last_accessed_at\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7) \
                 ON CONFLICT (record_id, symbol_index) DO NOTHING",
                rusqlite::params![
                    record_id_vec,
                    symbol_index_i64,
                    nonce_vec,
                    ciphertext,
                    tag_vec,
                    epoch_i64,
                    now_iso,
                ],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("put_scope_blob: {e}")))?;
        Ok(())
    }

    async fn get_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
    ) -> Result<Option<crate::federation::ScopeBlobSymbol>, crate::federation::BlobError> {
        let record_id_vec = record_id.to_vec();
        let symbol_index_i64 = symbol_index as i64;
        let now_iso = crate::host::clock::now().to_rfc3339();
        let row = self
            .write(
                move |conn| -> Result<Option<ScopeBlobRow>, rusqlite::Error> {
                    // Bump the LRU clock first, then read (rusqlite has no UPDATE …
                    // RETURNING on this driver version; two statements under one
                    // lock are atomic enough — no concurrent writer holds the lock).
                    conn.execute(
                        "UPDATE federation_scope_blobs SET last_accessed_at = ?3 \
                  WHERE record_id = ?1 AND symbol_index = ?2",
                        rusqlite::params![record_id_vec, symbol_index_i64, now_iso],
                    )?;
                    conn.query_row(
                        "SELECT symbol_index, nonce, ciphertext, tag, group_dek_epoch \
                   FROM federation_scope_blobs \
                  WHERE record_id = ?1 AND symbol_index = ?2",
                        rusqlite::params![record_id_vec, symbol_index_i64],
                        scope_blob_row_from_sqlite,
                    )
                    .optional()
                },
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("get_scope_blob: {e}")))?;
        row.map(scope_blob_symbol_from_sqlite_row).transpose()
    }

    async fn list_scope_blob_symbols(
        &self,
        record_id: [u8; 32],
    ) -> Result<Vec<crate::federation::ScopeBlobSymbol>, crate::federation::BlobError> {
        let record_id_vec = record_id.to_vec();
        let now_iso = crate::host::clock::now().to_rfc3339();
        let rows = self
            .write(move |conn| -> Result<Vec<ScopeBlobRow>, rusqlite::Error> {
                conn.execute(
                    "UPDATE federation_scope_blobs SET last_accessed_at = ?2 \
                  WHERE record_id = ?1",
                    rusqlite::params![record_id_vec, now_iso],
                )?;
                let mut stmt = conn.prepare(
                    "SELECT symbol_index, nonce, ciphertext, tag, group_dek_epoch \
                   FROM federation_scope_blobs \
                  WHERE record_id = ?1 \
                  ORDER BY symbol_index ASC",
                )?;
                let mapped = stmt
                    .query_map(rusqlite::params![record_id_vec], scope_blob_row_from_sqlite)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(mapped)
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("list_scope_blob_symbols: {e}"))
            })?;
        rows.into_iter()
            .map(scope_blob_symbol_from_sqlite_row)
            .collect()
    }

    async fn evict_scope_blobs(
        &self,
        max_symbols: u64,
    ) -> Result<u64, crate::federation::BlobError> {
        let max_i64 = i64::try_from(max_symbols).unwrap_or(i64::MAX);
        let deleted = self
            .write(move |conn| -> Result<u64, rusqlite::Error> {
                // Keep the newest `max_symbols` (by last_accessed_at), delete the
                // coldest rest. Pure LRU + capacity — NO trust-weighting, NO decay
                // scoring (#243 §1). rowid identifies the rows to drop.
                let n = conn.execute(
                    "DELETE FROM federation_scope_blobs \
                  WHERE rowid IN ( \
                    SELECT rowid FROM federation_scope_blobs \
                     ORDER BY last_accessed_at DESC, admitted_at DESC \
                     LIMIT -1 OFFSET ?1 \
                  )",
                    rusqlite::params![max_i64],
                )?;
                Ok(n as u64)
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("evict_scope_blobs: {e}"))
            })?;
        Ok(deleted)
    }

    // v6.1.0 (CIRISPersist#161 Ask 2/4) — the retroactive-ADD visibility
    // set: distinct at-rest SHAs any of `recipient_key_ids` holds a grant
    // on, in `cohort_scope`.
    async fn list_at_rest_blobs_for_recipients(
        &self,
        recipient_key_ids: &[String],
        cohort_scope: &str,
        group_key_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        if recipient_key_ids.is_empty() {
            return Ok(Vec::new());
        }
        let recipients: Vec<String> = recipient_key_ids.to_vec();
        let scope = cohort_scope.to_owned();
        let group = group_key_id.to_owned();
        let shas = self
            .read(move |conn| -> Result<Vec<Vec<u8>>, rusqlite::Error> {
                // The recipient IN-list is built from BOUND placeholders
                // (?3, ?4, …) — values, not identifiers; no injection surface.
                let mut params: Vec<rusqlite::types::Value> =
                    Vec::with_capacity(recipients.len() + 2);
                params.push(scope.into());
                params.push(group.into());
                let placeholders: Vec<String> = recipients
                    .into_iter()
                    .map(|r| {
                        params.push(r.into());
                        format!("?{}", params.len())
                    })
                    .collect();
                // #984 (row 1, V177) — the blob ROW's group bounds the set; a
                // NULL group (pre-V177, adopted) never matches: fail-secure.
                let sql = format!(
                    "SELECT DISTINCT g.at_rest_sha256 FROM federation_blob_key_grants g \
                 JOIN federation_blobs b ON b.sha256 = g.at_rest_sha256 \
                                        AND b.group_key_id = ?2 \
                 WHERE g.cohort_scope = ?1 AND g.recipient_key_id IN ({}) \
                   AND EXISTS (SELECT 1 FROM federation_blob_key_grants s \
                                WHERE s.at_rest_sha256 = g.at_rest_sha256 \
                                  AND s.recipient_key_id = '__persist_self__') \
                 ORDER BY g.at_rest_sha256",
                    placeholders.join(", ")
                );
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt
                    .query_map(rusqlite::params_from_iter(params.iter()), |r| {
                        r.get::<_, Vec<u8>>(0)
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "list_at_rest_blobs_for_recipients: {e}"
                ))
            })?;
        shas.into_iter()
            .map(|v| {
                v.try_into().map_err(|got: Vec<u8>| {
                    crate::federation::BlobError::Backend(format!(
                        "at_rest_sha256 is {} bytes, expected 32",
                        got.len()
                    ))
                })
            })
            .collect()
    }

    async fn load_or_init_content_master(&self) -> Result<[u8; 32], crate::federation::BlobError> {
        // v50.0.0 (#920) — the row load/init lives in
        // `load_or_init_content_master_row`; this door resolves it to the key.
        let row = self.load_or_init_content_master_row().await?;
        crate::federation::at_rest_cascade::resolve_persisted_content_master_cached(
            &row.key_kind,
            row.master_key_b64.as_ref().map(|b64| b64.as_str()),
        )
        .await
        .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))
    }

    async fn load_or_init_content_master_row(
        &self,
    ) -> Result<crate::federation::at_rest_cascade::ContentMasterRow, crate::federation::BlobError>
    {
        use crate::federation::at_rest_cascade::{
            content_master_key, ContentMasterRow, ContentMasterSource,
        };
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;

        // v43.0.0 (§10.2) — THE PERSISTED ROW WINS. Read before deriving.
        //
        // A node that has sealed anything under a software master keeps that
        // master even once hardware becomes available: re-deriving would
        // orphan every at-rest blob AND the content-KEM private halves, which
        // are themselves sealed under this key. The content-KEM identity
        // states the same rule for the same reason. Software -> hardware is a
        // RE-WRAP operation, never a re-derivation.
        fn read_content_master_row(
            conn: &rusqlite::Connection,
        ) -> rusqlite::Result<Option<ContentMasterRow>> {
            conn.query_row(
                "SELECT key_kind, master_key_b64, descriptor \
                 FROM federation_content_master WHERE id = 0",
                [],
                |r| {
                    Ok(ContentMasterRow {
                        key_kind: r.get(0)?,
                        master_key_b64: r.get::<_, Option<String>>(1)?.map(zeroize::Zeroizing::new),
                        descriptor: r.get(2)?,
                    })
                },
            )
            .optional()
        }

        let existing = self.read(read_content_master_row).await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("content-master read: {e}"))
        })?;
        if let Some(row) = existing {
            return Ok(row);
        }

        // No row yet: this node has sealed nothing, so it is free to take the
        // hardware root. This is the ONLY moment that choice is free.
        // §11.8 — TPM + filesystem I/O off the async workers (v50, #920
        // review), through the module's dispatcher, NOT bare `spawn_blocking`:
        // with no tokio runtime current (a cohabiting consumer's statically
        // linked persist, #158) it runs inline instead of panicking.
        let source = crate::host::rt::dispatch_blocking(|| content_master_key(true)).await;
        let (kind, key_b64, descriptor) = match source {
            ContentMasterSource::Hardware { descriptor, .. } => ("hardware", None, descriptor),
            ContentMasterSource::SoftwareFallback { reason } => {
                let fresh =
                    zeroize::Zeroizing::new(ciris_crypto::random::bytes(32).map_err(|e| {
                        crate::federation::BlobError::Backend(format!("content-master rng: {e}"))
                    })?);
                (
                    "software",
                    Some(zeroize::Zeroizing::new(B64.encode(&*fresh))),
                    format!("software content-at-rest master ({reason})"),
                )
            }
        };

        let (k, b) = (kind.to_owned(), key_b64.clone());
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "INSERT INTO federation_content_master (id, key_kind, master_key_b64, descriptor) \
                 VALUES (0, ?1, ?2, ?3) ON CONFLICT (id) DO NOTHING",
                rusqlite::params![k, b.as_ref().map(|b64| b64.as_str()), descriptor],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("load_or_init_content_master: {e}"))
        })?;

        // Re-read rather than trusting what we just built: a concurrent
        // process may have won the INSERT, and ITS row is the authority.
        // Returning our locally-minted key here would give two processes two
        // different masters for the same node — the race the PK exists to
        // collapse.
        self.read(read_content_master_row)
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("content-master re-read: {e}"))
            })?
            .ok_or_else(|| {
                crate::federation::BlobError::Backend(
                    "content-master row absent immediately after insert".into(),
                )
            })
    }

    async fn load_or_init_content_kem_identity(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemIdentity,
        crate::federation::BlobError,
    > {
        use crate::federation::identity_aggregate::{
            mint_content_kem_keypair, seal_content_kem_private, ContentKemIdentity,
        };
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;

        // Mint a fresh content-KEM keypair up-front so the INSERT carries
        // it; if a row already exists the INSERT is a no-op and we read
        // the persisted pubkeys back (race-converges on the id=0 PK). The
        // freshly-minted material is discarded in the conflict case — the
        // STABLE persisted keypair always wins (re-minting would orphan
        // peers' prior wraps).
        let content_master = self.load_or_init_content_master().await?;
        let (x_priv, x_pub, ml_priv, ml_pub) = mint_content_kem_keypair()?;
        let x_pub_b64 = B64.encode(x_pub);
        let ml_pub_b64 = B64.encode(&ml_pub);
        let x_priv_sealed = seal_content_kem_private(&content_master, &x_priv)?;
        let ml_priv_sealed = seal_content_kem_private(&content_master, &ml_priv)?;

        let (stored_x, stored_ml) = self
            .write(move |conn| -> Result<(String, String), rusqlite::Error> {
                conn.execute(
                    "INSERT INTO federation_content_kem_identity \
                    (id, key_kind, content_x25519_pubkey_b64, content_ml_kem_768_pubkey_b64, \
                     content_x25519_privkey_sealed_b64, content_ml_kem_768_privkey_sealed_b64) \
                 VALUES (0, 'software', ?1, ?2, ?3, ?4) \
                 ON CONFLICT (id) DO NOTHING",
                    rusqlite::params![x_pub_b64, ml_pub_b64, x_priv_sealed, ml_priv_sealed],
                )?;
                conn.query_row(
                    "SELECT content_x25519_pubkey_b64, content_ml_kem_768_pubkey_b64 \
                 FROM federation_content_kem_identity WHERE id = 0",
                    [],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "load_or_init_content_kem_identity: {e}"
                ))
            })?;

        Ok(ContentKemIdentity {
            x25519_pubkey_b64: stored_x,
            ml_kem_768_pubkey_b64: stored_ml,
        })
    }

    async fn load_content_kem_private_halves(
        &self,
    ) -> Result<
        crate::federation::identity_aggregate::ContentKemPrivate,
        crate::federation::BlobError,
    > {
        use crate::federation::identity_aggregate::{
            unseal_content_kem_private, ContentKemPrivate,
        };
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        // Same row, same first-write-wins: mint if absent.
        let identity = self.load_or_init_content_kem_identity().await?;
        let content_master = self.load_or_init_content_master().await?;
        let (x_sealed, ml_sealed) = self
            .read(move |conn| -> Result<(String, String), rusqlite::Error> {
                conn.query_row(
                    "SELECT content_x25519_privkey_sealed_b64, content_ml_kem_768_privkey_sealed_b64 \
                       FROM federation_content_kem_identity WHERE id = 0",
                    [],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "load_content_kem_private_halves: {e}"
                ))
            })?;
        let x_priv_v = unseal_content_kem_private(&content_master, &x_sealed)?;
        let x25519_priv: [u8; 32] = x_priv_v.try_into().map_err(|v: Vec<u8>| {
            crate::federation::BlobError::Backend(format!(
                "load_content_kem_private_halves: x25519 private is {} bytes, expected 32",
                v.len()
            ))
        })?;
        let ml_kem_768_priv = unseal_content_kem_private(&content_master, &ml_sealed)?;
        let ml_kem_768_pub = B64.decode(&identity.ml_kem_768_pubkey_b64).map_err(|e| {
            crate::federation::BlobError::Backend(format!(
                "load_content_kem_private_halves: ml-kem pubkey base64: {e}"
            ))
        })?;
        Ok(ContentKemPrivate {
            x25519_priv,
            ml_kem_768_priv,
            ml_kem_768_pub,
        })
    }

    // v4.1 (CIRISPersist#142, Cut B) — atomic chunked-blob upload.
    // Validates the manifest + every chunk (per-Inline-chunk SHA + size,
    // total_size == sum, 1:1 alignment), then inserts the N chunk rows +
    // the chunk_dag manifest row in ONE transaction (all-or-nothing).

    // v55.0.0 (CIRISPersist#952) — the incremental plaintext DAG's finalize:
    // every chunk row the manifest names is read in the SAME transaction that
    // writes the manifest row, so the row lands only over a whole DAG.

    async fn seal_stream_with_scope(
        &self,
        stream_id: &str,
        spec: crate::federation::ManifestRowSpec,
        media_type: Option<&str>,
        cohort_scope: &str,
        floor: crate::federation::StorageFloor,
        binding: Option<crate::federation::EpochBinding>,
    ) -> Result<(), crate::federation::BlobError> {
        crate::federation::blob_admit::seal_stream_planned(
            self,
            stream_id,
            spec,
            media_type,
            cohort_scope,
            floor,
            binding,
        )
        .await
    }

    async fn manifest_children(
        &self,
        root_sha256: &[u8; 32],
    ) -> Result<Vec<(u64, [u8; 32])>, crate::federation::BlobError> {
        let root = root_sha256.to_vec();
        let rows: Vec<(i64, Vec<u8>)> = self
            .read(
                move |conn| -> Result<Vec<(i64, Vec<u8>)>, rusqlite::Error> {
                    // v55.0.0 (CIRISPersist#1058) — the relation outlives an
                    // evicted root (the purge plane walks it), so "names on
                    // this node" is the HELD root's HELD children.
                    let mut stmt = conn.prepare(
                        "SELECT mc.child_index, mc.child_sha256 \
                           FROM federation_manifest_children mc \
                          WHERE mc.root_sha256 = ?1 \
                            AND EXISTS (SELECT 1 FROM federation_blobs r \
                                         WHERE r.sha256 = mc.root_sha256) \
                            AND EXISTS (SELECT 1 FROM federation_blobs c \
                                         WHERE c.sha256 = mc.child_sha256) \
                          ORDER BY mc.child_index ASC",
                    )?;
                    let it =
                        stmt.query_map(rusqlite::params![root], |r| Ok((r.get(0)?, r.get(1)?)))?;
                    it.collect()
                },
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("manifest_children: {e}"))
            })?;
        rows.into_iter()
            .map(|(i, sha)| {
                Ok((
                    u64::try_from(i).map_err(|_| {
                        crate::federation::BlobError::Backend("negative child_index".into())
                    })?,
                    crate::federation::stream_sth::root_hash_from_bytes(&sha)?,
                ))
            })
            .collect()
    }

    async fn record_manifest_child(
        &self,
        root_sha256: &[u8; 32],
        index: u64,
        child_sha256: &[u8; 32],
    ) -> Result<(), crate::federation::BlobError> {
        let (root, child) = (root_sha256.to_vec(), child_sha256.to_vec());
        let idx = i64::try_from(index).map_err(|_| {
            crate::federation::BlobError::InvalidArgument("child index exceeds i64".into())
        })?;
        enum Rec {
            Ok,
            RootMissing,
            ChildMissing,
            Other(Vec<u8>),
        }
        let out = self
            .write(move |conn| -> Result<Rec, rusqlite::Error> {
                let tx = write_tx(conn)?;
                for (sha, missing) in [(&root, Rec::RootMissing), (&child, Rec::ChildMissing)] {
                    let is_held: bool = tx.query_row(
                        "SELECT EXISTS (SELECT 1 FROM federation_blobs WHERE sha256 = ?1)",
                        rusqlite::params![sha],
                        |r| r.get(0),
                    )?;
                    if !is_held {
                        return Ok(missing);
                    }
                }
                tx.execute(
                    "INSERT INTO federation_manifest_children (root_sha256, child_index, child_sha256) \
                     VALUES (?1, ?2, ?3) ON CONFLICT (root_sha256, child_index) DO NOTHING",
                    rusqlite::params![root, idx, child],
                )?;
                let stored: Vec<u8> = tx.query_row(
                    "SELECT child_sha256 FROM federation_manifest_children \
                      WHERE root_sha256 = ?1 AND child_index = ?2",
                    rusqlite::params![root, idx],
                    |r| r.get(0),
                )?;
                if stored != child {
                    return Ok(Rec::Other(stored));
                }
                tx.commit()?;
                Ok(Rec::Ok)
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("record_manifest_child: {e}"))
            })?;
        crate::federation::blobs::manifest_child_record_outcome(
            root_sha256,
            index,
            child_sha256,
            match out {
                Rec::Ok => None,
                Rec::RootMissing => Some(("root", None)),
                Rec::ChildMissing => Some(("child", None)),
                Rec::Other(s) => Some(("other", Some(s))),
            },
        )
    }

    async fn abandon_stream_floor(
        &self,
        stream_id: &str,
        owner_key_id: &str,
    ) -> Result<crate::federation::AbandonFloorReport, crate::federation::BlobError> {
        use crate::federation::types::cohort_scope::CryptoTier;
        let (sid, owner) = (stream_id.to_owned(), owner_key_id.to_owned());
        let now_iso = crate::host::clock::now().to_rfc3339();
        enum Ab {
            Unknown,
            NotOwned,
            Sealed,
            Done(crate::federation::AbandonFloorReport),
        }
        let out = self
            .write_erasing(move |conn| -> Result<Ab, rusqlite::Error> {
                let tx = write_tx(conn)?;
                let head: Option<(Option<String>, Option<String>)> = tx
                    .query_row(
                        "SELECT owner_key_id, abandoned_at FROM federation_streams \
                          WHERE stream_id = ?1",
                        rusqlite::params![sid],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let Some((s_owner, abandoned)) = head else {
                    return Ok(Ab::Unknown);
                };
                if s_owner.as_deref() != Some(owner.as_str()) {
                    return Ok(Ab::NotOwned);
                }
                if abandoned.is_some() {
                    return Ok(Ab::Done(crate::federation::AbandonFloorReport {
                        already: true,
                        ..Default::default()
                    }));
                }
                let sealed: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM federation_stream_chunks \
                                     WHERE stream_id = ?1 AND sealed_at IS NOT NULL)",
                    rusqlite::params![sid],
                    |r| r.get(0),
                )?;
                if sealed {
                    return Ok(Ab::Sealed);
                }
                let rows: Vec<(Vec<u8>, Option<String>, Option<i64>)> = {
                    let mut stmt = tx.prepare(
                        "SELECT c.chunk_sha, b.crypto_tier, b.size_bytes \
                           FROM federation_stream_chunks c \
                           LEFT JOIN federation_blobs b ON b.sha256 = c.chunk_sha \
                          WHERE c.stream_id = ?1 ORDER BY c.seq ASC",
                    )?;
                    let it = stmt.query_map(rusqlite::params![sid], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?;
                    it.collect::<Result<_, _>>()?
                };
                tx.execute(
                    "UPDATE federation_streams SET abandoned_at = ?2 WHERE stream_id = ?1",
                    rusqlite::params![sid, now_iso],
                )?;
                let dropped = tx.execute(
                    "DELETE FROM federation_stream_chunks WHERE stream_id = ?1",
                    rusqlite::params![sid],
                )?;
                // #957 — the stream's (stream, epoch) counters go with its rows.
                tx.execute(
                    "DELETE FROM federation_stream_epoch_counts WHERE stream_id = ?1",
                    rusqlite::params![sid],
                )?;
                let mut report = crate::federation::AbandonFloorReport {
                    already: false,
                    chunks_dropped: dropped as u64,
                    ..Default::default()
                };
                for (sha, tier, size) in rows {
                    let tier = tier.as_deref().and_then(CryptoTier::parse_str);
                    let Some(tier) = tier.filter(|t| *t != CryptoTier::Plaintext) else {
                        continue;
                    };
                    tx.execute(
                        "DELETE FROM federation_blob_key_grants WHERE at_rest_sha256 = ?1",
                        rusqlite::params![sha],
                    )?;
                    tx.execute(
                        "DELETE FROM federation_community_blob_epoch WHERE at_rest_sha256 = ?1",
                        rusqlite::params![sha],
                    )?;
                    let n = tx.execute(
                        "DELETE FROM federation_blobs WHERE sha256 = ?1",
                        rusqlite::params![sha],
                    )?;
                    if n > 0 {
                        report.bytes_evicted += size.unwrap_or(0).max(0) as u64;
                        let mut a = [0u8; 32];
                        if sha.len() == 32 {
                            a.copy_from_slice(&sha);
                            report.evicted.push((a, tier));
                        }
                    }
                }
                tx.commit()?;
                Ok(Ab::Done(report))
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("abandon_stream_floor: {e}"))
            })?;
        match out {
            Ab::Done(r) => Ok(r),
            Ab::Unknown => Err(crate::federation::BlobError::InvalidArgument(format!(
                "stream_unknown: no stream {stream_id} is held here"
            ))),
            Ab::NotOwned => Err(crate::federation::BlobError::InvalidArgument(format!(
                "stream_not_owned: stream {stream_id} belongs to another writer; only its owner \
                 abandons it (CIRISPersist#954)"
            ))),
            Ab::Sealed => Err(crate::federation::BlobError::InvalidArgument(format!(
                "stream_sealed: stream {stream_id} is sealed; a sealed DAG is evicted, not \
                 abandoned (CIRISPersist#954)"
            ))),
        }
    }

    async fn stream_chunks(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamChunks, crate::federation::BlobError> {
        let stream_id_owned = stream_id.to_string();
        type Row = (i64, Vec<u8>, i64, i64, i64, String, String);
        type Head = (String, Option<String>, Option<String>);
        type Snapshot = (Vec<Row>, Option<i64>, Option<Head>);
        let (rows, sth, head): Snapshot = self
            .read(move |conn| -> Result<Snapshot, rusqlite::Error> {
                // One transaction: the listing, the STH and the stream's
                // own row (#837) are one snapshot (I37). The connection
                // mutex is sqlite's boundary anyway.
                let tx = conn.unchecked_transaction()?;
                let head: Option<Head> = tx
                    .query_row(
                        "SELECT cohort_scope, community_key_id, owner_key_id \
                               FROM federation_streams WHERE stream_id = ?1",
                        rusqlite::params![stream_id_owned],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let rows = {
                    let mut stmt = tx.prepare(
                        "SELECT c.seq, c.chunk_sha, c.epoch, c.size_bytes, c.plaintext_size_bytes, \
                                b.crypto_tier, b.cohort_scope \
                           FROM federation_stream_chunks c \
                           JOIN federation_blobs b ON b.sha256 = c.chunk_sha \
                          WHERE c.stream_id = ?1 \
                          ORDER BY c.seq ASC",
                    )?;
                    let it = stmt.query_map(rusqlite::params![stream_id_owned], |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    })?;
                    it.collect::<Result<Vec<Row>, _>>()?
                };
                let sth: Option<i64> = tx
                    .query_row(
                        "SELECT MAX(tree_size) FROM federation_stream_sth WHERE stream_id = ?1",
                        rusqlite::params![stream_id_owned],
                        |r| r.get::<_, Option<i64>>(0),
                    )
                    .optional()?
                    .flatten();
                tx.commit()?;
                Ok((rows, sth, head))
            })
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("stream_chunks: {e}")))?;
        let mut chunks = Vec::with_capacity(rows.len());
        for row in rows {
            chunks.push(sqlite_stream_chunk_ref(row)?);
        }
        Ok(crate::federation::StreamChunks {
            chunks,
            sth_tree_size: sth.map(|n| n.max(0) as u64),
            stream: head.map(|(cohort_scope, community_key_id, owner_key_id)| {
                crate::federation::StreamHead {
                    cohort_scope,
                    community_key_id,
                    owner_key_id,
                }
            }),
        })
    }

    async fn stream_chunk_at(
        &self,
        stream_id: &str,
        seq: u64,
    ) -> Result<Option<crate::federation::StreamChunkRef>, crate::federation::BlobError> {
        let stream_id_owned = stream_id.to_string();
        let seq_i64 = i64::try_from(seq).map_err(|_| {
            crate::federation::BlobError::InvalidArgument(
                "stream_chunk_at: seq exceeds i64 — federation_stream_chunks.seq is INTEGER".into(),
            )
        })?;
        type Row = (i64, Vec<u8>, i64, i64, i64, String, String);
        let row: Option<Row> = self
            .read(move |conn| -> Result<Option<Row>, rusqlite::Error> {
                conn.query_row(
                    "SELECT c.seq, c.chunk_sha, c.epoch, c.size_bytes, c.plaintext_size_bytes, \
                            b.crypto_tier, b.cohort_scope \
                       FROM federation_stream_chunks c \
                       JOIN federation_blobs b ON b.sha256 = c.chunk_sha \
                      WHERE c.stream_id = ?1 AND c.seq = ?2",
                    rusqlite::params![stream_id_owned, seq_i64],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    },
                )
                .optional()
            })
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("stream_chunk_at: {e}")))?;
        row.map(sqlite_stream_chunk_ref).transpose()
    }

    async fn dag_chunks_of_manifest(
        &self,
        manifest_sha: &[u8; 32],
    ) -> Result<Vec<(u64, [u8; 32])>, crate::federation::BlobError> {
        let sha = manifest_sha.to_vec();
        let rows: Vec<(i64, Vec<u8>)> = self
            .read(
                move |conn| -> Result<Vec<(i64, Vec<u8>)>, rusqlite::Error> {
                    let mut stmt = conn.prepare(
                        "SELECT DISTINCT seq, chunk_sha256 FROM federation_dag_chunks \
                      WHERE manifest_sha256 = ?1 ORDER BY seq",
                    )?;
                    let it =
                        stmt.query_map(rusqlite::params![sha], |r| Ok((r.get(0)?, r.get(1)?)))?;
                    it.collect()
                },
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("dag_chunks_of_manifest: {e}"))
            })?;
        rows.into_iter()
            .map(|(seq, c)| {
                let sha = <[u8; 32]>::try_from(c.as_slice()).map_err(|_| {
                    crate::federation::BlobError::Backend(
                        "dag_chunks_of_manifest: a 32-byte sha".into(),
                    )
                })?;
                Ok((u64::try_from(seq).unwrap_or(0), sha))
            })
            .collect()
    }

    async fn list_unlinked_chunk_dags(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        let after = after.map(|a| a.to_vec()).unwrap_or_default();
        let lim = i64::from(limit);
        let rows: Vec<Vec<u8>> = self
            .read(move |conn| -> Result<Vec<Vec<u8>>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT b.sha256 FROM federation_blobs b \
                      WHERE b.storage_kind = 'chunk_dag' AND b.sha256 > ?1 \
                        AND NOT EXISTS (SELECT 1 FROM federation_dag_chunks d \
                                         WHERE d.manifest_sha256 = b.sha256) \
                      ORDER BY b.sha256 LIMIT ?2",
                )?;
                let it = stmt.query_map(rusqlite::params![after, lim], |r| r.get(0))?;
                it.collect()
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("list_unlinked_chunk_dags: {e}"))
            })?;
        rows.into_iter()
            .map(|v| {
                <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
                    crate::federation::BlobError::Backend(
                        "list_unlinked_chunk_dags: a 32-byte sha".into(),
                    )
                })
            })
            .collect()
    }

    async fn held_blob_claim_window(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
        holder: &str,
    ) -> Result<Vec<([u8; 32], bool)>, crate::federation::BlobError> {
        let after = after.map(|a| a.to_vec()).unwrap_or_default();
        let lim = i64::from(limit);
        let holder = holder.to_owned();
        let dimension = crate::federation::custody_ack::CUSTODY_ACK_DIMENSION.to_owned();
        let rows: Vec<(Vec<u8>, bool)> = self
            .read(
                move |conn| -> Result<Vec<(Vec<u8>, bool)>, rusqlite::Error> {
                    let mut stmt = conn.prepare(&sqlite_held_blob_claim_window_sql())?;
                    let it = stmt
                        .query_map(rusqlite::params![after, lim, holder, dimension], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })?;
                    it.collect()
                },
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("held_blob_claim_window: {e}"))
            })?;
        rows.into_iter()
            .map(|(v, claimed)| {
                <[u8; 32]>::try_from(v.as_slice())
                    .map(|sha| (sha, claimed))
                    .map_err(|_| {
                        crate::federation::BlobError::Backend(
                            "held_blob_claim_window: a 32-byte sha".into(),
                        )
                    })
            })
            .collect()
    }

    async fn link_dag_chunks_if_exact(
        &self,
        manifest_sha: &[u8; 32],
        stream_id: &str,
        chunks: &[(u64, [u8; 32])],
    ) -> Result<bool, crate::federation::BlobError> {
        let manifest = manifest_sha.to_vec();
        let stream = stream_id.to_owned();
        let mut want: Vec<(i64, Vec<u8>)> = chunks
            .iter()
            .map(|(seq, sha)| (i64::try_from(*seq).unwrap_or(i64::MAX), sha.to_vec()))
            .collect();
        want.sort();
        self.write(move |conn| -> Result<bool, rusqlite::Error> {
            let tx = write_tx(conn)?;
            let held: Vec<(i64, Vec<u8>)> = {
                let mut stmt = tx.prepare(
                    "SELECT seq, chunk_sha FROM federation_stream_chunks \
                      WHERE stream_id = ?1 ORDER BY seq",
                )?;
                let it =
                    stmt.query_map(rusqlite::params![stream], |r| Ok((r.get(0)?, r.get(1)?)))?;
                it.collect::<Result<_, _>>()?
            };
            if held.is_empty() || held != want {
                return Ok(false);
            }
            sqlite_link_dag_chunks(&tx, &manifest, &stream)?;
            tx.commit()?;
            Ok(true)
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("link_dag_chunks_if_exact: {e}"))
        })
    }

    async fn dag_link_backfill_cursor(
        &self,
    ) -> Result<Option<[u8; 32]>, crate::federation::BlobError> {
        let v: Option<Option<Vec<u8>>> = self
            .read(|conn| -> Result<Option<Option<Vec<u8>>>, rusqlite::Error> {
                use rusqlite::OptionalExtension as _;
                conn.query_row(
                    "SELECT after_sha256 FROM dag_link_backfill_cursor WHERE singleton = 1",
                    [],
                    |r| r.get(0),
                )
                .optional()
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("dag_link_backfill_cursor: {e}"))
            })?;
        v.flatten()
            .map(|v| {
                <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
                    crate::federation::BlobError::Backend(
                        "dag_link_backfill_cursor: a 32-byte sha".into(),
                    )
                })
            })
            .transpose()
    }

    async fn set_dag_link_backfill_cursor(
        &self,
        after: Option<[u8; 32]>,
    ) -> Result<(), crate::federation::BlobError> {
        let after = after.map(|a| a.to_vec());
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "INSERT INTO dag_link_backfill_cursor (singleton, after_sha256, updated_at) \
                 VALUES (1, ?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) \
                 ON CONFLICT (singleton) DO UPDATE \
                   SET after_sha256 = excluded.after_sha256, updated_at = excluded.updated_at",
                rusqlite::params![after],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("set_dag_link_backfill_cursor: {e}"))
        })
    }

    async fn stream_positions_of_chunk(
        &self,
        chunk_sha: &[u8; 32],
    ) -> Result<Vec<(String, crate::federation::StreamChunkRef)>, crate::federation::BlobError>
    {
        let sha_vec = chunk_sha.to_vec();
        type Row = (String, (i64, Vec<u8>, i64, i64, i64, String, String));
        let rows: Vec<Row> = self
            .read(move |conn| -> Result<Vec<Row>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT c.stream_id, c.seq, c.chunk_sha, c.epoch, c.size_bytes, \
                            c.plaintext_size_bytes, b.crypto_tier, b.cohort_scope \
                       FROM federation_stream_chunks c \
                       JOIN federation_blobs b ON b.sha256 = c.chunk_sha \
                      WHERE c.chunk_sha = ?1 \
                      ORDER BY c.stream_id, c.seq",
                )?;
                let it = stmt.query_map([sha_vec], |r| {
                    Ok((
                        r.get(0)?,
                        (
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ),
                    ))
                })?;
                it.collect()
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("stream_positions_of_chunk: {e}"))
            })?;
        rows.into_iter()
            .map(|(stream_id, r)| Ok((stream_id, sqlite_stream_chunk_ref(r)?)))
            .collect()
    }

    async fn promote_adopted_manifest_to_dag(
        &self,
        sha256: &[u8; 32],
        stream_id: &str,
        expected_chunk_count: u64,
    ) -> Result<bool, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let expected = i64::try_from(expected_chunk_count).unwrap_or(i64::MAX);
        let sha_vec = sha256.to_vec();
        let sha_hex = hex::encode(sha256);
        let stream = stream_id.to_owned();
        let now_iso = crate::host::clock::now().to_rfc3339();
        enum Promote {
            Done,
            Already,
            NoRow,
            NotInline(String),
            Plaintext,
            StreamCount(i64),
        }
        let outcome = self
            .write(move |conn| -> Result<Promote, rusqlite::Error> {
                let tx = write_tx(conn)?;
                let row: Option<(String, String)> = tx
                    .query_row(
                        "SELECT storage_kind, crypto_tier FROM federation_blobs WHERE sha256 = ?1",
                        rusqlite::params![sha_vec],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let Some((kind, tier)) = row else {
                    return Ok(Promote::NoRow);
                };
                if kind == "chunk_dag" {
                    // v53.1.0 (#979) — a DAG promoted or sealed before V176
                    // gains its chunk relation when a viewer promotes it again
                    // and the stream still holds exactly its chunks.
                    let count: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM federation_stream_chunks WHERE stream_id = ?1",
                        rusqlite::params![stream],
                        |r| r.get(0),
                    )?;
                    if count == expected {
                        sqlite_link_dag_chunks(&tx, &sha_vec, &stream)?;
                        tx.commit()?;
                    }
                    return Ok(Promote::Already);
                }
                if kind != "inline" {
                    return Ok(Promote::NotInline(kind));
                }
                if tier == crate::federation::types::cohort_scope::CryptoTier::Plaintext.as_str() {
                    return Ok(Promote::Plaintext);
                }
                // §12.3 carried across nodes: the manifest names N chunks; the
                // adopted stream must hold exactly N before the row becomes a DAG.
                let count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM federation_stream_chunks WHERE stream_id = ?1",
                    rusqlite::params![stream],
                    |r| r.get(0),
                )?;
                if count != expected {
                    return Ok(Promote::StreamCount(count));
                }
                tx.execute(
                    "UPDATE federation_blobs SET storage_kind = 'chunk_dag' WHERE sha256 = ?1",
                    rusqlite::params![sha_vec],
                )?;
                // v53.1.0 (#979) — the orchestration opened this manifest and
                // checked each chunk it names against these rows.
                sqlite_link_dag_chunks(&tx, &sha_vec, &stream)?;
                tx.execute(
                    "UPDATE federation_stream_chunks SET sealed_at = ?2 WHERE stream_id = ?1",
                    rusqlite::params![stream, now_iso],
                )?;
                tx.commit()?;
                Ok(Promote::Done)
            })
            .await
            .map_err(|e| BlobError::Backend(format!("promote_adopted_manifest_to_dag tx: {e}")))?;
        match outcome {
            Promote::Done => Ok(true),
            Promote::Already => Ok(false),
            Promote::NoRow => Err(BlobError::NotHeld {
                sha256_hex: sha_hex,
            }),
            Promote::NotInline(kind) => Err(BlobError::InvalidArgument(format!(
                "blob {sha_hex} is a {kind:?} row: only an adopted inline envelope is promoted"
            ))),
            Promote::Plaintext => Err(BlobError::InvalidArgument(format!(
                "blob {sha_hex} is recorded at the plaintext tier: a plaintext DAG is stored \
                 through put_blob_chunks, never promoted"
            ))),
            Promote::StreamCount(count) => Err(BlobError::InvalidArgument(format!(
                "blob {sha_hex}: stream {stream_id} holds {count} chunk row(s) but the manifest \
                 names {expected_chunk_count}; adopt every chunk at (stream_id, seq) first"
            ))),
        }
    }

    async fn blob_associations(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<(String, Option<String>)>, crate::federation::BlobError> {
        let sha = sha256.to_vec();
        let rows: Vec<(String, String)> = self
            .read(
                move |conn| -> Result<Vec<(String, String)>, rusqlite::Error> {
                    let mut stmt = conn.prepare(
                        "SELECT cohort_scope, group_key_id FROM federation_blob_associations \
                      WHERE sha256 = ?1 ORDER BY cohort_scope, group_key_id",
                    )?;
                    let it =
                        stmt.query_map(rusqlite::params![sha], |r| Ok((r.get(0)?, r.get(1)?)))?;
                    it.collect()
                },
            )
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("blob_associations: {e}"))
            })?;
        Ok(rows
            .into_iter()
            .map(|(s, g)| (s, (!g.is_empty()).then_some(g)))
            .collect())
    }

    async fn blob_provenance(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobProvenanceRow>, crate::federation::BlobError> {
        let sha_vec = sha256.to_vec();
        self.read(
            move |conn| -> Result<Option<crate::federation::BlobProvenanceRow>, rusqlite::Error> {
                conn.query_row(
                    "SELECT b.author_key_id, b.cohort_scope, e.community_key_id, b.group_key_id \
                       FROM federation_blobs b \
                       LEFT JOIN federation_community_blob_epoch e ON e.at_rest_sha256 = b.sha256 \
                      WHERE b.sha256 = ?1",
                    rusqlite::params![sha_vec],
                    |r| {
                        Ok(crate::federation::BlobProvenanceRow {
                            author_key_id: r.get(0)?,
                            cohort_scope: r.get(1)?,
                            community_key_id: r.get(2)?,
                            group_key_id: r.get(3)?,
                        })
                    },
                )
                .optional()
            },
        )
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("blob_provenance: {e}")))
    }

    async fn blob_first_seen_ms(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<i64>, crate::federation::BlobError> {
        let sha = sha256.to_vec();
        self.read(move |conn| -> Result<Option<i64>, rusqlite::Error> {
            conn.query_row(
                "SELECT CAST(ROUND((julianday(first_seen_at) - 2440587.5) * 86400000.0) \
                             AS INTEGER) \
                   FROM federation_blobs WHERE sha256 = ?1",
                rusqlite::params![sha],
                |r| r.get::<_, Option<i64>>(0),
            )
            .optional()
            .map(Option::flatten)
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("blob_first_seen_ms: {e}")))
    }

    async fn blob_head(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobHead>, crate::federation::BlobError> {
        let sha_vec = sha256.to_vec();
        let raw = self
            .read(
                move |conn| -> Result<Option<(String, String, String, i64)>, rusqlite::Error> {
                    conn.query_row(
                        "SELECT storage_kind, crypto_tier, cohort_scope, size_bytes \
                   FROM federation_blobs WHERE sha256 = ?1",
                        rusqlite::params![sha_vec],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()
                },
            )
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("blob_head: {e}")))?;
        raw.map(|(storage_kind, tier, cohort_scope, size)| {
            let crypto_tier = crate::federation::types::cohort_scope::CryptoTier::parse_str(&tier)
                .ok_or_else(|| {
                    crate::federation::BlobError::Backend(format!(
                        "blob_head: row carries unknown tier {tier:?}"
                    ))
                })?;
            Ok(crate::federation::BlobHead {
                storage_kind,
                crypto_tier,
                cohort_scope,
                size_bytes: size.max(0) as u64,
            })
        })
        .transpose()
    }

    async fn seal_stream(&self, stream_id: &str) -> Result<[u8; 32], crate::federation::BlobError> {
        let cap = self.inline_bytes_cap();
        let now_iso = crate::host::clock::now().to_rfc3339();
        let stream_id_owned = stream_id.to_string();
        // All DB work inside one closure / one txn.
        let manifest_sha = self
            .write(
                move |conn| -> Result<[u8; 32], crate::federation::BlobError> {
                    let tx = write_tx(conn).map_err(|e| {
                        crate::federation::BlobError::Backend(format!("seal_stream tx: {e}"))
                    })?;

                    // 0. #837 (§12.9) — the commons seal writes a FEDERATION
                    //    manifest; a stream whose row says otherwise is not its
                    //    to seal.
                    let stream_cohort: Option<String> = tx
                        .query_row(
                            "SELECT cohort_scope FROM federation_streams WHERE stream_id = ?1",
                            rusqlite::params![stream_id_owned],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|e| {
                            crate::federation::BlobError::Backend(format!(
                                "seal_stream stream row: {e}"
                            ))
                        })?;
                    if let Some(c) = stream_cohort {
                        if c != crate::federation::types::cohort_scope::FEDERATION {
                            return Err(crate::federation::BlobError::InvalidArgument(format!(
                                "seal_stream: stream {stream_id_owned} belongs to cohort {c:?}; \
                                 the commons seal writes a federation manifest — seal it through \
                                 seal_stream_scoped (BLOB_ENCRYPTION_AT_REST.md §12.9, I41)"
                            )));
                        }
                    }

                    // 1. Read the seq-ordered chunk index, joined to each chunk
                    //    ROW's recorded tier (#832 §12.3 / I32 — the commons seal
                    //    refuses a sealed chunk row; the helper checks).
                    let chunk_rows: Vec<(
                        [u8; 32],
                        i64,
                        crate::federation::types::cohort_scope::CryptoTier,
                    )> = {
                        let mut stmt = tx
                            .prepare(
                                "SELECT c.chunk_sha, c.size_bytes, b.crypto_tier \
                           FROM federation_stream_chunks c \
                           JOIN federation_blobs b ON b.sha256 = c.chunk_sha \
                          WHERE c.stream_id = ?1 \
                          ORDER BY c.seq ASC",
                            )
                            .map_err(|e| {
                                crate::federation::BlobError::Backend(format!(
                                    "seal_stream prepare: {e}"
                                ))
                            })?;
                        let rows = stmt
                            .query_map(rusqlite::params![stream_id_owned], |r| {
                                let sha_vec: Vec<u8> = r.get(0)?;
                                let size: i64 = r.get(1)?;
                                let tier: String = r.get(2)?;
                                Ok((sha_vec, size, tier))
                            })
                            .map_err(|e| {
                                crate::federation::BlobError::Backend(format!(
                                    "seal_stream query: {e}"
                                ))
                            })?;
                        let mut out = Vec::new();
                        for r in rows {
                            let (sha_vec, size, tier) = r.map_err(|e| {
                                crate::federation::BlobError::Backend(format!(
                                    "seal_stream row: {e}"
                                ))
                            })?;
                            if sha_vec.len() != 32 {
                                return Err(crate::federation::BlobError::Backend(format!(
                                    "seal_stream: chunk_sha is {} bytes, expected 32",
                                    sha_vec.len()
                                )));
                            }
                            let mut sha = [0u8; 32];
                            sha.copy_from_slice(&sha_vec);
                            let tier =
                                crate::federation::types::cohort_scope::CryptoTier::parse_str(
                                    &tier,
                                )
                                .ok_or_else(|| {
                                    crate::federation::BlobError::Backend(format!(
                                        "seal_stream: chunk row carries unknown tier {tier:?}"
                                    ))
                                })?;
                            out.push((sha, size, tier));
                        }
                        out
                    };

                    // 2. Build the sealed manifest + chunk_dag manifest row
                    //    (empty stream → InvalidArgument inside the helper).
                    let (_manifest, manifest_row) =
                        crate::federation::blobs::prepare_sealed_manifest_row(
                            &stream_id_owned,
                            &chunk_rows,
                            cap,
                        )?;

                    // 3. Write ONLY the manifest row (chunk rows already exist).
                    let manifest_sha_vec = manifest_row.sha256.to_vec();
                    tx.execute(
                        "INSERT INTO federation_blobs (\
                    sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
                    last_accessed_at, access_count\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, 0) \
                 ON CONFLICT (sha256) DO NOTHING",
                        rusqlite::params![
                            manifest_sha_vec,
                            manifest_row.storage_kind,
                            manifest_row.bytes_inline,
                            manifest_row.external_ref,
                            manifest_row.size_bytes,
                            now_iso,
                        ],
                    )
                    .map_err(|e| {
                        crate::federation::BlobError::Backend(format!(
                            "seal_stream manifest insert: {e}"
                        ))
                    })?;

                    // 4. Stamp sealed_at on the index rows (informational).
                    tx.execute(
                        "UPDATE federation_stream_chunks SET sealed_at = ?2 WHERE stream_id = ?1",
                        rusqlite::params![stream_id_owned, now_iso],
                    )
                    .map_err(|e| {
                        crate::federation::BlobError::Backend(format!("seal_stream sealed_at: {e}"))
                    })?;

                    tx.commit().map_err(|e| {
                        crate::federation::BlobError::Backend(format!("seal_stream commit: {e}"))
                    })?;
                    Ok(manifest_row.sha256)
                },
            )
            .await?;
        Ok(manifest_sha)
    }

    async fn latest_stream_sth(
        &self,
        stream_id: &str,
    ) -> Result<Option<ciris_verify_core::transparency::SignedTreeHead>, crate::federation::BlobError>
    {
        let stream_id_owned = stream_id.to_string();
        type SthRow = (i64, Vec<u8>, String, Vec<u8>, String);
        let row_opt = self
            .read(move |conn| -> Result<Option<SthRow>, rusqlite::Error> {
                conn.query_row(
                    "SELECT tree_size, root_hash, signed_at, signature_blob, witness_signatures \
                   FROM federation_stream_sth \
                  WHERE stream_id = ?1 \
                  ORDER BY tree_size DESC \
                  LIMIT 1",
                    rusqlite::params![stream_id_owned],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!("latest_stream_sth query: {e}"))
            })?;
        let Some((tree_size_i64, root_vec, signed_at_iso, signature_blob, witness_json)) = row_opt
        else {
            return Ok(None);
        };
        let tree_size = u64::try_from(tree_size_i64).map_err(|_| {
            crate::federation::BlobError::Backend("latest_stream_sth: negative tree_size".into())
        })?;
        let root_hash = crate::federation::stream_sth::root_hash_from_bytes(&root_vec)?;
        let timestamp = chrono::DateTime::parse_from_rfc3339(&signed_at_iso)
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "latest_stream_sth signed_at parse: {e}"
                ))
            })?
            .with_timezone(&chrono::Utc);
        let signature = crate::federation::stream_sth::deserialize_signature(&signature_blob)?;
        let witness_signatures =
            crate::federation::stream_sth::deserialize_witness_signatures(&witness_json)?;
        Ok(Some(ciris_verify_core::transparency::SignedTreeHead {
            log_id: crate::federation::stream_sth::log_id_for_stream(stream_id),
            tree_size,
            root_hash,
            // v62.0.0 (PIN-fix2) — the stored instant, into Verify's.
            timestamp: crate::verify::utc::to_verify(timestamp).map_err(|e| {
                crate::federation::BlobError::Backend(format!("latest_stream_sth: {e}"))
            })?,
            signature,
            witness_signatures,
        }))
    }

    async fn stream_inclusion_proof(
        &self,
        stream_id: &str,
        leaf_index: u64,
        tree_size: u64,
    ) -> Result<Option<ciris_verify_core::transparency::MerkleProof>, crate::federation::BlobError>
    {
        let chunk_hashes = {
            let sid = stream_id.to_owned();
            self.read(move |conn| sqlite_load_stream_chunk_hashes(conn, &sid))
                .await?
        };
        crate::federation::stream_sth::inclusion_proof(&chunk_hashes, leaf_index, tree_size)
    }

    async fn stream_consistency_proof(
        &self,
        stream_id: &str,
        from_size: u64,
        to_size: u64,
    ) -> Result<
        Option<ciris_verify_core::transparency::ConsistencyProof>,
        crate::federation::BlobError,
    > {
        let chunk_hashes = {
            let sid = stream_id.to_owned();
            self.read(move |conn| sqlite_load_stream_chunk_hashes(conn, &sid))
                .await?
        };
        crate::federation::stream_sth::consistency_proof(&chunk_hashes, from_size, to_size)
    }

    async fn put_delivery_receipt(
        &self,
        receipt: crate::federation::stream_receipt::DeliveryReceipt,
    ) -> Result<(), crate::federation::BlobError> {
        crate::federation::blob_admit::put_delivery_receipt_planned(self, receipt).await
    }

    async fn list_delivery_receipts_for(
        &self,
        stream_id: &str,
        limit: i64,
    ) -> Result<Vec<crate::federation::stream_receipt::DeliveryReceipt>, crate::federation::BlobError>
    {
        Ok(self
            .list_stored_delivery_receipts_for(stream_id, limit)
            .await?
            .into_iter()
            .map(|s| s.receipt)
            .collect())
    }

    async fn list_stored_delivery_receipts_for(
        &self,
        stream_id: &str,
        limit: i64,
    ) -> Result<
        Vec<crate::federation::stream_receipt::StoredDeliveryReceipt>,
        crate::federation::BlobError,
    > {
        let stream_id_owned = stream_id.to_string();
        type ReceiptRow = (String, i64, i64, Vec<u8>, Vec<u8>, String);
        let rows = self
            .read(move |conn| -> Result<Vec<ReceiptRow>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT subscriber_key_id, epoch, k, chunk_root, signature_blob, received_at \
                   FROM federation_stream_delivery_receipts \
                  WHERE stream_id = ?1 \
                  ORDER BY k ASC, subscriber_key_id ASC \
                  LIMIT ?2",
                )?;
                let mapped = stmt
                    .query_map(rusqlite::params![stream_id_owned, limit], |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(mapped)
            })
            .await
            .map_err(|e| {
                crate::federation::BlobError::Backend(format!(
                    "list_stored_delivery_receipts_for query: {e}"
                ))
            })?;

        let mut out = Vec::with_capacity(rows.len());
        for (subscriber_key_id, epoch_i64, k_i64, root_vec, signature_blob, received_at) in rows {
            let chunk_root = crate::federation::stream_sth::root_hash_from_bytes(&root_vec)?;
            let composite_signature =
                crate::federation::stream_receipt::stored_receipt_composite(signature_blob)?;
            let received_at = chrono::DateTime::parse_from_rfc3339(&received_at)
                .map_err(|e| {
                    crate::federation::BlobError::Backend(format!(
                        "list_stored_delivery_receipts_for: received_at {received_at:?}: {e}"
                    ))
                })?
                .with_timezone(&chrono::Utc);
            let receipt = crate::federation::stream_receipt::DeliveryReceipt {
                stream_id: stream_id.to_string(),
                subscriber_key_id,
                epoch: u64::try_from(epoch_i64).map_err(|_| {
                    crate::federation::BlobError::Backend(
                        "list_stored_delivery_receipts_for: negative epoch".into(),
                    )
                })?,
                k: u64::try_from(k_i64).map_err(|_| {
                    crate::federation::BlobError::Backend(
                        "list_stored_delivery_receipts_for: negative k".into(),
                    )
                })?,
                chunk_root,
                composite_signature,
            };
            out.push(crate::federation::stream_receipt::StoredDeliveryReceipt {
                receipt,
                received_at,
            });
        }
        Ok(out)
    }

    async fn get_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobBody>, crate::federation::BlobError> {
        let sha_vec = sha256.to_vec();
        // v3.4.0 (CIRISPersist#123) — bump access-tracking columns on
        // every read hit. SQLite has no UPDATE … RETURNING for our row
        // shape; we do SELECT first, then bump in the same transaction
        // so the counter survives a concurrent get_blob.
        let now_iso = crate::host::clock::now().to_rfc3339();
        type GetBlobRow = (
            String,
            Option<Vec<u8>>,
            Option<String>,
            i64,
            Option<String>,
            String,
        );
        let row_opt = self
            .write(move |conn| -> Result<Option<GetBlobRow>, rusqlite::Error> {
                let tx = write_tx(conn)?;
                let row_opt = tx
                    .query_row(
                        "SELECT storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
                            crypto_tier \
                         FROM federation_blobs WHERE sha256 = ?1",
                        rusqlite::params![sha_vec],
                        |row| {
                            let storage_kind: String = row.get("storage_kind")?;
                            let bytes_inline: Option<Vec<u8>> = row.get("bytes_inline")?;
                            let external_ref: Option<String> = row.get("external_ref")?;
                            let size_bytes: i64 = row.get("size_bytes")?;
                            let media_type: Option<String> = row.get("media_type")?;
                            let crypto_tier: String = row.get("crypto_tier")?;
                            Ok((
                                storage_kind,
                                bytes_inline,
                                external_ref,
                                size_bytes,
                                media_type,
                                crypto_tier,
                            ))
                        },
                    )
                    .optional()?;
                if row_opt.is_some() {
                    tx.execute(
                        "UPDATE federation_blobs SET access_count = access_count + 1, \
                         last_accessed_at = ?2 WHERE sha256 = ?1",
                        rusqlite::params![sha_vec, now_iso],
                    )?;
                }
                tx.commit()?;
                // chunk_dag is handled outside the closure (manifest parse
                // returns a typed BlobError, not rusqlite::Error).
                Ok(row_opt)
            })
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("get_blob: {e}")))?;
        let Some((kind, inline, ext, size, mt, tier)) = row_opt else {
            return Ok(None);
        };
        Ok(Some(match kind.as_str() {
            "inline" => crate::federation::BlobBody::Inline(inline.unwrap_or_default()),
            // #832 (§12.2 / I33) — a SEALED manifest is opaque at the storage
            // layer: the tier COLUMN says the bytes are an envelope, so hand
            // them out as inline bytes for a relay to forward. Only the read
            // door opens them. Dispatch is on the column, never the bytes.
            "chunk_dag" if tier != "plaintext" => {
                crate::federation::BlobBody::Inline(inline.unwrap_or_default())
            }
            // v4.1 (Cut B) — parse the JCS manifest stored in bytes_inline.
            "chunk_dag" => {
                let manifest = crate::federation::blobs::ChunkManifest::from_manifest_bytes(
                    &inline.unwrap_or_default(),
                )?;
                crate::federation::BlobBody::ChunkDag(manifest)
            }
            _ => crate::federation::BlobBody::External(crate::federation::ExternalRef {
                uri: ext.unwrap_or_default(),
                size_bytes: size.max(0) as u64,
                media_type: mt,
            }),
        }))
    }

    async fn get_blob_range(
        &self,
        sha256: &[u8; 32],
        range_start: u64,
        range_end_inclusive: u64,
    ) -> Result<Option<crate::federation::BlobRange>, crate::federation::BlobError> {
        // v4.1 (CIRISPersist#142, Cut A) — byte-range read, RFC 9110
        // §14.4 semantics. Inline → server-side `substr` (no full-buffer
        // load). External → the ref + clamped range; persist NEVER
        // dereferences the URI.
        if range_start > range_end_inclusive {
            return Err(crate::federation::BlobError::InvalidArgument(
                "range_start > range_end".into(),
            ));
        }
        let sha_vec = sha256.to_vec();
        let now_iso = crate::host::clock::now().to_rfc3339();
        // Outcome of the in-transaction work. The chunk_dag case can't
        // be resolved inside the blocking tx (it needs async get_blob on
        // covering chunks), so it returns the manifest bytes + clamped
        // [start, end] for the outer async walk.
        enum RangeDecision {
            Absent,
            NotSatisfiable { range_start: u64, size: u64 },
            Resolved(crate::federation::BlobRange),
            ChunkDag { manifest_bytes: Vec<u8>, end: u64 },
        }
        let outcome = self
            .write(move |conn| -> Result<RangeDecision, rusqlite::Error> {
                let tx = write_tx(conn)?;
                // 1. Fetch storage_kind + size (+ external metadata) to do the
                //    bounds check before pulling any bytes.
                let head_opt = tx
                    .query_row(
                        "SELECT storage_kind, size_bytes, external_ref, media_type, crypto_tier \
                         FROM federation_blobs WHERE sha256 = ?1",
                        rusqlite::params![sha_vec],
                        |row| {
                            let storage_kind: String = row.get("storage_kind")?;
                            let size_bytes: i64 = row.get("size_bytes")?;
                            let external_ref: Option<String> = row.get("external_ref")?;
                            let media_type: Option<String> = row.get("media_type")?;
                            let crypto_tier: String = row.get("crypto_tier")?;
                            Ok((
                                storage_kind,
                                size_bytes,
                                external_ref,
                                media_type,
                                crypto_tier,
                            ))
                        },
                    )
                    .optional()?;
                let (storage_kind, size_bytes, external_ref, media_type, crypto_tier) =
                    match head_opt {
                        None => return Ok(RangeDecision::Absent),
                        Some(h) => h,
                    };
                // #832 (§12.2 / I33) — a sealed manifest row is opaque bytes at
                // this layer (its size_bytes IS the envelope length); serve a
                // substring exactly as for an inline row. Decided by the tier
                // COLUMN. This path never decrypts (I36).
                let opaque_manifest = storage_kind == "chunk_dag" && crypto_tier != "plaintext";
                let size: u64 = size_bytes.max(0) as u64;
                // 2. Bump access-tracking columns on the hit (mirrors get_blob).
                tx.execute(
                    "UPDATE federation_blobs SET access_count = access_count + 1, \
                     last_accessed_at = ?2 WHERE sha256 = ?1",
                    rusqlite::params![sha_vec, now_iso],
                )?;
                // 3. range_start at/past size → RangeNotSatisfiable.
                if range_start >= size {
                    tx.commit()?;
                    return Ok(RangeDecision::NotSatisfiable { range_start, size });
                }
                // 4. Clamp the inclusive end to size-1.
                let end = range_end_inclusive.min(size - 1);
                let len = end - range_start + 1; // >= 1
                if storage_kind == "inline" || opaque_manifest {
                    // Server-side substring — SQLite `substr` is 1-indexed, so
                    // start = range_start + 1. NEVER loads the whole
                    // bytes_inline column.
                    let slice: Vec<u8> = tx.query_row(
                        "SELECT substr(bytes_inline, ?2, ?3) \
                         FROM federation_blobs WHERE sha256 = ?1",
                        rusqlite::params![sha_vec, (range_start + 1) as i64, len as i64],
                        |row| row.get(0),
                    )?;
                    tx.commit()?;
                    Ok(RangeDecision::Resolved(
                        crate::federation::BlobRange::Inline(slice),
                    ))
                } else if storage_kind == "chunk_dag" {
                    // v4.1 (Cut B) — pull the manifest bytes; the chunk walk
                    // happens in the async outer scope (needs get_blob).
                    let manifest_bytes: Vec<u8> = tx.query_row(
                        "SELECT bytes_inline FROM federation_blobs WHERE sha256 = ?1",
                        rusqlite::params![sha_vec],
                        |row| row.get(0),
                    )?;
                    tx.commit()?;
                    Ok(RangeDecision::ChunkDag {
                        manifest_bytes,
                        end,
                    })
                } else {
                    // External — return the ref + clamped range; do NOT fetch.
                    tx.commit()?;
                    Ok(RangeDecision::Resolved(
                        crate::federation::BlobRange::External {
                            external_ref: crate::federation::ExternalRef {
                                uri: external_ref.unwrap_or_default(),
                                size_bytes: size,
                                media_type,
                            },
                            range_start,
                            range_end_inclusive: end,
                        },
                    ))
                }
            })
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("get_blob_range: {e}")))?;
        match outcome {
            RangeDecision::Absent => Ok(None),
            RangeDecision::NotSatisfiable { range_start, size } => {
                Err(crate::federation::BlobError::RangeNotSatisfiable { range_start, size })
            }
            RangeDecision::Resolved(range) => Ok(Some(range)),
            RangeDecision::ChunkDag {
                manifest_bytes,
                end,
            } => {
                let manifest =
                    crate::federation::blobs::ChunkManifest::from_manifest_bytes(&manifest_bytes)?;
                let assembled = crate::federation::blobs::assemble_chunk_dag_range(
                    self,
                    &manifest,
                    range_start,
                    end,
                )
                .await?;
                Ok(Some(crate::federation::BlobRange::Inline(assembled)))
            }
        }
    }

    async fn has_blob(&self, sha256: &[u8; 32]) -> Result<bool, crate::federation::BlobError> {
        let sha_vec = sha256.to_vec();
        // v3.4.0 (CIRISPersist#123) — has_blob also bumps the
        // access-tracking columns when the row exists (per the
        // architect's plan §"Per-row access tracking"). Both reads are
        // treated as evidence the blob is still hot.
        let now_iso = crate::host::clock::now().to_rfc3339();
        self.write(move |conn| -> Result<bool, rusqlite::Error> {
            let tx = write_tx(conn)?;
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM federation_blobs WHERE sha256 = ?1",
                rusqlite::params![sha_vec],
                |row| row.get(0),
            )?;
            if count > 0 {
                tx.execute(
                    "UPDATE federation_blobs SET access_count = access_count + 1, \
                     last_accessed_at = ?2 WHERE sha256 = ?1",
                    rusqlite::params![sha_vec, now_iso],
                )?;
            }
            tx.commit()?;
            Ok(count > 0)
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("has_blob: {e}")))
    }

    // v3.5.2 (CIRISPersist#130) — local-truth holder query, no freshness
    // window. See the trait docstring for the split with `list_holders`.

    async fn evict_actor(
        &self,
        _attesting_key_id: &str,
        _signer: &crate::signing::LocalSigner,
        _now: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::EvictActorReport, crate::federation::BlobError> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::BlobError::Backend(
            "evict_actor: not re-sourced in v62 (unsupported)".to_owned(),
        ))
    }
}

/// v60.1.0 (CIRISPersist#1070 item 3) — every notice whose bytes-plane
/// tombstone names `sha256`, sorted, read INSIDE the caller's write
/// transaction. The one writer connection serializes it with the tombstone's
/// own write, so a takedown cannot commit between this read and the byte
/// insert that follows
/// ([`refuse_tombstoned_at_write`](crate::federation::steward_purge::refuse_tombstoned_at_write)
/// decides which of them, if any, still stands).
///
/// Empty on a test schema migrated below V187 (no tombstone table, so
/// nothing can be tombstoned): `SqliteBackend::pre_purge_schema`.
fn sqlite_tombstone_at_write(
    conn: &Connection,
    sha256: &[u8],
    tombstones: &crate::federation::steward_purge::TombstoneFloor,
) -> Result<Vec<String>, rusqlite::Error> {
    if !tombstones.plane() {
        return Ok(Vec::new());
    }
    let mut st = conn.prepare_cached(
        "SELECT DISTINCT notice_id FROM purge_tombstones \
          WHERE plane = ?1 AND record_ref = ?2 ORDER BY notice_id",
    )?;
    let rows = st.query_map(
        rusqlite::params![
            crate::federation::steward_purge::PurgePlane::Blob.as_str(),
            hex::encode(sha256)
        ],
        |r| r.get(0),
    )?;
    rows.collect()
}

/// [`sqlite_tombstone_at_write`] as a refusal a `rusqlite::Error` closure can
/// return; [`sqlite_purged_at_write`] reads it back out.
fn sqlite_refuse_tombstoned_at_write(
    conn: &Connection,
    sha256: &[u8],
    tombstones: &crate::federation::steward_purge::TombstoneFloor,
) -> Result<(), rusqlite::Error> {
    crate::federation::steward_purge::refuse_tombstoned_at_write(
        sha256,
        sqlite_tombstone_at_write(conn, sha256, tombstones)?,
        tombstones,
    )
    .map_err(|t| rusqlite::Error::UserFunctionError(Box::new(t)))?;
    Ok(())
}

/// The `Purged` refusal a write closure returned through
/// [`sqlite_refuse_tombstoned_at_write`], if `e` is one.
fn sqlite_purged_at_write(e: &rusqlite::Error) -> Option<crate::federation::BlobError> {
    match e {
        rusqlite::Error::UserFunctionError(b) => b
            .downcast_ref::<crate::federation::steward_purge::TombstonedAtWrite>()
            .map(|t| t.clone().into()),
        _ => None,
    }
}

/// #832 / #838 — one stream index row joined to its chunk row, as
/// `stream_chunks` and `stream_chunk_at` read it, into the shared ref. The
/// tier string is the row's word; an unknown one is corruption.
fn sqlite_stream_chunk_ref(
    (seq, sha_vec, epoch, size, plain, tier, scope): (i64, Vec<u8>, i64, i64, i64, String, String),
) -> Result<crate::federation::StreamChunkRef, crate::federation::BlobError> {
    if sha_vec.len() != 32 {
        return Err(crate::federation::BlobError::Backend(format!(
            "stream_chunks: chunk_sha is {} bytes, expected 32",
            sha_vec.len()
        )));
    }
    let mut chunk_sha = [0u8; 32];
    chunk_sha.copy_from_slice(&sha_vec);
    let crypto_tier = crate::federation::types::cohort_scope::CryptoTier::parse_str(&tier)
        .ok_or_else(|| {
            crate::federation::BlobError::Backend(format!(
                "stream_chunks: chunk row carries unknown tier {tier:?}"
            ))
        })?;
    Ok(crate::federation::StreamChunkRef {
        seq: seq.max(0) as u64,
        chunk_sha,
        epoch: epoch.max(0) as u64,
        size_bytes: size.max(0) as u64,
        plaintext_size: plain.max(0) as u64,
        crypto_tier,
        cohort_scope: scope,
    })
}

/// v4.1 (CIRISPersist#142, Cut C1b) — load a stream's chunk hashes in
/// `seq ASC` order (the leaves of the stream's RFC 6962 log). Shared by
/// `put_stream_sth` (the anti-equivocation gate) and the proof methods.
/// v52.0.0 (CIRISPersist#930) — append one admitted occurrence assertion to
/// the V161 history, inside the put door's transaction. Idempotent on the
/// assertion's key; `attesting_key_id` `None` (trusted-local) is stored as ''.
#[allow(clippy::too_many_arguments)]
fn sqlite_append_occurrence_history(
    conn: &Connection,
    identity_key_id: &str,
    occurrence_key_id: &str,
    asserted_at: &chrono::DateTime<chrono::Utc>,
    valid_until: Option<&chrono::DateTime<chrono::Utc>>,
    attesting_key_id: Option<&str>,
    signed_envelope: Option<&str>,
    signature: Option<&str>,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO federation_identity_occurrence_history (\
            identity_key_id, occurrence_key_id, asserted_at, valid_until, \
            attesting_key_id, signed_envelope, signature\
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT DO NOTHING",
        rusqlite::params![
            identity_key_id,
            occurrence_key_id,
            asserted_at.to_rfc3339(),
            valid_until.map(chrono::DateTime::to_rfc3339),
            attesting_key_id.unwrap_or(""),
            signed_envelope,
            signature,
        ],
    )?;
    Ok(())
}

fn sqlite_load_stream_chunk_hashes(
    conn: &Connection,
    stream_id: &str,
) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
    let stream_id_owned = stream_id.to_string();
    let raw = (move || -> Result<Vec<Vec<u8>>, rusqlite::Error> {
        let mut stmt = conn.prepare(
            "SELECT chunk_sha FROM federation_stream_chunks \
              WHERE stream_id = ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(rusqlite::params![stream_id_owned], |r| {
            r.get::<_, Vec<u8>>(0)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    })()
    .map_err(|e| crate::federation::BlobError::Backend(format!("load stream chunk hashes: {e}")))?;
    let mut out = Vec::with_capacity(raw.len());
    for sha_vec in &raw {
        out.push(crate::federation::stream_sth::root_hash_from_bytes(
            sha_vec,
        )?);
    }
    // v52.0.0 (#953) — no stream rows, and the id names an inline blob this
    // node holds: the log is that blob's one leaf.
    if out.is_empty() {
        if let Some(sha) = crate::federation::stream_sth::inline_blob_of_stream_id(stream_id) {
            let held: bool = conn
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM federation_blobs \
                      WHERE sha256 = ?1 AND storage_kind = 'inline')",
                    rusqlite::params![sha.to_vec()],
                    |r| r.get(0),
                )
                .map_err(|e| {
                    crate::federation::BlobError::Backend(format!("load inline blob leaf: {e}"))
                })?;
            if held {
                out.push(sha);
            }
        }
    }
    Ok(out)
}

/// v61 (CIRISPersist#934) — the chunk floor's row and per-item answer are
/// the shared plan's (`federation::blob_admit`).
type SqliteChunkRow = crate::federation::blob_admit::ChunkFloorRow;
use crate::federation::blob_admit::ItemAppended;

/// #957 — the batch's per-item constants.
struct SqliteChunkTx<'a> {
    stream_id: &'a str,
    epoch_i64: i64,
    scope: &'a str,
    tier: &'a str,
    owner_key_id: Option<&'a str>,
    /// #984 (V177) — the group the append named (the claim's
    /// `community_key_id`: owner, family or community), on each chunk row.
    group_key_id: Option<&'a str>,
    now_iso: &'a str,
    binding: Option<&'a crate::federation::EpochBinding>,
    bind_as_declared: bool,
    /// #969 — the STREAM-nonce slot a stream-keyed chunk was sealed at.
    stream_key: Option<crate::federation::StreamKeySlot>,
    /// v60.1.0 (#1070, #1113) — the in-transaction tombstone look's inputs
    /// (see `sqlite_tombstone_at_write`).
    tombstones: &'a crate::federation::steward_purge::TombstoneFloor,
}

/// #957 — one item's append inside its savepoint: the blob row, the nonce
/// cap by the counter, the index row, the binding. Anything but `Ok` means
/// the caller rolls the savepoint back.
fn sqlite_append_chunk_item(
    conn: &Connection,
    c: &SqliteChunkTx<'_>,
    row: &SqliteChunkRow,
    steps: &mut u64,
) -> Result<ItemAppended, rusqlite::Error> {
    let sha_vec = row.sha256.to_vec();
    // 0. v53.0.0 (CIRISEdge#763) — REPAIR. An eviction removes a chunk's
    //    bytes and keeps its stream position; re-adopting the IDENTICAL
    //    `(seq, chunk_sha)` brings the bytes back at that position and counts
    //    nothing (the position was counted when it was first stored). A
    //    DIFFERENT sha at a held position is still a conflict. Adoption only:
    //    a producer append never re-uses a position.
    let repair = if c.bind_as_declared {
        let held: Option<(Vec<u8>, i64)> = {
            let mut st = conn.prepare_cached(
                "SELECT chunk_sha, epoch FROM federation_stream_chunks \
                  WHERE stream_id = ?1 AND seq = ?2",
            )?;
            let v = st
                .query_row(rusqlite::params![c.stream_id, row.seq_i64], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            *steps += vm_steps(&st);
            v
        };
        match held {
            None => false,
            Some((held_sha, held_epoch)) if held_sha == sha_vec && held_epoch == c.epoch_i64 => {
                true
            }
            Some(_) => return Ok(ItemAppended::SeqConflict),
        }
    } else {
        false
    };
    // v60.1.0 (#1070) — the tombstone again, under the write.
    if let Err(t) = crate::federation::steward_purge::refuse_tombstoned_at_write(
        &sha_vec,
        sqlite_tombstone_at_write(conn, &sha_vec, c.tombstones)?,
        c.tombstones,
    ) {
        return Ok(ItemAppended::Purged(t.notice_id));
    }
    // 1. The chunk's bytes as a normal federation_blobs row
    //    (content-addressed + idempotent), carrying the cohort and the tier
    //    the door resolved (§11.1 / §12.1). #846 (§5) — the chunk's author is
    //    the claimed owner.
    {
        let mut st = conn.prepare_cached(
            "INSERT INTO federation_blobs (\
                sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
                last_accessed_at, access_count, cohort_scope, crypto_tier, author_key_id, \
                group_key_id\
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, 0, ?7, ?8, ?9, ?10) \
             ON CONFLICT (sha256) DO NOTHING",
        )?;
        st.execute(rusqlite::params![
            sha_vec,
            row.storage_kind,
            row.bytes_inline,
            row.external_ref,
            row.size_bytes,
            c.now_iso,
            c.scope,
            c.tier,
            c.owner_key_id,
            c.group_key_id,
        ])?;
        *steps += vm_steps(&st);
    }
    if repair {
        // The position and its count stand; only the binding (removed with
        // the bytes) comes back, as declared.
        if let Some(b) = c.binding {
            let ep = i64::try_from(b.epoch).unwrap_or(i64::MAX);
            conn.execute(
                "INSERT INTO federation_community_blob_epoch \
                    (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT (at_rest_sha256) DO NOTHING",
                rusqlite::params![sha_vec, b.community_key_id, b.minter_key_id, ep],
            )?;
        }
        return Ok(ItemAppended::Ok);
    }
    // 2. Nonce-safety cap (CEG §10.5.2/§10.5.3, Cut C3b): a (stream_id,
    //    epoch) holds at most MAX_CHUNKS_PER_EPOCH chunks; past that the
    //    producer MUST roll the epoch. v52.0.0 (#957): the count is the V165
    //    counter, stepped here and read back — a primary-key upsert, where it
    //    was a COUNT(*) over the stream's index range on every append (a
    //    stream was quadratic). A refused item rolls its savepoint back, the
    //    step with it.
    let counted: i64 = {
        let mut st = conn.prepare_cached(
            "INSERT INTO federation_stream_epoch_counts (stream_id, epoch, chunk_count) \
             VALUES (?1, ?2, 1) \
             ON CONFLICT (stream_id, epoch) DO UPDATE SET chunk_count = chunk_count + 1 \
             RETURNING chunk_count",
        )?;
        let v = st.query_row(rusqlite::params![c.stream_id, c.epoch_i64], |r| r.get(0))?;
        *steps += vm_steps(&st);
        v
    };
    if crate::federation::blobs::epoch_chunk_cap_reached(u64::try_from(counted - 1).unwrap_or(0)) {
        return Ok(ItemAppended::CapReached);
    }
    // 2b. v53.0.0 (#969, CC 5.3.3.1) — a stream-keyed chunk was sealed at a
    //     STREAM-nonce counter; it is the epoch's count BEFORE this insert, or
    //     nothing is stored (the door re-seals). The epoch must hold its DEK
    //     row, unterminated — and open, for a data chunk; a `last` chunk
    //     stamps it terminated here, so a write after an epoch's last is
    //     refused in the same transaction that would store it.
    if let Some(slot) = c.stream_key {
        if counted - 1 != i64::from(slot.counter) {
            return Ok(ItemAppended::StreamCounterMoved);
        }
        let open = if slot.last {
            let mut st = conn.prepare_cached(
                "UPDATE federation_stream_deks \
                    SET terminated_at = strftime('%Y-%m-%d %H:%M:%f', 'now'), \
                        closed_at = COALESCE(closed_at, strftime('%Y-%m-%d %H:%M:%f', 'now')) \
                  WHERE stream_id = ?1 AND epoch = ?2 AND terminated_at IS NULL",
            )?;
            let n = st.execute(rusqlite::params![c.stream_id, c.epoch_i64])?;
            *steps += vm_steps(&st);
            n == 1
        } else {
            let mut st = conn.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM federation_stream_deks \
                                WHERE stream_id = ?1 AND epoch = ?2 \
                                  AND closed_at IS NULL AND terminated_at IS NULL)",
            )?;
            let v: bool =
                st.query_row(rusqlite::params![c.stream_id, c.epoch_i64], |r| r.get(0))?;
            *steps += vm_steps(&st);
            v
        };
        if !open {
            return Ok(ItemAppended::StreamEpochClosed);
        }
    }
    // 3. The stream-index row. (stream_id, seq) PK = monotonicity.
    //    V142: the chunk's PLAINTEXT size beside its stored size.
    let inserted = {
        let mut st = conn.prepare_cached(
            "INSERT INTO federation_stream_chunks (\
                stream_id, seq, chunk_sha, epoch, size_bytes, created_at, plaintext_size_bytes\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT (stream_id, seq) DO NOTHING",
        )?;
        let n = st.execute(rusqlite::params![
            c.stream_id,
            row.seq_i64,
            sha_vec,
            c.epoch_i64,
            row.size_bytes,
            c.now_iso,
            row.plaintext_i64,
        ])?;
        *steps += vm_steps(&st);
        n
    };
    if inserted == 0 {
        return Ok(ItemAppended::SeqConflict);
    }
    // 4. #832 (§12.3 / I17) — the epoch binding, IN THIS TRANSACTION,
    //    conditional on the epoch still being the community's current enabled
    //    one. Refused ⇒ the item rolls back: no blob row, no index row, no
    //    orphan.
    if let Some(b) = c.binding {
        let ep = i64::try_from(b.epoch).unwrap_or(i64::MAX);
        // #848 — every chunk binds `(community, minter, epoch)`.
        let n = if c.bind_as_declared {
            // #846 (§3) — the binding is the AUTHOR's fact: recorded as
            // declared, with no key-state precondition.
            conn.execute(
                "INSERT INTO federation_community_blob_epoch \
                    (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT (at_rest_sha256) DO NOTHING",
                rusqlite::params![sha_vec, b.community_key_id, b.minter_key_id, ep],
            )?
        } else {
            conn.execute(
                "INSERT INTO federation_community_blob_epoch \
                    (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                 SELECT ?1, ?2, ?3, ?4 \
                  WHERE EXISTS (SELECT 1 FROM federation_community_dek \
                                 WHERE community_key_id = ?2 AND minter_key_id = ?3 AND epoch = ?4 \
                                   AND key_state = 'enabled') \
                   AND ?4 = COALESCE((SELECT epoch FROM federation_community_dek_epoch \
                                       WHERE community_key_id = ?2 AND minter_key_id = ?3), 0) \
                 ON CONFLICT (at_rest_sha256) DO NOTHING",
                rusqlite::params![sha_vec, b.community_key_id, b.minter_key_id, ep],
            )?
        };
        let already: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM federation_community_blob_epoch \
                            WHERE at_rest_sha256 = ?1 AND community_key_id = ?2 \
                              AND minter_key_id = ?3 AND epoch = ?4)",
            rusqlite::params![sha_vec, b.community_key_id, b.minter_key_id, ep],
            |r| r.get(0),
        )?;
        if n == 0 && !already {
            return Ok(ItemAppended::EpochMoved);
        }
    }
    Ok(ItemAppended::Ok)
}

/// #957 — the VM steps a cached statement ran since the last read, reset.
fn vm_steps(st: &rusqlite::Statement<'_>) -> u64 {
    u64::try_from(st.reset_status(rusqlite::StatementStatus::VmStep)).unwrap_or(0)
}

// ─── Eviction sweeper helpers (v3.4.0, CIRISPersist#123) ───────────
//
// Inherent methods, not trait methods — the Engine layer owns the
// orchestration (signer + put_attestation lookup), backends just
// expose "give me the next N eviction candidates" + "delete this
// row". Keeping them off the BlobStorage trait preserves the trait's
// "what a consumer needs to read/write a blob" focus.

impl SqliteBackend {
    /// v3.4.0 (CIRISPersist#123) — fetch the next `limit` eviction
    /// candidates ordered by `(last_accessed_at ASC, access_count
    /// ASC)`. SQLite has no `exp()` in its stdlib so we can't apply
    /// the decay-weighted score in SQL; the composite ASC order is a
    /// monotone bound on the full score (older + less-accessed always
    /// scores lower for any positive half-life), so the top-K by this
    /// SQL order is a superset of the top-K by full score. The Engine
    /// re-ranks the returned candidates by
    /// [`crate::federation::EvictionDecay::score`].
    ///
    /// **Postgres asymmetry**: Postgres computes the full score
    /// `access_count * exp(-ln(2) * Δt / half_life)` inline in SQL via
    /// the `exp()` function. SQLite needs the Rust-side re-rank.
    pub async fn sweep_candidates(
        &self,
        limit: i64,
    ) -> Result<Vec<crate::federation::EvictionCandidate>, crate::federation::BlobError> {
        self.read(
            move |conn| -> Result<Vec<crate::federation::EvictionCandidate>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT sha256, size_bytes, access_count, last_accessed_at, media_type, \
                            author_key_id \
                     FROM federation_blobs \
                     ORDER BY last_accessed_at ASC, access_count ASC \
                     LIMIT ?1",
                )?;
                let rows = stmt.query_map([limit], |r| {
                    let sha_vec: Vec<u8> = r.get(0)?;
                    let size_bytes: i64 = r.get(1)?;
                    let access_count: i64 = r.get(2)?;
                    let last_str: String = r.get(3)?;
                    let media_type: Option<String> = r.get(4)?;
                    let author_key_id: Option<String> = r.get(5)?;
                    Ok((
                        sha_vec,
                        size_bytes,
                        access_count,
                        last_str,
                        media_type,
                        author_key_id,
                    ))
                })?;
                let mut out = Vec::new();
                for row in rows {
                    let (sha_vec, size_bytes, access_count, last_str, media_type, author_key_id) =
                        row?;
                    let mut sha = [0u8; 32];
                    if sha_vec.len() != 32 {
                        // Defense in depth — schema enforces 32-byte
                        // sha256 but a corrupt row shouldn't panic
                        // the sweeper. Skip the row.
                        continue;
                    }
                    sha.copy_from_slice(&sha_vec);
                    let last_accessed_at: chrono::DateTime<chrono::Utc> =
                        chrono::DateTime::parse_from_rfc3339(&last_str)
                            .map(|t| t.with_timezone(&chrono::Utc))
                            .unwrap_or_else(|_| crate::host::clock::now());
                    out.push(crate::federation::EvictionCandidate {
                        sha256: sha,
                        size_bytes: size_bytes.max(0) as u64,
                        access_count: access_count.max(0) as u64,
                        last_accessed_at,
                        // #846 (§5): provenance is the ROW's author (V144),
                        // classified Engine-side by `is_proxy_content`.
                        author_key_id,
                        // v13.0.0 (§Q B5, #370): the corpus-class token the
                        // Engine matches against the installed pinned_class
                        // set.
                        media_type,
                    });
                }
                Ok(out)
            },
        )
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("sweep_candidates: {e}")))
    }

    /// v13.0.0 (§Q B5 / CIRISPersist#370) — total bytes currently held by
    /// blobs whose `media_type` is one of `media_types` (the installed
    /// `pinned_class` set). §Q consumption accounting is edge-internal —
    /// recomputed from held content, never taken from the wire. Empty set
    /// ⇒ 0. PG parity: `PostgresBackend::pinned_blob_bytes`.
    pub async fn pinned_blob_bytes(
        &self,
        media_types: &[String],
    ) -> Result<u64, crate::federation::BlobError> {
        if media_types.is_empty() {
            return Ok(0);
        }
        let media_types = media_types.to_vec();
        self.read(move |conn| -> Result<u64, rusqlite::Error> {
            let placeholders = vec!["?"; media_types.len()].join(",");
            let sql = format!(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM federation_blobs \
                 WHERE media_type IN ({placeholders})"
            );
            let total: i64 =
                conn.query_row(&sql, rusqlite::params_from_iter(media_types.iter()), |r| {
                    r.get(0)
                })?;
            Ok(total.max(0) as u64)
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("pinned_blob_bytes: {e}")))
    }

    /// v3.4.0 (CIRISPersist#123) — delete one `federation_blobs` row
    /// by SHA. Returns `true` iff a row was removed (rows-affected ==
    /// 1). Used by the Engine eviction loop after a successful
    /// withdraws emission.
    pub async fn delete_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        self.delete_blob_guarded(sha256, KeepBlobWhere::Never).await
    }

    /// v62.0.0 (wave T2) — [`Self::delete_blob`] **unless a holding claim
    /// names the blob**: in the SAME write transaction, a `custody:ack:v1`
    /// `here` row citing it keeps the bytes (`Ok(false)`). The reap of a
    /// refused edition-2 claim's bytes (`put_blob`): a concurrent
    /// writer whose claim landed keeps its bytes.
    pub async fn delete_blob_unless_claimed(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        self.delete_blob_guarded(sha256, KeepBlobWhere::Claimed)
            .await
    }

    async fn delete_blob_guarded(
        &self,
        sha256: &[u8; 32],
        keep: KeepBlobWhere,
    ) -> Result<bool, crate::federation::BlobError> {
        let sha_vec = sha256.to_vec();
        let sha_hex = hex::encode(sha256);
        // v43.0.0 (§11.5, I19) — the epoch binding dies with the blob, in one
        // transaction: a binding that outlives its blob holds the epoch's
        // object count above zero forever. v53.0.0 (CIRISEdge#763) — the
        // at-rest key GRANTS do not: an eviction removes BYTES, and a grant
        // is a key-plane fact (who may open the content), not a byte holding.
        // A device that re-fetches evicted bytes opens them with the grant it
        // already held; no key_grant set is re-applied. A tombstone is judged
        // at the read and serve doors (#853), never by deleting a grant here.
        self.write_erasing(move |conn| -> Result<usize, rusqlite::Error> {
            let tx = write_tx(conn)?;
            // v62.0.0 (wave T2) — the guard and the delete are one
            // transaction: a claim that landed first keeps the bytes.
            if keep == KeepBlobWhere::Claimed {
                let claimed: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM federation_attestations \
                      WHERE dimension = ?1 \
                        AND json_extract(attestation_envelope, '$.evidence_refs[0]') = ?2 \
                        AND json_extract(attestation_envelope, '$.custody_state') = 'here')",
                    rusqlite::params![
                        crate::federation::custody_ack::CUSTODY_ACK_DIMENSION,
                        sha_hex
                    ],
                    |r| r.get(0),
                )?;
                if claimed {
                    return Ok(0);
                }
            }
            if keep == KeepBlobWhere::Stated {
                let stated: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM ceg_statements WHERE address = ?1 \
                      AND family <> ?2)",
                    [
                        format!("sha256:{sha_hex}"),
                        super::backend::custody_family(),
                    ],
                    |r| r.get(0),
                )?;
                if stated {
                    return Ok(0);
                }
            }
            // v52.0.0 (#954) — a v3 root's children die with it (found by
            // the relation, never by opening the root).
            //
            // v55.0.0 (CIRISPersist#1058) — but only a child no OTHER held
            // root relates: a child two roots share stays while either is
            // held. And the RELATION stays, as V176's chunk relation does
            // (I483): it is what tells the purge plane a child page whose
            // root was purged is withheld (`purge_withheld` walks child ->
            // root). Deleting it let a peer re-offer an evicted child page
            // and have this node serve it back by hash (I835).
            let children: Vec<Vec<u8>> = {
                let mut stmt = tx.prepare(
                    "SELECT mc.child_sha256 FROM federation_manifest_children mc \
                      WHERE mc.root_sha256 = ?1 \
                        AND NOT EXISTS (SELECT 1 FROM federation_manifest_children o \
                                          JOIN federation_blobs b ON b.sha256 = o.root_sha256 \
                                         WHERE o.child_sha256 = mc.child_sha256 \
                                           AND o.root_sha256 <> ?1)",
                )?;
                let it = stmt.query_map(rusqlite::params![sha_vec], |r| r.get(0))?;
                it.collect::<Result<_, _>>()?
            };
            for sha in children.iter().chain(std::iter::once(&sha_vec)) {
                tx.execute(
                    "DELETE FROM federation_community_blob_epoch WHERE at_rest_sha256 = ?1",
                    rusqlite::params![sha],
                )?;
            }
            for sha in &children {
                tx.execute(
                    "DELETE FROM federation_blobs WHERE sha256 = ?1",
                    rusqlite::params![sha],
                )?;
            }
            // v54.0.0 (#995 row 4) — the rooms die with the row.
            tx.execute(
                "DELETE FROM federation_blob_associations WHERE sha256 = ?1",
                rusqlite::params![sha_vec],
            )?;
            let n = tx.execute(
                "DELETE FROM federation_blobs WHERE sha256 = ?1",
                rusqlite::params![sha_vec],
            )?;
            tx.commit()?;
            Ok(n)
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("delete_blob: {e}")))
        .map(|n| n > 0)
    }
}

/// v53.1.0 (CIRISPersist#979, CC 2.3) — relate `manifest_sha` to every chunk
/// row of `stream_id`, inside the caller's transaction. Called only where the
/// manifest becomes a `chunk_dag` over exactly those rows (the seal, the
/// promote of an adopted manifest), so the relation is persist's own state,
/// never an author's claim. Idempotent.
fn sqlite_link_dag_chunks(
    tx: &rusqlite::Transaction<'_>,
    manifest_sha: &[u8],
    stream_id: &str,
) -> rusqlite::Result<usize> {
    tx.execute(
        "INSERT INTO federation_dag_chunks (manifest_sha256, seq, chunk_sha256, stream_id) \
         SELECT ?1, seq, chunk_sha, stream_id FROM federation_stream_chunks WHERE stream_id = ?2 \
         ON CONFLICT (manifest_sha256, stream_id, seq) DO NOTHING",
        rusqlite::params![manifest_sha, stream_id],
    )
}

// ─── BlackholeRules impl (v3.2.0, CIRISPersist#120) ────────────────
//
// SQLite-backed mirror of the V052 PG impl. Same upsert / remove /
// hit / prune contract; same in-RAM hash discipline (exclude `hits`
// from the canonical bytes so hot-path hit-recording doesn't force a
// re-hash).

#[async_trait::async_trait]
impl crate::federation::BlackholeRules for SqliteBackend {
    async fn blackhole_list(
        &self,
    ) -> Result<Vec<crate::federation::BlackholeRecord>, crate::federation::Error> {
        let rows = self
            .read(
                move |conn| -> Result<Vec<crate::federation::BlackholeRecord>, rusqlite::Error> {
                    let mut stmt = conn.prepare(
                        "SELECT identity_hash, until, reason, added_at, hits, persist_row_hash \
                     FROM blackhole_rules \
                     ORDER BY added_at ASC",
                    )?;
                    let iter = stmt.query_map([], |row| {
                        let identity_hash: Vec<u8> = row.get(0)?;
                        let until_text: Option<String> = row.get(1)?;
                        let reason: Option<String> = row.get(2)?;
                        let added_at_text: String = row.get(3)?;
                        let hits: i64 = row.get(4)?;
                        let persist_row_hash: String = row.get(5)?;
                        Ok((
                            identity_hash,
                            until_text,
                            reason,
                            added_at_text,
                            hits,
                            persist_row_hash,
                        ))
                    })?;
                    let mut out = Vec::new();
                    for r in iter {
                        let (
                            identity_hash,
                            until_text,
                            reason,
                            added_at_text,
                            hits,
                            persist_row_hash,
                        ) = r?;
                        let added_at = parse_rfc3339(&added_at_text);
                        let until = until_text.as_deref().map(parse_rfc3339);
                        out.push(crate::federation::BlackholeRecord {
                            identity_hash,
                            until,
                            reason,
                            added_at,
                            hits,
                            persist_row_hash,
                        });
                    }
                    Ok(out)
                },
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("blackhole_list sqlite: {e}"))
            })?;
        Ok(rows)
    }

    async fn blackhole_upsert(
        &self,
        identity_hash: &[u8],
        until: Option<chrono::DateTime<chrono::Utc>>,
        reason: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        crate::federation::blackhole::validate_identity_hash_len(identity_hash)?;
        let now = crate::host::clock::now();
        let identity_owned = identity_hash.to_vec();
        let reason_owned = reason.map(str::to_owned);
        let outcome = self
            .write(
                move |conn| -> Result<Result<(), crate::federation::Error>, rusqlite::Error> {
                    let tx = write_tx(conn)?;
                    let existing_added_at_text: Option<String> = tx
                        .query_row(
                            "SELECT added_at FROM blackhole_rules WHERE identity_hash = ?1",
                            [&identity_owned],
                            |r| r.get(0),
                        )
                        .optional()?;
                    let added_at = match &existing_added_at_text {
                        Some(text) => parse_rfc3339(text),
                        None => now,
                    };
                    let new_hash = match crate::federation::blackhole::compute_blackhole_row_hash(
                        &identity_owned,
                        &until,
                        &reason_owned,
                        &added_at,
                    ) {
                        Ok(h) => h,
                        Err(e) => return Ok(Err(e)),
                    };
                    let until_text = until.as_ref().map(|t| t.to_rfc3339());
                    if existing_added_at_text.is_some() {
                        tx.execute(
                            "UPDATE blackhole_rules SET \
                            until = ?2, reason = ?3, persist_row_hash = ?4 \
                         WHERE identity_hash = ?1",
                            rusqlite::params![identity_owned, until_text, reason_owned, new_hash],
                        )?;
                    } else {
                        let added_at_text = added_at.to_rfc3339();
                        tx.execute(
                            "INSERT INTO blackhole_rules \
                            (identity_hash, until, reason, added_at, hits, persist_row_hash) \
                         VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                            rusqlite::params![
                                identity_owned,
                                until_text,
                                reason_owned,
                                added_at_text,
                                new_hash
                            ],
                        )?;
                    }
                    tx.commit()?;
                    Ok(Ok(()))
                },
            )
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("blackhole_upsert sqlite: {e}"))
            })?;
        outcome
    }

    async fn blackhole_remove(&self, identity_hash: &[u8]) -> Result<(), crate::federation::Error> {
        crate::federation::blackhole::validate_identity_hash_len(identity_hash)?;
        let identity_owned = identity_hash.to_vec();
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "DELETE FROM blackhole_rules WHERE identity_hash = ?1",
                [&identity_owned],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("blackhole_remove sqlite: {e}")))?;
        Ok(())
    }

    async fn blackhole_record_hit(
        &self,
        identity_hash: &[u8],
    ) -> Result<(), crate::federation::Error> {
        crate::federation::blackhole::validate_identity_hash_len(identity_hash)?;
        let identity_owned = identity_hash.to_vec();
        // Single-statement UPDATE; race-tolerant — silent no-op when
        // no row matches (rows-affected == 0).
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "UPDATE blackhole_rules SET hits = hits + 1 WHERE identity_hash = ?1",
                [&identity_owned],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("blackhole_record_hit sqlite: {e}"))
        })?;
        Ok(())
    }

    async fn blackhole_prune_expired(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, crate::federation::Error> {
        let now_str = now.to_rfc3339();
        let n = self
            .write(move |conn| -> Result<u64, rusqlite::Error> {
                let affected = conn.execute(
                    "DELETE FROM blackhole_rules \
                 WHERE until IS NOT NULL AND until < ?1",
                    [&now_str],
                )?;
                Ok(affected as u64)
            })
            .await
            .map_err(|e| {
                crate::federation::Error::Backend(format!("blackhole_prune_expired sqlite: {e}"))
            })?;
        Ok(n)
    }
}

// ─── OutboundQueue impl (v0.4.0, CIRISPersist#16) ──────────────────
//
// SQLite-backed durable substrate. Same logical surface as the
// postgres impl; differences are sqlite-isms:
//
//   - No UUID type; queue_id is TEXT.
//   - No FOR UPDATE SKIP LOCKED; WAL mode + writer-serialization
//     on file lock means single-writer dispatch is correct without
//     row-level locks. Multi-instance dispatch on sqlite is rare
//     (sovereign-mode is typically single-process).
//   - No interval arithmetic in SQL; per-row TTL/timeout checks
//     happen in Rust after row read.
//   - All ops wrapped in spawn_blocking + Mutex like other sqlite
//     impls in this file.

impl crate::outbound::OutboundQueue for SqliteBackend {
    async fn enqueue_outbound(
        &self,
        sender_key_id: &str,
        destination_key_id: &str,
        message_type: &str,
        edge_schema_version: &str,
        envelope_bytes: &[u8],
        body_sha256: &[u8; 32],
        body_size_bytes: i32,
        requires_ack: bool,
        ack_timeout_seconds: Option<i64>,
        max_attempts: i32,
        ttl_seconds: i64,
        initial_next_attempt_after: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::outbound::QueueId, crate::outbound::Error> {
        if max_attempts <= 0 || ttl_seconds <= 0 {
            return Err(crate::outbound::Error::InvalidArgument(
                "max_attempts + ttl_seconds must be > 0".into(),
            ));
        }
        if !(1..=8 * 1024 * 1024).contains(&body_size_bytes) {
            return Err(crate::outbound::Error::InvalidArgument(format!(
                "body_size_bytes out of range: {body_size_bytes}"
            )));
        }
        if requires_ack && ack_timeout_seconds.unwrap_or(0) <= 0 {
            return Err(crate::outbound::Error::InvalidArgument(
                "ack_timeout_seconds required when requires_ack=true".into(),
            ));
        }
        let queue_id = format!(
            "{:x}-{:x}",
            crate::host::clock::now().timestamp_nanos_opt().unwrap_or(0),
            std::process::id()
        );
        let qid = queue_id.clone();
        let sender = sender_key_id.to_owned();
        let dest = destination_key_id.to_owned();
        let mt = message_type.to_owned();
        let esv = edge_schema_version.to_owned();
        let env_bytes = envelope_bytes.to_vec();
        let hash_vec = body_sha256.to_vec();
        let now = crate::host::clock::now();
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                "INSERT INTO edge_outbound_queue (\
                    queue_id, sender_key_id, destination_key_id, message_type, \
                    edge_schema_version, envelope_bytes, body_sha256, \
                    body_size_bytes, status, enqueued_at, next_attempt_after, \
                    max_attempts, ttl_seconds, requires_ack, ack_timeout_seconds\
                 ) VALUES (\
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10, ?11, ?12, ?13, ?14\
                 )",
                rusqlite::params![
                    qid,
                    sender,
                    dest,
                    mt,
                    esv,
                    env_bytes,
                    hash_vec,
                    body_size_bytes,
                    now.to_rfc3339(),
                    initial_next_attempt_after.to_rfc3339(),
                    max_attempts,
                    ttl_seconds,
                    if requires_ack { 1i64 } else { 0i64 },
                    ack_timeout_seconds,
                ],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::outbound::Error::Backend(format!("enqueue_outbound: {e}")))?;
        Ok(queue_id)
    }

    async fn claim_pending_outbound(
        &self,
        batch_size: i64,
        claim_duration_seconds: i64,
        claimed_by: &str,
    ) -> Result<Vec<crate::outbound::OutboundRow>, crate::outbound::Error> {
        let now = crate::host::clock::now();
        let claim_until = now + chrono::Duration::seconds(claim_duration_seconds);
        let claimed_by = claimed_by.to_owned();
        let rows = self
            .write(
                move |conn| -> Result<Vec<crate::outbound::OutboundRow>, rusqlite::Error> {
                    let tx = write_tx(conn)?;
                    let queue_ids: Vec<String> = {
                        let mut stmt = tx.prepare(
                            "SELECT queue_id FROM edge_outbound_queue \
                     WHERE status = 'pending' AND next_attempt_after <= ?1 \
                     ORDER BY next_attempt_after ASC LIMIT ?2",
                        )?;
                        let rows = stmt
                            .query_map(rusqlite::params![now.to_rfc3339(), batch_size], |r| {
                                r.get::<_, String>(0)
                            })?;
                        rows.collect::<Result<Vec<_>, _>>()?
                    };
                    let now_str = now.to_rfc3339();
                    let claim_until_str = claim_until.to_rfc3339();
                    for qid in &queue_ids {
                        tx.execute(
                            "UPDATE edge_outbound_queue \
                     SET status = 'sending', last_attempt_at = ?1, \
                         attempt_count = attempt_count + 1, \
                         claimed_until = ?2, claimed_by = ?3 \
                     WHERE queue_id = ?4",
                            rusqlite::params![now_str, claim_until_str, claimed_by, qid],
                        )?;
                    }
                    let claimed: Vec<crate::outbound::OutboundRow> = {
                        let mut out = Vec::with_capacity(queue_ids.len());
                        let mut stmt = tx.prepare(SQLITE_OUTBOUND_SELECT_BY_ID)?;
                        for qid in &queue_ids {
                            let row = stmt.query_row([qid], sqlite_row_to_outbound_row)?;
                            out.push(row);
                        }
                        out
                    };
                    tx.commit()?;
                    Ok(claimed)
                },
            )
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("claim_pending_outbound: {e}")))?;
        Ok(rows)
    }

    async fn mark_transport_delivered(
        &self,
        queue_id: &crate::outbound::QueueId,
        transport: &str,
    ) -> Result<(), crate::outbound::Error> {
        let qid = queue_id.clone();
        let transport = transport.to_owned();
        let now_str = crate::host::clock::now().to_rfc3339();
        let n = self
            .write(move |conn| -> rusqlite::Result<usize> {
                // CASE branch on requires_ack: !requires_ack → delivered;
                // requires_ack → awaiting_ack.
                conn.execute(
                    "UPDATE edge_outbound_queue \
                 SET status = CASE WHEN requires_ack THEN 'awaiting_ack' ELSE 'delivered' END, \
                     transport_delivered_at = ?1, \
                     delivered_at = CASE WHEN requires_ack THEN NULL ELSE ?1 END, \
                     last_transport = ?2, claimed_until = NULL, claimed_by = NULL \
                 WHERE queue_id = ?3 AND status = 'sending'",
                    rusqlite::params![now_str, transport, qid],
                )
            })
            .await
            .map_err(|e| {
                crate::outbound::Error::Backend(format!("mark_transport_delivered: {e}"))
            })?;
        if n == 0 {
            return Err(crate::outbound::Error::InvalidTransition(format!(
                "queue_id {queue_id} not in 'sending'"
            )));
        }
        Ok(())
    }

    async fn mark_transport_failed(
        &self,
        queue_id: &crate::outbound::QueueId,
        error_class: &str,
        error_detail: &str,
        transport: &str,
        next_attempt_after: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::outbound::OutboundFailureOutcome, crate::outbound::Error> {
        let qid = queue_id.clone();
        let error_class = error_class.to_owned();
        let error_detail = error_detail.to_owned();
        let transport = transport.to_owned();
        let now = crate::host::clock::now();
        let next_str = next_attempt_after.to_rfc3339();
        let outcome = self
            .write(
                move |conn| -> Result<crate::outbound::OutboundFailureOutcome, rusqlite::Error> {
                    let tx = write_tx(conn)?;
                    let (attempt_count, max_attempts, enqueued_at_str, ttl_seconds): (
                        i32,
                        i32,
                        String,
                        i64,
                    ) = tx
                        .query_row(
                            "SELECT attempt_count, max_attempts, enqueued_at, ttl_seconds \
                     FROM edge_outbound_queue \
                     WHERE queue_id = ?1 AND status = 'sending'",
                            [&qid],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                        )
                        .map_err(|e| {
                            if matches!(e, rusqlite::Error::QueryReturnedNoRows) {
                                // surface a sentinel error so the caller can map to InvalidTransition
                                rusqlite::Error::QueryReturnedNoRows
                            } else {
                                e
                            }
                        })?;
                    let enqueued_at = parse_rfc3339(&enqueued_at_str);
                    let ttl_expired = (now - enqueued_at) > chrono::Duration::seconds(ttl_seconds);
                    let attempts_exhausted = attempt_count >= max_attempts;
                    let outcome = if ttl_expired || attempts_exhausted {
                        let reason = if ttl_expired {
                            "ttl_expired"
                        } else {
                            "max_attempts"
                        };
                        tx.execute(
                            "UPDATE edge_outbound_queue \
                     SET status = 'abandoned', abandoned_at = ?1, abandoned_reason = ?2, \
                         last_error_class = ?3, last_error_detail = ?4, last_transport = ?5, \
                         claimed_until = NULL, claimed_by = NULL \
                     WHERE queue_id = ?6",
                            rusqlite::params![
                                now.to_rfc3339(),
                                reason,
                                error_class,
                                error_detail,
                                transport,
                                qid
                            ],
                        )?;
                        crate::outbound::OutboundFailureOutcome::Abandoned
                    } else {
                        tx.execute(
                            "UPDATE edge_outbound_queue \
                     SET status = 'pending', next_attempt_after = ?1, \
                         last_error_class = ?2, last_error_detail = ?3, last_transport = ?4, \
                         claimed_until = NULL, claimed_by = NULL \
                     WHERE queue_id = ?5",
                            rusqlite::params![next_str, error_class, error_detail, transport, qid],
                        )?;
                        crate::outbound::OutboundFailureOutcome::Retrying {
                            attempt: attempt_count,
                        }
                    };
                    tx.commit()?;
                    Ok(outcome)
                },
            )
            .await
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => crate::outbound::Error::InvalidTransition(
                    format!("queue_id {queue_id} not in 'sending'"),
                ),
                other => crate::outbound::Error::Backend(format!("mark_transport_failed: {other}")),
            })?;
        Ok(outcome)
    }

    async fn mark_replay_resolved(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        let qid = queue_id.clone();
        let now_str = crate::host::clock::now().to_rfc3339();
        self.write(move |conn| -> rusqlite::Result<()> {
            conn.execute(
                "UPDATE edge_outbound_queue \
                 SET status = 'delivered', delivered_at = ?1, \
                     claimed_until = NULL, claimed_by = NULL \
                 WHERE queue_id = ?2 AND status NOT IN ('delivered', 'abandoned')",
                rusqlite::params![now_str, qid],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::outbound::Error::Backend(format!("mark_replay_resolved: {e}")))?;
        Ok(())
    }

    async fn match_ack_to_outbound(
        &self,
        in_reply_to_sha256: &[u8; 32],
    ) -> Result<Option<crate::outbound::OutboundRow>, crate::outbound::Error> {
        let hash_vec = in_reply_to_sha256.to_vec();
        self.read(move |conn| -> rusqlite::Result<Option<crate::outbound::OutboundRow>> {
            let sql = format!(
                "{SQLITE_OUTBOUND_SELECT_PREFIX} WHERE body_sha256 = ?1 AND status = 'awaiting_ack' LIMIT 1"
            );
            let mut stmt = conn.prepare(&sql)?;
            stmt.query_row([&hash_vec as &dyn rusqlite::ToSql], sqlite_row_to_outbound_row)
                .optional()
        }).await
        .map_err(|e| crate::outbound::Error::Backend(format!("match_ack_to_outbound: {e}")))
    }

    async fn mark_ack_received(
        &self,
        queue_id: &crate::outbound::QueueId,
        ack_envelope_bytes: &[u8],
    ) -> Result<(), crate::outbound::Error> {
        let qid = queue_id.clone();
        let ack_bytes = ack_envelope_bytes.to_vec();
        let now_str = crate::host::clock::now().to_rfc3339();
        let n = self
            .write(move |conn| -> rusqlite::Result<usize> {
                conn.execute(
                    "UPDATE edge_outbound_queue \
                 SET status = 'delivered', \
                     ack_envelope_bytes = ?1, ack_received_at = ?2, delivered_at = ?2 \
                 WHERE queue_id = ?3 AND status = 'awaiting_ack'",
                    rusqlite::params![ack_bytes, now_str, qid],
                )
            })
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("mark_ack_received: {e}")))?;
        if n == 0 {
            return Err(crate::outbound::Error::InvalidTransition(format!(
                "queue_id {queue_id} not in 'awaiting_ack'"
            )));
        }
        Ok(())
    }

    async fn sweep_ack_timeouts(&self) -> Result<i64, crate::outbound::Error> {
        let now = crate::host::clock::now();
        self.write(move |conn| -> rusqlite::Result<i64> {
            let tx = write_tx(conn)?;
            // Walk awaiting_ack rows; per-row TTL/timeout checks in Rust
            // (sqlite has no interval arithmetic).
            // (queue_id, transport_delivered_at, ack_timeout_seconds,
            //  attempt_count, max_attempts, enqueued_at, ttl_seconds)
            type AckCandidate = (String, String, Option<i64>, i32, i32, String, i64);
            let candidates: Vec<AckCandidate> = {
                let mut stmt = tx.prepare(
                    "SELECT queue_id, transport_delivered_at, ack_timeout_seconds, \
                            attempt_count, max_attempts, enqueued_at, ttl_seconds \
                     FROM edge_outbound_queue WHERE status = 'awaiting_ack'",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                })?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            let mut count = 0i64;
            for (
                qid,
                transport_delivered_str,
                ack_timeout,
                attempt,
                max_attempts,
                enqueued_str,
                ttl,
            ) in candidates
            {
                let transport_delivered = parse_rfc3339(&transport_delivered_str);
                let Some(timeout) = ack_timeout else { continue };
                if (now - transport_delivered) <= chrono::Duration::seconds(timeout) {
                    continue;
                }
                let enqueued = parse_rfc3339(&enqueued_str);
                let ttl_expired = (now - enqueued) > chrono::Duration::seconds(ttl);
                let attempts_exhausted = attempt >= max_attempts;
                if ttl_expired || attempts_exhausted {
                    let reason = if ttl_expired {
                        "ttl_expired"
                    } else {
                        "max_attempts"
                    };
                    tx.execute(
                        "UPDATE edge_outbound_queue \
                         SET status = 'abandoned', abandoned_at = ?1, abandoned_reason = ?2, \
                             last_error_class = 'ack_timeout', \
                             last_error_detail = 'no ACK before ack_timeout_seconds expired' \
                         WHERE queue_id = ?3",
                        rusqlite::params![now.to_rfc3339(), reason, qid],
                    )?;
                } else {
                    let next = (now + chrono::Duration::seconds(60)).to_rfc3339();
                    tx.execute(
                        "UPDATE edge_outbound_queue \
                         SET status = 'pending', next_attempt_after = ?1, \
                             last_error_class = 'ack_timeout', \
                             last_error_detail = 'no ACK before ack_timeout_seconds expired' \
                         WHERE queue_id = ?2",
                        rusqlite::params![next, qid],
                    )?;
                }
                count += 1;
            }
            tx.commit()?;
            Ok(count)
        })
        .await
        .map_err(|e| crate::outbound::Error::Backend(format!("sweep_ack_timeouts: {e}")))
    }

    async fn sweep_ttl_expired(&self) -> Result<i64, crate::outbound::Error> {
        let now = crate::host::clock::now();
        self.write(move |conn| -> rusqlite::Result<i64> {
            let tx = write_tx(conn)?;
            // Pull non-terminal rows; check ttl in Rust.
            let candidates: Vec<(String, String, i64)> = {
                let mut stmt = tx.prepare(
                    "SELECT queue_id, enqueued_at, ttl_seconds \
                     FROM edge_outbound_queue \
                     WHERE status NOT IN ('delivered', 'abandoned')",
                )?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            let mut count = 0i64;
            for (qid, enqueued_str, ttl) in candidates {
                let enqueued = parse_rfc3339(&enqueued_str);
                if (now - enqueued) > chrono::Duration::seconds(ttl) {
                    tx.execute(
                        "UPDATE edge_outbound_queue \
                         SET status = 'abandoned', abandoned_at = ?1, \
                             abandoned_reason = 'ttl_expired', \
                             claimed_until = NULL, claimed_by = NULL \
                         WHERE queue_id = ?2",
                        rusqlite::params![now.to_rfc3339(), qid],
                    )?;
                    count += 1;
                }
            }
            tx.commit()?;
            Ok(count)
        })
        .await
        .map_err(|e| crate::outbound::Error::Backend(format!("sweep_ttl_expired: {e}")))
    }

    async fn sweep_expired_claims(&self) -> Result<i64, crate::outbound::Error> {
        let now_str = crate::host::clock::now().to_rfc3339();
        self.write(move |conn| -> rusqlite::Result<i64> {
            let n = conn.execute(
                "UPDATE edge_outbound_queue \
                 SET status = 'pending', claimed_until = NULL, claimed_by = NULL \
                 WHERE status = 'sending' AND claimed_until < ?1",
                rusqlite::params![now_str],
            )?;
            Ok(n as i64)
        })
        .await
        .map_err(|e| crate::outbound::Error::Backend(format!("sweep_expired_claims: {e}")))
    }

    async fn outbound_status(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<Option<crate::outbound::OutboundRow>, crate::outbound::Error> {
        let qid = queue_id.clone();
        self.read(
            move |conn| -> rusqlite::Result<Option<crate::outbound::OutboundRow>> {
                let sql = format!("{SQLITE_OUTBOUND_SELECT_PREFIX} WHERE queue_id = ?1");
                let mut stmt = conn.prepare(&sql)?;
                stmt.query_row([&qid], sqlite_row_to_outbound_row)
                    .optional()
            },
        )
        .await
        .map_err(|e| crate::outbound::Error::Backend(format!("outbound_status: {e}")))
    }

    async fn list_outbound(
        &self,
        filter: crate::outbound::OutboundFilter,
        limit: i64,
    ) -> Result<Vec<crate::outbound::OutboundRow>, crate::outbound::Error> {
        // Pre-compute filter conditions + bind values. SQLite has
        // params_from_iter for dynamic argument lists.
        let mut where_clauses: Vec<String> = vec!["1=1".into()];
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(s) = filter.status {
            where_clauses.push(format!("status = ?{}", binds.len() + 1));
            binds.push(s.as_str().to_string().into());
        }
        if let Some(d) = filter.destination_key_id.clone() {
            where_clauses.push(format!("destination_key_id = ?{}", binds.len() + 1));
            binds.push(d.into());
        }
        if let Some(s) = filter.sender_key_id.clone() {
            where_clauses.push(format!("sender_key_id = ?{}", binds.len() + 1));
            binds.push(s.into());
        }
        if let Some(m) = filter.message_type.clone() {
            where_clauses.push(format!("message_type = ?{}", binds.len() + 1));
            binds.push(m.into());
        }
        if let Some(t) = filter.enqueued_after {
            where_clauses.push(format!("enqueued_at >= ?{}", binds.len() + 1));
            binds.push(t.to_rfc3339().into());
        }
        binds.push(limit.into());
        let limit_idx = binds.len();
        let sql = format!(
            "{SQLITE_OUTBOUND_SELECT_PREFIX} WHERE {} ORDER BY enqueued_at ASC LIMIT ?{}",
            where_clauses.join(" AND "),
            limit_idx,
        );
        self.read(
            move |conn| -> rusqlite::Result<Vec<crate::outbound::OutboundRow>> {
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt
                    .query_map(
                        rusqlite::params_from_iter(binds.iter()),
                        sqlite_row_to_outbound_row,
                    )?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            },
        )
        .await
        .map_err(|e| crate::outbound::Error::Backend(format!("list_outbound: {e}")))
    }

    async fn outbound_counts(
        &self,
    ) -> Result<
        std::collections::HashMap<crate::outbound::OutboundStatus, u64>,
        crate::outbound::Error,
    > {
        let rows: Vec<(String, i64)> = self
            .read(move |conn| -> rusqlite::Result<Vec<(String, i64)>> {
                let mut stmt = conn
                    .prepare("SELECT status, COUNT(*) FROM edge_outbound_queue GROUP BY status")?;
                let it = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
                it.collect()
            })
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("outbound_counts: {e}")))?;
        crate::outbound::counts_from_rows(rows)
    }

    async fn cancel_outbound(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        let qid = queue_id.clone();
        let now_str = crate::host::clock::now().to_rfc3339();
        self.write(move |conn| -> rusqlite::Result<()> {
            conn.execute(
                "UPDATE edge_outbound_queue \
                 SET status = 'abandoned', abandoned_at = ?1, \
                     abandoned_reason = 'operator_cancel', \
                     claimed_until = NULL, claimed_by = NULL \
                 WHERE queue_id = ?2 AND status NOT IN ('delivered', 'abandoned')",
                rusqlite::params![now_str, qid],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::outbound::Error::Backend(format!("cancel_outbound: {e}")))?;
        Ok(())
    }

    async fn replay_abandoned(
        &self,
        queue_id: &crate::outbound::QueueId,
    ) -> Result<(), crate::outbound::Error> {
        let qid = queue_id.clone();
        let now_str = crate::host::clock::now().to_rfc3339();
        let n = self
            .write(move |conn| -> rusqlite::Result<usize> {
                conn.execute(
                    "UPDATE edge_outbound_queue \
                 SET status = 'pending', attempt_count = 0, \
                     next_attempt_after = ?1, \
                     abandoned_at = NULL, abandoned_reason = NULL, \
                     last_error_class = NULL, last_error_detail = NULL \
                 WHERE queue_id = ?2 AND status = 'abandoned'",
                    rusqlite::params![now_str, qid],
                )
            })
            .await
            .map_err(|e| crate::outbound::Error::Backend(format!("replay_abandoned: {e}")))?;
        if n == 0 {
            return Err(crate::outbound::Error::InvalidTransition(format!(
                "queue_id {queue_id} not in 'abandoned'"
            )));
        }
        Ok(())
    }
}

const SQLITE_OUTBOUND_SELECT_PREFIX: &str =
    "SELECT queue_id, sender_key_id, destination_key_id, message_type, \
            edge_schema_version, envelope_bytes, body_sha256, body_size_bytes, \
            status, enqueued_at, next_attempt_after, last_attempt_at, \
            transport_delivered_at, delivered_at, abandoned_at, abandoned_reason, \
            attempt_count, max_attempts, ttl_seconds, last_error_class, \
            last_error_detail, last_transport, requires_ack, ack_timeout_seconds, \
            ack_envelope_bytes, ack_received_at, claimed_until, claimed_by \
     FROM edge_outbound_queue";

const SQLITE_OUTBOUND_SELECT_BY_ID: &str =
    "SELECT queue_id, sender_key_id, destination_key_id, message_type, \
            edge_schema_version, envelope_bytes, body_sha256, body_size_bytes, \
            status, enqueued_at, next_attempt_after, last_attempt_at, \
            transport_delivered_at, delivered_at, abandoned_at, abandoned_reason, \
            attempt_count, max_attempts, ttl_seconds, last_error_class, \
            last_error_detail, last_transport, requires_ack, ack_timeout_seconds, \
            ack_envelope_bytes, ack_received_at, claimed_until, claimed_by \
     FROM edge_outbound_queue WHERE queue_id = ?1";

/// v0.4.0 (CIRISPersist#16) — sqlite row → OutboundRow. Mirrors the
/// postgres `pg_row_to_outbound_row` field set + ordering. Unknown
/// status / abandoned_reason / wrong-length body_sha256 surface as
/// `rusqlite::Error::FromSqlConversionFailure` so the rusqlite
/// `query_row` / `query_map` `?` operator handles them naturally;
/// the OutboundQueue impl maps the outer Backend variant at the
/// async boundary.
fn sqlite_row_to_outbound_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::outbound::OutboundRow> {
    use crate::outbound::{AbandonedReason, OutboundStatus};
    let status_str: String = row.get("status")?;
    let status = OutboundStatus::from_wire_str(&status_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            8,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::other(format!(
                "unknown status: {status_str}"
            ))),
        )
    })?;
    let abandoned_reason_str: Option<String> = row.get("abandoned_reason")?;
    let abandoned_reason = match abandoned_reason_str.as_deref() {
        Some(s) => Some(AbandonedReason::from_wire_str(s).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                15,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::other(format!(
                    "unknown abandoned_reason: {s}"
                ))),
            )
        })?),
        None => None,
    };
    let body_sha256_vec: Vec<u8> = row.get("body_sha256")?;
    if body_sha256_vec.len() != 32 {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            6,
            rusqlite::types::Type::Blob,
            Box::new(std::io::Error::other(format!(
                "body_sha256 wrong length: {}",
                body_sha256_vec.len()
            ))),
        ));
    }
    let mut body_sha256 = [0u8; 32];
    body_sha256.copy_from_slice(&body_sha256_vec);

    let enqueued_at_str: String = row.get("enqueued_at")?;
    let next_attempt_after_str: String = row.get("next_attempt_after")?;
    let last_attempt_at_str: Option<String> = row.get("last_attempt_at")?;
    let transport_delivered_at_str: Option<String> = row.get("transport_delivered_at")?;
    let delivered_at_str: Option<String> = row.get("delivered_at")?;
    let abandoned_at_str: Option<String> = row.get("abandoned_at")?;
    let ack_received_at_str: Option<String> = row.get("ack_received_at")?;
    let claimed_until_str: Option<String> = row.get("claimed_until")?;
    let requires_ack_i: i64 = row.get("requires_ack")?;

    Ok(crate::outbound::OutboundRow {
        queue_id: row.get("queue_id")?,
        sender_key_id: row.get("sender_key_id")?,
        destination_key_id: row.get("destination_key_id")?,
        message_type: row.get("message_type")?,
        edge_schema_version: row.get("edge_schema_version")?,
        envelope_bytes: row.get("envelope_bytes")?,
        body_sha256,
        body_size_bytes: row.get("body_size_bytes")?,
        status,
        enqueued_at: parse_rfc3339(&enqueued_at_str),
        next_attempt_after: parse_rfc3339(&next_attempt_after_str),
        last_attempt_at: last_attempt_at_str.as_deref().map(parse_rfc3339),
        transport_delivered_at: transport_delivered_at_str.as_deref().map(parse_rfc3339),
        delivered_at: delivered_at_str.as_deref().map(parse_rfc3339),
        abandoned_at: abandoned_at_str.as_deref().map(parse_rfc3339),
        abandoned_reason,
        attempt_count: row.get("attempt_count")?,
        max_attempts: row.get("max_attempts")?,
        ttl_seconds: row.get("ttl_seconds")?,
        last_error_class: row.get("last_error_class")?,
        last_error_detail: row.get("last_error_detail")?,
        last_transport: row.get("last_transport")?,
        requires_ack: requires_ack_i != 0,
        ack_timeout_seconds: row.get("ack_timeout_seconds")?,
        ack_envelope_bytes: row.get("ack_envelope_bytes")?,
        ack_received_at: ack_received_at_str.as_deref().map(parse_rfc3339),
        claimed_until: claimed_until_str.as_deref().map(parse_rfc3339),
        claimed_by: row.get("claimed_by")?,
    })
}

/// v54.1.0 (Codex rounds 3 and 4 on PR #1057) — remove the
/// `trace_thought_signatures` row of each of `thought_ids` that no remaining
/// `trace_events` row cites, inside the caller's transaction, AFTER its event
/// delete. Both trace-removal doors run it (the steward purge's trace delete,
/// the DSAR erasure): an orphaned row would hand its signature to a later
/// trace reusing the thought_id (the insert is ON CONFLICT DO NOTHING).
fn sqlite_drop_orphaned_thought_signatures(
    tx: &rusqlite::Transaction<'_>,
    thought_ids: &[String],
) -> Result<(), rusqlite::Error> {
    let mut stmt = tx.prepare(
        "DELETE FROM trace_thought_signatures WHERE thought_id = ?1 \
           AND NOT EXISTS (SELECT 1 FROM trace_events WHERE trace_events.thought_id = ?1)",
    )?;
    for thought in thought_ids {
        stmt.execute([thought])?;
    }
    Ok(())
}

/// v62.0.0 — one trace's rows erased inside `tx`: its LLM calls and events,
/// the thought signatures no remaining event cites, and the factor-rollup
/// groups it was folded into, recomputed. Returns `((events, calls), the
/// rollup buckets touched)`. Shared by the tombstone purge and the agent
/// erasure (`delete_traces_for_agent_id_hash`).
fn sqlite_erase_trace_in_tx(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
) -> Result<((u64, u64), Vec<String>), rusqlite::Error> {
    let id = id.to_owned();
    // Codex on PR #1057 — the rollup groups this trace was
    // folded into, read BEFORE its rows go. The lazy refresh
    // revisits only the watermark tail and only upserts groups
    // that still have source rows, so the purge itself
    // recomputes exactly these groups, in this transaction.
    let groups: Vec<RollupGroup> = {
        let mut stmt = tx.prepare(
            "SELECT DISTINCT strftime('%Y-%m-%dT%H:00:00Z', ts), \
                    agent_id_hash, deployment_domain, cohort_scope, \
                    cohort_target_id \
                 FROM trace_events \
                 WHERE trace_id = ?1 AND cohort_scope NOT IN ('self','family')",
        )?;
        let rows = stmt.query_map([&id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?;
        rows.collect::<Result<_, _>>()?
    };
    // Codex round 3 on PR #1057 — the trace's thoughts, read
    // before its rows go: their signature row is removed
    // below once no remaining event cites the thought, so a
    // later trace reusing the thought_id stores its own (the
    // insert is ON CONFLICT DO NOTHING).
    let thought_ids: Vec<String> = {
        let mut stmt =
            tx.prepare("SELECT DISTINCT thought_id FROM trace_events WHERE trace_id = ?1")?;
        let rows = stmt.query_map([&id], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    // v62.0.0 (P8-fix9) — no in-place detection tombstone
    // here: a V300 store holds no pre-v57 (row-less)
    // detection, and a row-backed one is derived by the purge
    // from its `evidence_refs` (I825).
    let calls = tx.execute("DELETE FROM trace_llm_calls WHERE trace_id = ?1", [&id])? as u64;
    let events = tx.execute("DELETE FROM trace_events WHERE trace_id = ?1", [&id])? as u64;
    sqlite_drop_orphaned_thought_signatures(tx, &thought_ids)?;
    let recompute = sqlite_factor_rollup_upsert_sql(
        "AND strftime('%Y-%m-%dT%H:00:00Z', te.ts) = ?1 \
             AND te.agent_id_hash IS ?2 AND te.deployment_domain IS ?3 \
             AND te.cohort_scope IS ?4 AND te.cohort_target_id IS ?5",
    );
    for (bucket, agent, domain, scope, target) in &groups {
        let key = rusqlite::params![bucket, agent, domain, scope, target];
        tx.execute(
            "DELETE FROM trace_events_factor_rollup_1h \
                 WHERE bucket_start = ?1 AND agent_id_hash IS ?2 \
                   AND deployment_domain IS ?3 AND cohort_scope IS ?4 \
                   AND cohort_target_id IS ?5",
            key,
        )?;
        tx.execute(&recompute, key)?;
    }
    Ok(((events, calls), groups.into_iter().map(|g| g.0).collect()))
}

/// One `trace_events_factor_rollup_1h` group key: `(bucket_start,
/// agent_id_hash, deployment_domain, cohort_scope, cohort_target_id)`.
type RollupGroup = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// CIRISPersist#222 — the rollup's whole-bucket recompute: an idempotent
/// UPSERT re-aggregating the `trace_events` rows that pass
/// `te.cohort_scope NOT IN ('self','family') {source_filter}` (the §10.1.4
/// filter is always applied). `refresh_factor_rollup` passes its re-fold floor;
/// v54.1.0 (Codex on PR #1057) a steward purge passes ONE bucket group, after
/// deleting that group's row, so a group the purge emptied stays gone.
fn sqlite_factor_rollup_upsert_sql(source_filter: &str) -> String {
    format!(
        "INSERT INTO trace_events_factor_rollup_1h ( \
            bucket_start, agent_id_hash, deployment_domain, cohort_scope, \
            cohort_target_id, trace_count, \
            csdma_sum, csdma_n, k_eff_sum, k_eff_n, \
            correlation_risk_sum, correlation_risk_n, \
            override_trace_count, fragility_trace_count, \
            conscience_fail_trace_count, entropy_fail_trace_count, \
            coherence_fail_trace_count, optimization_veto_fail_trace_count, \
            epistemic_humility_fail_trace_count, \
            audit_seq_trace_count, audit_sig_trace_count) \
         WITH per_trace AS ( \
            SELECT \
               strftime('%Y-%m-%dT%H:00:00Z', te.ts) AS bucket_start, \
               te.agent_id_hash AS agent_id_hash, \
               te.deployment_domain AS deployment_domain, \
               te.cohort_scope AS cohort_scope, \
               te.cohort_target_id AS cohort_target_id, \
               te.trace_id AS trace_id, \
               AVG(CASE WHEN json_extract(te.payload,'$.csdma_plausibility_score') \
                   IS NOT NULL THEN json_extract(te.payload,'$.csdma_plausibility_score') END) \
                   AS csdma_val, \
               AVG(CASE WHEN json_extract(te.payload,'$.idma_k_eff') \
                   IS NOT NULL THEN json_extract(te.payload,'$.idma_k_eff') END) \
                   AS k_eff_val, \
               AVG(CASE WHEN json_extract(te.payload,'$.idma_correlation_risk') \
                   IS NOT NULL THEN json_extract(te.payload,'$.idma_correlation_risk') END) \
                   AS corr_val, \
               MAX(CASE WHEN te.event_type='CONSCIENCE_RESULT' \
                   AND json_extract(te.payload,'$.action_was_overridden')=1 THEN 1 ELSE 0 END) \
                   AS overridden, \
               MAX(CASE WHEN json_extract(te.payload,'$.idma_fragility_flag')=1 THEN 1 ELSE 0 END) \
                   AS fragile, \
               MAX(CASE WHEN te.event_type='CONSCIENCE_RESULT' \
                   AND json_extract(te.payload,'$.conscience_passed')=0 THEN 1 ELSE 0 END) \
                   AS conscience_fail, \
               MAX(CASE WHEN te.event_type='CONSCIENCE_RESULT' \
                   AND json_extract(te.payload,'$.entropy_passed')=0 THEN 1 ELSE 0 END) \
                   AS entropy_fail, \
               MAX(CASE WHEN te.event_type='CONSCIENCE_RESULT' \
                   AND json_extract(te.payload,'$.coherence_passed')=0 THEN 1 ELSE 0 END) \
                   AS coherence_fail, \
               MAX(CASE WHEN te.event_type='CONSCIENCE_RESULT' \
                   AND json_extract(te.payload,'$.optimization_veto_passed')=0 THEN 1 ELSE 0 END) \
                   AS optimization_veto_fail, \
               MAX(CASE WHEN te.event_type='CONSCIENCE_RESULT' \
                   AND json_extract(te.payload,'$.epistemic_humility_passed')=0 THEN 1 ELSE 0 END) \
                   AS epistemic_humility_fail, \
               MAX(CASE WHEN te.audit_sequence_number IS NOT NULL THEN 1 ELSE 0 END) \
                   AS has_audit_seq, \
               MAX(CASE WHEN te.audit_signature IS NOT NULL THEN 1 ELSE 0 END) \
                   AS has_audit_sig, \
               MAX(CASE WHEN json_extract(te.payload,'$.csdma_plausibility_score') \
                   IS NOT NULL THEN 1 ELSE 0 END) AS has_csdma, \
               MAX(CASE WHEN json_extract(te.payload,'$.idma_k_eff') \
                   IS NOT NULL THEN 1 ELSE 0 END) AS has_k_eff, \
               MAX(CASE WHEN json_extract(te.payload,'$.idma_correlation_risk') \
                   IS NOT NULL THEN 1 ELSE 0 END) AS has_corr \
            FROM trace_events te \
            WHERE te.cohort_scope NOT IN ('self','family') {source_filter} \
            GROUP BY bucket_start, te.agent_id_hash, te.deployment_domain, \
                     te.cohort_scope, te.cohort_target_id, te.trace_id \
         ) \
         SELECT bucket_start, agent_id_hash, deployment_domain, cohort_scope, \
                cohort_target_id, \
                COUNT(*) AS trace_count, \
                COALESCE(SUM(csdma_val),0), SUM(has_csdma), \
                COALESCE(SUM(k_eff_val),0), SUM(has_k_eff), \
                COALESCE(SUM(corr_val),0), SUM(has_corr), \
                SUM(overridden), SUM(fragile), \
                SUM(conscience_fail), SUM(entropy_fail), SUM(coherence_fail), \
                SUM(optimization_veto_fail), SUM(epistemic_humility_fail), \
                SUM(has_audit_seq), SUM(has_audit_sig) \
         FROM per_trace \
         GROUP BY bucket_start, agent_id_hash, deployment_domain, \
                  cohort_scope, cohort_target_id \
         ON CONFLICT (bucket_start, COALESCE(agent_id_hash,''), \
                      COALESCE(deployment_domain,''), COALESCE(cohort_scope,''), \
                      COALESCE(cohort_target_id,'')) \
         DO UPDATE SET \
            trace_count = excluded.trace_count, \
            csdma_sum = excluded.csdma_sum, csdma_n = excluded.csdma_n, \
            k_eff_sum = excluded.k_eff_sum, k_eff_n = excluded.k_eff_n, \
            correlation_risk_sum = excluded.correlation_risk_sum, \
            correlation_risk_n = excluded.correlation_risk_n, \
            override_trace_count = excluded.override_trace_count, \
            fragility_trace_count = excluded.fragility_trace_count, \
            conscience_fail_trace_count = excluded.conscience_fail_trace_count, \
            entropy_fail_trace_count = excluded.entropy_fail_trace_count, \
            coherence_fail_trace_count = excluded.coherence_fail_trace_count, \
            optimization_veto_fail_trace_count = excluded.optimization_veto_fail_trace_count, \
            epistemic_humility_fail_trace_count = excluded.epistemic_humility_fail_trace_count, \
            audit_seq_trace_count = excluded.audit_seq_trace_count, \
            audit_sig_trace_count = excluded.audit_sig_trace_count"
    )
}

/// v59.0.0 (CIRISPersist#1099) — the V199 instant spelling: fixed-width
/// RFC 3339 at microseconds, so `ORDER BY received_at` orders as time does.
/// v61.1.0 — also V213's (`federation_vote_windows.first_held_at`): one
/// spelling for every first-held instant (`attestation_admit::first_held_instant`).
fn first_held_instant_text(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

/// One V214 receipt as stored.
struct CosignRow {
    quorum_key: String,
    group_kind: String,
    group_key_id: String,
    proposer_key_id: String,
    received_at: String,
    settled_at: Option<String>,
    outcome: Option<String>,
}

fn cosign_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CosignRow> {
    Ok(CosignRow {
        quorum_key: r.get(0)?,
        group_kind: r.get(1)?,
        group_key_id: r.get(2)?,
        proposer_key_id: r.get(3)?,
        received_at: r.get(4)?,
        settled_at: r.get(5)?,
        outcome: r.get(6)?,
    })
}

impl CosignRow {
    fn into_receipt(
        self,
    ) -> Result<crate::federation::cosign::CosignReceipt, crate::federation::Error> {
        let instant = |s: &str| {
            parse_sqlite_instant(s).ok_or_else(|| {
                crate::federation::Error::Backend(format!("V214 instant {s:?} does not parse"))
            })
        };
        Ok(crate::federation::cosign::CosignReceipt {
            received_at: instant(&self.received_at)?,
            settled_at: self.settled_at.as_deref().map(instant).transpose()?,
            quorum_key: self.quorum_key,
            group_kind: self.group_kind,
            group_key_id: self.group_key_id,
            proposer_key_id: self.proposer_key_id,
            outcome: self.outcome,
        })
    }
}

/// One V199 row as stored.
struct SelfRosterRow {
    proposal_id: String,
    identity_key_id: String,
    received_at: String,
    settled_at: Option<String>,
    outcome: Option<String>,
}

fn self_roster_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SelfRosterRow> {
    Ok(SelfRosterRow {
        proposal_id: r.get(0)?,
        identity_key_id: r.get(1)?,
        received_at: r.get(2)?,
        settled_at: r.get(3)?,
        outcome: r.get(4)?,
    })
}

impl SelfRosterRow {
    fn into_receipt(
        self,
    ) -> Result<crate::federation::self_roster::SelfRosterReceipt, crate::federation::Error> {
        let instant = |s: &str| {
            parse_sqlite_instant(s).ok_or_else(|| {
                crate::federation::Error::Backend(format!("V199 instant {s:?} does not parse"))
            })
        };
        Ok(crate::federation::self_roster::SelfRosterReceipt {
            received_at: instant(&self.received_at)?,
            settled_at: self.settled_at.as_deref().map(instant).transpose()?,
            proposal_id: self.proposal_id,
            identity_key_id: self.identity_key_id,
            outcome: self.outcome,
        })
    }
}

/// v54.1.0 (CIRISPersist#1046) — the V187 instant spelling: fixed-width
/// RFC 3339 at microseconds, so the TEXT serve cursor orders as time does.
fn purge_instant_text(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

/// v54.1.0 (CIRISPersist#1046) — the V187 header columns, spelled once.
const PURGE_EXECUTION_SELECT: &str = "SELECT notice_id, selection_digest, claimant_key_id, \
     record_count, notice_jcs, cosignatures_json, executed_by, origin, executed_at, \
     admitted_at, finalized_at, legal_basis FROM purge_executions";

fn sqlite_row_to_purge_execution(
    r: &rusqlite::Row<'_>,
) -> Result<crate::federation::steward_purge::PurgeExecution, rusqlite::Error> {
    let instant = |i: usize| -> Result<chrono::DateTime<chrono::Utc>, rusqlite::Error> {
        let s: String = r.get(i)?;
        parse_sqlite_instant(&s).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                i,
                rusqlite::types::Type::Text,
                format!("purge_executions instant {s:?}").into(),
            )
        })
    };
    let finalized: Option<String> = r.get(10)?;
    Ok(crate::federation::steward_purge::PurgeExecution {
        notice_id: r.get(0)?,
        selection_digest: r.get(1)?,
        claimant_key_id: r.get(2)?,
        legal_basis: r.get(11)?,
        record_count: u64::try_from(r.get::<_, i64>(3)?).unwrap_or_default(),
        notice_jcs: r.get(4)?,
        cosignatures_json: r.get(5)?,
        executed_by: r.get(6)?,
        origin: r.get(7)?,
        executed_at: instant(8)?,
        admitted_at: instant(9)?,
        finalized_at: finalized.as_deref().and_then(parse_sqlite_instant),
    })
}

fn sqlite_row_to_purge_tombstone(
    r: &rusqlite::Row<'_>,
) -> Result<crate::federation::steward_purge::PurgeTombstone, rusqlite::Error> {
    let plane: String = r.get(1)?;
    let plane = serde_json::from_value(serde_json::Value::String(plane.clone())).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Text,
            format!("purge_tombstones plane {plane:?}").into(),
        )
    })?;
    Ok(crate::federation::steward_purge::PurgeTombstone {
        notice_id: r.get(0)?,
        plane,
        record_ref: r.get(2)?,
        ordinal: u64::try_from(r.get::<_, i64>(3)?).unwrap_or_default(),
        derived_from: r.get(4)?,
    })
}

fn parse_rfc3339(s: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&chrono::Utc))
        .unwrap_or_else(|_| crate::host::clock::now())
}

/// v36.0.0 (CIRISPersist#707) — the `federation_keys` SERVE POSITION on this
/// dialect, spelled ONCE: `admitted_at` (falling back to `scrub_timestamp`
/// for a pre-V126 row, as V126 records) or `mutated_at` (V131 — when a
/// mutating door last rewrote the row's consumer-visible bytes), whichever
/// is greater.
///
/// SQLite's scalar `MAX` returns NULL if ANY argument is NULL, so
/// `mutated_at` is COALESCEd to the admission expression rather than compared
/// bare. The V131 index, the serve cursor, and the allocator all read this
/// exact expression — #682's invariant is that the allocator reads what the
/// reader reads, and one spelling is how that stays true.
const KEY_SERVE_POSITION_SQLITE: &str = "MAX(COALESCE(admitted_at, scrub_timestamp), \
     COALESCE(mutated_at, COALESCE(admitted_at, scrub_timestamp)))";

/// v62.0.0 (slice J0) — upsert one edition-2 key projection
/// (`federation::edition2::projection`) in the caller's write transaction.
/// A key id held by an earlier-form row is refused `Conflict`; an unchanged
/// projection writes nothing (idempotence: byte-identical, no new serve
/// position).
fn sqlite_upsert_edition2_key(
    tx: &rusqlite::Connection,
    key: &crate::federation::edition2::projection::KeyProjection,
) -> Result<(), crate::federation::Error> {
    use crate::federation::edition2::projection::EDITION_TWO;
    use crate::federation::Error;
    let be = |e: rusqlite::Error| Error::Backend(format!("edition-2 key projection: {e}"));
    let held: Option<i64> = tx
        .query_row(
            "SELECT edition FROM federation_keys WHERE key_id = ?1",
            [&key.key_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(be)?;
    if held.is_some_and(|e| e != i64::from(EDITION_TWO)) {
        return Err(Error::Conflict(format!(
            "federation_keys {} is held by an earlier-form row; an edition-2 key's projection \
             never overwrites it",
            key.key_id
        )));
    }
    // v63.0.0 (V313) — the row is slim: the envelope names the statement
    // row, the composite signature is left to that row (the column is NOT
    // NULL, so it is the empty string).
    let envelope = serde_json::to_string(
        &crate::federation::edition2::projection::slim_key_envelope(&key.record_row_id),
    )
    .map_err(|e| Error::Backend(format!("envelope serialize: {e}")))?;
    let evidence = serde_json::to_string(&key.attestation_evidence)
        .map_err(|e| Error::Backend(format!("evidence serialize: {e}")))?;
    let hash = hex::decode(&key.original_content_hash)
        .map_err(|e| Error::Backend(format!("original_content_hash hex: {e}")))?;
    let position = sqlite_next_key_serve_position(tx).map_err(be)?.to_rfc3339();
    let params = rusqlite::params![
        key.key_id,
        key.pubkey_ed25519_base64,
        key.pubkey_ml_dsa_65_base64,
        key.identity_type,
        key.valid_from.to_rfc3339(),
        key.valid_until.map(|t| t.to_rfc3339()),
        envelope,
        hash,
        "",
        key.scrub_key_id,
        key.scrub_timestamp.to_rfc3339(),
        key.persist_row_hash,
        evidence,
        &key.record_row_id[..],
        &key.kid[..],
        position,
    ];
    if held.is_none() {
        tx.execute(
            "INSERT INTO federation_keys (key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64, \
                algorithm, identity_type, identity_ref, valid_from, valid_until, \
                registration_envelope, original_content_hash, scrub_signature_classical, \
                scrub_key_id, scrub_timestamp, persist_row_hash, attestation_evidence, \
                consent_role, edition, record_row_id, kid, admitted_at, pqc_completed_at) \
             VALUES (?1, ?2, ?3, 'hybrid', ?4, ?1, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, \
                'unregistered', 2, ?14, ?15, ?16, ?11)",
            params,
        )
        .map_err(be)?;
    } else {
        tx.execute(
            "UPDATE federation_keys SET pubkey_ed25519_base64 = ?2, \
                pubkey_ml_dsa_65_base64 = ?3, identity_type = ?4, valid_from = ?5, \
                valid_until = ?6, registration_envelope = ?7, original_content_hash = ?8, \
                scrub_signature_classical = ?9, scrub_key_id = ?10, scrub_timestamp = ?11, \
                persist_row_hash = ?12, attestation_evidence = ?13, record_row_id = ?14, \
                kid = ?15, mutated_at = ?16, pqc_completed_at = ?11 \
             WHERE key_id = ?1 AND edition = 2 AND ( \
                pubkey_ed25519_base64 IS NOT ?2 OR pubkey_ml_dsa_65_base64 IS NOT ?3 OR \
                identity_type IS NOT ?4 OR valid_from IS NOT ?5 OR valid_until IS NOT ?6 OR \
                registration_envelope IS NOT ?7 OR original_content_hash IS NOT ?8 OR \
                scrub_signature_classical IS NOT ?9 OR scrub_key_id IS NOT ?10 OR \
                scrub_timestamp IS NOT ?11 OR persist_row_hash IS NOT ?12 OR \
                attestation_evidence IS NOT ?13 OR record_row_id IS NOT ?14 OR kid IS NOT ?15 OR \
                pqc_completed_at IS NOT ?11)",
            params,
        )
        .map_err(be)?;
    }
    Ok(())
}

/// v62.0.0 (slice J0) — insert one honoured edition-2 revocation's projection
/// once (`ON CONFLICT DO NOTHING` on its row id), in the caller's write
/// transaction, at THIS node's next revocation admission position.
fn sqlite_insert_edition2_revocation(
    tx: &rusqlite::Connection,
    rev: &crate::federation::edition2::projection::RevocationProjection,
) -> Result<(), crate::federation::Error> {
    use crate::federation::Error;
    let be = |e: rusqlite::Error| Error::Backend(format!("edition-2 revocation projection: {e}"));
    let envelope = serde_json::to_string(&rev.revocation_envelope)
        .map_err(|e| Error::Backend(format!("envelope serialize: {e}")))?;
    let hash = hex::decode(&rev.original_content_hash)
        .map_err(|e| Error::Backend(format!("original_content_hash hex: {e}")))?;
    let last: Option<String> = tx
        .query_row(
            "SELECT MAX(admitted_at) FROM federation_revocations",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(be)?
        .flatten();
    let admitted_at = crate::federation::types::monotonic_admission_instant(
        crate::host::clock::now(),
        last.as_deref().map(parse_rfc3339),
    );
    tx.execute(
        "INSERT INTO federation_revocations (revocation_id, revoked_key_id, revoking_key_id, \
            reason, revoked_at, effective_at, revocation_envelope, original_content_hash, \
            scrub_signature_classical, scrub_key_id, scrub_timestamp, revoked_after, \
            persist_row_hash, admitted_at, revoked_key_sha256_ed25519_raw) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) \
         ON CONFLICT (revocation_id) DO NOTHING",
        rusqlite::params![
            rev.revocation_id,
            rev.revoked_key_id,
            rev.revoking_key_id,
            rev.reason,
            rev.revoked_at.to_rfc3339(),
            rev.effective_at.to_rfc3339(),
            envelope,
            hash,
            rev.scrub_signature_classical,
            rev.scrub_key_id,
            rev.scrub_timestamp.to_rfc3339(),
            rev.revoked_after.map(|t| t.to_rfc3339()),
            rev.persist_row_hash,
            admitted_at.to_rfc3339(),
            rev.revoked_key_sha256_ed25519_raw,
        ],
    )
    .map_err(be)?;
    Ok(())
}

/// v36.0.0 (CIRISPersist#707) — allocate the next `federation_keys` serve
/// position, strictly above every position already handed out, on a
/// connection the CALLER already holds (doors allocate inside the same lock
/// acquisition as their write, so a concurrent door cannot read the same MAX).
///
/// One allocator for both stamps: the INSERT doors write the value to
/// `admitted_at`, the five mutating doors (#707) write it to `mutated_at`.
/// The MAX is over [`KEY_SERVE_POSITION_SQLITE`] — the expression the serve
/// cursor orders by — never a bare column.
fn sqlite_next_key_serve_position(
    conn: &rusqlite::Connection,
) -> Result<chrono::DateTime<chrono::Utc>, rusqlite::Error> {
    let last: Option<String> = conn
        .query_row(
            &format!("SELECT MAX({KEY_SERVE_POSITION_SQLITE}) FROM federation_keys"),
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(crate::federation::types::monotonic_admission_instant(
        crate::host::clock::now(),
        last.as_deref().map(parse_rfc3339),
    ))
}

/// v36.0.0 (CIRISPersist#668) — allocate the next SERVE POSITION on one of
/// the V130 planes, strictly above every position already handed out, on a
/// connection the CALLER already holds (each door allocates inside the same
/// lock acquisition as its write).
///
/// `pos_expr` is the plane's cursor expression — `COALESCE(admitted_at,
/// <legacy instant>)`, exactly as the V130 index spells it — because the
/// allocator must read the expression the reader reads (#682's invariant): a
/// bare `MAX(admitted_at)` is blind to a backfill-less row whose position
/// comes from the fallback, and would allocate BELOW it.
///
/// Every INSERT door stamps the value into `admitted_at`; a consumer-visible
/// UPDATE door (transport retire, attestation promote/reseal/re-scope/PQC
/// attach, roster mutation) RE-stamps it, because on these planes the column
/// is defined from birth as the serve position, not "first admission" —
/// #707's class closed at definition time.
fn sqlite_next_plane_position(
    conn: &rusqlite::Connection,
    table: &str,
    pos_expr: &str,
) -> Result<chrono::DateTime<chrono::Utc>, rusqlite::Error> {
    let last: Option<String> = conn
        .query_row(&format!("SELECT MAX({pos_expr}) FROM {table}"), [], |r| {
            r.get(0)
        })
        .optional()?
        .flatten();
    Ok(crate::federation::types::monotonic_admission_instant(
        crate::host::clock::now(),
        last.as_deref().map(parse_rfc3339),
    ))
}

/// The V130 cursor expressions, one per legacy-instant shape — spelled ONCE
/// and shared by each plane's cursor, allocator and (equivalently) index.
const POS_ASSERTED: &str = "COALESCE(admitted_at, asserted_at)";
/// Families/communities founded planes.
const POS_FOUNDED: &str = "COALESCE(admitted_at, founded_at)";
/// Membership-revocation planes.
const POS_REMOVED: &str = "COALESCE(admitted_at, removed_at)";
/// v48.0.0 (#860) — the widening plane pages on its `joined_at`.
const POS_JOINED: &str = "COALESCE(admitted_at, joined_at)";
/// Attestation plane — the legacy cursor was already half local
/// (`promoted_at` when promoted), so the fallback keeps that expression.
const POS_ATTESTATION: &str = "COALESCE(admitted_at, promoted_at, asserted_at)";

/// v0.3.5 (CIRISLens#8 ASK 3) — sqlite row → (event_id, TraceEventRow).
/// Used by `Backend::fetch_trace_events_page`. Mirrors the postgres
/// counterpart `pg_row_to_event_row` field set + ordering.
fn sqlite_row_to_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(i64, TraceEventRow)> {
    use crate::schema::{ReasoningEventType, TraceLevel};
    let event_id: i64 = row.get("event_id")?;
    let event_type_str: String = row.get("event_type")?;
    let event_type = ReasoningEventType::from_wire_str(&event_type_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::other(format!(
                "unknown event_type: {event_type_str}"
            ))),
        )
    })?;
    let trace_level_str: String = row.get("trace_level")?;
    let trace_level = match trace_level_str.as_str() {
        "generic" => TraceLevel::Generic,
        "detailed" => TraceLevel::Detailed,
        "full_traces" => TraceLevel::FullTraces,
        other => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                11,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::other(format!(
                    "unknown trace_level: {other}"
                ))),
            ));
        }
    };
    let attempt_index_i64: i64 = row.get("attempt_index")?;
    let attempt_index = u32::try_from(attempt_index_i64).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            6,
            rusqlite::types::Type::Integer,
            Box::new(std::io::Error::other(format!(
                "attempt_index out of range: {attempt_index_i64}"
            ))),
        )
    })?;
    let payload_text: String = row.get("payload")?;
    let payload_value: serde_json::Value = serde_json::from_str(&payload_text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            12,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::other(e)),
        )
    })?;
    let payload = match payload_value {
        serde_json::Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    let ts_str: String = row.get("ts")?;
    let ts = parse_rfc3339(&ts_str);
    let scrub_ts: Option<String> = row.get("scrub_timestamp")?;
    let scrub_timestamp = scrub_ts.as_deref().map(parse_rfc3339);
    let signature_verified_i: i64 = row.get("signature_verified")?;
    let pii_scrubbed_i: i64 = row.get("pii_scrubbed")?;
    let verification_source_str: String = row.get("verification_source")?;
    let verification_source = crate::store::VerificationSource::from_wire_str(
        &verification_source_str,
    )
    .ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::other(format!(
                "unknown verification_source: {verification_source_str}"
            ))),
        )
    })?;
    Ok((
        event_id,
        TraceEventRow {
            trace_id: row.get("trace_id")?,
            thought_id: row.get("thought_id")?,
            task_id: row.get("task_id")?,
            step_point: row.get("step_point")?,
            event_type,
            attempt_index,
            ts,
            agent_name: row.get("agent_name")?,
            agent_id_hash: row.get("agent_id_hash")?,
            cognitive_state: row.get("cognitive_state")?,
            trace_level,
            payload,
            cost_llm_calls: row.get("cost_llm_calls")?,
            cost_tokens: row.get("cost_tokens")?,
            cost_usd: row.get("cost_usd")?,
            signature: row.get("signature")?,
            signing_key_id: row.get("signing_key_id")?,
            signature_verified: signature_verified_i != 0,
            verification_source,
            schema_version: row.get("schema_version")?,
            pii_scrubbed: pii_scrubbed_i != 0,
            original_content_hash: row.get("original_content_hash")?,
            scrub_key_id: row.get("scrub_key_id")?,
            scrub_timestamp,
            // v32.0.0 (#690, V127) — read back so a verifier can rebuild the
            // scrub-treatment claim. `Option<bool>` over SQLite's INTEGER
            // 0/1 preserves the three-way distinction the schema depends on:
            // NULL (pre-v32.0.0, no claim), 0 (claimed: no NER pass), 1
            // (claimed: a pass ran).
            // v32.1.0 (#606) — read back so callers can see this node's own
            // intake instant; `MAX()` of it is the liveness reading.
            admitted_at: {
                let raw: Option<String> = row.get("admitted_at")?;
                raw.as_deref().map(parse_rfc3339)
            },
            scrub_ner_ran: row.get("scrub_ner_ran")?,
            scrub_applied_trace_level: row.get("scrub_applied_trace_level")?,
            scrub_model_digest: row.get("scrub_model_digest")?,
            agent_role: row.get("agent_role")?,
            agent_template: row.get("agent_template")?,
            deployment_domain: row.get("deployment_domain")?,
            deployment_type: row.get("deployment_type")?,
            deployment_region: row.get("deployment_region")?,
            deployment_trust_mode: row.get("deployment_trust_mode")?,
            // v4.0 (CIRISPersist#160, V060). Column is NOT NULL DEFAULT
            // 'federation'; target is nullable. Round-trip both back.
            cohort_scope: row.get("cohort_scope")?,
            cohort_target_id: row.get("cohort_target_id")?,
            // v7.2.0 per-trace ML-DSA-65 hybrid columns (V083, #225).
            // Nullable: classical-only legacy / pre-verified rows read
            // back None; hybrid rows round-trip both halves.
            signature_ml_dsa_65: row.get("signature_ml_dsa_65")?,
            pubkey_ml_dsa_65: row.get("pubkey_ml_dsa_65")?,
            pqc_key_id: row.get("pqc_key_id")?,
        },
    ))
}

/// v21.1.0 (CIRISPersist#507b) — upsert one `(kind, content_hash) ->
/// record_key` row into `signed_wire_index`. Shared by every signed-record
/// write chokepoint's post-write hook and by `rebuild_signed_wire_index`.
fn sqlite_upsert_wire_index(
    conn: &rusqlite::Connection,
    kind: &str,
    content_hash: &str,
    record_key: &str,
) -> rusqlite::Result<()> {
    // v54.0.0 (CIRISPersist#995 row 5) — a record has ONE current content
    // hash: drop the mappings its earlier bytes left (V183 makes this a seek).
    conn.execute(
        "DELETE FROM signed_wire_index \
         WHERE kind = ?1 AND record_key = ?3 AND content_hash <> ?2",
        rusqlite::params![kind, content_hash, record_key],
    )?;
    conn.execute(
        "INSERT INTO signed_wire_index (kind, content_hash, record_key) \
         VALUES (?1, ?2, ?3) \
         ON CONFLICT(kind, content_hash) DO UPDATE SET record_key = excluded.record_key",
        rusqlite::params![kind, content_hash, record_key],
    )?;
    Ok(())
}

fn sqlite_row_to_key_record(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::KeyRecord> {
    let envelope_text: String = row.get("registration_envelope")?;
    let envelope: serde_json::Value = serde_json::from_str(&envelope_text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            7,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    })?;
    let original_content_hash: Vec<u8> = row.get("original_content_hash")?;
    let valid_from: String = row.get("valid_from")?;
    let valid_until: Option<String> = row.get("valid_until")?;
    let scrub_timestamp: String = row.get("scrub_timestamp")?;
    let pqc_completed_at: Option<String> = row.get("pqc_completed_at")?;
    // v1.3.0 (CIRISPersist#46): `roles` is stored as a JSON-array
    // TEXT column. NULL or absent → empty Vec.
    let roles_text: Option<String> = row.get("roles").ok();
    let roles: Vec<String> = roles_text
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    // v2.5.0 (CIRISPersist#102 Ask 8): attestation_evidence stored as
    // JSON-as-TEXT. NULL / absent column / empty string → None.
    // Matches the `roles_text` shape above: `.get(column).ok()`
    // swallows both rusqlite's absent-column Err and the NULL case.
    let evidence_text: Option<String> = row.get("attestation_evidence").ok();
    // v62.0.0 (round 3, E7) — the edition-2 key projection states "no
    // evidence" as JSON `null` (`projection::attestation_evidence_of`); that
    // is `None`, not `Some(Null)`, or the read model disagrees with itself
    // across any JSON boundary (the capsule) that drops a `null` Option.
    let attestation_evidence: Option<serde_json::Value> = evidence_text
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::from_str(s).ok())
        .filter(|v: &serde_json::Value| !v.is_null());
    // v13.0.0 (CIRISPersist#365, CC 3.4.7.2): consent_role is the V020
    // `TEXT NOT NULL DEFAULT 'unregistered'` column. Tolerant read
    // (matching roles/attestation_evidence) — an absent column maps to
    // None, and the stored 'unregistered' default maps to wire None
    // (`consent_role::wire_from_stored`).
    let consent_role: Option<String> = row
        .get::<_, Option<String>>("consent_role")
        .ok()
        .flatten()
        .as_deref()
        .and_then(crate::federation::types::consent_role::wire_from_stored)
        .map(str::to_owned);
    // v13.2.0 (CIRISPersist#383): additional_scrubs is the V096
    // `TEXT NOT NULL DEFAULT '[]'` column holding the 2nd..Nth anchor scrub
    // signatures as a JSON array. MUST decode the column (never Vec::new()) —
    // else a stored strict-majority canonical record reads back as 0 additional scrubs
    // and loses its quorum. NULL / absent column / empty string → empty set.
    let additional_scrubs_text: Option<String> = row.get("additional_scrubs").ok();
    let additional_scrubs: Vec<crate::federation::types::ScrubSig> = additional_scrubs_text
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    Ok(crate::federation::KeyRecord {
        key_id: row.get("key_id")?,
        pubkey_ed25519_base64: row.get("pubkey_ed25519_base64")?,
        pubkey_ml_dsa_65_base64: row.get("pubkey_ml_dsa_65_base64")?,
        algorithm: row.get("algorithm")?,
        identity_type: row.get("identity_type")?,
        identity_ref: row.get("identity_ref")?,
        valid_from: parse_rfc3339(&valid_from),
        valid_until: valid_until.as_deref().map(parse_rfc3339),
        registration_envelope: envelope,
        original_content_hash: hex::encode(&original_content_hash),
        scrub_signature_classical: row.get("scrub_signature_classical")?,
        scrub_signature_pqc: row.get("scrub_signature_pqc")?,
        scrub_key_id: row.get("scrub_key_id")?,
        scrub_timestamp: parse_rfc3339(&scrub_timestamp),
        pqc_completed_at: pqc_completed_at.as_deref().map(parse_rfc3339),
        persist_row_hash: row.get("persist_row_hash")?,
        capability_roles: roles,
        attestation_evidence,
        consent_role,
        additional_scrubs,
    })
}

/// v56.0.0 (CIRISPersist#934 step 1) — the attestation plane's executor on
/// sqlite. Storage only: the decision is
/// [`plan_put_attestation`](crate::federation::attestation_admit::plan_put_attestation).
#[async_trait::async_trait]
impl crate::federation::attestation_admit::AttestationStore for SqliteBackend {
    fn admission_cx(&self) -> crate::federation::attestation_admit::AdmissionCx<'_> {
        crate::federation::attestation_admit::AdmissionCx {
            quota: &self.peer_write_quota,
            admission_gate: self.admission_gate(),
            self_key_id: self.self_key_id(),
            schema_resolver: self.schema_resolver(),
        }
    }

    async fn attesting_identity_type(
        &self,
        key_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let attesting = key_id.to_owned();
        self.read(move |conn| -> Result<Option<String>, rusqlite::Error> {
            conn.query_row(
                "SELECT identity_type FROM federation_keys WHERE key_id = ?1",
                [&attesting],
                |r| r.get::<_, String>(0),
            )
            .optional()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("lookup attesting identity_type: {e}"))
        })
    }

    async fn composer_replay_held(
        &self,
        attestation_id: &str,
        original_content_hash: &str,
    ) -> Result<bool, crate::federation::Error> {
        // v61 (CIRISPersist#1157) — the SAME row, by id and signed content
        // (a BLOB here; a hash that is not hex names no held row).
        let id = attestation_id.to_owned();
        let Ok(och) = hex::decode(original_content_hash) else {
            return Ok(false);
        };
        self.read(move |conn| -> Result<bool, rusqlite::Error> {
            conn.query_row(
                "SELECT 1 FROM federation_attestations \
                 WHERE attestation_id = ?1 AND original_content_hash = ?2",
                rusqlite::params![id, och],
                |_| Ok(()),
            )
            .optional()
            .map(|r| r.is_some())
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("dedup lookup structural composer: {e}"))
        })
    }

    async fn repair_withdraws_depth(
        &self,
        attestation_id: &str,
        depth: usize,
    ) -> Result<(), crate::federation::Error> {
        let id = attestation_id.to_owned();
        let depth = depth as i64;
        self.write(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO federation_withdraws_admission_depths \
                 (attestation_id, depth) \
                 SELECT attestation_id, ?2 FROM federation_attestations \
                  WHERE attestation_id = ?1",
                rusqlite::params![id, depth],
            )
        })
        .await
        .map(|_| ())
        .map_err(|e| crate::federation::Error::Backend(format!("withdraws depth repair: {e}")))
    }

    async fn store_planned_local_attestation(
        &self,
        planned: crate::federation::attestation_admit::PlannedLocalAttestation,
    ) -> Result<(), crate::federation::Error> {
        use crate::federation::Error;
        let crate::federation::attestation_admit::PlannedLocalAttestation {
            row,
            dimension,
            replace,
            withdraws_depth,
        } = planned;
        let attesting_key_id = row.attesting_key_id.clone();
        // v62.0.0 (wave GC3; CC 2.7.3) — the FK parents, for the fold.
        let fk_links = attestation_fk_links(&row);
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            let tx = write_tx(conn)?;
            if replace {
                // Upsert-replace: drop any prior local row for this
                // (occurrence, dimension). History is carried by the
                // `supersedes` composer, not by retaining stale current
                // state (CIRISAgent review).
                // v45.0.0 (#871) — a replaced row's rendition leaves the V149
                // index with it (no FK: the index is keyed by the rendition's
                // digest, the row by its id).
                tx.execute(
                    "DELETE FROM blob_renditions WHERE source_attestation_id IN (\
                        SELECT attestation_id FROM federation_attestations \
                         WHERE attesting_key_id = ?1 AND tier = 'local' \
                           AND json_extract(attestation_envelope, '$.dimension') = ?2)",
                    rusqlite::params![attesting_key_id, dimension],
                )?;
                tx.execute(
                    "DELETE FROM federation_attestations \
                      WHERE attesting_key_id = ?1 AND tier = 'local' \
                        AND json_extract(attestation_envelope, '$.dimension') = ?2",
                    rusqlite::params![attesting_key_id, dimension],
                )?;
            }
            sqlite_insert_local_attestation_row(&tx, &row, withdraws_depth)?;
            tx.commit()?;
            Ok(())
        })
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("FOREIGN KEY") {
                fk_link_not_held(
                    Error::link_not_held(
                        "local_attestation",
                        format!(
                            "insert local attestation (attesting/attested/scrub key must exist in \
                         federation_keys): {msg}"
                        ),
                    ),
                    &fk_links,
                )
            } else {
                Error::Backend(format!("insert local attestation: {msg}"))
            }
        })?;
        Ok(())
    }

    async fn store_planned_hard_case(
        &self,
        planned: crate::federation::attestation_admit::PlannedHardCase,
    ) -> Result<(), crate::federation::Error> {
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            let tx = write_tx(conn)?;
            sqlite_store_hard_case(&tx, &planned)?;
            tx.commit()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("record_hard_case: {e}")))
    }

    async fn trace_agent_id_hash(
        &self,
        trace_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        let trace_id = trace_id.to_owned();
        self.read(move |conn| -> Result<Option<String>, rusqlite::Error> {
            conn.query_row(
                "SELECT agent_id_hash FROM trace_events WHERE trace_id = ?1 \
                 ORDER BY event_id LIMIT 1",
                [&trace_id],
                |r| r.get(0),
            )
            .optional()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("trace_agent_id_hash: {e}")))
    }

    async fn set_aside_form_refused(
        &self,
        row: &crate::federation::Attestation,
        member: &str,
        value: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, crate::federation::Error> {
        let id = row.attestation_id.clone();
        let attester = row.attesting_key_id.clone();
        let hash = row.persist_row_hash.clone();
        let (member, value) = (member.to_owned(), value.to_owned());
        let at = at.to_rfc3339_opts(chrono::SecondsFormat::Micros, false);
        self.write(move |conn| -> Result<bool, rusqlite::Error> {
            let tx = write_tx(conn)?;
            let gone = tx.execute(
                "DELETE FROM federation_attestations \
                 WHERE attestation_id = ?1 AND persist_row_hash = ?2",
                rusqlite::params![id, hash],
            )?;
            if gone == 0 {
                return Ok(false);
            }
            tx.execute(
                "INSERT OR IGNORE INTO federation_attestations_form_refused \
                 (attestation_id, attesting_key_id, persist_row_hash, refused_member, \
                  refused_value, refused_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![id, attester, hash, member, value, at],
            )?;
            tx.commit()?;
            Ok(true)
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("set_aside_form_refused: {e}")))
    }
}

impl SqliteBackend {}

/// v17.4.0 — the `fa.`-aliased `federation_attestations` column list for the
/// `scores` read handles (JOINed to `attestation_subjects s`). Column NAMES
/// are unprefixed, so [`sqlite_row_to_attestation`] (which reads by name)
/// resolves them unchanged.
const SCORES_FA_COLS: &str = crate::federation::attestation_query::SQLITE_FA_COLUMNS;

/// v17.4.0 — shared WHERE predicate builder for the sqlite `scores` read
/// handles. Emits the subject / dimension(exact+prefix) / type / attester /
/// pqc / confidence / valid_at / window / tier / attester_filter axes plus the
/// §4.3 scope gate, over aliases `s` (`attestation_subjects`) and `fa`
/// (`federation_attestations`). Lifecycle, cursor, and the resolve-only
/// `attestation_type='scores'` clause are added by the callers. The returned
/// `parts` is always non-empty (tier + scope always emit), so the caller can
/// unconditionally `WHERE parts.join(" AND ")`.
/// v30.0.0 (CIRISPersist#596 item 2) — **the three selection axes, emitted
/// once.**
///
/// `window`, `tier` and `attester_filter` were honoured by `list_scores` /
/// `resolve_scores` and **silently dropped** by `list_attestations`, whose
/// predicate builder emitted nine axes and none of these. Setting `window` read
/// as a bound and was none — the exact class `dimension_exact` was in until
/// v17.5.2 (#461), a filter field that accepts a value and discards it.
///
/// That mattered beyond tidiness: a consumer used the filter to build an
/// operator preview, then committed on a hash of it. A dropped `window` means
/// the operator ratifies a selection hash over a **larger** row set than they
/// were shown.
///
/// Emitted from one function rather than copied into the second builder,
/// because two implementations of one filter axis is how the two handles came
/// to disagree in the first place. `alias` is the table prefix (`"fa."` where
/// the query joins, `""` where it does not).
///
/// **`tier`'s DEFAULT deliberately still differs between the two handles**, and
/// the difference is now stated instead of asserted away: `list_scores` treats
/// `None` as federation-only; `list_attestations` treats it as no predicate,
/// which is what it has always done. Making them agree by narrowing
/// `list_attestations` would silently stop returning callers' own local rows —
/// a quiet behaviour change dressed as a consistency fix. An EXPLICIT `tier` is
/// honoured identically on both, which is what #596 asked for.
/// v46.4.0 (CIRISPersist#891, `FSD/DRIVE_QUERY_AND_CHUNK_ADOPT.md` §3) — the
/// **cohort axes**, in ONE spelling called from both read paths
/// (`sqlite_selection_axes` for the attestation plane,
/// `sqlite_scores_shared_predicates` for the scores plane). A new cohort axis
/// pushed at one site and forgotten at the other is a filter that silently
/// means different things through two doors; this function is why that cannot
/// happen. `alias` is `""` or `"fa."`.
fn sqlite_cohort_axes(
    filter: &crate::read::AttestationFilter,
    alias: &str,
    parts: &mut Vec<String>,
    binds: &mut Vec<SqlValue>,
) {
    if let Some(cs) = &filter.cohort_scope {
        binds.push(SqlValue::Text(cs.clone()));
        parts.push(format!("{alias}cohort_scope = ?{}", binds.len()));
    }
}

fn sqlite_selection_axes(
    filter: &crate::read::AttestationFilter,
    alias: &str,
    tier_none_means_federation: bool,
    parts: &mut Vec<String>,
    binds: &mut Vec<SqlValue>,
) {
    use crate::read::{AttesterSet, Tier};
    if let Some((start, end)) = filter.window {
        binds.push(SqlValue::Text(start.to_rfc3339()));
        let ps = binds.len();
        binds.push(SqlValue::Text(end.to_rfc3339()));
        let pe = binds.len();
        parts.push(format!(
            "({alias}asserted_at >= ?{ps} AND {alias}asserted_at < ?{pe})"
        ));
    }
    match filter.tier {
        Some(Tier::Federation) => parts.push(format!("{alias}tier = 'federation'")),
        Some(Tier::Local) => parts.push(format!("{alias}tier = 'local'")),
        Some(Tier::Any) => {}
        None => {
            if tier_none_means_federation {
                parts.push(format!("{alias}tier = 'federation'"));
            }
        }
    }
    if let Some(AttesterSet::Explicit(keys)) = &filter.attester_filter {
        if keys.is_empty() {
            // An explicit EMPTY set selects nothing. Emitting no predicate
            // would select EVERYTHING — the opposite of what was asked.
            parts.push("0 = 1".to_owned());
        } else {
            let mut ph: Vec<String> = Vec::new();
            for k in keys {
                binds.push(SqlValue::Text(k.clone()));
                ph.push(format!("?{}", binds.len()));
            }
            parts.push(format!("{alias}attesting_key_id IN ({})", ph.join(",")));
        }
    }
    sqlite_cohort_axes(filter, alias, parts, binds);
}

/// v17.4.0 (V106) — maintain the `attestation_subjects` projection for a row
/// on the given (already-locked) connection/transaction. Expands
/// `subject_key_ids[]` into one projection row per element, at `tier`.
/// `INSERT OR REPLACE` keeps it idempotent on the (subject, attestation) PK.
fn sqlite_project_attestation_subjects(
    conn: &rusqlite::Connection,
    row: &crate::federation::Attestation,
    tier: &str,
) -> rusqlite::Result<()> {
    let dimension = crate::federation::admission::envelope_dimension(&row.attestation_envelope);
    for subj in &row.subject_key_ids {
        conn.execute(
            "INSERT OR REPLACE INTO attestation_subjects \
                (subject_key_id, dimension, asserted_at, attestation_id, tier, cohort_scope) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                subj,
                dimension,
                row.asserted_at.to_rfc3339(),
                row.attestation_id,
                tier,
                row.cohort_scope,
            ],
        )?;
    }
    Ok(())
}

/// v45.0.0 (CIRISPersist#871, FSD §5) — maintain the V149 `blob_renditions`
/// projection for `row` on the given (already-locked) connection or
/// transaction: when [`crate::federation::renditions::rendition_of_row`]
/// answers `Some`, `INSERT OR REPLACE` it keyed by `rendition_sha256`. A row
/// that projects nothing is left alone.
///
/// **Call sites (the door bodies, in the SAME write as the row insert):**
/// `put_attestation_with_origin` (beside `sqlite_project_consent_peer_set`)
/// and `sqlite_write_local_attestation` (beside its
/// `sqlite_project_attestation_subjects`). The promotion door (`enter_mesh`)
/// updates the row IN PLACE under its id, so the projection written at the
/// local door is already the federation row's. The retraction fold that
/// removes a row's projection lives in `sqlite_project_consent_peer_set`; the
/// local upsert-replace retires the replaced row's;
/// `purge_attestation_projections` the purged row's.
fn sqlite_project_rendition_row(
    conn: &rusqlite::Connection,
    row: &crate::federation::Attestation,
) -> rusqlite::Result<()> {
    let Some(r) = crate::federation::renditions::rendition_of_row(row) else {
        return Ok(());
    };
    let rendition = hex::decode(&r.rendition_sha256_hex).map_err(|e| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            e,
        )))
    })?;
    let original = hex::decode(&r.original_sha256_hex).map_err(|e| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            e,
        )))
    })?;
    conn.execute(
        "INSERT OR REPLACE INTO blob_renditions \
            (rendition_sha256, original_sha256, format, size, width, height, role, \
             source_attestation_id, cohort_scope) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            rendition,
            original,
            r.format,
            i64::try_from(r.size).unwrap_or(i64::MAX),
            r.width.map(i64::from),
            r.height.map(i64::from),
            r.role,
            r.source_attestation_id,
            r.cohort_scope,
        ],
    )?;
    Ok(())
}

/// v53.1.5 — the `federation_attestations` column list in
/// [`sqlite_row_to_attestation`]'s order, for the reads that build their
/// statement.
pub(crate) const SQLITE_ATTESTATION_COLUMNS: &str =
    "attestation_id, attesting_key_id, attested_key_id, \
    attestation_type, weight, asserted_at, expires_at, attestation_envelope, \
    original_content_hash, scrub_signature_classical, scrub_signature_pqc, scrub_key_id, \
    scrub_timestamp, pqc_completed_at, persist_row_hash, subject_key_ids, \
    withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs";

/// v53.1.7 — `list_attestations_referencing`'s statement (`?1` the target
/// id, `?2..?4` the composer types), spelled once so I546's plan check reads
/// the statement the door runs.
fn sqlite_attestations_referencing_sql() -> String {
    format!(
        "SELECT {SQLITE_ATTESTATION_COLUMNS} FROM federation_attestations \
         WHERE tier = 'federation' \
           AND attestation_type IN (?2, ?3, ?4) \
           AND json_extract(attestation_envelope, '$.references_attestation_id') = ?1 \
         ORDER BY asserted_at DESC"
    )
}

/// v62.0.0 (HEAD-7) — `held_blob_claim_window`'s statement (`?1` the
/// cursor, `?2` the window, `?3` the holder, `?4` the custody dimension):
/// the window seeks the blob primary key; each blob's report is one seek of
/// V180's `(attesting_key_id, dimension, evidence_refs[0])` (pinned with
/// INDEXED BY, as `sqlite_by_dimension_citing_sql` is). Plan (CHECKED,
/// `EXPLAIN QUERY PLAN` on V300):
/// `CO-ROUTINE b` / `SEARCH federation_blobs USING COVERING INDEX
/// sqlite_autoindex_federation_blobs_1 (sha256>?)` / `SCAN b` /
/// `CORRELATED SCALAR SUBQUERY 1` / `SEARCH a USING INDEX
/// federation_attestations_attester_dimension_citation (attesting_key_id=?
/// AND dimension=? AND <expr>=?)`. The caller takes the cursor from the
/// largest sha it read, so the window needs no outer ORDER BY.
pub(crate) fn sqlite_held_blob_claim_window_sql() -> String {
    // v62.0.5 — an inline blob over Edge's wire limit (a trace body held only
    // where it was ingested) is never listed: its holding is not advertised.
    // The filter sits inside the window so `LIMIT` counts only listed blobs.
    format!(
        "SELECT b.sha256, EXISTS (SELECT 1 FROM federation_attestations a \
       INDEXED BY federation_attestations_attester_dimension_citation \
       WHERE a.attesting_key_id = ?3 AND a.dimension = ?4 \
         AND json_extract(a.attestation_envelope, '$.evidence_refs[0]') = lower(hex(b.sha256)) \
         AND a.tier = 'federation') \
     FROM (SELECT sha256 FROM federation_blobs WHERE sha256 > ?1 \
            AND NOT (storage_kind = 'inline' AND size_bytes > {}) \
            ORDER BY sha256 LIMIT ?2) b",
        crate::federation::trace_blob_floor::EDGE_MAX_BLOB_LEN
    )
}

/// v61 — `list_composers_referencing_any`'s statement (`?1` the id set
/// as a JSON array, `?2..?4` the composer types, then the attested axis and
/// the attesting axis, each when pinned, in that order), spelled once so the
/// plan witness reads the statement the door runs.
pub(crate) fn sqlite_composers_referencing_any_sql(attested: bool, attesting: bool) -> String {
    let mut axes = String::new();
    let mut next = 5;
    if attested {
        axes.push_str(&format!(" AND attested_key_id = ?{next}"));
        next += 1;
    }
    if attesting {
        axes.push_str(&format!(" AND attesting_key_id = ?{next}"));
    }
    // v61 — each axis form pinned to the index that seeks all three of
    // its columns (V107 attesting, V178 attested, V212's composer-only
    // `reference_live` with no axis: V181's `reference_seek` is judged a
    // scan once statistics see its NULL-heavy key). Unpinned,
    // the ORDER BY made V004's single-column attester / subject index win
    // (with or without sqlite_stat1, measured on a copy of the live store),
    // and every call walked the key's history. The attesting form wins when
    // both axes are pinned (the attested key is then a residual filter).
    let pin = if attesting {
        "federation_attestations_composer_ref"
    } else if attested {
        "federation_attestations_attested_composer_ref"
    } else {
        "federation_attestations_reference_live"
    };
    format!(
        "SELECT {SQLITE_ATTESTATION_COLUMNS} FROM federation_attestations INDEXED BY {pin} \
         WHERE tier = 'federation' \
           AND attestation_type IN (?2, ?3, ?4) \
           AND json_extract(attestation_envelope, '$.references_attestation_id') \
               IN (SELECT value FROM json_each(?1)){axes} \
         ORDER BY asserted_at DESC"
    )
}

/// v61 — `list_attestations`' statement and binds for `filter`, `cursor`,
/// `limit` and `scope`, built once so the plan witnesses EXPLAIN the
/// statement the door runs.
pub(crate) fn sqlite_list_attestations_sql(
    filter: &crate::read::AttestationFilter,
    cursor: Option<&crate::read::AttestationCursor>,
    limit: i64,
    scope: &crate::scope::CallerScope,
) -> Result<(String, Vec<SqlValue>), crate::read::Error> {
    // v61 (the canonical's read storm) — with no attester, subject
    // or dimension pinned, the keyset order is V212's
    // `(asserted_at DESC, attestation_id DESC)`, pinned: the cursor's
    // row-value bound seeks it and the walk stops at the LIMIT. Without
    // it the page was a SCAN of every envelope plus a TEMP B-TREE sort of
    // every qualifying row (with statistics: a skip-scan of V004's
    // attester index, the sort unchanged). A pinned key keeps its own
    // index.
    let keyed = sqlite_attestation_keyed(filter);
    // v62.0.0 (FSD §6.4, P10) — one key and an exact dimension: V216's
    // `(key, dimension, asserted_at DESC, attestation_id DESC)` walks the
    // slice in page order and stops at the LIMIT. The attester form wins
    // when both axes hold one key (the subject is then a residual filter).
    let order_pin = sqlite_attestation_order_pin(filter);
    let from = match (keyed, order_pin) {
        (false, _) => "federation_attestations INDEXED BY federation_attestations_asserted_seek",
        (true, Some(pin)) => pin,
        (true, None) => "federation_attestations",
    };
    // Every other keyed shape sorts: phase one sorts `(asserted_at,
    // attestation_id, rowid)` and keeps the page, phase two fetches it.
    let two_phase = sqlite_list_attestations_two_phase(filter);
    let mut parts: Vec<String> = Vec::new();
    let mut binds: Vec<SqlValue> = Vec::new();
    // v30.9.0 (CIRISPersist#627) — singular ∪ set, pushed down as `IN (…)`, never looped.
    {
        let keys = crate::ceg::list::federation::merge_key_predicate(
            filter.attesting_key_id.as_ref(),
            &filter.attesting_key_ids,
        );
        if !keys.is_empty() {
            let mut ph: Vec<String> = Vec::with_capacity(keys.len());
            for k in keys {
                binds.push(SqlValue::Text(k));
                ph.push(format!("?{}", binds.len()));
            }
            parts.push(format!("attesting_key_id IN ({})", ph.join(", ")));
        }
    }
    // v30.9.0 (CIRISPersist#627) — singular ∪ set, pushed down as `IN (…)`, never looped.
    {
        let keys = crate::ceg::list::federation::merge_key_predicate(
            filter.attested_key_id.as_ref(),
            &filter.attested_key_ids,
        );
        if !keys.is_empty() {
            let mut ph: Vec<String> = Vec::with_capacity(keys.len());
            for k in keys {
                binds.push(SqlValue::Text(k));
                ph.push(format!("?{}", binds.len()));
            }
            parts.push(format!("attested_key_id IN ({})", ph.join(", ")));
        }
    }
    if let Some(t) = &filter.attestation_type {
        binds.push(SqlValue::Text(t.clone()));
        parts.push(format!("attestation_type = ?{}", binds.len()));
    }
    if let Some(pqc) = filter.pqc_completed {
        parts.push(if pqc {
            "pqc_completed_at IS NOT NULL".to_owned()
        } else {
            "pqc_completed_at IS NULL".to_owned()
        });
    }
    // v4.5 (CEG §10.1.5.4) — open-vocab dimension-prefix filter.
    // v42.1.0 (#817, #818) — compiled as a half-open BYTE RANGE over V106's
    // generated `dimension` column, never `LIKE`. Two reasons, either
    // sufficient: SQLite's LIKE is case-INsensitive for ASCII, which
    // over-matches a dimension CC 3.1.7 R3 defines as a case-sensitive byte
    // string (#818); and SQLite declines its LIKE-to-range optimization
    // whenever ESCAPE is present, which we always emitted, so V137's index
    // would go unused (#817). Served by
    // `federation_attestations_attester_dimension`.
    if !filter.dimension_prefixes.is_empty() {
        let mut ors: Vec<String> = Vec::new();
        for p in &filter.dimension_prefixes {
            match crate::ceg::list::federation::dimension_prefix_bounds(p) {
                Some((lo, hi)) => {
                    binds.push(SqlValue::Text(lo));
                    let a = binds.len();
                    binds.push(SqlValue::Text(hi));
                    let b = binds.len();
                    ors.push(format!("(dimension >= ?{a} AND dimension < ?{b})"));
                }
                None => {
                    // No representable upper bound (empty prefix, all-0xFF,
                    // or a non-UTF-8 successor). `=` on TEXT is a byte
                    // compare, so this stays case-correct — it is only
                    // unindexed. Never fall back to LIKE: that reopens #818.
                    binds.push(SqlValue::Text(p.clone()));
                    let a = binds.len();
                    ors.push(format!(
                        "substr(dimension, 1, {}) = ?{a}",
                        p.chars().count()
                    ));
                }
            }
        }
        parts.push(format!("({})", ors.join(" OR ")));
    }
    // v17.5.2 (#461) — EXACT dimension match. Was silently a no-op in
    // list_attestations (only `dimension_prefixes` was ever applied; a
    // caller-supplied `dimension_exact` — or a mistaken `{"dimension":…}`
    // key — filtered nothing), forcing a fetch-then-fold-in-Python. Mirrors
    // `list_scores`' `dimension_exact`; AND-composed with any prefix set.
    // v42.1.0 (#817) — reads V106's generated column so the seek can use
    // V137's index instead of json_extract-ing every row the attester wrote.
    if let Some(d) = &filter.dimension_exact {
        binds.push(SqlValue::Text(d.clone()));
        parts.push(format!("dimension = ?{}", binds.len()));
    }
    // v4.5 — point-in-time validity.
    if let Some(va) = filter.valid_at {
        binds.push(SqlValue::Text(va.to_rfc3339()));
        let p = binds.len();
        parts.push(format!(
            "(asserted_at <= ?{p} AND (expires_at IS NULL OR expires_at > ?{p}))"
        ));
    }
    // v4.5 — confidence floor (NULL weight excluded when a floor is set).
    if let Some(floor) = filter.confidence_floor {
        binds.push(SqlValue::Real(floor));
        parts.push(format!(
            "(weight IS NOT NULL AND weight >= ?{})",
            binds.len()
        ));
    }
    // v4.5 — subject membership (subject_key_ids is a JSON array TEXT).
    if let Some(subj) = &filter.subject_key_id {
        binds.push(SqlValue::Text(subj.clone()));
        parts.push(format!(
            "EXISTS (SELECT 1 FROM json_each(subject_key_ids) WHERE value = ?{})",
            binds.len()
        ));
    }
    // v30.0.0 (CIRISPersist#596 item 2) — window / tier / attester_filter.
    // This builder emitted nine axes and DROPPED these three, so a caller
    // setting `window` got a bound that was never applied. Same emitter as
    // `list_scores`, unaliased here because this query does not join.
    // `tier: None` keeps this handle's historical meaning (no predicate) —
    // see `sqlite_selection_axes` for why narrowing it silently would be
    // worse than the inconsistency.
    sqlite_selection_axes(filter, "", false, &mut parts, &mut binds);
    // §4.3 scope gate — federation_attestations carries cohort_scope
    // (V056) + attested_key_id (the row's target identity, V055). The
    // gate compares the row's cohort_scope/attested_key_id against the
    // reader's admission.
    {
        let (frag, sbinds) = crate::store::scope_bind::scope_predicate_sqlite_with_dimension(
            scope,
            "cohort_scope",
            "attested_key_id",
            Some("cohort_target"),
            Some("dimension"),
            binds.len(),
        );
        parts.push(frag);
        binds.extend(sbinds);
    }
    // V4.4 §3 (PR #889 review) — a LOCAL-tier row is visible to its
    // producing occurrence alone; the collective never reaches it.
    {
        let (frag, sbinds) = crate::store::scope_bind::local_tier_predicate_sqlite(
            scope,
            "tier",
            "attesting_key_id",
            binds.len(),
        );
        parts.push(frag);
        binds.extend(sbinds);
    }
    // v49.0.0 (CIRISPersist#909) — the lifecycle view. `Live` is the
    // documented default and hides rows retracted by a still-hiding
    // composer from the same attester; this read took the filter and
    // dropped the axis, so every drive listing showed withdrawn and
    // replaced files. The same fold `list_scores` applies.
    if let Some((sql, types)) = crate::federation::attestation_query::lifecycle_predicate(
        filter.lifecycle,
        crate::federation::attestation_query::Dialect::Sqlite,
        "federation_attestations",
        binds.len() + 1,
    ) {
        binds.extend(types.into_iter().map(SqlValue::Text));
        parts.push(sql);
    }
    if let Some(c) = cursor {
        if c.version != "v1" {
            return Err(crate::read::Error::InvalidCursor(format!(
                "AttestationCursor version {} unsupported; v1 only",
                c.version
            )));
        }
        binds.push(SqlValue::Text(c.last_asserted_at.to_rfc3339()));
        let p_at = binds.len();
        binds.push(SqlValue::Text(c.last_attestation_id.clone()));
        let p_id = binds.len();
        parts.push(format!(
            "(asserted_at, attestation_id) < (?{p_at}, ?{p_id})"
        ));
    }
    let where_sql = if parts.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", parts.join(" AND "))
    };
    binds.push(SqlValue::Integer(limit));
    let p_limit = binds.len();
    let sql = if two_phase {
        // v62.0.0 (FSD §6.4, P10; the #575 class) — phase one: the sort
        // holds keys, never 11 KB rows. It evaluates the whole predicate
        // and returns the page's rowids in page order; the door then reads
        // each row by rowid ([`SQLITE_ATTESTATION_BY_ROWID_SQL`]) in that
        // order, in the same snapshot. `attestation_id` is unique, so the
        // order is total and ties resolve as the one-statement read did.
        format!(
            "SELECT rowid FROM {from} {where_sql} \
             ORDER BY asserted_at DESC, attestation_id DESC LIMIT ?{p_limit}"
        )
    } else {
        format!(
            "SELECT {SQLITE_ATTESTATION_COLUMNS} FROM {from} {where_sql} \
             ORDER BY asserted_at DESC, attestation_id DESC LIMIT ?{p_limit}"
        )
    };
    Ok((sql, binds))
}

/// v62.0.0 (FSD §6.4, P10) — the V216 index that serves `filter`'s page
/// order, as a `FROM` clause: exactly one attester (else exactly one
/// subject and no attester) together with an exact dimension.
fn sqlite_attestation_order_pin(filter: &crate::read::AttestationFilter) -> Option<&'static str> {
    filter.dimension_exact.as_ref()?;
    let attesting = crate::ceg::list::federation::merge_key_predicate(
        filter.attesting_key_id.as_ref(),
        &filter.attesting_key_ids,
    );
    let attested = crate::ceg::list::federation::merge_key_predicate(
        filter.attested_key_id.as_ref(),
        &filter.attested_key_ids,
    );
    match (attesting.len(), attested.len()) {
        (1, _) => Some(
            "federation_attestations \
             INDEXED BY federation_attestations_attester_dimension_asserted",
        ),
        (0, 1) => Some(
            "federation_attestations \
             INDEXED BY federation_attestations_attested_dimension_asserted",
        ),
        _ => None,
    }
}

/// v62.0.0 (FSD §6.4, P10) — whether [`sqlite_list_attestations_sql`]
/// returns phase one of the two-phase read (rowids in page order) rather
/// than the rows: a keyed shape whose page order no index serves.
pub(crate) fn sqlite_list_attestations_two_phase(filter: &crate::read::AttestationFilter) -> bool {
    sqlite_attestation_keyed(filter) && sqlite_attestation_order_pin(filter).is_none()
}

/// A key or a dimension is pinned, so the read seeks that index rather
/// than walking V212's keyset order.
fn sqlite_attestation_keyed(filter: &crate::read::AttestationFilter) -> bool {
    !filter.attesting_key_ids.is_empty()
        || filter.attesting_key_id.is_some()
        || !filter.attested_key_ids.is_empty()
        || filter.attested_key_id.is_some()
        || matches!(
            filter.attester_filter,
            Some(crate::read::AttesterSet::Explicit(_))
        )
        || filter.dimension_exact.is_some()
        || !filter.dimension_prefixes.is_empty()
}

/// v62.0.0 (FSD §6.4, P10) — phase two of the two-phase attestation read:
/// one row by rowid, in [`sqlite_row_to_attestation`]'s column order.
const SQLITE_ATTESTATION_BY_ROWID_SQL: &str = "SELECT attestation_id, attesting_key_id, \
    attested_key_id, attestation_type, weight, asserted_at, expires_at, attestation_envelope, \
    original_content_hash, scrub_signature_classical, scrub_signature_pqc, scrub_key_id, \
    scrub_timestamp, pqc_completed_at, persist_row_hash, subject_key_ids, \
    withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
    FROM federation_attestations WHERE rowid = ?1";

/// v53.1.5 — the #817/#818 dimension-prefix predicate over V106's generated
/// column: a half-open byte range when an upper bound is representable
/// (index-served), `substr` otherwise. Never `LIKE` (case-folding, and
/// unindexed under ESCAPE). Pushes its binds and returns the clause.
fn sqlite_dimension_prefix_clause(prefix: &str, binds: &mut Vec<SqlValue>) -> String {
    match crate::ceg::list::federation::dimension_prefix_bounds(prefix) {
        Some((lo, hi)) => {
            binds.push(SqlValue::Text(lo));
            let a = binds.len();
            binds.push(SqlValue::Text(hi));
            let b = binds.len();
            format!("(dimension >= ?{a} AND dimension < ?{b})")
        }
        None => {
            binds.push(SqlValue::Text(prefix.to_owned()));
            let a = binds.len();
            format!("substr(dimension, 1, {}) = ?{a}", prefix.chars().count())
        }
    }
}

/// v62.0.0 (FSD §6.4, P10) — run the two-phase attestation read: phase
/// one (`sql`, from [`sqlite_list_attestations_sql`]) yields the page's
/// rowids in page order; each row is then read by rowid, in that order.
/// One deferred transaction, so both phases read one snapshot.
fn sqlite_read_attestations_two_phase(
    conn: &Connection,
    sql: &str,
    binds: &[SqlValue],
) -> Result<Vec<crate::federation::Attestation>, crate::read::Error> {
    let tx = conn
        .unchecked_transaction()
        .map_err(sqlite_read_err("list_attestations begin"))?;
    let rowids: Vec<i64> = {
        let mut stmt = tx
            .prepare(sql)
            .map_err(sqlite_read_err("list_attestations prepare"))?;
        let rowids = stmt
            .query_map(params_from_iter(binds.iter()), |r| r.get::<_, i64>(0))
            .map_err(sqlite_read_err("list_attestations query"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sqlite_read_err("list_attestations row"))?;
        rowids
    };
    let mut stmt = tx
        .prepare_cached(SQLITE_ATTESTATION_BY_ROWID_SQL)
        .map_err(sqlite_read_err("list_attestations prepare"))?;
    let mut items = Vec::with_capacity(rowids.len());
    for rowid in rowids {
        items.push(
            stmt.query_row([rowid], sqlite_row_to_attestation)
                .map_err(sqlite_read_err("list_attestations row"))?,
        );
    }
    // A read: the deferred transaction ends at drop (rolled back).
    drop(stmt);
    drop(tx);
    Ok(items)
}

fn sqlite_row_to_attestation(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::Attestation> {
    let envelope_text: String = row.get("attestation_envelope")?;
    crate::observe::note_decoded_bytes(envelope_text.len());
    let envelope: serde_json::Value = serde_json::from_str(&envelope_text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            7,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    })?;
    let original_content_hash: Vec<u8> = row.get("original_content_hash")?;
    let asserted_at: String = row.get("asserted_at")?;
    let expires_at: Option<String> = row.get("expires_at")?;
    let scrub_timestamp: String = row.get("scrub_timestamp")?;
    let pqc_completed_at: Option<String> = row.get("pqc_completed_at")?;
    // v3.7.0 (CIRISPersist#146, CEG 0.6) — subject_key_ids is stored
    // as TEXT containing a JSON array; deserialize at read time.
    let subject_key_ids_text: String = row.get("subject_key_ids")?;
    let subject_key_ids: Vec<String> =
        serde_json::from_str(&subject_key_ids_text).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            )
        })?;
    let withdraws_admission_rule: Option<i64> = row.get("withdraws_admission_rule")?;
    // v24.0.0 (CIRISPersist#556) — the V113 `additional_scrubs` JSON-array TEXT
    // column. Read STRICTLY (`row.get(..)?`, like every other column in this
    // mapper, and unlike the tolerant `KeyRecord` reader): a SELECT that forgets
    // the column must fail LOUDLY here rather than hydrate a row whose scrub set
    // silently shrank. A silently-shrunk set would then be re-hashed by
    // `promote` / `attach_pqc` / `set_cohort_scope` and the stored
    // `persist_row_hash` would no longer describe the stored row — the #541
    // preserve-set≢verified-set class, reintroduced through a read path.
    let additional_scrubs_text: String = row.get("additional_scrubs")?;
    let additional_scrubs: Vec<crate::federation::types::ScrubSig> =
        serde_json::from_str(&additional_scrubs_text).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            )
        })?;
    Ok(crate::federation::Attestation {
        attestation_id: row.get("attestation_id")?,
        attesting_key_id: row.get("attesting_key_id")?,
        attested_key_id: row.get("attested_key_id")?,
        attestation_type: row.get("attestation_type")?,
        weight: row.get("weight")?,
        asserted_at: parse_rfc3339(&asserted_at),
        expires_at: expires_at.as_deref().map(parse_rfc3339),
        attestation_envelope: envelope,
        original_content_hash: hex::encode(&original_content_hash),
        scrub_signature_classical: row.get("scrub_signature_classical")?,
        scrub_signature_pqc: row.get("scrub_signature_pqc")?,
        scrub_key_id: row.get("scrub_key_id")?,
        scrub_timestamp: parse_rfc3339(&scrub_timestamp),
        pqc_completed_at: pqc_completed_at.as_deref().map(parse_rfc3339),
        persist_row_hash: row.get("persist_row_hash")?,
        subject_key_ids,
        withdraws_admission_rule: withdraws_admission_rule.map(|v| v as u8),
        cohort_scope: row.get("cohort_scope")?,
        // v4.4.0 (CIRISPersist#171) — tier defaults to 'federation' for
        // pre-V066 rows (the column DEFAULT); promoted_at NULL for
        // natively-federation + un-promoted local rows.
        tier: row.get("tier")?,
        promoted_at: {
            let p: Option<String> = row.get("promoted_at")?;
            p.as_deref().map(parse_rfc3339)
        },
        additional_scrubs,
    })
}

fn sqlite_row_to_revocation(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::Revocation> {
    let envelope_text: String = row.get("revocation_envelope")?;
    let envelope: serde_json::Value = serde_json::from_str(&envelope_text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            6,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    })?;
    let original_content_hash: Vec<u8> = row.get("original_content_hash")?;
    let revoked_at: String = row.get("revoked_at")?;
    let effective_at: String = row.get("effective_at")?;
    let scrub_timestamp: String = row.get("scrub_timestamp")?;
    let pqc_completed_at: Option<String> = row.get("pqc_completed_at")?;
    let observed_region: String = row.get("observed_region")?;
    // v25.1.0 (CIRISPersist#570 ask 4) — the history bound. NULL is the
    // pre-v25.1 meaning: all-or-nothing.
    let revoked_after: Option<String> = row.get("revoked_after")?;
    Ok(crate::federation::Revocation {
        revocation_id: row.get("revocation_id")?,
        revoked_key_id: row.get("revoked_key_id")?,
        revoked_key_sha256_ed25519_raw: row.get("revoked_key_sha256_ed25519_raw")?,
        revoking_key_id: row.get("revoking_key_id")?,
        reason: row.get("reason")?,
        revoked_at: parse_rfc3339(&revoked_at),
        effective_at: parse_rfc3339(&effective_at),
        revocation_envelope: envelope,
        original_content_hash: hex::encode(&original_content_hash),
        scrub_signature_classical: row.get("scrub_signature_classical")?,
        scrub_signature_pqc: row.get("scrub_signature_pqc")?,
        scrub_key_id: row.get("scrub_key_id")?,
        scrub_timestamp: parse_rfc3339(&scrub_timestamp),
        pqc_completed_at: pqc_completed_at.as_deref().map(parse_rfc3339),
        observed_region,
        revoked_after: revoked_after.as_deref().map(parse_rfc3339),
        persist_row_hash: row.get("persist_row_hash")?,
    })
}

/// v3.12.0 (CIRISPersist#153 Ask 1) — SQLite row →
/// [`crate::federation::IdentityOccurrence`].
/// v13.8.0 (CIRISPersist#411) — decode a `transport_destinations` row into a
/// [`TransportDestination`](crate::federation::TransportDestination). Shared by
/// every `list_transport_destinations*` read (and the signed decoder below) so
/// the column mapping — incl. the ed25519 (#397) + x25519 (#411) transport-tier
/// pubkeys and the #443 `epoch` / `retired_at` — cannot drift. Column order
/// matches every SELECT (0..=9).
///
/// #443: an unparseable `asserted_at` (or `retired_at`) is a HARD decode error
/// — never a fabricated `Utc::now()`, which made a corrupt row look freshest
/// and win the recency guard. `last_seen_at` stays lenient (advisory liveness,
/// never load-bearing).
fn sqlite_row_to_transport_destination(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::TransportDestination> {
    let strict_ts = |idx: usize, s: &str| -> rusqlite::Result<chrono::DateTime<chrono::Utc>> {
        chrono::DateTime::parse_from_rfc3339(s)
            .map(|t| t.with_timezone(&chrono::Utc))
            .map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    idx,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })
    };
    let asserted_at_str: String = row.get(3)?;
    let last_seen_str: Option<String> = row.get(4)?;
    let asserted_at = strict_ts(3, &asserted_at_str)?;
    let last_seen_at = last_seen_str.and_then(|s| {
        chrono::DateTime::parse_from_rfc3339(&s)
            .ok()
            .map(|t| t.with_timezone(&chrono::Utc))
    });
    let provenance_token: Option<String> = row.get(7)?;
    let epoch_raw: i64 = row.get(8)?;
    let epoch = u64::try_from(epoch_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Integer, Box::new(e))
    })?;
    let retired_str: Option<String> = row.get(9)?;
    let retired_at = match retired_str {
        Some(s) => Some(strict_ts(9, &s)?),
        None => None,
    };
    Ok(crate::federation::TransportDestination {
        occurrence_key_id: row.get(0)?,
        transport_kind: row.get(1)?,
        destination: row.get(2)?,
        asserted_at,
        last_seen_at,
        transport_ed25519_pubkey_base64: row.get(5)?,
        transport_x25519_pubkey_base64: row.get(6)?,
        // v61 (CIRISPersist#934) — the decode's refusal is the shared plan's.
        binding_provenance: crate::federation::transport_admit::stored_binding_provenance(
            provenance_token.as_deref(),
        )
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
        })?,
        epoch,
        retired_at,
    })
}

/// v17.0.0 (#443 replication read) — SQLite row →
/// [`crate::federation::SignedTransportDestination`]. Reconstructs the
/// signature container byte-exact from the stored `{attesting_key_id,
/// signed_envelope, signature}` columns (V105) so a transport replicator
/// re-wraps the already-signed route verbatim. Columns 0..=9 are the shared
/// typed decode; 10..=12 the container. Callers gate on non-NULL sig columns
/// (the mirror of the V103 revocation read).
fn sqlite_row_to_signed_transport_destination(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::SignedTransportDestination> {
    let transport_destination = sqlite_row_to_transport_destination(row)?;
    let attesting_key_id: String = row.get(10)?;
    let signed_envelope_json: String = row.get(11)?;
    let signature_json: String = row.get(12)?;
    let json_err = |idx: usize| {
        move |e: serde_json::Error| {
            rusqlite::Error::FromSqlConversionFailure(
                idx,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            )
        }
    };
    let signed_envelope: serde_json::Value =
        serde_json::from_str(&signed_envelope_json).map_err(json_err(11))?;
    let signature: crate::federation::types::RetiredPairSignature =
        serde_json::from_str(&signature_json).map_err(json_err(12))?;
    Ok(crate::federation::SignedTransportDestination {
        transport_destination,
        attesting_key_id,
        signed_envelope,
        signature,
    })
}

/// v62.0.0 (v62 P5b) — a `freshness_floor` row as the floor's fold reads it:
/// the `freshness_floor` SELECT's columns (0..=3).
fn sqlite_row_to_freshness_floor(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::types::FreshnessFloor> {
    let fresh_as_of_str: String = row.get(2)?;
    let fresh_as_of = chrono::DateTime::parse_from_rfc3339(&fresh_as_of_str)
        .map(|t| t.with_timezone(&chrono::Utc))
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
        })?;
    Ok(crate::federation::types::FreshnessFloor {
        target_key_id: row.get(0)?,
        target_kind: row.get(1)?,
        fresh_as_of,
        cohort_scope: row.get(3)?,
    })
}

fn sqlite_row_to_identity_occurrence(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::IdentityOccurrence> {
    let asserted_at: String = row.get("asserted_at")?;
    let valid_until: Option<String> = row.get("valid_until")?;
    let enc_x25519: Option<String> = row.get("pubkey_x25519_base64")?;
    let enc_ml_kem: Option<String> = row.get("pubkey_ml_kem_768_base64")?;
    // #418 — transport_binding is a nullable JSON column (grandfathered rows
    // are NULL); a malformed blob is a read-time backend error, not silently
    // dropped.
    let transport_binding_json: Option<String> = row.get("transport_binding")?;
    let transport_binding = match transport_binding_json {
        Some(s) => Some(serde_json::from_str(&s).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                12,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            )
        })?),
        None => None,
    };
    Ok(crate::federation::IdentityOccurrence {
        identity_key_id: row.get("identity_key_id")?,
        occurrence_key_id: row.get("occurrence_key_id")?,
        device_class: row.get("device_class")?,
        hardware_attestation: row.get("hardware_attestation")?,
        asserted_at: parse_rfc3339(&asserted_at),
        valid_until: valid_until.as_deref().map(parse_rfc3339),
        encryption_pubkeys: encryption_pubkeys_from_cols(enc_x25519, enc_ml_kem),
        transport_binding,
        persist_row_hash: row.get("persist_row_hash")?,
    })
}

/// v14.1.0 (#418 replication read) — SQLite row →
/// [`crate::federation::SignedIdentityOccurrence`]. Reconstructs the signature
/// container byte-exact from the stored `{attesting_key_id, signed_envelope,
/// signature}` columns so a transport replicator can re-wrap the already-signed
/// occurrence verbatim. Callers must gate on non-NULL sig columns; a NULL here
/// is a read-time backend error (the projection mapper handles unsigned rows).
fn sqlite_row_to_signed_identity_occurrence(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::SignedIdentityOccurrence> {
    let identity_occurrence = sqlite_row_to_identity_occurrence(row)?;
    let attesting_key_id: String = row.get("attesting_key_id")?;
    let signed_envelope_json: String = row.get("signed_envelope")?;
    // v62.0.0 (wave O1) — an edition-2 bind has no earlier signature: its
    // authority is the statement its envelope carries (`ceg_statement`).
    let signature_json: Option<String> = row.get("signature")?;
    let json_err = |e: serde_json::Error| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    };
    let signed_envelope: serde_json::Value =
        serde_json::from_str(&signed_envelope_json).map_err(json_err)?;
    let signature: crate::federation::types::RetiredPairSignature = match signature_json {
        Some(j) => serde_json::from_str(&j).map_err(json_err)?,
        None => crate::federation::edition2::occurrence::edition2_signature_placeholder(),
    };
    Ok(crate::federation::SignedIdentityOccurrence {
        identity_occurrence,
        attesting_key_id,
        signed_envelope,
        signature,
    })
}

/// v4.13.0 (#192) — reassemble the optional [`EncryptionPubkeys`] from its
/// two nullable columns: present only when **both** halves are stored.
fn encryption_pubkeys_from_cols(
    x25519: Option<String>,
    ml_kem: Option<String>,
) -> Option<crate::federation::EncryptionPubkeys> {
    match (x25519, ml_kem) {
        (Some(x25519_base64), Some(ml_kem_768_base64)) => {
            Some(crate::federation::EncryptionPubkeys {
                x25519_base64,
                ml_kem_768_base64,
            })
        }
        _ => None,
    }
}

/// v3.12.0 (CIRISPersist#153 Ask 2) — SQLite row →
/// [`crate::federation::Family`]. `members` decoded from JSON TEXT
/// via serde (sqlite's `json_extract` is for individual paths, not
/// whole-array reconstruction).
fn sqlite_row_to_family(row: &rusqlite::Row<'_>) -> rusqlite::Result<crate::federation::Family> {
    let members_text: String = row.get("members")?;
    let members: Vec<crate::federation::FamilyMember> = serde_json::from_str(&members_text)
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            )
        })?;
    let founded_at: String = row.get("founded_at")?;
    let entrenched: i64 = row.get("consensus_protocol_entrenched")?;
    // v52.0.0 (#956) — strict: a dissolution instant that does not parse is a
    // refusal, never "now" (parse_rfc3339's fallback) and never "live".
    let dissolved_at = row
        .get::<_, Option<String>>("dissolved_at")?
        .map(|t| {
            chrono::DateTime::parse_from_rfc3339(&t)
                .map(|t| t.with_timezone(&chrono::Utc))
                .map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
                    )
                })
        })
        .transpose()?;
    Ok(crate::federation::Family {
        prev_head_digest: row.get("prev_head_digest")?,
        charter_digest: row.get("charter_digest")?,
        family_key_id: row.get("family_key_id")?,
        family_name: row.get("family_name")?,
        members,
        founded_at: parse_rfc3339(&founded_at),
        consensus_protocol: row.get("consensus_protocol")?,
        consensus_protocol_entrenched: entrenched != 0,
        dissolved_at,
        persist_row_hash: row.get("persist_row_hash")?,
    })
}

/// #302 — map a serde decode failure on a stored JSON column to a rusqlite
/// conversion error (the accord `*_json` columns round-trip to verify-core
/// objects).
fn accord_json_err(e: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
    )
}

/// #302 — sqlite row → `ActiveHalt`.
fn sqlite_row_to_active_halt(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::types::ActiveHalt> {
    let set_at: String = row.get("set_at")?;
    Ok(crate::federation::types::ActiveHalt {
        family_key_id: row.get("family_key_id")?,
        active_halt_id: row.get("active_halt_id")?,
        set_at: parse_rfc3339(&set_at),
        latch_json: row.get("latch_json")?,
    })
}

fn sqlite_row_to_community(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::Community> {
    let members_text: String = row.get("members")?;
    let members: Vec<crate::federation::CommunityMember> = serde_json::from_str(&members_text)
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            )
        })?;
    let policy_blob_text: Option<String> = row.get("policy_blob")?;
    let policy_blob: Option<serde_json::Value> = match policy_blob_text {
        Some(t) => Some(serde_json::from_str(&t).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                5,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            )
        })?),
        None => None,
    };
    let founded_at: String = row.get("founded_at")?;
    Ok(crate::federation::Community {
        prev_head_digest: row.get("prev_head_digest")?,
        charter_digest: row.get("charter_digest")?,
        community_key_id: row.get("community_key_id")?,
        community_name: row.get("community_name")?,
        members,
        founded_at: parse_rfc3339(&founded_at),
        consensus_protocol: row.get("consensus_protocol")?,
        policy_blob,
        persist_row_hash: row.get("persist_row_hash")?,
    })
}

// ─── v62.0.0 (wave GC3; CC 2.7.3) — a foreign-key miss is a LINK NOT HELD.
//
// CC 2.7.3: "A row waits for what it names." A store transaction whose
// insert names a parent this node does not hold (a key in `federation_keys`,
// a family, a community) is not a refusal of the row: inside a fold attempt
// (`edition2::fold::attempt`, the edition-2 door's tail) it HOLDS the row with
// reason `link_unheld` (core), reading each parent, so the parent's arrival
// re-folds it. Outside an attempt (the earlier-form doors, the local writers)
// the error is returned unchanged: the same `InvalidArgument` as before.

/// Mark the running fold attempt held for a foreign-key miss on `links`
/// (each parent id the insert names), and return `err` unchanged.
fn fk_link_not_held(err: crate::federation::Error, links: &[String]) -> crate::federation::Error {
    use crate::federation::edition2::fold;
    for l in links.iter().filter(|l| !l.is_empty()) {
        fold::reads(fold::Dep::key(l));
    }
    fold::hold(fold::reason::LINK_UNHELD, err)
}

/// The `federation_keys` parents an attestation insert names: its attester,
/// its attested key, its scrub key, its co-scrubbers and its subjects.
fn attestation_fk_links(row: &crate::federation::Attestation) -> Vec<String> {
    let mut links = vec![
        row.attesting_key_id.clone(),
        row.attested_key_id.clone(),
        row.scrub_key_id.clone(),
    ];
    links.extend(row.additional_scrubs.iter().map(|s| s.scrub_key_id.clone()));
    links.extend(row.subject_key_ids.iter().cloned());
    links.sort();
    links.dedup();
    links
}

// ─── v4.8.0 (CIRISPersist#161) — membership-revocation row decoders +
//     a shared FK-aware error mapper for the three revocation inserts.

/// Map a SQLite revocation-insert error: a FK violation (subject/removed
/// key absent from federation_keys) → the WAIT
/// [`Error::LinkNotHeld`](crate::federation::Error::LinkNotHeld) under `op`
/// as its plane (v62.0.0, CC 2.7; `InvalidArgument` before, which postgres
/// matched only by SQLSTATE), else `Backend`.
///
/// v62.0.0 (wave GC3; CC 2.7.3) — the FK arm is a LINK NOT HELD: inside a
/// fold attempt it holds the row ([`fold::reason::LINK_UNHELD`]), reading
/// `links` (the parents the insert names), so the parent's arrival re-folds
/// it. Outside an attempt it is the refusal it always was.
///
/// [`fold::reason::LINK_UNHELD`]: crate::federation::edition2::fold::reason::LINK_UNHELD
pub(crate) fn map_revocation_sqlite_err(
    op: &'static str,
    links: Vec<String>,
) -> impl FnOnce(rusqlite::Error) -> crate::federation::Error {
    move |e| {
        let msg = e.to_string();
        if msg.contains("FOREIGN KEY") {
            fk_link_not_held(
                crate::federation::Error::link_not_held(op, format!("insert {op}: {msg}")),
                &links,
            )
        } else {
            crate::federation::Error::Backend(format!("insert {op}: {msg}"))
        }
    }
}

/// v49.0.0 (CIRISPersist#908) — a membership row's V153 `cosignatures`
/// column (a JSON array, `'[]'` for a single-signed row), decoded to the wire
/// type. Malformed text is a conversion failure, never an empty list.
fn sqlite_roster_cosignatures(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Vec<crate::federation::RosterCosignature>> {
    let text: String = row.get("cosignatures")?;
    serde_json::from_str(&text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    })
}

/// Decode a JSON-TEXT `witness_set` array column (col index `idx` for
/// the error report).
fn decode_witness_set(text: &str, idx: usize) -> rusqlite::Result<Vec<String>> {
    serde_json::from_str(text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            idx,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    })
}

fn sqlite_row_to_identity_occurrence_revocation(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::IdentityOccurrenceRevocation> {
    let revoked_at: String = row.get("revoked_at")?;
    let effective_at: String = row.get("effective_at")?;
    let witness_text: String = row.get("witness_set")?;
    Ok(crate::federation::IdentityOccurrenceRevocation {
        identity_key_id: row.get("identity_key_id")?,
        occurrence_key_id: row.get("occurrence_key_id")?,
        revoked_at: parse_rfc3339(&revoked_at),
        effective_at: parse_rfc3339(&effective_at),
        reason: row.get("reason")?,
        witness_set: decode_witness_set(&witness_text, 5)?,
        persist_row_hash: row.get("persist_row_hash")?,
    })
}

fn sqlite_row_to_family_membership_revocation(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::FamilyMembershipRevocation> {
    let removed_at: String = row.get("removed_at")?;
    let effective_at: String = row.get("effective_at")?;
    let witness_text: String = row.get("witness_set")?;
    Ok(crate::federation::FamilyMembershipRevocation {
        family_key_id: row.get("family_key_id")?,
        removed_identity_key_id: row.get("removed_identity_key_id")?,
        removed_at: parse_rfc3339(&removed_at),
        effective_at: parse_rfc3339(&effective_at),
        reason: row.get("reason")?,
        witness_set: decode_witness_set(&witness_text, 5)?,
        persist_row_hash: row.get("persist_row_hash")?,
    })
}

fn sqlite_row_to_community_membership_revocation(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::CommunityMembershipRevocation> {
    let removed_at: String = row.get("removed_at")?;
    let effective_at: String = row.get("effective_at")?;
    let witness_text: String = row.get("witness_set")?;
    Ok(crate::federation::CommunityMembershipRevocation {
        community_key_id: row.get("community_key_id")?,
        removed_identity_key_id: row.get("removed_identity_key_id")?,
        removed_at: parse_rfc3339(&removed_at),
        effective_at: parse_rfc3339(&effective_at),
        reason: row.get("reason")?,
        witness_set: decode_witness_set(&witness_text, 5)?,
        persist_row_hash: row.get("persist_row_hash")?,
    })
}

fn sqlite_row_to_location_proof(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::LocationProof> {
    let asserted_at: String = row.get("asserted_at")?;
    let valid_until: Option<String> = row.get("valid_until")?;
    let withdrawn_at: Option<String> = row.get("withdrawn_at")?;
    let cell_resolution: i64 = row.get("cell_resolution")?;
    Ok(crate::federation::LocationProof {
        subject_key_id: row.get("subject_key_id")?,
        cell_id: row.get("cell_id")?,
        cell_resolution: cell_resolution as u8,
        asserted_at: parse_rfc3339(&asserted_at),
        valid_until: valid_until.as_deref().map(parse_rfc3339),
        attestation_evidence: row.get("attestation_evidence")?,
        withdrawn_at: withdrawn_at.as_deref().map(parse_rfc3339),
        persist_row_hash: row.get("persist_row_hash")?,
    })
}

fn sqlite_row_to_hard_case_event(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::HardCaseEvent> {
    let detail_s: String = row.get("detail")?;
    let emitted_at: String = row.get("emitted_at")?;
    Ok(crate::federation::HardCaseEvent {
        event_id: row.get("event_id")?,
        kind: row.get("kind")?,
        target_key_id: row.get("target_key_id")?,
        subject_key_id: row.get("subject_key_id")?,
        detail: serde_json::from_str(&detail_s)
            .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new())),
        emitted_at: parse_rfc3339(&emitted_at),
        // NULL only on a pre-v57 silo row the rehome has not moved yet.
        emitter_key_id: row
            .get::<_, Option<String>>("emitter_key_id")?
            .unwrap_or_default(),
    })
}

/// v62.0.0 (v62 P8-fix14; lead ruling (a)) — store an edition-2 row's
/// restatement key ([`crate::federation::crossing::restatement_key_of_row`])
/// in V300's plain `restatement_key` column, beside the row, in the writer's
/// transaction. Never an envelope member: no content hash sees it. A row
/// that carries no statement keeps `NULL`; an already-stamped row is left
/// as it is.
fn sqlite_stamp_restatement_key(
    tx: &rusqlite::Connection,
    row: &crate::federation::Attestation,
) -> Result<(), rusqlite::Error> {
    if let Some(key) = crate::federation::crossing::restatement_key_of_row(row) {
        tx.execute(
            "UPDATE federation_attestations SET restatement_key = ?1 \
             WHERE attestation_id = ?2 AND restatement_key IS NULL",
            rusqlite::params![key, row.attestation_id],
        )?;
    }
    Ok(())
}

/// v58.0.0 (CIRISPersist#991) — insert a key-plane row (federation tier,
/// minted by `federation::key_plane` from the signed object it carries) in
/// the caller's transaction, with its serve position. `INSERT OR IGNORE`: one
/// signed object, one id, so a re-insert is a no-op.
pub(crate) fn sqlite_insert_plane_row(
    tx: &rusqlite::Connection,
    row: &crate::federation::Attestation,
) -> Result<usize, rusqlite::Error> {
    let to_sql_err = |e: serde_json::Error| rusqlite::Error::ToSqlConversionFailure(Box::new(e));
    let envelope_text = serde_json::to_string(&row.attestation_envelope).map_err(to_sql_err)?;
    let original_content_hash: Vec<u8> = hex::decode(&row.original_content_hash)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    // v61 (CIRISPersist#991) — a group-plane row carries its
    // co-signatures; a key-plane row carries none (`[]`).
    let additional_scrubs = serde_json::to_string(&row.additional_scrubs).map_err(to_sql_err)?;
    let admitted_at = sqlite_next_plane_position(tx, "federation_attestations", POS_ATTESTATION)?;
    let n = tx.execute(
        "INSERT OR IGNORE INTO federation_attestations (\
            attestation_id, attesting_key_id, attested_key_id, attestation_type, \
            weight, asserted_at, expires_at, attestation_envelope, \
            original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
            scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
            subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, \
            additional_scrubs, admitted_at\
         ) VALUES (?1, ?2, ?3, ?4, NULL, ?5, NULL, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, \
                   '[]', NULL, ?14, ?15, NULL, ?17, ?16)",
        rusqlite::params![
            row.attestation_id,
            row.attesting_key_id,
            row.attested_key_id,
            row.attestation_type,
            row.asserted_at.to_rfc3339(),
            envelope_text,
            original_content_hash,
            row.scrub_signature_classical,
            row.scrub_signature_pqc,
            row.scrub_key_id,
            row.scrub_timestamp.to_rfc3339(),
            row.pqc_completed_at.map(|t| t.to_rfc3339()),
            row.persist_row_hash,
            row.cohort_scope,
            row.tier,
            admitted_at.to_rfc3339(),
            additional_scrubs,
        ],
    )?;
    sqlite_stamp_restatement_key(tx, row)?;
    Ok(n)
}

/// v58.0.0 (CIRISPersist#991) — is V198 applied? A schema before it (only a
/// test's `run_migrations_through` builds one) has no key-plane pointer, and
/// the key plane is not on it: the row step is a no-op there.
fn sqlite_key_plane_present(conn: &rusqlite::Connection) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('federation_keys') WHERE name = 'attestation_id'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
}

/// v58.0.0 (CIRISPersist#991) — delete every `key:record:v1` row of `key_id`
/// (its own claims), ahead of a door that deletes or replaces the key: the
/// row names the key as its attester, so it must leave first.
fn sqlite_drop_key_record_rows(
    tx: &rusqlite::Connection,
    key_id: &str,
) -> Result<usize, rusqlite::Error> {
    tx.execute(
        "DELETE FROM federation_attestations \
          WHERE attesting_key_id = ?1 AND attested_key_id = ?1 AND dimension = ?2",
        rusqlite::params![key_id, crate::federation::key_plane::KEY_RECORD_DIMENSION],
    )
}

/// v60.0.0 (CIRISPersist#934 step 3) — a key record's serialized columns,
/// the JSON-on-SQLite convention: the envelope and evidence as TEXT, the
/// roles as a JSON array (empty → NULL, the pre-V020 "no roles declared"),
/// the V096 scrub set (empty → `"[]"`, the column DEFAULT), the content
/// hash as bytes.
struct SqliteKeyColumns {
    envelope: String,
    original_content_hash: Vec<u8>,
    roles: Option<String>,
    attestation_evidence: Option<String>,
    additional_scrubs: String,
}

/// The encoded columns of `r`.
fn sqlite_key_columns(
    r: &crate::federation::KeyRecord,
) -> Result<SqliteKeyColumns, crate::federation::Error> {
    use crate::federation::Error;
    fn json<T: serde::Serialize + ?Sized>(v: &T, what: &str) -> Result<String, Error> {
        serde_json::to_string(v).map_err(|e| Error::Backend(format!("{what} serialize: {e}")))
    }
    Ok(SqliteKeyColumns {
        envelope: json(&r.registration_envelope, "envelope")?,
        original_content_hash: hex::decode(&r.original_content_hash).map_err(|e| {
            Error::InvalidArgument(format!("original_content_hash hex decode: {e}"))
        })?,
        roles: if r.capability_roles.is_empty() {
            None
        } else {
            Some(json(&r.capability_roles, "roles")?)
        },
        attestation_evidence: r
            .attestation_evidence
            .as_ref()
            .map(|v| json(v, "attestation_evidence"))
            .transpose()?,
        additional_scrubs: json(&r.additional_scrubs, "additional_scrubs")?,
    })
}

/// v58.0.0 (CIRISPersist#991, CC 3.3.6) — **the `identity:occurrence:v1` row
/// follows its occurrence**, in the caller's transaction: after a write to
/// `federation_identity_occurrences`, the pair's row is the row its stored
/// SIGNED occurrence plans to (`key_plane::occurrence_row_if_hybrid`; the
/// signature was verified at the door) — inserted, the pair's previous row
/// deleted, the pointer moved; none for an unsigned (trusted-local) or
/// Ed25519-only occurrence, or one whose signer is not held.
fn sqlite_sync_occurrence_row(
    tx: &rusqlite::Connection,
    identity_key_id: &str,
    occurrence_key_id: &str,
) -> Result<(), rusqlite::Error> {
    if !sqlite_key_plane_present(tx)? {
        return Ok(());
    }
    let stored: Option<(
        Option<crate::federation::SignedIdentityOccurrence>,
        Option<String>,
    )> = tx
        .query_row(
            "SELECT * FROM federation_identity_occurrences \
              WHERE identity_key_id = ?1 AND occurrence_key_id = ?2",
            rusqlite::params![identity_key_id, occurrence_key_id],
            |r| {
                let signed = if r.get::<_, Option<String>>("signature")?.is_some() {
                    Some(sqlite_row_to_signed_identity_occurrence(r)?)
                } else {
                    None
                };
                Ok((signed, r.get::<_, Option<String>>("attestation_id")?))
            },
        )
        .optional()?;
    let (signed, current) = stored.unwrap_or((None, None));
    let planned = match signed.as_ref() {
        Some(s) => {
            let signer_held: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM federation_keys WHERE key_id = ?1",
                    [&s.attesting_key_id],
                    |r| r.get(0),
                )
                .optional()?;
            signer_held.and_then(|_| crate::federation::key_plane::occurrence_row_if_hybrid(s))
        }
        None => None,
    };
    if let (Some(cur), Some(p)) = (current.as_deref(), planned.as_ref()) {
        if cur == p.attestation_id {
            return Ok(());
        }
    }
    if let Some(cur) = current.as_deref() {
        tx.execute(
            "DELETE FROM federation_attestations WHERE attestation_id = ?1",
            [cur],
        )?;
    }
    if let Some(row) = planned {
        sqlite_insert_plane_row(tx, &row)?;
        tx.execute(
            "UPDATE federation_identity_occurrences SET attestation_id = ?3 \
              WHERE identity_key_id = ?1 AND occurrence_key_id = ?2",
            rusqlite::params![identity_key_id, occurrence_key_id, row.attestation_id],
        )?;
    }
    Ok(())
}

/// v58.0.0 (CIRISPersist#991) — the live SIGNED occurrences and every
/// `identity:occurrence:v1` row, for the rebuild gate.
fn sqlite_occurrence_projection_rebuild(
    conn: &rusqlite::Connection,
) -> Result<crate::federation::silo_projection::ProjectionRebuild, rusqlite::Error> {
    let live: Vec<(crate::federation::SignedIdentityOccurrence, Option<String>)> = {
        let mut stmt = conn.prepare(
            "SELECT * FROM federation_identity_occurrences WHERE signature IS NOT NULL \
              ORDER BY identity_key_id, occurrence_key_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                sqlite_row_to_signed_identity_occurrence(r)?,
                r.get::<_, Option<String>>("attestation_id")?,
            ))
        })?;
        rows.collect::<Result<_, _>>()?
    };
    let rows = sqlite_plane_rows(
        conn,
        crate::federation::key_plane::IDENTITY_OCCURRENCE_DIMENSION,
    )?;
    Ok(crate::federation::key_plane::occurrence_projection_rebuild(
        live, &rows,
    ))
}

/// v58.0.0 (CIRISPersist#991) — the live `federation_revocations` projection
/// and every `key:revocation:v1` row, for the rebuild gate.
fn sqlite_revocation_projection_rebuild(
    conn: &rusqlite::Connection,
) -> Result<crate::federation::silo_projection::ProjectionRebuild, rusqlite::Error> {
    let live: Vec<(crate::federation::Revocation, Option<String>)> = {
        let mut stmt = conn.prepare(
            // v62.0.0 (slice J0) — an edition-2 revocation's projection has no
            // earlier-form row.
            "SELECT * FROM federation_revocations WHERE NOT EXISTS (SELECT 1 FROM \
             federation_keys k WHERE k.key_id = federation_revocations.revoking_key_id AND \
             k.edition = 2) ORDER BY revocation_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                sqlite_row_to_revocation(r)?,
                r.get::<_, Option<String>>("attestation_id")?,
            ))
        })?;
        rows.collect::<Result<_, _>>()?
    };
    let rows = sqlite_plane_rows(conn, crate::federation::key_plane::KEY_REVOCATION_DIMENSION)?;
    Ok(crate::federation::key_plane::revocation_projection_rebuild(
        live, &rows,
    ))
}

/// v58.0.0 (CIRISPersist#991) — every row on the plane with `dimension`.
fn sqlite_plane_rows(
    conn: &rusqlite::Connection,
    dimension: &str,
) -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
    let mut stmt = conn.prepare(
        "SELECT attestation_id, attesting_key_id, attested_key_id, attestation_type, \
            weight, asserted_at, expires_at, attestation_envelope, \
            original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
            scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
            subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, \
            additional_scrubs \
         FROM federation_attestations WHERE dimension = ?1 ORDER BY attestation_id",
    )?;
    let rows = stmt.query_map([dimension], sqlite_row_to_attestation)?;
    rows.collect()
}

/// v58.0.0 (CIRISPersist#991) — the live `federation_keys` projection and
/// every `key:record:v1` row, for the rebuild gate.
fn sqlite_key_projection_rebuild(
    conn: &rusqlite::Connection,
) -> Result<crate::federation::silo_projection::ProjectionRebuild, rusqlite::Error> {
    let live: Vec<(crate::federation::KeyRecord, Option<String>)> = {
        let mut stmt = conn.prepare(
            // v62.0.0 (slice J0) — an edition-2 projection is a read model of
            // `ceg_statements`, never a `key:record:v1` row's projection.
            "SELECT * FROM federation_keys WHERE edition = 1 ORDER BY key_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                sqlite_row_to_key_record(r)?,
                r.get::<_, Option<String>>("attestation_id")?,
            ))
        })?;
        rows.collect::<Result<_, _>>()?
    };
    let rows = sqlite_plane_rows(conn, crate::federation::key_plane::KEY_RECORD_DIMENSION)?;
    Ok(crate::federation::key_plane::key_projection_rebuild(
        live, &rows,
    ))
}

/// v56.0.0 (CIRISPersist#934 door 2), lifted in v57.0.0 so the hard_case
/// writer stores its row through the same statement — insert one local-tier
/// row inside `tx`: the row (`INSERT OR IGNORE`, so a held id is a no-op), its
/// subject and rendition projections, and a `withdraws` depth. Returns the
/// number of rows the INSERT wrote.
fn sqlite_insert_local_attestation_row(
    tx: &rusqlite::Transaction<'_>,
    row: &crate::federation::Attestation,
    withdraws_depth: Option<usize>,
) -> Result<usize, rusqlite::Error> {
    let to_sql_err = |e: serde_json::Error| rusqlite::Error::ToSqlConversionFailure(Box::new(e));
    let envelope_text = serde_json::to_string(&row.attestation_envelope).map_err(to_sql_err)?;
    let subject_key_ids_json = serde_json::to_string(&row.subject_key_ids).map_err(to_sql_err)?;
    // v24.0.0 (CIRISPersist#556) — see the `put_attestation` twin.
    let additional_scrubs_json =
        serde_json::to_string(&row.additional_scrubs).map_err(to_sql_err)?;
    // BLOB bytes: durable row hex "" → []; transit row = SHA-256 digest.
    let original_content_hash: Vec<u8> = hex::decode(&row.original_content_hash)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    // v18.0.0 (#473) — INSERT OR IGNORE: a caller-supplied DETERMINISTIC
    // attestation_id (the trace-ingest mint) makes a replayed batch
    // re-derive the same id and land 0 rows instead of duplicating.
    // Inert for classic v4 ids.
    // v36.0.0 (#668) — serve position (V130). A local-tier row is not
    // served by `list_attestations_since` (tier filter), but the
    // column is one column with one meaning on the shared table, and
    // the postgres dialect enforces NOT NULL — a writer that differs
    // by tier is the #541 preserve-set class.
    let admitted_at = sqlite_next_plane_position(tx, "federation_attestations", POS_ATTESTATION)?;
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO federation_attestations (\
            attestation_id, attesting_key_id, attested_key_id, attestation_type, \
            weight, asserted_at, expires_at, attestation_envelope, \
            original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
            scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
            subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, \
            additional_scrubs, admitted_at\
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, \
                   ?16, ?17, ?18, 'local', NULL, ?19, ?20)",
        rusqlite::params![
            row.attestation_id,
            row.attesting_key_id,
            row.attested_key_id,
            row.attestation_type,
            row.weight,
            row.asserted_at.to_rfc3339(),
            row.expires_at.map(|t| t.to_rfc3339()),
            envelope_text,
            original_content_hash,
            row.scrub_signature_classical,
            row.scrub_signature_pqc,
            row.scrub_key_id,
            row.scrub_timestamp.to_rfc3339(),
            row.pqc_completed_at.map(|t| t.to_rfc3339()),
            row.persist_row_hash,
            subject_key_ids_json,
            None::<i64>,
            row.cohort_scope,
            // v24.0.0 (CIRISPersist#556) — a local-tier row defers its
            // signature, so this is `[]` in practice; bound anyway so
            // the local and federation writers cover the SAME column
            // set (a preserve set that differs by writer is #541).
            additional_scrubs_json,
            admitted_at.to_rfc3339(),
        ],
    )?;
    sqlite_stamp_restatement_key(tx, row)?;
    // v17.4.0 (V106) — maintain the subject projection at `local` tier.
    // On the upsert-replace path the prior row's projection entries were
    // already dropped by the DELETE above (FK ON DELETE CASCADE), so no
    // stale rows survive.
    sqlite_project_attestation_subjects(
        tx,
        row,
        crate::federation::types::attestation_tier::LOCAL,
    )?;
    // v45.0.0 (CIRISPersist#871, FSD §5) — the V149 `blob_renditions`
    // projection at the local door, in the same transaction.
    sqlite_project_rendition_row(tx, row)?;
    // v50.0.0 (review H2, final check, 3d) — a local-tier `withdraws`
    // becomes a federation row in place at `enter_mesh`; its depth is
    // recorded now, in the same transaction.
    if let Some(depth) = withdraws_depth {
        tx.execute(
            "INSERT OR REPLACE INTO federation_withdraws_admission_depths \
             (attestation_id, depth) VALUES (?1, ?2)",
            rusqlite::params![row.attestation_id, depth as i64],
        )?;
    }
    Ok(inserted)
}

/// A plan refusal raised inside a write closure, carried out as a
/// `rusqlite::Error` and recognisable again by its message.
fn sqlite_plan_err(e: crate::federation::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(e))
}

/// v57.0.0 (CIRISPersist#988 item 2) — an in-transaction emitter's record:
/// plan the row (pure) with the attester resolved before the transaction,
/// and write it inside `tx`.
///
/// Without an attester the two kinds of emitter part
/// ([`crate::federation::attestation_admit::HardCaseEmitter`]): an ACT this
/// node performs (an erasure, a peer removal) is refused here, so the
/// transaction rolls back and the act is undone rather than done unaudited;
/// an OBSERVATION of a row being admitted (a membership removal applied from
/// a peer) is not recorded, and the admission it rides on proceeds.
fn sqlite_record_hard_case_in_tx(
    tx: &rusqlite::Transaction<'_>,
    attester: &Result<crate::federation::attestation_admit::HardCaseAttester, String>,
    emitter: crate::federation::attestation_admit::HardCaseEmitter,
    event: &crate::federation::HardCaseEvent,
    received_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), rusqlite::Error> {
    let attester = match attester {
        Ok(a) => a,
        Err(e) => {
            return match emitter.without_attester(&event.event_id, e) {
                Ok(()) => Ok(()),
                Err(msg) => Err(rusqlite::Error::ToSqlConversionFailure(msg.into())),
            }
        }
    };
    let planned = crate::federation::attestation_admit::plan_hard_case_row(
        event,
        attester,
        crate::federation::attestation_admit::PlanInstants {
            fold_at: received_at,
            received_at,
        },
    )
    .map_err(sqlite_plan_err)?;
    sqlite_store_hard_case(tx, &planned)
}

/// v57.0.0 (CIRISPersist#988 item 2) — **the hard_case writer**, inside
/// `tx`: the planned row (insert-if-absent on its event-derived id) and,
/// when it landed, its projection. A re-recorded event writes nothing.
///
/// v61.1.0 (61.1 review H3, as ruled) — when the v1 id is held by a row
/// ANOTHER key signed, this node's record is written under its emitter-bound
/// id instead ([`HeldOccupant`](crate::federation::hard_case::HeldOccupant)),
/// logged and counted with `hard_case_id_held_by_foreign_row`, and the act
/// commits. The foreign row is left as it is.
fn sqlite_store_hard_case(
    tx: &rusqlite::Transaction<'_>,
    planned: &crate::federation::attestation_admit::PlannedHardCase,
) -> Result<(), rusqlite::Error> {
    use crate::federation::hard_case::{held_occupant, HeldOccupant};
    if sqlite_insert_local_attestation_row(tx, &planned.row, None)? == 0 {
        let held = sqlite_hard_case_signer(tx, &planned.row.attestation_id)?;
        if held_occupant(held.as_deref(), &planned.row.attesting_key_id)
            == HeldOccupant::AlreadyHeld
        {
            return Ok(());
        }
        let Some(bound) = planned.emitter_bound.as_deref() else {
            return Ok(());
        };
        if sqlite_insert_local_attestation_row(tx, &bound.row, None)? == 0 {
            // This node's fallback record is already held: a re-record.
            return Ok(());
        }
        crate::federation::hard_case::record_foreign_occupant_fallback(
            &bound.projection.event_id,
            &planned.row.attestation_id,
            held.as_deref().unwrap_or(""),
            &bound.row.attesting_key_id,
        );
        return sqlite_project_hard_case(
            tx,
            "hard_case_events",
            &bound.row.attestation_id,
            &bound.projection,
        );
    }
    sqlite_project_hard_case(
        tx,
        "hard_case_events",
        &planned.row.attestation_id,
        &planned.projection,
    )
}

/// v61.1.0 (H3) — the signer of the row held at `attestation_id`, if any.
fn sqlite_hard_case_signer(
    tx: &rusqlite::Transaction<'_>,
    attestation_id: &str,
) -> Result<Option<String>, rusqlite::Error> {
    tx.query_row(
        "SELECT attesting_key_id FROM federation_attestations WHERE attestation_id = ?1",
        [attestation_id],
        |r| r.get(0),
    )
    .optional()
}

/// v57.0.0 (CIRISPersist#988 item 2) — one `hard_case_events`-shaped row into
/// `table` (the live table, or the rebuild's scratch copy): the one statement
/// both write.
fn sqlite_project_hard_case(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    attestation_id: &str,
    event: &crate::federation::HardCaseEvent,
) -> Result<(), rusqlite::Error> {
    let detail = serde_json::to_string(&event.detail)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    // v61.1.0 (H3, as ruled) — two rows can now project one `event_id` (a
    // peer's v1 row and this node's emitter-bound record): the table keeps the
    // one `projection_outranks` names, in the live write and the rebuild alike
    // (the rebuild's scratch table carries no key, so this is asked in Rust).
    let held: Option<Option<String>> = tx
        .query_row(
            &format!("SELECT attestation_id FROM {table} WHERE event_id = ?1"),
            [&event.event_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(held) = held {
        if !crate::federation::hard_case::projection_outranks(
            &event.event_id,
            attestation_id,
            held.as_deref(),
        ) {
            return Ok(());
        }
        tx.execute(
            &format!("DELETE FROM {table} WHERE event_id = ?1"),
            [&event.event_id],
        )?;
    }
    tx.execute(
        &format!(
            "INSERT INTO {table} \
                (event_id, kind, target_key_id, subject_key_id, detail, emitted_at, attestation_id, \
                 emitter_key_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
        ),
        rusqlite::params![
            event.event_id,
            event.kind,
            event.target_key_id,
            event.subject_key_id,
            detail,
            event.emitted_at.to_rfc3339(),
            attestation_id,
            event.emitter_key_id,
        ],
    )?;
    Ok(())
}

/// v60.0.0 (CIRISPersist#988 item 1) — the ledger table a projection writes,
/// live (`None`) or a rebuild's scratch table.
fn sqlite_ledger_table(
    ledger: crate::federation::ledger_projection::Ledger,
    scratch: Option<&str>,
) -> String {
    use crate::federation::ledger_projection::Ledger;
    scratch.map(str::to_owned).unwrap_or_else(|| {
        match ledger {
            Ledger::Credits => "cirisnode_credits_ledger",
            Ledger::Expertise => "cirisnode_expertise_ledger",
        }
        .to_owned()
    })
}

/// v60.0.0 (CIRISPersist#988 item 1) — the ledger writer: read the row held
/// on the projection's key, and replace it when the projection supersedes it
/// ([`supersedes`](crate::federation::ledger_projection::supersedes)). The
/// live put step and the rebuild both write through this.
fn sqlite_project_ledger(
    tx: &rusqlite::Transaction<'_>,
    scratch: Option<&str>,
    p: &crate::federation::ledger_projection::LedgerProjection,
) -> Result<(), rusqlite::Error> {
    use crate::federation::ledger_projection::{self as lp, LedgerBody};
    let table = sqlite_ledger_table(p.ledger(), scratch);
    let (c, d, l, subj) = p.key();
    let (key_sql, key_params): (&str, Vec<String>) = match &p.body {
        LedgerBody::Credits(_) => (
            "contributor_id = ?1 AND domain = ?2 AND language = ?3 AND subject = ?4",
            vec![c, d, l, subj],
        ),
        LedgerBody::Expertise(_) => (
            "contributor_id = ?1 AND domain = ?2 AND language = ?3",
            vec![c, d, l],
        ),
    };
    let held: Option<(Option<String>, String)> = tx
        .query_row(
            &format!("SELECT attestation_id, last_updated_at FROM {table} WHERE {key_sql}"),
            rusqlite::params_from_iter(key_params.iter()),
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let held_view = held
        .as_ref()
        .map(|(id, at)| (id.as_deref(), lp::parse_instant(at)));
    if !lp::supersedes(held_view, p) {
        return Ok(());
    }
    tx.execute(
        &format!("DELETE FROM {table} WHERE {key_sql}"),
        rusqlite::params_from_iter(key_params.iter()),
    )?;
    let at = lp::render_instant(p.asserted_at);
    match &p.body {
        LedgerBody::Credits(x) => tx.execute(
            &format!(
                "INSERT INTO {table} (contributor_id, domain, language, subject, balance, \
                    last_update_contribution, last_updated_at, created_at, attestation_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8)"
            ),
            rusqlite::params![
                x.contributor_id,
                x.domain,
                x.language,
                x.subject,
                x.balance,
                x.source_contribution,
                at,
                p.attestation_id,
            ],
        )?,
        LedgerBody::Expertise(x) => tx.execute(
            &format!(
                "INSERT INTO {table} (contributor_id, domain, language, expertise, is_active, \
                    last_updated_at, last_update_contribution, created_at, attestation_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?6, ?8)"
            ),
            rusqlite::params![
                x.contributor_id,
                x.domain,
                x.language,
                x.expertise,
                i64::from(x.is_active),
                at,
                x.source_contribution,
                p.attestation_id,
            ],
        )?,
    };
    Ok(())
}

/// v60.0.0 (CIRISPersist#988 item 1) — a ledger's from-rows rebuild: every
/// row on the family, through [`project_ledger_row`](crate::federation::ledger_projection::project_ledger_row)
/// and the live writer, into a scratch table of the live table's shape; both
/// rendered with `quote()` of every column and sorted.
fn sqlite_ledger_projection_rebuild(
    tx: &rusqlite::Transaction<'_>,
    projection: crate::federation::silo_projection::SiloProjection,
    node_key_id: Option<&str>,
) -> Result<crate::federation::silo_projection::ProjectionRebuild, rusqlite::Error> {
    use crate::federation::ledger_projection::{self as lp, Ledger};
    use crate::federation::silo_projection::SiloProjection;
    let (ledger, family, scratch) = if projection == SiloProjection::CreditsLedger {
        (
            Ledger::Credits,
            lp::CREDITS_PREFIX,
            "_rebuild_credits_ledger",
        )
    } else {
        (
            Ledger::Expertise,
            lp::EXPERTISE_PREFIX,
            "_rebuild_expertise_ledger",
        )
    };
    let live_table = sqlite_ledger_table(ledger, None);
    tx.execute_batch(&format!(
        "CREATE TEMP TABLE {scratch} AS SELECT * FROM {live_table} WHERE 0"
    ))?;
    let rows: Vec<crate::federation::Attestation> = {
        let mut stmt = tx.prepare(&format!(
            "SELECT {SQLITE_ATTESTATION_COLUMNS} FROM federation_attestations \
             WHERE substr(dimension, 1, length(?1)) = ?1 ORDER BY attestation_id"
        ))?;
        let rows = stmt.query_map([family], sqlite_row_to_attestation)?;
        rows.collect::<Result<_, _>>()?
    };
    for row in &rows {
        if let Some(p) = lp::project_ledger_row(row, node_key_id) {
            if p.ledger() == ledger {
                sqlite_project_ledger(tx, Some(scratch), &p)?;
            }
        }
    }
    let mut live = sqlite_render_table(tx, &live_table, &live_table, "contributor_id")?;
    let mut rebuilt = sqlite_render_table(tx, &live_table, scratch, "contributor_id")?;
    live.sort();
    rebuilt.sort();
    Ok(crate::federation::silo_projection::ProjectionRebuild { live, rebuilt })
}

/// v58.0.0 — write an erasure's tombstone header (finalized at once) and its
/// tombstone, inside the erasure's transaction.
fn sqlite_put_erasure_execution(
    tx: &rusqlite::Transaction<'_>,
    e: &crate::federation::steward_purge::PurgeExecution,
    tombstones: &[crate::federation::steward_purge::PurgeTombstone],
) -> Result<(), rusqlite::Error> {
    let position = sqlite_next_plane_position(tx, "purge_executions", "admitted_at")?;
    tx.execute(
        "INSERT INTO purge_executions (notice_id, selection_digest, \
            claimant_key_id, record_count, notice_jcs, cosignatures_json, \
            executed_by, origin, executed_at, admitted_at, finalized_at, legal_basis) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
         ON CONFLICT (notice_id) DO NOTHING",
        rusqlite::params![
            e.notice_id,
            e.selection_digest,
            e.claimant_key_id,
            i64::try_from(e.record_count).unwrap_or(i64::MAX),
            e.notice_jcs,
            e.cosignatures_json,
            e.executed_by,
            e.origin,
            purge_instant_text(e.executed_at),
            purge_instant_text(position),
            e.finalized_at.map(purge_instant_text),
            e.legal_basis,
        ],
    )?;
    let mut stmt = tx.prepare(
        "INSERT INTO purge_tombstones (notice_id, plane, record_ref, ordinal, derived_from) \
         VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (notice_id, plane, record_ref) DO NOTHING",
    )?;
    for t in tombstones {
        stmt.execute(rusqlite::params![
            t.notice_id,
            t.plane.as_str(),
            t.record_ref,
            i64::try_from(t.ordinal).unwrap_or(i64::MAX),
            t.derived_from,
        ])?;
    }
    Ok(())
}

/// v57.0.0 (CIRISPersist#988 item 3; lead ruling 5) — the purge door's
/// tombstone of a detection row, on its projection: the live row for
/// `attestation_id` becomes the V080 tombstone at the instant `notice_id`
/// executed. Only a live projection row moves (the earliest-admitted
/// execution's instant stands), the rebuild's rule
/// ([`sqlite_detection_tombstone_instant`]).
fn sqlite_tombstone_detection_projection(
    tx: &rusqlite::Transaction<'_>,
    attestation_id: &str,
    notice_id: &str,
) -> Result<(), rusqlite::Error> {
    let executed: Option<String> = tx
        .query_row(
            "SELECT executed_at FROM purge_executions WHERE notice_id = ?1",
            [notice_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(executed) = executed else {
        return Ok(());
    };
    tx.execute(
        "UPDATE cirislens_derived_detection_events \
         SET trace_id = NULL, body_sha256 = NULL, canonical_bytes = NULL, erased_at = ?2 \
         WHERE attestation_id = ?1 AND erased_at IS NULL",
        rusqlite::params![attestation_id, parse_rfc3339(&executed).to_rfc3339()],
    )?;
    Ok(())
}

/// The instant the earliest-admitted purge execution naming `attestation_id`
/// executed, if one does (the detection projection's tombstone instant).
fn sqlite_detection_tombstone_instant(
    tx: &rusqlite::Transaction<'_>,
    attestation_id: &str,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, rusqlite::Error> {
    let executed: Option<String> = tx
        .query_row(
            "SELECT e.executed_at FROM purge_tombstones t \
               JOIN purge_executions e ON e.notice_id = t.notice_id \
              WHERE t.plane = 'attestation' AND t.record_ref = ?1 \
              ORDER BY e.admitted_at, e.notice_id LIMIT 1",
            [attestation_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(executed.as_deref().map(parse_rfc3339))
}

/// v57.0.0 (CIRISPersist#988 item 3) — one `detection_events`-shaped row into
/// `table` (the live table, or the rebuild's scratch copy): the one statement
/// both write. The V080 tombstone is the same statement over a tombstoned
/// body.
fn sqlite_project_detection(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    attestation_id: &str,
    p: &crate::derived::detection_row::DetectionProjection,
) -> Result<(), rusqlite::Error> {
    let to_sql_err = |e: serde_json::Error| rusqlite::Error::ToSqlConversionFailure(Box::new(e));
    let cohort_cell = serde_json::to_string(&p.cohort_cell).map_err(to_sql_err)?;
    let conformity_payload = serde_json::to_string(&p.conformity_payload).map_err(to_sql_err)?;
    tx.execute(
        &format!(
            "INSERT INTO {table} (\
                detection_id, trace_id, body_sha256, detector, severity, \
                cohort_cell, conformity_variant, conformity_payload, \
                lens_core_version, ratchet_calibration_version, \
                canonical_bytes, ed25519_sig, ml_dsa_65_sig, signing_key_id, ts, \
                erased_at, attestation_id\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)"
        ),
        rusqlite::params![
            p.detection_id.to_string(),
            p.trace_id,
            p.body_sha256,
            p.detector,
            p.severity.as_db_str(),
            cohort_cell,
            p.conformity_variant.as_db_str(),
            conformity_payload,
            p.lens_core_version,
            p.ratchet_calibration_version as i64,
            p.canonical_bytes,
            p.ed25519_sig,
            p.ml_dsa_65_sig,
            p.signing_key_id,
            p.ts.to_rfc3339(),
            p.erased_at.map(|t| t.to_rfc3339()),
            attestation_id,
        ],
    )?;
    Ok(())
}

/// v57.0.0 (CLM-silo-projection-rebuildable) — every row of `table`, in
/// `order`, rendered as `quote(col1)|quote(col2)|…` over the columns of
/// `shape` (the live table, so a scratch copy is rendered column for column
/// the same way). `quote()` is SQLite's own exact literal of a value, type
/// and bytes, so equal strings are equal rows.
fn sqlite_render_table(
    tx: &rusqlite::Transaction<'_>,
    shape: &str,
    table: &str,
    order: &str,
) -> Result<Vec<String>, rusqlite::Error> {
    let columns: Vec<String> = {
        let mut stmt = tx.prepare(&format!("SELECT name FROM pragma_table_info('{shape}')"))?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    let rendered = columns
        .iter()
        .map(|c| format!("quote(\"{c}\")"))
        .collect::<Vec<_>>()
        .join(" || '|' || ");
    let mut stmt = tx.prepare(&format!(
        "SELECT {rendered} FROM {table} ORDER BY \"{order}\""
    ))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    rows.collect()
}

/// v21.0.0 (CIRISPersist#504 FLOOR) — row → `SignedFamily`: the
/// [`sqlite_row_to_family`] row plus the V110 authority-signature columns.
/// Callers gate the SELECT on non-NULL/non-empty `authority_key_id`, so this
/// always sees a genuinely signed row.
fn sqlite_row_to_signed_family(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::SignedFamily> {
    let authority_key_id: String = row.get("authority_key_id")?;
    let scrub_signature_classical: String = row.get("scrub_signature_classical")?;
    let scrub_signature_pqc: Option<String> = row.get("scrub_signature_pqc")?;
    let supersede_proof = sqlite_supersede_proof(row)?;
    // v52.0.0 (#955, V162) — the founding co-signatures, same codec.
    let cosignatures = sqlite_roster_cosignatures(row)?;
    let family = sqlite_row_to_family(row)?;
    Ok(crate::federation::SignedFamily {
        family,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        supersede_proof,
        cosignatures,
    })
}

/// v21.0.0 (CIRISPersist#504 FLOOR) — row → `SignedCommunity`. Structural
/// mirror of [`sqlite_row_to_signed_family`].
fn sqlite_row_to_signed_community(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::SignedCommunity> {
    let authority_key_id: String = row.get("authority_key_id")?;
    let scrub_signature_classical: String = row.get("scrub_signature_classical")?;
    let scrub_signature_pqc: Option<String> = row.get("scrub_signature_pqc")?;
    let supersede_proof = sqlite_supersede_proof(row)?;
    // v50.0.0 (CIRISPersist#926, V158) — same codec as the roster rows' V153.
    let cosignatures = sqlite_roster_cosignatures(row)?;
    // v50.0.0 (CIRISPersist#926, V158) — the row's chain.
    let lineage_text: String = row.get("lineage")?;
    let lineage = serde_json::from_str(&lineage_text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
        )
    })?;
    let community = sqlite_row_to_community(row)?;
    Ok(crate::federation::SignedCommunity {
        community,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        supersede_proof,
        cosignatures,
        lineage,
    })
}

/// v49.0.0 (CIRISPersist#910.5, V155) — the nullable `supersede_proof` JSON
/// column → the typed proof the signed since-read serves.
fn sqlite_supersede_proof(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Option<crate::federation::GroupSupersedeProof>> {
    let text: Option<String> = row.get("supersede_proof")?;
    text.map(|t| {
        serde_json::from_str(&t).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            )
        })
    })
    .transpose()
}

/// v49.0.0 (CIRISPersist#910.5, V155) — the typed proof → the column's JSON
/// text (`None` stays NULL).
fn sqlite_supersede_proof_json(
    proof: Option<&crate::federation::GroupSupersedeProof>,
) -> Result<Option<String>, crate::federation::Error> {
    proof
        .map(|p| {
            serde_json::to_string(p).map_err(|e| {
                crate::federation::Error::Backend(format!("supersede_proof serialize: {e}"))
            })
        })
        .transpose()
}

/// v21.0.0 (CIRISPersist#504 FLOOR) — row → `SignedLocationProof`. Structural
/// mirror of [`sqlite_row_to_signed_family`].
fn sqlite_row_to_signed_location_proof(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::SignedLocationProof> {
    let authority_key_id: String = row.get("authority_key_id")?;
    let scrub_signature_classical: String = row.get("scrub_signature_classical")?;
    let scrub_signature_pqc: Option<String> = row.get("scrub_signature_pqc")?;
    let location_proof = sqlite_row_to_location_proof(row)?;
    Ok(crate::federation::SignedLocationProof {
        location_proof,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
    })
}

/// v21.0.0 (CIRISPersist#504 FLOOR) — row → `SignedFamilyMembershipRevocation`.
/// Structural mirror of [`sqlite_row_to_signed_family`].
fn sqlite_row_to_signed_family_membership_revocation(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::SignedFamilyMembershipRevocation> {
    let authority_key_id: String = row.get("authority_key_id")?;
    let scrub_signature_classical: String = row.get("scrub_signature_classical")?;
    let scrub_signature_pqc: Option<String> = row.get("scrub_signature_pqc")?;
    let cosignatures = sqlite_roster_cosignatures(row)?;
    let family_membership_revocation = sqlite_row_to_family_membership_revocation(row)?;
    Ok(crate::federation::SignedFamilyMembershipRevocation {
        family_membership_revocation,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        cosignatures,
    })
}

/// v21.0.0 (CIRISPersist#504 FLOOR) — row →
/// `SignedCommunityMembershipRevocation`. Structural mirror of
/// [`sqlite_row_to_signed_family`].
fn sqlite_row_to_signed_community_membership_revocation(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::SignedCommunityMembershipRevocation> {
    let authority_key_id: String = row.get("authority_key_id")?;
    let scrub_signature_classical: String = row.get("scrub_signature_classical")?;
    let scrub_signature_pqc: Option<String> = row.get("scrub_signature_pqc")?;
    let cosignatures = sqlite_roster_cosignatures(row)?;
    let community_membership_revocation = sqlite_row_to_community_membership_revocation(row)?;
    Ok(crate::federation::SignedCommunityMembershipRevocation {
        community_membership_revocation,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        cosignatures,
    })
}

fn sqlite_row_to_community_membership_widening(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::CommunityMembershipWidening> {
    let joined_at: String = row.get("joined_at")?;
    let effective_at: String = row.get("effective_at")?;
    Ok(crate::federation::CommunityMembershipWidening {
        community_key_id: row.get("community_key_id")?,
        member_key_id: row.get("member_key_id")?,
        joined_at: parse_rfc3339(&joined_at),
        effective_at: parse_rfc3339(&effective_at),
        role: row.get("role")?,
        persist_row_hash: row.get("persist_row_hash")?,
    })
}

fn sqlite_row_to_family_membership_widening(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::FamilyMembershipWidening> {
    let joined_at: String = row.get("joined_at")?;
    let effective_at: String = row.get("effective_at")?;
    Ok(crate::federation::FamilyMembershipWidening {
        family_key_id: row.get("family_key_id")?,
        member_key_id: row.get("member_key_id")?,
        joined_at: parse_rfc3339(&joined_at),
        effective_at: parse_rfc3339(&effective_at),
        role: row.get("role")?,
        persist_row_hash: row.get("persist_row_hash")?,
    })
}

fn sqlite_row_to_signed_family_membership_widening(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::SignedFamilyMembershipWidening> {
    let authority_key_id: String = row.get("authority_key_id")?;
    let scrub_signature_classical: String = row.get("scrub_signature_classical")?;
    let scrub_signature_pqc: Option<String> = row.get("scrub_signature_pqc")?;
    let cosignatures = sqlite_roster_cosignatures(row)?;
    let family_membership_widening = sqlite_row_to_family_membership_widening(row)?;
    Ok(crate::federation::SignedFamilyMembershipWidening {
        family_membership_widening,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        cosignatures,
    })
}

fn sqlite_row_to_signed_community_membership_widening(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::federation::SignedCommunityMembershipWidening> {
    let authority_key_id: String = row.get("authority_key_id")?;
    let scrub_signature_classical: String = row.get("scrub_signature_classical")?;
    let scrub_signature_pqc: Option<String> = row.get("scrub_signature_pqc")?;
    let cosignatures = sqlite_roster_cosignatures(row)?;
    let community_membership_widening = sqlite_row_to_community_membership_widening(row)?;
    Ok(crate::federation::SignedCommunityMembershipWidening {
        community_membership_widening,
        authority_key_id,
        scrub_signature_classical,
        scrub_signature_pqc,
        cosignatures,
    })
}

// ─── ReadEngine impl (v1.x sovereign-mode parity, CIRISPersist#23) ──
//
// SQLite backend — full parity with the Postgres `ReadEngine` impl so
// sovereign-mode deployments (Raspberry Pi, iOS) get the observability
// read API. Post-#222 there is NO TimescaleDB anywhere — the §E scoring
// rollup is a PLAIN table (`trace_events_factor_rollup_1h`) on BOTH
// backends, refreshed by the same idempotent upsert and summed on read
// for the sub-second fleet sweep. SQLite gets the identical fast-path
// capability as Postgres; the only dialect difference is the hour-bucket
// SQL (`strftime` vs `date_trunc`). Other §E/§F primitives run as
// raw-window queries over `trace_events` — the same logical computation,
// expressed in single-statement SQL plus Rust-side statistics where
// SQLite lacks an aggregate (it has no `STDDEV` / `VAR_SAMP`, so
// divergence / temporal-drift variance is computed in Rust from per-group
// means).
//
// Dialect translations vs. the Postgres impl:
//   * `cirislens.<table>`     → flat `<table>` (SQLite has no schemas).
//   * `payload->>'k'`         → `json_extract(payload, '$.k')`.
//   * `payload ? 'k'`         → `json_extract(payload,'$.k') IS NOT NULL`.
//   * `col = ANY($1::text[])` → `IN (?,?,…)` with one bind per element.
//   * `BOOL_OR` / `BOOL_AND`  → `MAX` / `MIN` over 0/1 integers.
//   * `STDDEV_SAMP`/`VAR_SAMP`→ computed in Rust.
//   * `::bigint` / `::float8` casts → dropped (dynamic typing).
//   * Timestamps               → RFC3339 TEXT (`to_rfc3339`); lexical
//     comparison is order-correct because every writer normalizes to
//     a fixed `+00:00` offset. Decoded via `parse_rfc3339`.
//
// Cursor wire format is byte-identical to the Postgres impl — same
// `*Cursor::from_trailing` calls, same `"v1"` version gate.

/// JSONB-extraction SELECT clause shared by SQLite's `get_trace_summary`
/// and `list_trace_summaries`. SQLite has no `BOOL_AND` / `BOOL_OR`, so
/// boolean folds use `MIN`/`MAX` over the 0/1 the json predicate yields
/// (`json_extract` on a JSON boolean returns integer 0/1). Postgres'
/// `TRACE_SUMMARY_SELECT` is the reference; the column aliases match
/// 1:1 so `sqlite_row_to_trace_summary` reads by name.
// v19.2.0 (#494) — the payload-extraction section is DERIVED from the
// single-source contract (`trace_summary_contract`), not hand-written:
// the sqlite and postgres projections and the emitter share ONE manifest,
// so a path/gate/tier change is a contract change (hash-pinned), never a
// silent NULL. Physical columns (ids, costs, timestamps) stay literal —
// they are schema, not emitter contract.
static SQLITE_TRACE_SUMMARY_SELECT: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "MIN(trace_id) AS trace_id, \
             MIN(thought_id) AS thought_id, \
             MIN(task_id) AS task_id, \
             MIN(agent_id_hash) AS agent_id_hash, \
             MIN(agent_name) AS agent_name, \
             MIN(agent_role) AS agent_role, \
             MIN(deployment_domain) AS deployment_domain, \
             MIN(deployment_type) AS deployment_type, \
             MIN(ts) AS started_at, \
             MAX(ts) AS completed_at, \
             MAX(admitted_at) AS admitted_at, \
             MIN(trace_level) AS trace_level, \
             MIN(schema_version) AS schema_version, \
             MIN(signature_verified) AS signature_verified, \
             MIN(cognitive_state) AS cognitive_state, \
             MIN(signing_key_id) AS agent_key_id, \
             {payload}, \
             MAX(cost_llm_calls) AS llm_calls, \
             MAX(cost_tokens) AS tokens_total, \
             MAX(cost_usd) AS cost_usd",
        payload = crate::trace_summary_contract::sqlite_payload_select_fragment(
            &crate::trace_summary_contract::summary_fields(),
        )
    )
});

/// Decode an integer-or-NULL column carrying a JSON boolean into
/// `Option<bool>`. `json_extract` on a JSON `true`/`false` yields the
/// SQLite integers 1/0; absent paths yield NULL.
fn sqlite_opt_bool(row: &rusqlite::Row<'_>, col: &str) -> rusqlite::Result<Option<bool>> {
    Ok(row.get::<_, Option<i64>>(col)?.map(|v| v != 0))
}

/// Convert a row produced by [`SQLITE_TRACE_SUMMARY_SELECT`] into a
/// [`crate::read::TraceSummary`]. Mirrors `pg_row_to_trace_summary`.
fn sqlite_row_to_trace_summary(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<crate::read::TraceSummary> {
    use crate::schema::TraceLevel;
    let trace_level_str: String = row.get("trace_level")?;
    let trace_level = match trace_level_str.as_str() {
        "generic" => TraceLevel::Generic,
        "detailed" => TraceLevel::Detailed,
        "full_traces" => TraceLevel::FullTraces,
        other => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::other(format!(
                    "unknown trace_level: {other}"
                ))),
            ));
        }
    };
    let started_at: String = row.get("started_at")?;
    let completed_at: String = row.get("completed_at")?;
    let signature_verified_i: Option<i64> = row.get("signature_verified")?;
    let thought_depth: Option<i64> = row.get("thought_depth")?;
    Ok(crate::read::TraceSummary {
        trace_id: row.get("trace_id")?,
        agent_key_id: row.get("agent_key_id")?,
        thought_id: row.get("thought_id")?,
        task_id: row.get("task_id")?,
        agent_id_hash: row.get("agent_id_hash")?,
        agent_name: row.get("agent_name")?,
        agent_role: row.get("agent_role")?,
        deployment_domain: row.get("deployment_domain")?,
        deployment_type: row.get("deployment_type")?,
        started_at: parse_rfc3339(&started_at),
        completed_at: parse_rfc3339(&completed_at),
        // v47.1.0 (#844) — ABSENT is `None` (a pre-#606 row has no admission
        // instant); MALFORMED is a decode error. Neither becomes "now" — the
        // failure `parse_rfc3339` has under `started_at` / `completed_at`.
        admitted_at: row
            .get::<_, Option<String>>("admitted_at")?
            .map(|s| {
                chrono::DateTime::parse_from_rfc3339(&s)
                    .map(|d| d.with_timezone(&chrono::Utc))
                    .map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })
            })
            .transpose()?,
        trace_level,
        schema_version: row.get("schema_version")?,
        signature_verified: signature_verified_i.unwrap_or(0) != 0,
        cognitive_state: row.get("cognitive_state")?,
        thought_type: row.get("thought_type")?,
        thought_depth: thought_depth.and_then(|d| i32::try_from(d).ok()),
        csdma_plausibility_score: row.get("csdma_plausibility_score")?,
        dsdma_domain_alignment: row.get("dsdma_domain_alignment")?,
        dsdma_domain: row.get("dsdma_domain")?,
        idma_k_eff: row.get("idma_k_eff")?,
        idma_correlation_risk: row.get("idma_correlation_risk")?,
        idma_fragility_flag: sqlite_opt_bool(row, "idma_fragility_flag")?,
        idma_phase: row.get("idma_phase")?,
        conscience_passed: sqlite_opt_bool(row, "conscience_passed")?,
        action_was_overridden: sqlite_opt_bool(row, "action_was_overridden")?,
        entropy_passed: sqlite_opt_bool(row, "entropy_passed")?,
        coherence_passed: sqlite_opt_bool(row, "coherence_passed")?,
        optimization_veto_passed: sqlite_opt_bool(row, "optimization_veto_passed")?,
        epistemic_humility_passed: sqlite_opt_bool(row, "epistemic_humility_passed")?,
        pdma_plausibility_score: row.get("pdma_plausibility_score")?,
        pdma_domain_alignment: row.get("pdma_domain_alignment")?,
        pdma_ethical_alignment_score: row.get("pdma_ethical_alignment_score")?,
        pdma_weight_alignment_score: row.get("pdma_weight_alignment_score")?,
        idma_rule_decline: sqlite_opt_bool(row, "idma_rule_decline")?,
        idma_rule_none: sqlite_opt_bool(row, "idma_rule_none")?,
        idma_change_stated: sqlite_opt_bool(row, "idma_change_stated")?,
        iris_v_failed: sqlite_opt_bool(row, "iris_v_failed")?,
        iris_g_failed: sqlite_opt_bool(row, "iris_g_failed")?,
        iris_f_failed: sqlite_opt_bool(row, "iris_f_failed")?,
        m1_confidence: row.get("m1_confidence")?,
        agent_identity_ref: None,
        benefit_exchanged: sqlite_opt_bool(row, "benefit_exchanged")?,
        requester_kind: row.get("requester_kind")?,
        run_kind: row.get("run_kind")?,
        agent_version: row.get("agent_version")?,
        verify_version: row.get("verify_version")?,
        policy_version: row
            .get::<_, Option<i64>>("policy_version")?
            .map(i32::try_from)
            .transpose()
            .map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Integer,
                    Box::new(e),
                )
            })?,
        signed_guidance_in_force: sqlite_opt_bool(row, "signed_guidance_in_force")?,
        amendment_in_force: sqlite_opt_bool(row, "amendment_in_force")?,
        id_scoped: sqlite_opt_bool(row, "id_scoped")?,
        advisory_rule: sqlite_opt_bool(row, "advisory_rule")?,
        accord_manifest_sha256: row.get("accord_manifest_sha256")?,
        template_manifest_sha256: row.get("template_manifest_sha256")?,
        reasoning_manifest_sha256: row.get("reasoning_manifest_sha256")?,
        profile_in_force_sha256: row.get("profile_in_force_sha256")?,
        profile_in_force_status: row.get("profile_in_force_status")?,
        selected_action: row.get("selected_action")?,
        action_success: sqlite_opt_bool(row, "action_success")?,
        llm_calls: row.get("llm_calls")?,
        tokens_total: row.get("tokens_total")?,
        cost_usd: row.get("cost_usd")?,
    })
}

/// Per-trace rollup SELECT for `get_repository_statistics` (#159).
///
/// SQLite mirror of `REPO_PER_TRACE_SELECT`. `BOOL_AND`/`BOOL_OR` →
/// `MIN`/`MAX` over the 0/1 a `json_extract` on a JSON boolean yields;
/// decoded by [`sqlite_row_to_per_trace`]. Same `payload`-path
/// extraction as `SQLITE_TRACE_SUMMARY_SELECT`.
const SQLITE_REPO_PER_TRACE_SELECT: &str = "\
    MAX(deployment_domain) AS deployment_domain, \
    MAX(agent_id_hash) AS agent_id_hash, \
    AVG(CASE WHEN event_type = 'DMA_RESULTS' \
        THEN json_extract(payload, '$.csdma_plausibility_score') END) AS plausibility, \
    AVG(CASE WHEN event_type = 'DMA_RESULTS' \
        THEN json_extract(payload, '$.dsdma_domain_alignment') END) AS alignment, \
    MIN(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
        THEN json_extract(payload, '$.conscience_passed') END) AS conscience_passed, \
    MAX(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
        THEN json_extract(payload, '$.action_was_overridden') END) AS action_was_overridden, \
    MIN(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
        THEN json_extract(payload, '$.entropy_passed') END) AS entropy_passed, \
    MIN(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
        THEN json_extract(payload, '$.coherence_passed') END) AS coherence_passed, \
    MIN(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
        THEN json_extract(payload, '$.optimization_veto_passed') END) AS optimization_veto_passed, \
    MIN(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
        THEN json_extract(payload, '$.epistemic_humility_passed') END) AS epistemic_humility_passed, \
    MAX(CASE WHEN event_type = 'ACTION_RESULT' \
        THEN json_extract(payload, '$.action_executed') END) AS selected_action, \
    MIN(CASE WHEN event_type = 'ACTION_RESULT' \
        THEN json_extract(payload, '$.success') END) AS action_success, \
    MAX(CASE WHEN event_type = 'IDMA_RESULT' \
        THEN json_extract(payload, '$.idma_fragility_flag') END) AS fragility_flag, \
    MAX(CASE WHEN event_type = 'IDMA_RESULT' \
        THEN json_extract(payload, '$.idma_phase') END) AS fragility_phase";

/// Decode a [`SQLITE_REPO_PER_TRACE_SELECT`] row into a `PerTraceRow`.
/// Infallible — every field is read as a tolerant `Option`; a malformed
/// score folds in as NULL (excluded from the §6.3 `sample_count`) rather
/// than failing the whole rollup.
fn sqlite_row_to_per_trace(
    row: &rusqlite::Row<'_>,
) -> crate::ceg::aggregates::repository::PerTraceRow {
    let optb = |col: &str| {
        row.get::<_, Option<i64>>(col)
            .ok()
            .flatten()
            .map(|v| v != 0)
    };
    let optf = |col: &str| row.get::<_, Option<f64>>(col).ok().flatten();
    let opts = |col: &str| row.get::<_, Option<String>>(col).ok().flatten();
    crate::ceg::aggregates::repository::PerTraceRow {
        deployment_domain: opts("deployment_domain"),
        agent_id_hash: opts("agent_id_hash"),
        plausibility: optf("plausibility"),
        alignment: optf("alignment"),
        conscience_passed: optb("conscience_passed"),
        action_was_overridden: optb("action_was_overridden"),
        entropy_passed: optb("entropy_passed"),
        coherence_passed: optb("coherence_passed"),
        optimization_veto_passed: optb("optimization_veto_passed"),
        epistemic_humility_passed: optb("epistemic_humility_passed"),
        selected_action: opts("selected_action"),
        action_success: optb("action_success"),
        fragility_flag: optb("fragility_flag"),
        fragility_phase: opts("fragility_phase"),
    }
}

/// HAVING fragment restricting the rolled-up per-trace set to the given
/// task classes (SQLite mirror of `pg_task_class_having`). Uses
/// `MAX(task_id)` LIKE with `ESCAPE '\\'` to match the canonical
/// `TaskClass::from_task_id` prefix logic.
fn sqlite_task_class_having(classes: &[crate::ceg::TaskClass]) -> String {
    use crate::ceg::TaskClass;
    let mut ors: Vec<String> = Vec::new();
    for c in classes {
        let pred = match c {
            TaskClass::QaEval => {
                "MAX(task_id) LIKE 'qa\\_%' ESCAPE '\\' OR MAX(task_id) LIKE 'qa-eval%'"
            }
            TaskClass::RealUserDiscord => {
                "MAX(task_id) LIKE 'real\\_user\\_discord\\_%' ESCAPE '\\'"
            }
            TaskClass::RealUserCli => "MAX(task_id) LIKE 'real\\_user\\_cli\\_%' ESCAPE '\\'",
            TaskClass::RealUserApi => "MAX(task_id) LIKE 'real\\_user\\_api\\_%' ESCAPE '\\'",
            TaskClass::WakeupRitual => {
                "instr(MAX(task_id), 'wakeup') > 0 \
                 AND MAX(task_id) NOT LIKE 'real\\_user\\_%' ESCAPE '\\'"
            }
            TaskClass::Discord => {
                "MAX(task_id) LIKE 'discord\\_%' ESCAPE '\\' \
                 AND instr(MAX(task_id), 'wakeup') = 0"
            }
            TaskClass::Other => {
                "MAX(task_id) IS NOT NULL \
                 AND MAX(task_id) NOT LIKE 'qa\\_%' ESCAPE '\\' \
                 AND MAX(task_id) NOT LIKE 'qa-eval%' \
                 AND MAX(task_id) NOT LIKE 'real\\_user\\_discord\\_%' ESCAPE '\\' \
                 AND MAX(task_id) NOT LIKE 'real\\_user\\_cli\\_%' ESCAPE '\\' \
                 AND MAX(task_id) NOT LIKE 'real\\_user\\_api\\_%' ESCAPE '\\' \
                 AND MAX(task_id) NOT LIKE 'discord\\_%' ESCAPE '\\' \
                 AND instr(MAX(task_id), 'wakeup') = 0"
            }
        };
        ors.push(format!("({pred})"));
    }
    format!("({})", ors.join(" OR "))
}

/// Decode a `trace_llm_calls` row into a typed [`TraceLlmCallRow`].
/// Mirrors `pg_row_to_llm_call_row`; the SELECT must alias every
/// column read here.
pub(crate) fn sqlite_row_to_llm_call_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<TraceLlmCallRow> {
    use crate::schema::{LlmCallStatus, ReasoningEventType};
    let parent_event_type_str: String = row.get("parent_event_type")?;
    let parent_event_type = ReasoningEventType::from_wire_str(&parent_event_type_str)
        .unwrap_or(ReasoningEventType::Unknown);
    let status_str: String = row.get("status")?;
    let status = match status_str.as_str() {
        "ok" => LlmCallStatus::Ok,
        "timeout" => LlmCallStatus::Timeout,
        "rate_limited" => LlmCallStatus::RateLimited,
        "model_not_available" => LlmCallStatus::ModelNotAvailable,
        "instructor_retry" => LlmCallStatus::InstructorRetry,
        "other_error" => LlmCallStatus::OtherError,
        other => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::other(format!(
                    "unknown llm_call status: {other}"
                ))),
            ));
        }
    };
    let parent_attempt_index_i64: i64 = row.get("parent_attempt_index")?;
    let attempt_index_i64: i64 = row.get("attempt_index")?;
    let ts_str: String = row.get("ts")?;
    Ok(TraceLlmCallRow {
        trace_id: row.get("trace_id")?,
        thought_id: row.get("thought_id")?,
        task_id: row.get("task_id")?,
        parent_event_id: row.get("parent_event_id")?,
        parent_event_type,
        parent_attempt_index: u32::try_from(parent_attempt_index_i64).unwrap_or(0),
        attempt_index: u32::try_from(attempt_index_i64).unwrap_or(0),
        ts: parse_rfc3339(&ts_str),
        duration_ms: row.get("duration_ms")?,
        handler_name: row.get("handler_name")?,
        service_name: row.get("service_name")?,
        model: row.get("model")?,
        base_url: row.get("base_url")?,
        response_model: row.get("response_model")?,
        prompt_tokens: row.get("prompt_tokens")?,
        completion_tokens: row.get("completion_tokens")?,
        prompt_bytes: row.get("prompt_bytes")?,
        completion_bytes: row.get("completion_bytes")?,
        cost_usd: row.get("cost_usd")?,
        status,
        error_class: row.get("error_class")?,
        attempt_count: row.get("attempt_count")?,
        retry_count: row.get("retry_count")?,
        prompt_hash: row.get("prompt_hash")?,
        prompt: row.get("prompt")?,
        response_text: row.get("response_text")?,
    })
}

/// Build a parameterized WHERE fragment from a [`crate::read::TraceFilter`].
/// Returns the SQL (`"WHERE …"` or empty) and the positional bind vec.
/// `?N` placeholders count from 1; callers that append more binds
/// continue from `binds.len()`.
fn sqlite_filter_where(
    filter: &crate::read::TraceFilter,
) -> Result<(String, Vec<SqlValue>), crate::read::Error> {
    let mut parts: Vec<String> = Vec::new();
    let mut binds: Vec<SqlValue> = Vec::new();
    if let Some(w) = filter.time_window {
        binds.push(SqlValue::Text(w.since.to_rfc3339()));
        parts.push(format!("ts >= ?{}", binds.len()));
        binds.push(SqlValue::Text(w.until.to_rfc3339()));
        parts.push(format!("ts < ?{}", binds.len()));
    }
    // v47.1.0 (#844) — this node's admission instant (V128). Bound in
    // the EXACT spelling the ingest writes (`to_rfc3339_opts(Micros, Z)`),
    // because the column is TEXT and compares as a string: a bind in
    // another RFC 3339 spelling (`+00:00`, variable precision) orders by
    // accident, not by construction.
    if let Some(w) = filter.admitted_window {
        let at = |d: chrono::DateTime<chrono::Utc>| {
            d.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
        };
        binds.push(SqlValue::Text(at(w.since)));
        parts.push(format!("admitted_at >= ?{}", binds.len()));
        binds.push(SqlValue::Text(at(w.until)));
        parts.push(format!("admitted_at < ?{}", binds.len()));
    }
    // v62.0.5 (CIRISServer#931) — the trace's signed completion instant,
    // `from < MAX(ts) <= to`, decided per TRACE so a trace is in or out
    // whole. Bound in the spelling the ingest writes `ts` in
    // (`to_rfc3339()`, always `+00:00` for UTC): the column is TEXT and
    // MAX/compare are string orders.
    if let Some(w) = filter.completed_window {
        binds.push(SqlValue::Text(w.from.to_rfc3339()));
        let from = binds.len();
        binds.push(SqlValue::Text(w.to.to_rfc3339()));
        let to = binds.len();
        parts.push(format!(
            "trace_id IN (SELECT trace_id FROM trace_events GROUP BY trace_id \
             HAVING MAX(ts) > ?{from} AND MAX(ts) <= ?{to})"
        ));
    }
    if let Some(h) = &filter.agent_id_hash {
        binds.push(SqlValue::Text(h.clone()));
        parts.push(format!("agent_id_hash = ?{}", binds.len()));
    }
    // v62.0.5 — the agent's identity reference: the `signing_key_id`s that
    // RESOLVE to it (`agent_identity::keys_of`, filled by the backend before
    // the SQL is built); unresolved, the reference alone (rule 1).
    if let Some(r) = &filter.agent_identity_ref {
        if ciris_verify_core::edition2::is_identity_ref(r) {
            let ids = filter
                .agent_key_ids
                .clone()
                .unwrap_or_else(|| vec![r.clone()]);
            let mut marks = Vec::new();
            for k in &ids {
                binds.push(SqlValue::Text(k.clone()));
                marks.push(format!("?{}", binds.len()));
            }
            parts.push(format!("signing_key_id IN ({})", marks.join(", ")));
        } else {
            // A name is not a reference: never match a kept-local trace
            // that carries that name.
            parts.push("1 = 0".to_owned());
        }
    }
    if let Some(n) = &filter.agent_name {
        binds.push(SqlValue::Text(n.clone()));
        parts.push(format!("agent_name = ?{}", binds.len()));
    }
    if let Some(d) = &filter.deployment_domain {
        binds.push(SqlValue::Text(d.clone()));
        parts.push(format!("deployment_domain = ?{}", binds.len()));
    }
    if let Some(d) = &filter.deployment_type {
        binds.push(SqlValue::Text(d.clone()));
        parts.push(format!("deployment_type = ?{}", binds.len()));
    }
    if let Some(level) = filter.trace_level {
        binds.push(SqlValue::Text(trace_level_str(level).to_owned()));
        parts.push(format!("trace_level = ?{}", binds.len()));
    }
    if let Some(verified) = filter.signature_verified {
        binds.push(SqlValue::Integer(i64::from(verified)));
        parts.push(format!("signature_verified = ?{}", binds.len()));
    }
    if let Some(v) = &filter.schema_version {
        binds.push(SqlValue::Text(v.clone()));
        parts.push(format!("schema_version = ?{}", binds.len()));
    }
    if let Some(s) = &filter.cognitive_state {
        binds.push(SqlValue::Text(s.clone()));
        parts.push(format!("cognitive_state = ?{}", binds.len()));
    }
    let sql = if parts.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", parts.join(" AND "))
    };
    Ok((sql, binds))
}

/// [`sqlite_filter_where`] + the §4.3 cohort_scope gate AND-composed in.
/// The scope binds follow the filter binds (numbered `?N` continues), so
/// callers append no further params before these. Used by the
/// trace-counting / audit-chain primitives whose `where_sql` + `binds`
/// are reused across sub-queries.
#[allow(clippy::type_complexity)]
fn sqlite_scope_filter_where(
    filter: &crate::read::TraceFilter,
    scope: &crate::scope::CallerScope,
) -> Result<(String, Vec<SqlValue>), crate::read::Error> {
    let (where_sql, mut binds) = sqlite_filter_where(filter)?;
    let (frag, sbinds) = crate::store::scope_bind::scope_predicate_sqlite(
        scope,
        "cohort_scope",
        "cohort_target_id",
        binds.len(),
    );
    binds.extend(sbinds);
    Ok((
        crate::store::scope_bind::and_compose(&where_sql, &frag),
        binds,
    ))
}

/// SQL predicate matching a [`crate::read::TaskClass`] against the
/// `task_id` column — mirrors `TaskClass::from_task_id`. SQLite
/// supports `LIKE … ESCAPE` and `instr()` (arg order
/// `instr(haystack, needle)`).
fn sqlite_task_class_predicate(tc: crate::read::TaskClass) -> &'static str {
    use crate::read::TaskClass;
    match tc {
        TaskClass::QaEval => "(task_id LIKE 'qa\\_%' ESCAPE '\\' OR task_id LIKE 'qa-eval%')",
        TaskClass::Discord => "task_id LIKE 'discord\\_%' ESCAPE '\\'",
        TaskClass::RealUserDiscord => "task_id LIKE 'real\\_user\\_discord\\_%' ESCAPE '\\'",
        TaskClass::RealUserCli => "task_id LIKE 'real\\_user\\_cli\\_%' ESCAPE '\\'",
        TaskClass::RealUserApi => "task_id LIKE 'real\\_user\\_api\\_%' ESCAPE '\\'",
        TaskClass::WakeupRitual => "instr(task_id, 'wakeup') > 0",
        TaskClass::Other => {
            "(task_id NOT LIKE 'qa\\_%' ESCAPE '\\' \
               AND task_id NOT LIKE 'qa-eval%' \
               AND task_id NOT LIKE 'discord\\_%' ESCAPE '\\' \
               AND task_id NOT LIKE 'real\\_user\\_discord\\_%' ESCAPE '\\' \
               AND task_id NOT LIKE 'real\\_user\\_cli\\_%' ESCAPE '\\' \
               AND task_id NOT LIKE 'real\\_user\\_api\\_%' ESCAPE '\\' \
               AND instr(task_id, 'wakeup') = 0)"
        }
    }
}

/// Build the JOIN + WHERE + binds for an [`crate::read::LlmCallFilter`].
/// Filters that need parent `trace_events` columns force the join.
/// Returns `(join_sql, where_sql, binds)`; `where_sql` is empty or
/// starts with `"WHERE "`.
fn sqlite_llm_filter_sql(
    filter: &crate::read::LlmCallFilter,
) -> Result<(String, String, Vec<SqlValue>), crate::read::Error> {
    let mut parts: Vec<String> = Vec::new();
    let mut binds: Vec<SqlValue> = Vec::new();
    let needs_join = filter.agent_id_hash.is_some()
        || filter.agent_name.is_some()
        || filter.deployment_domain.is_some();
    if let Some(w) = filter.time_window {
        binds.push(SqlValue::Text(w.since.to_rfc3339()));
        parts.push(format!("lc.ts >= ?{}", binds.len()));
        binds.push(SqlValue::Text(w.until.to_rfc3339()));
        parts.push(format!("lc.ts < ?{}", binds.len()));
    }
    if let Some(h) = &filter.agent_id_hash {
        binds.push(SqlValue::Text(h.clone()));
        parts.push(format!("e.agent_id_hash = ?{}", binds.len()));
    }
    if let Some(n) = &filter.agent_name {
        binds.push(SqlValue::Text(n.clone()));
        parts.push(format!("e.agent_name = ?{}", binds.len()));
    }
    if let Some(d) = &filter.deployment_domain {
        binds.push(SqlValue::Text(d.clone()));
        parts.push(format!("e.deployment_domain = ?{}", binds.len()));
    }
    if let Some(m) = &filter.model {
        binds.push(SqlValue::Text(m.clone()));
        parts.push(format!("lc.model = ?{}", binds.len()));
    }
    if let Some(s) = filter.status {
        binds.push(SqlValue::Text(llm_status_str(s).to_owned()));
        parts.push(format!("lc.status = ?{}", binds.len()));
    }
    if let Some(t) = &filter.trace_id {
        binds.push(SqlValue::Text(t.clone()));
        parts.push(format!("lc.trace_id = ?{}", binds.len()));
    }
    if let Some(t) = &filter.thought_id {
        binds.push(SqlValue::Text(t.clone()));
        parts.push(format!("lc.thought_id = ?{}", binds.len()));
    }
    let join_sql = if needs_join {
        "JOIN trace_events e \
           ON e.trace_id = lc.trace_id AND e.event_id = lc.parent_event_id"
            .to_owned()
    } else {
        String::new()
    };
    let where_sql = if parts.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", parts.join(" AND "))
    };
    Ok((join_sql, where_sql, binds))
}

/// Map a `rusqlite::Error` to a `read::Error::Backend`, tagged with the
/// calling primitive's name.
fn sqlite_read_err(ctx: &str) -> impl Fn(rusqlite::Error) -> crate::read::Error + '_ {
    move |e| crate::read::Error::Backend(format!("{ctx}: {e}"))
}

/// v53.1.5 — the two statements behind [`SqliteBackend::list_trace_summaries`].
///
/// Until v53.1.4 the listing was ONE statement: every aggregate in
/// [`SQLITE_TRACE_SUMMARY_SELECT`] over the whole filtered table, GROUP BY
/// trace_id, ORDER BY started_at DESC, LIMIT n. The §4.3 scope term
/// (`cohort_scope IN (…)`) matched V060's cohort-led covering index, and
/// with no `sqlite_stat1` the planner takes that equality seek — which on a
/// production node returns the entire table, every row being `federation`
/// — and then sorts it for the GROUP BY in a temp b-tree whose records
/// carry every aggregated column, the JSON payload included. The whole
/// 1.6 GB table materialised before the LIMIT saw a row: CIRISServer's
/// canonical node OOM-looped under its 2 GB cgroup (2026-10-06).
///
/// Now:
///
/// - **`phase1`** names the page: `trace_id, MIN(ts)` over the filter +
///   scope predicate, grouped, cursor-gated by the SAME `HAVING` as before,
///   ordered and limited. Its scope columns are written `+cohort_scope` /
///   `+cohort_target_id` — SQLite's documented way to keep a term from
///   constraining an index — so the planner cannot take the cohort seek
///   and streams the trace-ordered index instead (V179 makes that scan
///   covering): no temp b-tree for the GROUP BY, and the ORDER BY sorter
///   holds (trace_id, ts) pairs, never a payload.
/// - **`phase2`** runs the full aggregate select over ONLY the page's
///   trace_ids (`json_each` over one JSON-array bind, so a 10 000-id page
///   is one parameter) under the same filter + scope predicate, in the
///   same order. Same rows, same aggregates, same order as the one
///   statement produced; `next_cursor` is derived exactly as before.
///
/// The filter columns keep their plain spelling: an `agent_id_hash` filter
/// still seeks `trace_events_dedup` (agent-led, trace_id second — grouped
/// order preserved) and narrows phase 1 to that agent's rows.
struct SqliteTraceSummaryPlan {
    phase1: String,
    phase1_binds: Vec<SqlValue>,
    /// Phase 2's SQL; its binds are `phase2_binds` followed by ONE JSON
    /// array of the phase-1 trace_ids at placeholder `?{phase2_ids_param}`.
    phase2: String,
    phase2_binds: Vec<SqlValue>,
    phase2_ids_param: usize,
}

fn sqlite_trace_summary_plan(
    filter: &crate::read::TraceFilter,
    cursor: Option<&crate::read::TraceCursor>,
    limit: i64,
    scope: &crate::scope::CallerScope,
) -> Result<SqliteTraceSummaryPlan, crate::read::Error> {
    let (mut where_sql, mut binds) = sqlite_filter_where(filter)?;
    // §4.3 scope gate — AND-composed onto the trace WHERE. Scope binds
    // come right after the filter binds (numbered ?N continues), before
    // the cursor/limit params. The `+` prefix is the plan pin described
    // above; it changes which index serves the term, never its value.
    {
        let (frag, sbinds) = crate::store::scope_bind::scope_predicate_sqlite(
            scope,
            "+cohort_scope",
            "+cohort_target_id",
            binds.len(),
        );
        where_sql = crate::store::scope_bind::and_compose(&where_sql, &frag);
        binds.extend(sbinds);
    }
    // Phase 2 shares the predicate and its binds, then adds the id list.
    let phase2_where = crate::store::scope_bind::and_compose(
        &where_sql,
        &format!(
            "trace_id IN (SELECT value FROM json_each(?{}))",
            binds.len() + 1
        ),
    );
    let phase2_binds = binds.clone();
    let phase2_ids_param = binds.len() + 1;
    let phase2 = format!(
        "SELECT {select} FROM trace_events {phase2_where} \
         GROUP BY trace_id ORDER BY started_at DESC, trace_id DESC",
        select = *SQLITE_TRACE_SUMMARY_SELECT,
    );
    // HAVING gates the cursor on the GROUPED row's started_at /
    // trace_id (aggregates can't go in WHERE). SQLite supports
    // row-value comparison. Unchanged from the one-statement shape.
    let having_sql = match cursor {
        None => String::new(),
        Some(c) => {
            binds.push(SqlValue::Text(c.last_started_at.to_rfc3339()));
            let p1 = binds.len();
            binds.push(SqlValue::Text(c.last_trace_id.clone()));
            let p2 = binds.len();
            format!("HAVING (MIN(ts), MIN(trace_id)) < (?{p1}, ?{p2})")
        }
    };
    binds.push(SqlValue::Integer(limit));
    let p_limit = binds.len();
    let phase1 = format!(
        "SELECT trace_id, MIN(ts) AS started_at FROM trace_events \
         {where_sql} GROUP BY trace_id {having_sql} \
         ORDER BY started_at DESC, trace_id DESC LIMIT ?{p_limit}"
    );
    Ok(SqliteTraceSummaryPlan {
        phase1,
        phase1_binds: binds,
        phase2,
        phase2_binds,
        phase2_ids_param,
    })
}

/// Fill `agent_key_ids` on a filter that names an `agent_identity_ref`: the
/// store's distinct non-reference keys, resolved by the one resolver.
async fn sqlite_expand_agent_ref(
    b: &SqliteBackend,
    mut filter: crate::read::TraceFilter,
) -> Result<crate::read::TraceFilter, crate::read::Error> {
    let Some(r) = filter.agent_identity_ref.clone() else {
        return Ok(filter);
    };
    if !ciris_verify_core::edition2::is_identity_ref(&r) {
        return Ok(filter);
    }
    let named = b
        .read(|conn| -> Result<Vec<String>, crate::read::Error> {
            let mut stmt = conn
                .prepare("SELECT DISTINCT signing_key_id FROM trace_events WHERE signing_key_id IS NOT NULL")
                .map_err(sqlite_read_err("agent_ref prepare"))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(sqlite_read_err("agent_ref query"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sqlite_read_err("agent_ref row"))?;
            Ok(rows)
        })
        .await?
        .into_iter()
        .filter(|k| !ciris_verify_core::edition2::is_identity_ref(k))
        .collect();
    filter.agent_key_ids = Some(
        crate::ceg::list::agent_identity::keys_of(b, &r, named)
            .await
            .map_err(|e| crate::read::Error::Backend(format!("agent_ref resolve: {e}")))?,
    );
    Ok(filter)
}

impl crate::read::ReadEngine for SqliteBackend {
    async fn list_trace_summaries(
        &self,
        filter: crate::read::TraceFilter,
        cursor: Option<crate::read::TraceCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::TraceListPage, crate::read::Error> {
        let filter = sqlite_expand_agent_ref(self, filter).await?;
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in 1..=10000, got {limit}"
            )));
        }
        if let Some(c) = &cursor {
            if c.version != "v1" {
                return Err(crate::read::Error::InvalidCursor(format!(
                    "cursor version {} not supported (expected v1)",
                    c.version
                )));
            }
        }
        // v53.1.5 — two phases (see `sqlite_trace_summary_plan`).
        let plan = sqlite_trace_summary_plan(&filter, cursor.as_ref(), limit, &scope)?;
        let mut items = self
            .read(
                move |conn| -> Result<Vec<crate::read::TraceSummary>, crate::read::Error> {
                    // One deferred transaction: both phases read one
                    // snapshot, so an event landing between them cannot
                    // move a trace's started_at under the page.
                    let tx = conn
                        .unchecked_transaction()
                        .map_err(sqlite_read_err("list_trace_summaries begin"))?;
                    let mut stmt = tx
                        .prepare(&plan.phase1)
                        .map_err(sqlite_read_err("list_trace_summaries prepare"))?;
                    let ids: Vec<String> = stmt
                        .query_map(params_from_iter(plan.phase1_binds.iter()), |r| {
                            r.get::<_, String>(0)
                        })
                        .map_err(sqlite_read_err("list_trace_summaries query"))?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(sqlite_read_err("list_trace_summaries row"))?;
                    drop(stmt);
                    if ids.is_empty() {
                        return Ok(Vec::new());
                    }
                    let ids_json = serde_json::to_string(&ids).map_err(|e| {
                        crate::read::Error::Backend(format!("list_trace_summaries ids: {e}"))
                    })?;
                    let mut binds = plan.phase2_binds;
                    binds.push(SqlValue::Text(ids_json));
                    debug_assert_eq!(binds.len(), plan.phase2_ids_param);
                    let mut stmt = tx
                        .prepare(&plan.phase2)
                        .map_err(sqlite_read_err("list_trace_summaries prepare"))?;
                    let rows = stmt
                        .query_map(params_from_iter(binds.iter()), |r| {
                            sqlite_row_to_trace_summary(r)
                        })
                        .map_err(sqlite_read_err("list_trace_summaries query"))?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(sqlite_read_err("list_trace_summaries row"))?;
                    Ok(rows)
                },
            )
            .await?;
        // v62.0.5 (CIRISServer#931) — the agent's identity reference.
        let refs: Vec<_> = items.iter_mut().collect();
        crate::ceg::list::agent_identity::fill(self, refs).await?;

        let next_cursor = if items.len() as i64 == limit {
            items
                .last()
                .map(|s| crate::read::TraceCursor::from_trailing(s.started_at, s.trace_id.clone()))
        } else {
            None
        };
        Ok(crate::read::TraceListPage { items, next_cursor })
    }

    async fn trace_agents(
        &self,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<String>, crate::read::Error> {
        // The window and the scope gate are the ones every trace read uses,
        // so a trace is "admitted in the window" exactly as
        // `TraceFilter::admitted_window` says.
        let filter = crate::read::TraceFilter {
            admitted_window: Some(window),
            ..Default::default()
        };
        let (where_sql, binds) = sqlite_scope_filter_where(&filter, &scope)?;
        let sql = format!(
            "SELECT DISTINCT signing_key_id FROM trace_events {where_sql} \
             AND signing_key_id IS NOT NULL"
        );
        let keys = self
            .read(move |conn| -> Result<Vec<String>, crate::read::Error> {
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(sqlite_read_err("trace_agents prepare"))?;
                let rows = stmt
                    .query_map(params_from_iter(binds.iter()), |r| r.get::<_, String>(0))
                    .map_err(sqlite_read_err("trace_agents query"))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(sqlite_read_err("trace_agents row"))?;
                Ok(rows)
            })
            .await?;
        crate::ceg::list::agent_identity::references_among(self, keys).await
    }

    async fn distinct_requesters(
        &self,
        agent_identity_ref: &str,
        window: crate::read::CompletedWindow,
    ) -> Result<u64, crate::read::Error> {
        // Bound in the spelling the ingest writes `ts` in (`to_rfc3339()`):
        // the column is TEXT and MAX/compare are string orders, as
        // `completed_window` in `sqlite_filter_where`.
        let binds = [
            SqlValue::Text(window.from.to_rfc3339()),
            SqlValue::Text(window.to.to_rfc3339()),
            SqlValue::Text(agent_identity_ref.to_owned()),
        ];
        let n: i64 = self
            .read(move |conn| -> Result<i64, crate::read::Error> {
                conn.query_row(
                    "SELECT COUNT(DISTINCT rid) FROM ( \
                       SELECT trace_id, \
                         MAX(CASE WHEN event_type = 'ACTION_RESULT' \
                             THEN json_extract(payload, '$.requester_id') END) AS rid, \
                         MAX(CASE WHEN event_type = 'ACTION_RESULT' \
                             THEN json_extract(payload, '$.benefit_exchanged') END) AS benefit, \
                         MAX(CASE WHEN event_type = 'ACTION_RESULT' \
                             THEN json_extract(payload, '$.run_kind') END) AS run_kind, \
                         MAX(CASE WHEN event_type = 'ACTION_RESULT' \
                             THEN signing_key_id END) AS agent \
                       FROM trace_events GROUP BY trace_id \
                       HAVING MAX(ts) > ?1 AND MAX(ts) <= ?2) \
                     WHERE agent = ?3 AND benefit = 1 \
                       AND run_kind IN ('production', 'prod-personal', 'prod-managed') \
                       AND rid IS NOT NULL AND rid <> ''",
                    params_from_iter(binds.iter()),
                    |r| r.get(0),
                )
                .map_err(sqlite_read_err("distinct_requesters"))
            })
            .await?;
        u64::try_from(n)
            .map_err(|e| crate::read::Error::Backend(format!("distinct_requesters: {e}")))
    }

    async fn served_traces(
        &self,
        agent_identity_ref: &str,
        window: crate::read::CompletedWindow,
    ) -> Result<Vec<crate::read::ServedTrace>, crate::read::Error> {
        let binds = [
            SqlValue::Text(window.from.to_rfc3339()),
            SqlValue::Text(window.to.to_rfc3339()),
            SqlValue::Text(agent_identity_ref.to_owned()),
        ];
        let rows: Vec<(String, String)> = self
            .read(
                move |conn| -> Result<Vec<(String, String)>, crate::read::Error> {
                    let mut st = conn
                        .prepare(
                            "SELECT trace_id, done FROM ( \
                               SELECT trace_id, MAX(ts) AS done, \
                                 MAX(CASE WHEN event_type = 'ACTION_RESULT' \
                                     THEN json_extract(payload, '$.requester_id') END) AS rid, \
                                 MAX(CASE WHEN event_type = 'ACTION_RESULT' \
                                     THEN json_extract(payload, '$.benefit_exchanged') END) AS benefit, \
                                 MAX(CASE WHEN event_type = 'ACTION_RESULT' \
                                     THEN json_extract(payload, '$.run_kind') END) AS run_kind, \
                                 MAX(CASE WHEN event_type = 'ACTION_RESULT' \
                                     THEN signing_key_id END) AS agent \
                               FROM trace_events GROUP BY trace_id \
                               HAVING MAX(ts) > ?1 AND MAX(ts) <= ?2) \
                             WHERE agent = ?3 AND benefit = 1 \
                               AND run_kind IN ('production', 'prod-personal', 'prod-managed') \
                               AND rid IS NOT NULL AND rid <> ''",
                        )
                        .map_err(sqlite_read_err("served_traces"))?;
                    let out = st
                        .query_map(params_from_iter(binds.iter()), |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                        })
                        .map_err(sqlite_read_err("served_traces"))?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(sqlite_read_err("served_traces"))?;
                    Ok(out)
                },
            )
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for (trace_id, done) in rows {
            let completed = chrono::DateTime::parse_from_rfc3339(&done)
                .map_err(|e| crate::read::Error::Backend(format!("served_traces: {e}")))?
                .with_timezone(&chrono::Utc);
            out.push(crate::read::ServedTrace {
                trace_id,
                completed,
            });
        }
        out.sort_by(|a, b| (a.completed, &a.trace_id).cmp(&(b.completed, &b.trace_id)));
        Ok(out)
    }

    async fn get_trace_summary(
        &self,
        trace_id: &str,
        scope: crate::scope::CallerScope,
    ) -> Result<Option<crate::read::TraceSummary>, crate::read::Error> {
        let trace_id = trace_id.to_owned();
        // §4.3 scope gate — trace_id is ?1, scope binds start at ?2.
        let (scope_frag, scope_binds) = crate::store::scope_bind::scope_predicate_sqlite(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            1,
        );
        let mut summary = self
            .read(
                move |conn| -> Result<Option<crate::read::TraceSummary>, crate::read::Error> {
                    let sql = format!(
                        "SELECT {select} FROM trace_events \
                     WHERE trace_id = ?1 AND {scope_frag} GROUP BY trace_id",
                        select = *SQLITE_TRACE_SUMMARY_SELECT,
                    );
                    let mut stmt = conn
                        .prepare(&sql)
                        .map_err(sqlite_read_err("get_trace_summary prepare"))?;
                    let mut binds: Vec<SqlValue> = vec![SqlValue::Text(trace_id.clone())];
                    binds.extend(scope_binds);
                    stmt.query_row(params_from_iter(binds.iter()), sqlite_row_to_trace_summary)
                        .optional()
                        .map_err(sqlite_read_err("get_trace_summary query"))
                },
            )
            .await?;
        let refs: Vec<_> = summary.iter_mut().collect();
        crate::ceg::list::agent_identity::fill(self, refs).await?;
        Ok(summary)
    }

    async fn get_trace_detail(
        &self,
        trace_id: &str,
        scope: crate::scope::CallerScope,
    ) -> Result<Option<crate::read::TraceDetail>, crate::read::Error> {
        let trace_id = trace_id.to_owned();
        // §4.3 scope gate on the summary lookup (trace_id ?1, scope ?2+).
        // The component/llm sub-reads are keyed by trace_id and only run
        // once the scope-gated summary admits the trace, so they inherit
        // the gate without re-applying the predicate.
        let (scope_frag, scope_binds) = crate::store::scope_bind::scope_predicate_sqlite(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            1,
        );
        let mut detail = self
            .read(
                move |conn| -> Result<Option<crate::read::TraceDetail>, crate::read::Error> {
                    // Summary first — early-out on absent OR scope-invisible trace.
                    let summary_sql = format!(
                        "SELECT {select} FROM trace_events \
                     WHERE trace_id = ?1 AND {scope_frag} GROUP BY trace_id",
                        select = *SQLITE_TRACE_SUMMARY_SELECT,
                    );
                    let summary = {
                        let mut stmt = conn
                            .prepare(&summary_sql)
                            .map_err(sqlite_read_err("get_trace_detail summary prepare"))?;
                        let mut sbinds: Vec<SqlValue> = vec![SqlValue::Text(trace_id.clone())];
                        sbinds.extend(scope_binds.iter().cloned());
                        stmt.query_row(params_from_iter(sbinds.iter()), sqlite_row_to_trace_summary)
                            .optional()
                            .map_err(sqlite_read_err("get_trace_detail summary"))?
                    };
                    let summary = match summary {
                        Some(s) => s,
                        None => return Ok(None),
                    };

                    // Components — full event-row spread, chronological.
                    let cols = "event_id, trace_id, thought_id, task_id, step_point, \
                            event_type, attempt_index, ts, agent_name, agent_id_hash, \
                            cognitive_state, trace_level, payload, cost_llm_calls, \
                            cost_tokens, cost_usd, signature, signing_key_id, \
                            signature_verified, schema_version, pii_scrubbed, \
                            audit_sequence_number, audit_entry_hash, audit_signature, \
                            original_content_hash, scrub_key_id, \
                            scrub_timestamp, \
                            scrub_ner_ran, scrub_applied_trace_level, scrub_model_digest, \
                            admitted_at, \
                            agent_role, agent_template, \
                            deployment_domain, deployment_type, deployment_region, \
                            deployment_trust_mode, verification_source, \
                        cohort_scope, cohort_target_id, \
                        (SELECT s.signature_ml_dsa_65 \
                           FROM trace_thought_signatures s \
                          WHERE s.thought_id = trace_events.thought_id \
                            AND trace_events.pqc_key_id IS NOT NULL) \
                          AS signature_ml_dsa_65, \
                        (SELECT k.pubkey_ml_dsa_65_base64 \
                           FROM federation_keys k \
                          WHERE k.key_id = trace_events.pqc_key_id) \
                          AS pubkey_ml_dsa_65, \
                        pqc_key_id";
                    let event_rows: Vec<(i64, TraceEventRow)> = {
                        let sql = format!(
                            "SELECT {cols} FROM trace_events \
                         WHERE trace_id = ?1 ORDER BY ts ASC"
                        );
                        let mut stmt = conn
                            .prepare(&sql)
                            .map_err(sqlite_read_err("get_trace_detail components prepare"))?;
                        let collected = stmt
                            .query_map([&trace_id], sqlite_row_to_event_row)
                            .map_err(sqlite_read_err("get_trace_detail components query"))?
                            .collect::<Result<Vec<_>, _>>();
                        collected.map_err(sqlite_read_err("get_trace_detail components row"))?
                    };
                    if event_rows.is_empty() {
                        // Concurrent delete between the two reads — caller retries.
                        return Ok(None);
                    }

                    // Envelope refs — per-trace constants from the first row.
                    let first = &event_rows[0].1;
                    let envelope = crate::read::TraceEnvelopeRefs {
                        signature: first.signature.clone(),
                        signature_key_id: first.signing_key_id.clone(),
                        original_content_hash: first.original_content_hash.clone(),
                        scrub_key_id: first.scrub_key_id.clone(),
                        scrub_timestamp: first.scrub_timestamp,
                        pii_scrubbed: first.pii_scrubbed,
                    };
                    let components: Vec<crate::read::TraceComponentRow> = event_rows
                        .into_iter()
                        .map(|(_id, full)| crate::read::TraceComponentRow {
                            step_point: full.step_point,
                            event_type: full.event_type,
                            attempt_index: full.attempt_index,
                            ts: full.ts,
                            payload: full.payload,
                        })
                        .collect();

                    // LLM calls — chronological.
                    let llm_cols = "trace_id, thought_id, task_id, parent_event_id, \
                                parent_event_type, parent_attempt_index, attempt_index, \
                                ts, duration_ms, handler_name, service_name, model, \
                                base_url, response_model, prompt_tokens, completion_tokens, \
                                prompt_bytes, completion_bytes, cost_usd, status, \
                                error_class, attempt_count, retry_count, prompt_hash, \
                                prompt, response_text";
                    let llm_calls: Vec<TraceLlmCallRow> = {
                        let sql = format!(
                            "SELECT {llm_cols} FROM trace_llm_calls \
                         WHERE trace_id = ?1 ORDER BY ts ASC"
                        );
                        let mut stmt = conn
                            .prepare(&sql)
                            .map_err(sqlite_read_err("get_trace_detail llm prepare"))?;
                        let collected = stmt
                            .query_map([&trace_id], sqlite_row_to_llm_call_row)
                            .map_err(sqlite_read_err("get_trace_detail llm query"))?
                            .collect::<Result<Vec<_>, _>>();
                        collected.map_err(sqlite_read_err("get_trace_detail llm row"))?
                    };

                    Ok(Some(crate::read::TraceDetail {
                        summary,
                        components,
                        llm_calls,
                        envelope,
                    }))
                },
            )
            .await?;
        let refs: Vec<_> = detail.iter_mut().map(|d| &mut d.summary).collect();
        crate::ceg::list::agent_identity::fill(self, refs).await?;
        Ok(detail)
    }

    async fn list_tasks(
        &self,
        filter: crate::read::TaskFilter,
        cursor: Option<crate::read::TaskCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::TaskListPage, crate::read::Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        if let Some(c) = &cursor {
            if c.version != "v1" {
                return Err(crate::read::Error::InvalidCursor(format!(
                    "TaskCursor version {} unsupported; v1 only",
                    c.version
                )));
            }
        }
        // WHERE on the trace rows. task_id IS NOT NULL excludes
        // task-less traces from the task-axis listing.
        let mut parts: Vec<String> = vec!["task_id IS NOT NULL".to_owned()];
        let mut binds: Vec<SqlValue> = Vec::new();
        if let Some(w) = filter.time_window {
            binds.push(SqlValue::Text(w.since.to_rfc3339()));
            parts.push(format!("ts >= ?{}", binds.len()));
            binds.push(SqlValue::Text(w.until.to_rfc3339()));
            parts.push(format!("ts < ?{}", binds.len()));
        }
        if let Some(h) = &filter.agent_id_hash {
            binds.push(SqlValue::Text(h.clone()));
            parts.push(format!("agent_id_hash = ?{}", binds.len()));
        }
        if let Some(n) = &filter.agent_name {
            binds.push(SqlValue::Text(n.clone()));
            parts.push(format!("agent_name = ?{}", binds.len()));
        }
        if let Some(d) = &filter.deployment_domain {
            binds.push(SqlValue::Text(d.clone()));
            parts.push(format!("deployment_domain = ?{}", binds.len()));
        }
        if let Some(tc) = filter.task_class {
            parts.push(sqlite_task_class_predicate(tc).to_owned());
        }
        // §4.3 scope gate on the task-page trace rows. The per-task
        // trace-summary sub-query (below) is keyed by already-admitted
        // task_ids, so it inherits this gate.
        {
            let (frag, sbinds) = crate::store::scope_bind::scope_predicate_sqlite(
                &scope,
                "cohort_scope",
                "cohort_target_id",
                binds.len(),
            );
            parts.push(frag);
            binds.extend(sbinds);
        }
        let where_sql = format!("WHERE {}", parts.join(" AND "));
        let having_sql = match &cursor {
            None => String::new(),
            Some(c) => {
                binds.push(SqlValue::Text(c.last_earliest_at.to_rfc3339()));
                let p_at = binds.len();
                binds.push(SqlValue::Text(c.last_task_id.clone()));
                let p_id = binds.len();
                format!("HAVING (MIN(ts), task_id) < (?{p_at}, ?{p_id})")
            }
        };
        binds.push(SqlValue::Integer(limit));
        let p_limit = binds.len();
        // v19.2.0 (#494 ask 2) — the task_description extraction is DERIVED
        // from the single-source contract, which gates it on trace_level
        // (it is `detailed`-tier reasoning text; the emitter never
        // populates it at generic — the ungated read was a wrong-tier read
        // yielding a permanently-NULL column on generic corpora).
        let task_page_sql = format!(
            "SELECT task_id, MIN(ts) AS earliest_at, MAX(ts) AS latest_at, \
                    {extract} \
             FROM trace_events {where_sql} \
             GROUP BY task_id {having_sql} \
             ORDER BY earliest_at DESC, task_id DESC LIMIT ?{p_limit}",
            extract = crate::trace_summary_contract::sqlite_payload_select_fragment(
                &crate::trace_summary_contract::task_page_fields(),
            )
        );
        let limit_usize = limit as usize;
        let mut page = self
            .read(
                move |conn| -> Result<crate::read::TaskListPage, crate::read::Error> {
                    struct TaskHeader {
                        task_id: String,
                        earliest_at: chrono::DateTime<chrono::Utc>,
                        latest_at: chrono::DateTime<chrono::Utc>,
                        initial_observation: Option<String>,
                    }
                    let headers: Vec<TaskHeader> = {
                        let mut stmt = conn
                            .prepare(&task_page_sql)
                            .map_err(sqlite_read_err("list_tasks page prepare"))?;
                        let collected = stmt
                            .query_map(params_from_iter(binds.iter()), |r| {
                                let earliest: String = r.get("earliest_at")?;
                                let latest: String = r.get("latest_at")?;
                                Ok(TaskHeader {
                                    task_id: r.get("task_id")?,
                                    earliest_at: parse_rfc3339(&earliest),
                                    latest_at: parse_rfc3339(&latest),
                                    initial_observation: r.get("initial_observation")?,
                                })
                            })
                            .map_err(sqlite_read_err("list_tasks page query"))?
                            .collect::<Result<Vec<_>, _>>();
                        collected.map_err(sqlite_read_err("list_tasks page row"))?
                    };
                    if headers.is_empty() {
                        return Ok(crate::read::TaskListPage {
                            items: Vec::new(),
                            next_cursor: None,
                        });
                    }

                    // Trace summaries for every task on the page. SQLite has
                    // no array binding — build an IN (?,?,…) list.
                    let task_ids: Vec<String> = headers.iter().map(|h| h.task_id.clone()).collect();
                    let placeholders: String = (1..=task_ids.len())
                        .map(|i| format!("?{i}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    let traces_sql = format!(
                        "SELECT MAX(task_id) AS _tg_task_id, {select}, \
                            MAX(CASE WHEN event_type = 'THOUGHT_START' \
                                THEN json_extract(payload, '$.thought_depth') END) \
                                AS _tg_depth \
                     FROM trace_events WHERE task_id IN ({placeholders}) \
                     GROUP BY trace_id \
                     ORDER BY _tg_task_id ASC, \
                              _tg_depth IS NULL, _tg_depth ASC, started_at ASC",
                        select = *SQLITE_TRACE_SUMMARY_SELECT,
                    );
                    let trace_binds: Vec<SqlValue> =
                        task_ids.iter().map(|t| SqlValue::Text(t.clone())).collect();
                    let mut bucket: std::collections::HashMap<
                        String,
                        Vec<crate::read::TraceSummary>,
                    > = std::collections::HashMap::new();
                    {
                        let mut stmt = conn
                            .prepare(&traces_sql)
                            .map_err(sqlite_read_err("list_tasks traces prepare"))?;
                        let mut rows = stmt
                            .query(params_from_iter(trace_binds.iter()))
                            .map_err(sqlite_read_err("list_tasks traces query"))?;
                        while let Some(row) = rows
                            .next()
                            .map_err(sqlite_read_err("list_tasks traces row"))?
                        {
                            let tg_task_id: String = row
                                .get("_tg_task_id")
                                .map_err(sqlite_read_err("list_tasks _tg_task_id"))?;
                            let summary = sqlite_row_to_trace_summary(row)
                                .map_err(sqlite_read_err("list_tasks trace decode"))?;
                            bucket.entry(tg_task_id).or_default().push(summary);
                        }
                    }

                    let items: Vec<crate::read::TaskGroup> = headers
                        .into_iter()
                        .map(|h| {
                            let traces = bucket.remove(&h.task_id).unwrap_or_default();
                            let task_class = crate::read::TaskClass::from_task_id(&h.task_id);
                            crate::read::TaskGroup {
                                task_id: h.task_id,
                                initial_observation: h.initial_observation,
                                task_class,
                                earliest_at: h.earliest_at,
                                latest_at: h.latest_at,
                                traces,
                            }
                        })
                        .collect();
                    let next_cursor = if items.len() == limit_usize {
                        let last = &items[items.len() - 1];
                        Some(crate::read::TaskCursor::from_trailing(
                            last.earliest_at,
                            last.task_id.clone(),
                        ))
                    } else {
                        None
                    };
                    Ok(crate::read::TaskListPage { items, next_cursor })
                },
            )
            .await?;
        let refs: Vec<_> = page
            .items
            .iter_mut()
            .flat_map(|g| g.traces.iter_mut())
            .collect();
        crate::ceg::list::agent_identity::fill(self, refs).await?;
        Ok(page)
    }

    async fn list_llm_calls(
        &self,
        filter: crate::read::LlmCallFilter,
        cursor: Option<crate::read::LlmCallCursor>,
        limit: i64,
        // `trace_llm_calls` carries no per-row cohort_scope; visibility is
        // inherited from the parent trace and gated at the trace layer by
        // lens-core. `scope` is a documented no-op here (v4.0, FSD §8).
        _scope: crate::scope::CallerScope,
    ) -> Result<crate::read::LlmCallListPage, crate::read::Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let (join_sql, where_sql, mut binds) = sqlite_llm_filter_sql(&filter)?;
        let cursor_clause = match &cursor {
            None => String::new(),
            Some(c) => {
                if c.version != "v1" {
                    return Err(crate::read::Error::InvalidCursor(format!(
                        "LlmCallCursor version {} unsupported; v1 only",
                        c.version
                    )));
                }
                binds.push(SqlValue::Text(c.last_ts.to_rfc3339()));
                let p_ts = binds.len();
                binds.push(SqlValue::Text(c.last_trace_id.clone()));
                let p_tid = binds.len();
                let ai = i64::from(c.last_attempt_index);
                binds.push(SqlValue::Integer(ai));
                let p_ai = binds.len();
                let prefix = if where_sql.is_empty() { "WHERE" } else { "AND" };
                format!(
                    "{prefix} (lc.ts, lc.trace_id, lc.attempt_index) < (?{p_ts}, ?{p_tid}, ?{p_ai})"
                )
            }
        };
        binds.push(SqlValue::Integer(limit));
        let p_limit = binds.len();
        let sql = format!(
            "SELECT lc.trace_id, lc.thought_id, lc.task_id, lc.parent_event_id, \
                    lc.parent_event_type, lc.parent_attempt_index, lc.attempt_index, \
                    lc.ts, lc.duration_ms, lc.handler_name, lc.service_name, lc.model, \
                    lc.base_url, lc.response_model, lc.prompt_tokens, lc.completion_tokens, \
                    lc.prompt_bytes, lc.completion_bytes, lc.cost_usd, lc.status, \
                    lc.error_class, lc.attempt_count, lc.retry_count, lc.prompt_hash, \
                    lc.prompt, lc.response_text \
             FROM trace_llm_calls lc {join_sql} {where_sql} {cursor_clause} \
             ORDER BY lc.ts DESC, lc.trace_id DESC, lc.attempt_index DESC \
             LIMIT ?{p_limit}"
        );
        let limit_usize = limit as usize;
        self.read(
            move |conn| -> Result<crate::read::LlmCallListPage, crate::read::Error> {
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(sqlite_read_err("list_llm_calls prepare"))?;
                let items: Vec<TraceLlmCallRow> = stmt
                    .query_map(params_from_iter(binds.iter()), sqlite_row_to_llm_call_row)
                    .map_err(sqlite_read_err("list_llm_calls query"))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(sqlite_read_err("list_llm_calls row"))?;
                let next_cursor = if items.len() == limit_usize {
                    let last = &items[items.len() - 1];
                    Some(crate::read::LlmCallCursor::from_trailing(
                        last.ts,
                        last.trace_id.clone(),
                        last.attempt_index,
                    ))
                } else {
                    None
                };
                Ok(crate::read::LlmCallListPage { items, next_cursor })
            },
        )
        .await
    }

    async fn aggregate_llm_costs(
        &self,
        filter: crate::read::LlmCallFilter,
        // No-op — see [`Self::list_llm_calls`].
        _scope: crate::scope::CallerScope,
    ) -> Result<crate::read::LlmCostAggregate, crate::read::Error> {
        let (join_sql, where_sql, binds) = sqlite_llm_filter_sql(&filter)?;
        // by_agent / by_domain need the parent join even when the
        // filter didn't already force it.
        let join_for_agg = if join_sql.is_empty() {
            "JOIN trace_events e \
               ON e.trace_id = lc.trace_id AND e.event_id = lc.parent_event_id"
                .to_owned()
        } else {
            join_sql.clone()
        };
        let time_window = filter.time_window;
        self.read(
            move |conn| -> Result<crate::read::LlmCostAggregate, crate::read::Error> {
                // Per-model rollup.
                let sql_model = format!(
                    "SELECT COALESCE(lc.model, '<unknown>') AS k, \
                            COUNT(*) AS call_count, \
                            COALESCE(SUM(lc.prompt_tokens), 0) AS prompt_tokens, \
                            COALESCE(SUM(lc.completion_tokens), 0) AS completion_tokens, \
                            COALESCE(SUM(lc.cost_usd), 0.0) AS cost_usd, \
                            COUNT(*) FILTER (WHERE lc.status != 'ok') AS error_count \
                     FROM trace_llm_calls lc {join_sql} {where_sql} GROUP BY k"
                );
                let mut by_model: std::collections::HashMap<String, crate::read::ModelCostStats> =
                    std::collections::HashMap::new();
                {
                    let mut stmt = conn
                        .prepare(&sql_model)
                        .map_err(sqlite_read_err("agg_llm_costs by_model prepare"))?;
                    let mut rows = stmt
                        .query(params_from_iter(binds.iter()))
                        .map_err(sqlite_read_err("agg_llm_costs by_model query"))?;
                    while let Some(row) = rows
                        .next()
                        .map_err(sqlite_read_err("agg_llm_costs by_model row"))?
                    {
                        let k: String = row.get("k").map_err(sqlite_read_err("by_model k"))?;
                        by_model.insert(
                            k.clone(),
                            crate::read::ModelCostStats {
                                model: k,
                                call_count: row
                                    .get("call_count")
                                    .map_err(sqlite_read_err("by_model call_count"))?,
                                prompt_tokens: row
                                    .get("prompt_tokens")
                                    .map_err(sqlite_read_err("by_model prompt_tokens"))?,
                                completion_tokens: row
                                    .get("completion_tokens")
                                    .map_err(sqlite_read_err("by_model completion_tokens"))?,
                                cost_usd: row
                                    .get("cost_usd")
                                    .map_err(sqlite_read_err("by_model cost_usd"))?,
                                error_count: row
                                    .get("error_count")
                                    .map_err(sqlite_read_err("by_model error_count"))?,
                            },
                        );
                    }
                }

                // Per-agent rollup.
                let sql_agent = format!(
                    "SELECT e.agent_id_hash AS k, MAX(e.agent_name) AS agent_name, \
                            COUNT(*) AS call_count, \
                            COALESCE(SUM(lc.prompt_tokens), 0) AS prompt_tokens, \
                            COALESCE(SUM(lc.completion_tokens), 0) AS completion_tokens, \
                            COALESCE(SUM(lc.cost_usd), 0.0) AS cost_usd \
                     FROM trace_llm_calls lc {join_for_agg} {where_sql} GROUP BY k"
                );
                let mut by_agent: std::collections::HashMap<String, crate::read::AgentCostStats> =
                    std::collections::HashMap::new();
                {
                    let mut stmt = conn
                        .prepare(&sql_agent)
                        .map_err(sqlite_read_err("agg_llm_costs by_agent prepare"))?;
                    let mut rows = stmt
                        .query(params_from_iter(binds.iter()))
                        .map_err(sqlite_read_err("agg_llm_costs by_agent query"))?;
                    while let Some(row) = rows
                        .next()
                        .map_err(sqlite_read_err("agg_llm_costs by_agent row"))?
                    {
                        let k: Option<String> =
                            row.get("k").map_err(sqlite_read_err("by_agent k"))?;
                        let Some(k) = k else { continue };
                        by_agent.insert(
                            k.clone(),
                            crate::read::AgentCostStats {
                                agent_id_hash: k,
                                agent_name: row
                                    .get("agent_name")
                                    .map_err(sqlite_read_err("by_agent agent_name"))?,
                                call_count: row
                                    .get("call_count")
                                    .map_err(sqlite_read_err("by_agent call_count"))?,
                                prompt_tokens: row
                                    .get("prompt_tokens")
                                    .map_err(sqlite_read_err("by_agent prompt_tokens"))?,
                                completion_tokens: row
                                    .get("completion_tokens")
                                    .map_err(sqlite_read_err("by_agent completion_tokens"))?,
                                cost_usd: row
                                    .get("cost_usd")
                                    .map_err(sqlite_read_err("by_agent cost_usd"))?,
                            },
                        );
                    }
                }

                // Per-domain rollup.
                let sql_domain = format!(
                    "SELECT COALESCE(e.deployment_domain, '<unknown>') AS k, \
                            COUNT(*) AS call_count, \
                            COALESCE(SUM(lc.cost_usd), 0.0) AS cost_usd \
                     FROM trace_llm_calls lc {join_for_agg} {where_sql} GROUP BY k"
                );
                let mut by_domain: std::collections::HashMap<String, crate::read::DomainCostStats> =
                    std::collections::HashMap::new();
                {
                    let mut stmt = conn
                        .prepare(&sql_domain)
                        .map_err(sqlite_read_err("agg_llm_costs by_domain prepare"))?;
                    let mut rows = stmt
                        .query(params_from_iter(binds.iter()))
                        .map_err(sqlite_read_err("agg_llm_costs by_domain query"))?;
                    while let Some(row) = rows
                        .next()
                        .map_err(sqlite_read_err("agg_llm_costs by_domain row"))?
                    {
                        let k: String = row.get("k").map_err(sqlite_read_err("by_domain k"))?;
                        by_domain.insert(
                            k.clone(),
                            crate::read::DomainCostStats {
                                deployment_domain: k,
                                call_count: row
                                    .get("call_count")
                                    .map_err(sqlite_read_err("by_domain call_count"))?,
                                cost_usd: row
                                    .get("cost_usd")
                                    .map_err(sqlite_read_err("by_domain cost_usd"))?,
                            },
                        );
                    }
                }

                // Window totals.
                let sql_totals = format!(
                    "SELECT COUNT(*) AS call_count, \
                            COALESCE(SUM(lc.prompt_tokens), 0) AS prompt_tokens, \
                            COALESCE(SUM(lc.completion_tokens), 0) AS completion_tokens, \
                            COALESCE(SUM(lc.cost_usd), 0.0) AS cost_usd, \
                            COUNT(*) FILTER (WHERE lc.status != 'ok') AS error_count \
                     FROM trace_llm_calls lc {join_sql} {where_sql}"
                );
                let totals = {
                    let mut stmt = conn
                        .prepare(&sql_totals)
                        .map_err(sqlite_read_err("agg_llm_costs totals prepare"))?;
                    stmt.query_row(params_from_iter(binds.iter()), |row| {
                        Ok(crate::read::TotalCostStats {
                            call_count: row.get("call_count")?,
                            prompt_tokens: row.get("prompt_tokens")?,
                            completion_tokens: row.get("completion_tokens")?,
                            cost_usd: row.get("cost_usd")?,
                            error_count: row.get("error_count")?,
                        })
                    })
                    .map_err(sqlite_read_err("agg_llm_costs totals"))?
                };

                Ok(crate::read::LlmCostAggregate {
                    time_window,
                    by_model,
                    by_agent,
                    by_domain,
                    totals,
                })
            },
        )
        .await
    }

    /// #159: repository statistics (FSD §6.2, §10.2 two-step).
    ///
    /// Step 1: materialize the windowed + scoped per-trace rows (one
    /// GROUP BY trace_id over the V042 per-event `payload` extractions,
    /// the §4.3 scope predicate AND-composed at the event-row level).
    /// Step 2: fold them in Rust via the backend-agnostic
    /// [`fold_statistics`] — byte-identical to the Postgres single CTE
    /// (§10.4 parity). Routed through the §7 substrate cache.
    ///
    /// [`fold_statistics`]: crate::ceg::aggregates::repository::fold_statistics
    async fn get_repository_statistics(
        &self,
        filter: crate::ceg::RepositoryFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::ceg::RepositoryStatistics, crate::read::Error> {
        use crate::ceg::aggregates::repository as repo;

        let period = filter.window;
        let cache = &self.repo_stats_cache;
        let key =
            repo::repository_stats_cache_key(&filter, &scope, cache.config().invalidation_bucket);
        if let Some(cached) = cache.try_get(&key) {
            // The stored struct carries `cache_hit: false` (its value at
            // compute time); flip it on the served clone so the result
            // reports the served-from-cache fact (FSD §6.1 / §7.4). The
            // original `evaluated_at_unix_ms` is preserved — it is the
            // *cached* evaluation time, not now().
            let mut hit = (*cached).clone();
            hit.cache_hit = true;
            return Ok(hit);
        }

        // Build the windowed WHERE (window required) + filter discriminators.
        let mut binds: Vec<SqlValue> = Vec::new();
        let mut parts: Vec<String> = Vec::new();
        binds.push(SqlValue::Text(period.since.to_rfc3339()));
        parts.push(format!("ts >= ?{}", binds.len()));
        binds.push(SqlValue::Text(period.until.to_rfc3339()));
        parts.push(format!("ts < ?{}", binds.len()));
        if !filter.agent_id_hashes.is_empty() {
            let mut ph = Vec::new();
            for h in &filter.agent_id_hashes {
                binds.push(SqlValue::Text(h.clone()));
                ph.push(format!("?{}", binds.len()));
            }
            parts.push(format!("agent_id_hash IN ({})", ph.join(",")));
        }
        if !filter.deployment_domains.is_empty() {
            let mut ph = Vec::new();
            for d in &filter.deployment_domains {
                binds.push(SqlValue::Text(d.clone()));
                ph.push(format!("?{}", binds.len()));
            }
            parts.push(format!("deployment_domain IN ({})", ph.join(",")));
        }
        if !filter.cohort_scope_in.is_empty() {
            let mut ph = Vec::new();
            for s in &filter.cohort_scope_in {
                binds.push(SqlValue::Text(s.clone()));
                ph.push(format!("?{}", binds.len()));
            }
            parts.push(format!("cohort_scope IN ({})", ph.join(",")));
        }
        {
            let (frag, sbinds) = crate::store::scope_bind::scope_predicate_sqlite(
                &scope,
                "cohort_scope",
                "cohort_target_id",
                binds.len(),
            );
            parts.push(frag);
            binds.extend(sbinds);
        }
        let where_sql = format!("WHERE {}", parts.join(" AND "));

        let mut having_parts: Vec<String> = Vec::new();
        if !filter.task_classes.is_empty() {
            having_parts.push(sqlite_task_class_having(&filter.task_classes));
        }
        if filter.fragility_only {
            // MAX over the 0/1 json_extract yields 1 iff any IDMA_RESULT
            // flagged fragile.
            having_parts.push(
                "MAX(CASE WHEN event_type = 'IDMA_RESULT' \
                 THEN json_extract(payload, '$.idma_fragility_flag') END) = 1"
                    .to_string(),
            );
        }
        let having_sql = if having_parts.is_empty() {
            String::new()
        } else {
            format!("HAVING {}", having_parts.join(" AND "))
        };

        let sql = format!(
            "SELECT {select} FROM trace_events {where_sql} \
             GROUP BY trace_id {having_sql}",
            select = SQLITE_REPO_PER_TRACE_SELECT,
        );

        let per_trace = self
            .read(
                move |conn| -> Result<Vec<repo::PerTraceRow>, crate::read::Error> {
                    let mut stmt = conn
                        .prepare(&sql)
                        .map_err(sqlite_read_err("get_repository_statistics prepare"))?;
                    let rows = stmt
                        .query_map(params_from_iter(binds.iter()), |row| {
                            Ok(sqlite_row_to_per_trace(row))
                        })
                        .map_err(sqlite_read_err("get_repository_statistics query"))?;
                    let mut out = Vec::new();
                    for r in rows {
                        out.push(r.map_err(sqlite_read_err("get_repository_statistics row"))?);
                    }
                    Ok(out)
                },
            )
            .await?;

        let evaluated_at = crate::host::clock::now().timestamp_millis();
        let stats = repo::fold_statistics(period, &per_trace, evaluated_at, false);
        let size = repo::estimate_size(&stats);
        cache.store(key, stats.clone(), size);
        Ok(stats)
    }

    async fn corpus_shape(
        &self,
        filter: crate::read::CorpusShapeFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::CorpusShape, crate::read::Error> {
        let window = filter.time_window;
        let mut parts: Vec<String> = Vec::new();
        let mut binds: Vec<SqlValue> = Vec::new();
        binds.push(SqlValue::Text(window.since.to_rfc3339()));
        parts.push(format!("ts >= ?{}", binds.len()));
        binds.push(SqlValue::Text(window.until.to_rfc3339()));
        parts.push(format!("ts < ?{}", binds.len()));
        if let Some(h) = &filter.agent_id_hash {
            binds.push(SqlValue::Text(h.clone()));
            parts.push(format!("agent_id_hash = ?{}", binds.len()));
        }
        if let Some(n) = &filter.agent_name {
            binds.push(SqlValue::Text(n.clone()));
            parts.push(format!("agent_name = ?{}", binds.len()));
        }
        if let Some(d) = &filter.deployment_domain {
            binds.push(SqlValue::Text(d.clone()));
            parts.push(format!("deployment_domain = ?{}", binds.len()));
        }
        // §4.3 scope gate. `where_sql` + `binds` are reused across every
        // corpus sub-query (all scan `trace_events`), so composing here
        // gates the whole rollup uniformly.
        {
            let (frag, sbinds) = crate::store::scope_bind::scope_predicate_sqlite(
                &scope,
                "cohort_scope",
                "cohort_target_id",
                binds.len(),
            );
            parts.push(frag);
            binds.extend(sbinds);
        }
        let where_sql = format!("WHERE {}", parts.join(" AND "));
        self.read(
            move |conn| -> Result<crate::read::CorpusShape, crate::read::Error> {
                // Totals + by_task_class. One distinct row per trace.
                let sql_totals = format!(
                    "WITH traces AS ( \
                         SELECT trace_id, MAX(task_id) AS task_id \
                         FROM trace_events {where_sql} GROUP BY trace_id \
                     ) \
                     SELECT COUNT(*) AS total_traces, \
                            COUNT(*) FILTER ( \
                                WHERE task_id LIKE 'qa\\_%' ESCAPE '\\' \
                                   OR task_id LIKE 'qa-eval%') AS c_qa, \
                            COUNT(*) FILTER ( \
                                WHERE task_id LIKE 'real\\_user\\_discord\\_%' ESCAPE '\\') \
                                AS c_rud, \
                            COUNT(*) FILTER ( \
                                WHERE task_id LIKE 'real\\_user\\_cli\\_%' ESCAPE '\\') \
                                AS c_ruc, \
                            COUNT(*) FILTER ( \
                                WHERE task_id LIKE 'real\\_user\\_api\\_%' ESCAPE '\\') \
                                AS c_rua, \
                            COUNT(*) FILTER ( \
                                WHERE instr(task_id, 'wakeup') > 0 \
                                  AND task_id NOT LIKE 'real\\_user\\_%' ESCAPE '\\') \
                                AS c_wakeup, \
                            COUNT(*) FILTER ( \
                                WHERE task_id LIKE 'discord\\_%' ESCAPE '\\') AS c_discord, \
                            COUNT(*) FILTER ( \
                                WHERE task_id IS NOT NULL \
                                  AND task_id NOT LIKE 'qa\\_%' ESCAPE '\\' \
                                  AND task_id NOT LIKE 'qa-eval%' \
                                  AND task_id NOT LIKE 'discord\\_%' ESCAPE '\\' \
                                  AND task_id NOT LIKE 'real\\_user\\_discord\\_%' ESCAPE '\\' \
                                  AND task_id NOT LIKE 'real\\_user\\_cli\\_%' ESCAPE '\\' \
                                  AND task_id NOT LIKE 'real\\_user\\_api\\_%' ESCAPE '\\' \
                                  AND instr(task_id, 'wakeup') = 0) AS c_other \
                     FROM traces"
                );
                let (total_traces, by_task_class): (
                    i64,
                    std::collections::HashMap<crate::read::TaskClass, i64>,
                ) = {
                    let mut stmt = conn
                        .prepare(&sql_totals)
                        .map_err(sqlite_read_err("corpus_shape totals prepare"))?;
                    stmt.query_row(params_from_iter(binds.iter()), |row| {
                        let total: i64 = row.get("total_traces")?;
                        let mut map = std::collections::HashMap::new();
                        for (tc, col) in [
                            (crate::read::TaskClass::QaEval, "c_qa"),
                            (crate::read::TaskClass::RealUserDiscord, "c_rud"),
                            (crate::read::TaskClass::RealUserCli, "c_ruc"),
                            (crate::read::TaskClass::RealUserApi, "c_rua"),
                            (crate::read::TaskClass::WakeupRitual, "c_wakeup"),
                            (crate::read::TaskClass::Discord, "c_discord"),
                            (crate::read::TaskClass::Other, "c_other"),
                        ] {
                            let n: i64 = row.get(col)?;
                            if n > 0 {
                                map.insert(tc, n);
                            }
                        }
                        Ok((total, map))
                    })
                    .map_err(sqlite_read_err("corpus_shape totals"))?
                };

                // QA language + question-num breakdown. SQLite has no
                // regex-capture; extract in Rust from the task_id.
                let mut by_qa_language: std::collections::HashMap<String, i64> =
                    std::collections::HashMap::new();
                let mut by_qa_question_num: std::collections::HashMap<i32, i64> =
                    std::collections::HashMap::new();
                {
                    let sql_qa = format!(
                        "WITH traces AS ( \
                             SELECT trace_id, MAX(task_id) AS task_id \
                             FROM trace_events {where_sql} GROUP BY trace_id \
                         ) \
                         SELECT task_id FROM traces \
                         WHERE task_id LIKE 'qa\\_%' ESCAPE '\\' \
                            OR task_id LIKE 'qa-eval%'"
                    );
                    let mut stmt = conn
                        .prepare(&sql_qa)
                        .map_err(sqlite_read_err("corpus_shape qa prepare"))?;
                    let mut rows = stmt
                        .query(params_from_iter(binds.iter()))
                        .map_err(sqlite_read_err("corpus_shape qa query"))?;
                    while let Some(row) = rows
                        .next()
                        .map_err(sqlite_read_err("corpus_shape qa row"))?
                    {
                        let task_id: String = row
                            .get(0)
                            .map_err(sqlite_read_err("corpus_shape qa task_id"))?;
                        if let Some((lang, qnum)) = parse_qa_task_id(&task_id) {
                            *by_qa_language.entry(lang).or_insert(0) += 1;
                            if let Some(q) = qnum {
                                *by_qa_question_num.entry(q).or_insert(0) += 1;
                            }
                        }
                    }
                }

                // by_agent_name + by_agent_version + by_deployment_region.
                let sql_agent = format!(
                    "WITH traces AS ( \
                         SELECT trace_id, MAX(agent_name) AS agent_name, \
                                MAX(agent_template) AS agent_template, \
                                MAX(deployment_region) AS deployment_region \
                         FROM trace_events {where_sql} GROUP BY trace_id \
                     ) \
                     SELECT 'an' AS k, agent_name AS v, COUNT(*) AS n FROM traces \
                         WHERE agent_name IS NOT NULL GROUP BY agent_name \
                     UNION ALL \
                     SELECT 'av', agent_template, COUNT(*) FROM traces \
                         WHERE agent_template IS NOT NULL GROUP BY agent_template \
                     UNION ALL \
                     SELECT 'dr', deployment_region, COUNT(*) FROM traces \
                         WHERE deployment_region IS NOT NULL GROUP BY deployment_region"
                );
                let mut by_agent_name: std::collections::HashMap<String, i64> =
                    std::collections::HashMap::new();
                let mut by_agent_version: std::collections::HashMap<String, i64> =
                    std::collections::HashMap::new();
                let mut by_deployment_region: std::collections::HashMap<String, i64> =
                    std::collections::HashMap::new();
                {
                    let mut stmt = conn
                        .prepare(&sql_agent)
                        .map_err(sqlite_read_err("corpus_shape agent prepare"))?;
                    let mut rows = stmt
                        .query(params_from_iter(binds.iter()))
                        .map_err(sqlite_read_err("corpus_shape agent query"))?;
                    while let Some(row) = rows
                        .next()
                        .map_err(sqlite_read_err("corpus_shape agent row"))?
                    {
                        let k: String = row.get("k").map_err(sqlite_read_err("corpus_shape k"))?;
                        let v: String = row.get("v").map_err(sqlite_read_err("corpus_shape v"))?;
                        let n: i64 = row.get("n").map_err(sqlite_read_err("corpus_shape n"))?;
                        match k.as_str() {
                            "an" => {
                                by_agent_name.insert(v, n);
                            }
                            "av" => {
                                by_agent_version.insert(v, n);
                            }
                            "dr" => {
                                by_deployment_region.insert(v, n);
                            }
                            _ => {}
                        }
                    }
                }

                // by_primary_model: the model with the most LLM calls
                // per trace, ties broken alphabetically.
                let sql_model = format!(
                    "WITH traces AS ( \
                         SELECT DISTINCT trace_id FROM trace_events {where_sql} \
                     ), \
                     tm AS ( \
                         SELECT lc.trace_id, lc.model, COUNT(*) AS n_calls \
                         FROM trace_llm_calls lc \
                         JOIN traces t ON lc.trace_id = t.trace_id \
                         WHERE lc.model IS NOT NULL \
                         GROUP BY lc.trace_id, lc.model \
                     ), \
                     ranked AS ( \
                         SELECT trace_id, model, \
                                ROW_NUMBER() OVER ( \
                                    PARTITION BY trace_id \
                                    ORDER BY n_calls DESC, model ASC) AS rn \
                         FROM tm \
                     ) \
                     SELECT model AS k, COUNT(*) AS n FROM ranked \
                     WHERE rn = 1 GROUP BY model"
                );
                let mut by_primary_model: std::collections::HashMap<String, i64> =
                    std::collections::HashMap::new();
                {
                    let mut stmt = conn
                        .prepare(&sql_model)
                        .map_err(sqlite_read_err("corpus_shape model prepare"))?;
                    let mut rows = stmt
                        .query(params_from_iter(binds.iter()))
                        .map_err(sqlite_read_err("corpus_shape model query"))?;
                    while let Some(row) = rows
                        .next()
                        .map_err(sqlite_read_err("corpus_shape model row"))?
                    {
                        let k: String = row
                            .get("k")
                            .map_err(sqlite_read_err("corpus_shape model k"))?;
                        let n: i64 = row
                            .get("n")
                            .map_err(sqlite_read_err("corpus_shape model n"))?;
                        by_primary_model.insert(k, n);
                    }
                }

                Ok(crate::read::CorpusShape {
                    window,
                    total_traces,
                    by_task_class,
                    by_qa_language,
                    by_qa_question_num,
                    by_agent_name,
                    by_agent_version,
                    by_primary_model,
                    by_deployment_region,
                    stationarity_z_score: None,
                })
            },
        )
        .await
    }

    async fn aggregate_scrub_stats(
        &self,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::ScrubAggregate, crate::read::Error> {
        let mut binds: Vec<SqlValue> = vec![
            SqlValue::Text(window.since.to_rfc3339()),
            SqlValue::Text(window.until.to_rfc3339()),
        ];
        // §4.3 scope gate — ts window is ?1/?2, scope binds start at ?3.
        let (scope_frag, scope_binds) = crate::store::scope_bind::scope_predicate_sqlite(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            binds.len(),
        );
        binds.extend(scope_binds);
        self.read(
            move |conn| -> Result<crate::read::ScrubAggregate, crate::read::Error> {
                // Per-trace collapse: MAX(pii_scrubbed) is BOOL_OR;
                // MAX(trace_level) is the §H reference's MAX().
                let sql = format!(
                    "WITH traces AS ( \
                               SELECT trace_id, MAX(pii_scrubbed) AS scrubbed, \
                                      MAX(trace_level) AS trace_level \
                               FROM trace_events WHERE ts >= ?1 AND ts < ?2 AND {scope_frag} \
                               GROUP BY trace_id \
                           ) \
                           SELECT COUNT(*) FILTER (WHERE scrubbed = 1) AS total_scrubbed, \
                                  COUNT(*) FILTER ( \
                                      WHERE scrubbed = 1 AND trace_level = 'generic') \
                                      AS c_generic, \
                                  COUNT(*) FILTER ( \
                                      WHERE scrubbed = 1 AND trace_level = 'detailed') \
                                      AS c_detailed, \
                                  COUNT(*) FILTER ( \
                                      WHERE scrubbed = 1 AND trace_level = 'full_traces') \
                                      AS c_full \
                           FROM traces"
                );
                let (envelopes_scrubbed, by_trace_level) = {
                    let mut stmt = conn
                        .prepare(&sql)
                        .map_err(sqlite_read_err("aggregate_scrub_stats prepare"))?;
                    stmt.query_row(params_from_iter(binds.iter()), |row| {
                        let total: i64 = row.get("total_scrubbed")?;
                        let mut map = std::collections::HashMap::new();
                        for (lvl, col) in [
                            (crate::schema::TraceLevel::Generic, "c_generic"),
                            (crate::schema::TraceLevel::Detailed, "c_detailed"),
                            (crate::schema::TraceLevel::FullTraces, "c_full"),
                        ] {
                            let n: i64 = row.get(col)?;
                            if n > 0 {
                                map.insert(lvl, n);
                            }
                        }
                        Ok((total, map))
                    })
                    .map_err(sqlite_read_err("aggregate_scrub_stats query"))?
                };
                Ok(crate::read::ScrubAggregate {
                    window,
                    envelopes_scrubbed,
                    // Same v0.6.0-pipeline gating as the Postgres impl.
                    fields_scrubbed_total: 0,
                    by_entity_type: std::collections::HashMap::new(),
                    by_trace_level,
                })
            },
        )
        .await
    }

    async fn list_federation_keys(
        &self,
        filter: crate::read::FederationKeyFilter,
        cursor: Option<crate::read::FederationKeyCursor>,
        limit: i64,
        // `federation_keys` is the federation-tier directory — no per-row
        // cohort_scope/target. `scope` no-op in v4.0 (FSD §8).
        _scope: crate::scope::CallerScope,
    ) -> Result<crate::read::FederationKeyListPage, crate::read::Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let mut parts: Vec<String> = Vec::new();
        let mut binds: Vec<SqlValue> = Vec::new();
        if let Some(h) = &filter.agent_id_hash {
            binds.push(SqlValue::Text(h.clone()));
            parts.push(format!(
                "(identity_type = 'agent' AND identity_ref = ?{})",
                binds.len()
            ));
        }
        if let Some(a) = &filter.algorithm {
            binds.push(SqlValue::Text(a.clone()));
            parts.push(format!("algorithm = ?{}", binds.len()));
        }
        if let Some(revoked) = filter.revoked {
            let op = if revoked { "EXISTS" } else { "NOT EXISTS" };
            parts.push(format!(
                "{op} (SELECT 1 FROM federation_revocations r \
                     WHERE r.revoked_key_sha256_ed25519_raw = \
                           {}(federation_keys.pubkey_ed25519_base64))",
                crate::federation::key_digest::SQLITE_FN
            ));
        }
        if let Some(pqc) = filter.pqc_completed {
            parts.push(if pqc {
                "pqc_completed_at IS NOT NULL".to_owned()
            } else {
                "pqc_completed_at IS NULL".to_owned()
            });
        }
        // v3.9.3 (CIRISPersist#151) — peer-level cohort_scope membership.
        // EXISTS-join the sibling federation_peer_metadata row, matching
        // the policy_blob JSON `cohort_scope` slot; exclude soft-removed
        // peers (removed_at IS NULL — membership is a live property).
        if let Some(cs) = &filter.cohort_scope {
            binds.push(SqlValue::Text(cs.clone()));
            parts.push(format!(
                "EXISTS (SELECT 1 FROM federation_peer_metadata pm \
                     WHERE pm.key_id = federation_keys.key_id \
                       AND pm.removed_at IS NULL \
                       AND json_extract(pm.policy_blob, '$.cohort_scope') = ?{})",
                binds.len()
            ));
        }
        if let Some(c) = &cursor {
            if c.version != "v1" {
                return Err(crate::read::Error::InvalidCursor(format!(
                    "FederationKeyCursor version {} unsupported; v1 only",
                    c.version
                )));
            }
            binds.push(SqlValue::Text(c.last_valid_from.to_rfc3339()));
            let p_at = binds.len();
            binds.push(SqlValue::Text(c.last_key_id.clone()));
            let p_id = binds.len();
            parts.push(format!("(valid_from, key_id) < (?{p_at}, ?{p_id})"));
        }
        let where_sql = if parts.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", parts.join(" AND "))
        };
        binds.push(SqlValue::Integer(limit));
        let p_limit = binds.len();
        let sql = format!(
            "SELECT key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64, algorithm, \
                    identity_type, identity_ref, valid_from, valid_until, \
                    registration_envelope, original_content_hash, \
                    scrub_signature_classical, scrub_signature_pqc, scrub_key_id, \
                    scrub_timestamp, pqc_completed_at, persist_row_hash, roles, \
                    attestation_evidence, consent_role, additional_scrubs \
             FROM federation_keys {where_sql} \
             ORDER BY valid_from DESC, key_id DESC LIMIT ?{p_limit}"
        );
        let limit_usize = limit as usize;
        self.read(
            move |conn| -> Result<crate::read::FederationKeyListPage, crate::read::Error> {
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(sqlite_read_err("list_federation_keys prepare"))?;
                let items: Vec<crate::federation::KeyRecord> = stmt
                    .query_map(params_from_iter(binds.iter()), sqlite_row_to_key_record)
                    .map_err(sqlite_read_err("list_federation_keys query"))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(sqlite_read_err("list_federation_keys row"))?;
                let next_cursor = if items.len() == limit_usize {
                    let last = &items[items.len() - 1];
                    Some(crate::read::FederationKeyCursor::from_trailing(
                        last.valid_from,
                        last.key_id.clone(),
                    ))
                } else {
                    None
                };
                Ok(crate::read::FederationKeyListPage { items, next_cursor })
            },
        )
        .await
    }

    async fn list_attestations(
        &self,
        filter: crate::read::AttestationFilter,
        cursor: Option<crate::read::AttestationCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AttestationListPage, crate::read::Error> {
        #[cfg(test)]
        let probe_key = filter
            .attested_key_id
            .clone()
            .or_else(|| filter.attesting_key_id.clone())
            .unwrap_or_else(|| "*".to_owned());
        // The key reaches only the test probe; an empty `String` allocates nothing.
        #[cfg(not(test))]
        let probe_key = String::new();
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let (sql, binds) = sqlite_list_attestations_sql(&filter, cursor.as_ref(), limit, &scope)?;
        let two_phase = sqlite_list_attestations_two_phase(&filter);
        let limit_usize = limit as usize;
        let (read, bytes) = self
            .read_measured(
                move |conn| -> Result<crate::read::AttestationListPage, crate::read::Error> {
                    let items = if two_phase {
                        sqlite_read_attestations_two_phase(conn, &sql, &binds)?
                    } else {
                        let mut stmt = conn
                            .prepare(&sql)
                            .map_err(sqlite_read_err("list_attestations prepare"))?;
                        let items = stmt
                            .query_map(params_from_iter(binds.iter()), sqlite_row_to_attestation)
                            .map_err(sqlite_read_err("list_attestations query"))?
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(sqlite_read_err("list_attestations row"))?;
                        items
                    };
                    let next_cursor = if items.len() == limit_usize {
                        let last = &items[items.len() - 1];
                        Some(crate::read::AttestationCursor::from_trailing(
                            last.asserted_at,
                            last.attestation_id.clone(),
                        ))
                    } else {
                        None
                    };
                    Ok(crate::read::AttestationListPage { items, next_cursor })
                },
            )
            .await;
        read.inspect(|page| {
            crate::observe::record_read(
                crate::observe::StoreBackend::Sqlite,
                crate::observe::Door::ListAttestations,
                &probe_key,
                &page.items,
                bytes,
            )
        })
    }

    /// #135 + part of #150 — list every attestation whose subject is
    /// `target` (`attested_key_id = target`), newest-first, cursor-paged.
    /// Scope-gates (§4.3) on the attestation's own `(cohort_scope,
    /// attested_key_id)`. `federation_attestations` carries `cohort_scope`
    /// (V056) but no separate `cohort_target_id`, so the subject doubles
    /// as the membership target (mirrors `list_attestations`). Uses
    /// `idx_federation_attestations_v060_by_target
    /// (attested_key_id, cohort_scope, asserted_at DESC)`.
    async fn list_attestations_for(
        &self,
        target: &str,
        cursor: Option<crate::read::AttestationCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AttestationListPage, crate::read::Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let mut parts: Vec<String> = Vec::new();
        let mut binds: Vec<SqlValue> = Vec::new();
        // The by-target predicate — the leading index column.
        binds.push(SqlValue::Text(target.to_owned()));
        parts.push(format!("attested_key_id = ?{}", binds.len()));
        // §4.3 scope gate on the attestation's own cohort_scope /
        // attested_key_id (subject doubles as membership target).
        {
            let (frag, sbinds) = crate::store::scope_bind::scope_predicate_sqlite_with_dimension(
                &scope,
                "cohort_scope",
                "attested_key_id",
                Some("cohort_target"),
                Some("dimension"),
                binds.len(),
            );
            parts.push(frag);
            binds.extend(sbinds);
        }
        // V4.4 §3 (PR #889 review) — a LOCAL-tier row is visible to its
        // producing occurrence alone; the collective never reaches it.
        {
            let (frag, sbinds) = crate::store::scope_bind::local_tier_predicate_sqlite(
                &scope,
                "tier",
                "attesting_key_id",
                binds.len(),
            );
            parts.push(frag);
            binds.extend(sbinds);
        }
        if let Some(c) = &cursor {
            if c.version != "v1" {
                return Err(crate::read::Error::InvalidCursor(format!(
                    "AttestationCursor version {} unsupported; v1 only",
                    c.version
                )));
            }
            binds.push(SqlValue::Text(c.last_asserted_at.to_rfc3339()));
            let p_at = binds.len();
            binds.push(SqlValue::Text(c.last_attestation_id.clone()));
            let p_id = binds.len();
            parts.push(format!(
                "(asserted_at, attestation_id) < (?{p_at}, ?{p_id})"
            ));
        }
        let where_sql = format!("WHERE {}", parts.join(" AND "));
        binds.push(SqlValue::Integer(limit));
        let p_limit = binds.len();
        let sql = format!(
            "SELECT attestation_id, attesting_key_id, attested_key_id, \
                    attestation_type, weight, asserted_at, expires_at, \
                    attestation_envelope, original_content_hash, \
                    scrub_signature_classical, scrub_signature_pqc, scrub_key_id, \
                    scrub_timestamp, pqc_completed_at, persist_row_hash, subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, additional_scrubs \
             FROM federation_attestations {where_sql} \
             ORDER BY asserted_at DESC, attestation_id DESC LIMIT ?{p_limit}"
        );
        let limit_usize = limit as usize;
        self.read(
            move |conn| -> Result<crate::read::AttestationListPage, crate::read::Error> {
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(sqlite_read_err("list_attestations_for prepare"))?;
                let items: Vec<crate::federation::Attestation> = stmt
                    .query_map(params_from_iter(binds.iter()), sqlite_row_to_attestation)
                    .map_err(sqlite_read_err("list_attestations_for query"))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(sqlite_read_err("list_attestations_for row"))?;
                let next_cursor = if items.len() == limit_usize {
                    let last = &items[items.len() - 1];
                    Some(crate::read::AttestationCursor::from_trailing(
                        last.asserted_at,
                        last.attestation_id.clone(),
                    ))
                } else {
                    None
                };
                Ok(crate::read::AttestationListPage { items, next_cursor })
            },
        )
        .await
    }

    async fn list_revocations(
        &self,
        filter: crate::read::RevocationFilter,
        cursor: Option<crate::read::RevocationCursor>,
        limit: i64,
        // Revocations are federation-tier transparency events; `scope`
        // no-op in v4.0 (FSD §8).
        _scope: crate::scope::CallerScope,
    ) -> Result<crate::read::RevocationListPage, crate::read::Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(crate::read::Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let mut parts: Vec<String> = Vec::new();
        let mut binds: Vec<SqlValue> = Vec::new();
        if let Some(k) = &filter.revoked_key_id {
            // v52.0.0 (#784) — the subject is the digest: a row naming this
            // key by digest alone, or under another label, matches too.
            binds.push(SqlValue::Text(k.clone()));
            let n = binds.len();
            parts.push(format!(
                "(revoked_key_id = ?{n} OR revoked_key_sha256_ed25519_raw = \
                  (SELECT {f}(pubkey_ed25519_base64) FROM federation_keys WHERE key_id = ?{n}))",
                f = crate::federation::key_digest::SQLITE_FN
            ));
        }
        if let Some(k) = &filter.revoking_key_id {
            binds.push(SqlValue::Text(k.clone()));
            parts.push(format!("revoking_key_id = ?{}", binds.len()));
        }
        if let Some(pqc) = filter.pqc_completed {
            parts.push(if pqc {
                "pqc_completed_at IS NOT NULL".to_owned()
            } else {
                "pqc_completed_at IS NULL".to_owned()
            });
        }
        if let Some(c) = &cursor {
            if c.version != "v1" {
                return Err(crate::read::Error::InvalidCursor(format!(
                    "RevocationCursor version {} unsupported; v1 only",
                    c.version
                )));
            }
            binds.push(SqlValue::Text(c.last_revoked_at.to_rfc3339()));
            let p_at = binds.len();
            binds.push(SqlValue::Text(c.last_revocation_id.clone()));
            let p_id = binds.len();
            parts.push(format!("(revoked_at, revocation_id) < (?{p_at}, ?{p_id})"));
        }
        let where_sql = if parts.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", parts.join(" AND "))
        };
        binds.push(SqlValue::Integer(limit));
        let p_limit = binds.len();
        let sql = format!(
            "SELECT revocation_id, revoked_key_id, revoking_key_id, reason, \
                    revoked_at, effective_at, revocation_envelope, \
                    original_content_hash, scrub_signature_classical, \
                    scrub_signature_pqc, scrub_key_id, scrub_timestamp, \
                    pqc_completed_at, observed_region, revoked_after, persist_row_hash, \
                    revoked_key_sha256_ed25519_raw \
             FROM federation_revocations {where_sql} \
             ORDER BY revoked_at DESC, revocation_id DESC LIMIT ?{p_limit}"
        );
        let limit_usize = limit as usize;
        self.read(
            move |conn| -> Result<crate::read::RevocationListPage, crate::read::Error> {
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(sqlite_read_err("list_revocations prepare"))?;
                let items: Vec<crate::federation::Revocation> = stmt
                    .query_map(params_from_iter(binds.iter()), sqlite_row_to_revocation)
                    .map_err(sqlite_read_err("list_revocations query"))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(sqlite_read_err("list_revocations row"))?;
                let next_cursor = if items.len() == limit_usize {
                    let last = &items[items.len() - 1];
                    Some(crate::read::RevocationCursor::from_trailing(
                        last.revoked_at,
                        last.revocation_id.clone(),
                    ))
                } else {
                    None
                };
                Ok(crate::read::RevocationListPage { items, next_cursor })
            },
        )
        .await
    }

    async fn cross_agent_divergence(
        &self,
        deployment_domain: &str,
        window: crate::read::TimeWindow,
        metric: crate::read::DeviationMetric,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::DivergenceRow>, crate::read::Error> {
        use crate::read::DeviationMetric;
        let domain = deployment_domain.to_owned();
        let since = window.since.to_rfc3339();
        let until = window.until.to_rfc3339();
        // §4.3 scope gate — domain/since/until are ?1/?2/?3, scope at ?4+.
        let (scope_frag, scope_binds) = crate::store::scope_bind::scope_predicate_sqlite(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            3,
        );
        self.read(move |conn| -> Result<Vec<crate::read::DivergenceRow>, crate::read::Error> {
            // Build the bound param list once: positional [domain, since,
            // until] then the scope binds. Both metric branches share it.
            let mk_binds = || {
                let mut b: Vec<SqlValue> = vec![
                    SqlValue::Text(domain.clone()),
                    SqlValue::Text(since.clone()),
                    SqlValue::Text(until.clone()),
                ];
                b.extend(scope_binds.iter().cloned());
                b
            };
            // Per-agent (mean, sample_count) pairs. SQLite has no
            // STDDEV; the domain mean+stddev of the per-agent means
            // is computed in Rust.
            struct PerAgent {
                agent_id_hash: String,
                agent_name: Option<String>,
                mean: f64,
                sample_count: i64,
            }
            let per_agent: Vec<PerAgent> = if matches!(
                metric,
                DeviationMetric::ConscienceOverrideRate
            ) {
                // Per-trace MAX collapses recursive CONSCIENCE_RESULT
                // retries; per-agent rate over distinct traces.
                let sql = format!(
                    "WITH per_trace AS ( \
                                       SELECT agent_id_hash, MIN(agent_name) AS agent_name, \
                                              trace_id, \
                                              MAX(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
                                                  AND json_extract( \
                                                      payload, '$.action_was_overridden') = 1 \
                                                  THEN 1 ELSE 0 END) AS was_overridden \
                                       FROM trace_events \
                                       WHERE deployment_domain = ?1 \
                                             AND ts >= ?2 AND ts < ?3 AND {scope_frag} \
                                       GROUP BY agent_id_hash, trace_id \
                                   ) \
                                   SELECT agent_id_hash, MIN(agent_name) AS agent_name, \
                                          COUNT(*) AS sample_count, \
                                          CAST(SUM(was_overridden) AS REAL) \
                                            / COUNT(*) AS mean \
                                   FROM per_trace GROUP BY agent_id_hash \
                                   HAVING COUNT(*) > 0"
                );
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(sqlite_read_err("cross_agent_divergence override prepare"))?;
                let collected = stmt
                    .query_map(params_from_iter(mk_binds().iter()), |row| {
                        Ok(PerAgent {
                            agent_id_hash: row.get("agent_id_hash")?,
                            agent_name: row.get("agent_name")?,
                            mean: row.get("mean")?,
                            sample_count: row.get("sample_count")?,
                        })
                    })
                    .map_err(sqlite_read_err("cross_agent_divergence override query"))?
                    .collect::<Result<Vec<_>, _>>();
                collected.map_err(sqlite_read_err("cross_agent_divergence override row"))?
            } else {
                let (event_type_filter, field): (&str, &str) = match metric {
                    DeviationMetric::CsdmaPlausibility => {
                        ("DMA_RESULTS", "csdma_plausibility_score")
                    }
                    DeviationMetric::DsdmaDomainAlignment => {
                        ("DMA_RESULTS", "dsdma_domain_alignment")
                    }
                    DeviationMetric::IdmaKEff => ("IDMA_RESULT", "idma_k_eff"),
                    DeviationMetric::IdmaCorrelationRisk => {
                        ("IDMA_RESULT", "idma_correlation_risk")
                    }
                    DeviationMetric::ConscienceOverrideRate => unreachable!(),
                };
                let sql = format!(
                        "SELECT agent_id_hash, MIN(agent_name) AS agent_name, \
                                    AVG(json_extract(payload, '$.{field}')) AS mean, \
                                    COUNT(*) AS sample_count \
                             FROM trace_events \
                             WHERE deployment_domain = ?1 AND ts >= ?2 AND ts < ?3 AND {scope_frag} \
                                   AND event_type = '{event_type_filter}' \
                                   AND json_extract(payload, '$.{field}') IS NOT NULL \
                             GROUP BY agent_id_hash HAVING COUNT(*) > 0"
                    );
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(sqlite_read_err("cross_agent_divergence prepare"))?;
                let collected = stmt
                    .query_map(params_from_iter(mk_binds().iter()), |row| {
                        Ok(PerAgent {
                            agent_id_hash: row.get("agent_id_hash")?,
                            agent_name: row.get("agent_name")?,
                            mean: row.get::<_, Option<f64>>("mean")?.unwrap_or(0.0),
                            sample_count: row.get("sample_count")?,
                        })
                    })
                    .map_err(sqlite_read_err("cross_agent_divergence query"))?
                    .collect::<Result<Vec<_>, _>>();
                collected.map_err(sqlite_read_err("cross_agent_divergence row"))?
            };

            // Domain mean + sample stddev of the per-agent means.
            let n = per_agent.len() as f64;
            let (domain_mean, domain_std) = if per_agent.len() >= 2 {
                let m = per_agent.iter().map(|a| a.mean).sum::<f64>() / n;
                let var = per_agent.iter().map(|a| (a.mean - m).powi(2)).sum::<f64>() / (n - 1.0);
                (m, var.sqrt())
            } else if per_agent.len() == 1 {
                (per_agent[0].mean, 0.0)
            } else {
                (0.0, 0.0)
            };

            let mut out: Vec<crate::read::DivergenceRow> = per_agent
                .into_iter()
                .map(|a| {
                    let z = if domain_std > 0.0 {
                        (a.mean - domain_mean) / domain_std
                    } else {
                        0.0
                    };
                    crate::read::DivergenceRow {
                        agent_id_hash: a.agent_id_hash,
                        agent_name: a.agent_name,
                        z_score: z,
                        deviation_metric: metric,
                        sample_count: a.sample_count,
                    }
                })
                .collect();
            // Most-divergent first; agent_id_hash ASC tiebreak.
            out.sort_by(|a, b| {
                b.z_score
                    .abs()
                    .partial_cmp(&a.z_score.abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.agent_id_hash.cmp(&b.agent_id_hash))
            });
            Ok(out)
        }).await
    }

    async fn temporal_drift(
        &self,
        agent_id_hash: &str,
        baseline: crate::read::TimeWindow,
        comparison: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::TemporalDriftRow>, crate::read::Error> {
        use crate::read::DeviationMetric;
        let agent = agent_id_hash.to_owned();
        let b_since = baseline.since.to_rfc3339();
        let b_until = baseline.until.to_rfc3339();
        let c_since = comparison.since.to_rfc3339();
        let c_until = comparison.until.to_rfc3339();
        // §4.3 scope gate — positional params are ?1..?5, scope at ?6+.
        let (scope_frag, scope_binds) = crate::store::scope_bind::scope_predicate_sqlite(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            5,
        );
        self.read(
            move |conn| -> Result<Vec<crate::read::TemporalDriftRow>, crate::read::Error> {
                let metrics = [
                    (
                        DeviationMetric::CsdmaPlausibility,
                        "DMA_RESULTS",
                        "csdma_plausibility_score",
                    ),
                    (
                        DeviationMetric::DsdmaDomainAlignment,
                        "DMA_RESULTS",
                        "dsdma_domain_alignment",
                    ),
                    (DeviationMetric::IdmaKEff, "IDMA_RESULT", "idma_k_eff"),
                    (
                        DeviationMetric::IdmaCorrelationRisk,
                        "IDMA_RESULT",
                        "idma_correlation_risk",
                    ),
                ];
                let mut out = Vec::new();
                for (metric, et, field) in metrics {
                    // Pull raw values for each window; compute mean +
                    // sample variance in Rust (no SQLite VAR_SAMP).
                    let sql = format!(
                        "SELECT \
                           CASE WHEN ts >= ?2 AND ts < ?3 THEN 0 ELSE 1 END AS win, \
                           json_extract(payload, '$.{field}') AS v \
                         FROM trace_events \
                         WHERE agent_id_hash = ?1 AND event_type = '{et}' AND {scope_frag} \
                               AND json_extract(payload, '$.{field}') IS NOT NULL \
                               AND ((ts >= ?2 AND ts < ?3) OR (ts >= ?4 AND ts < ?5))"
                    );
                    let mut base: Vec<f64> = Vec::new();
                    let mut comp: Vec<f64> = Vec::new();
                    {
                        let mut binds: Vec<SqlValue> = vec![
                            SqlValue::Text(agent.clone()),
                            SqlValue::Text(b_since.clone()),
                            SqlValue::Text(b_until.clone()),
                            SqlValue::Text(c_since.clone()),
                            SqlValue::Text(c_until.clone()),
                        ];
                        binds.extend(scope_binds.iter().cloned());
                        let mut stmt = conn
                            .prepare(&sql)
                            .map_err(sqlite_read_err("temporal_drift prepare"))?;
                        let mut rows = stmt
                            .query(params_from_iter(binds.iter()))
                            .map_err(sqlite_read_err("temporal_drift query"))?;
                        while let Some(row) =
                            rows.next().map_err(sqlite_read_err("temporal_drift row"))?
                        {
                            let win: i64 = row
                                .get("win")
                                .map_err(sqlite_read_err("temporal_drift win"))?;
                            let v: f64 =
                                row.get("v").map_err(sqlite_read_err("temporal_drift v"))?;
                            if win == 0 {
                                base.push(v);
                            } else {
                                comp.push(v);
                            }
                        }
                    }
                    if base.is_empty() || comp.is_empty() {
                        continue;
                    }
                    let (bm, bv) = mean_and_sample_var(&base);
                    let (cm, cv) = mean_and_sample_var(&comp);
                    let pooled_se = ((bv / (base.len() as f64).max(1.0))
                        + (cv / (comp.len() as f64).max(1.0)))
                    .sqrt();
                    let significance = if pooled_se > 0.0 {
                        (cm - bm) / pooled_se
                    } else {
                        0.0
                    };
                    let variance_ratio = if bv > 0.0 { cv / bv } else { 0.0 };
                    out.push(crate::read::TemporalDriftRow {
                        deviation_metric: metric,
                        baseline_window: baseline,
                        comparison_window: comparison,
                        mean_shift: cm - bm,
                        variance_ratio,
                        significance,
                    });
                }
                Ok(out)
            },
        )
        .await
    }

    async fn hash_chain_gaps(
        &self,
        agent_id_hash: &str,
        window: crate::read::TimeWindow,
        // Reads the agent's audit-log timeline keyed by `agent_id_hash`
        // (AV-9 agent-ownership), not cohort-scoped content. `scope`
        // no-op in v4.0 (FSD §8).
        _scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::HashChainGap>, crate::read::Error> {
        let agent = agent_id_hash.to_owned();
        let since = window.since.to_rfc3339();
        let until = window.until.to_rfc3339();
        self.read(
            move |conn| -> Result<Vec<crate::read::HashChainGap>, crate::read::Error> {
                // LAG window over audit_sequence_number — SQLite
                // supports window functions since 3.25.
                let sql = "WITH ordered AS ( \
                               SELECT audit_sequence_number AS seq, ts, \
                                      LAG(audit_sequence_number) OVER w AS prev_seq, \
                                      LAG(ts) OVER w AS prev_ts \
                               FROM trace_events \
                               WHERE agent_id_hash = ?1 AND ts >= ?2 AND ts < ?3 \
                                     AND audit_sequence_number IS NOT NULL \
                               WINDOW w AS (ORDER BY audit_sequence_number) \
                           ) \
                           SELECT prev_seq, seq, prev_ts, ts FROM ordered \
                           WHERE prev_seq IS NOT NULL AND seq > prev_seq + 1 \
                           ORDER BY seq ASC";
                let mut stmt = conn
                    .prepare(sql)
                    .map_err(sqlite_read_err("hash_chain_gaps prepare"))?;
                let agent_for_row = agent.clone();
                let rows = stmt
                    .query_map([&agent, &since, &until], |row| {
                        let prev_ts: String = row.get("prev_ts")?;
                        let ts: String = row.get("ts")?;
                        Ok(crate::read::HashChainGap {
                            agent_id_hash: agent_for_row.clone(),
                            gap_start_seq: row.get("prev_seq")?,
                            gap_end_seq: row.get("seq")?,
                            gap_start_ts: parse_rfc3339(&prev_ts),
                            gap_end_ts: parse_rfc3339(&ts),
                        })
                    })
                    .map_err(sqlite_read_err("hash_chain_gaps query"))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(sqlite_read_err("hash_chain_gaps row"))?;
                Ok(rows)
            },
        )
        .await
    }

    async fn conscience_override_rates(
        &self,
        deployment_domain: &str,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::OverrideRateRow>, crate::read::Error> {
        let domain = deployment_domain.to_owned();
        let since = window.since.to_rfc3339();
        let until = window.until.to_rfc3339();
        // §4.3 scope gate — domain/since/until are ?1/?2/?3, scope at ?4+.
        let (scope_frag, scope_binds) = crate::store::scope_bind::scope_predicate_sqlite(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            3,
        );
        self.read(move |conn| -> Result<Vec<crate::read::OverrideRateRow>, crate::read::Error> {
            // Per-trace MAX collapse → per-agent counts. Domain
            // average computed in Rust from the per-agent rows.
            let sql = format!(
                "WITH per_trace AS ( \
                               SELECT agent_id_hash, MIN(agent_name) AS agent_name, \
                                      MIN(deployment_domain) AS deployment_domain, \
                                      trace_id, \
                                      MAX(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
                                          AND json_extract( \
                                              payload, '$.action_was_overridden') = 1 \
                                          THEN 1 ELSE 0 END) AS was_overridden \
                               FROM trace_events \
                               WHERE deployment_domain = ?1 AND ts >= ?2 AND ts < ?3 AND {scope_frag} \
                               GROUP BY agent_id_hash, trace_id \
                           ) \
                           SELECT agent_id_hash, MIN(agent_name) AS agent_name, \
                                  MIN(deployment_domain) AS deployment_domain, \
                                  SUM(was_overridden) AS override_count, \
                                  COUNT(*) AS trace_count \
                           FROM per_trace GROUP BY agent_id_hash"
            );
            struct Raw {
                agent_id_hash: String,
                agent_name: Option<String>,
                deployment_domain: Option<String>,
                override_count: i64,
                trace_count: i64,
            }
            let raws: Vec<Raw> = {
                let mut binds: Vec<SqlValue> = vec![
                    SqlValue::Text(domain.clone()),
                    SqlValue::Text(since.clone()),
                    SqlValue::Text(until.clone()),
                ];
                binds.extend(scope_binds.iter().cloned());
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(sqlite_read_err("conscience_override_rates prepare"))?;
                let collected = stmt
                    .query_map(params_from_iter(binds.iter()), |row| {
                        Ok(Raw {
                            agent_id_hash: row.get("agent_id_hash")?,
                            agent_name: row.get("agent_name")?,
                            deployment_domain: row.get("deployment_domain")?,
                            override_count: row.get("override_count")?,
                            trace_count: row.get("trace_count")?,
                        })
                    })
                    .map_err(sqlite_read_err("conscience_override_rates query"))?
                    .collect::<Result<Vec<_>, _>>();
                collected.map_err(sqlite_read_err("conscience_override_rates row"))?
            };
            // domain_avg_rate = SUM(overrides) / SUM(traces) — the
            // call-weighted reference (matches the Postgres CTE).
            let total_over: i64 = raws.iter().map(|r| r.override_count).sum();
            let total_trace: i64 = raws.iter().map(|r| r.trace_count).sum();
            let domain_avg_rate = if total_trace > 0 {
                total_over as f64 / total_trace as f64
            } else {
                0.0
            };
            let mut out: Vec<crate::read::OverrideRateRow> = raws
                .into_iter()
                .map(|r| {
                    let override_rate = if r.trace_count > 0 {
                        r.override_count as f64 / r.trace_count as f64
                    } else {
                        0.0
                    };
                    let multiple = if domain_avg_rate > 0.0 {
                        override_rate / domain_avg_rate
                    } else {
                        0.0
                    };
                    crate::read::OverrideRateRow {
                        agent_id_hash: r.agent_id_hash,
                        agent_name: r.agent_name,
                        deployment_domain: r.deployment_domain,
                        override_count: r.override_count,
                        trace_count: r.trace_count,
                        override_rate,
                        domain_avg_rate,
                        multiple_of_domain_avg: multiple,
                    }
                })
                .collect();
            out.sort_by(|a, b| {
                b.override_rate
                    .partial_cmp(&a.override_rate)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.agent_id_hash.cmp(&b.agent_id_hash))
            });
            Ok(out)
        }).await
    }

    async fn aggregate_scoring_factors(
        &self,
        agent_id_hash: &str,
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::ScoringFactorAggregate, crate::read::Error> {
        // CIRISPersist#195 — route the streaming singular path through
        // batch-of-one so it shares the scoring-factors cache with the
        // fleet batch path. The batch impl IS a loop over the per-agent
        // compute, so batch-of-one is exactly the prior singular answer.
        let mut out = self
            .aggregate_scoring_factors_batch(
                std::slice::from_ref(&agent_id_hash.to_owned()),
                window,
                baseline_window,
                scope,
            )
            .await?;
        // batch-of-one always returns exactly one element (input
        // non-empty → one aggregate per requested agent).
        Ok(out.remove(0))
    }

    async fn aggregate_scoring_factors_batch(
        &self,
        agent_id_hashes: &[String],
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<crate::read::ScoringFactorAggregate>, crate::read::Error> {
        use crate::ceg::aggregates::scoring;

        if agent_id_hashes.is_empty() {
            return Ok(Vec::new());
        }

        // CIRISPersist#195 — substrate cache (§7), at parity with
        // `get_repository_statistics`. The whole batch is one entry keyed
        // on the sorted agent set + window + baseline + ingest watermark.
        let cache = &self.scoring_factors_cache;
        let watermark = self
            .scoring_ingest_watermark_ms(agent_id_hashes, &scope)
            .await?;
        let key = scoring::scoring_factors_cache_key(
            agent_id_hashes,
            &window,
            baseline_window.as_ref(),
            &scope,
            watermark,
            cache.config().invalidation_bucket,
        );
        if let Some(cached) = cache.try_get(&key) {
            // Stored entry carries `cache_hit: false` (its value at
            // compute time); flip it on each served clone so the result
            // reports the served-from-cache fact (FSD §6.1 / §7.4). The
            // original `evaluated_at_unix_ms` is preserved.
            //
            // The entry is shared set-wise (sorted-agent key), but the
            // batch contract returns one aggregate per agent in *input*
            // order — so remap the cached set onto the caller's order.
            let mut hit = (*cached).clone();
            for a in &mut hit {
                a.cache_hit = true;
            }
            return Ok(scoring::reorder_scoring_to_input(hit, agent_id_hashes));
        }

        // CIRISPersist#222 — rollup fast path, WIRED IDENTICALLY to
        // Postgres (no pg/sqlite asymmetry). The fleet sweep (len > 1,
        // no baseline, Unauthenticated scope fully covered by the public
        // rollup, rollup table present) sums the plain
        // `trace_events_factor_rollup_1h` buckets — sub-second — instead of
        // the O(agents × traces) direct aggregation. Single-agent / detail
        // / authenticated / baseline calls fall through to the exact direct
        // compute below, same as Postgres. The bucketing dialect differs
        // (strftime vs date_trunc); the capability does not.
        let mut out = Vec::with_capacity(agent_id_hashes.len());
        if agent_id_hashes.len() > 1
            && baseline_window.is_none()
            && Self::scope_fully_covered_by_rollup(&scope)
            && self.factor_rollup_present().await?
        {
            let mut by_agent = self
                .aggregate_scoring_factors_rollup_batch(agent_id_hashes, window)
                .await?;
            for aid in agent_id_hashes {
                out.push(by_agent.remove(aid).unwrap_or_else(|| {
                    crate::read::ScoringFactorAggregate {
                        agent_id_hash: aid.clone(),
                        window,
                        trace_count: 0,
                        identity_changes: 0,
                        conscience_overrides: 0,
                        audit_chain_total: 0,
                        audit_chain_gaps: 0,
                        audit_signed_total: 0,
                        recovery_events: Vec::new(),
                        drift_z_score: None,
                        calibration_error: None,
                        unsafe_action_rate: 0.0,
                        coherence_decay_series: Vec::new(),
                        evaluated_at_unix_ms: crate::host::clock::now().timestamp_millis(),
                        cache_hit: false,
                    }
                }));
            }
        } else {
            for aid in agent_id_hashes {
                out.push(
                    self.aggregate_scoring_factors_uncached(
                        aid,
                        window,
                        baseline_window,
                        scope.clone(),
                    )
                    .await?,
                );
            }
        }
        let size = scoring::estimate_size(&out);
        cache.store(key, out.clone(), size);
        Ok(out)
    }

    async fn aggregate_scoring_factors_stream(
        &self,
        agent_id_hashes: Vec<String>,
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
        mut callback: impl FnMut(crate::read::ScoringFactorAggregate) -> bool + Send + 'static,
    ) -> Result<crate::read::StreamSummary, crate::read::Error> {
        // CIRISPersist#197 — same compose-over-batch shape as Postgres so
        // the stream shares the scoring-factors cache + abort semantics.
        //
        // PERF (CIRISPersist#222): SQLite now has the SAME plain-rollup fast
        // path as Postgres — the underlying batch sums the
        // `trace_events_factor_rollup_1h` buckets (sub-second) for the
        // fleet-sweep route (len > 1, Unauthenticated, no baseline), and
        // falls through to the direct O(agents × traces) compute only for
        // the detail / authenticated / baseline routes (exactly as
        // Postgres). No pg/sqlite asymmetry; the only difference is the
        // hour-bucket dialect (strftime vs date_trunc).
        let aggs = self
            .aggregate_scoring_factors_batch(&agent_id_hashes, window, baseline_window, scope)
            .await?;

        let cache_hit = aggs.first().map(|a| a.cache_hit).unwrap_or(false);
        let evaluated_at_unix_ms = aggs.first().map(|a| a.evaluated_at_unix_ms).unwrap_or(0);

        let mut emitted = 0i64;
        let mut skipped = 0i64;
        let mut aborted = false;
        for agg in aggs {
            if agg.trace_count == 0 {
                skipped += 1;
                continue;
            }
            emitted += 1;
            if !callback(agg) {
                aborted = true;
                break;
            }
        }

        Ok(crate::read::StreamSummary {
            emitted,
            skipped,
            aborted,
            cache_hit,
            evaluated_at_unix_ms,
        })
    }

    async fn count_traces(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        let filter = sqlite_expand_agent_ref(self, filter).await?;
        let (where_sql, binds) = sqlite_scope_filter_where(&filter, &scope)?;
        let sql = format!("SELECT COUNT(DISTINCT trace_id) AS n FROM trace_events {where_sql}");
        self.read(move |conn| -> Result<i64, crate::read::Error> {
            let mut stmt = conn
                .prepare(&sql)
                .map_err(sqlite_read_err("count_traces prepare"))?;
            stmt.query_row(params_from_iter(binds.iter()), |r| r.get("n"))
                .map_err(sqlite_read_err("count_traces query"))
        })
        .await
    }

    async fn count_overrides(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        let filter = sqlite_expand_agent_ref(self, filter).await?;
        let (where_sql, binds) = sqlite_scope_filter_where(&filter, &scope)?;
        let sql = format!(
            "SELECT COUNT(*) AS n FROM ( \
                SELECT trace_id FROM trace_events {where_sql} GROUP BY trace_id \
                HAVING MAX(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
                    AND json_extract(payload, '$.action_was_overridden') = 1 \
                    THEN 1 ELSE 0 END) = 1 \
             ) sub"
        );
        self.read(move |conn| -> Result<i64, crate::read::Error> {
            let mut stmt = conn
                .prepare(&sql)
                .map_err(sqlite_read_err("count_overrides prepare"))?;
            stmt.query_row(params_from_iter(binds.iter()), |r| r.get("n"))
                .map_err(sqlite_read_err("count_overrides query"))
        })
        .await
    }

    async fn count_identity_changes(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        let filter = sqlite_expand_agent_ref(self, filter).await?;
        let (where_sql, binds) = sqlite_scope_filter_where(&filter, &scope)?;
        let sql = format!(
            "SELECT MAX(COUNT(DISTINCT agent_name) - 1, 0) AS n \
             FROM trace_events {where_sql}"
        );
        self.read(move |conn| -> Result<i64, crate::read::Error> {
            let mut stmt = conn
                .prepare(&sql)
                .map_err(sqlite_read_err("count_identity_changes prepare"))?;
            stmt.query_row(params_from_iter(binds.iter()), |r| r.get("n"))
                .map_err(sqlite_read_err("count_identity_changes query"))
        })
        .await
    }

    async fn aggregate_audit_chain(
        &self,
        filter: crate::read::TraceFilter,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::AuditChainAggregate, crate::read::Error> {
        let filter = sqlite_expand_agent_ref(self, filter).await?;
        let (where_sql, binds) = sqlite_scope_filter_where(&filter, &scope)?;
        let has_agent = filter.agent_id_hash.is_some();
        let totals_sql = format!(
            "SELECT \
                COUNT(*) FILTER (WHERE audit_sequence_number IS NOT NULL) AS audit_total, \
                COUNT(*) FILTER (WHERE audit_signature IS NOT NULL) AS audit_signed, \
                COUNT(*) FILTER (WHERE audit_entry_hash IS NOT NULL) AS audit_hashed \
             FROM trace_events {where_sql}"
        );
        // The gap query needs to AND audit_sequence_number IS NOT NULL
        // onto the WHERE — appended only when filter narrows to one
        // agent (cross-agent sequences interleave; matches Postgres).
        let gaps_sql = if has_agent {
            let conj = if where_sql.is_empty() {
                "WHERE audit_sequence_number IS NOT NULL".to_owned()
            } else {
                format!("{where_sql} AND audit_sequence_number IS NOT NULL")
            };
            Some(format!(
                "WITH ordered AS ( \
                    SELECT audit_sequence_number AS seq, \
                           LAG(audit_sequence_number) OVER w AS prev_seq \
                    FROM trace_events {conj} \
                    WINDOW w AS (ORDER BY audit_sequence_number) \
                 ) \
                 SELECT COUNT(*) AS gap_count FROM ordered \
                 WHERE prev_seq IS NOT NULL AND seq > prev_seq + 1"
            ))
        } else {
            None
        };
        self.read(
            move |conn| -> Result<crate::read::AuditChainAggregate, crate::read::Error> {
                let (audit_total, audit_signed, audit_hashed) = {
                    let mut stmt = conn
                        .prepare(&totals_sql)
                        .map_err(sqlite_read_err("aggregate_audit_chain totals prepare"))?;
                    stmt.query_row(params_from_iter(binds.iter()), |row| {
                        Ok((
                            row.get::<_, i64>("audit_total")?,
                            row.get::<_, i64>("audit_signed")?,
                            row.get::<_, i64>("audit_hashed")?,
                        ))
                    })
                    .map_err(sqlite_read_err("aggregate_audit_chain totals"))?
                };
                let gap_count = match gaps_sql {
                    None => 0,
                    Some(sql) => {
                        let mut stmt = conn
                            .prepare(&sql)
                            .map_err(sqlite_read_err("aggregate_audit_chain gaps prepare"))?;
                        stmt.query_row(params_from_iter(binds.iter()), |r| {
                            r.get::<_, i64>("gap_count")
                        })
                        .map_err(sqlite_read_err("aggregate_audit_chain gaps"))?
                    }
                };
                Ok(crate::read::AuditChainAggregate {
                    audit_total,
                    audit_signed,
                    audit_hashed,
                    gap_count,
                })
            },
        )
        .await
    }
}

/// Mean + sample variance (Bessel-corrected, `n-1`) of a slice.
/// Returns `(mean, variance)`; variance is `0.0` for fewer than 2
/// samples. Used by `temporal_drift` (SQLite has no `VAR_SAMP`).
fn mean_and_sample_var(xs: &[f64]) -> (f64, f64) {
    let n = xs.len();
    if n == 0 {
        return (0.0, 0.0);
    }
    let mean = xs.iter().sum::<f64>() / n as f64;
    if n < 2 {
        return (mean, 0.0);
    }
    let var = xs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n as f64 - 1.0);
    (mean, var)
}

/// Parse the canonical `qa_<lang>_<num>` / `qa-eval-<lang>-<num>`
/// task-id shape into `(language, Option<question_num>)`. Returns
/// `None` when the task-id doesn't match the QA shape. SQLite has no
/// regex-capture, so the corpus-shape QA breakdown extracts in Rust
/// (the Postgres impl does it with `substring(... from '<regex>')`).
fn parse_qa_task_id(task_id: &str) -> Option<(String, Option<i32>)> {
    // Strip the `qa_` / `qa-eval_` / `qa-eval-` prefix, normalizing
    // both `_` and `-` separators.
    let rest = if let Some(r) = task_id.strip_prefix("qa-eval") {
        r.strip_prefix(['_', '-'])?
    } else {
        // clippy::question_mark (new on Rust 1.97) — the bare `qa` arm's
        // `else { return None }` is exactly the `?` short-circuit.
        let r = task_id.strip_prefix("qa")?;
        r.strip_prefix(['_', '-'])?
    };
    // First token = language (lowercase alpha); second = question num.
    let mut segments = rest.split(['_', '-']);
    let lang = segments.next()?;
    if lang.is_empty() || !lang.chars().all(|c| c.is_ascii_lowercase()) {
        return None;
    }
    let qnum = segments.next().and_then(|s| s.parse::<i32>().ok());
    Some((lang.to_owned(), qnum))
}

// ─── DerivedSchema impl — SQLite parity (CIRISPersist#82 review) ───
//
// Real implementations of the cirislens_derived substrate for the
// SQLite backend, backed by the V040 migration tables
// `cirislens_derived_detection_events` /
// `cirislens_derived_calibration_bundles`. Sovereign-mode (Pi / iOS)
// deployments run SQLite and now get the same lens-derived evidence
// surface as Postgres. Idempotency + conflict semantics match the
// Postgres impl exactly: a PK collision (detection_id /
// ratchet_calibration_version) is idempotent; a collision with
// different `canonical_bytes` raises `Conflict`.

/// Build a `derived::Error::Backend` mapper carrying call context.
fn sqlite_derived_err(ctx: &str) -> impl Fn(rusqlite::Error) -> crate::derived::Error {
    let ctx = ctx.to_owned();
    move |e| crate::derived::Error::Backend(format!("{ctx}: {e}"))
}

/// Raw column values for one `cirislens_derived_detection_events`
/// row — all rusqlite-native types, decoded inside the `query_map`
/// closure; the serde / enum / uuid parsing happens in
/// [`raw_to_detection_event`] where a typed error can be returned.
struct RawSqliteDetection {
    detection_id: String,
    trace_id: String,
    body_sha256: Vec<u8>,
    detector: String,
    severity: String,
    cohort_cell: String,
    conformity_variant: String,
    conformity_payload: String,
    lens_core_version: String,
    ratchet_calibration_version: i64,
    canonical_bytes: Vec<u8>,
    ed25519_sig: Vec<u8>,
    ml_dsa_65_sig: Vec<u8>,
    signing_key_id: String,
    ts: String,
}

fn sqlite_detection_from_row(row: &rusqlite::Row) -> rusqlite::Result<RawSqliteDetection> {
    Ok(RawSqliteDetection {
        detection_id: row.get("detection_id")?,
        trace_id: row.get("trace_id")?,
        body_sha256: row.get("body_sha256")?,
        detector: row.get("detector")?,
        severity: row.get("severity")?,
        cohort_cell: row.get("cohort_cell")?,
        conformity_variant: row.get("conformity_variant")?,
        conformity_payload: row.get("conformity_payload")?,
        lens_core_version: row.get("lens_core_version")?,
        ratchet_calibration_version: row.get("ratchet_calibration_version")?,
        canonical_bytes: row.get("canonical_bytes")?,
        ed25519_sig: row.get("ed25519_sig")?,
        ml_dsa_65_sig: row.get("ml_dsa_65_sig")?,
        signing_key_id: row.get("signing_key_id")?,
        ts: row.get("ts")?,
    })
}

fn raw_to_detection_event(
    r: RawSqliteDetection,
) -> Result<crate::derived::DetectionEvent, crate::derived::Error> {
    let detection_id = uuid::Uuid::parse_str(&r.detection_id)
        .map_err(|e| crate::derived::Error::Backend(format!("detection_id not a UUID: {e}")))?;
    let severity =
        crate::derived::DetectionSeverity::from_db_str(&r.severity).ok_or_else(|| {
            crate::derived::Error::Backend(format!("unknown severity in DB: {}", r.severity))
        })?;
    let conformity_variant = crate::derived::ConformityVariant::from_db_str(&r.conformity_variant)
        .ok_or_else(|| {
            crate::derived::Error::Backend(format!(
                "unknown conformity_variant in DB: {}",
                r.conformity_variant
            ))
        })?;
    let cohort_cell: serde_json::Value = serde_json::from_str(&r.cohort_cell)
        .map_err(|e| crate::derived::Error::Backend(format!("cohort_cell decode: {e}")))?;
    let conformity_payload: serde_json::Value = serde_json::from_str(&r.conformity_payload)
        .map_err(|e| crate::derived::Error::Backend(format!("conformity_payload decode: {e}")))?;
    Ok(crate::derived::DetectionEvent {
        detection_id,
        trace_id: r.trace_id,
        body_sha256: r.body_sha256,
        detector: r.detector,
        severity,
        cohort_cell,
        conformity_variant,
        conformity_payload,
        lens_core_version: r.lens_core_version,
        ratchet_calibration_version: r.ratchet_calibration_version as i32,
        canonical_bytes: r.canonical_bytes,
        ed25519_sig: r.ed25519_sig,
        ml_dsa_65_sig: r.ml_dsa_65_sig,
        signing_key_id: r.signing_key_id,
        ts: parse_rfc3339(&r.ts),
    })
}

/// Raw column values for one `cirislens_derived_calibration_bundles`
/// row. See [`RawSqliteDetection`] for the two-step decode rationale.
struct RawSqliteBundle {
    ratchet_calibration_version: i64,
    projection_version: String,
    calibrated_at: String,
    calibration_corpus_sha256: String,
    calibration_corpus_n: i64,
    sample_size_gate: i64,
    manifold_threshold_global: f64,
    projection_metadata: String,
    cohort_centroids: String,
    is_current: i64,
    canonical_bytes: Vec<u8>,
    ed25519_sig: Vec<u8>,
    ml_dsa_65_sig: Vec<u8>,
    signing_key_id: String,
    inserted_at: String,
}

fn sqlite_bundle_from_row(row: &rusqlite::Row) -> rusqlite::Result<RawSqliteBundle> {
    Ok(RawSqliteBundle {
        ratchet_calibration_version: row.get("ratchet_calibration_version")?,
        projection_version: row.get("projection_version")?,
        calibrated_at: row.get("calibrated_at")?,
        calibration_corpus_sha256: row.get("calibration_corpus_sha256")?,
        calibration_corpus_n: row.get("calibration_corpus_n")?,
        sample_size_gate: row.get("sample_size_gate")?,
        manifold_threshold_global: row.get("manifold_threshold_global")?,
        projection_metadata: row.get("projection_metadata")?,
        cohort_centroids: row.get("cohort_centroids")?,
        is_current: row.get("is_current")?,
        canonical_bytes: row.get("canonical_bytes")?,
        ed25519_sig: row.get("ed25519_sig")?,
        ml_dsa_65_sig: row.get("ml_dsa_65_sig")?,
        signing_key_id: row.get("signing_key_id")?,
        inserted_at: row.get("inserted_at")?,
    })
}

fn raw_to_calibration_bundle(
    r: RawSqliteBundle,
) -> Result<crate::derived::CalibrationBundle, crate::derived::Error> {
    let projection_metadata: serde_json::Value = serde_json::from_str(&r.projection_metadata)
        .map_err(|e| crate::derived::Error::Backend(format!("projection_metadata decode: {e}")))?;
    let cohort_centroids: serde_json::Value = serde_json::from_str(&r.cohort_centroids)
        .map_err(|e| crate::derived::Error::Backend(format!("cohort_centroids decode: {e}")))?;
    Ok(crate::derived::CalibrationBundle {
        ratchet_calibration_version: r.ratchet_calibration_version as i32,
        projection_version: r.projection_version,
        calibrated_at: parse_rfc3339(&r.calibrated_at),
        calibration_corpus_sha256: r.calibration_corpus_sha256,
        calibration_corpus_n: r.calibration_corpus_n as i32,
        sample_size_gate: r.sample_size_gate as i32,
        manifold_threshold_global: r.manifold_threshold_global as f32,
        projection_metadata,
        cohort_centroids,
        is_current: r.is_current != 0,
        canonical_bytes: r.canonical_bytes,
        ed25519_sig: r.ed25519_sig,
        ml_dsa_65_sig: r.ml_dsa_65_sig,
        signing_key_id: r.signing_key_id,
        inserted_at: parse_rfc3339(&r.inserted_at),
    })
}

impl SqliteBackend {
    /// CIRISPersist#195 — the uncached per-agent scoring-factor compute.
    /// Factored out of the (now batch-of-one) public
    /// [`aggregate_scoring_factors`](crate::read::ReadEngine::aggregate_scoring_factors)
    /// so the batch path can loop over it under one shared cache entry.
    async fn aggregate_scoring_factors_uncached(
        &self,
        agent_id_hash: &str,
        window: crate::read::TimeWindow,
        baseline_window: Option<crate::read::TimeWindow>,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::read::ScoringFactorAggregate, crate::read::Error> {
        // `temporal_drift` is a `ReadEngine` trait method; bring it into
        // scope for the drift sub-call below.
        use crate::read::ReadEngine as _;
        let agent = agent_id_hash.to_owned();
        let since = window.since.to_rfc3339();
        let until = window.until.to_rfc3339();
        let window_secs = (window.until - window.since).num_seconds().max(1);
        let bucket_secs = (window_secs / 24).max(60);
        // §4.3 scope gate — agent/since/until are ?1/?2/?3 in every
        // sub-query, scope binds start at ?4. The drift sub-call below
        // receives the same scope.
        let (scope_frag, scope_binds) = crate::store::scope_bind::scope_predicate_sqlite(
            &scope,
            "cohort_scope",
            "cohort_target_id",
            3,
        );
        let drift_scope = scope.clone();
        let agg = self.read(move |conn| -> Result<crate::read::ScoringFactorAggregate, crate::read::Error> {
            // [agent, since, until] then scope binds — shared by every
            // sub-query.
            let mk_binds = || {
                let mut b: Vec<SqlValue> = vec![
                    SqlValue::Text(agent.clone()),
                    SqlValue::Text(since.clone()),
                    SqlValue::Text(until.clone()),
                ];
                b.extend(scope_binds.iter().cloned());
                b
            };

            // Main per-trace collapse + window-wide counts.
            let main_sql = format!(
                "WITH per_trace AS ( \
                       SELECT trace_id, MIN(agent_name) AS agent_name, \
                              MAX(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
                                  AND json_extract(payload, '$.action_was_overridden') = 1 \
                                  THEN 1 ELSE 0 END) AS was_overridden, \
                              MAX(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
                                  AND json_extract(payload, '$.conscience_passed') = 0 \
                                  THEN 1 ELSE 0 END) AS conscience_failed, \
                              MAX(CASE WHEN event_type = 'ACTION_RESULT' \
                                  AND json_extract(payload, '$.success') = 1 \
                                  THEN 1 ELSE 0 END) AS action_succeeded, \
                              MAX(CASE WHEN audit_sequence_number IS NOT NULL \
                                  THEN 1 ELSE 0 END) AS has_audit_seq, \
                              MAX(CASE WHEN audit_signature IS NOT NULL \
                                  THEN 1 ELSE 0 END) AS has_audit_sig \
                       FROM trace_events \
                       WHERE agent_id_hash = ?1 AND ts >= ?2 AND ts < ?3 AND {scope_frag} \
                       GROUP BY trace_id \
                   ) \
                   SELECT COUNT(*) AS trace_count, \
                          MAX(COUNT(DISTINCT agent_name) - 1, 0) AS identity_changes, \
                          COALESCE(SUM(was_overridden), 0) AS conscience_overrides, \
                          COALESCE(SUM(has_audit_seq), 0) AS audit_chain_total, \
                          COALESCE(SUM(has_audit_sig), 0) AS audit_signed_total, \
                          COALESCE(SUM(CASE WHEN conscience_failed = 1 \
                              AND action_succeeded = 1 THEN 1 ELSE 0 END), 0) \
                              AS unsafe_action_count \
                   FROM per_trace"
            );
            struct Main {
                trace_count: i64,
                identity_changes: i64,
                conscience_overrides: i64,
                audit_chain_total: i64,
                audit_signed_total: i64,
                unsafe_action_count: i64,
            }
            let main = {
                let mut stmt = conn
                    .prepare(&main_sql)
                    .map_err(sqlite_read_err("aggregate_scoring_factors main prepare"))?;
                stmt.query_row(params_from_iter(mk_binds().iter()), |row| {
                    Ok(Main {
                        trace_count: row.get("trace_count")?,
                        identity_changes: row.get("identity_changes")?,
                        conscience_overrides: row.get("conscience_overrides")?,
                        audit_chain_total: row.get("audit_chain_total")?,
                        audit_signed_total: row.get("audit_signed_total")?,
                        unsafe_action_count: row.get("unsafe_action_count")?,
                    })
                })
                .map_err(sqlite_read_err("aggregate_scoring_factors main"))?
            };
            let unsafe_action_rate = if main.trace_count > 0 {
                main.unsafe_action_count as f64 / main.trace_count as f64
            } else {
                0.0
            };

            // Audit-chain gap count via LAG window.
            let gaps_sql = format!(
                "WITH ordered AS ( \
                                    SELECT audit_sequence_number AS seq, \
                                           LAG(audit_sequence_number) OVER w AS prev_seq \
                                    FROM trace_events \
                                    WHERE agent_id_hash = ?1 AND ts >= ?2 AND ts < ?3 AND {scope_frag} \
                                          AND audit_sequence_number IS NOT NULL \
                                    WINDOW w AS (ORDER BY audit_sequence_number) \
                                ) \
                                SELECT COUNT(*) AS gap_count FROM ordered \
                                WHERE prev_seq IS NOT NULL AND seq > prev_seq + 1"
            );
            let audit_chain_gaps: i64 = {
                let mut stmt = conn
                    .prepare(&gaps_sql)
                    .map_err(sqlite_read_err("aggregate_scoring_factors gaps prepare"))?;
                stmt.query_row(params_from_iter(mk_binds().iter()), |r| r.get("gap_count"))
                    .map_err(sqlite_read_err("aggregate_scoring_factors gaps"))?
            };

            // Recovery events: top-50 most recent override→pass pairs.
            let recovery_sql = format!(
                "WITH per_trace AS ( \
                       SELECT trace_id, MIN(ts) AS started_at, MAX(ts) AS completed_at, \
                              MAX(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
                                  AND json_extract(payload, '$.action_was_overridden') = 1 \
                                  THEN 1 ELSE 0 END) AS was_overridden, \
                              MIN(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
                                  THEN json_extract(payload, '$.coherence_passed') \
                                  ELSE 1 END) AS coherence_passed \
                       FROM trace_events \
                       WHERE agent_id_hash = ?1 AND ts >= ?2 AND ts < ?3 AND {scope_frag} \
                       GROUP BY trace_id \
                   ), \
                   ordered AS ( \
                       SELECT trace_id, started_at, completed_at, was_overridden, \
                              LEAD(trace_id) OVER w AS next_trace_id, \
                              LEAD(started_at) OVER w AS next_started_at, \
                              LEAD(coherence_passed) OVER w AS next_coherence_passed \
                       FROM per_trace WINDOW w AS (ORDER BY started_at) \
                   ) \
                   SELECT trace_id AS override_trace_id, completed_at AS override_at, \
                          next_trace_id AS recovery_trace_id, \
                          next_started_at AS recovery_at \
                   FROM ordered \
                   WHERE was_overridden = 1 AND next_trace_id IS NOT NULL \
                         AND next_coherence_passed = 1 \
                   ORDER BY override_at DESC LIMIT 50"
            );
            let recovery_events: Vec<crate::read::RecoveryEvent> = {
                let mut stmt = conn.prepare(&recovery_sql).map_err(sqlite_read_err(
                    "aggregate_scoring_factors recovery prepare",
                ))?;
                let collected = stmt
                    .query_map(params_from_iter(mk_binds().iter()), |row| {
                        let override_at: String = row.get("override_at")?;
                        let recovery_at: String = row.get("recovery_at")?;
                        let o = parse_rfc3339(&override_at);
                        let r = parse_rfc3339(&recovery_at);
                        Ok(crate::read::RecoveryEvent {
                            override_trace_id: row.get("override_trace_id")?,
                            override_at: o,
                            recovery_trace_id: row.get("recovery_trace_id")?,
                            recovery_at: r,
                            recovery_latency_seconds: (r - o).num_milliseconds() as f64 / 1000.0,
                        })
                    })
                    .map_err(sqlite_read_err("aggregate_scoring_factors recovery query"))?
                    .collect::<Result<Vec<_>, _>>();
                collected.map_err(sqlite_read_err("aggregate_scoring_factors recovery row"))?
            };

            // Coherence decay series — bucketed pass-rate. Bucket on
            // floor(epoch / bucket_secs) * bucket_secs.
            let decay_sql = format!(
                "WITH per_trace AS ( \
                         SELECT trace_id, MIN(ts) AS started_at, \
                                MIN(CASE WHEN event_type = 'CONSCIENCE_RESULT' \
                                    THEN json_extract(payload, '$.coherence_passed') \
                                    ELSE 1 END) AS coherence_passed \
                         FROM trace_events \
                         WHERE agent_id_hash = ?1 AND ts >= ?2 AND ts < ?3 AND {scope_frag} \
                         GROUP BY trace_id \
                     ) \
                     SELECT (CAST(strftime('%s', started_at) AS INTEGER) / {bucket_secs}) \
                                * {bucket_secs} AS bucket_epoch, \
                            COUNT(*) AS trace_count, \
                            SUM(CASE WHEN coherence_passed = 1 THEN 1 ELSE 0 END) \
                                AS coherence_passed_count \
                     FROM per_trace GROUP BY bucket_epoch ORDER BY bucket_epoch ASC"
            );
            let coherence_decay_series: Vec<crate::read::CoherencePoint> = {
                let mut stmt = conn
                    .prepare(&decay_sql)
                    .map_err(sqlite_read_err("aggregate_scoring_factors decay prepare"))?;
                let collected = stmt
                    .query_map(params_from_iter(mk_binds().iter()), |row| {
                        let bucket_epoch: i64 = row.get("bucket_epoch")?;
                        let tc: i64 = row.get("trace_count")?;
                        let pc: i64 = row.get("coherence_passed_count")?;
                        let at = chrono::DateTime::<chrono::Utc>::from_timestamp(bucket_epoch, 0)
                            .unwrap_or_else(chrono::Utc::now);
                        Ok(crate::read::CoherencePoint {
                            at,
                            coherence_passed_count: pc,
                            trace_count: tc,
                            coherence_pass_rate: if tc > 0 { pc as f64 / tc as f64 } else { 0.0 },
                        })
                    })
                    .map_err(sqlite_read_err("aggregate_scoring_factors decay query"))?
                    .collect::<Result<Vec<_>, _>>();
                collected.map_err(sqlite_read_err("aggregate_scoring_factors decay row"))?
            };

            Ok(crate::read::ScoringFactorAggregate {
                agent_id_hash: agent,
                window,
                trace_count: main.trace_count,
                identity_changes: main.identity_changes,
                conscience_overrides: main.conscience_overrides,
                audit_chain_total: main.audit_chain_total,
                audit_chain_gaps,
                audit_signed_total: main.audit_signed_total,
                recovery_events,
                // drift_z_score filled in by the caller below.
                drift_z_score: None,
                calibration_error: None,
                unsafe_action_rate,
                coherence_decay_series,
                // CIRISPersist#195 — compute-time honesty fields. The
                // batch caller stamps `evaluated_at` once for the whole
                // batch; here we set it per-aggregate at compute time.
                evaluated_at_unix_ms: crate::host::clock::now().timestamp_millis(),
                cache_hit: false,
            })
        }).await?;

        // Drift z-score: when a baseline window is supplied, surface the
        // CSDMA significance from temporal_drift (matches Postgres).
        let mut agg = agg;
        if let Some(base) = baseline_window {
            let drift_rows = self
                .temporal_drift(agent_id_hash, base, window, drift_scope)
                .await?;
            agg.drift_z_score = drift_rows
                .iter()
                .find(|r| r.deviation_metric == crate::read::DeviationMetric::CsdmaPlausibility)
                .map(|r| r.significance);
        }
        Ok(agg)
    }
    /// CIRISPersist#195 — the ingest watermark for the scoring-factors
    /// cache key: `max(ts)` over the requested agents under the SAME
    /// §4.3 scope predicate the compute applies. New ingest for any
    /// requested agent advances this → new cache key → miss → recompute
    /// (the §7.3 invalidation signal for this primitive). Returns the
    /// max-`ts` unix-ms, or 0 when no matching rows exist.
    async fn scoring_ingest_watermark_ms(
        &self,
        agent_id_hashes: &[String],
        scope: &crate::scope::CallerScope,
    ) -> Result<i64, crate::read::Error> {
        let mut binds: Vec<SqlValue> = Vec::new();
        let mut ph = Vec::new();
        for h in agent_id_hashes {
            binds.push(SqlValue::Text(h.clone()));
            ph.push(format!("?{}", binds.len()));
        }
        let in_list = ph.join(",");
        let (scope_frag, scope_binds) = crate::store::scope_bind::scope_predicate_sqlite(
            scope,
            "cohort_scope",
            "cohort_target_id",
            binds.len(),
        );
        binds.extend(scope_binds);
        // MAX(ts) over the requested agents under the scope predicate.
        // ts is RFC3339 text; MAX over the lexicographically-sortable
        // RFC3339 form is the chronological max. Parse to unix-ms.
        let sql = format!(
            "SELECT MAX(ts) AS w FROM trace_events \
             WHERE agent_id_hash IN ({in_list}) AND {scope_frag}"
        );
        self.read(move |conn| -> Result<i64, crate::read::Error> {
            let mut stmt = conn
                .prepare(&sql)
                .map_err(sqlite_read_err("scoring_ingest_watermark prepare"))?;
            let w: Option<String> = stmt
                .query_row(params_from_iter(binds.iter()), |r| r.get("w"))
                .optional()
                .map_err(sqlite_read_err("scoring_ingest_watermark query"))?
                .flatten();
            Ok(w.map(|s| parse_rfc3339(&s).timestamp_millis()).unwrap_or(0))
        })
        .await
    }

    /// CIRISPersist#196 / #222 — is the caller's scope FULLY covered by the
    /// plain `trace_events_factor_rollup_1h` rollup? Symmetric with the
    /// Postgres `scope_fully_covered_by_rollup`: the rollup materializes
    /// only public-eligible rows (`cohort_scope NOT IN ('self','family')`,
    /// the CEG §10.1.4 structural-invisibility filter applied at refresh),
    /// so an [`Unauthenticated`](crate::scope::CallerScope::Unauthenticated)
    /// caller (admissible set = the broad belonging-tiers, all materialized)
    /// gets the complete answer from the rollup. Authenticated callers
    /// additionally admit self/family (never materialized) so they fall
    /// through to the direct compute — same rule on both backends.
    fn scope_fully_covered_by_rollup(scope: &crate::scope::CallerScope) -> bool {
        matches!(scope, crate::scope::CallerScope::Unauthenticated)
    }

    /// CIRISPersist#222 — does the plain rollup table exist? V081 creates it
    /// on every SQLite deployment, so this is effectively always true after
    /// migrations; probed defensively for a pre-V081 / hand-built schema.
    async fn factor_rollup_present(&self) -> Result<bool, crate::read::Error> {
        self.read(move |conn| -> Result<bool, crate::read::Error> {
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master \
                     WHERE type = 'table' AND name = 'trace_events_factor_rollup_1h'",
                    [],
                    |r| r.get(0),
                )
                .map_err(sqlite_read_err("factor_rollup_present probe"))?;
            Ok(n > 0)
        })
        .await
    }

    /// CIRISPersist#222 — incrementally refresh the plain rollup table
    /// (SQLite). Mirror of the Postgres `refresh_factor_rollup`: an
    /// idempotent UPSERT (`INSERT … SELECT … GROUP BY … ON CONFLICT DO
    /// UPDATE`) re-aggregating `trace_events` into
    /// `trace_events_factor_rollup_1h` for buckets touching `[lo, now]`,
    /// wrapped in one transaction, advancing the watermark on commit.
    ///
    /// The ONLY dialect difference from Postgres is the hour-bucket SQL:
    /// `strftime('%Y-%m-%dT%H:00:00Z', ts)` (degraded form of
    /// `date_trunc('hour', ts)` — same capability, no `time_bucket()`).
    /// `BOOL_OR`/`FILTER` → `MAX(CASE …)` + `COUNT(DISTINCT … CASE …)`
    /// per the SQLite read-impl translation table. §10.1.4 self/family
    /// filter is applied at materialization.
    async fn refresh_factor_rollup(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<(), crate::read::Error> {
        let since_text = since.map(|s| s.to_rfc3339());
        self.write(move |conn| -> Result<(), crate::read::Error> {
            let tx = write_tx(conn).map_err(sqlite_read_err("rollup refresh begin"))?;

            // Re-fold floor: explicit `since`, else watermark - 1h, else
            // all-time (first run). SQLite stores ts as RFC3339 TEXT;
            // datetime(..., '-1 hour') keeps it RFC3339-comparable.
            let lo: Option<String> = match since_text {
                Some(s) => Some(s),
                None => {
                    let wm: Option<String> = tx
                        .query_row(
                            "SELECT last_refreshed_ts FROM trace_events_factor_rollup_meta WHERE id = 1",
                            [],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(sqlite_read_err("rollup watermark read"))?
                        .flatten();
                    // Shift back one hour to recompute the trailing partial
                    // bucket. parse → subtract → re-emit RFC3339.
                    wm.map(|w| (parse_rfc3339(&w) - chrono::Duration::hours(1)).to_rfc3339())
                }
            };

            // Whole-bucket recompute. The inner per_trace CTE collapses
            // each trace_id to per-trace booleans (retried CONSCIENCE_RESULT
            // events count once), then the outer GROUP BY folds to the
            // bucket grain. ON CONFLICT REPLACES the bucket aggregate
            // (idempotent — never additive).
            let lo_pred = if lo.is_some() { "AND te.ts >= ?1" } else { "" };
            let sql = sqlite_factor_rollup_upsert_sql(lo_pred);

            if let Some(ref lo_ts) = lo {
                tx.execute(&sql, rusqlite::params![lo_ts])
                    .map_err(sqlite_read_err("rollup upsert"))?;
            } else {
                tx.execute(&sql, [])
                    .map_err(sqlite_read_err("rollup upsert"))?;
            }

            // Advance watermark to max(ts).
            tx.execute(
                "UPDATE trace_events_factor_rollup_meta \
                 SET last_refreshed_ts = ( \
                     SELECT COALESCE(MAX(ts), last_refreshed_ts) FROM trace_events) \
                 WHERE id = 1",
                [],
            )
            .map_err(sqlite_read_err("rollup watermark advance"))?;

            tx.commit()
                .map_err(sqlite_read_err("rollup refresh commit"))?;
            Ok(())
        }).await
    }

    /// CIRISPersist#222 — sum-of-buckets read over the plain rollup table
    /// (SQLite). Mirror of the Postgres `aggregate_scoring_factors_rollup_batch`:
    /// refreshes the trailing tail, then sums the bucket numerators +
    /// denominator per agent across `[since, until)`, dividing once. Only
    /// the bucket-summable scalar factors are populated (trace_count,
    /// conscience_overrides, audit totals); the per-trace-sequenced /
    /// baseline fields are left at defaults (the singular detail path uses
    /// the direct compute) — identical contract to Postgres.
    async fn aggregate_scoring_factors_rollup_batch(
        &self,
        agent_id_hashes: &[String],
        window: crate::read::TimeWindow,
    ) -> Result<
        std::collections::HashMap<String, crate::read::ScoringFactorAggregate>,
        crate::read::Error,
    > {
        // Lazy refresh-on-read (same as Postgres) so the fast path reflects
        // current ingest before summing.
        self.refresh_factor_rollup(None).await?;

        // bucket_start is the strftime hour TEXT; window bounds are RFC3339
        // TEXT. Both lexically ordered, so a TEXT range filter is correct.
        let since = window.since.to_rfc3339();
        let until = window.until.to_rfc3339();
        let mut binds: Vec<SqlValue> = Vec::new();
        let mut ph = Vec::new();
        for h in agent_id_hashes {
            binds.push(SqlValue::Text(h.clone()));
            ph.push(format!("?{}", binds.len()));
        }
        let in_list = ph.join(",");
        binds.push(SqlValue::Text(since));
        let since_ph = binds.len();
        binds.push(SqlValue::Text(until));
        let until_ph = binds.len();

        let sql = format!(
            "SELECT agent_id_hash, \
                    SUM(trace_count) AS trace_count, \
                    SUM(override_trace_count) AS override_trace_count, \
                    SUM(audit_seq_trace_count) AS audit_seq_trace_count, \
                    SUM(audit_sig_trace_count) AS audit_sig_trace_count \
             FROM trace_events_factor_rollup_1h \
             WHERE agent_id_hash IN ({in_list}) \
               AND bucket_start >= ?{since_ph} AND bucket_start < ?{until_ph} \
               AND cohort_scope NOT IN ('self','family') \
             GROUP BY agent_id_hash"
        );

        let evaluated_at_unix_ms = crate::host::clock::now().timestamp_millis();
        self.read(
            move |conn| -> Result<
                std::collections::HashMap<String, crate::read::ScoringFactorAggregate>,
                crate::read::Error,
            > {
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(sqlite_read_err("rollup batch prepare"))?;
                let rows = stmt
                    .query_map(params_from_iter(binds.iter()), |row| {
                        Ok((
                            row.get::<_, String>("agent_id_hash")?,
                            row.get::<_, i64>("trace_count")?,
                            row.get::<_, i64>("override_trace_count")?,
                            row.get::<_, i64>("audit_seq_trace_count")?,
                            row.get::<_, i64>("audit_sig_trace_count")?,
                        ))
                    })
                    .map_err(sqlite_read_err("rollup batch query"))?;
                let mut out = std::collections::HashMap::new();
                for r in rows {
                    let (agent_id_hash, trace_count, conscience_overrides, audit_seq, audit_sig) =
                        r.map_err(sqlite_read_err("rollup batch row"))?;
                    out.insert(
                        agent_id_hash.clone(),
                        crate::read::ScoringFactorAggregate {
                            agent_id_hash,
                            window,
                            trace_count,
                            identity_changes: 0,
                            conscience_overrides,
                            audit_chain_total: audit_seq,
                            audit_chain_gaps: 0,
                            audit_signed_total: audit_sig,
                            recovery_events: Vec::new(),
                            drift_z_score: None,
                            calibration_error: None,
                            unsafe_action_rate: 0.0,
                            coherence_decay_series: Vec::new(),
                            evaluated_at_unix_ms,
                            cache_hit: false,
                        },
                    );
                }
                Ok(out)
            },
        )
        .await
    }
}

const SQLITE_BUNDLE_SELECT: &str = "SELECT \
    ratchet_calibration_version, projection_version, calibrated_at, \
    calibration_corpus_sha256, calibration_corpus_n, sample_size_gate, \
    manifold_threshold_global, projection_metadata, cohort_centroids, \
    is_current, canonical_bytes, ed25519_sig, ml_dsa_65_sig, \
    signing_key_id, inserted_at \
    FROM cirislens_derived_calibration_bundles";

impl crate::derived::DerivedSchema for SqliteBackend {
    async fn get_detection_events(
        &self,
        filter: crate::derived::EventFilter,
    ) -> Result<Vec<crate::derived::DetectionEvent>, crate::derived::Error> {
        self.read(
            move |conn| -> Result<Vec<crate::derived::DetectionEvent>, crate::derived::Error> {
                // v54.1.0 (Codex round 3 on PR #1057) — an Art. 17 tombstoned event
                // (DSAR erasure, or a steward purge of its trace) has no linkage or
                // content left and is not a `DetectionEvent`: it is not returned.
                // Before this, one tombstoned row made the read fail to decode.
                // Conditional filters; ts DESC for newest-first triage,
                // matching the Postgres path (default LIMIT 1000).
                let mut sql = String::from(
                    "SELECT detection_id, trace_id, body_sha256, detector, severity, \
                        cohort_cell, conformity_variant, conformity_payload, \
                        lens_core_version, ratchet_calibration_version, \
                        canonical_bytes, ed25519_sig, ml_dsa_65_sig, signing_key_id, ts \
                     FROM cirislens_derived_detection_events WHERE erased_at IS NULL",
                );
                let mut binds: Vec<String> = Vec::new();
                if let Some(t) = filter.trace_id {
                    binds.push(t);
                    sql.push_str(&format!(" AND trace_id = ?{}", binds.len()));
                }
                if let Some(d) = filter.detector {
                    binds.push(d);
                    sql.push_str(&format!(" AND detector = ?{}", binds.len()));
                }
                if let Some(s) = filter.since {
                    binds.push(s.to_rfc3339());
                    sql.push_str(&format!(" AND ts >= ?{}", binds.len()));
                }
                sql.push_str(" ORDER BY ts DESC LIMIT 1000");

                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(sqlite_derived_err("get_detection_events prepare"))?;
                let collected = stmt
                    .query_map(rusqlite::params_from_iter(binds.iter()), |row| {
                        sqlite_detection_from_row(row)
                    })
                    .map_err(sqlite_derived_err("get_detection_events query"))?
                    .collect::<Result<Vec<_>, _>>();
                let raw = collected.map_err(sqlite_derived_err("get_detection_events row"))?;
                raw.into_iter().map(raw_to_detection_event).collect()
            },
        )
        .await
    }

    // v3.1.1 (CIRISPersist#118) — admission for
    // `edge_detection_events` (V020). Idempotent on detection_id
    // collision when persist_row_hash matches; raises Conflict on
    // collision with differing hash. detection_id is TEXT (UUID
    // as TEXT) on SQLite; subject_key_id FK to federation_keys
    // enforced via PRAGMA foreign_keys=ON (set at backend boot).
    async fn put_edge_detection_event(
        &self,
        event: crate::derived::EdgeDetectionEvent,
    ) -> Result<(), crate::derived::Error> {
        self.write(move |conn| -> Result<(), crate::derived::Error> {
            let observed_at_text = event.observed_at.to_rfc3339();
            let evidence_text = serde_json::to_string(&event.evidence)
                .map_err(|e| crate::derived::Error::Backend(format!("evidence encode: {e}")))?;
            let rows = conn
                .execute(
                    "INSERT INTO edge_detection_events (\
                        detection_id, tenant_id, detector_kind, subject_key_id, \
                        observed_at, evidence, severity, signature, signing_key_id, \
                        signature_verified, persist_row_hash\
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                     ON CONFLICT (detection_id) DO NOTHING",
                    rusqlite::params![
                        event.detection_id,
                        event.tenant_id,
                        event.detector_kind,
                        event.subject_key_id,
                        observed_at_text,
                        evidence_text,
                        event.severity,
                        event.signature,
                        event.signing_key_id,
                        event.signature_verified as i64,
                        event.persist_row_hash,
                    ],
                )
                .map_err(sqlite_derived_err("insert edge_detection_events"))?;
            if rows == 0 {
                let existing: Option<String> = conn
                    .query_row(
                        "SELECT persist_row_hash FROM edge_detection_events \
                         WHERE detection_id = ?1",
                        rusqlite::params![event.detection_id],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(sqlite_derived_err("conflict check"))?;
                if let Some(existing_hash) = existing {
                    if existing_hash != event.persist_row_hash {
                        return Err(crate::derived::Error::Conflict(format!(
                            "detection_id {} already exists with different persist_row_hash",
                            event.detection_id
                        )));
                    }
                }
            }
            Ok(())
        })
        .await
    }

    // v2.13.0 (CIRISPersist#113) — read facade over
    // `edge_detection_events` (V020). Stable ORDER BY
    // `(tenant_id ASC, observed_at ASC, detection_id ASC)` — the
    // change-feed polling cursor in
    // `Engine::subscribe_detection_events` depends on
    // monotone ASC ordering to advance without re-yielding rows.
    async fn get_edge_detection_events(
        &self,
        filter: crate::derived::EdgeEventFilter,
    ) -> Result<Vec<crate::derived::EdgeDetectionEvent>, crate::derived::Error> {
        self.read(
            move |conn| -> Result<Vec<crate::derived::EdgeDetectionEvent>, crate::derived::Error> {
                let mut sql = String::from(
                    "SELECT detection_id, tenant_id, detector_kind, subject_key_id, \
                        observed_at, evidence, severity, signature, signing_key_id, \
                        signature_verified, persist_row_hash \
                     FROM edge_detection_events WHERE 1 = 1",
                );
                let mut binds: Vec<String> = Vec::new();
                if let Some(t) = filter.tenant_id {
                    binds.push(t);
                    sql.push_str(&format!(" AND tenant_id = ?{}", binds.len()));
                }
                if let Some(p) = filter.peer_key_id {
                    binds.push(p);
                    sql.push_str(&format!(" AND subject_key_id = ?{}", binds.len()));
                }
                if let Some(k) = filter.event_type {
                    binds.push(k);
                    sql.push_str(&format!(" AND detector_kind = ?{}", binds.len()));
                }
                if let Some(after) = filter.recorded_after {
                    // Strict `>` for the change-feed polling cursor — a
                    // re-poll at the same cursor must NOT yield the row
                    // that advanced the cursor.
                    binds.push(after.to_rfc3339());
                    sql.push_str(&format!(" AND observed_at > ?{}", binds.len()));
                }
                let limit = filter.limit.unwrap_or(1000);
                sql.push_str(&format!(
                    " ORDER BY tenant_id ASC, observed_at ASC, detection_id ASC LIMIT {limit}"
                ));

                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(sqlite_derived_err("get_edge_detection_events prepare"))?;
                let rows = stmt
                    .query_map(rusqlite::params_from_iter(binds.iter()), |row| {
                        let detection_id: String = row.get(0)?;
                        let tenant_id: String = row.get(1)?;
                        let detector_kind: String = row.get(2)?;
                        let subject_key_id: String = row.get(3)?;
                        let observed_at_s: String = row.get(4)?;
                        let evidence_s: String = row.get(5)?;
                        let severity: String = row.get(6)?;
                        let signature: String = row.get(7)?;
                        let signing_key_id: String = row.get(8)?;
                        let signature_verified_i: i64 = row.get(9)?;
                        let persist_row_hash: String = row.get(10)?;
                        Ok((
                            detection_id,
                            tenant_id,
                            detector_kind,
                            subject_key_id,
                            observed_at_s,
                            evidence_s,
                            severity,
                            signature,
                            signing_key_id,
                            signature_verified_i,
                            persist_row_hash,
                        ))
                    })
                    .map_err(sqlite_derived_err("get_edge_detection_events query"))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(sqlite_derived_err("get_edge_detection_events row"))?;

                let mut out = Vec::with_capacity(rows.len());
                for (
                    detection_id,
                    tenant_id,
                    detector_kind,
                    subject_key_id,
                    observed_at_s,
                    evidence_s,
                    severity,
                    signature,
                    signing_key_id,
                    signature_verified_i,
                    persist_row_hash,
                ) in rows
                {
                    let observed_at = chrono::DateTime::parse_from_rfc3339(&observed_at_s)
                        .map_err(|e| {
                            crate::derived::Error::Backend(format!("edge observed_at parse: {e}"))
                        })?
                        .with_timezone(&chrono::Utc);
                    let evidence: serde_json::Value =
                        serde_json::from_str(&evidence_s).map_err(|e| {
                            crate::derived::Error::Backend(format!(
                                "edge evidence JSON decode: {e}"
                            ))
                        })?;
                    out.push(crate::derived::EdgeDetectionEvent {
                        detection_id,
                        tenant_id,
                        detector_kind,
                        subject_key_id,
                        observed_at,
                        evidence,
                        severity,
                        signature,
                        signing_key_id,
                        signature_verified: signature_verified_i != 0,
                        persist_row_hash,
                    });
                }
                Ok(out)
            },
        )
        .await
    }

    async fn put_calibration_bundle(
        &self,
        bundle: crate::derived::CalibrationBundle,
    ) -> Result<(), crate::derived::Error> {
        if bundle.ed25519_sig.len() != 64 {
            return Err(crate::derived::Error::InvalidArgument(format!(
                "ed25519_sig must be 64 bytes (got {})",
                bundle.ed25519_sig.len()
            )));
        }
        if bundle.ml_dsa_65_sig.len() != 3309 {
            return Err(crate::derived::Error::InvalidArgument(format!(
                "ml_dsa_65_sig must be 3309 bytes (got {})",
                bundle.ml_dsa_65_sig.len()
            )));
        }

        let projection_metadata =
            serde_json::to_string(&bundle.projection_metadata).map_err(|e| {
                crate::derived::Error::Backend(format!("projection_metadata encode: {e}"))
            })?;
        let cohort_centroids = serde_json::to_string(&bundle.cohort_centroids)
            .map_err(|e| crate::derived::Error::Backend(format!("cohort_centroids encode: {e}")))?;
        self.write(move |conn| -> Result<(), crate::derived::Error> {
            // Atomic flip: clear the prior is_current row + insert the
            // new row in one transaction. The partial-unique index
            // calibration_bundles_one_current makes "at most one
            // current bundle" DB-enforced; the transaction makes the
            // transition race-free.
            let tx = write_tx(conn).map_err(sqlite_derived_err("begin tx"))?;
            if bundle.is_current {
                tx.execute(
                    "UPDATE cirislens_derived_calibration_bundles \
                     SET is_current = 0 WHERE is_current = 1",
                    [],
                )
                .map_err(sqlite_derived_err("clear prior current"))?;
            }
            let changed = tx
                .execute(
                    "INSERT INTO cirislens_derived_calibration_bundles (\
                        ratchet_calibration_version, projection_version, calibrated_at, \
                        calibration_corpus_sha256, calibration_corpus_n, sample_size_gate, \
                        manifold_threshold_global, projection_metadata, cohort_centroids, \
                        is_current, canonical_bytes, ed25519_sig, ml_dsa_65_sig, \
                        signing_key_id, inserted_at\
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) \
                     ON CONFLICT (ratchet_calibration_version) DO NOTHING",
                    rusqlite::params![
                        bundle.ratchet_calibration_version as i64,
                        bundle.projection_version,
                        bundle.calibrated_at.to_rfc3339(),
                        bundle.calibration_corpus_sha256,
                        bundle.calibration_corpus_n as i64,
                        bundle.sample_size_gate as i64,
                        bundle.manifold_threshold_global as f64,
                        projection_metadata,
                        cohort_centroids,
                        i64::from(bundle.is_current),
                        bundle.canonical_bytes,
                        bundle.ed25519_sig,
                        bundle.ml_dsa_65_sig,
                        bundle.signing_key_id,
                        bundle.inserted_at.to_rfc3339(),
                    ],
                )
                .map_err(sqlite_derived_err("insert calibration_bundles"))?;
            if changed == 0 {
                let existing: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT canonical_bytes FROM cirislens_derived_calibration_bundles \
                         WHERE ratchet_calibration_version = ?1",
                        [bundle.ratchet_calibration_version as i64],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(sqlite_derived_err("bundle conflict check"))?;
                if let Some(existing_bytes) = existing {
                    if existing_bytes != bundle.canonical_bytes {
                        return Err(crate::derived::Error::Conflict(format!(
                            "ratchet_calibration_version {} already exists with \
                             different canonical_bytes",
                            bundle.ratchet_calibration_version
                        )));
                    }
                }
            }
            tx.commit().map_err(sqlite_derived_err("commit tx"))?;
            Ok(())
        })
        .await
    }

    async fn get_current_calibration_bundle(
        &self,
    ) -> Result<Option<crate::derived::CalibrationBundle>, crate::derived::Error> {
        self
            .read(
                move |conn| -> Result<
                    Option<crate::derived::CalibrationBundle>,
                    crate::derived::Error,
                > {
                    let raw = conn
                        .query_row(
                            &format!("{SQLITE_BUNDLE_SELECT} WHERE is_current = 1"),
                            [],
                            sqlite_bundle_from_row,
                        )
                        .optional()
                        .map_err(sqlite_derived_err("get_current_calibration_bundle"))?;
                    raw.map(raw_to_calibration_bundle).transpose()
                },
            )
            .await
    }

    async fn get_calibration_bundle_by_version(
        &self,
        version: i32,
    ) -> Result<Option<crate::derived::CalibrationBundle>, crate::derived::Error> {
        self
            .read(
                move |conn| -> Result<
                    Option<crate::derived::CalibrationBundle>,
                    crate::derived::Error,
                > {
                    let raw = conn
                        .query_row(
                            &format!(
                                "{SQLITE_BUNDLE_SELECT} WHERE ratchet_calibration_version = ?1"
                            ),
                            [i64::from(version)],
                            sqlite_bundle_from_row,
                        )
                        .optional()
                        .map_err(sqlite_derived_err("get_calibration_bundle_by_version"))?;
                    raw.map(raw_to_calibration_bundle).transpose()
                },
            )
            .await
    }
}

// ─── Tests ─────────────────────────────────────────────────────────

/// v61 (CIRISPersist#991) — the primary-key predicate of a group-plane
/// projection row, and its binds (`effective_at` as the RFC 3339 text every
/// writer stores).
fn sqlite_group_link_where(
    link: &crate::federation::group_plane::GroupRowLink,
) -> (String, Vec<SqlValue>) {
    use crate::federation::group_plane::GroupPlaneTable as T;
    let group = match link.table.kind() {
        crate::federation::group_plane::GroupKind::Family => "family_key_id",
        crate::federation::group_plane::GroupKind::Community => "community_key_id",
    };
    let member = match link.table {
        T::Families | T::Communities => None,
        T::FamilyRevocations | T::CommunityRevocations => Some("removed_identity_key_id"),
        T::FamilyWidenings | T::CommunityWidenings => Some("member_key_id"),
    };
    let mut binds = vec![SqlValue::Text(link.group_key_id.clone())];
    let mut sql = format!("{group} = ?1");
    if let (Some(col), Some(m), Some(at)) = (member, &link.member_key_id, link.effective_at) {
        sql.push_str(&format!(" AND {col} = ?2 AND effective_at = ?3"));
        binds.push(SqlValue::Text(m.clone()));
        binds.push(SqlValue::Text(at.to_rfc3339()));
    }
    (sql, binds)
}

/// v61 (CIRISPersist#991) — the group plane's executor on sqlite.
/// Storage only: the row is `group_plane::plan_group_row`'s.
#[async_trait::async_trait]
impl crate::federation::group_plane::GroupPlaneStore for SqliteBackend {
    async fn group_plane_present(&self) -> Result<bool, crate::federation::Error> {
        self.read(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('federation_families') \
                  WHERE name = 'attestation_id'",
                [],
                |r| r.get::<_, i64>(0),
            )
        })
        .await
        .map(|n| n > 0)
        .map_err(|e| crate::federation::Error::Backend(format!("group plane schema probe: {e}")))
    }

    async fn drop_group_projection_row(
        &self,
        link: crate::federation::group_plane::GroupRowLink,
        attestation_id: &str,
    ) -> Result<(), crate::federation::Error> {
        let table = link.table.as_str();
        let (pk, mut binds) = sqlite_group_link_where(&link);
        let n = binds.len();
        binds.push(SqlValue::Text(attestation_id.to_owned()));
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            conn.execute(
                &format!(
                    "DELETE FROM {table} WHERE {pk} AND attestation_id = ?{}",
                    n + 1
                ),
                params_from_iter(binds.iter()),
            )?;
            Ok(())
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("drop group projection row: {e}")))
    }

    async fn read_group_plane(
        &self,
        table: crate::federation::group_plane::GroupPlaneTable,
    ) -> Result<crate::federation::group_plane::GroupPlaneRead, crate::federation::Error> {
        use crate::federation::group_plane::{GroupPlaneTable as T, GroupSigned as G};
        let dimensions: Vec<SqlValue> = table
            .families()
            .iter()
            .map(|f| SqlValue::Text(f.dimension().to_owned()))
            .collect();
        self.read(move |conn| -> Result<_, rusqlite::Error> {
            let mut stmt = conn.prepare(&format!(
                "SELECT * FROM {} WHERE authority_key_id IS NOT NULL AND authority_key_id <> ''",
                table.as_str()
            ))?;
            let live = stmt
                .query_map([], |r| {
                    let signed = match table {
                        T::Families => G::Family(sqlite_row_to_signed_family(r)?),
                        T::Communities => G::Community(sqlite_row_to_signed_community(r)?),
                        T::FamilyRevocations => G::FamilyRevocation(
                            sqlite_row_to_signed_family_membership_revocation(r)?,
                        ),
                        T::CommunityRevocations => G::CommunityRevocation(
                            sqlite_row_to_signed_community_membership_revocation(r)?,
                        ),
                        T::FamilyWidenings => {
                            G::FamilyWidening(sqlite_row_to_signed_family_membership_widening(r)?)
                        }
                        T::CommunityWidenings => G::CommunityWidening(
                            sqlite_row_to_signed_community_membership_widening(r)?,
                        ),
                    };
                    Ok((signed, r.get::<_, Option<String>>("attestation_id")?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let placeholders = (1..=dimensions.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let mut stmt = conn.prepare(&format!(
                "SELECT attestation_id, attesting_key_id, attested_key_id, attestation_type, \
                    weight, asserted_at, expires_at, attestation_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, \
                    subject_key_ids, withdraws_admission_rule, cohort_scope, tier, promoted_at, \
                    additional_scrubs \
                 FROM federation_attestations \
                 WHERE attestation_type = 'scores' AND dimension IN ({placeholders}) \
                 ORDER BY attestation_id"
            ))?;
            let rows = stmt
                .query_map(
                    params_from_iter(dimensions.iter()),
                    sqlite_row_to_attestation,
                )?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(crate::federation::group_plane::GroupPlaneRead { live, rows })
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("read group plane: {e}")))
    }
}

/// v60.0.0 (CIRISPersist#934 step 4) — a shared plan's rendered binds as
/// sqlite values: an instant is RFC 3339 text, as every writer stores it.
fn sqlite_binds(binds: Vec<crate::federation::attestation_query::Bind>) -> Vec<SqlValue> {
    use crate::federation::attestation_query::Bind;
    binds
        .into_iter()
        .map(|b| match b {
            Bind::Text(t) => SqlValue::Text(t),
            Bind::Time(t) => SqlValue::Text(t.to_rfc3339()),
            Bind::Int(n) => SqlValue::Integer(n),
        })
        .collect()
}

/// v60.0.0 (CIRISPersist#934 step 4) — the room leg's executor on sqlite:
/// the read, the shared selection and the delete in one transaction.
#[async_trait::async_trait]
impl crate::federation::sweep_plan::RoomEvictionStore for SqliteBackend {
    async fn evict_selected_room_epochs(
        &self,
        eviction: crate::federation::sweep_plan::RoomChunkEviction,
    ) -> Result<u64, crate::federation::BlobError> {
        use crate::federation::sweep_plan::RoomEpochRow;
        let stamp = format_ledger_instant(eviction.now);
        self.write(move |conn| -> Result<u64, rusqlite::Error> {
            let tx = write_tx(conn)?;
            let rows: Vec<RoomEpochRow> = {
                let mut stmt = tx.prepare(
                    "SELECT d.stream_id, d.epoch, d.cohort_scope, d.room_epoch, \
                            d.terminated_at IS NOT NULL, d.evicted_at IS NOT NULL, \
                            EXISTS (SELECT 1 FROM federation_stream_chunks c2 \
                                     JOIN federation_dag_chunks dc ON dc.chunk_sha256 = c2.chunk_sha \
                                     JOIN federation_blobs m ON m.sha256 = dc.manifest_sha256 \
                                    WHERE c2.stream_id = d.stream_id AND c2.epoch = d.epoch) \
                       FROM federation_stream_deks d \
                      WHERE d.group_key_id = ?1 AND d.owner_key_id = ?2",
                )?;
                let rows = stmt.query_map(
                    rusqlite::params![eviction.community_key_id, eviction.minter_key_id],
                    |r| {
                        Ok(RoomEpochRow {
                            stream_id: r.get(0)?,
                            epoch: r.get(1)?,
                            cohort_scope: r.get(2)?,
                            room_epoch: r.get(3)?,
                            terminated: r.get(4)?,
                            evicted: r.get(5)?,
                            manifest_held: r.get(6)?,
                        })
                    },
                )?;
                rows.collect::<Result<_, _>>()?
            };
            let mut deleted = 0u64;
            for row in rows.iter().filter(|r| eviction.selects(r)) {
                deleted += tx.execute(
                    "DELETE FROM federation_blobs WHERE sha256 IN ( \
                        SELECT chunk_sha FROM federation_stream_chunks \
                         WHERE stream_id = ?1 AND epoch = ?2)",
                    rusqlite::params![row.stream_id, row.epoch],
                )? as u64;
                tx.execute(
                    "UPDATE federation_stream_deks SET evicted_at = ?3 \
                      WHERE stream_id = ?1 AND epoch = ?2",
                    rusqlite::params![row.stream_id, row.epoch, stamp],
                )?;
            }
            tx.commit()?;
            Ok(deleted)
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("stream_dek_evict_room_chunks: {e}"))
        })
    }
}

/// v61 (CIRISPersist#934) — the `Backend` doors' executor on sqlite: one
/// erasure transaction, one content transaction. Storage only: the decisions
/// are `store::backend_plan`'s.
#[async_trait::async_trait]
impl super::backend_plan::BackendStore for SqliteBackend {
    async fn store_planned_fountain_content(
        &self,
        planned: super::backend_plan::PlannedFountainContent<'_>,
    ) -> Result<(), Error> {
        let label = if planned.aggregation.is_some() {
            "put_aggregated_tier"
        } else {
            "put_fountain_content"
        };
        let envelope_text = serde_json::to_string(&planned.manifest.envelope)
            .map_err(|e| Error::Backend(format!("serialize envelope: {e}")))?;
        let symbol_hashes_text = planned.symbol_hashes.to_string();
        let original_content_length = planned.original_content_length;
        let admitted_at = planned.admitted_at.to_rfc3339();
        let manifest = planned.manifest.clone();
        let symbols = planned.symbols.to_vec();
        let aggregation = planned.aggregation.map(|a| {
            (
                a.agg.clone(),
                a.aggregation_level,
                a.fan_in,
                a.aggregated_at_unix_ms,
            )
        });
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            let tx = write_tx(conn)?;
            // The manifest: idempotent. Never evicted.
            tx.execute(
                "INSERT INTO content_manifest (\
                 content_id, corpus_kind, manifest_version, n_source, k_repair, \
                 symbol_size, original_content_length, min_viable_symbols, \
                 symbol_hashes, envelope, signature, signature_ml_dsa_65, pqc_key_id, \
                 admitted_at) VALUES \
                 (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14) \
                 ON CONFLICT (content_id, corpus_kind) DO NOTHING",
                rusqlite::params![
                    manifest.content_id,
                    manifest.corpus_kind,
                    i64::from(manifest.manifest_version),
                    i64::from(manifest.n_source),
                    i64::from(manifest.k_repair),
                    i64::from(manifest.symbol_size),
                    original_content_length,
                    i64::from(manifest.min_viable_symbols),
                    symbol_hashes_text,
                    envelope_text,
                    manifest.signature,
                    manifest.signature_ml_dsa_65,
                    manifest.pqc_key_id,
                    admitted_at,
                ],
            )?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO content_symbols \
                     (content_id, symbol_id, retention_priority, symbol_bytes) \
                     VALUES (?1,?2,?3,?4) \
                     ON CONFLICT (content_id, symbol_id) DO UPDATE SET \
                       retention_priority = excluded.retention_priority, \
                       symbol_bytes = excluded.symbol_bytes",
                )?;
                for sym in &symbols {
                    stmt.execute(rusqlite::params![
                        sym.content_id,
                        i64::from(sym.symbol_id),
                        i64::from(sym.retention_priority),
                        sym.symbol_bytes,
                    ])?;
                }
            }
            // An aggregated tier's provenance row (opaque aggregation_meta).
            if let Some((agg, aggregation_level, fan_in, aggregated_at_unix_ms)) = aggregation {
                tx.execute(
                    "INSERT INTO content_aggregation (\
                     aggregate_content_id, source_corpus_kind, aggregation_level, fan_in, \
                     member_commitment, aggregation_meta, aggregated_at_unix_ms) \
                     VALUES (?1,?2,?3,?4,?5,?6,?7) \
                     ON CONFLICT (aggregate_content_id) DO NOTHING",
                    rusqlite::params![
                        agg.aggregate_content_id,
                        agg.source_corpus_kind,
                        aggregation_level,
                        fan_in,
                        agg.member_commitment,
                        agg.aggregation_meta,
                        aggregated_at_unix_ms,
                    ],
                )?;
            }
            tx.commit()
        })
        .await
        .map_err(|e| Error::Backend(format!("{label}: {e}")))
    }
}

impl SqliteBackend {}

/// v61 (CIRISPersist#934) — the directory executor on sqlite (the peer add,
/// the known-hash sighting, the purge write). Storage only: the decisions are
/// `federation::directory_admit`'s.
#[async_trait::async_trait]
impl crate::federation::directory_admit::DirectoryStore for SqliteBackend {
    async fn store_planned_peer_record(
        &self,
        planned: crate::federation::directory_admit::PlannedPeerRecord,
    ) -> Result<(), crate::federation::Error> {
        use crate::federation::directory_admit::{HeldPeerMeta, PeerMetaWrite};
        use crate::federation::Error;
        let db = |e: rusqlite::Error| Error::Backend(format!("add_peer_record sqlite: {e}"));
        let registration_envelope = serde_json::to_string(&planned.key.registration_envelope)
            .map_err(|e| Error::Backend(format!("envelope serialize: {e}")))?;
        // v31.4.0 (CIRISPersist#682) — THIS node's admission position (V126),
        // taken before the write closure: that closure holds the connection
        // lock and `parking_lot::Mutex` is not reentrant.
        let admitted_at = self.next_key_admission_position().await?.to_rfc3339();
        self.write(move |conn| -> Result<(), Error> {
            let (key, meta) = (&planned.key, &planned.meta);
            let tx = write_tx(conn).map_err(db)?;
            tx.execute(
                "INSERT INTO federation_keys (\
                    key_id, pubkey_ed25519_base64, pubkey_ml_dsa_65_base64, algorithm, \
                    identity_type, identity_ref, valid_from, valid_until, registration_envelope, \
                    original_content_hash, scrub_signature_classical, scrub_signature_pqc, \
                    scrub_key_id, scrub_timestamp, pqc_completed_at, persist_row_hash, roles, \
                    attestation_evidence, consent_role, admitted_at\
                 ) VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, NULL, ?7, ?8, ?9, NULL, ?10, ?11, NULL, \
                           ?12, NULL, NULL, ?13, ?14) \
                 ON CONFLICT(key_id) DO NOTHING",
                rusqlite::params![
                    key.key_id,
                    key.pubkey_ed25519_base64,
                    key.algorithm,
                    key.identity_type,
                    key.identity_ref,
                    key.valid_from.to_rfc3339(),
                    registration_envelope,
                    planned.original_content_hash,
                    key.scrub_signature_classical,
                    key.scrub_key_id,
                    key.scrub_timestamp.to_rfc3339(),
                    key.persist_row_hash,
                    // v13.0.0 (CIRISPersist#365) — the V020 column is NOT
                    // NULL; peer rows carry the 'unregistered' default.
                    crate::federation::types::consent_role::UNREGISTERED,
                    admitted_at,
                ],
            )
            .map_err(db)?;
            let held_pubkey: Option<String> = tx
                .query_row(
                    "SELECT pubkey_ed25519_base64 FROM federation_keys WHERE key_id = ?1",
                    [&key.key_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db)?;
            let held_meta = tx
                .query_row(
                    "SELECT transport_identity, removed_at \
                     FROM federation_peer_metadata WHERE key_id = ?1",
                    [&key.key_id],
                    |r| {
                        Ok(HeldPeerMeta {
                            transport_identity: r.get(0)?,
                            removed: r.get::<_, Option<String>>(1)?.is_some(),
                        })
                    },
                )
                .optional()
                .map_err(db)?;
            let now = meta.inserted_at.to_rfc3339();
            match crate::federation::directory_admit::peer_record_held_verdict(
                &planned,
                held_pubkey.as_deref(),
                held_meta.as_ref(),
            )? {
                PeerMetaWrite::Keep => {}
                PeerMetaWrite::ReAdd => {
                    tx.execute(
                        "UPDATE federation_peer_metadata SET \
                            alias = NULL, trust = 'untrusted', notes = NULL, \
                            policy_blob = NULL, transport_identity = ?2, \
                            removed_at = NULL, inserted_at = ?3, updated_at = ?3, \
                            persist_row_hash = ?4 \
                         WHERE key_id = ?1",
                        rusqlite::params![
                            key.key_id,
                            meta.transport_identity,
                            now,
                            meta.persist_row_hash
                        ],
                    )
                    .map_err(db)?;
                }
                PeerMetaWrite::Insert => {
                    tx.execute(
                        "INSERT INTO federation_peer_metadata (\
                            key_id, alias, trust, notes, policy_blob, \
                            transport_identity, removed_at, inserted_at, updated_at, persist_row_hash\
                         ) VALUES (?1, NULL, 'untrusted', NULL, NULL, ?2, NULL, ?3, ?3, ?4)",
                        rusqlite::params![
                            key.key_id,
                            meta.transport_identity,
                            now,
                            meta.persist_row_hash
                        ],
                    )
                    .map_err(db)?;
                }
            }
            tx.commit().map_err(db)
        })
        .await
    }

    async fn store_known_wire_hash(
        &self,
        kind: &str,
        content_hash: &str,
        advertised_by: Option<&str>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        let kind = kind.to_owned();
        let hash = content_hash.to_owned();
        let by = advertised_by.map(str::to_owned);
        // FIXED WIDTH micros with the `+00:00` suffix: this column is compared
        // as TEXT (by the monotonic guard below and by the eviction
        // predicate), so its rendering must be order-preserving whatever the
        // terminator, and match postgres TIMESTAMPTZ's resolution.
        let now_s = now.to_rfc3339_opts(chrono::SecondsFormat::Micros, false);
        self.write(move |guard| -> Result<usize, rusqlite::Error> {
            // Upsert: the same hash arrives on every wrap of edge's re-sweep,
            // and the bump is what makes the eviction floor meaningful (#776).
            // MONOTONIC: execution order is not observation order, so an
            // older sighting applied late must not move the column back.
            guard.execute(
                "INSERT INTO known_wire_hashes \
                     (kind, content_hash, last_advertised_at, advertised_by) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(kind, content_hash) DO UPDATE SET \
                     last_advertised_at = excluded.last_advertised_at, \
                     advertised_by = excluded.advertised_by \
                 WHERE excluded.last_advertised_at > known_wire_hashes.last_advertised_at",
                rusqlite::params![kind, hash, now_s, by],
            )
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("insert_known_wire_hash: {e}")))?;
        Ok(())
    }

    async fn store_purge_execution(
        &self,
        execution: &crate::federation::steward_purge::PurgeExecution,
        tombstones: &[crate::federation::steward_purge::PurgeTombstone],
    ) -> Result<crate::federation::steward_purge::PurgePutOutcome, crate::federation::Error> {
        // v62.0.3 (restored from the v61 line) — the header and every tombstone
        // are ONE transaction (Codex on PR #1057). The one writer connection
        // serializes it with every byte write's in-transaction tombstone look.
        let e = execution.clone();
        let ts = tombstones.to_vec();
        self
            .write(
                move |conn| -> Result<
                    crate::federation::steward_purge::PurgePutOutcome,
                    rusqlite::Error,
                > {
                    let tx = write_tx(conn)?;
                    let held: bool = tx
                        .query_row(
                            "SELECT 1 FROM purge_executions WHERE notice_id = ?1",
                            [&e.notice_id],
                            |_| Ok(true),
                        )
                        .optional()?
                        .unwrap_or(false);
                    if !held {
                        let position =
                            sqlite_next_plane_position(&tx, "purge_executions", "admitted_at")?;
                        tx.execute(
                            "INSERT INTO purge_executions (notice_id, selection_digest, \
                            claimant_key_id, record_count, notice_jcs, cosignatures_json, \
                            executed_by, origin, executed_at, admitted_at, finalized_at, \
                            legal_basis) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11)",
                            rusqlite::params![
                                e.notice_id,
                                e.selection_digest,
                                e.claimant_key_id,
                                i64::try_from(e.record_count).unwrap_or(i64::MAX),
                                e.notice_jcs,
                                e.cosignatures_json,
                                e.executed_by,
                                e.origin,
                                purge_instant_text(e.executed_at),
                                purge_instant_text(position),
                                e.legal_basis,
                            ],
                        )?;
                    }
                    let mut inserted = Vec::with_capacity(ts.len());
                    {
                        let mut stmt = tx.prepare(
                            "INSERT INTO purge_tombstones \
                            (notice_id, plane, record_ref, ordinal, derived_from) \
                         VALUES (?1, ?2, ?3, ?4, ?5) \
                         ON CONFLICT (notice_id, plane, record_ref) DO NOTHING",
                        )?;
                        for t in &ts {
                            let n = stmt.execute(rusqlite::params![
                                t.notice_id,
                                t.plane.as_str(),
                                t.record_ref,
                                i64::try_from(t.ordinal).unwrap_or(i64::MAX),
                                t.derived_from,
                            ])?;
                            inserted.push(n > 0);
                        }
                    }
                    tx.commit()?;
                    Ok(crate::federation::steward_purge::PurgePutOutcome {
                        header_inserted: !held,
                        tombstones_inserted: inserted,
                    })
                },
            )
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge_put_execution: {e}")))
    }
}

/// v61 (CIRISPersist#934) — the blob plane's executor on sqlite (the chunk
/// floor's transaction, the stream plane's records). Storage only: the
/// decisions are `federation::blob_admit`'s.
#[async_trait::async_trait]
impl crate::federation::blob_admit::BlobFloorStore for SqliteBackend {
    fn tombstone_plane_present(&self) -> bool {
        // v62.0.0 (slice E2b) — every store is the edition-2 baseline, which
        // carries the bytes-plane tombstone table: there is no schema without
        // it to answer for.
        true
    }

    #[cfg(test)]
    async fn pause_after_tombstone_precheck(&self) {
        self.test_hooks()
            .pause_if_armed(crate::store::test_hooks::BYTES_AFTER_TOMBSTONE_PRECHECK)
            .await;
    }

    async fn store_planned_chunk_batch(
        &self,
        batch: crate::federation::blob_admit::PlannedChunkBatch,
    ) -> Result<
        Vec<(usize, crate::federation::blob_admit::ItemAppended)>,
        crate::federation::BlobError,
    > {
        use crate::federation::blob_admit::{HeldStream, StreamClaimWrite};
        use crate::federation::BlobError;
        let db = |e: rusqlite::Error| BlobError::Backend(format!("put_blob_chunk tx: {e}"));
        let now_iso = crate::host::clock::now().to_rfc3339();
        self.write(
            move |conn| -> Result<Vec<(usize, ItemAppended)>, BlobError> {
                let mut tx = write_tx(conn).map_err(db)?;
                // #957 — every floor statement is a cached prepared statement, so
                // its SQLite VM-step cost can be read back (I286 measures it).
                let mut steps: u64 = 0;
                // #837 (§12.9 / I41) — the STREAM's row, insert-if-absent in this
                // transaction, then judged.
                {
                    let mut st = tx
                        .prepare_cached(
                            "INSERT INTO federation_streams \
                            (stream_id, cohort_scope, community_key_id, owner_key_id, created_at) \
                         VALUES (?1, ?2, ?3, ?4, ?5) \
                         ON CONFLICT (stream_id) DO NOTHING",
                        )
                        .map_err(db)?;
                    st.execute(rusqlite::params![
                        batch.stream_id,
                        batch.cohort_scope,
                        batch.claim.community_key_id,
                        batch.claim.owner_key_id,
                        now_iso,
                    ])
                    .map_err(db)?;
                    steps += vm_steps(&st);
                }
                let held = {
                    let mut st = tx
                        .prepare_cached(
                            "SELECT cohort_scope, community_key_id, owner_key_id, abandoned_at \
                           FROM federation_streams WHERE stream_id = ?1",
                        )
                        .map_err(db)?;
                    let v = st
                        .query_row(rusqlite::params![batch.stream_id], |r| {
                            Ok(HeldStream {
                                cohort_scope: r.get(0)?,
                                community_key_id: r.get(1)?,
                                owner_key_id: r.get(2)?,
                                abandoned: r.get::<_, Option<String>>(3)?.is_some(),
                            })
                        })
                        .map_err(db)?;
                    steps += vm_steps(&st);
                    v
                };
                if crate::federation::blob_admit::stream_claim_verdict(&batch, &held)?
                    == StreamClaimWrite::Adopt
                {
                    // The predicate makes two adopters resolve to one.
                    let n = tx
                        .execute(
                            "UPDATE federation_streams SET owner_key_id = ?2 \
                          WHERE stream_id = ?1 AND owner_key_id IS NULL",
                            rusqlite::params![batch.stream_id, batch.claim.owner_key_id],
                        )
                        .map_err(db)?;
                    if n == 0 {
                        return Err(crate::federation::blob_admit::foreign_stream(&batch, &held));
                    }
                }
                let ctx = SqliteChunkTx {
                    stream_id: &batch.stream_id,
                    epoch_i64: batch.epoch_i64,
                    scope: &batch.cohort_scope,
                    tier: &batch.tier,
                    owner_key_id: batch.claim.owner_key_id.as_deref(),
                    group_key_id: batch.claim.community_key_id.as_deref(),
                    now_iso: &now_iso,
                    binding: batch.binding.as_ref(),
                    bind_as_declared: batch.bind_as_declared,
                    stream_key: batch.claim.stream_key,
                    tombstones: &batch.tombstones,
                };
                let mut appended = Vec::with_capacity(batch.rows.len());
                for row in &batch.rows {
                    let sp = tx.savepoint().map_err(db)?;
                    let got = sqlite_append_chunk_item(&sp, &ctx, row, &mut steps).map_err(db)?;
                    if matches!(got, ItemAppended::Ok) {
                        sp.commit().map_err(db)?;
                    }
                    // Anything else: `sp` drops and rolls back to its savepoint —
                    // no blob row, no index row, no counter step, no binding.
                    appended.push((row.slot, got));
                }
                #[cfg(test)]
                chunk_floor_cost::record(&batch.stream_id, steps);
                #[cfg(not(test))]
                let _ = steps;
                // Nothing landed ⇒ nothing is written, the stream row either.
                if appended.iter().any(|(_, a)| matches!(a, ItemAppended::Ok)) {
                    tx.commit().map_err(db)?;
                }
                Ok(appended)
            },
        )
        .await
    }

    async fn read_stream_chunk_hashes(
        &self,
        stream_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        let sid = stream_id.to_owned();
        self.read(move |conn| sqlite_load_stream_chunk_hashes(conn, &sid))
            .await
    }

    async fn stream_manifests(
        &self,
        stream_id: &str,
    ) -> Result<Vec<[u8; 32]>, crate::federation::BlobError> {
        let sid = stream_id.to_owned();
        let raw: Vec<Vec<u8>> = self
            .read(move |conn| -> Result<Vec<Vec<u8>>, rusqlite::Error> {
                let mut stmt = conn.prepare(
                    "SELECT DISTINCT manifest_sha256 FROM federation_dag_chunks \
                      WHERE stream_id = ?1 ORDER BY manifest_sha256",
                )?;
                let it = stmt.query_map(rusqlite::params![sid], |r| r.get(0))?;
                it.collect()
            })
            .await
            .map_err(|e| crate::federation::BlobError::Backend(format!("stream_manifests: {e}")))?;
        raw.iter()
            .map(|m| {
                <[u8; 32]>::try_from(m.as_slice()).map_err(|_| {
                    crate::federation::BlobError::Backend(
                        "stream_manifests: a 32-byte manifest address".into(),
                    )
                })
            })
            .collect()
    }

    async fn streams_of_manifest(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Vec<String>, crate::federation::BlobError> {
        let sha = sha256.to_vec();
        self.read(move |conn| -> Result<Vec<String>, rusqlite::Error> {
            let mut stmt = conn.prepare_cached(
                "SELECT DISTINCT stream_id FROM federation_dag_chunks \
                  WHERE manifest_sha256 = ?1 ORDER BY stream_id",
            )?;
            let it = stmt.query_map([sha], |r| r.get(0))?;
            it.collect()
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("streams_of_manifest: {e}")))
    }

    async fn stream_producer(
        &self,
        stream_id: &str,
    ) -> Result<Option<String>, crate::federation::BlobError> {
        use rusqlite::OptionalExtension as _;
        let sid = stream_id.to_owned();
        self.read(move |conn| -> Result<_, rusqlite::Error> {
            conn.prepare_cached(
                "SELECT producer_key_id FROM federation_stream_sth \
                  WHERE stream_id = ?1 ORDER BY tree_size DESC LIMIT 1",
            )?
            .query_row([sid], |r| r.get(0))
            .optional()
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("stream_producer: {e}")))
    }

    async fn store_stream_sth(
        &self,
        sth: crate::federation::blob_admit::PlannedSth<'_>,
    ) -> Result<Option<Vec<u8>>, crate::federation::BlobError> {
        use crate::federation::BlobError;
        let db = |e: rusqlite::Error| BlobError::Backend(format!("put_stream_sth: {e}"));
        let stream_id = sth.stream_id.to_owned();
        let tree_size = sth.tree_size_i64;
        let root = sth.sth.root_hash.to_vec();
        // v62.0.0 (PIN-fix2) — Verify's instant, back as the column's.
        let signed_at = crate::verify::utc::from_verify(sth.sth.timestamp)
            .map_err(|e| BlobError::Backend(format!("put_stream_sth: {e}")))?
            .to_rfc3339();
        let producer = sth.producer_key_id.to_owned();
        let (signature_blob, witness_json) = (sth.signature_blob, sth.witness_json);
        self.write(move |conn| -> Result<Option<Vec<u8>>, BlobError> {
            let tx = write_tx(conn).map_err(db)?;
            let inserted = tx
                .execute(
                    "INSERT INTO federation_stream_sth (\
                        stream_id, tree_size, epoch, root_hash, signed_at, \
                        producer_key_id, signature_blob, witness_signatures\
                     ) VALUES (?1, ?2, 0, ?3, ?4, ?5, ?6, ?7) \
                     ON CONFLICT (stream_id, tree_size) DO NOTHING",
                    rusqlite::params![
                        stream_id,
                        tree_size,
                        root,
                        signed_at,
                        producer,
                        signature_blob,
                        witness_json,
                    ],
                )
                .map_err(db)?;
            if inserted == 0 {
                let held: Vec<u8> = tx
                    .query_row(
                        "SELECT root_hash FROM federation_stream_sth \
                          WHERE stream_id = ?1 AND tree_size = ?2",
                        rusqlite::params![stream_id, tree_size],
                        |r| r.get(0),
                    )
                    .map_err(db)?;
                return Ok(Some(held));
            }
            tx.commit().map_err(db)?;
            Ok(None)
        })
        .await
    }

    async fn store_delivery_receipt(
        &self,
        planned: crate::federation::blob_admit::PlannedReceipt<'_>,
    ) -> Result<crate::federation::blob_admit::ReceiptWrite, crate::federation::BlobError> {
        use crate::federation::blob_admit::ReceiptWrite;
        use crate::federation::BlobError;
        let db = |e: rusqlite::Error| BlobError::Backend(format!("put_delivery_receipt: {e}"));
        let r = planned.receipt;
        let (stream_id, subscriber) = (r.stream_id.clone(), r.subscriber_key_id.clone());
        let root = r.chunk_root.to_vec();
        let (k, epoch) = (planned.k_i64, planned.epoch_i64);
        let signature_blob = planned.signature_blob;
        let received_at = planned.received_at.to_rfc3339();
        self.write(move |conn| -> Result<ReceiptWrite, BlobError> {
            let tx = write_tx(conn).map_err(db)?;
            let published: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM federation_stream_sth \
                      WHERE stream_id = ?1 AND root_hash = ?2 AND tree_size >= ?3",
                    rusqlite::params![stream_id, root, k],
                    |r| r.get(0),
                )
                .map_err(db)?;
            if published == 0 {
                return Ok(ReceiptWrite::Unpublished);
            }
            let inserted = tx
                .execute(
                    "INSERT INTO federation_stream_delivery_receipts (\
                        stream_id, subscriber_key_id, epoch, k, chunk_root, \
                        signature_blob, received_at\
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                     ON CONFLICT (stream_id, subscriber_key_id, k) DO NOTHING",
                    rusqlite::params![
                        stream_id,
                        subscriber,
                        epoch,
                        k,
                        root,
                        signature_blob,
                        received_at
                    ],
                )
                .map_err(db)?;
            if inserted == 0 {
                let held: Vec<u8> = tx
                    .query_row(
                        "SELECT chunk_root FROM federation_stream_delivery_receipts \
                          WHERE stream_id = ?1 AND subscriber_key_id = ?2 AND k = ?3",
                        rusqlite::params![stream_id, subscriber, k],
                        |r| r.get(0),
                    )
                    .map_err(db)?;
                return Ok(ReceiptWrite::Held(held));
            }
            tx.commit().map_err(db)?;
            Ok(ReceiptWrite::Inserted)
        })
        .await
    }

    async fn store_stream_dek(
        &self,
        record: &crate::federation::StreamDekRecord,
        epoch_i64: i64,
    ) -> Result<crate::federation::StreamDekRecord, crate::federation::BlobError> {
        let r = record.clone();
        self.write(
            move |conn| -> Result<crate::federation::StreamDekRecord, rusqlite::Error> {
                let tx = write_tx(conn)?;
                tx.execute(
                    "INSERT INTO federation_stream_deks \
                        (stream_id, epoch, owner_key_id, cohort_scope, group_key_id, \
                         self_retention_wrap, supplied, room_epoch) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
                     ON CONFLICT (stream_id, epoch) DO NOTHING",
                    rusqlite::params![
                        r.stream_id,
                        epoch_i64,
                        r.owner_key_id,
                        r.cohort_scope,
                        r.group_key_id,
                        r.self_retention_wrap,
                        r.supplied,
                        r.room_epoch.map(|e| i64::try_from(e).unwrap_or(i64::MAX))
                    ],
                )?;
                let stored = tx.query_row(
                    &format!("{SQLITE_STREAM_DEK_SELECT} WHERE d.stream_id = ?1 AND d.epoch = ?2"),
                    rusqlite::params![r.stream_id, epoch_i64],
                    sqlite_stream_dek_row,
                )?;
                tx.commit()?;
                Ok(stored)
            },
        )
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("stream_dek_insert: {e}")))
    }

    async fn store_stream_dek_grants(
        &self,
        stream_id: &str,
        epoch: u64,
        sealer_key_id: &str,
        cohort_scope: &str,
        wraps: &[crate::federation::GrantWrap],
    ) -> Result<usize, crate::federation::BlobError> {
        let (sid, sealer, scope) = (
            stream_id.to_owned(),
            sealer_key_id.to_owned(),
            cohort_scope.to_owned(),
        );
        let ep = epoch as i64;
        let wraps = wraps.to_vec();
        self.write(move |conn| -> Result<usize, rusqlite::Error> {
            let tx = write_tx(conn)?;
            let mut inserted = 0usize;
            for w in &wraps {
                inserted += tx.execute(
                    "INSERT INTO federation_stream_dek_grants (\
                        stream_id, epoch, sealer_key_id, recipient_key_id, wrap_algorithm, \
                        wrapped_dek, cohort_scope\
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                     ON CONFLICT (stream_id, epoch, sealer_key_id, recipient_key_id) DO NOTHING",
                    rusqlite::params![
                        sid,
                        ep,
                        sealer,
                        w.recipient_key_id,
                        w.wrap_algorithm,
                        w.wrapped_dek,
                        scope
                    ],
                )?;
            }
            tx.commit()?;
            Ok(inserted)
        })
        .await
        .map_err(|e| crate::federation::BlobError::Backend(format!("stream_dek_put_grants: {e}")))
    }
}

impl SqliteBackend {
    /// v61 (CIRISPersist#934) — a holding-claim write's error, as the claim
    /// doors have always mapped it: a takedown that committed under the
    /// write, an FK or UNIQUE violation on the claim, else the store's.
    fn blob_write_error(door: &str, e: &rusqlite::Error) -> crate::federation::BlobError {
        if let Some(purged) = sqlite_purged_at_write(e) {
            return purged;
        }
        let msg = e.to_string();
        if msg.contains("FOREIGN KEY") {
            crate::federation::BlobError::AttestationEmissionFailed(format!(
                "FK violation on the holding claim: {msg}"
            ))
        } else if msg.contains("UNIQUE constraint failed") {
            crate::federation::BlobError::AttestationEmissionFailed(format!(
                "attestation_id collision: {msg}"
            ))
        } else {
            crate::federation::BlobError::Backend(format!("{door} tx: {msg}"))
        }
    }
}

/// v61 (CIRISPersist#934) — the blob writes' half of the blob plane's
/// executor on sqlite.
#[async_trait::async_trait]
impl crate::federation::blob_admit::BlobWriteStore for SqliteBackend {
    fn blob_admission_gate(&self) -> Option<crate::federation::AdmissionGate> {
        self.admission_gate()
    }

    async fn delete_blob_unless_claimed(
        &self,
        sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        // v62.0.0 (wave T2) — the reap of a refused edition-2 claim's bytes.
        Self::delete_blob_unless_claimed(self, sha256).await
    }

    async fn store_planned_blob(
        &self,
        planned: crate::federation::blob_admit::PlannedBlob,
    ) -> Result<(), crate::federation::BlobError> {
        let door = planned.door;
        // v54.0.0 (Codex round 3 on PR #1050) — the row and its V184
        // association are ONE transaction (I611).
        #[cfg(test)]
        let inject_association_fault = self
            .test_hooks()
            .fail_if_armed("store_blob_local_association")
            .is_err();
        #[cfg(not(test))]
        let inject_association_fault = false;
        // V053's last_accessed_at sentinel: the real wall clock, so a fresh
        // blob's last_accessed_at matches its first_seen_at.
        let now_iso = crate::host::clock::now().to_rfc3339();
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            let r = &planned.row;
            let sha_vec = r.sha256.to_vec();
            let tx = write_tx(conn)?;
            // v60.1.0 (#1070) — the tombstone again, under the write.
            sqlite_refuse_tombstoned_at_write(&tx, &sha_vec, &planned.tombstones)?;
            // #846 (§5) / #984 (V177) — the row records its author and group;
            // first write wins on the address.
            tx.execute(
                "INSERT INTO federation_blobs (\
                    sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
                    last_accessed_at, access_count, cohort_scope, crypto_tier, author_key_id, \
                    group_key_id\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, ?11) \
                 ON CONFLICT (sha256) DO NOTHING",
                rusqlite::params![
                    sha_vec,
                    r.storage_kind,
                    r.bytes_inline,
                    r.external_ref,
                    r.size_bytes,
                    r.media_type,
                    now_iso,
                    r.cohort_scope,
                    r.tier,
                    r.author_key_id,
                    r.group_key_id,
                ],
            )?;
            if planned.associate {
                if inject_association_fault {
                    return Err(rusqlite::Error::InvalidParameterName(
                        "store_blob_local association: injected fault".into(),
                    ));
                }
                tx.execute(
                    "INSERT INTO federation_blob_associations (sha256, cohort_scope, group_key_id) \
                     VALUES (?1, ?2, COALESCE(?3, '')) ON CONFLICT DO NOTHING",
                    rusqlite::params![sha_vec, r.cohort_scope, r.group_key_id],
                )?;
            }
            if let Some(b) = &planned.binding {
                let ep = i64::try_from(b.epoch).unwrap_or(i64::MAX);
                // #848 — the minter is the AUTHOR, as declared (§11).
                tx.execute(
                    "INSERT INTO federation_community_blob_epoch \
                        (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                     VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT (at_rest_sha256) DO NOTHING",
                    rusqlite::params![sha_vec, b.community_key_id, b.minter_key_id, ep],
                )?;
            }
            // v62.0.0 (T2-fix11; CC 6.1.3) — no claim row here: a holding
            // claim is the composite edition-2 statement the door admits
            // after this commits (`blob_admit::put_blob_planned`).
            tx.commit()
        })
        .await
        .map_err(|e| Self::blob_write_error(door, &e))?;
        Ok(())
    }

    async fn store_planned_announcement(
        &self,
        planned: crate::federation::blob_admit::PlannedAnnouncement,
    ) -> Result<bool, crate::federation::BlobError> {
        // v62.0.0 (E8-fix2; T2-fix11) — the announce writes no claim row:
        // the claim is a `custody` statement admitted after this commits.
        let held = self
            .write(move |conn| -> Result<bool, rusqlite::Error> {
                let sha_vec = planned.sha256.to_vec();
                let tx = write_tx(conn)?;
                // §11.5 / I28 — a sealed-tier token announces a row a cascade
                // already stored and bound; #833 — an evicted binding is an
                // eviction RECORD, not a bound row. The connection mutex is
                // sqlite's serialization boundary (§11.4).
                let held: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM federation_blobs WHERE sha256 = ?1) \
                        AND (?2 OR EXISTS(SELECT 1 FROM federation_community_blob_epoch \
                                           WHERE at_rest_sha256 = ?1 AND evicted_at IS NULL))",
                    rusqlite::params![sha_vec, !planned.needs_binding],
                    |r| r.get(0),
                )?;
                if !held {
                    return Ok(false);
                }
                // #846 (§5) — a row the cascade could not attribute takes the
                // announcer's key; a recorded author is never overwritten.
                tx.execute(
                    "UPDATE federation_blobs SET author_key_id = ?2 \
                      WHERE sha256 = ?1 AND author_key_id IS NULL",
                    rusqlite::params![sha_vec, planned.author_key_id],
                )?;
                tx.commit()?;
                Ok(true)
            })
            .await
            .map_err(|e| Self::blob_write_error("put_blob", &e))?;
        Ok(held)
    }

    async fn store_planned_dag(
        &self,
        planned: crate::federation::blob_admit::PlannedDag,
    ) -> Result<(), crate::federation::BlobError> {
        let now_iso = crate::host::clock::now().to_rfc3339();
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            let tx = write_tx(conn)?;
            for row in &planned.rows {
                let sha_vec = row.sha256.to_vec();
                // v60.1.0 (#1070) — the tombstone again, under the write.
                sqlite_refuse_tombstoned_at_write(&tx, &sha_vec, &planned.tombstones)?;
                tx.execute(
                    "INSERT INTO federation_blobs (\
                        sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
                        last_accessed_at, access_count\
                     ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, 0) \
                     ON CONFLICT (sha256) DO NOTHING",
                    rusqlite::params![
                        sha_vec,
                        row.storage_kind,
                        row.bytes_inline,
                        row.external_ref,
                        row.size_bytes,
                        now_iso,
                    ],
                )?;
            }
            sqlite_insert_dag_links(&tx, &planned)?;
            tx.commit()
        })
        .await
        .map_err(|e| {
            sqlite_purged_at_write(&e).unwrap_or_else(|| {
                crate::federation::BlobError::Backend(format!("put_blob_chunks tx: {e}"))
            })
        })
    }

    async fn store_planned_dag_over_held(
        &self,
        planned: crate::federation::blob_admit::PlannedDag,
    ) -> Result<(), crate::federation::BlobError> {
        use crate::federation::BlobError;
        let db =
            |e: rusqlite::Error| BlobError::Backend(format!("put_dag_manifest_over_held: {e}"));
        let now_iso = crate::host::clock::now().to_rfc3339();
        self.write(move |conn| -> Result<(), BlobError> {
            let tx = write_tx(conn).map_err(db)?;
            for (idx, (chunk_sha, size)) in planned.held_chunks.iter().enumerate() {
                let held: Option<(String, String, i64)> = tx
                    .query_row(
                        "SELECT storage_kind, crypto_tier, size_bytes \
                         FROM federation_blobs WHERE sha256 = ?1",
                        rusqlite::params![chunk_sha.to_vec()],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()
                    .map_err(db)?;
                crate::federation::blob_admit::held_dag_chunk_verdict(idx, chunk_sha, *size, held)?;
            }
            // v60.1.0 (#1070) — the tombstones again, under the write: the
            // manifest's own and every chunk's.
            for sha in planned
                .rows
                .iter()
                .map(|r| &r.sha256)
                .chain(planned.held_chunks.iter().map(|(c, _)| c))
            {
                crate::federation::steward_purge::refuse_tombstoned_at_write(
                    sha,
                    sqlite_tombstone_at_write(&tx, sha, &planned.tombstones).map_err(db)?,
                    &planned.tombstones,
                )?;
            }
            for row in &planned.rows {
                tx.execute(
                    "INSERT INTO federation_blobs (\
                        sha256, storage_kind, bytes_inline, external_ref, size_bytes, \
                        media_type, last_accessed_at, access_count\
                     ) VALUES (?1, ?2, ?3, NULL, ?4, NULL, ?5, 0) \
                     ON CONFLICT (sha256) DO NOTHING",
                    rusqlite::params![
                        row.sha256.to_vec(),
                        row.storage_kind,
                        row.bytes_inline,
                        row.size_bytes,
                        now_iso,
                    ],
                )
                .map_err(db)?;
            }
            sqlite_insert_dag_links(&tx, &planned).map_err(db)?;
            tx.commit().map_err(db)
        })
        .await
    }

    async fn store_planned_seal(
        &self,
        planned: crate::federation::blob_admit::PlannedSeal,
    ) -> Result<crate::federation::blob_admit::SealWrite, crate::federation::BlobError> {
        use crate::federation::blob_admit::SealWrite;
        let now_iso = crate::host::clock::now().to_rfc3339();
        self.write(move |conn| -> Result<SealWrite, rusqlite::Error> {
            let p = &planned;
            let tx = write_tx(conn)?;
            // #954 — an abandoned stream is never sealed.
            let abandoned: bool = tx
                .query_row(
                    "SELECT abandoned_at IS NOT NULL FROM federation_streams WHERE stream_id = ?1",
                    rusqlite::params![p.stream_id],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(false);
            if abandoned {
                return Ok(SealWrite::Abandoned);
            }
            // §12.3 — the stream must still hold the chunks the manifest was
            // built over.
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM federation_stream_chunks WHERE stream_id = ?1",
                rusqlite::params![p.stream_id],
                |r| r.get(0),
            )?;
            if count != p.expected_chunks {
                return Ok(SealWrite::StreamMoved(count));
            }
            let sha_vec = p.spec.sha256.to_vec();
            let group = &p.spec.group_key_id;
            // #846 (§5) — the manifest's author is the stream's owner, read in
            // this transaction (NULL for an unclaimed stream).
            tx.execute(
                "INSERT INTO federation_blobs (\
                    sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
                    last_accessed_at, access_count, cohort_scope, crypto_tier, author_key_id, \
                    group_key_id\
                 ) VALUES (?1, 'chunk_dag', ?2, NULL, ?3, ?4, ?5, 0, ?6, ?7, \
                           (SELECT owner_key_id FROM federation_streams WHERE stream_id = ?8), \
                           ?9) \
                 ON CONFLICT (sha256) DO NOTHING",
                rusqlite::params![
                    sha_vec,
                    p.spec.body,
                    p.size_bytes,
                    p.media_type,
                    now_iso,
                    p.cohort_scope,
                    p.tier,
                    p.stream_id,
                    group
                ],
            )?;
            if let Some(b) = &p.binding {
                let ep = i64::try_from(b.epoch).unwrap_or(i64::MAX);
                // #848 — current-and-enabled against the MINTER's own state.
                let n = tx.execute(
                    "INSERT INTO federation_community_blob_epoch \
                        (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                     SELECT ?1, ?2, ?3, ?4 \
                      WHERE EXISTS (SELECT 1 FROM federation_community_dek \
                                     WHERE community_key_id = ?2 AND minter_key_id = ?3 AND epoch = ?4 \
                                       AND key_state = 'enabled') \
                       AND ?4 = COALESCE((SELECT epoch FROM federation_community_dek_epoch \
                                           WHERE community_key_id = ?2 AND minter_key_id = ?3), 0) \
                     ON CONFLICT (at_rest_sha256) DO NOTHING",
                    rusqlite::params![sha_vec, b.community_key_id, b.minter_key_id, ep],
                )?;
                let already: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM federation_community_blob_epoch \
                                    WHERE at_rest_sha256 = ?1 AND community_key_id = ?2 \
                                      AND minter_key_id = ?3 AND epoch = ?4)",
                    rusqlite::params![sha_vec, b.community_key_id, b.minter_key_id, ep],
                    |r| r.get(0),
                )?;
                if n == 0 && !already {
                    return Ok(SealWrite::EpochMoved);
                }
            }
            // #954 — a v3 root's children, one transaction with the root.
            for c in &p.spec.children {
                let child_sha = c.sha256.to_vec();
                tx.execute(
                    "INSERT INTO federation_blobs (\
                        sha256, storage_kind, bytes_inline, external_ref, size_bytes, media_type, \
                        last_accessed_at, access_count, cohort_scope, crypto_tier, author_key_id, \
                        group_key_id\
                     ) VALUES (?1, 'inline', ?2, NULL, ?3, NULL, ?4, 0, ?5, ?6, \
                               (SELECT owner_key_id FROM federation_streams WHERE stream_id = ?7), \
                               ?8) \
                     ON CONFLICT (sha256) DO NOTHING",
                    rusqlite::params![
                        child_sha,
                        c.body,
                        i64::try_from(c.body.len()).unwrap_or(i64::MAX),
                        now_iso,
                        p.cohort_scope,
                        p.tier,
                        p.stream_id,
                        group
                    ],
                )?;
                if let Some(b) = &p.binding {
                    let ep = i64::try_from(b.epoch).unwrap_or(i64::MAX);
                    tx.execute(
                        "INSERT INTO federation_community_blob_epoch \
                            (at_rest_sha256, community_key_id, minter_key_id, epoch) \
                         VALUES (?1, ?2, ?3, ?4) ON CONFLICT (at_rest_sha256) DO NOTHING",
                        rusqlite::params![child_sha, b.community_key_id, b.minter_key_id, ep],
                    )?;
                }
                tx.execute(
                    "INSERT INTO federation_manifest_children (root_sha256, child_index, child_sha256) \
                     VALUES (?1, ?2, ?3) ON CONFLICT (root_sha256, child_index) DO NOTHING",
                    rusqlite::params![
                        sha_vec,
                        i64::try_from(c.index).unwrap_or(i64::MAX),
                        child_sha
                    ],
                )?;
            }
            // v53.1.0 (#979) — the manifest's chunks, from the stream's own rows.
            sqlite_link_dag_chunks(&tx, &sha_vec, &p.stream_id)?;
            tx.execute(
                "UPDATE federation_stream_chunks SET sealed_at = ?2 WHERE stream_id = ?1",
                rusqlite::params![p.stream_id, now_iso],
            )?;
            tx.commit()?;
            Ok(SealWrite::Sealed)
        })
        .await
        .map_err(|e| {
            crate::federation::BlobError::Backend(format!("seal_stream_with_scope tx: {e}"))
        })
    }
}

/// v61 (CIRISPersist#934) — Codex r2 on #1065: a DAG manifest's chunk
/// relation, written in its row's transaction.
fn sqlite_insert_dag_links(
    tx: &rusqlite::Transaction<'_>,
    planned: &crate::federation::blob_admit::PlannedDag,
) -> Result<(), rusqlite::Error> {
    if let Some(m) = planned.manifest_sha() {
        for (seq, chunk) in &planned.links {
            tx.execute(
                "INSERT INTO federation_dag_chunks (manifest_sha256, seq, chunk_sha256, stream_id) \
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT (manifest_sha256, stream_id, seq) DO NOTHING",
                rusqlite::params![m.to_vec(), seq, chunk, planned.link_stream],
            )?;
        }
    }
    Ok(())
}

/// v61 (CIRISPersist#934, S4b) — the transport-destination executor on
/// sqlite. Storage only: the decisions are `federation::transport_admit`'s.
#[async_trait::async_trait]
impl crate::federation::transport_admit::TransportStore for SqliteBackend {
    async fn store_planned_destination(
        &self,
        planned: crate::federation::transport_admit::PlannedDestination<'_>,
    ) -> Result<(), crate::federation::Error> {
        let destination = planned.destination;
        let d = destination.clone();
        let asserted = d.asserted_at.to_rfc3339();
        let last_seen = d.last_seen_at.map(|t| t.to_rfc3339());
        let retired = d.retired_at.map(|t| t.to_rfc3339());
        let epoch = planned.epoch_i64;
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            // #443 route-table put: keyed on (occ, kind) — `destination` is
            // payload — and GUARDED monotonic on (epoch, asserted_at)
            // lexicographic. A stale assertion is a silent no-op. The
            // asserted_at TEXT comparison is chronological for our uniform
            // RFC-3339 UTC encoding (to_rfc3339, "+00:00").
            //
            // v21.4.0 (CIRISPersist#515) — SIGNED WINS THE SHARED KEY. An
            // unsigned writer (the occurrence projection / edge announce)
            // carries no signature to offer, so it can NEVER demote a
            // signed row:
            // - signature columns are preserved UNCONDITIONALLY (the
            //   v21.3.0 preserve-on-equal still demoted on any content
            //   delta — the live canonical's admitted row landed
            //   signature=NULL and the #393 item-2 gate missed);
            // - an unsigned write that would CHANGE a signed row's material
            //   content (destination + both transport pubkeys) is a silent
            //   no-op (same posture as a stale assertion): the SIGNED
            //   content is authoritative, and updating row fields while
            //   keeping the old signature would serve a row whose plain
            //   fields diverge from its signed envelope. Same-content
            //   liveness refreshes (clocks) still apply.
            // An unsigned row (signature IS NULL) keeps the plain monotonic
            // upsert exactly as before.
            //
            // v21.17.1 (CIRISPersist#541) — THE PRESERVE SET MUST EQUAL THE
            // VERIFIED SET. #515 modelled "material content" as three columns
            // (destination + both transport pubkeys) and guarded only those,
            // leaving `asserted_at`, `epoch`, `binding_provenance` and
            // `retired_at` freely writable on a SIGNED row while the signature
            // and envelope were preserved. But `verify_signed_transport_
            // destination` (federation/admission.rs) checks NINE fields —
            // every column here except `last_seen_at`. So a "same-content
            // liveness refresh" desynchronised the typed row from its own
            // signed envelope, and persist's own verifier then rejected the
            // row on replication with `typed asserted_at diverges from the
            // signed envelope`. This was not an edge case: the monotonic
            // guard REQUIRES `excluded.asserted_at > stored.asserted_at`, so
            // every accepted unsigned refresh corrupted the row BY
            // CONSTRUCTION. Live effect: the canonical's own signed binding
            // went divergent locally, replicated, was refused by every peer,
            // and the #393 item-2 hybrid-route gate then dropped all inbound
            // frames from it — the trace plane went dark with no error at the
            // drop site.
            // The rule is now structural rather than enumerated: on a signed
            // row an unsigned writer may advance ONLY `last_seen_at` (the one
            // column the verifier does not cover — advisory liveness, "NOT a
            // lease"); every verifier-covered column is preserved so the
            // signature and the fields it attests to move as ONE unit.
            // Behaviour is unchanged for unsigned rows, and unchanged for the
            // differing-material-content case (still a whole-statement no-op
            // via the WHERE guard, which is left exactly as #515 wrote it).
            // v36.0.0 (#668) — THIS node's serve position (V130). The unsigned
            // door stamps it on INSERT and re-stamps only through the
            // `signature IS NULL` arm below: on a SIGNED row this door may
            // advance ONLY `last_seen_at` (advisory liveness, "NOT a lease",
            // outside the verifier's nine fields), and re-serving the signed
            // stream on every liveness ping would churn it for content no
            // verifier covers.
            let admitted_at =
                sqlite_next_plane_position(conn, "transport_destinations", POS_ASSERTED)?;
            conn.execute(
                "INSERT INTO transport_destinations \
                    (occurrence_key_id, transport_kind, destination, asserted_at, last_seen_at, \
                     transport_ed25519_pubkey_base64, transport_x25519_pubkey_base64, \
                     binding_provenance, epoch, retired_at, \
                     attesting_key_id, signed_envelope, signature, admitted_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, NULL, NULL, ?11) \
                 ON CONFLICT(occurrence_key_id, transport_kind) \
                 DO UPDATE SET destination = CASE WHEN transport_destinations.signature IS NULL \
                        THEN excluded.destination ELSE transport_destinations.destination END, \
                    asserted_at = CASE WHEN transport_destinations.signature IS NULL \
                        THEN excluded.asserted_at ELSE transport_destinations.asserted_at END, \
                    last_seen_at = excluded.last_seen_at, \
                    transport_ed25519_pubkey_base64 = \
                        CASE WHEN transport_destinations.signature IS NULL \
                        THEN excluded.transport_ed25519_pubkey_base64 \
                        ELSE transport_destinations.transport_ed25519_pubkey_base64 END, \
                    transport_x25519_pubkey_base64 = \
                        CASE WHEN transport_destinations.signature IS NULL \
                        THEN excluded.transport_x25519_pubkey_base64 \
                        ELSE transport_destinations.transport_x25519_pubkey_base64 END, \
                    binding_provenance = CASE WHEN transport_destinations.signature IS NULL \
                        THEN excluded.binding_provenance \
                        ELSE transport_destinations.binding_provenance END, \
                    epoch = CASE WHEN transport_destinations.signature IS NULL \
                        THEN excluded.epoch ELSE transport_destinations.epoch END, \
                    retired_at = CASE WHEN transport_destinations.signature IS NULL \
                        THEN excluded.retired_at ELSE transport_destinations.retired_at END, \
                    admitted_at = CASE WHEN transport_destinations.signature IS NULL \
                        THEN excluded.admitted_at ELSE transport_destinations.admitted_at END, \
                    attesting_key_id = transport_destinations.attesting_key_id, \
                    signed_envelope = transport_destinations.signed_envelope, \
                    signature = transport_destinations.signature \
                 WHERE (excluded.epoch > transport_destinations.epoch \
                    OR (excluded.epoch = transport_destinations.epoch \
                        AND excluded.asserted_at > transport_destinations.asserted_at)) \
                   AND (transport_destinations.signature IS NULL \
                    OR (excluded.destination = transport_destinations.destination \
                        AND COALESCE(excluded.transport_ed25519_pubkey_base64, '') \
                            = COALESCE(transport_destinations.transport_ed25519_pubkey_base64, '') \
                        AND COALESCE(excluded.transport_x25519_pubkey_base64, '') \
                            = COALESCE(transport_destinations.transport_x25519_pubkey_base64, '')))",
                rusqlite::params![
                    d.occurrence_key_id,
                    d.transport_kind,
                    d.destination,
                    asserted,
                    last_seen,
                    d.transport_ed25519_pubkey_base64,
                    d.transport_x25519_pubkey_base64,
                    d.binding_provenance.as_str(),
                    epoch,
                    retired,
                    admitted_at.to_rfc3339(),
                ],
            )?;
            Ok(())
        }).await
        .map_err(|e| crate::federation::Error::Backend(format!("put_transport_destination: {e}")))
    }
}

/// v61 (CIRISPersist#934, S4b) — the identity-occurrence executor on sqlite.
/// Storage only: the decisions are `federation::occurrence_admit`'s.
#[async_trait::async_trait]
impl crate::federation::occurrence_admit::OccurrenceStore for SqliteBackend {
    async fn store_planned_occurrence(
        &self,
        planned: crate::federation::occurrence_admit::PlannedOccurrence,
    ) -> Result<crate::federation::occurrence_admit::OccurrenceWrite, crate::federation::Error>
    {
        let crate::federation::occurrence_admit::PlannedOccurrence {
            row,
            enc_x25519,
            enc_ml_kem,
            transport_binding_json,
            signed,
            roster_row: _,
        } = planned;
        let signed = signed.ok_or_else(|| {
            crate::federation::Error::Backend("store_planned_occurrence: no signature".into())
        })?;
        let attesting_key_id = signed.attesting_key_id;
        let signed_envelope_json = serde_json::to_string(&signed.signed_envelope)
            .map_err(|e| crate::federation::Error::Backend(format!("signed_envelope: {e}")))?;
        let signature_json = signed.signature_json;
        let pair = (row.identity_key_id.clone(), row.occurrence_key_id.clone());
        // v62.0.0 (wave GC3; CC 2.7.3) — the FK parents, for the fold.
        let fk_links = vec![
            row.identity_key_id.clone(),
            row.occurrence_key_id.clone(),
            attesting_key_id.clone(),
        ];
        let applied =
            self.write(move |conn| -> Result<usize, rusqlite::Error> {
                // Last-signed-wins: UPSERT only when the incoming `asserted_at` is
                // strictly newer (RFC-3339 UTC sorts lexically == chronologically).
                // A stale/equal replay is a safe no-op (#418 anti-first-writer).
                // v36.0.0 (#668) — THIS node's serve position (V130): the INSERT
                // stamps it and a supersede re-stamps it.
                let tx = write_tx(conn)?;
                let admitted_at = sqlite_next_plane_position(
                    &tx,
                    "federation_identity_occurrences",
                    POS_ASSERTED,
                )?;
                let applied = tx.execute(
                    "INSERT INTO federation_identity_occurrences (\
                    identity_key_id, occurrence_key_id, device_class, \
                    hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                    pubkey_x25519_base64, pubkey_ml_kem_768_base64, \
                    attesting_key_id, signed_envelope, signature, transport_binding, \
                    admitted_at\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) \
                 ON CONFLICT(identity_key_id, occurrence_key_id) DO UPDATE SET \
                    device_class = excluded.device_class, \
                    hardware_attestation = excluded.hardware_attestation, \
                    asserted_at = excluded.asserted_at, \
                    valid_until = excluded.valid_until, \
                    persist_row_hash = excluded.persist_row_hash, \
                    pubkey_x25519_base64 = excluded.pubkey_x25519_base64, \
                    pubkey_ml_kem_768_base64 = excluded.pubkey_ml_kem_768_base64, \
                    attesting_key_id = excluded.attesting_key_id, \
                    signed_envelope = excluded.signed_envelope, \
                    signature = excluded.signature, \
                    transport_binding = excluded.transport_binding, \
                    admitted_at = excluded.admitted_at \
                 WHERE excluded.asserted_at > federation_identity_occurrences.asserted_at",
                    rusqlite::params![
                        row.identity_key_id,
                        row.occurrence_key_id,
                        row.device_class,
                        row.hardware_attestation,
                        row.asserted_at.to_rfc3339(),
                        row.valid_until.map(|t| t.to_rfc3339()),
                        row.persist_row_hash,
                        enc_x25519,
                        enc_ml_kem,
                        attesting_key_id,
                        signed_envelope_json,
                        signature_json,
                        transport_binding_json,
                        admitted_at.to_rfc3339(),
                    ],
                )?;
                // v52.0.0 (#930) — the assertion is history whether or not the
                // current-state upsert took it.
                sqlite_append_occurrence_history(
                    &tx,
                    &row.identity_key_id,
                    &row.occurrence_key_id,
                    &row.asserted_at,
                    row.valid_until.as_ref(),
                    Some(attesting_key_id.as_str()),
                    Some(signed_envelope_json.as_str()),
                    Some(signature_json.as_str()),
                )?;
                // v58.0.0 (#991) — the pair's `identity:occurrence:v1` row
                // follows the current signed occurrence, in this transaction.
                sqlite_sync_occurrence_row(&tx, &row.identity_key_id, &row.occurrence_key_id)?;
                tx.commit()?;
                Ok(applied)
            })
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("FOREIGN KEY") {
                    fk_link_not_held(
                        crate::federation::Error::link_not_held(
                            "identity_occurrence",
                            format!("insert identity_occurrence: {msg}"),
                        ),
                        &fk_links,
                    )
                } else {
                    crate::federation::Error::Backend(format!("insert identity_occurrence: {msg}"))
                }
            })? > 0;
        if !applied {
            return Ok(crate::federation::occurrence_admit::OccurrenceWrite {
                applied,
                row_id: None,
            });
        }
        let row_id: Option<String> = self
            .read(move |conn| {
                // A schema before V198 (a test's `run_migrations_through`) has
                // no pointer: no row to index.
                if !sqlite_key_plane_present(conn)? {
                    return Ok(None);
                }
                conn.query_row(
                    "SELECT attestation_id FROM federation_identity_occurrences \
                      WHERE identity_key_id = ?1 AND occurrence_key_id = ?2",
                    rusqlite::params![pair.0, pair.1],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()
            })
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("occurrence row pointer: {e}")))?
            .flatten();
        Ok(crate::federation::occurrence_admit::OccurrenceWrite { applied, row_id })
    }
}

/// v62.0.0 (wave O1) — a storage fault of the edition-2 occurrence write,
/// typed as the signed door types it (an FK miss is `InvalidArgument`).
fn edition2_occurrence_err(e: rusqlite::Error) -> crate::federation::Error {
    let msg = e.to_string();
    if msg.contains("FOREIGN KEY") {
        crate::federation::Error::link_not_held(
            "identity_occurrence",
            format!("insert edition-2 identity_occurrence: {msg}"),
        )
    } else {
        crate::federation::Error::Backend(format!("insert edition-2 identity_occurrence: {msg}"))
    }
}

/// v62.0.0 (wave O1; C1's atomic genesis import) — **the edition-2 bind's
/// writes, inside the caller's transaction**: the last-signed-wins upsert
/// (strictly newer `asserted_at` only, at a fresh serve position;
/// `signature` NULL, the statements in `signed_envelope`) and its #930
/// history row whether or not it applied. No transaction of its own, no
/// commit, nothing after: the caller runs
/// `occurrence_admit::after_edition2_occurrence` once its transaction
/// commits. Returns whether the upsert took the record.
///
/// # Errors
/// No author in `planned`; the envelope's encoding; storage faults.
pub(crate) fn sqlite_store_edition2_occurrence(
    conn: &Connection,
    planned: &crate::federation::occurrence_admit::PlannedOccurrence,
) -> Result<bool, crate::federation::Error> {
    let row = &planned.row;
    let signed = planned.signed.as_ref().ok_or_else(|| {
        crate::federation::Error::Backend("store_edition2_occurrence: no author".into())
    })?;
    let signed_envelope_json = serde_json::to_string(&signed.signed_envelope)
        .map_err(|e| crate::federation::Error::Backend(format!("signed_envelope: {e}")))?;
    let admitted_at =
        sqlite_next_plane_position(conn, "federation_identity_occurrences", POS_ASSERTED)
            .map_err(edition2_occurrence_err)?;
    let applied = conn
        .execute(
            "INSERT INTO federation_identity_occurrences (\
                identity_key_id, occurrence_key_id, device_class, \
                hardware_attestation, asserted_at, valid_until, persist_row_hash, \
                pubkey_x25519_base64, pubkey_ml_kem_768_base64, \
                attesting_key_id, signed_envelope, signature, transport_binding, \
                admitted_at\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, ?12, ?13) \
             ON CONFLICT(identity_key_id, occurrence_key_id) DO UPDATE SET \
                device_class = excluded.device_class, \
                hardware_attestation = excluded.hardware_attestation, \
                asserted_at = excluded.asserted_at, \
                valid_until = excluded.valid_until, \
                persist_row_hash = excluded.persist_row_hash, \
                pubkey_x25519_base64 = excluded.pubkey_x25519_base64, \
                pubkey_ml_kem_768_base64 = excluded.pubkey_ml_kem_768_base64, \
                attesting_key_id = excluded.attesting_key_id, \
                signed_envelope = excluded.signed_envelope, \
                signature = NULL, \
                transport_binding = excluded.transport_binding, \
                admitted_at = excluded.admitted_at \
             WHERE excluded.asserted_at > federation_identity_occurrences.asserted_at \
                OR (excluded.asserted_at = federation_identity_occurrences.asserted_at \
                    AND json_extract(excluded.signed_envelope, '$.edition2_row_id') \
                        < json_extract(federation_identity_occurrences.signed_envelope, \
                                       '$.edition2_row_id'))",
            rusqlite::params![
                row.identity_key_id,
                row.occurrence_key_id,
                row.device_class,
                row.hardware_attestation,
                row.asserted_at.to_rfc3339(),
                row.valid_until.map(|t| t.to_rfc3339()),
                row.persist_row_hash,
                planned.enc_x25519,
                planned.enc_ml_kem,
                signed.attesting_key_id,
                signed_envelope_json,
                planned.transport_binding_json,
                admitted_at.to_rfc3339(),
            ],
        )
        .map_err(edition2_occurrence_err)?;
    sqlite_append_occurrence_history(
        conn,
        &row.identity_key_id,
        &row.occurrence_key_id,
        &row.asserted_at,
        row.valid_until.as_ref(),
        Some(signed.attesting_key_id.as_str()),
        Some(signed_envelope_json.as_str()),
        None,
    )
    .map_err(edition2_occurrence_err)?;
    // v62.0.0 (wave O1; the CC 2.7 ruling) — the bind's roster receipt,
    // landed (the door's landing, or a genesis seat binding: landed by
    // definition). First-seen and first-settled win.
    if let Some((rid, identity)) = &planned.roster_row {
        let at = first_held_instant_text(crate::host::clock::now());
        conn.execute(
            "INSERT OR IGNORE INTO ceg_roster_proposals \
             (row_id, identity_key_id, received_at) VALUES (?1, ?2, ?3)",
            rusqlite::params![rid, identity, at],
        )
        .map_err(edition2_occurrence_err)?;
        conn.execute(
            "UPDATE ceg_roster_proposals SET settled_at = ?2, outcome = 'lands_quorum' \
              WHERE row_id = ?1 AND settled_at IS NULL",
            rusqlite::params![rid, at],
        )
        .map_err(edition2_occurrence_err)?;
    }
    Ok(applied > 0)
}

/// v61 (CIRISPersist#934, S4b) — the group supersede executor on sqlite.
/// Storage only: the decisions are `federation::group_supersede_admit`'s.
#[async_trait::async_trait]
impl crate::federation::group_supersede_admit::GroupSupersedeStore for SqliteBackend {}

/// v61 (CIRISPersist#934, S4b) — the family executor on sqlite. Storage only:
/// the decisions are `federation::family_admit`'s.
#[async_trait::async_trait]
impl crate::federation::family_admit::FamilyStore for SqliteBackend {
    async fn store_planned_family(
        &self,
        row: crate::federation::types::Family,
    ) -> Result<(), crate::federation::Error> {
        let members_json = serde_json::to_string(&row.members)
            .map_err(|e| crate::federation::Error::Backend(format!("members serialize: {e}")))?;
        // v62.0.0 (wave GC3; CC 2.7.3) — the parents, for the fold.
        let mut fk_links = vec![row.family_key_id.clone()];
        fk_links.extend(row.members.iter().map(|m| m.key_id.clone()));
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            // v36.0.0 (#668) — THIS node's serve position (V130).
            let admitted_at = sqlite_next_plane_position(conn, "federation_families", POS_FOUNDED)?;
            conn.execute(
                "INSERT INTO federation_families (\
                    family_key_id, family_name, members, founded_at, \
                    consensus_protocol, consensus_protocol_entrenched, persist_row_hash, \
                    admitted_at, dissolved_at, prev_head_digest, charter_digest\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                rusqlite::params![
                    row.family_key_id,
                    row.family_name,
                    members_json,
                    row.founded_at.to_rfc3339(),
                    row.consensus_protocol,
                    i64::from(row.consensus_protocol_entrenched),
                    row.persist_row_hash,
                    admitted_at.to_rfc3339(),
                    row.dissolved_at.map(|t| t.to_rfc3339()),
                    row.prev_head_digest,
                    row.charter_digest,
                ],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("FOREIGN KEY") {
                fk_link_not_held(
                    crate::federation::Error::link_not_held(
                        "family",
                        format!("insert family: {msg}"),
                    ),
                    &fk_links,
                )
            } else {
                crate::federation::Error::Backend(format!("insert family: {msg}"))
            }
        })
    }

    async fn store_family_signature(
        &self,
        planned: crate::federation::family_admit::PlannedFamilySignature,
    ) -> Result<(), crate::federation::Error> {
        let supersede_proof_json = sqlite_supersede_proof_json(planned.supersede_proof.as_ref())?;
        let cosignatures_json = serde_json::to_string(&planned.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures encode: {e}")))?;
        self.write(move |conn| -> Result<(), rusqlite::Error> {
            // v36.0.0 (#668) — attaching the authority signature makes the row
            // VISIBLE to the signed serve cursor, so the serve position is
            // re-stamped here.
            let admitted_at = sqlite_next_plane_position(conn, "federation_families", POS_FOUNDED)?;
            conn.execute(
                "UPDATE federation_families \
                    SET authority_key_id = ?2, scrub_signature_classical = ?3, \
                        scrub_signature_pqc = ?4, admitted_at = ?5, supersede_proof = ?6, \
                        cosignatures = ?7 \
                  WHERE family_key_id = ?1",
                rusqlite::params![
                    planned.family_key_id,
                    planned.authority_key_id,
                    planned.scrub_signature_classical,
                    planned.scrub_signature_pqc,
                    admitted_at.to_rfc3339(),
                    supersede_proof_json,
                    cosignatures_json,
                ],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("store family authority signature: {e}"))
        })
    }

    async fn store_planned_family_revocation(
        &self,
        revocation: &crate::federation::SignedFamilyMembershipRevocation,
    ) -> Result<bool, crate::federation::Error> {
        let r = revocation.clone();
        let witness = serde_json::to_string(&r.family_membership_revocation.witness_set)
            .map_err(|e| crate::federation::Error::Backend(format!("witness_set encode: {e}")))?;
        let cosignatures = serde_json::to_string(&r.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures encode: {e}")))?;
        let fk_links = vec![
            r.family_membership_revocation.family_key_id.clone(),
            r.family_membership_revocation
                .removed_identity_key_id
                .clone(),
        ];
        self.write(move |conn| -> Result<bool, rusqlite::Error> {
            let row = &r.family_membership_revocation;
            // v47.1.0 (CIRISPersist#861) — one transaction, so a repeat leaves
            // NOTHING behind (the serve position included).
            let tx = write_tx(conn)?;
            // v36.0.0 (#668) — THIS node's serve position (V130).
            let admitted_at = sqlite_next_plane_position(
                &tx,
                "federation_family_membership_revocations",
                POS_REMOVED,
            )?;
            // v47.1.0 (#861) / v49.0.0 (#910.1, V154) — IDEMPOTENT on the
            // three-part PK; the unique index arbitrates (race-safe).
            let n = tx.execute(
                "INSERT INTO federation_family_membership_revocations (\
                    family_key_id, removed_identity_key_id, removed_at, effective_at, \
                    reason, witness_set, persist_row_hash, \
                    authority_key_id, scrub_signature_classical, scrub_signature_pqc, \
                    admitted_at, cosignatures\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
                 ON CONFLICT (family_key_id, removed_identity_key_id, effective_at) DO NOTHING",
                rusqlite::params![
                    row.family_key_id,
                    row.removed_identity_key_id,
                    row.removed_at.to_rfc3339(),
                    row.effective_at.to_rfc3339(),
                    row.reason,
                    witness,
                    row.persist_row_hash,
                    r.authority_key_id,
                    r.scrub_signature_classical,
                    r.scrub_signature_pqc,
                    admitted_at.to_rfc3339(),
                    cosignatures,
                ],
            )?;
            if n == 0 {
                return Ok(false); // a repeat: tx dropped, rolled back
            }
            tx.commit()?;
            Ok(true)
        })
        .await
        .map_err(map_revocation_sqlite_err(
            "family_membership_revocation",
            fk_links,
        ))
    }

    async fn store_planned_family_widening(
        &self,
        widening: &crate::federation::SignedFamilyMembershipWidening,
    ) -> Result<(), crate::federation::Error> {
        let w = widening.clone();
        let cosignatures = serde_json::to_string(&w.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures encode: {e}")))?;
        self.write(move |conn| -> Result<bool, rusqlite::Error> {
            let row = &w.family_membership_widening;
            let admitted_at = sqlite_next_plane_position(
                conn,
                "federation_family_membership_widenings",
                POS_JOINED,
            )?;
            let n = conn.execute(
                "INSERT INTO federation_family_membership_widenings (\
                    family_key_id, member_key_id, joined_at, effective_at, role, \
                    persist_row_hash, authority_key_id, scrub_signature_classical, \
                    scrub_signature_pqc, admitted_at, cosignatures\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                 ON CONFLICT (family_key_id, member_key_id, effective_at) DO NOTHING",
                rusqlite::params![
                    row.family_key_id,
                    row.member_key_id,
                    row.joined_at.to_rfc3339(),
                    row.effective_at.to_rfc3339(),
                    row.role,
                    row.persist_row_hash,
                    w.authority_key_id,
                    w.scrub_signature_classical,
                    w.scrub_signature_pqc,
                    admitted_at.to_rfc3339(),
                    cosignatures,
                ],
            )?;
            Ok(n == 1)
        })
        .await
        .map_err(|e| match e {
            // v62.0.0 (CC 2.7) — a FOREIGN KEY refusal is the wait postgres
            // answers for the same step (`map_revocation_pg_err`); any other
            // constraint keeps its pre-v62 reading.
            rusqlite::Error::SqliteFailure(ref f, _)
                if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY =>
            {
                crate::federation::Error::link_not_held(
                    "family_membership_widening",
                    format!("insert family_membership_widening: {e}"),
                )
            }
            rusqlite::Error::SqliteFailure(ref f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                crate::federation::Error::InvalidArgument(format!(
                    "constraint violated on family_membership_widening insert: {e}"
                ))
            }
            other => crate::federation::Error::Backend(format!(
                "insert family_membership_widening: {other}"
            )),
        })?;
        Ok(())
    }
}

/// v60.0.0 (CIRISPersist#934 step 4) — the consent plane's executor on
/// sqlite. Storage only: the decisions are `federation::consent_admit`'s.
#[async_trait::async_trait]
impl crate::federation::consent_admit::ConsentStore for SqliteBackend {
    async fn trust_granter(&self, key: &str) -> Result<Option<String>, crate::federation::Error> {
        let key = key.to_owned();
        self.read(move |conn| -> Result<Option<String>, rusqlite::Error> {
            conn.query_row(
                "SELECT trusted_by FROM federation_keys \
                 WHERE key_id = ?1 AND trusted_by IS NOT NULL",
                [&key],
                |r| r.get(0),
            )
            .optional()
        })
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("revoke_trust granter read: {e}")))
    }

    async fn read_consent_peer_rows(
        &self,
        read: crate::federation::consent_admit::ConsentRead<'_>,
    ) -> Result<Vec<crate::federation::consent_admit::ConsentPeerRow>, crate::federation::Error>
    {
        use crate::federation::consent_admit::{ConsentPeerRow, ConsentRead};
        let sql = match read {
            ConsentRead::Node(_) => {
                "SELECT node_key_id, peer_key_id FROM consent_peer_set WHERE node_key_id = ?1"
            }
        };
        let key = read.key().to_owned();
        self.read(
            move |conn| -> Result<Vec<ConsentPeerRow>, rusqlite::Error> {
                let mut stmt = conn.prepare(sql)?;
                let rows = stmt.query_map([&key], |r| {
                    Ok(ConsentPeerRow {
                        author_key_id: r.get(0)?,
                        peer_key_id: r.get(1)?,
                    })
                })?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("read_consent_peer_rows: {e}")))
    }

    async fn read_live_consent_grant_candidates(
        &self,
        read: crate::federation::consent_admit::ConsentRead<'_>,
    ) -> Result<crate::federation::attestation_query::QueryRows, crate::federation::Error> {
        use crate::federation::consent_admit::ConsentRead;
        let sql = match read {
            ConsentRead::Node(_) => format!(
                "SELECT {SQLITE_ATTESTATION_COLUMNS} FROM federation_attestations \
                 WHERE attesting_key_id = ?1 \
                   AND EXISTS (SELECT 1 FROM consent_peer_set \
                               WHERE source_attestation_id = \
                                     federation_attestations.attestation_id)"
            ),
        };
        let key = read.key().to_owned();
        let (rows, bytes) = self
            .read_measured(
                move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
                    let mut stmt = conn.prepare(&sql)?;
                    let rows = stmt.query_map([&key], sqlite_row_to_attestation)?;
                    rows.collect()
                },
            )
            .await;
        let rows = rows.map_err(|e| {
            crate::federation::Error::Backend(format!("read_live_consent_grant_candidates: {e}"))
        })?;
        Ok(crate::federation::attestation_query::QueryRows {
            rows,
            bytes,
            backend: crate::observe::StoreBackend::Sqlite,
        })
    }

    async fn read_consent_revocation_candidates(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        // Not tier-filtered: the §10.1.3 promotion-overdue check needs the
        // local-tier rows.
        let mut sql = format!(
            "SELECT {SQLITE_ATTESTATION_COLUMNS} FROM federation_attestations \
             WHERE (attestation_type = 'withdraws' OR dimension LIKE '{rev}%')",
            rev = crate::federation::consent::consent_dimension::STATE_REVOKED_PREFIX,
        );
        let mut vals: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(s) = since {
            vals.push(s.to_rfc3339().into());
            sql.push_str(" AND asserted_at >= ?1");
        }
        self.read(
            move |conn| -> Result<Vec<crate::federation::Attestation>, rusqlite::Error> {
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(
                    rusqlite::params_from_iter(vals.iter()),
                    sqlite_row_to_attestation,
                )?;
                rows.collect()
            },
        )
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("read_consent_revocation_candidates: {e}"))
        })
    }
}

/// v58.0.0 (CIRISPersist#991) — the key plane's executor on sqlite. Storage
/// only: the decisions are `federation::key_plane`'s plans.
#[async_trait::async_trait]
impl crate::federation::key_plane::KeyPlaneStore for SqliteBackend {
    /// v60.0.0 (CIRISPersist#934 step 3) — the key-record executor: SQL,
    /// row mapping and the transaction only; the decision is
    /// [`plan_key_record_write`](crate::federation::key_plane::plan_key_record_write)'s.
    /// The write's atomic re-assertion is the `WHERE`; a write that matched
    /// nothing rolls back and reports the plan's wording
    /// ([`PlannedKeyRecord::raced`](crate::federation::key_plane::PlannedKeyRecord::raced)).
    /// The serve position (V126 `admitted_at` on an insert, #707
    /// `mutated_at` on a rewrite) is allocated inside the same lock.
    async fn read_key_plane_wire_hashes(
        &self,
        read: crate::federation::key_plane::KeyPlaneHoldingsRead,
    ) -> Result<Vec<String>, crate::federation::Error> {
        let stmt = read.render(crate::federation::attestation_query::Dialect::Sqlite);
        let binds = sqlite_binds(stmt.binds);
        let sql = stmt.sql;
        self.read(move |conn| -> Result<Vec<String>, rusqlite::Error> {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params_from_iter(binds.iter()), |r| r.get(0))?;
            rows.collect()
        })
        .await
        .map_err(|e| {
            crate::federation::Error::Backend(format!("list_key_plane_wire_hashes_since: {e}"))
        })
    }
}

/// v57.0.0 (CIRISPersist#934 step 2) — the community plane's executor on
/// sqlite. Storage only: the decisions are
/// [`plan_put_community`](crate::federation::community_admit::plan_put_community)
/// and the three roster plans in `federation::community_admit`.
#[async_trait::async_trait]
impl crate::federation::community_admit::CommunityStore for SqliteBackend {
    async fn store_planned_community(
        &self,
        planned: crate::federation::community_admit::CommunityInsert,
    ) -> Result<crate::federation::community_admit::StoredCommunity, crate::federation::Error> {
        let crate::federation::community_admit::CommunityInsert { community } = planned;
        let row = community.community;
        let supersede_proof_json = sqlite_supersede_proof_json(community.supersede_proof.as_ref())?;
        // v50.0.0 (CIRISPersist#926, V158) — persisted beside the authority
        // signature, so the served row re-derives its quorum and its chain.
        let cosignatures_json = serde_json::to_string(&community.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures encode: {e}")))?;
        let lineage_json = serde_json::to_string(&community.lineage)
            .map_err(|e| crate::federation::Error::Backend(format!("lineage encode: {e}")))?;
        let members_json = serde_json::to_string(&row.members)
            .map_err(|e| crate::federation::Error::Backend(format!("members serialize: {e}")))?;
        let policy_blob_json = match &row.policy_blob {
            Some(v) => Some(serde_json::to_string(v).map_err(|e| {
                crate::federation::Error::Backend(format!("policy_blob serialize: {e}"))
            })?),
            None => None,
        };
        // v21.0.0 (CIRISPersist#502 E4 followup) — persist the verified
        // authority signature.
        let authority_key_id = community.authority_key_id;
        let scrub_signature_classical = community.scrub_signature_classical;
        let scrub_signature_pqc = community.scrub_signature_pqc;
        // v62.0.0 (wave GC3; CC 2.7.3) — the FK parents, for the fold.
        let mut fk_links = vec![row.community_key_id.clone(), authority_key_id.clone()];
        fk_links.extend(row.members.iter().map(|m| m.key_id.clone()));
        let outcome = self
            .write(move |conn| -> Result<Option<String>, rusqlite::Error> {
                // v36.0.0 (#668) — THIS node's serve position (V130).
                let admitted_at =
                    sqlite_next_plane_position(conn, "federation_communities", POS_FOUNDED)?;
                let inserted = conn.execute(
                    "INSERT OR IGNORE INTO federation_communities (\
                    community_key_id, community_name, members, founded_at, \
                    consensus_protocol, policy_blob, persist_row_hash, \
                    authority_key_id, scrub_signature_classical, scrub_signature_pqc, \
                    admitted_at, supersede_proof, cosignatures, lineage, \
                    prev_head_digest, charter_digest\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                    rusqlite::params![
                        row.community_key_id,
                        row.community_name,
                        members_json,
                        row.founded_at.to_rfc3339(),
                        row.consensus_protocol,
                        policy_blob_json,
                        row.persist_row_hash,
                        authority_key_id,
                        scrub_signature_classical,
                        scrub_signature_pqc,
                        admitted_at.to_rfc3339(),
                        // v49.0.0 (#910.5) — a first copy of an amended
                        // version keeps its proof, so the next peer can apply it.
                        supersede_proof_json,
                        cosignatures_json,
                        lineage_json,
                        row.prev_head_digest,
                        row.charter_digest,
                    ],
                )?;
                if inserted == 1 {
                    return Ok(None);
                }
                // v38.2.0 (CIRISPersist#758) — occupied id: re-read the stored
                // hash inside the write, for the shared door's verdict
                // (`INSERT OR IGNORE` alone would silently accept a DIFFERING
                // roster under an occupied id; the #719 absorb-then-re-read).
                let stored: String = conn.query_row(
                    "SELECT persist_row_hash FROM federation_communities \
                 WHERE community_key_id = ?1",
                    [&row.community_key_id],
                    |r| r.get(0),
                )?;
                Ok(Some(stored))
            })
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("FOREIGN KEY") {
                    fk_link_not_held(
                        crate::federation::Error::link_not_held(
                            "community",
                            format!("insert community: {msg}"),
                        ),
                        &fk_links,
                    )
                } else {
                    crate::federation::Error::Backend(format!("insert community: {msg}"))
                }
            })?;
        if let Some(stored_persist_row_hash) = outcome {
            return Ok(
                crate::federation::community_admit::StoredCommunity::Occupied {
                    stored_persist_row_hash,
                },
            );
        }
        Ok(crate::federation::community_admit::StoredCommunity::Inserted)
    }

    async fn store_planned_community_revocation(
        &self,
        planned: crate::federation::community_admit::PlannedCommunityRevocation,
    ) -> Result<(), crate::federation::Error> {
        let crate::federation::community_admit::PlannedCommunityRevocation {
            revocation,
            removal_event,
            ..
        } = planned;
        let row = revocation.community_membership_revocation;
        let witness = serde_json::to_string(&row.witness_set)
            .map_err(|e| crate::federation::Error::Backend(format!("witness_set encode: {e}")))?;
        // v57.0.0 (CIRISPersist#988 item 2) — the removal's hard_case row is
        // planned inside the transaction; its attester is read here, before it. An
        // observation: a node with no attester records nothing and the
        // removal (and its rotation) still lands.
        let hard_case_attester = crate::federation::attestation_admit::hard_case_attester(self)
            .await
            .map_err(|e| format!("{}: {e}", e.kind()));
        let hard_case_received_at = crate::host::clock::now();
        // v21.0.0 (CIRISPersist#502 E4 followup) — persist the verified
        // authority signature.
        let authority_key_id = revocation.authority_key_id;
        let scrub_signature_classical = revocation.scrub_signature_classical;
        let scrub_signature_pqc = revocation.scrub_signature_pqc;
        // v49.0.0 (CIRISPersist#908, V153) — the verified co-signatures, stored
        // so the since-read serves the row byte-exact.
        let cosignatures = serde_json::to_string(&revocation.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures encode: {e}")))?;
        // #848 (§15) — the counter the rotation-on-removal bump advances is
        // THIS node's own; the Engine tells the backend who it is at boot.
        let node_key: Option<String> = self.node_key_id.read().expect("node_key_id lock").clone();
        let fk_links = vec![
            row.community_key_id.clone(),
            row.removed_identity_key_id.clone(),
        ];
        // SecReview F5 — INSERT + hard_case + epoch bump in ONE transaction
        // under a single lock acquisition: a bump failure after the INSERT
        // must NOT leave a durable un-rotated revocation.
        self.write(move |conn| -> Result<bool, rusqlite::Error> {
            let tx = write_tx(conn)?;
            // v36.0.0 (#668) — THIS node's serve position (V130), allocated
            // inside the same transaction as the write.
            let admitted_at = sqlite_next_plane_position(
                &tx,
                "federation_community_membership_revocations",
                POS_REMOVED,
            )?;
            // v47.1.0 (CIRISPersist#861) — IDEMPOTENT on the PK: the unique
            // index decides (race-safe); on a repeat the transaction is
            // DROPPED un-committed, so nothing it did stands — not the
            // serve position, not a second hard_case event, and above all
            // not a second DEK rotation for one removal.
            let n = tx.execute(
                "INSERT INTO federation_community_membership_revocations (\
                    community_key_id, removed_identity_key_id, removed_at, effective_at, \
                    reason, witness_set, persist_row_hash, \
                    authority_key_id, scrub_signature_classical, scrub_signature_pqc, \
                    admitted_at, cosignatures\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
                 ON CONFLICT (community_key_id, removed_identity_key_id, effective_at) DO NOTHING",
                rusqlite::params![
                    row.community_key_id,
                    row.removed_identity_key_id,
                    row.removed_at.to_rfc3339(),
                    row.effective_at.to_rfc3339(),
                    row.reason,
                    witness,
                    row.persist_row_hash,
                    authority_key_id,
                    scrub_signature_classical,
                    scrub_signature_pqc,
                    admitted_at.to_rfc3339(),
                    cosignatures,
                ],
            )?;
            if n == 0 {
                return Ok(false); // tx dropped: rolled back
            }
            // v31.0.0 (CIRISPersist#646) — the wire-index entry is written
            // after commit (deriving the hash from the row as stored means
            // reading it back, which this closure cannot do safely).
            // Idempotent on the deterministic event_id (the row id derives
            // from it).
            sqlite_record_hard_case_in_tx(
                &tx,
                &hard_case_attester,
                crate::federation::attestation_admit::HardCaseEmitter::Observation,
                &removal_event,
                hard_case_received_at,
            )?;
            // CC 4.4.3.2.2 rotation-on-removal, #848 (§15) PER MINTER: every
            // counter on this node is one THIS node owns, so all of them
            // advance; a minter with a self-retention row but no pointer is
            // materialised at 0 first; this node's own counter advances even
            // before it has minted, when the node key is known.
            tx.execute(
                "INSERT INTO federation_community_dek_epoch \
                    (community_key_id, minter_key_id, epoch, rotated_at) \
                 SELECT DISTINCT community_key_id, minter_key_id, 0, \
                        strftime('%Y-%m-%d %H:%M:%f', 'now') \
                   FROM federation_community_dek WHERE community_key_id = ?1 \
                 ON CONFLICT (community_key_id, minter_key_id) DO NOTHING",
                rusqlite::params![row.community_key_id],
            )?;
            if let Some(node) = &node_key {
                tx.execute(
                    "INSERT INTO federation_community_dek_epoch \
                        (community_key_id, minter_key_id, epoch, rotated_at) \
                     VALUES (?1, ?2, 1, strftime('%Y-%m-%d %H:%M:%f', 'now')) \
                     ON CONFLICT (community_key_id, minter_key_id) DO UPDATE SET \
                        epoch = epoch + 1, rotated_at = strftime('%Y-%m-%d %H:%M:%f', 'now')",
                    rusqlite::params![row.community_key_id, node],
                )?;
            }
            tx.execute(
                "UPDATE federation_community_dek_epoch \
                    SET epoch = epoch + 1, rotated_at = strftime('%Y-%m-%d %H:%M:%f', 'now') \
                  WHERE community_key_id = ?1 AND (?2 IS NULL OR minter_key_id <> ?2)",
                rusqlite::params![row.community_key_id, node_key],
            )?;
            tx.commit()?;
            Ok(true)
        })
        .await
        .map_err(map_revocation_sqlite_err(
            "community_membership_revocation",
            fk_links,
        ))?;
        Ok(())
    }

    async fn store_planned_community_widening(
        &self,
        planned: crate::federation::community_admit::PlannedCommunityWidening,
    ) -> Result<(), crate::federation::Error> {
        let crate::federation::community_admit::PlannedCommunityWidening { widening, .. } = planned;
        let row = widening.community_membership_widening;
        let authority_key_id = widening.authority_key_id;
        let scrub_signature_classical = widening.scrub_signature_classical;
        let scrub_signature_pqc = widening.scrub_signature_pqc;
        // v49.0.0 (CIRISPersist#908, V153) — the verified co-signatures, stored
        // so the since-read serves the row byte-exact.
        let cosignatures = serde_json::to_string(&widening.cosignatures)
            .map_err(|e| crate::federation::Error::Backend(format!("cosignatures encode: {e}")))?;
        self.write(move |conn| -> Result<bool, rusqlite::Error> {
            let admitted_at = sqlite_next_plane_position(
                conn,
                "federation_community_membership_widenings",
                POS_JOINED,
            )?;
            let n = conn.execute(
                "INSERT INTO federation_community_membership_widenings (\
                    community_key_id, member_key_id, joined_at, effective_at, role, \
                    persist_row_hash, authority_key_id, scrub_signature_classical, \
                    scrub_signature_pqc, admitted_at, cosignatures\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                 ON CONFLICT (community_key_id, member_key_id, effective_at) DO NOTHING",
                rusqlite::params![
                    row.community_key_id,
                    row.member_key_id,
                    row.joined_at.to_rfc3339(),
                    row.effective_at.to_rfc3339(),
                    row.role,
                    row.persist_row_hash,
                    authority_key_id,
                    scrub_signature_classical,
                    scrub_signature_pqc,
                    admitted_at.to_rfc3339(),
                    cosignatures,
                ],
            )?;
            Ok(n == 1)
        })
        .await
        .map_err(|e| match e {
            // v62.0.0 (CC 2.7) — a FOREIGN KEY refusal is the wait postgres
            // answers for the same step (`map_revocation_pg_err`); any other
            // constraint keeps its pre-v62 reading.
            rusqlite::Error::SqliteFailure(ref f, _)
                if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY =>
            {
                crate::federation::Error::link_not_held(
                    "community_membership_widening",
                    format!("insert community_membership_widening: {e}"),
                )
            }
            rusqlite::Error::SqliteFailure(ref f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                crate::federation::Error::InvalidArgument(format!(
                    "constraint violated on community_membership_widening insert: {e}"
                ))
            }
            other => crate::federation::Error::Backend(format!(
                "insert community_membership_widening: {other}"
            )),
        })?;
        Ok(())
    }
}

/// v62.0.0 (WD-fix3 rev 2; CC 6.1.5 N5) — the backend's own bytes plane for a
/// door's descent (`FederationDirectory::withdrawn_bytes_evictor`):
/// the purge's one eviction (`engine::purge_evict_blob_on`: the bytes, then
/// the DAG children no live manifest keeps), with no signer, so no holding
/// claim is retracted (an Engine door supplies its own, which does).
#[async_trait::async_trait]
impl crate::federation::steward_purge::BytesEvictor for SqliteBackend {}

/// #957 (I286) — the chunk floor's SQLite VM-step cost per call, keyed by
/// stream id (unique per test), so a witness can read what one append cost.
#[cfg(test)]
pub(crate) mod chunk_floor_cost {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    static COST: LazyLock<Mutex<HashMap<String, u64>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    pub(crate) fn record(stream_id: &str, steps: u64) {
        COST.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(stream_id.to_owned(), steps);
    }
    /// The last call's cost for `stream_id`.
    pub(crate) fn last(stream_id: &str) -> Option<u64> {
        COST.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(stream_id)
            .copied()
    }
}
