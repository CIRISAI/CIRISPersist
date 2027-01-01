//! Storage backends and the trait that abstracts them.
//!
//! # Mission alignment (MISSION.md §2 — `store/`)
//!
//! Same persistence trait surface, regardless of whether the substrate
//! is Postgres on a datacenter, SQLite on an iPhone, or redb on a
//! 4GB-RAM solar-LoRa node. The Backend trait shape is sealed in
//! Phase 1; later phases fill in surfaces, never restructure the
//! contract.

/// v62.0.0 (FSD §6.4, P10): I1813–I1814. The attestation page in its order,
/// postgres (the sqlite twins sit in `sqlite.rs`'s tests).
#[cfg(all(test, feature = "postgres"))]
mod attestation_page_order_pg_invariants;
pub mod backend;
/// v61 (CIRISPersist#934, S4a) — the `Backend` trait's gated doors (the two
/// trace erasures, the two fountain writes), decided once, with the
/// per-backend `BackendStore` executor.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) mod backend_plan;
/// CIRISPersist#1389 — the backend on the CEG store (`ceg-store/`).
#[cfg(feature = "ceg")]
pub mod ceg;
pub mod decompose;
/// v8.0.0 (CIRISPersist#227) — the shared fountain read assembler.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) mod fountain_read;
/// CIRISPersist#1389, step 4 — moving an SQLite store into the CEG store.
#[cfg(feature = "ceg")]
pub mod moving;
/// In-library witnesses of the hard-case listing and the lifecycle views
/// (the mutation scopes' witnesses; the mutants build runs the lib only).
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod silo_read_witnesses;
// v3.12.x (CIRISPersist#156) — always-compiled migration-timing
// diagnostic. Sibling to the `debug-tools`-gated panic hook in
// `crate::debug`. Gated on `postgres` OR `sqlite`, the two backends that
// migrate.
/// v31.2.0 (CIRISPersist#670) — **the schema-parity gate.** The sibling of
/// [`parity`], for the half a Rust scan cannot see: it replays
/// `migrations/{postgres,sqlite}/lens/V*.sql` and compares the table, column,
/// type, nullability and write-column shape the two dialects end up with.
#[cfg(test)]
/// CIRISPersist#789 — the crypto-cardinality declaration gate.
pub(crate) mod crypto_cardinality;
/// v62.0.0 (slice E2b) — the edition-2 baseline: its version, its additions,
/// and the I1950 catalog witness.
pub(crate) mod edition_baseline;
/// v62.0.0 (slice E2b) — the upgrade deletes the earlier (edition-1) store.
pub mod edition_upgrade;
/// v62.0.0 (slice E2b): I1953–I1959. The upgrade witnesses, both dialects.
#[cfg(test)]
mod edition_upgrade_invariants;
/// v62.0.0 (CC 2.7) — I3604, I3605: a foreign-key refusal from either
/// driver is the one wait, `federation_link_not_held`.
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod link_not_held_invariants;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
mod manifest_blobs;
/// #840 (I43/I44) — the migration-immutability gate and V070's repair.
mod migration_immutability;
/// v62.0.0 (WASM_UEFI_READINESS P6) — persist applies its own migrations:
/// refinery's decisions, rows and checksums, with the instant the caller's.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) mod migration_runner;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub mod migration_timing;
/// v31.2.0 (CIRISPersist#670) — **the backend-parity gate.**
///
/// Test-only, and deliberately so: it reads the backend sources from
/// DISK as text and compares the ordered gate sequence of every door, which
/// means the postgres arm is scanned under `--features sqlite` and under no
/// features at all. A conformance check that only runs when the backend it
/// checks is compiled goes dark exactly where this class of defect lives.
#[cfg(test)]
mod parity;
#[cfg(feature = "postgres")]
pub mod postgres;
/// v52.0.2 (CIRISServer#705, CIRISPersist#354) — the pool connector that
/// runs a new connection on persist's own runtime when the polling thread has
/// none of persist's (a foreign tokio copy's thread).
#[cfg(feature = "postgres")]
pub(crate) mod postgres_runtime_connect;
// v54.0.0 (Codex round 2 on PR #1050) — every door on a one-connection pool.
/// v61.1.0 (CIRISPersist#1231): I1550–I1557. No raw tokio runtime type
/// built in persist's `.so` is walked by a foreign copy of persist's code.
/// The from-disk gates run under every feature set. The runtime legs need
/// `postgres`.
#[cfg(test)]
mod foreign_runtime_1231_invariants;
/// v62.0.0 (slice A) — I1796, from disk: node code reaches time, the executor
/// and shutdown only through `src/host/`.
#[cfg(test)]
mod host_seams_gate;
/// v63.1.0 — from disk: link material is never record content.
#[cfg(test)]
mod link_material_gate;
#[cfg(any(feature = "sqlite", feature = "ceg"))]
pub(crate) mod old_sqlite;
/// v61 (CIRISPersist#1166) — from disk: every Postgres checkout is the
/// bounded one.
#[cfg(test)]
mod pool_checkout_gate;
/// v54.0.0 (Codex on PR #1050) — the striped per-record lock a wire-index
/// re-index holds from its read through its replacement.
pub(crate) mod record_locks;
mod schema_parity;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) mod scope_bind;
#[cfg(feature = "sqlite")]
pub mod sqlite;
/// CIRISPersist#829 — the SQLite connection model: one writer,
/// a read pool, and the dispatcher that keeps both off the runtime. The
/// classification gate over `sqlite.rs` lives here too.
/// `FSD/SQLITE_CONNECTION_MODEL.md`.
#[cfg(feature = "sqlite")]
pub mod sqlite_conn_model;
/// v62.0.5 — the SQLite erasure floor's WAL truncation, run by the write
/// door after an erasure write (`SqliteBackend::write_erasing`).
#[cfg(feature = "sqlite")]
pub(crate) mod sqlite_erasure_floor;
#[cfg(any(feature = "sqlite", feature = "ceg"))]
pub(crate) mod sqlite_temp;
#[cfg(all(test, feature = "sqlite"))]
mod sqlite_upgrade_invariants;
// v62.0.0 (v62 P8-fix16) — I3523b: every production writer of
// `federation_attestations` stores the row's restatement key.
#[cfg(test)]
mod restatement_key_gate;
/// v60.0.0 (CIRISPersist#1002) — a migrated in-memory clone of one template
/// per process: the test constructor (the genesis scratch is deleted, v62.0.0).
#[cfg(feature = "sqlite")]
pub(crate) mod sqlite_scratch;
#[cfg(feature = "sqlite")]
pub mod test_backend;
/// v50.0.0 (PR #921 review) — test-only hooks inside a backend's own door.
#[cfg(test)]
pub(crate) mod test_hooks;
/// v60.0.0 (CIRISPersist#691) — the from-disk gates bind their verdict to the
/// tree they read.
#[cfg(test)]
mod tree_read;
pub mod types;

/// v62.0.0 (WASM_NODE FSD §6.2, the readiness audit's P7) — what the HOST
/// says about itself when it opens the store: a capability answer, never a
/// compile target (no `cfg(target_*)` decides it). Postgres ignores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum HostStoreProfile {
    /// A native host: other processes may open the file. Today's open,
    /// unchanged: WAL, the reader pool (`available_parallelism().clamp(2,
    /// 8)` or `CIRIS_PERSIST_SQLITE_READERS`), mmap and page-cache tuning
    /// from the environment and the cgroup limit.
    #[default]
    Native,
    /// One process on one thread holds the store (a browser Dedicated
    /// Worker over OPFS `opfs-sahpool`, a UEFI image). `PRAGMA
    /// locking_mode = EXCLUSIVE` is the connection's FIRST statement (no
    /// shared memory: WAL needs the heap wal-index, and any prepare on a WAL
    /// file before it fails), then WAL; no reader pool (its `Condvar` would
    /// block the one thread); no mmap, cgroup or environment tuning.
    SingleProcess,
}

pub use backend::{Backend, InsertReport};
pub use decompose::{
    decompose, dedup_key, trace_dedup_shard_key, trace_dedup_shard_key_parts, Decomposed,
    TRACE_DEDUP_SHARD_COUNT,
};
#[cfg(feature = "postgres")]
pub use postgres::PostgresBackend;
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteBackend;
pub use types::{
    classify_key_registration, sha256_of_pubkey_base64_text, AuditEntry, GraphNode,
    KeyRegistrationOutcome, ServiceCorrelation, Task, TraceEventRow, TraceLlmCallRow,
    VerificationSource,
};

/// Store-layer errors.
///
/// Mission constraint (MISSION.md §3 anti-pattern #4): every fallible
/// store op returns `Result<_, Error>` with a typed variant; no
/// `.unwrap()` / `.expect()` in production paths.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Schema-layer error propagated through decomposition.
    #[error("schema: {0}")]
    Schema(crate::schema::Error),

    /// Backend op not yet implemented for this phase. Variant carries
    /// a `'static` description so the caller can surface a helpful
    /// reason rather than treating the absence as a bug.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),

    /// Backend-specific error (DB connection, IO, etc.). The variant
    /// carries a string because each backend has its own error tree;
    /// future variants can be added per-backend.
    #[error("backend: {0}")]
    Backend(String),

    /// v59.1.2 — no pooled connection was freed within the pool's wait
    /// timeout (`waited`): the pool is starved. Before v59.1.2 the checkout
    /// had no timeout and waited forever. Python `ciris_persist.PoolExhausted`
    /// (a `RuntimeError`, the type the backend arm it was carved from had).
    #[error("store_pool_exhausted: no pooled connection freed within {waited:?}")]
    PoolExhausted {
        /// The wait the pool was configured with.
        waited: std::time::Duration,
    },

    /// v57.0.0 (CIRISPersist#988 item 2) — an erasure that must record its
    /// `hard_case:trace_erasure` row was refused before it deleted anything:
    /// this node cannot attest the row (no declared node key, or one it does
    /// not hold). Carries the federation refusal
    /// ([`crate::federation::Error::HardCaseAttesterUnavailable`]); `kind()`
    /// is its token. Python `ciris_persist.NodeIdentityRequired`.
    #[error("{0}")]
    HardCaseAttesterUnavailable(Box<crate::federation::Error>),

    /// v8.0.0 (CIRISPersist#227) — a fountain content admission was
    /// rejected (the #225 hybrid hard cut on the manifest, a per-symbol
    /// SHA-256 mismatch, or a structural-invariant violation). Carries
    /// the [`crate::fountain::FountainAdmitError`] — its `kind()` token
    /// is preserved via [`Error::kind`]. Verify-before-mutation (AV-9):
    /// nothing was written.
    #[error("fountain admission rejected: {0}")]
    FountainAdmit(#[from] crate::fountain::FountainAdmitError),

    /// v8.0.0 (CIRISPersist#227) — a fountain content INTEGRITY error
    /// surfaced on READ: a stored symbol's SHA-256 no longer matches the
    /// signed `symbol_hashes`. This is corruption, not graceful
    /// degradation; the read fails loudly rather than returning
    /// unauthenticated bytes.
    #[error("fountain integrity: {0}")]
    FountainIntegrity(String),

    /// v8.4.0 (§19.7.1 / CIRISPersist#230) — an aggregation tier's
    /// `aggregation_meta` failed the PQC-mandatory store-path gate
    /// (§10.1.5.1.1): the §19.7.1 bound-hybrid signature did not verify, the
    /// ML-DSA-65 half was missing/invalid, the aggregator pubkeys were absent,
    /// or the stored commitment did not match the signed one. Carries the
    /// [`crate::fountain::AggregationMetaError`] (its `kind()` is preserved via
    /// [`Error::kind`]). Verify-before-mutation: NOTHING was written.
    #[error("aggregation meta rejected: {0}")]
    AggregationMetaRejected(#[from] crate::fountain::AggregationMetaError),

    /// v59.0.0 (CIRISPersist#1102) — a store-layer door refused malformed
    /// input with the federation's terminal
    /// [`crate::federation::Error::MalformedRow`] (e.g. an aggregate source
    /// list repeating an id); `kind()` is its token,
    /// `federation_malformed_row`. Nothing was written.
    #[error("{0}")]
    MalformedRow(Box<crate::federation::Error>),

    /// v13.0.0 (§Q / CIRISPersist#370) — a `StorageBudgetV1` pin-install was
    /// refused: the bound-hybrid signature did not verify (PQC-mandatory —
    /// verify at the gate, before persistence), the shape was structurally
    /// invalid, or the candidate `revision` did not supersede the installed
    /// one (§Q B3 anti-rollback). Carries the
    /// [`crate::fountain::storage_contention::StorageContentionError`] (its
    /// `kind()` is preserved via [`Error::kind`]). Verify-before-mutation:
    /// NOTHING was written.
    #[error("storage budget install rejected: {0}")]
    StorageContention(#[from] crate::fountain::storage_contention::StorageContentionError),

    /// Migration phase error. v0.1.5: the `sqlstate` is extracted from
    /// the underlying tokio-postgres error chain when available so
    /// lens-side callers can distinguish 40P01 (deadlock detected),
    /// 42P07 (relation already exists — multi-worker boot race
    /// signature pre-advisory-lock), 08006 (connection lost), etc.
    /// without parsing display strings. THREAT_MODEL.md AV-26.
    #[error("migration: {detail}")]
    Migration {
        /// Postgres SQLSTATE class+code (e.g. "42P07"), if the
        /// underlying error chain surfaced one. `None` for non-
        /// Postgres errors (refinery internal, IO, etc.).
        sqlstate: Option<String>,
        /// Operator-readable detail. Includes the SQLSTATE in
        /// brackets when present; safe for tracing logs.
        detail: String,
    },

    /// v24.1.0 (CIRISPersist#559) — the migration phase gave up waiting for
    /// the **global migration advisory lock**.
    ///
    /// Distinct from [`Error::Migration`] on purpose. `Migration` means "the
    /// DDL itself failed"; this means "we never got to run any DDL, because
    /// another occurrence is holding the lock" — a different operator action
    /// (find the holder, or wait) and, critically, a SAFE state: nothing was
    /// written, and re-running is the whole remedy.
    ///
    /// It exists because before this cut the wait was `pg_advisory_lock`, which
    /// blocks forever. CIRISAgent (CIRISAI/CIRISAgent#937) measured a boot
    /// stalled **15 minutes** with no timeout, no progress signal reachable
    /// from the FFI, and nothing that would ever have fired. A refusal that
    /// names the lock and the elapsed budget is what turns that into an
    /// operator-actionable event.
    #[error(
        "migration advisory lock {lock_id:#x} not acquired after {waited_secs}s \
         (another occurrence is migrating this database, or a holder is stuck); \
         nothing was written — retry, or find the holder with \
         `SELECT * FROM pg_locks WHERE locktype = 'advisory' AND objid = {lock_id_low}`"
    )]
    MigrationLockTimeout {
        /// The advisory-lock id waited on — greppable in `pg_locks` /
        /// `pg_stat_activity`, which is why it is IN the message.
        lock_id: i64,
        /// The low 32 bits of `lock_id`, which is what `pg_locks.objid`
        /// actually shows for a bigint advisory lock — quoted so the operator
        /// can paste the query rather than derive it.
        lock_id_low: u32,
        /// How long this process waited before giving up.
        waited_secs: u64,
    },

    /// v62.0.0 (slice E2b) — the open found an earlier (edition-1) store it
    /// will not delete: one under a live legal hold, or a store persist did
    /// not create. Nothing was deleted; see
    /// [`crate::store::edition_upgrade`].
    #[error("{0}")]
    EarlierStore(crate::store::edition_upgrade::EarlierStoreRefusal),

    /// CIRISPersist#1389 — the store of SQLite beside the folder could not be moved into it, and nothing was opened. The older store is as it was,
    /// unless the reason says otherwise.
    #[cfg(feature = "ceg")]
    #[error("the older store was not moved: {0}")]
    NotMoved(Box<crate::store::moving::over::Refused>),
}

// Bridge schema errors into the store layer.
impl From<crate::schema::Error> for Error {
    fn from(e: crate::schema::Error) -> Self {
        Error::Schema(e)
    }
}

impl Error {
    /// v59.1.2 — a store error crossing into a federation door: a starved
    /// pool stays typed ([`crate::federation::Error::PoolExhausted`]); every
    /// other error is the federation `Backend` arm with this error's text, as
    /// each door spelled it by hand before.
    #[must_use]
    pub fn into_federation(self) -> crate::federation::Error {
        match self {
            Error::PoolExhausted { waited } => crate::federation::Error::PoolExhausted { waited },
            other => crate::federation::Error::Backend(other.to_string()),
        }
    }

    /// Stable string-token identifying the error variant.
    /// THREAT_MODEL.md AV-15: HTTP / PyO3 sanitization. The verbose
    /// `Display` form (which may include Postgres error context)
    /// goes to tracing logs only.
    pub fn kind(&self) -> &'static str {
        match self {
            Error::Schema(s) => s.kind(),
            Error::NotImplemented(_) => "store_not_implemented",
            Error::Backend(_) => "store_backend",
            Error::PoolExhausted { .. } => "store_pool_exhausted",
            Error::HardCaseAttesterUnavailable(_) => {
                crate::federation::hard_case::refusal::ATTESTER_UNAVAILABLE
            }
            Error::Migration { .. } => "store_migration",
            Error::MigrationLockTimeout { .. } => "store_migration_lock_timeout",
            Error::EarlierStore(r) => r.kind(),
            #[cfg(feature = "ceg")]
            Error::NotMoved(_) => "store_not_moved",
            Error::FountainAdmit(e) => e.kind(),
            Error::FountainIntegrity(_) => "fountain_integrity",
            Error::AggregationMetaRejected(e) => e.kind(),
            Error::MalformedRow(e) => e.kind(),
            Error::StorageContention(e) => e.kind(),
        }
    }
}
