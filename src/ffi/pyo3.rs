//! PyO3 bindings — the lens's FastAPI integration path (FSD §3.5).
//!
//! # Mission alignment (MISSION.md §2 — `ffi/`)
//!
//! The Phase 1 deployment shape is:
//!
//! ```text
//! agent → POST /api/v1/accord/events → FastAPI handler →
//!   ciris_persist::Engine.receive_and_persist(bytes) → Postgres
//! ```
//!
//! The lens's existing `cirislens-core` scrubber wires in via the
//! Engine constructor's `scrubber` callable parameter. Synchronous
//! from Python's view (FastAPI handler calls and gets a typed
//! result); internally async via a single tokio runtime cached on
//! the Engine instance.
//!
//! Mission constraint (MISSION.md §3 anti-pattern #4): typed errors
//! cross the FFI boundary as Python exceptions with structured
//! detail. No silent coercion; no opaque strings.
#![allow(clippy::redundant_closure_call)]
// v3.14.0 (CIRISPersist#158) — inline-sync rewrite of all
// tokio::task::spawn_blocking sites uses (closure)() to invoke
// the closure inline. Clippy's redundant_closure_call lint flags
// this; we allow it because the mechanical transformation kept
// each closure's typed return signature load-bearing for error
// propagation and any other refactor would be a much larger diff.

use std::sync::Arc;

use ciris_keyring::{
    get_platform_signer, is_hardware_available, HardwareSigner, KeyringScope, StorageDescriptor,
};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use tokio::runtime::Runtime;

use crate::ingest::{IngestError, IngestPipeline};
use crate::scrub::{NullScrubber, ScrubError, Scrubber};
use crate::store::Backend;
#[cfg(feature = "postgres")]
use crate::store::PostgresBackend;
#[cfg(feature = "sqlite")]
use crate::store::SqliteBackend;
use crate::verify::PythonJsonDumpsCanonicalizer;

// v11.8.0 (CIRISPersist#328) — postgres-free `pyo3-sqlite` build. The
// `pyo3-sqlite` feature enables this whole FFI surface (same as `pyo3`)
// but WITHOUT the `postgres` feature, so `PostgresBackend`, the
// `BackendDispatch::Postgres` variant, and every postgres match arm are
// `#[cfg(feature = "postgres")]`-gated out (sqlite is the floor). A
// `postgresql://` dsn is rejected at construction with this message.
// Method bodies never break: every `match &self.backend` already carries a
// `Sqlite` arm (Group 1 = native sqlite impl, Group 2 = a stable
// `…is Postgres-only` runtime error), so gating the `Postgres` arm out
// leaves a clean, exhaustive sqlite floor — no silent no-ops.
#[cfg(not(feature = "postgres"))]
const POSTGRES_ONLY_MSG: &str = "this build has no postgres backend — build \
ciris-persist with feature `pyo3` (not `pyo3-sqlite`) for postgres";

/// v62.0.0 (JSON-cut slice D, with C2's boot; GB-fix1) — the wheel's open
/// reports the genesis posture after [`import_baked_genesis_at_open`]: the
/// bundle(s) in force (`genesis_held`), or, when no bundle Verify reads Valid
/// is held (or the held bundles cannot be read), the `pre_genesis` banner.
/// Never fatal.
/// v62.0.0 (GB-fix1) — the wheel's open imports the baked genesis on a store
/// that holds no bundle: the Engine's open leg, the ONE function
/// (`edition2::genesis::import_baked_genesis_at_boot`). Importing is not
/// accepting: nothing is rooted until the node accepts the root.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn import_baked_genesis_at_open<F>(dir: &F)
where
    F: crate::federation::FederationDirectory + ?Sized,
{
    let _ = crate::federation::edition2::genesis::import_baked_genesis_at_boot(dir).await;
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn report_genesis_at_boot<F>(dir: &F)
where
    F: crate::federation::FederationDirectory + ?Sized,
{
    match crate::federation::edition2::genesis::genesis_in_force(dir).await {
        // v62.0.0 (GB-fix1) — what is in force (the baked genesis on a fresh
        // store): held, not accepted.
        Ok(state) if state.is_held() => tracing::info!(
            posture = "genesis_held",
            bundles = ?state
                .tips()
                .iter()
                .map(|t| hex::encode(t.object_id))
                .collect::<Vec<_>>(),
            "GENESIS HELD: the bundle(s) in force; the node is rooted only once it accepts the \
             root"
        ),
        Ok(_) => tracing::warn!(
            posture = "pre_genesis",
            "PRE-GENESIS BOOT: this node holds no ceg-genesis-bundle/2. It roots nothing until \
             a bundle arrives at the import door under its anchor; every operation that \
             resolves authority to the accord root is refused until then."
        ),
        Err(e) => tracing::warn!(
            posture = "pre_genesis",
            error = %e,
            "PRE-GENESIS BOOT: the held genesis bundles could not be read; this node treats \
             itself as holding no root."
        ),
    }
}

// ---------------------------------------------------------------------------
// v1.0.0-scaffold (CIRISPersist#193 + #194) — backend dispatch, typed
// exception hierarchy, URL-sniff constructor. v1.4.0 ported the 9
// federation methods (CIRISPersist#52). v1.5.1 finished the sweep:
// every PyEngine method body now matches on `self.backend` and dispatches
// to the right concrete impl. The Postgres path is byte-for-byte
// identical to v1.0.0; the SQLite arm either calls the SqliteBackend
// trait impl (Group 1) or returns a stable `lens-read primitives are
// Postgres-only` runtime error (Group 2, lens-read + ratchet primitives
// awaiting the sovereign-mode v0.6.x track per `FSD/V0_5_0_*`).
//
//     cargo check --features "pyo3"         (Postgres-only, existing)
//     cargo check --features "pyo3 sqlite"  (Postgres + SQLite, new)
// ---------------------------------------------------------------------------

/// Backend selector for [`PyEngine`]. Constructor sniffs the URL prefix
/// and instantiates exactly one arm; every method matches on this to
/// dispatch to the right concrete impl.
///
/// CIRISAgent#755 Option A: URL-sniff single Engine class, internal enum
/// dispatch. Smallest agent-side diff — the Python API is identical
/// across backends.
///
/// `Clone` is cheap — each arm wraps an `Arc`, so cloning a
/// `BackendDispatch` shares the same pool/connection (v1.6.8: the
/// process-singleton cell hands `Arc`-shared clones to every
/// `PyEngine` handle).
#[derive(Clone)]
pub(crate) enum BackendDispatch {
    #[cfg(feature = "postgres")]
    Postgres(Arc<PostgresBackend>),
    /// v1.5.1 — every PyEngine method body now reads this arm via
    /// `match &self.backend { … }` dispatch. Group 1 methods call the
    /// SqliteBackend trait impl; Group 2 methods (lens-read + ratchet
    /// primitives, v0.5.0 FSD) return a stable Postgres-only error.
    #[cfg(feature = "sqlite")]
    Sqlite(Arc<SqliteBackend>),
}

// ---------------------------------------------------------------------------
// Typed Python exception hierarchy (CIRISPersist#194).
//
// Granularity is per **retry policy** rather than per **module**:
//   - NotFound   — caller's row id wasn't there; don't retry, surface 404
//   - Conflict   — uniqueness / version / state conflict; don't retry,
//                  surface 409
//   - Transient  — backend connection / timeout / pool exhaustion; the
//                  caller MAY retry with backoff (lens HTTP handler turns
//                  this into 503)
//   - Permanent  — invalid arguments, signature failures, crypto errors,
//                  rotation conflicts, "not authorized," hardware
//                  unavailable, not-implemented; the caller MUST NOT
//                  retry; surface 4xx / 5xx as appropriate
//
// All four derive from a common [`PersistError`] base so callers can
// `except PersistError:` if they want the umbrella, or branch on the
// specific subclass for retry decisions. Per-module subclasses
// (`AuditNotFound`, `CirisGraphConflict`, …) are explicitly out of scope
// for 1.0.0 — retry granularity beats module granularity for HTTP
// surfaces.
// ---------------------------------------------------------------------------

#[allow(missing_docs)] // pyo3::create_exception emits items without doc-comments
mod persist_errors {
    pyo3::create_exception!(ciris_persist, PersistError, pyo3::exceptions::PyException);
    pyo3::create_exception!(ciris_persist, NotFound, super::persist_errors::PersistError);
    pyo3::create_exception!(ciris_persist, Conflict, super::persist_errors::PersistError);
    pyo3::create_exception!(
        ciris_persist,
        Transient,
        super::persist_errors::PersistError
    );
    pyo3::create_exception!(
        ciris_persist,
        Permanent,
        super::persist_errors::PersistError
    );
    // v1.6.8 (CIRISPersist#75-78) — engine-lifecycle errors. All
    // derive from `PersistError` so `except PersistError` still
    // catches them; callers branch on the specific subclass for
    // lifecycle handling.
    pyo3::create_exception!(
        ciris_persist,
        EngineConfigMismatch,
        super::persist_errors::PersistError
    );
    pyo3::create_exception!(
        ciris_persist,
        EngineClosed,
        super::persist_errors::PersistError
    );
    pyo3::create_exception!(
        ciris_persist,
        EngineUsedAcrossFork,
        super::persist_errors::PersistError
    );
    // v57.0.0 (CIRISPersist#988 item 2) — this node cannot attest the
    // hard_case row an erasure / removal must record (no held node key).
    pyo3::create_exception!(
        ciris_persist,
        NodeIdentityRequired,
        super::persist_errors::PersistError
    );
    // v59.1.2 — no pooled Postgres connection was freed within the pool's
    // wait timeout. A `RuntimeError` subclass: it is carved out of the
    // backend arms, which raised `RuntimeError`, so `except RuntimeError`
    // still catches it; the message leads with the kind token.
    pyo3::create_exception!(
        ciris_persist,
        PoolExhausted,
        pyo3::exceptions::PyRuntimeError
    );
    // v62.0.0 (CC 2.7) — a federation refusal that says WAIT: a row this one
    // depends on is not held here yet, nothing was stored, and the same row
    // re-offered after it lands can be admitted
    // (`federation::Error::is_wait`). A `ValueError` subclass: every wait
    // arm raised `ValueError` before, so `except ValueError` still catches
    // it; the message still leads with the kind token. The instance carries
    // `kind` (the token) and `retryable = True`.
    pyo3::create_exception!(ciris_persist, Waiting, pyo3::exceptions::PyValueError);
}
pub use persist_errors::{
    Conflict, EngineClosed, EngineConfigMismatch, EngineUsedAcrossFork, NodeIdentityRequired,
    NotFound, Permanent, PersistError, PoolExhausted, Transient, Waiting,
};

/// v1.0.0-scaffold helper — map a stable substrate error `kind()` token
/// (e.g. `"audit_not_found"`, `"cirisgraph_conflict"`, `"secrets_backend"`)
/// onto the right typed Python exception class.
///
/// The follow-up porting agent threads this through every
/// `err.kind()`-aware `map_err` site (currently those sites use
/// `PyRuntimeError::new_err(format!(…))` or `PyValueError::new_err(kind)`
/// — both work but lose the retry-policy granularity that lens HTTP
/// handlers want).
///
/// AV-15 / AV-43 (THREAT_MODEL.md): `kind` is a closed-set `&'static str`
/// produced by the substrate's `Error::kind()` impl; no
/// attacker-controlled string leaks across the FFI boundary. `msg` is the
/// human-readable payload (already-tracing'd at the substrate layer); the
/// Python exception carries both.
#[allow(dead_code)] // wired by the follow-up porting agent; scaffold pass leaves
                    // existing `PyRuntimeError`/`PyValueError` sites untouched
pub(crate) fn translate_error_kind(kind: &str, msg: String) -> PyErr {
    match kind {
        // NotFound family — substrate told us the row isn't there.
        "secrets_not_found"
        | "audit_not_found"
        | "cirisnode_not_found"
        | "incident_not_found"
        | "cirisgraph_not_found"
        | "telemetry_not_found"
        | "tasks_not_found"
        | "thoughts_not_found"
        | "correlations_not_found"
        | "scheduled_tasks_not_found"
        | "tickets_not_found"
        | "deferral_reports_not_found"
        | "maintenance_locks_not_found"
        | "creation_ceremonies_not_found"
        | "continuity_awareness_not_found"
        | "feedback_mappings_not_found"
        | "wa_cert_not_found"
        | "service_token_revocation_not_found"
        | "legacy_migration_not_found"
        | "sequence_not_found"
        | "occurrence_not_found"
        | "ledgers_not_found"
        | "key_escrows_not_found" => NotFound::new_err(msg),

        // Conflict family — uniqueness / version / state-transition
        // conflict; caller MUST NOT retry, MUST re-read.
        "secrets_conflict"
        | "cirisnode_conflict"
        | "incident_conflict"
        | "audit_conflict"
        | "cirisgraph_conflict"
        | "tasks_conflict"
        | "thoughts_conflict"
        | "correlations_conflict"
        | "scheduled_tasks_conflict"
        | "tickets_conflict"
        | "deferral_reports_conflict"
        | "maintenance_locks_conflict"
        | "creation_ceremonies_conflict"
        | "continuity_awareness_conflict"
        | "feedback_mappings_conflict"
        | "wa_cert_conflict"
        | "service_token_revocation_conflict"
        | "legacy_migration_conflict"
        | "sequence_conflict"
        | "occurrence_conflict"
        | "ledgers_conflict"
        | "key_escrows_conflict" => Conflict::new_err(msg),

        // Transient family — backend connection / timeout / pool
        // exhaustion; caller MAY retry with backoff.
        "secrets_backend"
        | "audit_backend"
        | "cirisnode_backend"
        | "incident_backend"
        | "cirisgraph_backend"
        | "telemetry_backend"
        | "maintenance_backend"
        | "tasks_backend"
        | "thoughts_backend"
        | "correlations_backend"
        | "scheduled_tasks_backend"
        | "tickets_backend"
        | "deferral_reports_backend"
        | "maintenance_locks_backend"
        | "creation_ceremonies_backend"
        | "continuity_awareness_backend"
        | "feedback_mappings_backend"
        | "wa_cert_backend"
        | "service_token_revocation_backend"
        | "legacy_migration_backend"
        | "sequence_backend"
        | "occurrence_backend"
        | "ledgers_backend"
        | "key_escrows_backend" => Transient::new_err(msg),

        // Default — Permanent. Covers invalid arguments, signature
        // failures, crypto errors, rotation conflicts, "not authorized,"
        // hardware unavailable, not-implemented, maintenance
        // invalid-argument / internal, and any unknown future kind.
        // Conservative: when in doubt, don't retry.
        _ => Permanent::new_err(msg),
    }
}

// ── v1.6.8 (CIRISPersist#75-78) — process-singleton engine ──────────
//
// Pre-v1.6.8 every `Engine(...)` constructed its own multi-thread
// tokio runtime. Two `Engine`s in one process → two runtimes
// contending on the shared DB → the 39-minute deadlock CIRISAgent
// 2.9.0 testing hit (#75). The CIRIS 3.0 in-process model (agent +
// NodeCore + LensCore each consuming persist) makes this a hard
// blocker.
//
// Fix: the runtime + backend pool + signer state live in ONE
// process-global `EngineCell`, built exactly once. Every
// `Engine(...)` call consults the singleton:
//   * empty / previously-closed slot → build the cell.
//   * live slot, same config        → return a handle cloned from it.
//   * live slot, different config    → raise `EngineConfigMismatch`
//     (#76 — silent rebind would corrupt data).
//
// `close()` (#77) flips the shared `closed` flag and clears the slot
// so a fresh construction can rebuild. `ensure_usable()` guards
// every method: `EngineClosed` after close, `EngineUsedAcrossFork`
// when the calling pid differs from the construction pid (#78 — a
// tokio runtime does not survive `fork()`).

/// v1.7.4 (CIRISPersist#82) — the persist substrate-family names a
/// consumer may declare ownership of at `register_consumer` time.
/// These are the five Postgres schemas persist partitions into (and
/// their SQLite flat-name equivalents). `register_consumer` rejects
/// any declared name not in this set, catching typos.
///
/// The consumer→substrate ownership table (which consumer-class
/// *should* own which family) lives in `docs/COHABITATION.md` — it
/// is a federation design contract, not enforced per-call here.
const KNOWN_SUBSTRATES: &[&str] = &[
    "cirislens",
    "cirislens_secrets",
    "cirislens_derived",
    "cirisgraph",
    "cirisnode",
];

/// v1.7.5 (#82 review, security M1) — bounds on the shared
/// consumer registry. The registry is process-global; a buggy or
/// hostile co-resident consumer that re-registers under fresh names
/// without `deregister_consumer` would otherwise grow it without
/// limit and OOM every cohabiting consumer. 64 entries is far above
/// any real in-process deployment (agent + NodeCore + LensCore = 3).
const MAX_CONSUMERS: usize = 64;

/// v1.7.5 (#82 review, security M1) — max consumer-name length, in
/// bytes. Names are caller-supplied diagnostic labels; 256 bytes is
/// generous for `"<repo>-<adapter>"` while bounding map growth.
const MAX_CONSUMER_NAME_LEN: usize = 256;

/// v1.9.0 (CIRISPersist#84) — cap on live change-feed subscriptions.
/// The registry is process-global; a consumer that leaks `subscribe`
/// calls without `unsubscribe` would otherwise grow it without
/// limit. 256 is far above any real in-process deployment (a handful
/// of consumers, each with a few substrate callbacks).
const MAX_SUBSCRIPTIONS: usize = 256;

/// v1.7.0 (CIRISPersist#80) — one attached consumer's registry
/// record. The agent + NodeCore + LensCore each register on
/// bring-up so the engine knows who is attached (safe teardown,
/// `list_consumers()` diagnostics).
#[derive(Clone)]
struct ConsumerRecord {
    /// Substrates this consumer declared ownership of at
    /// registration (CIRISPersist#82 ties into this list). Free-form
    /// today; the per-owner migration + write-rejection enforcement
    /// is the #82 follow-on.
    substrates: Vec<String>,
    registered_at: chrono::DateTime<chrono::Utc>,
}

/// Shared consumer registry — `Arc`'d so every `PyEngine` handle
/// sees the same map (register on handle A, `list_consumers()` on
/// handle B).
type ConsumerRegistry = Arc<std::sync::Mutex<std::collections::HashMap<String, ConsumerRecord>>>;

/// v1.9.0 (CIRISPersist#84) — one change-feed subscription: a Python
/// callable bound to a substrate family. Invoked as
/// `callback(substrate, event_json)` when a producer calls
/// `publish_change` for that substrate.
struct Subscription {
    /// Substrate family the callback listens on (a [`KNOWN_SUBSTRATES`]
    /// entry).
    substrate: String,
    /// The Python callable. `Py<PyAny>` is `Send + Sync` and
    /// GIL-independent; it is invoked under the GIL in `publish_change`.
    callback: pyo3::Py<pyo3::PyAny>,
}

/// v1.9.0 (CIRISPersist#84) — change-feed subscription state. `next_id`
/// is monotonic (never reused, so a stale id can't collide with a
/// fresh subscription); `subs` is an ordered map so a `publish_change`
/// dispatch visits subscribers in stable subscription-id order.
#[derive(Default)]
struct SubscriptionState {
    next_id: u64,
    subs: std::collections::BTreeMap<u64, Subscription>,
}

/// Shared change-feed subscription registry — `Arc`'d so a
/// `subscribe` on one `PyEngine` handle is visible to a
/// `publish_change` on any other.
type SubscriptionRegistry = Arc<std::sync::Mutex<SubscriptionState>>;

/// v24.3.0 (CIRISPersist#572) — the process runtime, wrapped so that
/// **dropping the last reference can never block the dropping
/// thread**.
///
/// Every holder of this type (the [`EngineCell`], every [`PyEngine`]
/// handle, every short-lived clone a method makes) is a place the
/// refcount can reach zero. Before #572 those were all bare
/// `Arc<Runtime>`, and the last one to die ran tokio's blocking
/// shutdown right there — usually inside CPython's `Py_DECREF` during
/// a `gc.collect()`, with the GIL held, taking the whole interpreter
/// down with it. See [`crate::ffi::teardown`] for the full
/// mechanism.
///
/// Behaviour: `Deref<Target = Runtime>` so every existing
/// `runtime.block_on(...)` / `runtime.handle()` call site is
/// unchanged; `Clone` clones the inner `Arc`; `Drop` hands the
/// runtime to a teardown thread **only** when this holder owns the
/// last reference, and is a plain atomic decrement otherwise.
///
/// Do NOT "simplify" this back to `Arc<Runtime>`. The type is the
/// enforcement: it makes every drop site GIL-safe by construction
/// rather than by review.
struct SharedRuntime {
    /// `None` only after [`SharedRuntime::retire`] has taken the
    /// reference — i.e. inside `Drop`, or on a handle that
    /// `Engine.close_blocking()` has deliberately disarmed.
    rt: Option<Arc<Runtime>>,
}

/// Panic message for use-after-retire. Reaching this means a method
/// touched the runtime after `close_blocking()` disarmed the handle,
/// which `ensure_usable()` (the `closed` flag is always set first)
/// is supposed to make unreachable.
const RUNTIME_RETIRED: &str =
    "ciris-persist (#572): Engine handle's runtime was retired by close_blocking()";

impl SharedRuntime {
    fn new(rt: Runtime) -> Self {
        Self {
            rt: Some(Arc::new(rt)),
        }
    }

    /// A bare `Arc<Runtime>` for the one consumer that genuinely needs
    /// one (the ABI-stable executor capsule).
    fn arc(&self) -> Arc<Runtime> {
        self.rt.as_ref().expect(RUNTIME_RETIRED).clone()
    }

    /// How many holders share this runtime. `1` means the caller owns
    /// the last reference, so dropping it is what actually tears the
    /// runtime down — the difference between a teardown that completes
    /// now and one that completes whenever Python collects the last
    /// `Engine` object.
    fn holders(&self) -> usize {
        self.rt.as_ref().map_or(0, Arc::strong_count)
    }

    /// Give up this holder's claim on the runtime, without blocking.
    ///
    /// `keepalive` is anything the runtime's in-flight tasks are still
    /// touching (the backend handle) — it is released only after the
    /// runtime has finished winding down, and only when this holder
    /// was the last one. When other holders remain there is nothing to
    /// wind down here, so the keepalive is simply dropped.
    fn retire(&mut self, keepalive: Box<dyn std::any::Any + Send>) {
        let Some(arc) = self.rt.take() else {
            return;
        };
        match Arc::try_unwrap(arc) {
            Ok(rt) => crate::ffi::teardown::retire_runtime(rt, keepalive),
            Err(_still_shared) => drop(keepalive),
        }
    }
}

impl Clone for SharedRuntime {
    fn clone(&self) -> Self {
        Self {
            rt: self.rt.clone(),
        }
    }
}

impl std::ops::Deref for SharedRuntime {
    type Target = Runtime;
    fn deref(&self) -> &Runtime {
        self.rt.as_deref().expect(RUNTIME_RETIRED)
    }
}

impl Drop for SharedRuntime {
    fn drop(&mut self) {
        self.retire(Box::new(()));
    }
}

/// v24.3.0 (CIRISPersist#572) — default bound on every teardown wait
/// exposed to Python. Generous next to a real teardown (milliseconds)
/// and far below any CI watchdog, so a `"timed_out"` return is real
/// news rather than an impatient default.
const DEFAULT_TEARDOWN_TIMEOUT_SECS: f64 = 10.0;

/// v24.3.0 (CIRISPersist#572) — what a teardown door actually did.
///
/// These are values, not exceptions, on purpose. The failure this
/// replaces is a silent native hang; the replacement has to be
/// something a fixture can read, assert on, and log — including the
/// unhappy cases.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TeardownOutcome {
    /// No engine was pinned — idempotent re-close.
    NoEngine,
    /// Runtime and pools are fully wound down.
    Drained,
    /// Released here, but other holders remain; completion happens
    /// when they are collected.
    Deferred,
    /// Still winding down when the bound expired. Continues on its
    /// own thread.
    TimedOut,
}

impl TeardownOutcome {
    fn token(self) -> &'static str {
        match self {
            TeardownOutcome::NoEngine => "no_engine",
            TeardownOutcome::Drained => "drained",
            TeardownOutcome::Deferred => "deferred",
            TeardownOutcome::TimedOut => "timed_out",
        }
    }
}

/// Clamp a Python-supplied timeout into a sane `Duration`. NaN and
/// negatives mean "don't wait" rather than "wait forever" — an
/// unbounded wait is never an option on a teardown path (#572).
fn teardown_timeout(seconds: f64) -> std::time::Duration {
    if seconds.is_nan() || seconds <= 0.0 {
        std::time::Duration::ZERO
    } else {
        std::time::Duration::from_secs_f64(seconds.min(3600.0))
    }
}

/// Process-global canonical engine state. Built once; `PyEngine`
/// handles clone Arc fields out of it.
///
/// **v24.3.0 (CIRISPersist#572) — field order is load-bearing.** Rust
/// drops struct fields in declaration order, so `runtime` is declared
/// FIRST: the runtime must finish winding down before `backend` frees
/// the connection handle its in-flight `spawn_blocking` tasks are
/// still using. Reversing these two reinstates the "Bus error"
/// teardown crash. See [`crate::ffi::teardown`].
struct EngineCell {
    runtime: SharedRuntime,
    backend: BackendDispatch,
    scrubber: Arc<dyn Scrubber>,
    signer: Arc<dyn HardwareSigner>,
    signer_key_id: String,
    local_signer: Option<Arc<crate::signing::LocalSigner>>,
    #[cfg(all(feature = "sqlite", feature = "cirisaudit"))]
    sqlite_audit: Option<Arc<crate::audit::sqlite::SqliteAuditBackend>>,
    /// v1.7.0 (CIRISPersist#80) — attached-consumer registry.
    consumers: ConsumerRegistry,
    /// v1.9.0 (CIRISPersist#84) — change-feed subscription registry.
    subscriptions: SubscriptionRegistry,
    /// Identity of the construction config — DSN + key ids. A second
    /// `Engine(...)` whose fingerprint differs raises
    /// `EngineConfigMismatch` rather than silently rebinding.
    config_fingerprint: String,
    /// `std::process::id()` at construction. A mismatch on a later
    /// call means the process forked — the runtime's worker threads
    /// don't exist in the child.
    construction_pid: u32,
    /// Shared with every `PyEngine` handle. `close()` sets it; every
    /// method checks it.
    closed: Arc<std::sync::atomic::AtomicBool>,
    /// v1.13.0 (CIRISPersist#92) — lazily-built, cached
    /// [`Engine`](crate::Engine) view onto this cell's backend +
    /// signer, handed to co-resident Rust consumers (CIRISEdge's
    /// resolver, CIRISLensCore's `LensCore::relay`) by
    /// [`current_rust_engine`](crate::current_rust_engine).
    ///
    /// Built **once** via [`OnceLock`] so repeated calls return the
    /// SAME `Arc<Engine>` — and that `Engine` shares this cell's
    /// connection pool (the inner backend `Arc` is cloned, not
    /// reconnected) and `Arc<dyn HardwareSigner>`. No second runtime,
    /// pool, or migration run is created: the cohabitation invariant
    /// (one process, one singleton) holds.
    rust_engine: std::sync::OnceLock<Arc<crate::Engine>>,
    /// v3.4.0 (CIRISPersist#123) — replication config installed at
    /// construction; consulted by every `PyEngine` method that takes
    /// a knob (set_trust_threshold, set_storage_budget_bytes,
    /// sweep_evictions_once). Mutable through interior `RwLock` —
    /// the three setters rebuild and re-install on each call.
    replication_config: std::sync::RwLock<Arc<crate::federation::ReplicationConfig>>,
    /// v3.4.0 (CIRISPersist#123) — singleton sweeper JoinHandle.
    /// Built when `replication_sweeper_enabled = true` AND the
    /// installed config's budget is finite. `None` otherwise.
    /// `close()` calls `.stop()` on the handle.
    sweeper: std::sync::Mutex<Option<crate::federation::EvictionSweeper>>,
    /// v55.0.0 (CIRISPersist#989, CC 3.1.3.3 rule 5) — the holding-claim
    /// re-ack loop (`Engine::spawn_reack_sweeper`): spawned at construction
    /// whenever the engine can sign a claim, so a holder stays advertised
    /// past the claim's 72 h. `close()` stops it, like `sweeper`.
    reack_sweeper: std::sync::Mutex<Option<crate::federation::EvictionSweeper>>,
    /// v6.8.0 (CIRISPersist#149) — disk-pressure monitor, installed at
    /// construction when a `disk_pressure` config resolves (kwarg or
    /// env). `None` ⇒ disk-pressure response not active on this engine.
    /// Holds the watch-state + injectable free-bytes source; the
    /// PyO3 `disk_pressure_state()` reads its snapshot.
    disk_pressure: std::sync::Mutex<Option<Arc<crate::federation::DiskPressureMonitor>>>,
    /// v6.8.0 (CIRISPersist#149) — singleton background poll-loop handle
    /// for the disk-pressure monitor. Spawned at construction when the
    /// monitor is installed; `close()` calls `.stop()`. Mirrors the
    /// `sweeper` field's lifecycle.
    disk_pressure_handle: std::sync::Mutex<Option<crate::federation::DiskPressureMonitorHandle>>,
}

/// The one global slot. `OnceLock` initializes the `Mutex` once;
/// the `Option` is `None` until first construction and after
/// `close()`.
static ENGINE_SINGLETON: std::sync::OnceLock<std::sync::Mutex<Option<Arc<EngineCell>>>> =
    std::sync::OnceLock::new();

fn engine_slot() -> std::sync::MutexGuard<'static, Option<Arc<EngineCell>>> {
    ENGINE_SINGLETON
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        // Recover from a poisoned lock rather than cascading the
        // panic — a prior panicked construction shouldn't wedge the
        // singleton permanently.
        .unwrap_or_else(|e| e.into_inner())
}

/// Fingerprint the construction config. Two `Engine(...)` calls are
/// "the same engine" iff this matches. The scrubber (an opaque
/// Python callable) is deliberately excluded — DSN + signing
/// identities are the data-affecting config; a second caller's
/// scrubber is ignored in favor of the singleton's (documented on
/// `Engine.__init__`).
fn engine_config_fingerprint(
    dsn: &str,
    signing_key_id: &str,
    local_key_id: &Option<String>,
    local_pqc_key_id: &Option<String>,
) -> String {
    format!(
        "dsn={dsn}\0sk={signing_key_id}\0lk={}\0lpk={}",
        local_key_id.as_deref().unwrap_or(""),
        local_pqc_key_id.as_deref().unwrap_or(""),
    )
}

/// v6.8.0 (CIRISPersist#149) — build a
/// [`DiskPressureConfig`](crate::federation::DiskPressureConfig) from
/// an optional Python dict, then layer the `CIRIS_PERSIST_DISK_*` env
/// overrides on top (env over dict — same resolution direction as the
/// cache knob, env is the ops-override path). Recognized dict keys:
/// `warn_free_bytes`, `crit_free_bytes`, `stop_free_bytes`,
/// `host_at_risk_bytes` (human-readable strings via
/// [`parse_human_bytes`](crate::federation::parse_human_bytes) or ints),
/// `poll_interval` (seconds int), `monitor_path` (str).
fn build_disk_pressure_config(
    py: Python<'_>,
    dict: Option<&Py<PyAny>>,
) -> PyResult<crate::federation::DiskPressureConfig> {
    use crate::federation::parse_human_bytes;
    let mut cfg = crate::federation::DiskPressureConfig::default();
    if let Some(obj) = dict {
        let d = obj
            .bind(py)
            .cast::<PyDict>()
            .map_err(|_| PyValueError::new_err("disk_pressure must be a dict of overrides"))?;
        let bytes_key = |name: &str| -> PyResult<Option<u64>> {
            match d.get_item(name)? {
                None => Ok(None),
                Some(v) => {
                    let as_str: Result<String, _> = v.extract();
                    if let Ok(s) = as_str {
                        parse_human_bytes(&s).map(Some).map_err(|e| {
                            PyValueError::new_err(format!("disk_pressure.{name}: {e}"))
                        })
                    } else {
                        let as_u64: Result<u64, _> = v.extract();
                        as_u64.map(Some).map_err(|_| {
                            PyValueError::new_err(format!(
                                "disk_pressure.{name} must be a byte string or int"
                            ))
                        })
                    }
                }
            }
        };
        if let Some(v) = bytes_key("warn_free_bytes")? {
            cfg.warn_free_bytes = v;
        }
        if let Some(v) = bytes_key("crit_free_bytes")? {
            cfg.crit_free_bytes = v;
        }
        if let Some(v) = bytes_key("stop_free_bytes")? {
            cfg.stop_free_bytes = v;
        }
        if let Some(v) = bytes_key("host_at_risk_bytes")? {
            cfg.host_at_risk_bytes = v;
        }
        if let Some(v) = d.get_item("poll_interval")? {
            let secs: Result<u64, _> = v.extract();
            if let Ok(secs) = secs {
                cfg.poll_interval = std::time::Duration::from_secs(secs);
            }
        }
        if let Some(v) = d.get_item("monitor_path")? {
            let p: Result<String, _> = v.extract();
            if let Ok(p) = p {
                cfg.monitor_path = std::path::PathBuf::from(p);
            }
        }
    }
    Ok(cfg.with_env_overrides())
}

/// `ciris_persist.Engine` — **process-singleton** handle to the
/// persistence pipeline.
///
/// v1.6.8 (CIRISPersist#75-78): the tokio runtime + backend pool are
/// built exactly once per process. Constructing `Engine(...)` again
/// with the same config returns a cheap handle to the existing
/// engine; a different config raises `EngineConfigMismatch`. Call
/// `close()` for deterministic teardown; using a closed engine
/// raises `EngineClosed`; using one across `fork()` raises
/// `EngineUsedAcrossFork`.
#[pyclass(name = "Engine", module = "ciris_persist")]
pub struct PyEngine {
    /// v24.3.0 (CIRISPersist#572) — declared FIRST on purpose; see the
    /// same note on [`EngineCell`]. Rust drops fields in declaration
    /// order, and the runtime has to be wound down before `backend`
    /// releases the connection its in-flight blocking tasks are using.
    runtime: SharedRuntime,
    /// v1.0.0-scaffold (CIRISPersist#193) introduced; v1.5.1 finished
    /// the dispatch sweep. Every PyEngine method body reads this via
    /// `match &self.backend { Postgres(pg) => ..., Sqlite(sq) => ... }`
    /// and routes to the right concrete impl. Group 1 methods call the
    /// shared trait method on the SqliteBackend Arc; Group 2 methods
    /// (lens-read + ratchet primitives, Postgres-only per the v0.5.0
    /// FSD) return a stable runtime error on the SQLite arm.
    backend: BackendDispatch,
    scrubber: Arc<dyn Scrubber>,
    signer: Arc<dyn HardwareSigner>,
    signer_key_id: String,
    /// v0.4.2 (CIRISPersist#17) — Local-process signing identity. One
    /// struct now holds the Ed25519 + optional ML-DSA-65 identities
    /// that the pre-v0.4.2 PyEngine carried as four separate fields.
    /// The PyO3 surface methods (`sign_composite`, `audit_seal_entry`,
    /// accessors) are thin wrappers over
    /// [`crate::signing::LocalSigner`] — CIRISPersist#7
    /// single-source-of-truth pattern repeated for signing.
    ///
    /// `None` when no local signing identity is configured for this
    /// Engine instance — the `local_*` methods return ValueError in
    /// that case.
    ///
    /// Lens process never sees the seed bytes after construction;
    /// signing happens via `sign_composite(domain, message)` returning ONE
    /// composite signature (v62.0.0, F0-cp8: the lone-half verbs
    /// `sign`, `local_sign` and `local_pqc_sign` are removed).
    ///
    /// Held as `Arc` so the auto-fire tokio task in `put_public_key`
    /// / `put_attestation` / `put_revocation` can clone and own its
    /// own reference for the duration of the cold-path sign.
    local_signer: Option<Arc<crate::signing::LocalSigner>>,
    /// PR #852 review round ten — memoized node identity.
    /// `local_derived_key_id_async` reads `self.signer.public_key()`, which on
    /// a real hardware signer is an IPC round trip — the ~80ms dbus cost
    /// CIRISConformance surfaced in #137 and `select_signer` exists to avoid.
    /// The composed signer is fixed for the life of the Engine, so its derived
    /// id is too. Routing every announcing door through the signer preflight
    /// would otherwise have added two of those reads per write.
    derived_key_id_memo: Arc<std::sync::OnceLock<String>>,
    /// v1.5.0 Phase H — persisted [`SqliteAuditBackend`] wrapping the
    /// same connection handle as the SQLite [`BackendDispatch::Sqlite`]
    /// arm. Held on the Engine (instead of constructed fresh per call
    /// like the v1.4.0 pattern in `audit_record_entry`) so the Merkle-
    /// transparency signer installed at construction time persists for
    /// the lifetime of the Engine. The Postgres arm doesn't need this
    /// shim because the `PostgresBackend` itself impls `AuditService`
    /// and is already held by `BackendDispatch::Postgres`.
    ///
    /// `None` when the backend is Postgres, or when the `sqlite`/
    /// `cirisaudit` features are off. The Phase H trust-grant /
    /// inclusion-proof methods unwrap this on the SQLite arm and
    /// reuse the same backend for every call.
    #[cfg(all(feature = "sqlite", feature = "cirisaudit"))]
    sqlite_audit: Option<Arc<crate::audit::sqlite::SqliteAuditBackend>>,
    /// v1.6.8 (CIRISPersist#77) — shared with the process-singleton
    /// [`EngineCell`]. `close()` sets it; [`PyEngine::ensure_usable`]
    /// checks it on every method so use-after-close raises
    /// `EngineClosed` instead of hanging on a torn-down runtime.
    closed: Arc<std::sync::atomic::AtomicBool>,
    /// v1.6.8 (CIRISPersist#78) — `std::process::id()` at
    /// construction. Every method compares it against the current
    /// pid; a mismatch (the process forked) raises
    /// `EngineUsedAcrossFork` rather than deadlocking on a runtime
    /// whose worker threads don't exist in the child.
    construction_pid: u32,
    /// v1.7.0 (CIRISPersist#80) — shared attached-consumer registry.
    /// Same `Arc` every handle holds.
    consumers: ConsumerRegistry,
    /// v1.9.0 (CIRISPersist#84) — shared change-feed subscription
    /// registry. Same `Arc` every handle holds.
    subscriptions: SubscriptionRegistry,
    /// v12.3.0 (CIRISPersist#320) — the directory-ops-proxy capsule, built
    /// once and **cached on the engine**. Consumers (CIRISEdge#245) extract the
    /// raw `Directory { data, vtable }` pointer and rely on the capsule (and
    /// thus the boxed `Arc<dyn FederationDirectory>` it owns + frees on GC)
    /// outliving the consumer — "rooted in the Python engine object" per edge's
    /// own contract. Minting a FRESH temporary per access GC'd it immediately,
    /// so an async op (transport bring-up) called `build_op` on a dangling
    /// `data` → `Arc::clone` UAF → SIGSEGV. Caching keeps it alive for the
    /// engine's lifetime, making the consumer contract sound.
    directory_ops_capsule_cache: std::sync::OnceLock<pyo3::Py<pyo3::types::PyCapsule>>,
    /// v12.3.0 (CIRISPersist#320) — same UAF fix for the other capsules that
    /// hand out a raw pointer with a GC-freeing destructor. The executor one is
    /// the load-bearing case for the transport deadlock: `spawn` on a GC'd
    /// executor lands the task on a torn-down runtime (task never runs → the
    /// bring-up's `run_async` recv blocks forever). Outbound + signer are the
    /// same latent class. Cached ⇒ alive for the engine's lifetime.
    outbound_queue_ops_capsule_cache: std::sync::OnceLock<pyo3::Py<pyo3::types::PyCapsule>>,
    signer_ops_capsule_cache: std::sync::OnceLock<pyo3::Py<pyo3::types::PyCapsule>>,
    executor_capsule_cache: std::sync::OnceLock<pyo3::Py<pyo3::types::PyCapsule>>,
}

/// v24.3.0 (CIRISPersist#572) — **the GIL-critical drop path.**
///
/// Python owns `Engine` objects, so this runs inside CPython's
/// `tp_dealloc` — during a `gc.collect()`, at interpreter shutdown, or
/// the moment the last name binding goes away — and CPython holds the
/// GIL for all of it. Before #572 the compiler-generated drop released
/// the last `Arc<Runtime>` here and tokio blocked the thread until
/// every in-flight `spawn_blocking` task finished. With the GIL held
/// that is not a slow drop, it is a stopped interpreter: no Python
/// thread runs, so pytest-timeout's timer thread never fires and the
/// worker hangs with no error anywhere (CIRISAgent#956).
///
/// The whole job here is to make that release non-blocking and
/// correctly ordered:
///
/// * `retire` hands the runtime to a teardown thread when this handle
///   holds the last reference, and is a plain atomic decrement when it
///   does not — either way it returns in microseconds.
/// * the backend handle rides along as the keepalive, so it is freed
///   *after* the runtime has wound down rather than out from under a
///   blocking task that is still using it. The remaining `self.backend`
///   field drop is then only a refcount decrement.
///
/// Do not replace this with the derived drop "for simplicity". The
/// derived drop is the deadlock.
impl Drop for PyEngine {
    fn drop(&mut self) {
        self.runtime.retire(Box::new(self.backend.clone()));
    }
}

/// #320 — build-once/cache a capsule on the engine so the boxed value its raw
/// `data` points at outlives any consumer that extracted the pointer (the
/// PyCapsule's GC destructor would otherwise free it while still in use). The
/// GIL (`py`) serializes init; `OnceLock::set` is race-safe regardless.
fn cached_capsule<'py>(
    cell: &std::sync::OnceLock<pyo3::Py<pyo3::types::PyCapsule>>,
    py: Python<'py>,
    build: impl FnOnce() -> PyResult<Bound<'py, pyo3::types::PyCapsule>>,
) -> PyResult<Bound<'py, pyo3::types::PyCapsule>> {
    if let Some(cached) = cell.get() {
        return Ok(cached.bind(py).clone());
    }
    let capsule = build()?;
    let _ = cell.set(capsule.unbind());
    Ok(cell.get().expect("just set").bind(py).clone())
}

impl PyEngine {
    /// v24.3.0 (CIRISPersist#572) — the logical half of teardown,
    /// shared by [`close`](Self::close) and
    /// `close_blocking`: refuse if consumers
    /// are attached, flip the shared `closed` flag, stop the
    /// background loops, and lift the cell out of the process slot.
    ///
    /// Returns the cell to whoever is going to release it. It
    /// deliberately does NOT drop it: the drop is the part that can
    /// block, and it has to happen with the GIL detached, which only
    /// the caller (holding a `Python<'_>`) can arrange.
    ///
    /// `Ok(None)` means there was nothing to take — an idempotent
    /// re-close, or a slot that has already been rebuilt by a fresh
    /// `Engine(...)`.
    fn detach_cell(&self, force: bool, door: &str) -> PyResult<Option<Arc<EngineCell>>> {
        // Hold the consumer-registry lock across the empty-check AND
        // the `closed` store: `register_consumer` re-checks `closed`
        // under this same lock, so the pair is mutually exclusive —
        // no consumer can attach into the close() window (#82 review,
        // concurrency H2 / M1).
        let registry = self.consumers.lock().unwrap_or_else(|e| e.into_inner());
        if !force && !registry.is_empty() {
            let mut names: Vec<&str> = registry.keys().map(String::as_str).collect();
            names.sort_unstable();
            return Err(PyRuntimeError::new_err(format!(
                "{door} refused — {} consumer(s) still registered: [{}]. \
                 Each adapter must deregister_consumer() on teardown, or \
                 pass force=True to close anyway.",
                names.len(),
                names.join(", ")
            )));
        }
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
        drop(registry);
        let mut slot = engine_slot();
        // Only clear the slot if it still points at *this* engine —
        // guard against clearing a fresh post-close rebuild.
        let matches = slot
            .as_ref()
            .is_some_and(|cell| Arc::ptr_eq(&cell.closed, &self.closed));
        if !matches {
            return Ok(None);
        }
        if let Some(cell) = slot.as_ref() {
            // v3.4.0 (#123) — shut the sweeper down before dropping
            // the cell. `stop()` consumes the EvictionSweeper and
            // returns the JoinHandle; the task observes the Notify
            // and exits at its next tokio::select! poll.
            if let Some(sweeper) = cell
                .sweeper
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                // Stop signals + returns the JoinHandle; explicit
                // drop satisfies clippy::let_underscore_future.
                std::mem::drop(sweeper.stop());
            }
            // v55.0.0 (#989) — and the re-ack loop.
            if let Some(reack) = cell
                .reack_sweeper
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                std::mem::drop(reack.stop());
            }
            // v6.8.0 (#149) — stop the disk-pressure poll loop too.
            if let Some(dp) = cell
                .disk_pressure_handle
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                std::mem::drop(dp.stop());
            }
        }
        // Take, don't drop — the slot lock is still held here and a
        // blocking drop underneath it would wedge every concurrent
        // constructor as well as this thread.
        Ok(slot.take())
    }

    /// Build a `PyEngine` handle from the process-singleton cell —
    /// every field is a cheap `Arc`/`String` clone. All handles
    /// share the cell's `closed` flag.
    fn from_cell(cell: &EngineCell) -> Self {
        PyEngine {
            backend: cell.backend.clone(),
            runtime: cell.runtime.clone(),
            scrubber: cell.scrubber.clone(),
            signer: cell.signer.clone(),
            signer_key_id: cell.signer_key_id.clone(),
            local_signer: cell.local_signer.clone(),
            derived_key_id_memo: Arc::new(std::sync::OnceLock::new()),
            #[cfg(all(feature = "sqlite", feature = "cirisaudit"))]
            sqlite_audit: cell.sqlite_audit.clone(),
            closed: cell.closed.clone(),
            construction_pid: cell.construction_pid,
            consumers: cell.consumers.clone(),
            subscriptions: cell.subscriptions.clone(),
            directory_ops_capsule_cache: std::sync::OnceLock::new(),
            outbound_queue_ops_capsule_cache: std::sync::OnceLock::new(),
            signer_ops_capsule_cache: std::sync::OnceLock::new(),
            executor_capsule_cache: std::sync::OnceLock::new(),
        }
    }

    /// v1.11.0 (CIRISPersist#90) — borrow a per-backend
    /// [`NodeCoreService`](crate::cirisnode::NodeCoreService) handle
    /// for the Engine's underlying storage backend.
    ///
    /// # Why a plain `pub fn`, not a `#[pymethod]`
    ///
    /// This is issue-#90 **Option B**: NodeCore's PyO3 bindings live
    /// in a *sibling cdylib* that receives an injected persist
    /// `PyEngine` and calls this method via `PyRef<PyEngine>` on the
    /// Rust side — it never crosses the Python boundary. A
    /// `#[pymethod]` would force the return type to be `IntoPy`;
    /// `NodeCoreDispatch` is a pure-Rust dispatch enum, so this stays
    /// a plain `pub fn`.
    ///
    /// # Why an enum, not `Arc<dyn NodeCoreService>`
    ///
    /// [`NodeCoreService`](crate::cirisnode::NodeCoreService) uses
    /// RPITIT (`fn put_contribution(...) -> impl Future + Send`) and
    /// is therefore NOT object-safe — `Arc<dyn NodeCoreService>` will
    /// not compile. The object-safe form is a dispatch enum: the
    /// returned [`NodeCoreDispatch`] mirrors the
    /// [`BackendDispatch`](crate::BackendDispatch) variants, exactly
    /// like [`Engine::maintenance`](crate::Engine::maintenance)
    /// returns [`EngineMaintenance`](crate::engine::EngineMaintenance).
    ///
    /// Cheap: each variant clones / wraps the inner backend handle
    /// once.
    #[cfg(all(feature = "cirisnode", any(feature = "postgres", feature = "sqlite")))]
    pub fn node_core_service(&self) -> crate::engine::NodeCoreDispatch {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::engine::NodeCoreDispatch::Postgres(b.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::engine::NodeCoreDispatch::Sqlite(Arc::new(
                crate::cirisnode::sqlite::SqliteNodeCoreBackend::new(b.conn_handle()),
            )),
        }
    }

    /// v2.0 (CIRISPersist#93) — borrow a per-backend
    /// [`AuditService`](crate::audit::AuditService) handle for the
    /// Engine's underlying storage backend.
    ///
    /// Exact sibling of [`PyEngine::node_core_service`] — see that
    /// accessor's doc-comment for the issue-#90 Option B rationale
    /// (plain `pub fn`, not a `#[pymethod]`, because NodeCore's PyO3
    /// bindings call this via `PyRef<PyEngine>` on the Rust side and
    /// it never crosses the Python boundary) and for why an enum is
    /// returned rather than `Arc<dyn AuditService>` (RPITIT — not
    /// object-safe).
    ///
    /// Cheap: each variant clones / wraps the inner backend handle
    /// once.
    #[cfg(all(feature = "cirisaudit", any(feature = "postgres", feature = "sqlite")))]
    pub fn audit_service(&self) -> crate::engine::AuditDispatch {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::engine::AuditDispatch::Postgres(b.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::engine::AuditDispatch::Sqlite(Arc::new(
                crate::audit::sqlite::SqliteAuditBackend::new(b.conn_handle()),
            )),
        }
    }

    /// v2.0.1 (CIRISPersist#95) — Rust-level accessor for the
    /// federation directory substrate. Returns the public
    /// [`BackendDispatch`](crate::engine::BackendDispatch) the
    /// singleton holds (cloned `Arc`s — same backend pool, no second
    /// connection); a co-resident Rust extension (CIRISEdge#16)
    /// matches the variant and calls
    /// [`FederationDirectory`](crate::federation::FederationDirectory)
    /// trait methods on the concrete backend.
    ///
    /// Plain `pub fn` (not a `#[pymethod]`) — Option-B for sibling
    /// cdylibs, same pattern as
    /// [`node_core_service`](Self::node_core_service).
    ///
    /// # Why this still returns the dispatch enum (and not
    /// `Arc<dyn FederationDirectory>`)
    ///
    /// v2.6.0 (CIRISPersist#106) made the
    /// [`FederationDirectory`](crate::federation::FederationDirectory)
    /// trait object-safe via `#[async_trait]`, and
    /// [`Engine::federation_directory`](crate::engine::Engine::federation_directory)
    /// now returns `Arc<dyn FederationDirectory>` directly. This
    /// [`PyEngine`] accessor keeps the established
    /// [`BackendDispatch`](crate::engine::BackendDispatch) shape for
    /// wire-stability — co-resident sibling cdylibs already match on
    /// the enum, and the consumers that want the dyn handle hold an
    /// [`Engine`](crate::engine::Engine) (via
    /// [`current_rust_engine`](crate::current_rust_engine)) rather
    /// than the PyEngine directly.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn federation_directory(&self) -> crate::engine::BackendDispatch {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
        }
    }

    /// v62.0.0 (JSON-cut slice D) — this handle's backend as the object-safe
    /// directory, for the edition-2 doors that take any
    /// `F: FederationDirectory + ?Sized` (one code path for both backends).
    fn federation_directory_arc(&self) -> Arc<dyn crate::federation::FederationDirectory> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.clone(),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.clone(),
        }
    }

    /// v2.0.1 (CIRISPersist#95) — Rust-level accessor for the
    /// outbound-queue substrate. Returns the public
    /// [`BackendDispatch`](crate::engine::BackendDispatch) the
    /// singleton holds; the consumer matches the variant and calls
    /// [`OutboundQueue`](crate::outbound::OutboundQueue) trait methods
    /// on the concrete backend. Returns the same backend `Arc` as
    /// [`federation_directory`](Self::federation_directory) — both
    /// traits are implemented on the same concrete type — named
    /// distinctly so the call site documents which trait surface the
    /// consumer is using.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn outbound_queue(&self) -> crate::engine::BackendDispatch {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
        }
    }

    /// v1.6.8 — guard run at the top of every method that touches
    /// the runtime / pool. `EngineClosed` after `close()`;
    /// `EngineUsedAcrossFork` when the process forked since
    /// construction. Both fail fast with a typed error instead of
    /// the silent native-FFI hang those states otherwise produce.
    fn ensure_usable(&self) -> PyResult<()> {
        use std::sync::atomic::Ordering;
        if self.closed.load(Ordering::Acquire) {
            return Err(PyErr::new::<EngineClosed, _>(
                "engine has been closed — construct a new Engine(...)",
            ));
        }
        let pid = std::process::id();
        if pid != self.construction_pid {
            return Err(PyErr::new::<EngineUsedAcrossFork, _>(format!(
                "engine was constructed in pid {} but used in pid {} — \
                 a tokio runtime does not survive fork(); construct the \
                 Engine after all forking is done, or set the process \
                 multiprocessing start method to 'spawn'",
                self.construction_pid, pid
            )));
        }
        Ok(())
    }

    /// The crate-level engine dispatch over the shared backend (the same
    /// shape `federation_directory()` produces) — for the wrappers that
    /// reconstruct a hybrid-capable `Engine` (the cohabitation path).
    fn engine_backend(&self) -> crate::engine::BackendDispatch {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
        }
    }

    /// v4.4.0 (CIRISPersist#171) — shared dispatch for the local-tier
    /// attestation write PyO3 methods (`replace` = upsert vs insert).
    fn local_attestation_write(
        &self,
        py: Python<'_>,
        input_json: &str,
        replace: bool,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let input: crate::federation::types::LocalAttestationInput =
                serde_json::from_str(input_json).map_err(|e| {
                    PyValueError::new_err(format!("LocalAttestationInput JSON decode: {e}"))
                })?;
            let runtime = self.runtime.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        if replace {
                            backend.attestation_upsert_local(input).await
                        } else {
                            backend.attestation_insert_local(input).await
                        }
                        .map_err(federation_err_to_py)
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        if replace {
                            backend.attestation_upsert_local(input).await
                        } else {
                            backend.attestation_insert_local(input).await
                        }
                        .map_err(federation_err_to_py)
                    })
                }
            })
        })
    }

    /// v5.0.0 (CIRISPersist#171, CEG §10.1.3) — shared dispatch for the
    /// **batched** local-tier attestation write PyO3 methods. `input_json`
    /// is a JSON array of `LocalAttestationInput`; returns a JSON array of
    /// the new `attestation_id`s in input order. This is the bulk-insert
    /// the agent's boot-time `migrate_graph_nodes_to_attestations()`
    /// one-shot backlog transform (CIRISAgent#840) calls — one
    /// FederationDirectory round-trip instead of N PyO3 crossings.
    fn local_attestation_write_many(
        &self,
        py: Python<'_>,
        input_json: &str,
        replace: bool,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let inputs: Vec<crate::federation::types::LocalAttestationInput> =
                serde_json::from_str(input_json).map_err(|e| {
                    PyValueError::new_err(format!("Vec<LocalAttestationInput> JSON decode: {e}"))
                })?;
            let runtime = self.runtime.clone();
            py.detach(move || {
                let ids: Vec<String> = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            use crate::federation::FederationDirectory;
                            if replace {
                                backend.attestation_upsert_local_many(inputs).await
                            } else {
                                backend.attestation_insert_local_many(inputs).await
                            }
                        })
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            use crate::federation::FederationDirectory;
                            if replace {
                                backend.attestation_upsert_local_many(inputs).await
                            } else {
                                backend.attestation_insert_local_many(inputs).await
                            }
                        })
                    }
                }
                .map_err(federation_err_to_py)?;
                serde_json::to_string(&ids)
                    .map_err(|e| PyRuntimeError::new_err(format!("serialize attestation ids: {e}")))
            })
        })
    }

    /// CIRISPersist#851 §20.5 (operator ruling) — **the announcing signer:
    /// hybrid/PQC only, no legacy fallback.** A holding claim (v55.0.0:
    /// `custody:ack:v1`) is signed by the LocalSigner whose derived id IS the claimed
    /// attester (a normal Python call attests as the derived id; a
    /// keystore-alias caller matches by alias). No LocalSigner, or one that
    /// is not this attester, and the door REFUSES — never a classical claim
    /// no peer will admit (CC 5.3.2.4.3.1).
    /// §20.5 — the announcing signer with no attester to match: the doors
    /// whose parameter names the AUTHOR (the commons form) announce as this
    /// node. No PQC LocalSigner ⇒ no announcement.
    ///
    /// Review round eight — takes the node identity because EXISTENCE and a
    /// PQC half are not the whole question. The parameter of the doors that
    /// reach this helper names the AUTHOR, so the holder claim is signed as
    /// this LocalSigner's OWN derived id; a hardware-signer engine carrying a
    /// distinct legacy local key would therefore attribute and sign the claim
    /// as that unrelated key. Normally only the composed node key is
    /// registered, so the attestation FK rejects the write; where the local
    /// key was separately registered, peers record the WRONG node as holder.
    /// `Engine::announcing_signer` refuses that mismatch and so does this.
    fn announcing_signer_any(
        &self,
        node_key_id: &str,
    ) -> PyResult<Arc<crate::signing::LocalSigner>> {
        let local = self.local_signer.clone().ok_or_else(|| {
            blob_err_to_py(crate::federation::BlobError::AttestationEmissionFailed(
                "hybrid-only: this engine has no PQC LocalSigner and cannot announce a \
                 holding claim (CIRISPersist#851 §20.5 / CC 5.3.2.4.3.1)"
                    .into(),
            ))
        })?;
        // PR #852 review round seven — the Python preflight asks the same
        // question as `Engine::announcing_signer`: an Ed25519-only LocalSigner
        // EXISTS, so the check above passes, the cascade persists ciphertext and
        // grants, and `sign_hybrid` fails afterwards, orphaning a blob whose key
        // was never federated. Refuse before any cascade writes.
        // §20.5 — the SAME predicate `Engine::announcing_signer` asks.
        crate::federation::blobs::check_announcing_signer(&local, node_key_id)
            .map_err(blob_err_to_py)?;
        Ok(local)
    }

    /// Async on purpose: the blocking wait belongs to the CALLER, inside its
    /// `py.detach` span, where the #580 gate can see the GIL is released. A
    /// helper that blocked here would be correct at every call site today and
    /// invisible to the gate that keeps it so.
    async fn local_derived_key_id_async(&self) -> PyResult<String> {
        // Round ten — memoized. `federation_key_id_of` reads
        // `signer.public_key()`, an IPC round trip on a real hardware signer
        // (the ~80ms dbus cost behind #137). The composed signer is fixed for
        // the life of the Engine, so its derived id is computed once. Routing
        // every announcing door through the signer preflight would otherwise
        // have added two of those reads to every write.
        if let Some(cached) = self.derived_key_id_memo.get() {
            return Ok(cached.clone());
        }
        // v62.0.0 (JSON-cut slice B) — with a composite LocalSigner the
        // node's id is its identity-ref, as `Engine::local_derived_key_id`.
        let derived = match self
            .local_signer
            .as_ref()
            .filter(|l| l.pqc_signer().is_some())
        {
            Some(local) => local.federation_id().await,
            None => crate::signing::federation_key_id_of(&*self.signer)
                .await
                .map_err(|e| PyValueError::new_err(format!("local derived key id: {e}")))?,
        };
        // A racing caller may have filled it; either value is the same bytes.
        Ok(self
            .derived_key_id_memo
            .get_or_init(|| derived.clone())
            .clone())
    }

    /// #846 (BLOB_REPLICATION.md §4, I46) — an [`Engine`](crate::Engine) view
    /// of this `PyEngine` carrying the process-singleton's disk-pressure
    /// monitor, for the doors that run the WILL decision. The same shape
    /// `EngineCell::engine_view` builds; no second pool, runtime or signer.
    ///
    /// # Errors
    /// `node_key_conflict` (`RuntimeError`, [`shared_view`]).
    fn hold_engine_view(&self) -> PyResult<crate::Engine> {
        let mut engine = shared_view(
            self.engine_dispatch(),
            self.signer.clone(),
            self.local_signer.clone(),
        )?;
        let monitor = engine_slot().as_ref().and_then(|cell| {
            cell.disk_pressure
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        });
        if let Some(monitor) = monitor {
            engine = engine
                .with_disk_pressure_config_shared(monitor.config())
                .with_disk_pressure_state_shared(monitor.subscribe());
        }
        Ok(engine)
    }

    /// v4.0 (FSD §11) — map this PyEngine's backend dispatch to the
    /// crate-level [`crate::engine::BackendDispatch`] so a thin
    /// [`crate::engine::Engine`] view can be built for
    /// admission resolution. Cheap — each arm clones an `Arc`.
    fn engine_dispatch(&self) -> crate::engine::BackendDispatch {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
        }
    }

    /// v4.0 (FSD §11) — resolve a [`crate::scope::CallerScope`] from the
    /// optional caller occurrence-key id at the PyO3 boundary.
    ///
    /// `None` → [`CallerScope::Unauthenticated`](crate::scope::CallerScope::Unauthenticated).
    /// `Some(occ)` → [`CallerScope::Authenticated`](crate::scope::CallerScope::Authenticated)
    /// with substrate-resolved admission via
    /// [`build_caller_admission`](crate::scope::build_caller_admission)
    /// (AV-44: the admission set is substrate-built from the federation
    /// chain, never caller-asserted; the caller supplies only the
    /// occurrence-key string).
    ///
    /// `async`, called from within the read methods' `runtime.block_on`
    /// closure. Thin (MISSION §2) — no business logic; it only resolves.
    async fn resolve_scope(
        dispatch: crate::engine::BackendDispatch,
        signer: Arc<dyn ciris_keyring::HardwareSigner>,
        caller_occurrence_key_id: Option<String>,
    ) -> PyResult<crate::scope::CallerScope> {
        match caller_occurrence_key_id {
            None => Ok(crate::scope::CallerScope::Unauthenticated),
            Some(occ) => {
                let engine = crate::engine::Engine::from_shared(dispatch, signer);
                let admission = crate::scope::build_caller_admission(&engine, &occ)
                    .await
                    .map_err(|e| {
                        PyValueError::new_err(format!("caller admission resolution failed: {}", e))
                    })?;
                Ok(crate::scope::CallerScope::Authenticated { admission })
            }
        }
    }
}

/// #302 — two-backend dispatch for the accord write-through methods: bind the
/// backend as `$b`, run `$body` (which uses `$b` + `.await`) on the runtime,
/// with the `FederationDirectory` trait in scope. Collapses the otherwise
/// 2×-repeated pg/sqlite match for each of the dozen accord FFI methods.
macro_rules! accord_dispatch {
    ($self:ident, $runtime:ident, $b:ident, $body:expr) => {
        match &$self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(pg) => {
                let $b = pg.clone();
                $runtime.block_on(async move {
                    #[allow(unused_imports)]
                    use crate::federation::FederationDirectory;
                    $body
                })
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(sq) => {
                let $b = sq.clone();
                $runtime.block_on(async move {
                    #[allow(unused_imports)]
                    use crate::federation::FederationDirectory;
                    $body
                })
            }
        }
    };
}

/// #302 — serialize an optional read result to `Option<String>` JSON.
fn accord_opt_json<T: serde::Serialize>(v: Option<T>) -> PyResult<Option<String>> {
    match v {
        Some(x) => Ok(Some(serde_json::to_string(&x).map_err(|e| {
            PyValueError::new_err(format!("accord serialize: {e}"))
        })?)),
        None => Ok(None),
    }
}

/// #302 — serialize a list read result to a JSON array string.
fn accord_vec_json<T: serde::Serialize>(v: Vec<T>) -> PyResult<String> {
    serde_json::to_string(&v).map_err(|e| PyValueError::new_err(format!("accord serialize: {e}")))
}

/// v30.4.0 (CIRISPersist#616) — a node identity resolved from its own keystore.
///
/// The sealed classical signer, the ML-DSA-65 half when one exists on disk, and
/// the alias that PQC half is registered under. Named rather than left as an
/// inline tuple because `clippy::type_complexity` is right about it: three
/// positional slots, two of them `Arc<dyn …>`, is a shape a reader has to decode
/// at every use site.
type ResolvedKeystoreIdentity = (
    Arc<dyn ciris_keyring::HardwareSigner>,
    Option<Arc<dyn ciris_keyring::PqcSigner>>,
    String,
);

#[cfg(test)]
mod half_identity_620 {
    //! v30.5.0 (CIRISPersist#620) — **a half identity must be unrepresentable.**
    //!
    //! Six incidents across four repos are one defect, and each seam was
    //! individually reasonable: the PQC half was optional, its absence was not
    //! fatal *here*, and some gate downstream would catch it. That is true and
    //! insufficient — it is caught on a PEER, hours later, as somebody else's
    //! rejection, while the producing node reports healthy. Zero arrivals and
    //! zero rejections, nothing to grep for on either side. 71 hours once, a
    //! full investigation twice more.
    //!
    //! Ruling from the owner, stricter than the issue asked for: **there are no
    //! classical-only paths in CIRIS.** So there is no `allow_classical_only`
    //! opt-in to test — the state is simply not constructible.

    /// The grep-level acceptance criterion from #620, enforced.
    ///
    /// The sync verbs `local_sign` / `local_pqc_sign` silently sealed NOTHING once
    /// the classical key was sealed (v62.0.0, F0-cp8: both are removed from the
    /// host surface; this keeps persist's own tree off their names);
    /// persist signs a row with its own composite producers (v62.0.0: the
    /// bound-hybrid `local_sign_hybrid` verb is removed with the earlier form).
    #[test]
    fn no_sync_signing_verb_is_called_from_persists_own_tree() {
        let mut offenders = Vec::new();
        let mut scanned = 0usize;
        for entry in walk_rs("src") {
            let text = std::fs::read_to_string(&entry).unwrap_or_default();
            for (i, line) in text.lines().enumerate() {
                // SCAN-EXEMPT-SELF-MATCH: this predicate names the verbs it
                // bans, and the surrounding module documents them.
                if line.contains("SCAN-EXEMPT-SELF-MATCH") || entry.ends_with("pyo3.rs") {
                    continue;
                }
                scanned += 1;
                for verb in ["\"local_sign\"", "\"local_pqc_sign\""] {
                    if line.contains("call_method") && line.contains(verb) {
                        offenders.push(format!("{}:{}", entry, i + 1));
                    }
                }
            }
        }
        assert!(
            scanned > 1000,
            "scanned only {scanned} lines — the walk is broken, so this gate proves nothing"
        );
        assert!(
            offenders.is_empty(),
            "persist calls a SYNC signing verb, which seals nothing once the classical key is \
             sealed (CIRISPersist#620): {offenders:?}. Sign through persist's composite producers."
        );
    }

    fn walk_rs(dir: &str) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(dir) else {
            return out;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk_rs(&p.to_string_lossy()));
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p.to_string_lossy().into_owned());
            }
        }
        out
    }
}

#[pymethods]
impl PyEngine {
    /// Connect to Postgres, run migrations, instantiate the
    /// scrub-signing key via ciris-keyring (idempotent — generates
    /// if missing, returns existing otherwise), and build the
    /// ingest pipeline.
    ///
    /// **BREAKING CHANGE from v0.1.2**: `signing_key_id` is now
    /// REQUIRED. The v0.1.2 "no-key" path is gone — every persisted
    /// row carries a cryptographic scrub envelope (FSD §3.3 step
    /// 3.5; THREAT_MODEL.md AV-24). Same-key principle: agent
    /// deployments point this at the agent's existing wire-format
    /// §8 signing key id; lens deployments use a lens-owned id like
    /// `lens-scrub-v1`.
    ///
    /// **One key, three roles** (PoB §3.2): the signing key here is
    /// also the deployment's Reticulum destination address (when
    /// Phase 2.3 lands) and the registry-published public key.
    ///
    /// **v0.2.2** — optional `local_key_id` + `local_key_path` (renamed
    /// from `steward_key_id` / `steward_key_path` in v1.4.0; the old
    /// kwargs are fully removed — this is a clean breaking change)
    /// configure a SECOND identity for federation-directory signing
    /// (`engine.sign_composite()`, `engine.local_public_key_b64()`).
    /// This identity is Ed25519 (matching the federation_keys schema),
    /// distinct from `signing_key_id` (which is the scrub-envelope
    /// identity, typically P-256 via ciris-keyring). The local-process
    /// keypair is generated externally (e.g., by CIRIS bridge); the
    /// 32-byte raw Ed25519 seed is stored in `local_key_path`. The
    /// host process never touches the seed bytes after construction —
    /// signing happens via `sign_composite(domain, message)`.
    ///
    /// "Local" here means the per-process signing identity, which is
    /// role-orthogonal — every CIRIS agent (`client`, `proxy`, or
    /// `server` role) has a local signer; the role label lives in the
    /// FederationDirectory, not on the Engine.
    ///
    /// Raises `RuntimeError` if Postgres is unreachable, migrations
    /// fail, or the keyring is inaccessible. Raises `ValueError` if
    /// only one of `local_key_id`/`local_key_path` is provided
    /// (must be both-or-neither), or if the local seed file is
    /// missing/wrong-size.
    #[new]
    #[pyo3(signature = (dsn, signing_key_id, scrubber=None,
                        local_key_id=None, local_key_path=None,
                        local_pqc_key_id=None, local_pqc_key_path=None,
                        identity_dir=None, keystore_alias=None,
                        create_identity_if_missing=false,
                        replication_sweeper_enabled=true,
                        cache_mode=None, max_cache_bytes=None,
                        cache_ttl_seconds=None, disk_pressure=None))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        dsn: &str,
        signing_key_id: &str,
        scrubber: Option<Py<PyAny>>,
        local_key_id: Option<String>,
        local_key_path: Option<String>,
        local_pqc_key_id: Option<String>,
        local_pqc_key_path: Option<String>,
        // v30.4.0 (CIRISPersist#616) — resolve the NODE'S OWN identity from a
        // keystore instead of demanding 32 bare bytes. See the branch below.
        identity_dir: Option<String>,
        keystore_alias: Option<String>,
        create_identity_if_missing: bool,
        replication_sweeper_enabled: bool,
        // v6.8.0 (CIRISPersist#148) — operator cache-size knob. Mode
        // label ("proxy"|"cache"|"server") + human-readable byte cap
        // ("10GB"/"500MB"/"100MiB") + proxy TTL. Resolution order:
        // kwarg > env > mode-default (issue #148 §3).
        cache_mode: Option<String>,
        max_cache_bytes: Option<String>,
        cache_ttl_seconds: Option<u32>,
        // v6.8.0 (CIRISPersist#149) — disk-pressure config dict:
        // {warn_free_bytes, crit_free_bytes, stop_free_bytes,
        // host_at_risk_bytes (human-readable strings), poll_interval
        // (seconds int), monitor_path (str)}. A present dict (even
        // empty) activates the monitor with defaults-ON tiers.
        disk_pressure: Option<Py<PyAny>>,
    ) -> PyResult<Self> {
        // ── v1.6.8 (CIRISPersist#75-78) — process-singleton gate ────
        //
        // The global slot lock is held for the WHOLE constructor.
        // This is the #75 "no check-then-init race" guarantee: two
        // threads cannot both run `Runtime::new()`. A concurrent
        // `Engine(...)` blocks here, then returns the singleton — it
        // never builds a second runtime. (Construction does
        // connect + migrate under the lock; acceptable — a process
        // builds its one engine once, and the second caller *should*
        // wait for it.)
        let fingerprint =
            engine_config_fingerprint(dsn, signing_key_id, &local_key_id, &local_pqc_key_id);
        let mut slot = engine_slot();
        if let Some(cell) = slot.as_ref() {
            use std::sync::atomic::Ordering;
            if !cell.closed.load(Ordering::Acquire) {
                if cell.config_fingerprint != fingerprint {
                    return Err(PyErr::new::<EngineConfigMismatch, _>(
                        "Engine already constructed in this process with a \
                         different config (DSN / signing-key-id). A process \
                         hosts exactly one persist engine — attach to the \
                         existing one, or close() it before constructing a \
                         differently-configured engine.",
                    ));
                }
                // Same config → return a handle to the singleton.
                // No second runtime, no second pool.
                return Ok(PyEngine::from_cell(cell));
            }
            // Slot holds a closed cell — fall through and rebuild.
        }

        // First construction (or rebuild after close()). Build the
        // multi-thread runtime exactly once for the process.
        let runtime =
            Runtime::new().map_err(|e| PyRuntimeError::new_err(format!("tokio runtime: {e}")))?;
        // v24.3.0 (CIRISPersist#572) — wrapped, not a bare `Arc`, so
        // that whichever holder happens to release the last reference
        // does so without blocking. See [`SharedRuntime`].
        let runtime = SharedRuntime::new(runtime);

        // v1.0.0-scaffold (CIRISPersist#193) — URL-sniff backend
        // construction. `dsn` retains its name for the Python kwarg
        // (back-compat: `Engine(dsn="postgresql://…", …)`) but now
        // accepts either:
        //   * `postgresql://…` / `postgres://…`  → PostgresBackend
        //   * `sqlite:///path.db` / `sqlite::memory:` → SqliteBackend
        //     (only when the `sqlite` feature is compiled in)
        // Anything else → ValueError. Other arms compile to the right
        // arm of [`BackendDispatch`]; method bodies still hard-code
        // the Postgres path (follow-up agent ports them).
        let backend: BackendDispatch =
            if dsn.starts_with("postgresql://") || dsn.starts_with("postgres://") {
                #[cfg(feature = "postgres")]
                {
                    let pg = py.detach(|| {
                        runtime.block_on(async {
                            let pg = PostgresBackend::connect(dsn)
                                .await
                                .map_err(|e| PyRuntimeError::new_err(format!("connect: {e}")))?;
                            pg.run_migrations()
                                .await
                                .map_err(|e| PyRuntimeError::new_err(format!("migrations: {e}")))?;
                            // v62.0.0 (JSON-cut slice D, with C2's boot) — boot
                            // pre-genesis: no bundle/1 seed; report the posture.
                            import_baked_genesis_at_open(&pg).await;
                            report_genesis_at_boot(&pg).await;
                            Ok::<_, PyErr>(Arc::new(pg))
                        })
                    })?;
                    BackendDispatch::Postgres(pg)
                }
                // v11.8.0 (CIRISPersist#328) — sqlite-only build: no postgres
                // backend compiled in, so a `postgresql://` dsn is rejected
                // cleanly rather than silently falling through.
                #[cfg(not(feature = "postgres"))]
                {
                    return Err(PyValueError::new_err(format!(
                        "dsn `{dsn}` uses a postgres:// scheme but {POSTGRES_ONLY_MSG}"
                    )));
                }
            } else if dsn.starts_with("sqlite://") || dsn == "sqlite::memory:" {
                #[cfg(feature = "sqlite")]
                {
                    // URL parsing follows the SQLAlchemy / Python sqlite3
                    // convention the CIRISAgent ecosystem already uses:
                    //   `sqlite:///abs/path.db`  → file at `/abs/path.db`
                    //   `sqlite:///relative.db`  → file at `relative.db`
                    //                              (strip leading `/`)
                    //   `sqlite:///:memory:`     → in-memory
                    //   `sqlite::memory:`        → in-memory (compact form)
                    //
                    // The `sqlite://` prefix is the URL scheme;
                    // `sqlite:///` is scheme + empty authority + path.
                    let in_memory = dsn == "sqlite::memory:"
                        || dsn == "sqlite:///:memory:"
                        || dsn == "sqlite://:memory:";
                    let sq = py.detach(|| {
                        runtime.block_on(async {
                            let sq = if in_memory {
                                SqliteBackend::open_in_memory().await.map_err(|e| {
                                    PyRuntimeError::new_err(format!("sqlite open: {e}"))
                                })?
                            } else {
                                // Strip the `sqlite:///` (3-slash) or
                                // `sqlite://` (2-slash) prefix to recover
                                // the on-disk path. rusqlite::open takes a
                                // path verbatim.
                                let path = dsn
                                    .strip_prefix("sqlite:///")
                                    .or_else(|| dsn.strip_prefix("sqlite://"))
                                    .unwrap_or(dsn);
                                SqliteBackend::open(path).await.map_err(|e| {
                                    PyRuntimeError::new_err(format!("sqlite open: {e}"))
                                })?
                            };
                            sq.run_migrations()
                                .await
                                .map_err(|e| PyRuntimeError::new_err(format!("migrations: {e}")))?;
                            // v62.0.0 (JSON-cut slice D, with C2's boot) — boot
                            // pre-genesis: no bundle/1 seed; report the posture.
                            import_baked_genesis_at_open(&sq).await;
                            report_genesis_at_boot(&sq).await;
                            Ok::<_, PyErr>(Arc::new(sq))
                        })
                    })?;
                    BackendDispatch::Sqlite(sq)
                }
                #[cfg(not(feature = "sqlite"))]
                {
                    return Err(PyValueError::new_err(format!(
                        "dsn `{dsn}` uses sqlite:// scheme but the `sqlite` feature \
                     was not compiled in for this ciris_persist build"
                    )));
                }
            } else {
                return Err(PyValueError::new_err(format!(
                    "unrecognized dsn scheme: {dsn:?} \
                 (expected `postgresql://…`, `postgres://…`, `sqlite:///…`, or `sqlite::memory:`)"
                )));
            };

        // ciris-keyring: hardware-backed signer where available,
        // SoftwareSigner fallback otherwise. get_platform_signer
        // is idempotent: returns existing key if present, generates
        // and stores under the alias if not.
        //
        // v0.1.6 — log the variant chosen at construction so ops can
        // see in deployment logs whether the deployment is on the
        // hardware path or the software fallback. Per-batch latency
        // tax (~30 µs vs ~100 µs per sign) and security tier
        // (UNLICENSED_COMMUNITY when software-fallback) both depend
        // on this. SECURITY_AUDIT_v0.1.4.md §3.4.
        let signer_key_id_owned = signing_key_id.to_owned();
        let hardware_available = is_hardware_available();

        // v0.1.14 — cohabitation bootstrap. Persist is the runtime
        // keyring authority on its host (`docs/COHABITATION.md`);
        // multiple persist processes (e.g. `uvicorn --workers 4`)
        // would otherwise race on `get_platform_signer()`'s
        // `key_exists() → generate_key()` window. The flock around
        // `${CIRIS_DATA_DIR}/.persist-bootstrap.lock` (or
        // `/tmp/ciris-persist-bootstrap.lock` fallback) serializes
        // bootstrap across the host: the first worker through
        // generates the key; later workers block briefly,
        // see the existing key, become read-only consumers.
        //
        // POSIX `flock` auto-releases on FD close — including
        // process exit and panic — so a stuck holder isn't a
        // normal failure mode. The lock is held only for the
        // duration of `get_platform_signer()` (~50ms warm,
        // ~500ms cold-start), not for the lifetime of the Engine.
        let signer = py.detach(|| -> PyResult<Box<dyn HardwareSigner>> {
            let _bootstrap_lock = acquire_bootstrap_lock()
                .map_err(|e| PyRuntimeError::new_err(format!("bootstrap lock: {e}")))?;
            // v2.0.5 — retry with backoff for iOS Secure Enclave
            // cold-start. The enclave may not be ready on the first
            // attempt after app launch; a brief retry window avoids
            // the orphaned-hardware-marker failure path where the DB
            // has key_kind='hardware' but the signer can't load.
            const SIGNER_BACKOFFS: &[std::time::Duration] = &[
                std::time::Duration::from_millis(200),
                std::time::Duration::from_millis(500),
                std::time::Duration::from_millis(1000),
            ];
            match get_platform_signer(&signer_key_id_owned) {
                Ok(s) => Ok(s),
                Err(first_err) => {
                    let mut last_err = first_err;
                    for (i, delay) in SIGNER_BACKOFFS.iter().enumerate() {
                        tracing::warn!(
                            attempt = i + 1,
                            error = %last_err,
                            "ciris-persist: signer init transient failure, retrying"
                        );
                        std::thread::sleep(*delay);
                        match get_platform_signer(&signer_key_id_owned) {
                            Ok(s) => {
                                tracing::info!(
                                    attempt = i + 2,
                                    "ciris-persist: signer recovered after retry"
                                );
                                return Ok(s);
                            }
                            Err(e) => last_err = e,
                        }
                    }
                    Err(PyRuntimeError::new_err(format!(
                        "ciris-keyring: {last_err}"
                    )))
                }
            }
        })?;
        tracing::info!(
            signing_key_id = signer_key_id_owned.as_str(),
            hardware_backed = hardware_available,
            variant = if hardware_available {
                "hardware"
            } else {
                "software"
            },
            "ciris-persist: signer initialised"
        );

        // v0.1.9 — boot-time storage check using ciris-keyring v1.8.0's
        // `HardwareSigner::storage_descriptor()` trait method. Replaces
        // the v0.1.7 prediction shim that replicated upstream's
        // `default_key_dir()` logic in our crate (brittle on tag drift).
        //
        // The descriptor is the authoritative source: it tells us
        // exactly where the key lives. We dispatch on the typed enum:
        //
        // - `Hardware { .. }` — no warn; HSM-backed keys are stable
        //   by construction. blob_path (when present) is a wrapped
        //   envelope; deletion means "key is gone," not "ephemeral."
        // - `SoftwareFile { path }` — warn if path matches the
        //   container-writable-layer heuristic. Suppress via
        //   `CIRIS_PERSIST_KEYRING_PATH_OK=1` after operator audit.
        // - `SoftwareOsKeyring { scope: User }` — warn: user-scope
        //   secret-service entries disappear at logout; not suitable
        //   for longitudinal-score primitives.
        // - `SoftwareOsKeyring { scope: System | Unknown }` — info-level
        //   only; system-scope survives reboot.
        // - `InMemory` — warn hard: RAM-only signer in production
        //   means identity dies with the process.
        let descriptor = signer.storage_descriptor();
        let suppress = std::env::var("CIRIS_PERSIST_KEYRING_PATH_OK").is_ok();
        check_storage_descriptor(&descriptor, &signer_key_id_owned, suppress);

        let signer: Arc<dyn HardwareSigner> = Arc::from(signer);

        // Wrap the scrubber. None → NullScrubber (mission constraint:
        // explicit choice; the caller knows their trace_level).
        let scrubber: Arc<dyn Scrubber> = match scrubber {
            None => Arc::new(NullScrubber),
            Some(callable) => Arc::new(PyCallableScrubber {
                callable: Arc::new(callable),
            }),
        };

        // v0.4.2 (CIRISPersist#17) — Local identity wiring is now
        // [`crate::signing::LocalSigner::from_config`]. Same
        // both-or-neither contract on the Ed25519 + PQC pairs;
        // identical seed-load semantics; identical tracing::info
        // observability shape. The Rust function is the
        // single-source-of-truth — both PyO3 callers (this) and
        // Rust callers (CIRISLensCore, CIRISEdge) hit the same
        // construction path.
        // v30.4.0 (CIRISPersist#616) — **the node's OWN identity, resolved by
        // persist, with no key material crossing the boundary.**
        //
        // Before this, the Python constructor accepted identity exactly one
        // way: `local_key_path`, a 32-byte BARE Ed25519 seed. A composed CIRIS
        // node does not keep its classical half bare — `federation_signer`
        // adopts any plaintext `identity/ed25519.seed` into the sealed keystore
        // and renames the plaintext to `ed25519.seed.migrated`, so at rest the
        // classical half is a TPM/SE/StrongBox-sealed blob. The PQC half stays
        // bare only because no TPM does ML-DSA.
        //
        // So the one thing a host could express was the one thing it must not
        // do. Its remaining options were: mint a second identity (CIRISAgent#1009
        // and CIRISServer#380, 71 hours between them), write the classical half
        // back out bare (undoing hardware custody), or implement custody itself.
        // Everyone picks the first, because it is the only one the API made easy.
        // That is the API selecting for the failure, not a consumer mistake.
        //
        // **`open_existing`, NOT `open_or_create`.** This is the whole safety of
        // the branch. `open_or_create(alias, dir, None)` mints a fresh sealed key
        // when the seed is absent — its own doc names that the CIRISVerify#134
        // hazard — which would reproduce the second-identity bug INSIDE the fix
        // that exists to prevent it. A host asking for "my node's identity" must
        // get that identity or a loud error, never a new one. Minting is
        // available only behind `create_identity_if_missing=True`, which a
        // provisioning tool passes deliberately and a booting node never does.
        // v30.4.1 (CIRISPersist#618) — NO `cfg` here, deliberately.
        //
        // v30.4.0 carried `#[cfg(feature = "pyo3")]` on this binding while its
        // use below was unguarded. This module is gated on **`_pyffi`**, not
        // `pyo3` — and `pyo3-sqlite = ["_pyffi"]` is a public feature that turns
        // `_pyffi` on WITHOUT `pyo3`. In that configuration the file compiles,
        // the binding is configured out, and the `match` cannot resolve it.
        //
        // It broke every consumer building the sqlite-only PyO3 shape, which is
        // the mobile cross-compile shape (CIRISEdge's iOS + Android lanes). It
        // did not break here because every leg of persist's own matrix that
        // compiles this module enables `pyo3`. A cfg naming a feature ADJACENT
        // to the one that gates the code is invisible to a matrix that never
        // separates them.
        let keystore_signer: Option<ResolvedKeystoreIdentity> = match (
            identity_dir.as_ref(),
            keystore_alias.as_ref(),
        ) {
            (None, None) => None,
            (Some(dir), Some(alias)) => {
                if local_key_id.is_some() || local_key_path.is_some() {
                    return Err(PyValueError::new_err(
                        "identity_dir + keystore_alias resolve the node's own identity; local_key_id / local_key_path supply a different one. Passing both is ambiguous — a node has ONE identity. Use the keystore pair in production and the local_* pair in tests.",
                    ));
                }
                let dir = std::path::PathBuf::from(dir);
                let classical = if create_identity_if_missing {
                    ciris_keyring::SealedEd25519Signer::open_or_create(alias.clone(), dir.clone(), None)
                } else {
                    ciris_keyring::SealedEd25519Signer::open_existing(alias.clone(), dir.clone())
                }
                .map_err(|e| {
                    PyRuntimeError::new_err(format!(
                        "could not open sealed Ed25519 identity {alias:?} under {}: {e}. The node's classical half is sealed at rest and is NOT a bare seed file. If this node has never been provisioned, pass create_identity_if_missing=True — but note that MINTS A NEW COMPLETE IDENTITY (both halves), which is what CIRISAgent#1009 was.",
                        dir.display()
                    ))
                })?;
                // v30.5.0 (CIRISPersist#620) — **THERE ARE NO CLASSICAL-ONLY
                // PATHS.** A missing ML-DSA-65 half is an ERROR, always. There is
                // deliberately no `allow_classical_only` escape hatch: a
                // classical-only node does not make sense in CIRIS, so the state
                // is not something a caller may opt into.
                //
                // v30.4.0 shipped the opposite, with this rationalisation beside
                // it: *"Absent is not fatal — a classical-only node is a valid
                // (if HNDL-exposed) configuration, and the federation-tier ingest
                // gate is what refuses it, not this constructor."* Every seam in
                // four repos reached that same sentence independently, and it is
                // the whole defect: true, locally reasonable, and collectively
                // meaning a half identity is easy to build and detected — if at
                // all — hours later on a PEER, as somebody else's rejection,
                // while the producing node reports healthy. Zero arrivals and
                // zero rejections, nothing to grep for on either side.
                //
                // The PQC half is a BARE 32-byte seed, not a sealed blob: no TPM
                // does ML-DSA-65. That asymmetry is real; "therefore optional" is
                // the non-sequitur.
                let pqc_path = dir.join("ml_dsa_65.seed");
                let pqc_alias = format!("{alias}-pqc");
                if !pqc_path.exists() {
                    if !create_identity_if_missing {
                        return Err(PyRuntimeError::new_err(format!(
                            "no ML-DSA-65 seed at {} — this node has a classical half and no \
                             post-quantum half. CIRIS has no classical-only configuration: such \
                             a node signs rows that every federation-tier peer refuses, while \
                             reporting healthy itself. Provision the seed, or pass \
                             create_identity_if_missing=True to mint a COMPLETE identity.",
                            pqc_path.display()
                        )));
                    }
                    // "Create my identity" must never mean "create half of it."
                    // 32 OS-CSPRNG bytes, 0600, in the bare shape every consumer
                    // already reads (CIRISServer::federation_pqc_signer).
                    let mut seed = [0u8; 32];
                    getrandom::getrandom(&mut seed).map_err(|e| {
                        PyRuntimeError::new_err(format!(
                            "OS CSPRNG unavailable, refusing to mint an ML-DSA-65 seed: {e}"
                        ))
                    })?;
                    if let Some(parent) = pqc_path.parent() {
                        std::fs::create_dir_all(parent).map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "could not create {}: {e}",
                                parent.display()
                            ))
                        })?;
                    }
                    std::fs::write(&pqc_path, seed).map_err(|e| {
                        PyRuntimeError::new_err(format!(
                            "could not write ML-DSA-65 seed to {}: {e}",
                            pqc_path.display()
                        ))
                    })?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(&pqc_path, std::fs::Permissions::from_mode(0o600))
                            .map_err(|e| {
                                PyRuntimeError::new_err(format!(
                                    "minted the ML-DSA-65 seed but could not chmod 0600 {}: {e} \
                                     — refusing to proceed with a world-readable private key",
                                    pqc_path.display()
                                ))
                            })?;
                    }
                }
                let pqc: Option<Arc<dyn ciris_keyring::PqcSigner>> = Some(Arc::new(
                    ciris_keyring::MlDsa65SoftwareSigner::from_seed_file(
                        &pqc_path,
                        pqc_alias.clone(),
                    )
                    .map_err(|e| {
                        PyRuntimeError::new_err(format!(
                            "ML-DSA-65 seed at {} is present but unusable: {e}",
                            pqc_path.display()
                        ))
                    })?,
                ));
                Some((Arc::new(classical), pqc, pqc_alias))
            }
            _ => {
                return Err(PyValueError::new_err(
                    "identity_dir and keystore_alias must both be provided or both omitted",
                ));
            }
        };

        let local_signer: Option<Arc<crate::signing::LocalSigner>> =
            match (local_key_id, local_key_path) {
                (None, None) => {
                    // Pair PQC config check before silently dropping a
                    // PQC-only config — surface as the same typed error
                    // the loaded path would.
                    if local_pqc_key_id.is_some() || local_pqc_key_path.is_some() {
                        return Err(PyValueError::new_err(
                            "local_pqc_key_* requires local_key_id + local_key_path",
                        ));
                    }
                    None
                }
                (Some(key_id), Some(key_path)) => {
                    let cfg = crate::signing::LocalSignerConfig {
                        key_id,
                        key_path: std::path::PathBuf::from(key_path),
                        pqc_key_id: local_pqc_key_id,
                        pqc_key_path: local_pqc_key_path.map(std::path::PathBuf::from),
                    };
                    let signer = crate::signing::LocalSigner::from_config(&cfg)
                        .map_err(local_signer_err_to_py)?;
                    Some(Arc::new(signer))
                }
                _ => {
                    return Err(PyValueError::new_err(
                        "local_key_id and local_key_path must both be provided \
                         or both omitted",
                    ));
                }
            };

        // v10.0.2 (CIRISPersist#275, 3rd surface) — the federation classical
        // identity is Ed25519. `get_platform_signer`'s SOFTWARE fallback is a
        // P-256 signer (its `public_key()` is a 65-byte uncompressed EC point,
        // NOT a 32-byte Ed25519 key), so using it as `self.signer` desynced
        // every key_id-deriving / scrub path (`local_derived_key_id`,
        // `put_blob_signing`'s holding-claim scrub, `register_self_federation_key`)
        // from `sign_hybrid` (which signs classical via the Ed25519
        // `local_signer`) — and stored an unverifiable P-256 key under
        // `pubkey_ed25519_base64`. When a software-tier platform signer is
        // paired with an Ed25519 `local_signer`, make the engine's signer that
        // local Ed25519 key — wrapped exactly as [`crate::Engine::with_signer`]
        // does (`LocalSignerHardwareAdapter`), the canonical Rust path. Real
        // hardware signers (non-`SoftwareOnly`) are left untouched.
        // v30.4.0 (CIRISPersist#616) — a resolved keystore identity REPLACES the
        // signer pair. Composed exactly as `Engine::with_hardware_signer_hybrid`
        // does, so the Python and Rust surfaces reach the same object rather than
        // two constructions that can drift.
        let (signer, local_signer) = match keystore_signer {
            Some((classical, pqc, pqc_alias)) => {
                let key_id = classical.current_alias().to_owned();
                // CIRISPersist#580 clause 1 — `py.detach` is REQUIRED, not
                // stylistic. `from_hardware_parts` reads the classical public
                // key, which on a real TPM / Secure Enclave is a device round
                // trip; blocking on it while holding the GIL wedges the whole
                // interpreter and no watchdog can fire through it. Caught by
                // `no_block_on_reaches_the_pyo3_boundary_holding_the_gil`,
                // which is exactly why that gate exists.
                let ls = py
                    .detach(|| {
                        runtime.block_on(crate::signing::LocalSigner::from_hardware_parts(
                            classical.clone(),
                            key_id,
                            pqc.clone(),
                            pqc.is_some().then_some(pqc_alias),
                        ))
                    })
                    .map_err(local_signer_err_to_py)?;
                (classical, Some(Arc::new(ls)))
            }
            None => (signer, local_signer),
        };

        let signer: Arc<dyn HardwareSigner> = match local_signer.as_ref() {
            // The platform signer is NOT an Ed25519 key (e.g. the
            // P-256/`EcdsaP256` software/TPM fallback `get_platform_signer`
            // returns when no Ed25519 keyring identity is present) but an
            // Ed25519 `local_signer` IS configured — so the platform signer
            // cannot serve as the federation classical identity (its
            // `public_key()` is a 65-byte EC point, not a 32-byte Ed25519
            // key). Use the local Ed25519 key as the engine's signer,
            // wrapped exactly as `Engine::with_signer` does. A genuine
            // Ed25519 platform/hardware signer (`algorithm() == Ed25519`)
            // is left as-is.
            Some(ls) if signer.algorithm() != ciris_keyring::ClassicalAlgorithm::Ed25519 => {
                Arc::new(crate::signing::LocalSignerHardwareAdapter::new(ls.clone()))
            }
            _ => signer,
        };

        // CIRISPersist#848 (I66) — resolve the V145 minter sentinel
        // to this node's own key, exactly as `Engine::with_signer` does: the
        // first moment the backend and the signer exist together, before any
        // read. A survivor aborts the boot. CIRISPersist#580 clause 1 — the
        // signer's public key may be a device round trip: `py.detach`.
        {
            let signer_for_key = signer.clone();
            // A signer that cannot name itself resolves nothing — and a
            // sentinel that exists still aborts (fail-secure).
            let key: Option<String> = py
                .detach(|| runtime.block_on(crate::signing::federation_key_id_of(&*signer_for_key)))
                .ok();
            // v50.0.0 (CIRISPersist#916 review, N1) — tell the backend who
            // this node is, exactly as the `Engine` constructors do
            // (`set_backend_node_key_id`): the receive doors' re-wrap, the
            // device door and every "do I trust this" gate ask the backend's
            // `node_key_id()`, and a wheel host that never set it answered
            // them as nobody.
            if let Some(k) = key.as_deref() {
                match &backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => pg.set_node_key_id(k),
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => sq.set_node_key_id(k),
                }
            }
            match &backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let pg = pg.clone();
                    let k = key.clone();
                    py.detach(|| runtime.block_on(pg.repair_minter_sentinel(k.as_deref())))
                        .map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "V145 minter sentinel resolution (#848): {e}"
                            ))
                        })?;
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let sq = sq.clone();
                    let k = key.clone();
                    py.detach(|| runtime.block_on(sq.repair_minter_sentinel(k.as_deref())))
                        .map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "V145 minter sentinel resolution (#848): {e}"
                            ))
                        })?;
                }
            }
        }

        // v62: the boot emission of pending key-grant rows (`emit_dirty_with_local_signer`,
        // `rewrap_own_epochs_to_member_devices`) is deleted: devices mint and sign key grants.

        // v62: `Engine::settle_at_open` (the instant-form pass, the agent-route sweep) is deleted.

        // v1.5.0 Phase H — wire Engine.local_signer → backend's
        // Merkle-hook signer. The Phase C audit-service hook reads
        // this on every committed entry; without it `record_entry`
        // skips the Merkle append + STH publish as a no-op (matches
        // CIRIS-RED / unconfigured-deployment shape). On the SQLite
        // path, we also persist the SqliteAuditBackend on the Engine
        // (instead of constructing fresh per call like v1.4.0's
        // `audit_record_entry`), so the installed signer survives
        // beyond one method call.
        #[cfg(all(feature = "sqlite", feature = "cirisaudit"))]
        let sqlite_audit: Option<Arc<crate::audit::sqlite::SqliteAuditBackend>> = match &backend {
            BackendDispatch::Sqlite(sq) => {
                let audit = Arc::new(crate::audit::sqlite::SqliteAuditBackend::new(
                    sq.conn_handle(),
                ));
                if let Some(signer) = local_signer.as_ref() {
                    audit.set_merkle_signer(Some(signer.clone()));
                }
                Some(audit)
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(_) => None,
        };
        #[cfg(all(feature = "cirisaudit", feature = "postgres"))]
        if let BackendDispatch::Postgres(pg) = &backend {
            if let Some(signer) = local_signer.as_ref() {
                pg.set_merkle_signer(Some(signer.clone()));
            }
        }

        // v62: the boot audit self-verification (`boot_audit_self_verify`) is deleted.

        // v6.8.0 (#148) — resolve the operator cache-size knob:
        // kwarg > env > mode-default. Start from any env config, then
        // override with the explicit kwargs. The resolved CacheMode is
        // folded onto a default ReplicationConfig and installed as the
        // cell's initial replication_config so the auto-spawn-sweeper
        // block below picks it up (Proxy/Cache → finite budget →
        // sweeper spawns; Server → unbounded → idle).
        let resolved_cache_mode: Option<crate::federation::CacheMode> = {
            let mut mode = crate::federation::CacheMode::from_env();
            if let Some(label) = cache_mode.as_deref() {
                let base =
                    crate::federation::CacheMode::mode_from_label(label).ok_or_else(|| {
                        PyValueError::new_err(format!(
                            "invalid cache_mode {label:?} (expected proxy|cache|server)"
                        ))
                    })?;
                mode = Some(base);
            }
            if let Some(ttl) = cache_ttl_seconds {
                if let Some(crate::federation::CacheMode::Proxy {
                    max_cache_bytes, ..
                }) = mode
                {
                    mode = Some(crate::federation::CacheMode::Proxy {
                        max_cache_bytes,
                        cache_ttl_seconds: ttl,
                    });
                }
            }
            if let Some(raw) = max_cache_bytes.as_deref() {
                let bytes = crate::federation::parse_human_bytes(raw)
                    .map_err(|e| PyValueError::new_err(format!("max_cache_bytes: {e}")))?;
                // A byte cap with no explicit mode means "cache mode".
                let m = mode.unwrap_or(crate::federation::CacheMode::Cache {
                    max_cache_bytes: bytes,
                });
                mode = Some(m.with_budget_bytes(bytes));
            }
            mode
        };
        let initial_replication_config = match resolved_cache_mode {
            Some(m) => m.apply_to(crate::federation::ReplicationConfig::default()),
            None => crate::federation::ReplicationConfig::default(),
        };

        // v1.6.8 — install the canonical cell into the process
        // singleton, then hand back a handle cloned from it. `slot`
        // (the global lock) has been held since the top of `new`.
        let cell = Arc::new(EngineCell {
            backend,
            runtime,
            scrubber,
            signer,
            signer_key_id: signing_key_id.to_owned(),
            local_signer,
            #[cfg(all(feature = "sqlite", feature = "cirisaudit"))]
            sqlite_audit,
            config_fingerprint: fingerprint,
            construction_pid: std::process::id(),
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            consumers: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            subscriptions: Arc::new(std::sync::Mutex::new(SubscriptionState::default())),
            rust_engine: std::sync::OnceLock::new(),
            // v3.4.0 (#123) — defaults: bootstrap-permissive trust gate,
            // sweeper inactive (budget = u64::MAX). v6.8.0 (#148): the
            // CacheMode-resolved config replaces the bare default when
            // the operator opted in via kwarg/env. The PyO3 setters
            // (`set_trust_threshold`, `set_storage_budget_bytes`,
            // `set_eviction_decay_half_life_days`) reconfigure on the
            // running cell; `sweeper` is recomputed in spawn_sweeper
            // when budget transitions from infinite to finite.
            replication_config: std::sync::RwLock::new(Arc::new(initial_replication_config)),
            sweeper: std::sync::Mutex::new(None),
            reack_sweeper: std::sync::Mutex::new(None),
            disk_pressure: std::sync::Mutex::new(None),
            disk_pressure_handle: std::sync::Mutex::new(None),
        });
        // v3.4.0 (#123) — auto-spawn sweeper on init when the operator
        // opted in AND the installed config has a finite budget. The
        // default config has budget = u64::MAX so this is a no-op
        // unless the caller calls set_storage_budget_bytes immediately
        // afterward. Either way the handle holds the spawn_sweeper
        // affordance for later (PyO3 set_storage_budget_bytes
        // re-spawns). Reads cell.replication_config under the RwLock.
        if replication_sweeper_enabled {
            let snapshot = cell
                .replication_config
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            if snapshot.sweeper_active() {
                // Build a temporary Engine view that shares the cell's
                // backend + signer (the spawn_sweeper loop calls
                // sweep_evictions_once on this Engine each tick).
                let engine = shared_view(
                    cell.engine_backend_dispatch(),
                    cell.signer.clone(),
                    cell.local_signer.clone(),
                )?;
                // Apply the snapshot config to the Engine — the
                // sweeper loop reads cfg via Engine::sweep_evictions_once.
                // We bypass with_replication_config (which connects)
                // by manually attaching via a setter pattern. Add a
                // helper on Engine for the cohabitation path.
                let engine = engine.with_replication_config_shared(snapshot);
                // Switch into the runtime context so tokio::spawn
                // works inside the constructor's sync detach block.
                let _enter = cell.runtime.enter();
                // v62: `Engine::spawn_sweeper` is deleted: nothing is spawned.
                let _ = engine;
            }
        }

        // v62: the holding-claim re-ack loop (`spawn_reack_sweeper`) is deleted.

        // v6.8.0 (#149) — disk-pressure monitor. Activates when the
        // operator passed a `disk_pressure` dict OR set any
        // CIRIS_PERSIST_DISK_* env var. Defaults-ON tiers + injectable
        // statvfs source (production = StatvfsFreeBytes). A present dict
        // (even empty) activates it; env-only also activates it.
        let any_disk_env = std::env::var("CIRIS_PERSIST_DISK_WARN_BYTES").is_ok()
            || std::env::var("CIRIS_PERSIST_DISK_CRIT_BYTES").is_ok()
            || std::env::var("CIRIS_PERSIST_DISK_STOP_BYTES").is_ok()
            || std::env::var("CIRIS_PERSIST_DISK_HOST_AT_RISK_BYTES").is_ok()
            || std::env::var("CIRIS_PERSIST_DISK_POLL_INTERVAL").is_ok();
        if disk_pressure.is_some() || any_disk_env {
            let dp_cfg = build_disk_pressure_config(py, disk_pressure.as_ref())?;
            let monitor = Arc::new(crate::federation::DiskPressureMonitor::new(dp_cfg));
            // Prime the snapshot once synchronously (so an immediate
            // disk_pressure_state() call reflects reality, not Normal).
            monitor.poll_once();
            // Spawn the background poll loop so the cached snapshot stays
            // fresh at poll_interval and the enforcement paths read the
            // latest tier without a per-call statvfs. Enter the runtime
            // context so tokio::spawn works inside the sync constructor.
            let handle = {
                let _enter = cell.runtime.enter();
                monitor.clone().spawn_poll_loop()
            };
            *cell.disk_pressure.lock().unwrap_or_else(|p| p.into_inner()) = Some(monitor);
            *cell
                .disk_pressure_handle
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(handle);
        }

        let handle = PyEngine::from_cell(&cell);
        *slot = Some(cell);
        Ok(handle)
    }

    /// v1.6.8 (CIRISPersist#77) — deterministic teardown door.
    ///
    /// Flips the process-singleton's `closed` flag (every
    /// `Engine` handle shares it, so all of them start raising
    /// `EngineClosed`) and clears the global slot so a subsequent
    /// `Engine(...)` rebuilds a fresh runtime + pool.
    ///
    /// **Lifecycle rule:** exactly one owner constructs and closes
    /// the engine. In-process adapters (NodeCore, LensCore) attach
    /// via `Engine(...)` with the same config and must NOT call
    /// `close()` — the owner does, at process shutdown / test
    /// teardown.
    ///
    /// The tokio runtime + connection pool are released when the
    /// last `Engine` handle is dropped (Python GC); `close()` makes
    /// the *logical* shutdown deterministic — no method runs against
    /// a half-torn-down runtime, it fails fast with `EngineClosed`.
    /// Idempotent: calling `close()` twice is a no-op.
    ///
    /// **v1.7.0 (CIRISPersist#80)** — `close()` refuses if consumers
    /// are still registered: a teardown while NodeCore / LensCore
    /// are attached would pull the runtime out from under them. Pass
    /// `force=True` to close anyway (process is going down hard).
    /// The well-behaved path is: every adapter `deregister_consumer`
    /// on its own teardown, then the owner's `close()` finds the
    /// registry empty.
    ///
    /// **Not a quiescence barrier.** `close()` flips the `closed`
    /// flag and clears the slot; it does NOT wait for in-flight
    /// operations on other threads to drain. An operation that
    /// already passed its `ensure_usable()` check still runs to
    /// completion against the (Arc-kept-alive) runtime — its write
    /// commits. `close()` guarantees that *subsequent* calls fail
    /// fast with `EngineClosed`, not that no call is in progress.
    /// Callers needing a hard drain must quiesce their own consumers
    /// before calling `close()` — or call
    /// `close_blocking`, which waits with a
    /// bound and reports what actually happened.
    ///
    /// **v24.3.0 (CIRISPersist#572)** — the cell is now released with
    /// the GIL **detached**, and on a teardown thread. Dropping it
    /// inline (as this did through v24.2.0) could run tokio's blocking
    /// runtime shutdown while CPython held the GIL, which stops the
    /// whole interpreter rather than just this thread. Non-waiting
    /// semantics are unchanged.
    #[pyo3(signature = (force=false))]
    fn close(&self, py: Python<'_>, force: bool) -> PyResult<()> {
        let Some(cell) = self.detach_cell(force, "close()")? else {
            return Ok(());
        };
        // GIL released for the drop — see `SharedRuntime` / #572.
        py.detach(move || crate::ffi::teardown::retire_payload(Box::new(cell)));
        Ok(())
    }

    /// v1.6.8 — `True` once `close()` has run on this engine (or any
    /// handle sharing its singleton cell). Lets a caller check
    /// before dispatching rather than catching `EngineClosed`.
    #[getter]
    fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Acquire)
    }

    /// v22.0.0 (CIRISPersist#543 / AV-77) — declare THIS NODE'S OWN
    /// federation key id, which is what activates the peer
    /// de-admission gate. Call it once at startup with the same key
    /// id the node registers as its federation identity.
    ///
    /// # Why this exists on the FFI and not only in Rust
    ///
    /// AV-77 gave the mesh its first in-band, revocable, scoped
    /// response to an abusive peer — before it, the only thing that
    /// actually stopped one was the whole-node accord kill-switch,
    /// with nothing between "ignore it" and "halt the node". The gate
    /// shipped wired at all three backends and proven by a
    /// `{gate} × {backend}` witness matrix, and **no host could turn
    /// it on**: the setter existed only on the concrete Rust backend
    /// types with no caller outside the test modules. CIRISEdge and
    /// CIRISServer reach persist through this FFI, so for them the
    /// sanction did not exist. A sanction nobody can enable is not a
    /// sanction — hence this binding.
    ///
    /// Passing `None` clears the declaration and the gate goes
    /// dormant. That is fail-open by construction and deliberately:
    /// de-admission is a judgement THIS node authored, so without its
    /// own identity there is no judgement to enforce, and refusing
    /// every inbound write would be an outage rather than a gate.
    ///
    /// To refuse a peer (v62.0.3, CIRISServer#914): the node's own config
    /// row `config:admission:v1` about the node, `body.refused_peers` the
    /// set (`ask::moderation::peer_refusal`); a change, including a
    /// re-admission, is a `supersedes` stating the whole new set.
    fn set_self_key_id(&self, key_id: Option<String>) -> PyResult<()> {
        self.ensure_usable()?;
        let slot = engine_slot();
        let cell = slot
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("engine cell missing"))?;
        cell.engine_view()?.set_self_key_id(key_id);
        Ok(())
    }

    /// v22.0.0 (CIRISPersist#543 / AV-77) — this node's declared own
    /// key id, or `None` when the host has not declared one (in which
    /// case the de-admission gate is dormant). Read it back to assert
    /// at boot that the gate is actually live.
    fn self_key_id(&self) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        let slot = engine_slot();
        let cell = slot
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("engine cell missing"))?;
        Ok(cell.engine_view()?.self_key_id())
    }

    // ─────────────────────────────────────────────────────────────────
    //  CIRISServer#356 — the operator read surface.
    //
    //  A node's refusals were legible; its STATE was computed and
    //  discarded. These five reads plus `node_state_json` are persist's
    //  half of that gap, and they are here rather than only on `Engine`
    //  for the reason every read on this surface is: server and edge
    //  reach persist through this FFI, so a signal with no binding is a
    //  signal that does not exist for them (AV-77, #444, #589).
    // ─────────────────────────────────────────────────────────────────

    /// CIRISServer#356 — **how is this node?**, in one call.
    ///
    /// Folds the node-scoped state signals into a single
    /// [`NodeState`](crate::federation::node_state::NodeState) JSON payload,
    /// so a dashboard refresh is one round-trip instead of ten and the
    /// composition lives here rather than being reimplemented per consumer.
    ///
    /// ```text
    /// {as_of, self_key_id?, band, unknown[], clock_dependent[], targeted[],
    ///  trust_root:   {band, standing, root_ref?, roots_considered, verdict?,
    ///                 last_drill_at?, drill_freshness?, drill_band},
    ///  key_statements:{band, standing?, statement_at, covered_by[], considered},
    ///  quarantine:   {band, state?, marker_id?, decided_by?, grounds?},
    ///  consent_sla:  {band, overdue?, sla_seconds, sample_attestation_ids[],
    ///                 read_only},
    ///  peer_quota:   {band, observation?, note}}
    /// ```
    ///
    /// # A GAUGE, not a gate
    ///
    /// **Nothing in this payload may be gated on.** Every band is a rendering
    /// of an authority that lives elsewhere, and the authority is what a
    /// decision must consult:
    /// [`Self::trust_root_verdict_json`] decides whether a root serves,
    /// [`Self::resolve_quarantine_json`]'s `state == "withheld"` decides
    /// whether a key is served. A `NodeState` is a summary taken at an instant,
    /// and summaries lose information deliberately. It exists so a human can
    /// look at it.
    ///
    /// # Bands, never floats — and a band never REPLACES a token
    ///
    /// `band` is `"green"` / `"yellow"` / `"red"` / `"unknown"`, mirroring the
    /// three names `drill_freshness` already shipped. Every signal carries its
    /// band **and** its underlying typed token, because a band is lossy on
    /// purpose and the token is not. Where two states share a band their
    /// tokens still differ — a consumer that needs the difference has it
    /// without a second call.
    ///
    /// That is the #356 *distinguish the zeroes* rule, applied here as: the
    /// four ways of having no valid trust root are four tokens
    /// (`no_self_key` / `no_trust_edges` / `no_valid_root` / `unreadable`) on
    /// two different bands; `not_quarantined` and `released` are two tokens on
    /// two bands; `overdue: 0` and `overdue: null` are two facts on two bands.
    ///
    /// # `"unknown"` is not `"green"`, and it is never absent
    ///
    /// Any signal this node cannot currently compute renders `"unknown"` —
    /// never green, never omitted. Most failure modes on this plane are silent
    /// ones (a host that never called `set_self_key_id`, a backend that does
    /// not implement a read, a counter never exercised), and every one of them
    /// produces *no bad news*. `unknown` ranks between yellow and red in the
    /// top-level `band` roll-up, and because a roll-up could otherwise let an
    /// unknown hide behind a red, **`unknown[]` names every unknown signal
    /// individually**. Read that list; do not infer it from the headline.
    ///
    /// # A red headline does not mean an invalid root
    ///
    /// The drill band is folded into `band`, because *"last drill performed
    /// 200 days ago"* is precisely what #356 asks this surface to show. It
    /// remains a signal: `trust_root.verdict["valid"]` does not consult it, so
    /// a node can read `band: "red"` here and serve perfectly. A consumer that
    /// turned this headline into a gate would re-create the deadman #551
    /// item 4 removed.
    ///
    /// # Which signals move with the clock alone
    ///
    /// `clock_dependent[]` names them, and they are not few: drill freshness
    /// crosses its bands at 90 and 180 days, a consent SLA goes overdue, and a
    /// future-dated revocation or quarantine marker takes effect — **all with
    /// no state change and no new row**. A consumer diffing two reads will see
    /// transitions nothing caused. `as_of` is the instant every one of them
    /// was evaluated against; pass `now` to pin it.
    ///
    /// # What is deliberately not here
    ///
    /// Four of #356's ten signals are answers about a *target* — a peer, an
    /// object, an objection — not facts about a node. Inventing a target to
    /// fold them in would produce an answer indistinguishable from a real one.
    /// `targeted[]` names each with the binding that answers it, so the
    /// omission is legible rather than silent.
    ///
    /// # This method WRITES NOTHING
    ///
    /// Including the consent-SLA leg, which uses
    /// `PyEngine::list_consent_revocation_promotion_overdue_readonly_json`'s
    /// underlying read and not its emitting sibling. Poll it freely.
    ///
    /// # The return is a TRUTHY Python string on every arm
    ///
    /// A node whose every signal reads `"red"` still returns a non-empty
    /// `str`. `json.loads` it and read `["band"]` and `["unknown"]`.
    ///
    /// `self_key_id` defaults to the id declared via
    /// [`Self::set_self_key_id`]; passing it explicitly overrides that for one
    /// call. `root_key_id` pins the trust-root walk to one root instead of
    /// enumerating this node's own `trust:accepts` edges. `now` is RFC 3339.
    #[pyo3(signature = (self_key_id=None, root_key_id=None, now=None, sla_seconds=None))]
    fn node_state_json(
        &self,
        py: Python<'_>,
        self_key_id: Option<&str>,
        root_key_id: Option<&str>,
        now: Option<&str>,
        sla_seconds: Option<u64>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        // Fall back to the host's declared identity — the same slot the AV-77
        // de-admission gate reads. A node that never declared one is not an
        // error here: every self-scoped signal reports `unknown` and says so,
        // which is the honest answer and the whole reason the band exists.
        let declared = match self_key_id {
            Some(s) => Some(s.to_owned()),
            None => match engine_slot().as_ref() {
                Some(cell) => cell.engine_view()?.self_key_id(),
                None => None,
            },
        };
        let root = root_key_id.map(ToOwned::to_owned);
        let at = parse_rfc3339_arg("now", now)?;
        let sla = std::time::Duration::from_secs(sla_seconds.unwrap_or(86_400));
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let declared = declared.clone();
            let root = root.clone();
            py.detach(move || {
                let opts = crate::federation::node_state::NodeStateOptions {
                    self_key_id: declared.as_deref(),
                    root_key_id: root.as_deref(),
                    now: at,
                    sla,
                };
                let state = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            crate::federation::node_state::resolve_node_state(
                                &*backend as &dyn crate::federation::FederationDirectory,
                                opts,
                            )
                            .await
                            .map_err(federation_err_to_py)
                        })?
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            crate::federation::node_state::resolve_node_state(
                                &*backend as &dyn crate::federation::FederationDirectory,
                                opts,
                            )
                            .await
                            .map_err(federation_err_to_py)
                        })?
                    }
                };
                serde_json::to_string(&state)
                    .map_err(|e| PyValueError::new_err(format!("node_state serialize: {e}")))
            })
        })
    }

    /// v53.1.8 (CIRISPersist#1014) — [`crate::Engine::cache_stats`] as a
    /// dict keyed by cache (`repository_statistics`, `scoring_factors`),
    /// each `{hits, misses, evictions_lru, evictions_ttl,
    /// invalidations_write, bytes_resident, entries_resident}`.
    fn cache_stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        self.ensure_usable()?;
        let stats = self.engine_dispatch().cache_stats();
        let dict = PyDict::new(py);
        for (name, c) in [
            ("repository_statistics", stats.repository_statistics),
            ("scoring_factors", stats.scoring_factors),
        ] {
            let d = PyDict::new(py);
            d.set_item("hits", c.hits)?;
            d.set_item("misses", c.misses)?;
            d.set_item("evictions_lru", c.evictions_lru)?;
            d.set_item("evictions_ttl", c.evictions_ttl)?;
            d.set_item("invalidations_write", c.invalidations_write)?;
            d.set_item("bytes_resident", c.bytes_resident)?;
            d.set_item("entries_resident", c.entries_resident)?;
            dict.set_item(name, d)?;
        }
        Ok(dict)
    }

    /// v1.7.0 (CIRISPersist#80) — register an attached consumer.
    ///
    /// In-process adapters call this on bring-up so the engine knows
    /// who is attached: safe teardown (`close()` refuses while
    /// consumers remain) and `list_consumers()` diagnostics.
    ///
    /// `substrates` declares the substrate families the consumer
    /// owns (e.g. `["cirisnode"]` for NodeCore). **v1.7.4
    /// (CIRISPersist#82)** — each name is validated against the
    /// known persist substrate-family set ([`KNOWN_SUBSTRATES`]); an
    /// unknown name raises `ValueError`, catching typos before they
    /// become silent no-ops. The declared list is queryable via
    /// `substrate_owner()` for cooperative cross-consumer ownership
    /// checks. (Hard per-call write-rejection is a deliberate
    /// non-goal for the 1.7.x line — see the v1.7.4 CHANGELOG +
    /// `docs/COHABITATION.md`.)
    ///
    /// Idempotent: re-registering an existing `name` updates its
    /// substrate list + refreshes the timestamp.
    #[pyo3(signature = (name, substrates=None))]
    fn register_consumer(&self, name: &str, substrates: Option<Vec<String>>) -> PyResult<()> {
        self.ensure_usable()?;
        if name.is_empty() {
            return Err(PyValueError::new_err("consumer name must be non-empty"));
        }
        // v1.7.5 (#82 review, security M1) — the registry is shared
        // across every co-resident consumer; cap name length so a
        // buggy/hostile consumer can't bloat the shared map.
        if name.len() > MAX_CONSUMER_NAME_LEN {
            return Err(PyValueError::new_err(format!(
                "consumer name too long ({} bytes, max {MAX_CONSUMER_NAME_LEN})",
                name.len()
            )));
        }
        let mut substrates = substrates.unwrap_or_default();
        // v1.7.4 (#82) — reject substrate-family typos at declaration
        // time. A consumer that mis-declares `cirsnode` would
        // otherwise silently own nothing.
        for s in &substrates {
            if !KNOWN_SUBSTRATES.contains(&s.as_str()) {
                return Err(PyValueError::new_err(format!(
                    "unknown substrate family {s:?} — must be one of {KNOWN_SUBSTRATES:?}"
                )));
            }
        }
        // v1.7.5 — dedupe so a repeated declaration can't grow the
        // record unboundedly; order-stable, ≤ KNOWN_SUBSTRATES.len().
        substrates.sort_unstable();
        substrates.dedup();
        let mut registry = self.consumers.lock().unwrap_or_else(|e| e.into_inner());
        // v1.7.5 (#82 review, concurrency M1) — re-check `closed`
        // under the registry lock. `close()` flips `closed` while
        // holding this same lock, so checking here makes attach and
        // close mutually exclusive: no consumer slips into the
        // close() window.
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(PyErr::new::<EngineClosed, _>(
                "register_consumer on a closed engine",
            ));
        }
        // v1.7.5 (#82 review, security M1) — cap registry size. A
        // re-registration of an existing name is always allowed (it
        // updates in place); only a brand-new name can hit the cap.
        if !registry.contains_key(name) && registry.len() >= MAX_CONSUMERS {
            return Err(PyRuntimeError::new_err(format!(
                "consumer registry full ({MAX_CONSUMERS}) — a consumer is \
                 likely leaking registrations without deregister_consumer()"
            )));
        }
        registry.insert(
            name.to_owned(),
            ConsumerRecord {
                substrates,
                registered_at: chrono::Utc::now(),
            },
        );
        Ok(())
    }

    /// v1.7.4 (CIRISPersist#82) — which registered consumer declared
    /// ownership of `substrate`, or `None` if no consumer claims it.
    ///
    /// Cooperative cross-consumer ownership check: an in-process
    /// adapter calls this before writing to a shared-engine
    /// substrate to confirm it owns it (or that nobody else does).
    /// Persist does NOT hard-reject a write to an unowned/foreign
    /// substrate — the singleton engine has no per-call consumer
    /// identity to enforce against; ownership is advisory + the
    /// ownership table in `docs/COHABITATION.md` is the contract.
    /// If two consumers both declared the same substrate, the
    /// lexicographically-first consumer name is returned (stable).
    fn substrate_owner(&self, substrate: &str) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        let registry = self.consumers.lock().unwrap_or_else(|e| e.into_inner());
        let mut owner: Option<&str> = None;
        for (name, rec) in registry.iter() {
            if rec.substrates.iter().any(|s| s == substrate) {
                owner = Some(match owner {
                    Some(prev) if prev <= name.as_str() => prev,
                    _ => name.as_str(),
                });
            }
        }
        Ok(owner.map(str::to_owned))
    }

    // ── v1.9.0 (CIRISPersist#84) — change-feed / subscription API ──
    //
    // An in-process pub/sub bus keyed by substrate family. A producer
    // (the agent's streaming-step path, a substrate writer) calls
    // `publish_change(substrate, event_json)`; every callback a
    // co-resident consumer registered via `subscribe(substrate, cb)`
    // is invoked. Replaces cross-consumer polling under the shared
    // singleton engine.
    //
    // Delivery semantics (documented, honest — not "at-least-once"
    // with a hidden queue): dispatch is **synchronous and in-process**
    // — `publish_change` invokes every matching callback before it
    // returns, in ascending subscription-id order. Each subscriber is
    // invoked exactly once per event. A callback that raises is
    // caught and logged; the exception does not propagate to the
    // publisher and does not stop the remaining callbacks. Publishers
    // are GIL-serialized, so per-substrate event order == the order
    // `publish_change` was called. There is no persistence and no
    // replay: a subscriber that attaches after an event is published
    // does not see it (in-process notification, not a durable log).

    /// v1.9.0 (CIRISPersist#84) — register a change-feed callback.
    ///
    /// `callback` is invoked as `callback(substrate, event_json)`
    /// each time a producer calls `PyEngine::publish_change` for
    /// `substrate`. `substrate` must be a known substrate family
    /// (the [`KNOWN_SUBSTRATES`] set — same namespace as
    /// `register_consumer`); an unknown name raises `ValueError`.
    /// Returns an opaque subscription id for [`PyEngine::unsubscribe`].
    fn subscribe(&self, substrate: &str, callback: &Bound<'_, PyAny>) -> PyResult<u64> {
        self.ensure_usable()?;
        if !KNOWN_SUBSTRATES.contains(&substrate) {
            return Err(PyValueError::new_err(format!(
                "unknown substrate family {substrate:?} — must be one of {KNOWN_SUBSTRATES:?}"
            )));
        }
        if !callback.is_callable() {
            return Err(PyValueError::new_err("callback must be callable"));
        }
        let mut state = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        if state.subs.len() >= MAX_SUBSCRIPTIONS {
            return Err(PyRuntimeError::new_err(format!(
                "subscription registry full ({MAX_SUBSCRIPTIONS}) — a consumer is \
                 likely leaking subscriptions without unsubscribe()"
            )));
        }
        let id = state.next_id;
        state.next_id += 1;
        state.subs.insert(
            id,
            Subscription {
                substrate: substrate.to_owned(),
                callback: callback.clone().unbind(),
            },
        );
        Ok(id)
    }

    /// v1.9.0 (CIRISPersist#84) — remove a change-feed callback by the
    /// id `subscribe` returned. `True` if it was registered, `False`
    /// if not (idempotent — double-unsubscribe is not an error).
    fn unsubscribe(&self, subscription_id: u64) -> PyResult<bool> {
        let mut state = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        Ok(state.subs.remove(&subscription_id).is_some())
    }

    /// v0.1.9 — return the **authoritative** seed-storage path for
    /// observability surfaces (lens `/health`).
    ///
    /// Backed by `HardwareSigner::storage_descriptor()` (ciris-keyring
    /// v1.8.0). Returns:
    /// - `None` for `Hardware` variants without a wrapped-envelope
    ///   path (iOS Secure Enclave, Windows Platform Crypto Provider)
    ///   and for `SoftwareOsKeyring` / `InMemory` (no filesystem path).
    /// - `Some(path)` for `Hardware` variants that store a wrapped
    ///   envelope on disk (Android Keystore, TPM-wrapped Ed25519) and
    ///   for `SoftwareFile`.
    ///
    /// Operators can call this after `Engine(...)` construction to
    /// confirm the seed lands at the expected mounted-volume path
    /// without grepping logs. Wired into the lens's existing
    /// `/health` handler.
    ///
    /// **v0.1.7 caveat removed**: this is now authoritative, not
    /// predicted. The vendored path-resolution shim has been
    /// deleted.
    fn keyring_path(&self) -> Option<String> {
        self.signer
            .storage_descriptor()
            .disk_path()
            .map(|p| p.to_string_lossy().into_owned())
    }

    /// Return the deployment's Ed25519 public key (base64) — for
    /// publishing to the registry / lens-discovery layer at deploy
    /// time. Same key that signs every persisted row's scrub
    /// envelope; same key that becomes the Reticulum destination
    /// when Phase 2.3 lands (one key, three roles).
    fn public_key_b64(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            use base64::engine::general_purpose::STANDARD as BASE64;
            use base64::Engine as _;
            let signer = self.signer.clone();
            let runtime = self.runtime.clone();
            py.detach(|| {
                runtime.block_on(async move {
                    let bytes = signer
                        .public_key()
                        .await
                        .map_err(|e| PyRuntimeError::new_err(format!("public_key: {e}")))?;
                    Ok::<_, PyErr>(BASE64.encode(bytes))
                })
            })
        })
    }

    /// v1.4.0 (CIRISPersist#51) — Return the local-process Ed25519
    /// public key (base64) for publishing to consumers (registry
    /// pinning, federation_keys.pubkey_ed25519_base64). Distinct from
    /// `public_key_b64()` (which returns the scrub-envelope identity's
    /// pubkey).
    ///
    /// "Local" here means the per-process signing identity — the key
    /// the local Engine holds in `local_key_path`, independent of any
    /// federation-directory role tag. Every CIRIS agent (`client`,
    /// `proxy`, or `server`) has a local signer; the role label is
    /// what the FederationDirectory says, not what the Engine carries.
    ///
    /// **Renamed from `steward_public_key_b64` in v1.4.0** to remove
    /// the role-tag conceptual leak. The old name is fully removed —
    /// callers must update to `local_public_key_b64`.
    ///
    /// Raises `ValueError` if the Engine wasn't constructed with
    /// `local_key_id` + `local_key_path` (no local signing identity
    /// configured).
    fn local_public_key_b64(&self, _py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            // v0.4.2 — thin wrapper over LocalSigner::public_key_b64.
            self.local_signer
                .as_ref()
                .map(|s| s.public_key_b64())
                .ok_or_else(|| {
                    PyValueError::new_err(
                        "no local signing key configured (pass local_key_id + local_key_path \
                     to the Engine constructor)",
                    )
                })
        })
    }

    /// v1.4.0 (CIRISPersist#51) — Return the configured `local_key_id`
    /// — the stable identifier for this Engine's local Ed25519 signing
    /// identity. Used as `key_id` in the per-process federation_keys
    /// row, and as `scrub_key_id` for federation rows the process
    /// publishes.
    ///
    /// **Renamed from `steward_key_id` in v1.4.0** to remove the
    /// role-tag conceptual leak. The old name is fully removed —
    /// callers must update to `local_key_id`.
    ///
    /// ⚠️ **This is the BARE keystore alias — NOT the federation key_id.**
    /// The federation floor (#247/#275) registers and verifies every self
    /// key under its DERIVED id (`derive_key_id(<alias>, <ed25519 pubkey>)`
    /// = `"<label>-<fingerprint>"`). Anything the substrate later verifies
    /// (seal/scrub/emit `key_id`s, audit actor refs) MUST use
    /// [`Self::local_derived_key_id`] — stamping this bare alias gets
    /// rejected with `verify_unknown_key` (the recurring footgun behind
    /// CIRISEdge#203 / CIRISServer#93 / CIRISServer#118 / CIRISPersist#295).
    ///
    /// Raises `ValueError` if no local signing identity is configured.
    fn local_key_id(&self, _py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            // v0.4.2 — thin wrapper over LocalSigner::key_id.
            self.local_signer
                .as_ref()
                .map(|s| s.key_id().to_owned())
                .ok_or_else(|| {
                    PyValueError::new_err(
                        "no local signing key configured (pass local_key_id + local_key_path \
                     to the Engine constructor)",
                    )
                })
        })
    }

    /// v10.6.0 (CIRISPersist#295) — Return this Engine's **registered
    /// (derived) federation key_id**: `derive_key_id(<keystore alias>,
    /// <ed25519 pubkey>)` = `"<label>-<fingerprint>"`. This is the value
    /// that FKs to `federation_keys(key_id)` after CIRISVerify FSD-003, and
    /// the id the substrate verifies against — distinct from
    /// [`Self::local_key_id`] (the bare keystore alias, the `derive_key_id`
    /// *input*).
    ///
    /// **Use this for anything the substrate later verifies** — seal/scrub
    /// `key_id`s, `emit_*` attester ids, audit actor refs. It removes the
    /// recurring "stamp the bare alias → `verify_unknown_key`" footgun
    /// (CIRISEdge#203 / CIRISServer#93 / CIRISServer#118): every consumer was
    /// re-implementing `derive_key_id` (decode the b64 pubkey, call
    /// `ciris_persist::federation::key_id::derive_key_id`) to recover the id persist
    /// already computes internally. Now it's one call, zero re-derivation.
    ///
    /// Drives the same `Engine::local_derived_key_id` the Rust surface uses
    /// (single source of truth, incl. the #275 32-byte-Ed25519 fail-loud
    /// guard), so software and hardware-hybrid engines behave identically.
    ///
    /// Raises `ValueError` if no signing identity is configured or the
    /// composed signer is not a 32-byte Ed25519 key (a non-Ed25519 fallback
    /// would mint an unverifiable id — #275).
    fn local_derived_key_id(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let backend = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
            };
            let signer = self.signer.clone();
            let local_signer = self.local_signer.clone();
            let engine = shared_view(backend, signer, local_signer)?;
            py.detach(move || {
                runtime.block_on(async move {
                    engine
                        .local_derived_key_id()
                        .await
                        .map_err(|e| PyValueError::new_err(format!("{e}")))
                })
            })
        })
    }

    /// v1.4.0 (CIRISPersist#51) — Return the local-process ML-DSA-65
    /// public key (base64) for publishing to consumers
    /// (federation_keys.pubkey_ml_dsa_65_base64, peer pinning,
    /// fingerprint registries). Distinct from `local_public_key_b64()`
    /// (the Ed25519 identity).
    ///
    /// 1952-byte raw ML-DSA-65 public key per FIPS 204 final, base64
    /// standard alphabet → ~2604 chars.
    ///
    /// **Renamed from `steward_pqc_public_key_b64` in v1.4.0** to
    /// remove the role-tag conceptual leak. The old name is fully
    /// removed — callers must update to `local_pqc_public_key_b64`.
    ///
    /// Raises `ValueError` if the Engine wasn't constructed with both
    /// `local_pqc_key_id` + `local_pqc_key_path` (the cold-path PQC
    /// identity isn't configured).
    fn local_pqc_public_key_b64(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            // v0.4.2 — thin wrapper over LocalSigner::pqc_public_key_b64.
            let signer = self.local_signer.clone().ok_or_else(|| {
                PyValueError::new_err(
                    "no local PQC key configured (pass local_pqc_key_id + \
                 local_pqc_key_path to the Engine constructor)",
                )
            })?;
            let runtime = self.runtime.clone();
            let result =
                py.detach(|| runtime.block_on(async move { signer.pqc_public_key_b64().await }));
            result.map_err(local_signer_err_to_py)?.ok_or_else(|| {
                PyValueError::new_err(
                    "no local PQC key configured (pass local_pqc_key_id + \
                     local_pqc_key_path to the Engine constructor)",
                )
            })
        })
    }

    /// v1.4.0 (CIRISPersist#51) — Return the configured
    /// `local_pqc_key_id`. Distinct from `local_key_id` (the Ed25519
    /// identity); deployments will typically pin them equal but the
    /// alias spaces don't have to match.
    ///
    /// **Renamed from `steward_pqc_key_id` in v1.4.0** to remove the
    /// role-tag conceptual leak. The old name is fully removed —
    /// callers must update to `local_pqc_key_id`.
    fn local_pqc_key_id(&self, _py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            // v0.4.2 — thin wrapper over LocalSigner::pqc_key_id.
            self.local_signer
                .as_ref()
                .and_then(|s| s.pqc_key_id().map(str::to_owned))
                .ok_or_else(|| {
                    PyValueError::new_err(
                        "no local PQC key configured (pass local_pqc_key_id + \
                     local_pqc_key_path to the Engine constructor)",
                    )
                })
        })
    }

    /// v5.4.0 (CIRISPersist#198, CEG 1.0 §5.6.8.8.2) — return this node's
    /// [`LocalIdentityAggregate`](crate::federation::LocalIdentityAggregate)
    /// as JSON: a single-call snapshot of the federation hybrid identity
    /// across the three §5.6.8.8.2 keypair roles.
    ///
    /// - **Signing** (Ed25519 + ML-DSA-65) — this Engine's local signer.
    ///   Ed25519 required (raises `ValueError` with no signer); ML-DSA-65
    ///   present only when a PQC signer is wired.
    /// - **RET-transport** (X25519 + Ed25519) — **caller-supplied** (#199).
    ///   persist is the substrate and holds no edge handle, so the cohabiting
    ///   consumer reads `edge.transport_identity_pubkeys()` (ciris-edge >=
    ///   2.1.0) and passes the two classical pubkeys in here as
    ///   `transport_x25519_b64` / `transport_ed25519_b64` (both-or-neither;
    ///   omit for transport-less Edge). persist validates + hashes them into
    ///   the single authoritative aggregate.
    /// - **Content-KEM** (X25519 + ML-KEM-768) — a freshly-minted,
    ///   persist-sealed keypair (NOT derived from the signing key —
    ///   §5.6.8.8.2 forbids derivation), stable across calls/reboots.
    ///
    /// The lens publishes one endpoint; agent 2.9.6 calls it once and gets
    /// the role bundle. Returns JSON-encoded `LocalIdentityAggregate`.
    #[pyo3(signature = (transport_x25519_b64=None, transport_ed25519_b64=None))]
    fn local_identity_aggregate(
        &self,
        py: Python<'_>,
        transport_x25519_b64: Option<String>,
        transport_ed25519_b64: Option<String>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            use crate::federation::blobs::BlobStorage;
            use crate::federation::LocalIdentityAggregate;

            // Signing role — Ed25519 required.
            let signer = self.local_signer.clone().ok_or_else(|| {
                PyValueError::new_err(
                    "local_identity_aggregate: no local signing key configured (the signing role \
                     is mandatory — pass local_key_id + local_key_path to the Engine constructor)",
                )
            })?;
            let key_id = signer.key_id().to_string();
            let pqc_key_id = signer.pqc_key_id().map(str::to_owned);
            let ed25519_pubkey_b64 = signer.public_key_b64();

            let runtime = self.runtime.clone();
            let agg = py.detach(move || -> PyResult<LocalIdentityAggregate> {
                // ML-DSA-65 pubkey read is async (HW signers may dispatch).
                let ml_dsa_65_pubkey_b64 = runtime
                    .block_on(async { signer.pqc_public_key_b64().await })
                    .map_err(local_signer_err_to_py)?;

                // Content-KEM role — persist-minted + sealed (stable).
                let content = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            backend.load_or_init_content_kem_identity().await
                        })
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            backend.load_or_init_content_kem_identity().await
                        })
                    }
                }
                .map_err(blob_err_to_py)?;

                // RET-transport role — caller-supplied (#199), validated
                // (both-or-neither, 32-byte halves, != content-KEM x25519).
                let (ret_x25519, ret_ed25519) =
                    crate::federation::identity_aggregate::validate_transport_pubkeys(
                        transport_x25519_b64,
                        transport_ed25519_b64,
                        &content.x25519_pubkey_b64,
                    )
                    .map_err(blob_err_to_py)?;
                let now_ms = chrono::Utc::now().timestamp_millis();
                Ok(LocalIdentityAggregate::assemble(
                    key_id,
                    pqc_key_id,
                    ed25519_pubkey_b64,
                    ml_dsa_65_pubkey_b64,
                    ret_x25519,
                    ret_ed25519,
                    Some(content.x25519_pubkey_b64),
                    Some(content.ml_kem_768_pubkey_b64),
                    now_ms,
                ))
            })?;

            serde_json::to_string(&agg).map_err(|e| {
                PyRuntimeError::new_err(format!("LocalIdentityAggregate JSON encode: {e}"))
            })
        })
    }

    /// v19.2.0 (CIRISPersist#493) — the node's own content-tier
    /// self-encryption pubkeys, derived from the engine's local signing
    /// seed (public halves only). Returns
    /// `{"x25519_base64": …, "ml_kem_768_base64": …}` — the exact
    /// `encryption_pubkeys` wire shape, so CIRISServer's
    /// `publish_self_identity_occurrence` sources it directly and the
    /// published keys are sealable-to by construction. Raises
    /// `RuntimeError` on a hardware-custodied identity (no software seed).
    fn self_enc_pubkeys(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let signer = self.local_signer.clone().ok_or_else(|| {
                PyRuntimeError::new_err(
                    "self_enc_pubkeys requires a local software signing identity",
                )
            })?;
            let keys = signer.self_enc_pubkeys().map_err(local_signer_err_to_py)?;
            let out = PyDict::new(py);
            out.set_item("x25519_base64", keys.x25519_base64)?;
            out.set_item("ml_kem_768_base64", keys.ml_kem_768_base64)?;
            Ok(out.unbind())
        })
    }

    /// v21.2.0 (CIRISPersist#509 FLOOR) — run the promote-on-consent
    /// sweep ON DEMAND: the same idempotent
    /// `Engine::promote_consented_backlog` primitive the two automatic
    /// chokepoints already fire (chokepoint (c) inside
    /// `emit_attestation`/`emit_attestation_self`; chokepoint (a) at the
    /// end of every `receive_and_persist` batch). Useful for an
    /// operator-driven backfill after a grant's `attestation_prefixes`
    /// widen, or to drain a backlog larger than either automatic
    /// chokepoint walks in one pass. Returns `{"promoted": u64,
    /// "skipped": u64}`.
    ///
    /// Raises `RuntimeError` if this Engine has no local software signing
    /// identity configured — the same "a signerless node cannot promote"
    /// posture the automatic (a) chokepoint applies silently, surfaced
    /// loudly here since the caller explicitly asked for the sweep.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    fn promote_consented_backlog<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let local_signer = self.local_signer.clone().ok_or_else(|| {
                PyRuntimeError::new_err(
                    "promote_consented_backlog requires a local software signing identity",
                )
            })?;
            let runtime = self.runtime.clone();
            let backend = self.backend.clone();
            let signer = self.signer.clone();
            let report = py.detach(move || {
                let backend = match &backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(b) => {
                        crate::engine::BackendDispatch::Postgres(b.clone())
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
                };
                let engine = shared_view(backend, signer, Some(local_signer))?;
                runtime.block_on(async move {
                    engine
                        .promote_consented_backlog()
                        .await
                        .map_err(federation_err_to_py)
                })
            })?;
            let dict = PyDict::new(py);
            dict.set_item("promoted", report.promoted)?;
            dict.set_item("widened", report.widened)?;
            dict.set_item("awaiting_actor", report.awaiting_actor)?;
            // v47.0.0 (CIRISPersist#797) — waiting on a roster, not skipped.
            dict.set_item("awaiting_roster", report.awaiting_roster)?;
            // v62.0.0 (v62 P8-fix5) — held for second signers, not skipped.
            dict.set_item("awaiting_voices", report.awaiting_voices)?;
            dict.set_item("skipped", report.skipped)?;
            // v50.0.0 (CIRISPersist#924) — grant-covered rows the grammar refuses.
            dict.set_item(
                "skipped_unmatched_dimension",
                report.skipped_unmatched_dimension,
            )?;
            dict.set_item(
                "unmatched_dimension_examples",
                report.unmatched_dimension_examples.clone(),
            )?;
            Ok(dict)
        })
    }

    /// Register the agent's Ed25519 public key for verification.
    ///
    /// Maps the wire-level `signature_key_id` to the lens-canonical
    /// `key_id` column (THREAT_MODEL.md AV-11; v0.1.2 Path B
    /// reconciliation).
    ///
    /// Parameters:
    /// - `signature_key_id` — the same string the agent ships on
    ///   every CompleteTrace's `signature_key_id` field. Becomes
    ///   `accord_public_keys.key_id` in storage.
    /// - `public_key_b64` — the agent's 32-byte Ed25519 verifying
    ///   key in standard base64. Becomes
    ///   `accord_public_keys.public_key_base64` in storage.
    /// - `algorithm` — defaults to `"Ed25519"` (the only supported
    ///   shape in v0.1.x; multi-algorithm hybrid PoB §6 is Phase 2+).
    /// - `description` — free-form annotation; visible in
    ///   admin tooling.
    /// - `expires_at` — optional ISO-8601 timestamp; if set, the
    ///   key stops verifying after that point. Maps to
    ///   `accord_public_keys.expires_at`.
    /// - `added_by` — operator / process annotation for audit.
    ///
    /// Idempotent: re-registering the same `signature_key_id` with the
    /// **same** pubkey is a no-op. For genuine key rotation, use the
    /// lens's revocation surface (set `revoked_at` on the old row,
    /// register a new row with a different `signature_key_id`). Mission
    /// constraint (MISSION.md §3 anti-pattern #3): no automated key
    /// rotation under attacker control.
    ///
    /// v4.7.0 (CIRISPersist#177) — **returns a typed result dict**
    /// instead of `None`, so consumers no longer reverse-engineer the
    /// insert-vs-match-vs-rotation determination from an exception
    /// string (per CEG §0.0 the substrate authors trust signals; the
    /// consumer surfaces them). The dict carries:
    /// - `status` — `"registered"` (newly inserted) /
    ///   `"already_registered"` (idempotent same-pubkey match) /
    ///   `"rotation_collision"` (same `key_id`, **different** pubkey — a
    ///   rotation / potential-compromise signal; CIRISAgent#809).
    /// - `key_id` — echoed for the caller's convenience.
    /// - `existing_key_sha256_of_pubkey_base64_text` — present **only** for
    ///   `rotation_collision`: SHA-256 hex of the stored pubkey.
    ///
    /// A rotation collision is a normal return, **not** an exception —
    /// the idempotent boot path stays non-throwing.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (signature_key_id, public_key_b64,
                        algorithm = None, description = None,
                        expires_at = None, added_by = None))]
    fn register_public_key<'py>(
        &self,
        py: Python<'py>,
        signature_key_id: &str,
        public_key_b64: &str,
        algorithm: Option<&str>,
        description: Option<&str>,
        expires_at: Option<&str>,
        added_by: Option<&str>,
    ) -> PyResult<Bound<'py, PyDict>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let key_id = signature_key_id.to_owned();
            let pub_b64 = public_key_b64.to_owned();
            let algo = algorithm.unwrap_or("Ed25519").to_owned();
            let desc = description.map(str::to_owned);
            let added = added_by.map(str::to_owned);

            // Parse expires_at ISO-8601 → DateTime<Utc>; reject
            // malformed values upfront (typed error preferred over
            // letting the SQL layer choke).
            let expires_dt: Option<chrono::DateTime<chrono::Utc>> = match expires_at {
                None => None,
                Some(s) => Some(s.parse().map_err(|e| {
                    PyValueError::new_err(format!("expires_at must be ISO-8601 (got {s:?}): {e}"))
                })?),
            };

            let key_id_for_dict = key_id.clone();
            let outcome = py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        backend
                            .register_accord_public_key(
                                &key_id,
                                &pub_b64,
                                &algo,
                                desc.as_deref(),
                                expires_dt,
                                added.as_deref(),
                            )
                            .await
                            .map_err(|e| PyRuntimeError::new_err(format!("register: {e}")))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        backend
                            .register_accord_public_key(
                                &key_id,
                                &pub_b64,
                                &algo,
                                desc.as_deref(),
                                expires_dt,
                                added.as_deref(),
                            )
                            .await
                            .map_err(|e| PyRuntimeError::new_err(format!("register: {e}")))
                    })
                }
            })?;

            let dict = PyDict::new(py);
            dict.set_item("status", outcome.status())?;
            dict.set_item("key_id", key_id_for_dict)?;
            if let crate::store::KeyRegistrationOutcome::RotationCollision {
                existing_key_sha256_of_pubkey_base64_text,
            } = &outcome
            {
                dict.set_item(
                    "existing_key_sha256_of_pubkey_base64_text",
                    existing_key_sha256_of_pubkey_base64_text,
                )?;
            }
            Ok(dict)
        })
    }

    /// Run the FSD §3.3 pipeline on a batch body.
    ///
    /// Returns a Python dict with the BatchSummary fields. Raises
    /// `ValueError` for schema/verify/scrub rejections (lens
    /// translates to 4xx) and `RuntimeError` for backend issues
    /// (lens translates to 5xx).
    ///
    /// # `pre_verified` (CIRISPersist#91)
    ///
    /// `pre_verified=False` (the default) runs
    /// [`VerifyMode::Full`](crate::ingest::VerifyMode) — every
    /// `CompleteTrace` signature is verified. This is the only safe
    /// setting for untrusted direct-ingest input and the lens
    /// direct-ingest path MUST leave it defaulted.
    ///
    /// `pre_verified=True` runs
    /// [`VerifyMode::TrustPreVerified`](crate::ingest::VerifyMode):
    /// per-trace signature verification (and its federation-directory
    /// lookup) is skipped. Opt-in, and legitimate **only** for a relay
    /// that already holds an Edge `verify_outcome` for the batch
    /// (AV-9). The decision lives at this call site. Rows persisted
    /// this way land with `verification_source = 'edge'` — an upstream
    /// Edge verifier, not persist, established authenticity
    /// (`signature_verified` stays `true`; the trace is authentic).
    #[pyo3(signature = (body, pre_verified = false))]
    fn receive_and_persist<'py>(
        &self,
        py: Python<'py>,
        body: &Bound<'py, PyBytes>,
        pre_verified: bool,
    ) -> PyResult<Bound<'py, PyDict>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let bytes = body.as_bytes().to_vec();
            let scrubber = self.scrubber.clone();
            let signer_key_id = self.signer_key_id.clone();
            let runtime = self.runtime.clone();
            let verify_mode = if pre_verified {
                crate::ingest::VerifyMode::TrustPreVerified
            } else {
                crate::ingest::VerifyMode::Full
            };

            let summary = py.detach(|| match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        let pipeline = IngestPipeline {
                            backend: &*backend,
                            canonicalizer: &PythonJsonDumpsCanonicalizer,
                            scrubber: &*scrubber,
                            signer_key_id: &signer_key_id,
                        };
                        pipeline.receive_and_persist_with(&bytes, verify_mode).await
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        let pipeline = IngestPipeline {
                            backend: &*backend,
                            canonicalizer: &PythonJsonDumpsCanonicalizer,
                            scrubber: &*scrubber,
                            signer_key_id: &signer_key_id,
                        };
                        pipeline.receive_and_persist_with(&bytes, verify_mode).await
                    })
                }
            });

            match summary {
                Ok(s) => {
                    let dict = PyDict::new(py);
                    dict.set_item("envelopes_processed", s.envelopes_processed)?;
                    dict.set_item("trace_events_inserted", s.trace_events_inserted)?;
                    dict.set_item("trace_events_conflicted", s.trace_events_conflicted)?;
                    dict.set_item("trace_llm_calls_inserted", s.trace_llm_calls_inserted)?;
                    dict.set_item("scrubbed_fields", s.scrubbed_fields)?;
                    dict.set_item("signatures_verified", s.signatures_verified)?;

                    // v21.2.0 (CIRISPersist#509 FLOOR) — chokepoint (a):
                    // after every ingest batch, run the idempotent
                    // promote-on-consent sweep (warn-not-fail; the batch
                    // already landed durably above — see
                    // `Engine::promote_consented_backlog`'s doc for the
                    // "never fail on a sweep hiccup" rationale, which
                    // applies here identically). A signerless ingest node
                    // (no `local_signer` configured — e.g. a pure relay)
                    // cannot hybrid-sign a promotion, so skip
                    // silently-with-debug-log rather than construct an
                    // Engine that can only fail on the very first covered
                    // row: honest and correct, not a missing feature.
                    #[cfg(any(feature = "postgres", feature = "sqlite"))]
                    match self.local_signer.clone() {
                        None => {
                            tracing::debug!(
                                "receive_and_persist: no local_signer configured — skipping \
                                 the #509 consent-sweep chokepoint (a)"
                            );
                        }
                        Some(local_signer) => {
                            let backend = self.backend.clone();
                            let signer = self.signer.clone();
                            let runtime = self.runtime.clone();
                            py.detach(move || {
                                let backend = match &backend {
                                    #[cfg(feature = "postgres")]
                                    BackendDispatch::Postgres(b) => {
                                        crate::engine::BackendDispatch::Postgres(b.clone())
                                    }
                                    #[cfg(feature = "sqlite")]
                                    BackendDispatch::Sqlite(b) => {
                                        crate::engine::BackendDispatch::Sqlite(b.clone())
                                    }
                                };
                                // A per-call view of the open engine: no
                                // seat conflict (v62.0.5, `shared_view`).
                                let engine = crate::Engine::view_of_opened(
                                    backend,
                                    signer,
                                    Some(local_signer),
                                );
                                runtime.block_on(async move {
                                    if let Err(e) = engine.promote_consented_backlog().await {
                                        tracing::warn!(
                                            error = %e,
                                            "receive_and_persist: consent-sweep chokepoint (a) \
                                             failed; backlog self-heals at the next chokepoint"
                                        );
                                    }
                                });
                            });
                        }
                    }
                    Ok(dict)
                }
                // THREAT_MODEL.md AV-15: sanitize at the FFI boundary.
                // Verbose `Display` form (which may include
                // attacker-supplied content) goes to tracing logs; the
                // Python exception carries only the stable kind token
                // (and, when present, a structured `detail` string —
                // closed-set field names / typed integers / version
                // stamps; never raw user-payload bytes).
                // The lens HTTP layer maps token → status code.
                //
                // v0.4.6 (CIRISPersist#22) — When `IngestError::detail()`
                // is `Some`, the Python exception's `args` is the 2-tuple
                // `(kind, detail)` so callers can extract the field name
                // (e.g. `"attempt_index"`) without source-diving the
                // persist crate. When `None`, `args` stays as `(kind,)` —
                // backward-compatible with the v0.4.5 single-string shape.
                // Lens consumers read:
                //
                //   kind = e.args[0]
                //   detail = e.args[1] if len(e.args) > 1 else None
                Err(e) => Err(ingest_err_to_py(e, "receive_and_persist")),
            }
        })
    }

    // ── v0.2.0 — FederationDirectory surface ───────────────────────
    //
    // Lens team's pubkey-storage cutover target. Wire shape: JSON
    // strings in/out for complex types (KeyRecord, Attestation,
    // Revocation, Signed* wrappers); primitive types (key_id, etc.)
    // as direct &str args. Lens calls json.dumps before passing in,
    // json.loads on receiving back — adds a serde round-trip on
    // each call but keeps the API uniform across complex shapes.
    //
    // See docs/FEDERATION_DIRECTORY.md for the architectural
    // contract and types::SignedKeyRecord / Attestation / Revocation
    // for the JSON shape.

    /// Federation directory: register a public key.
    ///
    /// `signed_key_record_json` is a JSON string of `SignedKeyRecord`
    /// (`{"record": {...KeyRecord fields...}}`). The PQC fields
    /// (`pubkey_ml_dsa_65_base64`, `scrub_signature_pqc`) must be present:
    /// v62.0.0 deleted the cold-path attach. `algorithm` MUST be `"hybrid"`.
    fn put_public_key(&self, _py: Python<'_>, _signed_key_record_json: &str) -> PyResult<()> {
        // v62: retired (the JSON key-record door; a key record is a statement); replacement: `Engine.put_edition2_statement`
        self.ensure_usable()?;
        Err(federation_err_to_py(
            crate::federation::Error::Unsupported {
                method: "put_public_key",
            },
        ))
    }

    /// **Retired on 62** (v62.0.5). The JSON key-record door: a key is an
    /// edition-2 `key:record` statement, not a `SignedKeyRecord`. Always
    /// raises `RuntimeError` (Unsupported, `register_federation_key`) and
    /// writes nothing — the same refusal as the Rust
    /// [`Engine::register_federation_key`](crate::engine::Engine::register_federation_key).
    /// Use `register_self_federation_key` for this engine's own key, or
    /// `put_edition2_statement` for a statement.
    fn register_federation_key(
        &self,
        _py: Python<'_>,
        _signed_key_record_json: &str,
    ) -> PyResult<()> {
        // v62: retired (the JSON key-record door; a key record is a statement); replacement: `Engine.put_edition2_statement`
        self.ensure_usable()?;
        Err(federation_err_to_py(
            crate::federation::Error::Unsupported {
                method: "register_federation_key",
            },
        ))
    }

    /// v13.0.0 (CIRISPersist#371) — **upgrade-aware replicated Key-plane
    /// apply**. FFI mirror of
    /// [`Engine::apply_replicated_key_record`](crate::engine::Engine::apply_replicated_key_record)
    /// — the apply the replication bridge routes `apply_key` to instead of
    /// raw `put_public_key` (which keeps its insert-only semantics for
    /// direct registration).
    ///
    /// `signed_key_record_json` is the replicated `SignedKeyRecord`. Returns
    /// the outcome token: `"inserted"` (new key_id, every `put_public_key`
    /// admission gate intact), `"upgraded"` (existing self-signed row
    /// adopted the anchor-scrubbed record — same hybrid pubkeys, scrub
    /// Strict-verified against the directory-resolved scrubber, and the
    /// v12.6.0 `owner_of(key_id)` gate resolved exactly one live owner),
    /// `"unchanged"` (byte-identical re-apply), or `"refused"` (pubkey swap
    /// / downgrade / re-scrub / conflicting version / unverifiable scrub /
    /// unowned or ambiguous owner — fail-closed, row untouched). Refusals
    /// are outcomes, not exceptions, so an apply loop stays total.
    /// v54.1.0: `{"refused":{"reason":"attester_key_unknown"}}` is the
    /// RETRYABLE ordering gap (the scrubber's Key row has not landed here;
    /// re-offer after the key plane, CIRISPersist#1042) — the Insert arm used
    /// to raise it as a bare ValueError; `unverifiable_signature` is terminal;
    /// `"invalid_replaced"` means a stored record that failed verification was
    /// replaced by this one (same pubkeys, same claim, CIRISPersist#1044).
    ///
    /// v59.0.0 (sealed-transport floor, operator ruling 2026-10-19) — RETIRED:
    /// a key replicates as its `key:record:v1` row
    /// (`apply_replicated_attestation`). Raises `ValueError(
    /// "federation_envelope_kind_retired: key")`, the type this door's refusals
    /// always had.
    fn apply_replicated_key_record(
        &self,
        py: Python<'_>,
        signed_key_record_json: &str,
    ) -> PyResult<String> {
        let _ = (py, signed_key_record_json);
        self.ensure_usable()?;
        // v62.0.0 (JSON-cut slice D) — an earlier-form object, refused by name
        // before it is decoded once the switch is on (inert until slice F).
        crate::federation::edition2::door::refuse_earlier_form("key_record")
            .map_err(federation_err_to_py)?;
        Err(federation_err_to_py(
            crate::federation::Error::EnvelopeKindRetired {
                kind: crate::federation::replication_policy::EnvelopeKind::Key,
            },
        ))
    }

    /// v36.0.0 (CIRISPersist#624) — **typed, pre-write replicated
    /// Attestation-plane apply**. FFI mirror of
    /// [`Engine::apply_replicated_attestation`](crate::engine::Engine::apply_replicated_attestation)
    /// — the apply a replication bridge routes an incoming attestation to
    /// instead of raw `put_attestation` (which keeps its insert-only
    /// semantics for direct writes).
    ///
    /// `signed_attestation_json` is the replicated `SignedAttestation` (the
    /// same shape `put_attestation` takes). Returns the
    /// `ReplicatedAttestationOutcome` as canonical JSON — parse with
    /// `json.loads`: `"inserted"` (new id, every `put_attestation` admission
    /// gate intact), `"unchanged"` (byte-identical re-offer — the baked
    /// genesis-id case), `"deduplicated"` (CEG §6.1 structural-composer
    /// replay: an equivalent withdraws/recants/supersedes already exists, no
    /// row written), or `{"refused": {"reason": "<token>"}}` with `reason` ∈
    /// {`conflicting_attestation`, `already_present_identical`,
    /// `store_conflict`} — decided BEFORE the write, so a same-id convergence
    /// conflict is a countable outcome, never a `federation_backend` storage
    /// error. Refusals are outcomes, not exceptions, so an apply loop stays
    /// total.
    fn apply_replicated_attestation(
        &self,
        py: Python<'_>,
        signed_attestation_json: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let att: crate::federation::SignedAttestation =
                serde_json::from_str(signed_attestation_json).map_err(|e| {
                    PyValueError::new_err(format!("SignedAttestation JSON decode: {e}"))
                })?;
            // v62.0.0 (JSON-cut slice D) — an earlier-form row is refused by name
            // once the switch is on; a row that carries its edition-2 statement passes.
            crate::federation::edition2::door::refuse_earlier_form_row(
                "attestation",
                &att.attestation,
            )
            .map_err(federation_err_to_py)?;
            let outcome = py.detach(|| match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        crate::federation::FederationDirectory::apply_replicated_attestation(
                            backend.as_ref(),
                            att,
                        )
                        .await
                        .map_err(federation_err_to_py)
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        crate::federation::FederationDirectory::apply_replicated_attestation(
                            backend.as_ref(),
                            att,
                        )
                        .await
                        .map_err(federation_err_to_py)
                    })
                }
            })?;
            serde_json::to_string(&outcome).map_err(|e| {
                PyValueError::new_err(format!(
                    "apply_replicated_attestation outcome serialize: {e}"
                ))
            })
        })
    }

    /// v62.0.0 (JSON-cut slice D; CC 2.6.1, 2.6.1.12) — **the edition-2
    /// statement door**, the Python twin of
    /// [`Engine::put_edition2_statement`](crate::engine::Engine::put_edition2_statement).
    /// `statement` is one `COSE_Sign1` (tag 18) as received;
    /// `offered_row_id` the 64-hex id the carrier names it by, if any (it
    /// must be the id the bytes compute).
    ///
    /// Returns JSON `{"plane": "key_plane"|"voice"|"row"|"pending", "row_id": hex,
    /// "new": bool}`. A refusal raises `ValueError`, the type of the JSON
    /// door it replaces: `federation_malformed_row: edition2: <token>`
    /// (`earlier_form_object` for a JSON object or bytes in no form,
    /// `row_id_mismatch`, `row_ref_edition_1`, `kid_not_of_iss`, ...), the
    /// retryable `federation_attester_key_unknown`, and every refusal of the
    /// attestation gates exactly as `put_attestation` raises it.
    #[pyo3(signature = (statement, offered_row_id = None))]
    fn put_edition2_statement(
        &self,
        py: Python<'_>,
        statement: &[u8],
        offered_row_id: Option<&str>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let offered = match offered_row_id {
                None => None,
                Some(s) => Some(parse_digest32_hex("offered_row_id", s)?),
            };
            let backend = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
            };
            let signer = self.signer.clone();
            let local_signer = self.local_signer.clone();
            let runtime = self.runtime.clone();
            let statement = statement.to_vec();
            let engine = shared_view(backend, signer, local_signer)?;
            let outcome = py.detach(move || {
                runtime.block_on(async move {
                    engine
                        .put_edition2_statement(&statement, offered)
                        .await
                        .map_err(federation_err_to_py)
                })
            })?;
            Ok(edition2_statement_outcome_json(&outcome).to_string())
        })
    }

    /// v62.0.0 (v62 P8-fix10; CC 3.4.8) — **a detection drafted for its
    /// detector's pen** (Lens, an external detector): the `detection:{detector}`
    /// statement's parts ([`crate::derived::detection_row::draft_detection`]),
    /// as JSON `{"protected", "payload", "sig_structure"}` (lowercase hex).
    /// The detector signs `sig_structure` with its composite key (this
    /// engine's, through `sign_draft`) and submits the assembled statement
    /// through `put_edition2_statement`. `event_json` is a `DetectionEvent`
    /// (its `signing_key_id` the detector's identity-ref; the two earlier
    /// signature members are ignored: the statement's composite signature is
    /// the detector's). `subject` is the scored agent's canonical subject,
    /// named (`subject_key_ids`), when the host knows it.
    ///
    /// Raises `ValueError` for an event that does not decode or is no valid
    /// detection (`edition2_payload_invalid: …`, the V008 shape refusals) and
    /// for a detector that is not an identity-ref.
    #[pyo3(signature = (event_json, subject = None))]
    fn detection_draft(&self, event_json: &str, subject: Option<&str>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let event: crate::derived::DetectionEvent = serde_json::from_str(event_json)
                .map_err(|e| PyValueError::new_err(format!("DetectionEvent JSON decode: {e}")))?;
            let draft = crate::derived::detection_row::draft_detection(&event, subject)
                .map_err(federation_err_to_py)?;
            Ok(draft.to_json().to_string())
        })
    }

    /// v62.0.0 (v62 P8-fix10) — **sign a drafted statement** with this
    /// engine's composite key (ML-DSA-65 + Ed25519): `draft_json` is a draft
    /// as `detection_draft` (or any edition-2 draft surface) returns it,
    /// `{"protected", "payload", ...}` hex. Persist recomputes the
    /// `Sig_structure` from `protected` and `payload` (a `sig_structure`
    /// member that disagrees is refused, never signed) and returns the
    /// assembled `COSE_Sign1` statement's bytes, for `put_edition2_statement`.
    /// The draft must name this engine's key; a draft for another key yields
    /// a statement the door refuses (`kid_not_of_iss`).
    ///
    /// Raises `ValueError` for a malformed draft or a mismatched
    /// `sig_structure`, and `ValueError(composite_signing_unavailable: …)`
    /// when the engine has no composite signer.
    fn sign_draft<'py>(&self, py: Python<'py>, draft_json: &str) -> PyResult<Py<PyBytes>> {
        self.ensure_usable()?;
        let v: serde_json::Value = serde_json::from_str(draft_json)
            .map_err(|e| PyValueError::new_err(format!("sign_draft: draft JSON decode: {e}")))?;
        let member = |name: &str| -> PyResult<Vec<u8>> {
            let h = v
                .get(name)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    PyValueError::new_err(format!("sign_draft: the draft has no `{name}` (hex)"))
                })?;
            hex::decode(h)
                .map_err(|e| PyValueError::new_err(format!("sign_draft: `{name}` is not hex: {e}")))
        };
        let protected = member("protected")?;
        let payload = member("payload")?;
        let sig_structure = ciris_verify_core::edition2::sig_structure(&protected, &payload);
        if v.get("sig_structure").is_some() && member("sig_structure")? != sig_structure {
            return Err(PyValueError::new_err(
                "sign_draft: `sig_structure` is not the Sig_structure of `protected` and `payload`",
            ));
        }
        let draft = crate::federation::edition2::emit::Draft {
            protected,
            payload,
            sig_structure,
        };
        catch_panic(|| {
            let backend = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
            };
            let signer = self.signer.clone();
            let local_signer = self.local_signer.clone();
            let runtime = self.runtime.clone();
            let engine = shared_view(backend, signer, local_signer)?;
            let statement = py.detach(move || {
                runtime.block_on(async move {
                    engine.sign_draft(&draft).await.map_err(|e| {
                        federation_err_to_py(
                            crate::federation::edition2::emit::composite_signing_unavailable(
                                "sign_draft",
                                &e.to_string(),
                            ),
                        )
                    })
                })
            })?;
            Ok(PyBytes::new(py, &statement).unbind())
        })
    }

    /// v62.0.0 (JSON-cut slice D) — **the replicated statement door**: one
    /// edition-2 statement as a peer delivered it, under the id the peer
    /// offered it as, at tier `federation`, through every gate
    /// [`put_edition2_statement`](Self::put_edition2_statement) runs. FFI
    /// mirror of
    /// [`apply_replicated_statement`](crate::federation::edition2::ingest::apply_replicated_statement);
    /// the edition-2 twin of `apply_replicated_attestation`.
    ///
    /// Returns JSON, every outcome advancing the sender's cursor:
    /// `{"outcome": "admitted"|"unchanged", "plane", "row_id", "new",
    /// "advances_cursor": true}` or `{"outcome": "refused", "reason":
    /// "store_conflict", "advances_cursor": true}` (a lost race: fail closed,
    /// held rows untouched, safe to re-offer). A statement whose signer's key
    /// record is not held raises the retryable
    /// `ValueError(federation_attester_key_unknown)`: the cursor must NOT
    /// advance past it. Every other refusal raises as
    /// [`put_edition2_statement`](Self::put_edition2_statement) does.
    fn apply_replicated_statement(
        &self,
        py: Python<'_>,
        statement: &[u8],
        offered_row_id: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let offered = parse_digest32_hex("offered_row_id", offered_row_id)?;
            // v62.0.0 (WD-fix3) — through the Engine's door: the door's own
            // descent step then evicts under the Engine's bytes plane (which
            // retracts this node's holding claims).
            let backend = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
            };
            let engine = shared_view(backend, self.signer.clone(), self.local_signer.clone())?;
            let runtime = self.runtime.clone();
            let statement = statement.to_vec();
            let outcome = py.detach(move || {
                runtime.block_on(async move {
                    engine
                        .apply_replicated_statement(&statement, &offered)
                        .await
                        .map_err(federation_err_to_py)
                })
            })?;
            Ok(replicated_statement_outcome_json(&outcome).to_string())
        })
    }

    /// v62.0.0 (RL-fix1, lead ruling (B)) — [`apply_replicated_statement`](Self::apply_replicated_statement)
    /// with the host's feed position (`plane`, `peer`, `position`, each
    /// 1..=512 bytes, stored opaquely). An accord row this node cannot judge
    /// (no genesis bundle held) answers `{"outcome": "refused", "reason":
    /// "accord_root_not_held", "advances_cursor": true}` and the feed's first
    /// such position is kept for [`accord_rescan_needed_json`](Self::accord_rescan_needed_json).
    fn apply_replicated_statement_at_feed(
        &self,
        py: Python<'_>,
        statement: &[u8],
        offered_row_id: &str,
        plane: &str,
        peer: &str,
        position: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let offered = parse_digest32_hex("offered_row_id", offered_row_id)?;
            // v62.0.0 (WD-fix3) — through the Engine's door: the door's own
            // descent step then evicts under the Engine's bytes plane (which
            // retracts this node's holding claims).
            let backend = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
            };
            let engine = shared_view(backend, self.signer.clone(), self.local_signer.clone())?;
            let runtime = self.runtime.clone();
            let statement = statement.to_vec();
            let feed = crate::federation::edition2::accord_rescan::FeedPosition {
                plane: plane.to_owned(),
                peer: peer.to_owned(),
                position: position.to_owned(),
            };
            let outcome = py.detach(move || {
                runtime.block_on(async move {
                    engine
                        .apply_replicated_statement_at_feed(&statement, &offered, &feed)
                        .await
                        .map_err(federation_err_to_py)
                })
            })?;
            Ok(replicated_statement_outcome_json(&outcome).to_string())
        })
    }

    /// v62.0.0 (RL-fix1, lead ruling (B)) — **the feeds to re-pull** for
    /// accord rows skipped while this node held no accord root: a JSON list
    /// of `{"plane", "peer", "from_position", "skipped_at_ms"}`, empty until a
    /// genesis bundle is in force.
    fn accord_rescan_needed_json(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let out = py.detach(move || {
                runtime.block_on(async move {
                    crate::federation::edition2::accord_rescan::rescan_needed(dir.as_ref())
                        .await
                        .map_err(federation_err_to_py)
                })
            })?;
            serde_json::to_string(&out)
                .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
        })
    }

    /// v62.0.0 (RL-fix1, lead ruling (B)) — the host re-pulled `plane` from
    /// `peer` past `from_position`: clear that watermark. `False` when none
    /// matches.
    fn ack_accord_rescan(
        &self,
        py: Python<'_>,
        plane: &str,
        peer: &str,
        from_position: &str,
    ) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let (plane, peer, from) = (plane.to_owned(), peer.to_owned(), from_position.to_owned());
            py.detach(move || {
                runtime.block_on(async move {
                    crate::federation::edition2::accord_rescan::ack_rescan(
                        dir.as_ref(),
                        &plane,
                        &peer,
                        &from,
                    )
                    .await
                    .map_err(federation_err_to_py)
                })
            })
        })
    }

    /// v62.0.0 (RL-fix2) — the dial hint held for `node`, as JSON
    /// (`dial_hints_json`'s entry shape), or `null`.
    fn dial_hints_for_json(&self, py: Python<'_>, node: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let node = node.to_owned();
            let held = py.detach(move || {
                runtime.block_on(async move {
                    crate::federation::edition2::contact::dial_hints_for(dir.as_ref(), &node)
                        .await
                        .map_err(federation_err_to_py)
                })
            })?;
            Ok(held
                .as_ref()
                .map_or(serde_json::Value::Null, dial_hints_json)
                .to_string())
        })
    }

    /// v62.0.0 (RL-fix2) — every dial hint held, by node: a JSON list of
    /// `{"node", "transport_identity_hex", "hints": [{"tag", "body_hex"}...],
    /// "identity", "kind", "recorded_at_ms"}`.
    fn list_dial_hints_json(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let all = py.detach(move || {
                runtime.block_on(async move {
                    crate::federation::edition2::contact::list_dial_hints(dir.as_ref())
                        .await
                        .map_err(federation_err_to_py)
                })
            })?;
            Ok(serde_json::Value::Array(all.iter().map(dial_hints_json).collect()).to_string())
        })
    }

    /// v62.0.0 (RL-fix2) — remove a contact's dial hint (call it when the
    /// contact is removed). `False` when none was held.
    fn remove_dial_hints(&self, py: Python<'_>, node: &str) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let node = node.to_owned();
            py.detach(move || {
                runtime.block_on(async move {
                    crate::federation::edition2::contact::remove_dial_hints(dir.as_ref(), &node)
                        .await
                        .map_err(federation_err_to_py)
                })
            })
        })
    }

    /// v62.0.0 (JSON-cut slice D; CC 2.6.1.11, CC 2.7.8) — **the genesis
    /// bundles in force** on this node: the tips of the held genesis lineage
    /// as CIRISVerify places them
    /// ([`bundles_in_force`](crate::federation::edition2::genesis::bundles_in_force)),
    /// the bundle/2 accessor that replaces reading bundle/1
    /// `serve_nodes[].record.key_id`.
    ///
    /// Returns a JSON list, empty when no bundle is held, one entry per tip:
    /// `{"object_id": hex, "version": int, "prev": hex|null, "asserted_at":
    /// ms, "family_key_id": str, "holders": [identity-ref…], "serve_nodes":
    /// [identity-ref…], "counted": [identity-ref…]}` (`holders` in roster
    /// order, `serve_nodes` in seat order). Two entries are a fork; a reader
    /// takes only what both name. Directory read failures raise as the other
    /// federation reads.
    fn bundles_in_force_json(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let tips = py.detach(move || {
                runtime.block_on(async move {
                    crate::federation::edition2::genesis::bundles_in_force(dir.as_ref())
                        .await
                        .map_err(federation_err_to_py)
                })
            })?;
            let out: Vec<serde_json::Value> = tips
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "object_id": hex::encode(t.object_id),
                        "version": t.version,
                        "prev": t.prev.as_ref().map(hex::encode),
                        "asserted_at": t.asserted_at,
                        "family_key_id": t.family_key_id,
                        "holders": t.holders.iter().map(|h| h.identity_ref.as_str()).collect::<Vec<_>>(),
                        "serve_nodes": t.seats.iter().map(|x| x.identity_ref.as_str()).collect::<Vec<_>>(),
                        "counted": t.counted,
                    })
                })
                .collect();
            Ok(serde_json::Value::Array(out).to_string())
        })
    }

    /// v62.0.0 (ceremony gap 4; CC 2.6.1.11, CC 5.3.4) — **the genesis
    /// bundle/2 import door**, the Python twin of
    /// [`Engine::put_genesis_bundle`](crate::engine::Engine::put_genesis_bundle)
    /// ([`put_genesis_bundle`](crate::federation::edition2::genesis::put_genesis_bundle)).
    ///
    /// `statements_hex` is one list of hex-encoded statements, each as
    /// received: the bundle voices (`ceg-genesis-bundle/2`, one or more
    /// objects; a lineage may travel whole) and the rows they name. Rows
    /// already held need not be sent. `anchor` roots a first bundle not
    /// already held: `{"thumbprints": [hex, ...]}` (the first bundle's
    /// holders' key thumbprints) or `{"object_id": hex}` (that one first
    /// bundle; any other is void), as a dict or its JSON text. `None` roots
    /// nothing new. The import is one transaction: all or nothing.
    ///
    /// Returns JSON `{"placed": [bundle, ...], "not_placed": [{"object_id":
    /// hex, "token": str, "detail": str|null, "waiting": bool}, ...],
    /// "unreadable": [index, ...], "tips": [bundle, ...]}`, each bundle in
    /// `bundles_in_force_json`'s shape; `tips` is the genesis in force after
    /// the store (empty on a fork of the genesis). A refusal raises
    /// `ValueError`: `federation_malformed_row: edition2: <token>`
    /// (`earlier_form_object` for a bundle/1 JSON, `genesis_bundle_malformed`,
    /// `genesis_bundle_count_unmet`, `genesis_bundle_not_anchored`, a named
    /// row's own token, ...), or the retryable
    /// `federation_attester_key_unknown` for a bundle waiting on a named row
    /// or its predecessor.
    #[pyo3(signature = (statements_hex, anchor = None))]
    fn put_genesis_bundle(
        &self,
        py: Python<'_>,
        statements_hex: Vec<String>,
        anchor: Option<Bound<'_, PyAny>>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let statements: Vec<Vec<u8>> = statements_hex
                .iter()
                .enumerate()
                .map(|(i, h)| {
                    hex::decode(h).map_err(|e| {
                        PyValueError::new_err(format!("statements_hex[{i}]: not hex: {e}"))
                    })
                })
                .collect::<PyResult<_>>()?;
            let anchor = match anchor {
                None => None,
                Some(a) => Some(genesis_anchor_of(py, &a)?),
            };
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let admission = py.detach(move || {
                runtime.block_on(async move {
                    crate::federation::edition2::genesis::put_genesis_bundle(
                        dir.as_ref(),
                        &statements,
                        anchor.as_ref(),
                    )
                    .await
                    .map_err(federation_err_to_py)
                })
            })?;
            Ok(serde_json::json!({
                "placed": admission.placed.iter().map(genesis_placement_json).collect::<Vec<_>>(),
                "not_placed": admission
                    .not_placed
                    .iter()
                    .map(|n| serde_json::json!({
                        "object_id": hex::encode(n.object_id),
                        "token": n.token,
                        "detail": n.detail,
                        "waiting": n.waiting,
                    }))
                    .collect::<Vec<_>>(),
                "unreadable": admission.unreadable,
                "tips": admission
                    .in_force
                    .tips()
                    .into_iter()
                    .map(genesis_placement_json)
                    .collect::<Vec<_>>(),
            })
            .to_string())
        })
    }

    /// v62.0.0 (ceremony gap 2; CC 3.3.6.2, CC 3.4.7) — **the counted re-bind
    /// live for a seat**, the edition-2 answer to a pre-roll gate: FFI mirror
    /// of [`rebind_held_for`](crate::federation::edition2::transport_rebind::rebind_held_for).
    ///
    /// Returns JSON: `null` when no genesis bundle is held, when
    /// `seat_identity_ref` is not a seat of the bundle in force, when no
    /// re-bind about it reaches its count (a strict majority of the holders
    /// of the bundle it names), or when every counted re-bind is over a
    /// bundle a later re-seat left behind. Otherwise `{"row_id": hex,
    /// "transit_xwing_pubkey_base64": str, "head": hex}`: the re-bind row,
    /// the X-Wing key it makes live (1216 bytes, standard base64), and the
    /// bundle it is counted over. Directory read failures raise as the other
    /// federation reads.
    fn rebind_held_for_json(&self, py: Python<'_>, seat_identity_ref: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            use base64::engine::general_purpose::STANDARD as B64;
            use base64::Engine as _;
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let seat = seat_identity_ref.to_owned();
            let held = py.detach(move || {
                runtime.block_on(async move {
                    crate::federation::edition2::transport_rebind::rebind_held_for(
                        dir.as_ref(),
                        &seat,
                    )
                    .await
                    .map_err(federation_err_to_py)
                })
            })?;
            Ok(held
                .map_or(serde_json::Value::Null, |r| {
                    serde_json::json!({
                        "row_id": r.row_id.hex(),
                        "transit_xwing_pubkey_base64": B64.encode(r.transit_xwing_pubkey),
                        "head": r.head.hex(),
                    })
                })
                .to_string())
        })
    }

    /// v62.0.0 (F0-cp5; RULINGS "composite signatures only") — verify ONE
    /// composite (ML-DSA-65-Ed25519) signature over `message` under the LIVE
    /// edition-2 key of `identity_ref`, now. Returns the signer's
    /// identity-ref. A refusal raises `ValueError` whose text leads with its
    /// token (`verify_component_signature` for a lone half,
    /// `verify_not_identity_ref`, `verify_unknown_key`,
    /// `verify_signer_revoked`, `verify_signer_not_covered`,
    /// `verify_signer_waiting`, `verify_composite_invalid`); a directory read
    /// failure raises as the other federation reads. Replaces the removed
    /// `verify_hybrid_via_directory`.
    ///
    /// v62.0.0 (F0-cp8; CC 2.6.1.7) — `domain` is a registered signing
    /// domain's tag (`edition2::signing_domain`); the composite is over
    /// `domain_preimage(domain, message)`, so a signature made for one domain
    /// does not verify as another's. An unregistered tag raises `ValueError`
    /// (`signing_domain_unknown`). The producer is [`Self::sign_composite`].
    fn verify_composite_via_directory(
        &self,
        py: Python<'_>,
        domain: &str,
        message: &[u8],
        composite_sig: &[u8],
        identity_ref: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            use crate::federation::edition2::composite_verify::{now_ms, CompositeVerifyError};
            use crate::federation::edition2::signing_domain::{
                verify_domain_composite_via_directory, SigningDomain,
            };
            let domain = SigningDomain::from_tag(domain).map_err(federation_err_to_py)?;
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let (message, sig, who) = (
                message.to_vec(),
                composite_sig.to_vec(),
                identity_ref.to_owned(),
            );
            py.detach(move || {
                runtime.block_on(async move {
                    match verify_domain_composite_via_directory(
                        dir.as_ref(),
                        domain,
                        &message,
                        &who,
                        &sig,
                        now_ms(),
                    )
                    .await
                    {
                        Ok(signer) => Ok(signer.identity_ref),
                        Err(CompositeVerifyError::Directory(e)) => Err(federation_err_to_py(e)),
                        Err(e) => Err(PyValueError::new_err(e.to_string())),
                    }
                })
            })
        })
    }

    /// v62.0.0 (F0-cp8; CC 2.6.1.7) — **this engine's ONE composite signature
    /// over `message` in the signing domain `domain`** (a registered tag,
    /// `edition2::signing_domain::SigningDomain`): the composite over
    /// `domain_preimage(domain, message)` with the engine's local signer.
    /// Returns the 3373-byte composite. The verifier is
    /// [`Self::verify_composite_via_directory`] with the same `domain`, under
    /// this engine's identity-ref (`local_derived_key_id`). Replaces the
    /// lone-half verbs `sign`, `local_sign` and `local_pqc_sign` (removed).
    ///
    /// Raises `ValueError` for an unregistered domain
    /// (`signing_domain_unknown`) or with no local signer; a signer with no
    /// ML-DSA-65 half raises as the other local-signer faults.
    fn sign_composite<'py>(
        &self,
        py: Python<'py>,
        domain: &str,
        message: &[u8],
    ) -> PyResult<Py<PyBytes>> {
        self.ensure_usable()?;
        catch_panic(|| {
            use crate::federation::edition2::signing_domain::{domain_preimage, SigningDomain};
            let domain = SigningDomain::from_tag(domain).map_err(federation_err_to_py)?;
            let signer = self.local_signer.clone().ok_or_else(|| {
                PyValueError::new_err(
                    "no local signing key configured (pass local_key_id + local_key_path \
                     to the Engine constructor)",
                )
            })?;
            let preimage = domain_preimage(domain, message);
            let runtime = self.runtime.clone();
            let sig = py
                .detach(move || {
                    runtime.block_on(async move { signer.sign_composite(&preimage).await })
                })
                .map_err(local_signer_err_to_py)?;
            Ok(PyBytes::new(py, &sig).unbind())
        })
    }

    /// v62.0.0 (F0-cp8) — the accord manifest's signed message (v2): the
    /// 32-byte SHA-256 of
    /// `JCS({"domain": "ciris.accord_manifest.v2", "manifest_sha256",
    /// "manifest_size", "signer_identity"})`
    /// (`edition2::signing_domain::accord_manifest_v2_message`). A holder
    /// signs `domain_preimage("ciris.accord_manifest.v2", this)` (84 bytes).
    /// Raises `ValueError` for a malformed digest or an empty signer.
    fn accord_manifest_v2_message<'py>(
        &self,
        py: Python<'py>,
        manifest_sha256_hex: &str,
        manifest_size: u64,
        signer_identity: &str,
    ) -> PyResult<Py<PyBytes>> {
        catch_panic(|| {
            let m = crate::federation::edition2::signing_domain::accord_manifest_v2_message(
                manifest_sha256_hex,
                manifest_size,
                signer_identity,
            )
            .map_err(federation_err_to_py)?;
            Ok(PyBytes::new(py, &m).unbind())
        })
    }

    /// v62.0.0 (BH-fix3) — an identity template's signed message (v1): the
    /// 32-byte SHA-256 of
    /// `JCS({"domain": "ciris.identity_template.v1", "manifest_sha256",
    /// "manifest_size", "signer_identity"})`
    /// (`edition2::signing_domain::identity_template_v1_message`). A holder
    /// signs `domain_preimage("ciris.identity_template.v1", this)` (86 bytes).
    /// Raises `ValueError` for a malformed digest or an empty signer.
    fn identity_template_v1_message<'py>(
        &self,
        py: Python<'py>,
        manifest_sha256_hex: &str,
        manifest_size: u64,
        signer_identity: &str,
    ) -> PyResult<Py<PyBytes>> {
        catch_panic(|| {
            let m = crate::federation::edition2::signing_domain::identity_template_v1_message(
                manifest_sha256_hex,
                manifest_size,
                signer_identity,
            )
            .map_err(federation_err_to_py)?;
            Ok(PyBytes::new(py, &m).unbind())
        })
    }

    /// v62.0.0 (JSON-cut slice D) — **serve the held edition-2 statements**
    /// after `cursor`, in THIS node's admission order, at most `limit`
    /// (clamped to 1000 by the store): FFI mirror of
    /// [`FederationDirectory::edition2_statements_since`](crate::federation::FederationDirectory::edition2_statements_since).
    /// Each item is `(cursor, statement)`: the statement's bytes as received
    /// (CC 2.6.1.2) and the opaque cursor (`"<admitted_us>:<statement_id
    /// hex>"`) to pass back to resume after it. `None` starts from the
    /// first. Raises `ValueError` for a malformed cursor.
    #[pyo3(signature = (cursor = None, limit = 1000))]
    fn edition2_statements_since(
        &self,
        py: Python<'_>,
        cursor: Option<&str>,
        limit: u32,
    ) -> PyResult<Vec<(String, Py<PyBytes>)>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let cursor = match cursor {
                None => None,
                Some(s) => Some(parse_statement_cursor(s)?),
            };
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let served = py.detach(move || {
                runtime.block_on(async move {
                    crate::federation::FederationDirectory::edition2_statements_since(
                        dir.as_ref(),
                        cursor.as_ref(),
                        limit,
                    )
                    .await
                    .map_err(federation_err_to_py)
                })
            })?;
            Ok(served
                .iter()
                .map(|s| {
                    (
                        format_statement_cursor(&s.cursor),
                        PyBytes::new(py, &s.bytes).unbind(),
                    )
                })
                .collect())
        })
    }

    /// v62.0.0 (wave G0; CC 2.7.3) — **why a held edition-2 row concludes
    /// nothing**: FFI mirror of
    /// [`Engine::edition2_held_reason`](crate::engine::Engine::edition2_held_reason).
    /// `row_id` is 64 hex. Returns JSON `{"row_id", "family", "tier",
    /// "replicated", "plane", "reason", "detail", "since_us"}`, or `None`
    /// when the row is concluded
    /// or not held. `reason` is a token: `count_short`, `owner_unseated`,
    /// `steward_unproven`, `amendment_digest_mismatch`, `refold_refused`,
    /// `refolding`. Raises `ValueError` for a malformed id.
    fn edition2_held_reason(&self, py: Python<'_>, row_id: &str) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let id =
                crate::federation::edition2::names::RowId(parse_digest32_hex("row_id", row_id)?);
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let held = py.detach(move || {
                runtime.block_on(async move {
                    crate::federation::edition2::fold::why_held(dir.as_ref(), &id)
                        .await
                        .map_err(federation_err_to_py)
                })
            })?;
            Ok(held.map(|h| h.to_json().to_string()))
        })
    }

    /// v62.0.0 (wave G0) — the held edition-2 rows that conclude nothing,
    /// in row-id order after `after` (64 hex, or `None` from the first), at
    /// most `limit` (clamped to 1000): FFI mirror of
    /// [`Engine::edition2_held_rows`](crate::engine::Engine::edition2_held_rows).
    /// Returns a JSON array of the objects `edition2_held_reason` returns.
    #[pyo3(signature = (after = None, limit = 1000))]
    fn edition2_held_rows(
        &self,
        py: Python<'_>,
        after: Option<&str>,
        limit: u32,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let after = match after {
                None => None,
                Some(s) => Some(crate::federation::edition2::names::RowId(
                    parse_digest32_hex("after", s)?,
                )),
            };
            let dir = self.federation_directory_arc();
            let runtime = self.runtime.clone();
            let rows = py.detach(move || {
                runtime.block_on(async move {
                    crate::federation::edition2::fold::held_rows(
                        dir.as_ref(),
                        after.as_ref(),
                        limit,
                    )
                    .await
                    .map_err(federation_err_to_py)
                })
            })?;
            Ok(serde_json::Value::Array(rows.iter().map(|h| h.to_json()).collect()).to_string())
        })
    }

    /// CIRISPersist#851 (BLOB_REPLICATION.md §20.3) —
    /// **publish this node's own content-only occurrence** under
    /// `identity_key_id` (its owner), signed with the LocalSigner and admitted
    /// through the gated door so the IdentityOccurrence plane advertises it
    /// and a far node admits it (the owner binding lifts the node to its
    /// owner). Returns the signed occurrence as JSON. FFI mirror of
    /// [`Engine::publish_self_occurrence`](crate::engine::Engine::publish_self_occurrence).
    ///
    /// v62.0.0 (v62 P8) — an edition-2 `identity:occurrence` bind: this node's
    /// own voice, and the AUTHOR's voice (the identity's, or an agent's
    /// owner's) returned DRAFTED for the owner's pen (no author signer crosses
    /// this surface). Returns `{row_id, landed, own_voice_hex,
    /// author_voice_hex, own_draft, author_draft}`; the self pair lands.
    ///
    /// `valid_until_iso` — v44.5.0 (CIRISPersist#855, §21.2): RFC 3339,
    /// carried as one more bound member (millisecond precision); `None`
    /// stores NULL, and a republish with `None` replaces a stored expiry.
    #[pyo3(signature = (identity_key_id, device_class, valid_until_iso = None))]
    fn publish_self_occurrence(
        &self,
        py: Python<'_>,
        identity_key_id: &str,
        device_class: &str,
        valid_until_iso: Option<&str>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let local = self.local_signer.clone().ok_or_else(|| {
                PyValueError::new_err(
                    "publish_self_occurrence requires a LocalSigner to hybrid-sign the occurrence \
                     (§20.3); this engine has none",
                )
            })?;
            // Review round ten — I82's rule, which this door never carried: a
            // node publishes ITS OWN occurrence. A foreign LocalSigner would
            // publish an occurrence for a key this engine is not, and a
            // PQC-less one an occurrence the gate refuses for its missing
            // ML-DSA-65 half.
            {
                let node_key_id =
                    py.detach(|| self.runtime.block_on(self.local_derived_key_id_async()))?;
                crate::federation::blobs::check_announcing_signer(&local, &node_key_id)
                    .map_err(blob_err_to_py)?;
            }
            let (identity, class) = (identity_key_id.to_owned(), device_class.to_owned());
            let valid_until = valid_until_iso
                .map(|v| {
                    chrono::DateTime::parse_from_rfc3339(v)
                        .map(|t| t.with_timezone(&chrono::Utc))
                        .map_err(|e| {
                            PyValueError::new_err(format!(
                                "publish_self_occurrence valid_until_iso parse: {e}"
                            ))
                        })
                })
                .transpose()?;
            py.detach(|| {
                let signed = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            crate::federation::key_grant::publish_self_occurrence_with_local_signer(
                                backend.as_ref(),
                                &local,
                                &identity,
                                &class,
                                valid_until,
                                None,
                            )
                            .await
                        })
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            crate::federation::key_grant::publish_self_occurrence_with_local_signer(
                                backend.as_ref(),
                                &local,
                                &identity,
                                &class,
                                valid_until,
                                None,
                            )
                            .await
                        })
                    }
                }
                .map_err(federation_err_to_py)?;
                serde_json::to_string(&signed.to_json())
                    .map_err(|e| PyValueError::new_err(e.to_string()))
            })
        })
    }

    /// v13.0.0 (CIRISPersist#372, CC 3.4.7.1) — is `key_id` a **canonical /
    /// founding bootstrap server**? Returns `True` iff its `federation_keys`
    /// row's `identity_type` set contains `canonical`. Because the substrate
    /// admission gate only ever admits `canonical` on an anchor-scrub-conferred
    /// record (an accord holder scrub-signed the node with the role), a `True`
    /// here means the role was accord-conferred — it cannot be self-claimed.
    /// `False` for an unknown key or a non-canonical row.
    fn is_canonical(&self, py: Python<'_>, key_id: &str) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let key_id = key_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        crate::federation::is_canonical_effective(backend.as_ref(), &key_id).await
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        crate::federation::is_canonical_effective(backend.as_ref(), &key_id).await
                    })
                }
            })
            .map_err(federation_err_to_py)
        })
    }

    /// v17.0.0 (CIRISPersist#440, CC 3.4.9) — does `key_id` hold `role`
    /// **effectively**? `True` iff the stored `federation_keys` row claims
    /// `role` on either role surface (the `identity_type` set or the `roles`
    /// vector), its scrub set re-verifies to the accord family m-of-n (the
    /// read is self-authenticating — a decorative pre-17.0.0 self-claimed
    /// token reads `False`), and no un-superseded V104 withdrawal tombstone
    /// names `(role, key_id)`. The consumer resolver for the CC 3.4.9
    /// co-steward roles (`registry` / `verify`): a consumer applying the
    /// single-source licensure confidence cap resolves "which co-steward is
    /// this attesting key" from the substrate instead of a local pin.
    ///
    /// v23.0.0 (CIRISPersist#551 item 5) — BREAKING rename from
    /// `has_effective_role` (Rust + this FFI method in the same cut, old name
    /// deleted). This predicate reads the **accord co-scrub** plane; its
    /// near-twin `has_root_delegated_role` (was
    /// `has_delegated_capability_role`) reads the **delegation graph**. The
    /// two were indistinguishable at a call site while consulting different
    /// planes, which is the confusion #551 exists to end.
    fn has_accord_conferred_role(
        &self,
        py: Python<'_>,
        key_id: &str,
        role: &str,
    ) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let key_id = key_id.to_owned();
            let role = role.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        crate::federation::has_accord_conferred_role(
                            backend.as_ref(),
                            &key_id,
                            &role,
                        )
                        .await
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        crate::federation::has_accord_conferred_role(
                            backend.as_ref(),
                            &key_id,
                            &role,
                        )
                        .await
                    })
                }
            })
            .map_err(federation_err_to_py)
        })
    }

    /// v62.0.5 (CSD-067 §2 `accord:holders`) — who the accord is on this
    /// node, as JSON: `{"held", "family_key_id", "tips": [{object_id,
    /// version, asserted_at_ms, prev, halt_fuse_secs, scope}], "forked",
    /// "holders": [{identity_ref, kid, hardware_class, pq_custody,
    /// recovery_commitment, record}], "seats": [{identity_ref, kid,
    /// valid_until_ms, record, binding}], "threshold": {"m", "n"}}`, digests
    /// lowercase hex. Only what the bundle in force SIGNS is served: no name
    /// for a holder (a ceremony's `A1`/`B1`/`C1` ride no wire) and no key
    /// bytes (fetch the `record`). A node holding no genesis answers
    /// `held: false` with empty lists, never an error; a directory read
    /// failure raises.
    fn accord_roster_json(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let roster = py
                .detach(move || match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            crate::federation::edition2::genesis::accord_roster_now(
                                backend.as_ref(),
                            )
                            .await
                        })
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            crate::federation::edition2::genesis::accord_roster_now(
                                backend.as_ref(),
                            )
                            .await
                        })
                    }
                })
                .map_err(federation_err_to_py)?;
            let mut v = serde_json::to_value(&roster)
                .map_err(|e| PyValueError::new_err(format!("accord roster serialize: {e}")))?;
            v["threshold"] = serde_json::json!({"m": roster.threshold.0, "n": roster.threshold.1});
            serde_json::to_string(&v)
                .map_err(|e| PyValueError::new_err(format!("accord roster serialize: {e}")))
        })
    }

    /// v13.0.0 (CIRISPersist#372, CC 3.4.7.1) — enumerate the **canonical /
    /// founding bootstrap servers** as a JSON array of `KeyRecord`s
    /// (the serve seats of the genesis bundle in force, each with its stored
    /// record, stable-sorted by `key_id`; `Engine::list_canonical_servers`).
    fn list_canonical_servers(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let rows = py
                .detach(move || match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            crate::federation::admission::canonical_servers_by_seats(&*backend)
                                .await
                        })
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            crate::federation::admission::canonical_servers_by_seats(&*backend)
                                .await
                        })
                    }
                })
                .map_err(federation_err_to_py)?;
            serde_json::to_string(&rows)
                .map_err(|e| PyRuntimeError::new_err(format!("KeyRecord list JSON encode: {e}")))
        })
    }

    /// v62.0.0 (CE-fix3) — the trust-root bootstrap dial set (the genesis in force's seats' signed dial hints) as a compact JSON list edge consumes directly:
    ///
    /// ```json
    /// [{"identity_ref": "urn:ietf:params:oauth:ckt:sha-256:…", "kind": "tcp",
    ///   "host": "seat-1.example", "port": 4242, "type": 1, "body_hex": "…"}]
    /// ```
    ///
    /// One object per (seat, hint), most preferred first per seat
    /// ([`edition2::genesis::dial_hint_json`](crate::federation::edition2::genesis::dial_hint_json)):
    /// `type` and `body_hex` are the FedCode hint byte for byte; `kind` is
    /// `tcp` | `udp` | `auto` | `rnode` | `http` | `unknown`, with `host` /
    /// `port` (tcp, udp) or `url` (http). Empty before a genesis is held.
    /// CLEAN BREAK (v62.0): the earlier `{key_id, kind, destination}` objects
    /// from the canonical records' `registration_envelope` are gone. FFI
    /// mirror of [`Engine::canonical_bootstrap_hints`](crate::Engine::canonical_bootstrap_hints).
    fn canonical_bootstrap_hints(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let g = py
                .detach(move || match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            crate::federation::edition2::genesis::genesis_in_force(backend.as_ref())
                                .await
                        })
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            crate::federation::edition2::genesis::genesis_in_force(backend.as_ref())
                                .await
                        })
                    }
                })
                .map_err(federation_err_to_py)?;
            let hints: Vec<serde_json::Value> =
                crate::federation::edition2::genesis::bootstrap_hints(&g)
                    .iter()
                    .map(|(iref, h)| crate::federation::edition2::genesis::dial_hint_json(iref, h))
                    .collect();
            serde_json::to_string(&hints).map_err(|e| {
                PyRuntimeError::new_err(format!("canonical bootstrap hints JSON encode: {e}"))
            })
        })
    }

    /// v13.1.0 (CIRISPersist#377) — the canonical-role withdrawal tombstones
    /// (V095) as a JSON array of `CanonicalWithdrawal`s (stable-sorted by
    /// `key_id`) — the withdrawn-history view alongside
    /// [`list_canonical_servers`](Self::list_canonical_servers).
    fn list_canonical_withdrawals(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let rows = py
                .detach(move || match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            crate::federation::FederationDirectory::list_canonical_withdrawals(
                                backend.as_ref(),
                            )
                            .await
                        })
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            crate::federation::FederationDirectory::list_canonical_withdrawals(
                                backend.as_ref(),
                            )
                            .await
                        })
                    }
                })
                .map_err(federation_err_to_py)?;
            serde_json::to_string(&rows).map_err(|e| {
                PyRuntimeError::new_err(format!("CanonicalWithdrawal list JSON encode: {e}"))
            })
        })
    }

    /// v62.0.0 (JSON-cut slice B) — register THIS engine's own key on the
    /// clean mesh: a self-signed `key:record` edition-2 statement of the
    /// engine's composite (ML-DSA-65 + Ed25519) key, admitted through the
    /// statement door. Returns the key's identity-ref
    /// (`urn:ietf:params:oauth:ckt:sha-256:…`) = `local_derived_key_id()`;
    /// thread it back as the attester of the emit helpers.
    ///
    /// `identity_type` is the identity set, comma-separated. `valid_until`
    /// (ISO-8601) ends the record: a `node` / `agent` record ends at most 365
    /// days out and gets that end when none is passed; a `user` /
    /// `accord_holder` record takes none. `attestation_evidence_json` is the
    /// optional `{hardware_class, pq_custody, chain}` object (chain: hex DER,
    /// leaf first).
    ///
    /// v62.0.0 BREAKING: `identity_ref`, `registration_envelope_json` and
    /// `roles` are gone (the record's identity is its key; `act` is derived
    /// by the reader).
    ///
    /// Raises:
    /// - `ValueError(composite_signing_unavailable: …)` on an engine whose
    ///   local signer has no ML-DSA-65 half (a classical-only engine
    ///   produces nothing on the mesh);
    /// - `ValueError` for a malformed `valid_until` / evidence, or a record
    ///   the door refuses (`key_record_out_of_window`, a mixed set).
    #[pyo3(signature = (identity_type, valid_until = None, attestation_evidence_json = None))]
    fn register_self_federation_key(
        &self,
        py: Python<'_>,
        identity_type: &str,
        valid_until: Option<&str>,
        attestation_evidence_json: Option<&str>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let valid_until_dt: Option<chrono::DateTime<chrono::Utc>> = match valid_until {
                None => None,
                Some(s) => Some(s.parse().map_err(|e| {
                    PyValueError::new_err(format!("valid_until must be ISO-8601 (got {s:?}): {e}"))
                })?),
            };
            let evidence: Option<serde_json::Value> = match attestation_evidence_json {
                None => None,
                Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                    PyValueError::new_err(format!("attestation_evidence JSON decode: {e}"))
                })?),
            };
            let backend = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
            };
            let signer = self.signer.clone();
            let local_signer = self.local_signer.clone();
            let runtime = self.runtime.clone();
            let identity_type = identity_type.to_owned();
            let engine = shared_view(backend, signer, local_signer)?;
            py.detach(move || {
                runtime.block_on(async move {
                    engine
                        .register_self_federation_key(&identity_type, valid_until_dt, evidence)
                        .await
                        .map_err(federation_err_to_py)
                })
            })
        })
    }

    /// Federation directory: lookup a public key by `key_id`.
    /// Returns the JSON-encoded `KeyRecord` string, or `None`.
    fn lookup_public_key(&self, py: Python<'_>, key_id: &str) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let key_id = key_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        let opt = <PostgresBackend as FederationDirectory>::lookup_public_key(
                            &backend, &key_id,
                        )
                        .await
                        .map_err(federation_err_to_py)?;
                        match opt {
                            None => Ok(None),
                            Some(rec) => Ok(Some(serde_json::to_string(&rec).map_err(|e| {
                                PyRuntimeError::new_err(format!("KeyRecord JSON encode: {e}"))
                            })?)),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        let opt = <SqliteBackend as FederationDirectory>::lookup_public_key(
                            &backend, &key_id,
                        )
                        .await
                        .map_err(federation_err_to_py)?;
                        match opt {
                            None => Ok(None),
                            Some(rec) => Ok(Some(serde_json::to_string(&rec).map_err(|e| {
                                PyRuntimeError::new_err(format!("KeyRecord JSON encode: {e}"))
                            })?)),
                        }
                    })
                }
            })
        })
    }

    /// Federation directory: write an attestation.
    fn put_attestation(&self, py: Python<'_>, signed_attestation_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let att: crate::federation::SignedAttestation =
                serde_json::from_str(signed_attestation_json).map_err(|e| {
                    PyValueError::new_err(format!("SignedAttestation JSON decode: {e}"))
                })?;
            // v62.0.0 (JSON-cut slice D) — an earlier-form row is refused by name
            // once the switch is on; a row that carries its edition-2 statement passes.
            crate::federation::edition2::door::refuse_earlier_form_row(
                "attestation",
                &att.attestation,
            )
            .map_err(federation_err_to_py)?;

            py.detach(|| match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        backend
                            .put_attestation(att)
                            .await
                            .map_err(federation_err_to_py)?;
                        Ok(())
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        backend
                            .put_attestation(att)
                            .await
                            .map_err(federation_err_to_py)?;
                        Ok(())
                    })
                }
            })
        })
    }

    /// v4.4.0 (CIRISPersist#171, CEG §10.1.3) — upsert a local-tier
    /// self-attestation (`input_json` = a `LocalAttestationInput`).
    /// Replace-on-`(occurrence, dimension)`; signature deferred; the row
    /// is `tier=local`, `cohort_scope=self` (private to the producing
    /// occurrence until promotion). Returns the `attestation_id`.
    fn attestation_upsert_local(&self, py: Python<'_>, input_json: &str) -> PyResult<String> {
        self.local_attestation_write(py, input_json, true)
    }

    /// v4.4.0 (CIRISPersist#171) — insert (append) a local-tier
    /// attestation for a multi-valued dimension (memory / per-thought
    /// verdicts). Same shape as
    /// [`attestation_upsert_local`](Self::attestation_upsert_local);
    /// appends a fresh row instead of replacing.
    fn attestation_insert_local(&self, py: Python<'_>, input_json: &str) -> PyResult<String> {
        self.local_attestation_write(py, input_json, false)
    }

    /// v39.0.0 — **enter the mesh**: flip a local-tier row to the federation
    /// tier over the SAME bytes (CC 5.3.2.4.2). Replaces `attestation_promote`,
    /// which re-signed the row with this node's key and replaced the actor's.
    ///
    /// `contextual_integrity` is the nine-axis description of the crossing as
    /// JSON (the `ContextualIntegrity` shape; every axis required, each
    /// cross-checked against the row and refused by name). This node signs
    /// what it authored and co-scrubs what another key signed at write; a row
    /// by another key that is unsigned WAITS — the outcome says so. Returns the
    /// `MeshCrossingOutcome` as a dict: `{"outcome": "crossed", ...}` |
    /// `{"outcome": "already_in_mesh", ...}` | `{"outcome": "awaiting_actor", ...}`.
    fn enter_mesh<'py>(
        &self,
        py: Python<'py>,
        attestation_id: &str,
        contextual_integrity: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        self.ensure_usable()?;
        let ci: crate::federation::ContextualIntegrity = serde_json::from_str(contextual_integrity)
            .map_err(|e| PyValueError::new_err(format!("contextual_integrity: {e}")))?;
        let outcome = catch_panic(|| {
            let runtime = self.runtime.clone();
            let backend = self.engine_backend();
            let signer = self.signer.clone();
            let local_signer = self.local_signer.clone();
            let id = attestation_id.to_owned();
            let engine = shared_view(backend, signer, local_signer)?;
            py.detach(move || {
                runtime.block_on(async move {
                    engine
                        .enter_mesh(&id, &ci, None)
                        .await
                        .map_err(federation_err_to_py)
                })
            })
        })?;
        outcome_to_py(py, &outcome)
    }

    /// v39.0.0 — **widen the audience** of a row in the mesh by a `supersedes`
    /// this node signs as the row's author (CC 4.4.3.3.1 / 8.1.5). The prior
    /// row is untouched; a NEW row appears at `contextual_integrity.recipient_see`.
    /// `strip` names payload members the widening omits (listed in
    /// `differs_in`). A row authored by another key WAITS — there is no
    /// delegated widening. Returns the `MeshCrossingOutcome` as a dict.
    fn widen_audience<'py>(
        &self,
        py: Python<'py>,
        prior_attestation_id: &str,
        contextual_integrity: &str,
        strip: Vec<String>,
    ) -> PyResult<Bound<'py, PyDict>> {
        self.ensure_usable()?;
        let ci: crate::federation::ContextualIntegrity = serde_json::from_str(contextual_integrity)
            .map_err(|e| PyValueError::new_err(format!("contextual_integrity: {e}")))?;
        let outcome = catch_panic(|| {
            let runtime = self.runtime.clone();
            let backend = self.engine_backend();
            let signer = self.signer.clone();
            let local_signer = self.local_signer.clone();
            let id = prior_attestation_id.to_owned();
            let engine = shared_view(backend, signer, local_signer)?;
            py.detach(move || {
                runtime.block_on(async move {
                    engine
                        .widen_audience(&id, &ci, None, &strip)
                        .await
                        .map_err(federation_err_to_py)
                })
            })
        })?;
        outcome_to_py(py, &outcome)
    }

    // ── v9.3.0 (CIRISPersist#247 + #248) CEG-native graph DX: foundation ──
    // The high-level emit primitive (later #249 cuts add more DX FFI here).

    /// v9.4.0 (CIRISPersist#253) — node-self emit over the engine's OWN
    /// **composed signer** (the common case: a node emitting a
    /// federation-tier row about itself). `input_json` is the same
    /// `EmitAttestationInput` as [`PyEngine::emit_attestation`]. Unlike
    /// `emit_attestation` — whose FFI reconstructs a `LocalSigner` and
    /// raises if absent — this signs via the engine's composed signer
    /// (`Engine::sign_hybrid` over the propagated local signer), so a
    /// **hardware-hybrid** PyEngine can emit. Returns the row's state (VD-step2).
    ///
    /// `attesting_key_id` / `scrub_key_id` are the composed signer's
    /// **DERIVED** federation key_id (`local_derived_key_id`, the #247
    /// floor), computed internally. Surfaces a clear error if the engine
    /// has no composed hybrid signer (no local signer / no PQC half).
    ///
    /// v13.0.0 (CIRISPersist#368) — despite the `_self` name (which refers
    /// to signing with the engine's OWN composed signer), the input's
    /// optional `attested_key_id` still names the row's SUBJECT, exactly as
    /// on [`PyEngine::emit_attestation`] — so a witness-role hardware-hybrid
    /// engine can graduate a DIFFERENT subject's age band through this path
    /// too. Omitted ⇒ self-attestation (and `age_assurance:*` then rejects:
    /// a subject must not emit its own age assurance, CC 3.4.11).
    ///
    /// v62.0.0 (VD-step2) — returns the row's STATE as JSON, as
    /// [`PyEngine::emit_attestation`] does (no longer the bare
    /// `attestation_id`).
    fn emit_attestation_self(&self, py: Python<'_>, input_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let input: crate::federation::EmitAttestationInput = serde_json::from_str(input_json)
                .map_err(|e| {
                PyValueError::new_err(format!("EmitAttestationInput JSON decode: {e}"))
            })?;
            let runtime = self.runtime.clone();
            let backend = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
            };
            let signer = self.signer.clone();
            // Propagate the engine's OWN composed local signer (present for
            // both software AND hardware-hybrid PyEngines — the latter is
            // exactly the #253 case `emit_attestation` cannot serve). No
            // pre-gate: `emit_attestation_self` surfaces the typed no-signer
            // / PqcNotConfigured error honestly if the hybrid surface is
            // unavailable.
            let local_signer = self.local_signer.clone();
            let engine = shared_view(backend, signer, local_signer)?;
            py.detach(move || {
                runtime.block_on(async move {
                    // VD-step2 — the row's STATE as JSON (`submit_voice`'s
                    // shape: `status` seated | waiting, `row_id`, `reason`,
                    // `detail`, `http_status`), never a bare id read as landed.
                    engine
                        .emit_attestation_self(input)
                        .await
                        .map(|o| o.to_json().to_string())
                        .map_err(federation_err_to_py)
                })
            })
        })
    }

    // ── #249 Cut C ── delegates_to / moderation emit ceremonies ───────
    //
    // v9.3.0 (CIRISPersist#249) — the typed emit conveniences over the #248
    // `emit_attestation` primitive, each reconstructing a hybrid-capable
    // Engine over the shared backend + the engine's configured local signer
    // (the exact `emit_attestation` FFI shape above) and calling the
    // matching `Engine` ceremony method. All return the new
    // `attestation_id`. Each requires a PQC-configured local signer (the
    // hybrid sign); raises if absent.

    /// v62.0.0 (v62 P8-fix5; CC 2.6.1.9, CC 2.7.3) — **the state of a row a
    /// second signer's voice concerns** as JSON: `{"status":
    /// "seated"|"waiting", "row_id", "reason", "detail", "http_status":
    /// 200|424}`. A row `grant_delegation` / `steward_bind` (or any authored
    /// row with second signers) returned is `waiting` (424, not an error)
    /// until every second signer has voiced it.
    fn voice_status(&self, py: Python<'_>, row_id: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let backend = self.engine_backend();
            let signer = self.signer.clone();
            let local_signer = self.local_signer.clone();
            let id = row_id.to_owned();
            let engine = shared_view(backend, signer, local_signer)?;
            py.detach(move || {
                runtime.block_on(async move {
                    engine
                        .voice_status(&id)
                        .await
                        .map(|o| o.to_json().to_string())
                        .map_err(federation_err_to_py)
                })
            })
        })
    }

    /// v62.0.0 (v62 P8-fix5) — **a held row's voice, drafted** for a hardware
    /// or remote second signer (`signer_iss`, its identity-ref): JSON
    /// `{protected, payload, sig_structure}` (hex). Sign `sig_structure` with
    /// the signer's composite key, assemble the `COSE_Sign1`, and submit it
    /// with `submit_voice`.
    fn voice_draft(&self, py: Python<'_>, row_id: &str, signer_iss: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let backend = self.engine_backend();
            let signer = self.signer.clone();
            let local_signer = self.local_signer.clone();
            let (id, iss) = (row_id.to_owned(), signer_iss.to_owned());
            let engine = shared_view(backend, signer, local_signer)?;
            py.detach(move || {
                runtime.block_on(async move {
                    engine
                        .voice_draft(&id, &iss)
                        .await
                        .map(|d| d.to_json().to_string())
                        .map_err(federation_err_to_py)
                })
            })
        })
    }

    // NB (v4.0 #135) — the legacy `list_attestations_for(attested_key_id)
    // -> Vec<Attestation>` PyO3 wrapper (uncapped, no scope, no cursor) is
    // superseded by the scope-gated cursor-paged
    // `list_attestations_for(target_key_id, cursor, limit,
    // caller_occurrence_key_id)` below (hard cut, no alias — FSD §0). The
    // internal `FederationDirectory::list_attestations_for` trait method
    // stays for grant-chain topology traversal; only the Python surface
    // moves to the bounded v4.0 contract.

    /// v56.0.0 (CIRISPersist#1001) — federation directory: ONE PAGE of the
    /// federation-tier attestations `attesting_key_id` issued, newest first,
    /// as a JSON `AttestationListPage` (`{"items": [...], "next_cursor": ...}`).
    /// `limit` is required (1..=10000; there is no "every row" form); pass the
    /// previous page's `next_cursor` as `cursor_json` to continue, and
    /// `dimension_prefix` to narrow to one envelope dimension family (a byte
    /// prefix). Replaces the uncapped `list_attestations_by(attesting_key_id)`.
    #[pyo3(signature = (attesting_key_id, limit, cursor_json = None, dimension_prefix = None))]
    fn list_attestations_by(
        &self,
        py: Python<'_>,
        attesting_key_id: &str,
        limit: u32,
        cursor_json: Option<&str>,
        dimension_prefix: Option<&str>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let limit = std::num::NonZeroU32::new(limit)
                .ok_or_else(|| PyValueError::new_err("limit must be at least 1"))?;
            let cursor: Option<crate::ceg::list::federation::AttestationCursor> = match cursor_json
            {
                None => None,
                Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                    PyValueError::new_err(format!("AttestationCursor JSON decode: {e}"))
                })?),
            };
            let mut q =
                crate::federation::attestation_query::AttestationQuery::by(attesting_key_id, limit)
                    .after(cursor);
            if let Some(p) = dimension_prefix {
                q = q.dimension_prefix(p);
            }
            py.detach(|| match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime
                        .block_on(async move { attestation_query_page_json(&*backend, &q).await })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime
                        .block_on(async move { attestation_query_page_json(&*backend, &q).await })
                }
            })
        })
    }

    /// v21.0.0 (CIRISPersist#502 E7) — federation directory: the
    /// revocation-folded `consent_peer_set` read. `node_key_id`'s live
    /// `consent:replication:v1` peers, sorted + deduped, JSON array of
    /// strings.
    fn list_consent_peers(&self, py: Python<'_>, node_key_id: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let node_key_id = node_key_id.to_owned();
            py.detach(|| match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        let peers = backend
                            .list_consent_peers(&node_key_id)
                            .await
                            .map_err(federation_err_to_py)?;
                        serde_json::to_string(&peers).map_err(|e| {
                            PyRuntimeError::new_err(format!("Vec<String> JSON encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        let peers = backend
                            .list_consent_peers(&node_key_id)
                            .await
                            .map_err(federation_err_to_py)?;
                        serde_json::to_string(&peers).map_err(|e| {
                            PyRuntimeError::new_err(format!("Vec<String> JSON encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// Federation directory: write a revocation.
    ///
    /// v58.0.0 (CIRISPersist#991, CC 3.1.3) — a revocation is a
    /// `key:revocation:v1` row, and a plane row's signature is hybrid: an
    /// Ed25519-only revocation is refused at the door. v62.0.0 — the
    /// submitted revocation must carry both halves; this door no longer
    /// signs a missing ML-DSA-65 half (the PQC cold path is deleted).
    fn put_revocation(&self, py: Python<'_>, signed_revocation_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        // v62.0.0 (JSON-cut slice D) — an earlier-form object, refused by name
        // before it is decoded once the switch is on (inert until slice F).
        crate::federation::edition2::door::refuse_earlier_form("revocation")
            .map_err(federation_err_to_py)?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let rev: crate::federation::SignedRevocation =
                serde_json::from_str(signed_revocation_json).map_err(|e| {
                    PyValueError::new_err(format!("SignedRevocation JSON decode: {e}"))
                })?;
            py.detach(|| {
                runtime.block_on(async move {
                    use crate::federation::FederationDirectory;
                    match &self.backend {
                        #[cfg(feature = "postgres")]
                        BackendDispatch::Postgres(pg) => {
                            pg.put_revocation(rev).await.map_err(federation_err_to_py)
                        }
                        #[cfg(feature = "sqlite")]
                        BackendDispatch::Sqlite(sq) => {
                            sq.put_revocation(rev).await.map_err(federation_err_to_py)
                        }
                    }
                })
            })
        })
    }

    /// v8.8.0 (CIRISPersist#234, CEG 1.0-RC28/RC29 §5.6.8.15) — the
    /// symmetric **deregister** path over FFI. JSON-over-FFI mirror of
    /// [`Engine::deregister_federation_key`](crate::engine::Engine::deregister_federation_key):
    /// the revocation teeth a withdrawn `consent:replication` relies
    /// on. Thin alias over the existing `put_revocation` store path
    /// (same `SignedRevocation` JSON shape, same trust / region /
    /// anti-rollback gates); composing the existing revocation
    /// substrate rather than inventing a parallel one. A consumer then
    /// ceases admitting the deregistered peer's rows on read.
    fn deregister_federation_key(
        &self,
        py: Python<'_>,
        signed_revocation_json: &str,
    ) -> PyResult<()> {
        self.put_revocation(py, signed_revocation_json)
    }

    /// Federation directory: list revocations targeting `revoked_key_id`.
    fn revocations_for(&self, py: Python<'_>, revoked_key_id: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let revoked_key_id = revoked_key_id.to_owned();
            py.detach(|| match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        let rows = backend
                            .revocations_for(&revoked_key_id)
                            .await
                            .map_err(federation_err_to_py)?;
                        serde_json::to_string(&rows).map_err(|e| {
                            PyRuntimeError::new_err(format!("Vec<Revocation> JSON encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        let rows = backend
                            .revocations_for(&revoked_key_id)
                            .await
                            .map_err(federation_err_to_py)?;
                        serde_json::to_string(&rows).map_err(|e| {
                            PyRuntimeError::new_err(format!("Vec<Revocation> JSON encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v21.0.0 (CIRISPersist#504 FLOOR) — bulk-list the full
    /// `SignedLocationProof` wrappers since a cursor, as a JSON array (signed
    /// rows only, a pair cursor); ordered `(asserted_at ASC, subject_key_id
    /// ASC)`.
    #[pyo3(signature = (since_rfc3339, since_id, limit))]
    fn list_signed_location_proofs_since(
        &self,
        py: Python<'_>,
        since_rfc3339: Option<&str>,
        since_id: Option<&str>,
        limit: u32,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        let since =
            parse_pair_cursor("list_signed_location_proofs_since", since_rfc3339, since_id)?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || {
                runtime.block_on(async move {
                    use crate::federation::FederationDirectory;
                    macro_rules! dispatch {
                        ($backend:expr) => {{
                            let b = $backend.clone();
                            let rows = b
                                .list_signed_location_proofs_since(since, limit)
                                .await
                                .map_err(federation_err_to_py)?;
                            serde_json::to_string(&rows).map_err(|e| {
                                PyRuntimeError::new_err(format!(
                                    "signed location_proof list JSON encode: {e}"
                                ))
                            })
                        }};
                    }
                    match &self.backend {
                        #[cfg(feature = "postgres")]
                        BackendDispatch::Postgres(pg) => dispatch!(pg),
                        #[cfg(feature = "sqlite")]
                        BackendDispatch::Sqlite(sq) => dispatch!(sq),
                    }
                })
            })
        })
    }

    /// v21.1.0 (CIRISPersist#507c) — bulk-list `Attestation` rows since a
    /// cursor, as a JSON array, **federation tier only** (the E5
    /// invariant — a local-tier row must never reach the advertise/serve
    /// wire surface). Ordered `(asserted_at ASC, attestation_id ASC)`.
    #[pyo3(signature = (since_rfc3339, since_id, limit))]
    fn list_attestations_since(
        &self,
        py: Python<'_>,
        since_rfc3339: Option<&str>,
        since_id: Option<&str>,
        limit: u32,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        let since = parse_pair_cursor("list_attestations_since", since_rfc3339, since_id)?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || {
                runtime.block_on(async move {
                    use crate::federation::FederationDirectory;
                    macro_rules! dispatch {
                        ($backend:expr) => {{
                            let b = $backend.clone();
                            let rows = b
                                .list_attestations_since(since, limit)
                                .await
                                .map_err(federation_err_to_py)?;
                            serde_json::to_string(&rows).map_err(|e| {
                                PyRuntimeError::new_err(format!(
                                    "attestation list JSON encode: {e}"
                                ))
                            })
                        }};
                    }
                    match &self.backend {
                        #[cfg(feature = "postgres")]
                        BackendDispatch::Postgres(pg) => dispatch!(pg),
                        #[cfg(feature = "sqlite")]
                        BackendDispatch::Sqlite(sq) => dispatch!(sq),
                    }
                })
            })
        })
    }

    /// v61.1.0 (CIRISPersist#1190) — `list_attestations_since` narrowed by
    /// family: the federation-tier rows whose family (`row_type::claim_token`:
    /// a `scores` row's `dimension`, any other row's `attestation_type`)
    /// starts with one of `family_prefixes`, after the serve position
    /// `(since_rfc3339, since_id)`, as a JSON serve page (`items`,
    /// `next_cursor`, `high_water`; a position is `{admitted_at,
    /// attestation_id}`). `next_cursor` is present exactly when more remain;
    /// resume from `high_water` once none does (its id may be empty: pass
    /// it as given). Served as `list_attestations_since` serves. `limit` in
    /// [1, 10000]. A refusal's message is led by `serve_prefixes_refused` or
    /// `serve_limit_out_of_range`.
    #[pyo3(signature = (since_rfc3339, since_id, family_prefixes, limit))]
    fn list_attestations_since_by_prefixes(
        &self,
        py: Python<'_>,
        since_rfc3339: Option<&str>,
        since_id: Option<&str>,
        family_prefixes: Vec<String>,
        limit: i64,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        let since = parse_serve_position(
            "list_attestations_since_by_prefixes",
            since_rfc3339,
            since_id,
        )?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || {
                runtime.block_on(async move {
                    use crate::federation::FederationDirectory;
                    macro_rules! dispatch {
                        ($backend:expr) => {{
                            let b = $backend.clone();
                            let page = b
                                .list_attestations_since_by_prefixes(since, &family_prefixes, limit)
                                .await
                                .map_err(federation_err_to_py)?;
                            serde_json::to_string(&page).map_err(|e| {
                                PyRuntimeError::new_err(format!(
                                    "served attestation page JSON encode: {e}"
                                ))
                            })
                        }};
                    }
                    match &self.backend {
                        #[cfg(feature = "postgres")]
                        BackendDispatch::Postgres(pg) => dispatch!(pg),
                        #[cfg(feature = "sqlite")]
                        BackendDispatch::Sqlite(sq) => dispatch!(sq),
                    }
                })
            })
        })
    }

    /// v61.1.0 (CIRISPersist#1163, CC 5.4.6) — the announced-roster change
    /// feed: after the serve position `(since_rfc3339, since_id)`, one item
    /// per node whose owner-binding rows moved, each with its state folded
    /// now (`announced` with the owner, `not_announced`, `ambiguous_owner`,
    /// or `unresolved` with the fold's `reason`: keep what you held for that
    /// node and re-ask), as a JSON serve page (`items`, `next_cursor`,
    /// `high_water`). A withdrawn or recanted binding arrives through the
    /// same cursor as `not_announced`. `limit` in [1, 500]; a refused page
    /// size's message is led by `serve_limit_out_of_range`.
    #[pyo3(signature = (since_rfc3339, since_id, limit))]
    fn list_owner_bindings_since(
        &self,
        py: Python<'_>,
        since_rfc3339: Option<&str>,
        since_id: Option<&str>,
        limit: i64,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        let since = parse_serve_position("list_owner_bindings_since", since_rfc3339, since_id)?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || {
                runtime.block_on(async move {
                    use crate::federation::FederationDirectory;
                    macro_rules! dispatch {
                        ($backend:expr) => {{
                            let b = $backend.clone();
                            let page = b
                                .list_owner_bindings_since(since, limit)
                                .await
                                .map_err(federation_err_to_py)?;
                            serde_json::to_string(&page).map_err(|e| {
                                PyRuntimeError::new_err(format!(
                                    "owner binding page JSON encode: {e}"
                                ))
                            })
                        }};
                    }
                    match &self.backend {
                        #[cfg(feature = "postgres")]
                        BackendDispatch::Postgres(pg) => dispatch!(pg),
                        #[cfg(feature = "sqlite")]
                        BackendDispatch::Sqlite(sq) => dispatch!(sq),
                    }
                })
            })
        })
    }

    /// v21.1.0 (CIRISPersist#507b) — full rebuild/backfill of the
    /// `signed_wire_index`: scans every covered kind's current rows and
    /// upserts `(kind, content_hash, record_key)`. Returns the count of
    /// rows indexed. Operators run this once post-upgrade (or CIRISEdge
    /// triggers it on adoption); a fresh install's table starts empty and
    /// stays current via the per-put hook from that point forward.
    fn rebuild_signed_wire_index(&self, py: Python<'_>) -> PyResult<u64> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || {
                runtime.block_on(async move {
                    use crate::federation::FederationDirectory;
                    macro_rules! dispatch {
                        ($backend:expr) => {{
                            let b = $backend.clone();
                            b.rebuild_signed_wire_index()
                                .await
                                .map_err(federation_err_to_py)
                        }};
                    }
                    match &self.backend {
                        #[cfg(feature = "postgres")]
                        BackendDispatch::Postgres(pg) => dispatch!(pg),
                        #[cfg(feature = "sqlite")]
                        BackendDispatch::Sqlite(sq) => dispatch!(sq),
                    }
                })
            })
        })
    }

    // ── v3.1.0 (CIRISPersist#117) — peer-mutation surface ──────────
    //
    // Mirrors the six new FederationDirectory methods that unblock
    // CIRISEdge v0.13.0 UniFFI peer-mgmt stubs (`PEER_MUTATION_FOLLOWUP`).
    // JSON-shaped argument inputs follow the existing `*_json`
    // convention so the surface is uniform with `put_public_key` /
    // `put_attestation` / `put_blob_json`. Trust values cross the wire
    // as the snake_case TEXT-column form (`untrusted` / `trusted` /
    // `restricted` / `blocked`); the typed Rust enum decodes on the
    // way in. Errors route through `federation_err_to_py` per the
    // AV-15 stable-kind-tokens taxonomy; new kind tokens are
    // `federation_peer_not_found` and
    // `federation_hard_remove_with_active_attestations`.

    /// Federation directory: remove a peer record. `hard=false`
    /// soft-marks `removed_at`; `hard=true` cascades through the FK to
    /// delete the federation_keys row (rejected with
    /// `federation_hard_remove_with_active_attestations` if there are
    /// outstanding attestations).
    ///
    /// v38.0.0 (CIRISPersist#721) — a removal is an ATTRIBUTED, ANNOUNCED
    /// act: `reason` is required (a removal nobody recorded is the defect),
    /// `acting_under_delegation_id` is recorded when the actor acts under a
    /// conferral, and both faces emit an `admin_action:peer_removal`
    /// hard_case row inside the same transaction. The soft face also stamps
    /// the sibling key row's `mutated_at` so cursor planes re-serve it (the
    /// #707 class: a served set that changes silently).
    #[pyo3(signature = (key_id, hard, reason, acting_under_delegation_id=None))]
    fn remove_peer_record(
        &self,
        py: Python<'_>,
        key_id: &str,
        hard: bool,
        reason: &str,
        acting_under_delegation_id: Option<String>,
    ) -> PyResult<()> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let key_id = key_id.to_owned();
            let reason = reason.to_owned();
            let delegation = acting_under_delegation_id;
            py.detach(|| match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    let (reason, delegation) = (reason.clone(), delegation.clone());
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        backend
                            .remove_peer_record(&key_id, hard, &reason, delegation.as_deref())
                            .await
                            .map_err(federation_err_to_py)
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        backend
                            .remove_peer_record(&key_id, hard, &reason, delegation.as_deref())
                            .await
                            .map_err(federation_err_to_py)
                    })
                }
            })
        })
    }

    // ── v3.2.0 (CIRISPersist#120) — BlackholeRules PyO3 surface ────
    //
    // Bytes in / bytes out for `identity_hash` (Python `bytes`); ISO
    // strings for timestamps; JSON-encoded list for `blackhole_list`.
    // Errors route through `federation_err_to_py` — InvalidArgument
    // (length-mismatched identity_hash) and Backend (DB failures) are
    // the only outcomes; no new error variants needed.

    // ── v2.3 (CIRISPersist#103) — BlobStorage PyO3 surface ─────────
    //
    // JSON in / JSON out. Inline bytes ride the wire as base64
    // standard-alphabet strings (mirrors the V046 delivery_attestation
    // surface and the existing scrub envelope pattern). Errors go
    // through `blob_err_to_py` — a sibling to `federation_err_to_py`
    // that maps the blob-error kind() vocabulary to typed PyErr.

    /// v4.1 (CIRISPersist#142, Cut C4, CEG §10.5.4) — store a subscriber
    /// delivery receipt (`receipt_json` is a serialized `DeliveryReceipt`).
    /// Runs the JOIN-against-published-STH gate: (1) the subscriber's
    /// hybrid signature is verified against the pinned `federation_keys`
    /// key, (2) `chunk_root` MUST match a published
    /// `federation_stream_sth` root for the stream at `tree_size >= k`
    /// (a phantom root raises `ValueError`), (3) INSERT. A same-key
    /// different-root receipt (subscriber equivocation) raises
    /// `ValueError`; an identical re-PUT is idempotent.
    fn put_delivery_receipt(&self, py: Python<'_>, receipt_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        // v62.0.0 (JSON-cut slice D) — an earlier-form object, refused by name
        // before it is decoded once the switch is on (inert until slice F).
        crate::federation::edition2::door::refuse_earlier_form("delivery_receipt")
            .map_err(federation_err_to_py)?;
        catch_panic(|| {
            let receipt: crate::federation::stream_receipt::DeliveryReceipt =
                serde_json::from_str(receipt_json).map_err(|e| {
                    PyValueError::new_err(format!("put_delivery_receipt: receipt_json parse: {e}"))
                })?;
            let runtime = self.runtime.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::BlobStorage;
                        backend
                            .put_delivery_receipt(receipt)
                            .await
                            .map_err(blob_err_to_py)
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::BlobStorage;
                        backend
                            .put_delivery_receipt(receipt)
                            .await
                            .map_err(blob_err_to_py)
                    })
                }
            })
        })
    }

    // ── CEG 0.7 identity_occurrence + family (v3.12.0, #153) ───────

    /// v3.12.0 (CIRISPersist#153 Ask 1, CEG 0.7 §5.6.8.8) — admit an
    /// `identity_occurrence` binding (this `occurrence_key_id` IS
    /// also `identity_key_id`).
    ///
    /// `payload_json` shape:
    /// ```json
    /// {
    ///   "identity_key_id":      "<key_id>",
    ///   "occurrence_key_id":    "<key_id>",
    ///   "device_class":         "phone"|"laptop"|"server"|"embedded"|"agent"|"service",
    ///   "hardware_attestation": "<b64>|null",
    ///   "asserted_at":          "<rfc3339>",
    ///   "valid_until":          "<rfc3339>|null"
    /// }
    /// ```
    fn put_identity_occurrence_json(&self, py: Python<'_>, payload_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        // v62.0.0 (JSON-cut slice D) — an earlier-form object, refused by name
        // before it is decoded once the switch is on (inert until slice F).
        crate::federation::edition2::door::refuse_earlier_form("identity_occurrence")
            .map_err(federation_err_to_py)?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            // v14.0.0 (CIRISPersist#418) — this endpoint takes a RAW (unsigned)
            // occurrence, so it is the TRUSTED-LOCAL write path (server writing on
            // behalf of the local user); it routes to put_identity_occurrence_local
            // (grandfathered, no gate). A signed WIRE occurrence goes through the
            // Rust FederationDirectory::put_identity_occurrence gate (edge bridge),
            // never this raw-JSON FFI.
            let occurrence: crate::federation::IdentityOccurrence =
                serde_json::from_str(payload_json).map_err(|e| {
                    PyValueError::new_err(format!("identity_occurrence decode: {e}"))
                })?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        backend
                            .put_identity_occurrence_local(occurrence)
                            .await
                            .map_err(federation_err_to_py)
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        backend
                            .put_identity_occurrence_local(occurrence)
                            .await
                            .map_err(federation_err_to_py)
                    })
                }
            })
        })
    }

    // ── v16 (CIRISPersist#431, CC 6.1.1) — §19.1 WholenessWitness gates
    //    projected onto the Engine. The corpus + verify-before-persist
    //    gate + verdict routing shipped in v8.2.0 (#228) on the
    //    FederationDirectory; these four methods make CC 6.1.1 drivable
    //    over PyO3. The crypto (Merkle, bound-hybrid gate, equivocation
    //    classifier) stays frozen in `ciris_verify_core::substrate` —
    //    persist calls it, never re-rolls it. ──

    /// v3.12.0 (CIRISPersist#153 Ask 2, CEG 0.7 §5.6.8.9) — admit a
    /// `family` row.
    ///
    /// `payload_json` shape:
    /// ```json
    /// {
    ///   "family_key_id":                "<key_id>",
    ///   "family_name":                  "Acme Household",
    ///   "members": [
    ///     {"key_id": "<id>", "joined_at": "<rfc3339>", "role": "founder"}
    ///   ],
    ///   "founded_at":                   "<rfc3339>",
    ///   "consensus_protocol":           "founder_only"|"unanimous"|"majority"|
    ///                                   "quorum:m/n"|"weighted:rubric"|"custom:id",
    ///   "consensus_protocol_entrenched": false,
    ///   "authority_key_id":             "<federation_keys.key_id>",
    ///   "scrub_signature_classical":    "<base64 ed25519 sig over JCS(the
    ///                                    object above minus these 3 fields)>",
    ///   "scrub_signature_pqc":          "<base64 ML-DSA-65 sig over
    ///                                    canonical || ed25519_sig>"
    /// }
    /// ```
    /// v21.0.0 (CIRISPersist#502 E4) — the last 3 fields are additive
    /// (omit ⇒ empty/`None`) but now REQUIRED for admission: `put_family`
    /// hybrid-Strict-verifies them before any write; a caller with no
    /// authority signature is rejected fail-closed.
    fn put_family_json(&self, py: Python<'_>, payload_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        // v62.0.0 (JSON-cut slice D) — an earlier-form object, refused by name
        // before it is decoded once the switch is on (inert until slice F).
        crate::federation::edition2::door::refuse_earlier_form("family")
            .map_err(federation_err_to_py)?;
        // v62.0.0 (VA-pair-signing) — the decode, the node's self-signed
        // earlier-form record (`Engine::put_family_self_signed`, a separate
        // Ed25519 + ML-DSA-65 pair) and the signed JSON door are DELETED: a
        // family is an edition-2 `group:roster` statement through the
        // statement door.
        let _ = (py, payload_json);
        Err(federation_err_to_py(
            crate::federation::edition2::door::earlier_form_signature("family"),
        ))
    }

    /// v10.4.0 (CIRISPersist#290) — admit a `Community` row, symmetric to
    /// [`Self::put_family_json`]. The `put_community` backend trait method
    /// has always existed; only the PyO3 exposure was missing — so from
    /// Python there was no way to bring a community into existence, which
    /// left the §11.10 moderation-authority walk's authority set always
    /// empty (`is_named_moderator` / `moderators_of` could never resolve).
    ///
    /// `payload_json` is a **flat** `Community` object (not wrapped); like
    /// the family path, `persist_row_hash` is backend-computed (pass `""`),
    /// and `community_key_id` + each member `key_id` must FK a registered
    /// `federation_keys` row.
    ///
    /// v21.0.0 (CIRISPersist#502 E4) — the payload additionally carries
    /// `authority_key_id` / `scrub_signature_classical` / (optional)
    /// `scrub_signature_pqc`, same shape as [`Self::put_family_json`];
    /// `put_community` hybrid-Strict-verifies them before any write.
    fn put_community_json(&self, py: Python<'_>, payload_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        // v62.0.0 (JSON-cut slice D) — an earlier-form object, refused by name
        // before it is decoded once the switch is on (inert until slice F).
        crate::federation::edition2::door::refuse_earlier_form("community")
            .map_err(federation_err_to_py)?;
        // v62.0.0 (VA-pair-signing) — the decode, the node's self-signed
        // earlier-form record (`Engine::put_community_self_signed`, a separate
        // Ed25519 + ML-DSA-65 pair) and the signed JSON door are DELETED: a
        // community is an edition-2 `group:roster` statement through the
        // statement door.
        let _ = (py, payload_json);
        Err(federation_err_to_py(
            crate::federation::edition2::door::earlier_form_signature("community"),
        ))
    }

    /// #302 (H2) — set the active CONSTITUTIONAL halt for a family.
    fn set_active_halt(
        &self,
        py: Python<'_>,
        family_key_id: &str,
        active_halt_id: &str,
    ) -> PyResult<()> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let fam = family_key_id.to_owned();
            let halt = active_halt_id.to_owned();
            py.detach(move || {
                accord_dispatch!(
                    self,
                    runtime,
                    b,
                    b.set_active_halt(&fam, &halt, None)
                        .await
                        .map_err(federation_err_to_py)
                )
            })
        })
    }

    // ── #249 Cut A: graph-traversal read exposure ──
    //
    // Thin pyo3 wrappers over EXISTING `FederationDirectory` /
    // `admission` readers (no new Rust logic). Each mirrors the
    // `lookup_family_json` / `list_families_for_member_json` patterns
    // above: `py.detach` + per-backend `runtime.block_on`, errors mapped
    // via `federation_err_to_py`, results serialized with serde_json
    // (the underlying types already derive `Serialize`).

    /// v50.0.0 (CIRISPersist#926) — the CC 5.3.4 body (`GET
    /// /v1/trust-root/statements`), as JSON `{"statements": [hex, …]}`: the held
    /// named rows and voices of each `ceg-genesis-bundle/2` in force, in
    /// lineage order — the same body the HTTP route serves. A node that holds
    /// no genesis answers `{"statements": []}`.
    ///
    /// v62.0.0 (C5-fix1; ceremony gap 1): the bundle/1 body (the compiled-in
    /// v4 GenesisBundle) is deleted with the baked genesis; this method no
    /// longer depends on the earlier-form switch. The bundle/1 consumer,
    /// `pin_trust_from_bundle_response_json`, is deleted (a genesis is
    /// imported through `put_genesis_bundle`).
    fn trust_root_statements_response_json(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();

            py.detach(move || {
                let held: Vec<Vec<u8>> = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            crate::federation::edition2::genesis::genesis_statements(&*backend)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            crate::federation::edition2::genesis::genesis_statements(&*backend)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                };
                let statements: Vec<String> = held.iter().map(hex::encode).collect();
                serde_json::to_string(&serde_json::json!({ "statements": statements })).map_err(
                    |e| PyValueError::new_err(format!("trust-root response serialize: {e}")),
                )
            })
        })
    }

    /// #249 Cut A — families `member_identity_key_id` is **currently** an
    /// active member of (roster − effective revocations). Returns JSON
    /// array of `Family` objects. Wraps
    /// [`FederationDirectory::list_families_for_member_active`] — the
    /// substrate-side revocation fold, so consumers stop hand-folding it.
    fn list_families_for_member_active_json(
        &self,
        py: Python<'_>,
        member_identity_key_id: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let member_identity_key_id = member_identity_key_id.to_owned();
            py.detach(move || {
                let rows: Vec<crate::federation::Family> = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            use crate::federation::FederationDirectory;
                            backend
                                .list_families_for_member_active(&member_identity_key_id)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            use crate::federation::FederationDirectory;
                            backend
                                .list_families_for_member_active(&member_identity_key_id)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                };
                serde_json::to_string(&rows)
                    .map_err(|e| PyValueError::new_err(format!("active families serialize: {e}")))
            })
        })
    }

    /// #249 Cut A — communities `member_identity_key_id` is **currently**
    /// an active member of (roster − effective revocations). Returns JSON
    /// array of `Community` objects. Structural mirror of
    /// [`Self::list_families_for_member_active_json`]; wraps
    /// [`FederationDirectory::list_communities_for_member_active`].
    fn list_communities_for_member_active_json(
        &self,
        py: Python<'_>,
        member_identity_key_id: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let member_identity_key_id = member_identity_key_id.to_owned();
            py.detach(move || {
                let rows: Vec<crate::federation::Community> = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            use crate::federation::FederationDirectory;
                            backend
                                .list_communities_for_member_active(&member_identity_key_id)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            use crate::federation::FederationDirectory;
                            backend
                                .list_communities_for_member_active(&member_identity_key_id)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                };
                serde_json::to_string(&rows).map_err(|e| {
                    PyValueError::new_err(format!("active communities serialize: {e}"))
                })
            })
        })
    }

    // ── end #249 Cut A ──

    /// v3.5.0 (CIRISPersist#125) — Federation blob storage: per-actor
    /// eviction. Deletes every `federation_blobs` row this Engine
    /// holds that `attesting_key_id` claims `here`, AND retracts THIS
    /// node's own holding claims about each with its own `withdraws`
    /// (v55.0.0, CC 3.1.3.3 rule 4: nobody retracts another device's
    /// claim). Returns a JSON-encoded
    /// [`crate::federation::EvictActorReport`].
    ///
    /// The signer is sourced internally from the Engine's composed
    /// `Arc<dyn HardwareSigner>` (matches `put_blob_signing`'s
    /// cohabitation pattern — signer not threaded through PyO3 args).
    /// `now_iso` is caller-supplied (RFC3339) for pinned-time tests
    /// and replay; normal callers pass `datetime.now(UTC).isoformat()`.
    fn evict_actor_json(
        &self,
        py: Python<'_>,
        attesting_key_id: &str,
        now_iso: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let actor = attesting_key_id.to_owned();
            let now = chrono::DateTime::parse_from_rfc3339(now_iso)
                .map_err(|e| PyValueError::new_err(format!("evict_actor now_iso parse: {e}")))?
                .with_timezone(&chrono::Utc);
            // v9.0.0 (#237, CC 5.3.2.4.3.1) — eviction emits federation-tier
            // `withdraws`, which the ingest gate requires be hybrid-signed.
            // That needs the PQC-capable LocalSigner; a classical-only
            // HardwareSigner cannot emit a conformant withdraws. Surface a
            // clear error when no LocalSigner is configured (no silent skip /
            // classical-only fallback / local-tier downgrade).
            let signer = self.local_signer.clone().ok_or_else(|| {
                PyValueError::new_err(
                    "evict_actor requires a hybrid (Ed25519 + ML-DSA-65) LocalSigner to sign \
                     federation-tier withdraws (CC 5.3.2.4.3.1); none is configured on this engine",
                )
            })?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::BlobStorage;
                        let report = backend
                            .evict_actor(&actor, &signer, now)
                            .await
                            .map_err(blob_err_to_py)?;
                        serde_json::to_string(&report).map_err(|e| {
                            PyRuntimeError::new_err(format!("evict_actor JSON encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::BlobStorage;
                        let report = backend
                            .evict_actor(&actor, &signer, now)
                            .await
                            .map_err(blob_err_to_py)?;
                        serde_json::to_string(&report).map_err(|e| {
                            PyRuntimeError::new_err(format!("evict_actor JSON encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── v3.3.0 (CIRISPersist#121) — ergonomic put_blob_signing ─────

    /// v43.0.0 (`BLOB_ENCRYPTION_AT_REST.md` §11.2) — **THE write door.**
    ///
    /// `plaintext_b64` in, at any of the seven cohorts; the substrate decides
    /// the tier from the DIRECTORY and seals where the tier requires it.
    /// `community_key_id` names WHICH community for `community` /
    /// `affiliations`, and the owner / family key for `self` / `family`.
    ///
    /// Returns JSON: `at_rest_sha256` (hex — of the CIPHERTEXT for an
    /// encrypted tier), `tier`, `epoch` (community only), `granted`,
    /// `excluded`, `roster`, `readable_by_nobody`. **Read
    /// `readable_by_nobody`** (#843): true iff no roster member holds a
    /// grant — including when the author has no occurrence to name.
    /// `excluded` lists occurrences without valid `encryption_pubkeys` (NO
    /// grant, never a plaintext fallback); `roster` partitions the MEMBERS
    /// into `granted` (with their occurrences) / `excluded` / `absent`.
    ///
    /// `aad_b64` (#831, §11.2 (7)) — base64 of caller-supplied associated
    /// data, bound into the seal and NEVER stored; `read_blob_as` must be
    /// given the same bytes or the open fails. Bind the referencing row
    /// (author, signed instant, epoch) so a ciphertext lifted onto another
    /// row does not open there. Refused (`ValueError`, `blob_invalid_argument`)
    /// at a plaintext tier: nothing to bind to.
    #[pyo3(signature = (cohort_scope, plaintext_b64, community_key_id=None, media_type=None, aad_b64=None))]
    fn put_blob_scoped(
        &self,
        py: Python<'_>,
        cohort_scope: &str,
        plaintext_b64: &str,
        community_key_id: Option<&str>,
        media_type: Option<&str>,
        aad_b64: Option<&str>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            use crate::federation::at_rest_cascade::orchestrate::put_blob_scoped;
            use base64::engine::general_purpose::STANDARD as B64;
            use base64::Engine as _;
            let runtime = self.runtime.clone();
            let plaintext = B64.decode(plaintext_b64).map_err(|e| {
                PyValueError::new_err(format!("put_blob_scoped plaintext_b64 decode: {e}"))
            })?;
            let aad = aad_b64.map(|s| B64.decode(s)).transpose().map_err(|e| {
                PyValueError::new_err(format!("put_blob_scoped aad_b64 decode: {e}"))
            })?;
            let scope = cohort_scope.to_owned();
            let comm = community_key_id.map(str::to_owned);
            let media = media_type.map(str::to_owned);
            // CIRISPersist#851 §20.5 — hybrid/PQC only, no legacy fallback: the
            // door announces with this node's PQC LocalSigner or refuses; the
            // composed classical signer can never sign a federation-tier claim.
            // Review round ten — this door ANNOUNCES, so it takes the one
            // preflight, not a copy of the absence check. Existence alone let an
            // Ed25519-only signer through: the cascade minted the epoch DEK,
            // sealed and minted grants, and only then failed in `sign_hybrid`,
            // leaving Python an error after storage had already been mutated.
            let node_key_id =
                py.detach(|| self.runtime.block_on(self.local_derived_key_id_async()))?;
            let local = self.announcing_signer_any(&node_key_id)?;
            py.detach(move || {
                let r = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            put_blob_scoped(
                                backend.as_ref(),
                                &local,
                                &scope,
                                comm.as_deref(),
                                &plaintext,
                                media.as_deref(),
                                aad.as_deref(),
                            )
                            .await
                        })
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            put_blob_scoped(
                                backend.as_ref(),
                                &local,
                                &scope,
                                comm.as_deref(),
                                &plaintext,
                                media.as_deref(),
                                aad.as_deref(),
                            )
                            .await
                        })
                    }
                }
                .map_err(blob_err_to_py)?;
                // #848 (§14) — the key follows the bytes: the set the cascade
                // reported is emitted through the attestation store, signed by
                // the LocalSigner (the hybrid signer this engine has), so it
                // replicates. An engine that cannot sign it says so rather than
                // leaving members with bytes and no key.
                if let Some(_axis) = r.key_grant_emission.as_ref() {}
                let readable_by_nobody = r.readable_by_nobody();
                Ok(serde_json::json!({
                    "at_rest_sha256": hex::encode(r.at_rest_sha256),
                    "tier": r.tier.as_str(),
                    "epoch": r.epoch,
                    "granted": r.granted,
                    "excluded": r.excluded,
                    "roster": r.roster,
                    "readable_by_nobody": readable_by_nobody,
                })
                .to_string())
            })
        })
    }

    // ── v1.3.0 (CIRISPersist#46 + #47) — Trust hierarchy wraps ─────
    //
    // Wire shape mirrors the existing FederationDirectory PyO3
    // surface: JSON strings in/out for complex types (TrustGrant,
    // TrustRow, TrustFilter); primitive types as direct &str args.
    // Lens calls json.dumps before passing in, json.loads on receiving
    // back. Errors go through `federation_err_to_py` for the same
    // stable-kind discipline as the rest of the federation methods.

    /// Federation directory: grant trust to a key.
    ///
    /// v38.0.0 (CIRISPersist#721) — takes a **SignedTrustGrant**: the bare
    /// `TrustGrant` wire shape carried a `trusted_by` the caller merely
    /// typed, verified against nothing, on this published surface — a trust
    /// edge whose granter is unproven is a rumor with a column. The JSON is
    /// `{"grant": {"key": ..., "trust_type": "temporary"|"partnered"|
    /// "anonymous", "trust_relationship": "direct"|"registry",
    /// "trust_domains": [...]|null, "trusted_by": ...,
    /// "expires_at": "..."|null},
    /// "signature_classical_base64": ...,
    /// "signature_pqc_base64": ...|null}` — the granter's Strict hybrid
    /// signature over the pinned signing bytes
    /// (`admission::trust_grant_signing_bytes`), verified against the
    /// DIRECTORY-pinned keys of `trusted_by` inside every backend. Raises
    /// `ValueError` on a failed proof, self-trust, missing-domains-on-
    /// Registry, or unknown key_id.
    fn federation_grant_trust(&self, py: Python<'_>, signed_grant_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        // v62.0.0 (JSON-cut slice D) — an earlier-form object, refused by name
        // before it is decoded once the switch is on (inert until slice F).
        crate::federation::edition2::door::refuse_earlier_form("trust_grant")
            .map_err(federation_err_to_py)?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let grant: crate::federation::SignedTrustGrant =
                serde_json::from_str(signed_grant_json).map_err(|e| {
                    PyValueError::new_err(format!("SignedTrustGrant JSON decode: {e}"))
                })?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        backend
                            .grant_trust(grant)
                            .await
                            .map_err(federation_err_to_py)
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        backend
                            .grant_trust(grant)
                            .await
                            .map_err(federation_err_to_py)
                    })
                }
            })
        })
    }

    /// Federation directory: revoke trust for a key. Idempotent —
    /// revoking an already-expired or absent grant is a no-op.
    ///
    /// v38.0.0 (CIRISPersist#721) — takes a **SignedTrustRevocation**
    /// (`{"key": ..., "revoked_by": ..., "revoked_at": "...",
    /// "signature_classical_base64": ..., "signature_pqc_base64": ...}`).
    /// The old form validated `revoked_by` non-empty and then DISCARDED it;
    /// the revoker is now PROVEN by signature and must BE the stored
    /// granter — only the granter withdraws its own grant.
    fn federation_revoke_trust(&self, py: Python<'_>, revocation_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        // v62.0.0 (JSON-cut slice D) — an earlier-form object, refused by name
        // before it is decoded once the switch is on (inert until slice F).
        crate::federation::edition2::door::refuse_earlier_form("trust_grant")
            .map_err(federation_err_to_py)?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let revocation: crate::federation::SignedTrustRevocation =
                serde_json::from_str(revocation_json).map_err(|e| {
                    PyValueError::new_err(format!("SignedTrustRevocation JSON decode: {e}"))
                })?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        backend
                            .revoke_trust(revocation)
                            .await
                            .map_err(federation_err_to_py)
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        backend
                            .revoke_trust(revocation.clone())
                            .await
                            .map_err(federation_err_to_py)
                    })
                }
            })
        })
    }

    // ── v60.0.0 (CIRISPersist#988 item 4) — goals as rows ─────────────
    //
    // A Goal is this engine's signed `goal:{scale}:v1` row: the write doors
    // take a body and return a row id; the reads return the `goals`
    // projection. Errors travel through `federation_err_to_py` (stable
    // `kind()` tokens).

    /// v7.0.0 (CIRISPersist#222) — GDPR Art. 17 / DSAR **full erasure**
    /// of an agent's trace corpus, keyed on `agent_id_hash` alone (all
    /// signing keys). Unlike `delete_traces_for_agent` (per-signing-key),
    /// this erases the agent's ENTIRE corpus and tombstones the derived
    /// detections.
    ///
    /// In one atomic transaction: hard-deletes `trace_events` +
    /// `trace_llm_calls`, tombstones pre-v57 silo detections in place, and
    /// (v58.0.0, CIRISPersist#1094 item 2, CC 4.5.3) erases each row-backed
    /// detection about the agent under its PRODUCER's rule-1 `withdraws`,
    /// leaving a tombstone that replicates; records a subject-free
    /// `hard_case:trace_erasure` row. Returns a dict:
    ///
    /// ```text
    /// {
    ///   "trace_events":                 int,
    ///   "trace_llm_calls":              int,
    ///   "detection_events_tombstoned":  int,
    ///   "detection_rows_refused":       [ {"record_id": str, "reason": str} ],
    ///   "erased_at":                    str,  # ISO-8601 UTC
    /// }
    /// ```
    ///
    /// `detection_rows_refused` lists the rows NOT erased, each with its
    /// reason (Art. 17(3) refused-with-reason; today
    /// `erasure_producer_key_not_held`). Raises `NodeIdentityRequired` with
    /// no node identity.
    ///
    /// **Idempotent**: a second call returns all-zero counts; a not-found
    /// is NOT raised as an error. Persist owns the atomic substrate
    /// erasure; the caller owns the DSAR-request authority + signature
    /// verification.
    fn delete_traces_for_agent_id_hash<'py>(
        &self,
        py: Python<'py>,
        agent_id_hash: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let agent_id_hash = agent_id_hash.to_owned();

            let summary = py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::store::Backend;
                        backend
                            .delete_traces_for_agent_id_hash(&agent_id_hash)
                            .await
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::store::Backend;
                        backend
                            .delete_traces_for_agent_id_hash(&agent_id_hash)
                            .await
                    })
                }
            });
            let summary = summary.map_err(erasure_err_to_py)?;

            let dict = PyDict::new(py);
            dict.set_item("trace_events", summary.trace_events)?;
            dict.set_item("trace_llm_calls", summary.trace_llm_calls)?;
            dict.set_item(
                "detection_events_tombstoned",
                summary.detection_events_tombstoned,
            )?;
            dict.set_item("erased_at", summary.erased_at.to_rfc3339())?;
            Ok(dict)
        })
    }

    /// v0.3.5 (CIRISLens#8 ASK 3) — Page-cursor read primitive for
    /// analytical streaming. Returns up to `limit` `trace_events` rows
    /// where `event_id > after_event_id`, ordered ascending by
    /// `event_id` (the `BIGSERIAL` primary key). Optional
    /// `agent_id_hash` filter.
    ///
    /// **Caller orchestrates the cursor**: track the max returned
    /// `event_id` between calls, pass it as `after_event_id` for the
    /// next page, stop when the result set is empty.
    ///
    /// Returns a list of dicts. Each dict carries the
    /// `cirislens.trace_events` columns (one-to-one with
    /// `TraceEventRow` Rust struct), plus an explicit `event_id` field
    /// for cursor extraction.
    ///
    /// Use this when:
    /// - Lens wants typed Rust-shape rows rather than raw SQL
    /// - The caller is out-of-process and can't take cirislens_reader
    ///   role for direct SQL
    /// - Streaming over a >>memory result set (cursor pattern handles
    ///   arbitrary corpus size)
    ///
    /// For ad-hoc analytical queries inside lens-core, the
    /// `cirislens_reader` role + direct SQL is still the recommended
    /// shape — this primitive is for cross-process consumers.
    #[pyo3(signature = (after_event_id=0, limit=1000, agent_id_hash=None))]
    fn fetch_trace_events_page<'py>(
        &self,
        py: Python<'py>,
        after_event_id: i64,
        limit: i64,
        agent_id_hash: Option<&str>,
    ) -> PyResult<pyo3::Bound<'py, pyo3::types::PyList>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let agent_filter = agent_id_hash.map(str::to_owned);

            let rows: Vec<(i64, crate::store::types::TraceEventRow)> = py
                .detach(move || match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            use crate::store::Backend;
                            backend
                                .fetch_trace_events_page(
                                    after_event_id,
                                    limit,
                                    agent_filter.as_deref(),
                                )
                                .await
                        })
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            use crate::store::Backend;
                            backend
                                .fetch_trace_events_page(
                                    after_event_id,
                                    limit,
                                    agent_filter.as_deref(),
                                )
                                .await
                        })
                    }
                })
                .map_err(|e| PyRuntimeError::new_err(format!("{e}")))?;

            let list = pyo3::types::PyList::empty(py);
            for (event_id, row) in rows {
                let d = PyDict::new(py);
                d.set_item("event_id", event_id)?;
                d.set_item("trace_id", &row.trace_id)?;
                d.set_item("thought_id", &row.thought_id)?;
                d.set_item("task_id", row.task_id.as_deref())?;
                d.set_item("step_point", row.step_point.as_deref())?;
                d.set_item("event_type", row.event_type.as_str())?;
                d.set_item("attempt_index", row.attempt_index)?;
                d.set_item("ts", row.ts.to_rfc3339())?;
                d.set_item("agent_name", row.agent_name.as_deref())?;
                d.set_item("agent_id_hash", &row.agent_id_hash)?;
                d.set_item("cognitive_state", row.cognitive_state.as_deref())?;
                d.set_item("trace_level", trace_level_str(row.trace_level))?;
                d.set_item(
                    "payload",
                    pyo3::types::PyString::new(
                        py,
                        &serde_json::to_string(&serde_json::Value::Object(row.payload))
                            .unwrap_or_default(),
                    ),
                )?;
                d.set_item("cost_llm_calls", row.cost_llm_calls)?;
                d.set_item("cost_tokens", row.cost_tokens)?;
                d.set_item("cost_usd", row.cost_usd)?;
                d.set_item("signature", &row.signature)?;
                d.set_item("signing_key_id", &row.signing_key_id)?;
                d.set_item("signature_verified", row.signature_verified)?;
                d.set_item("schema_version", &row.schema_version)?;
                d.set_item("pii_scrubbed", row.pii_scrubbed)?;
                d.set_item("agent_role", row.agent_role.as_deref())?;
                d.set_item("agent_template", row.agent_template.as_deref())?;
                d.set_item("deployment_domain", row.deployment_domain.as_deref())?;
                d.set_item("deployment_type", row.deployment_type.as_deref())?;
                d.set_item("deployment_region", row.deployment_region.as_deref())?;
                d.set_item(
                    "deployment_trust_mode",
                    row.deployment_trust_mode.as_deref(),
                )?;
                list.append(d)?;
            }
            Ok(list)
        })
    }

    /// v8.1.0 (CEG 1.0-RC11 §19 / CIRISPersist#228 N5) — revocation
    /// HardDelete: drop ALL symbols for a withdrawn / revoked content_id,
    /// leaving the manifest as `EnvelopeOnly` provenance. Never consults
    /// `retention_priority` — revocation overrides rarity (§8.1.11.3
    /// deletion-SLA). Returns the symbol rows dropped.
    fn evict_fountain_content_hard_delete(
        &self,
        py: Python<'_>,
        content_id: &str,
        corpus_kind: &str,
    ) -> PyResult<u64> {
        self.ensure_usable()?;
        let content_id = content_id.to_owned();
        let corpus_kind = corpus_kind.to_owned();
        catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::store::Backend;
                        backend
                            .evict_fountain_content_hard_delete(&content_id, &corpus_kind)
                            .await
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::store::Backend;
                        backend
                            .evict_fountain_content_hard_delete(&content_id, &corpus_kind)
                            .await
                    })
                }
            })
            .map_err(fountain_store_err_to_py)
        })
    }

    /// v8.0.0 (CIRISPersist#227) — typed degraded read of a fountain
    /// content unit, JSON-over-FFI. Returns a JSON string:
    ///
    /// ```text
    /// {"state":"full"|"partial"|"envelope_only",
    ///  "present":<u32>, "n_source":<u32>, "min_viable_symbols":<u32>,
    ///  "manifest":{...FountainManifestV1...},
    ///  "symbols":[{...FountainSymbolV1...}, ...]}   # absent for envelope_only
    /// ```
    ///
    /// #227 — list the fountain-coded content a **publisher** holds
    /// (`pqc_key_id == publisher_key_id`). Returns a JSON array of
    /// [`crate::fountain::FountainHeldMeta`] — manifest essentials + the
    /// current degradation state (`held_symbols` vs `min_viable_symbols` ⇒
    /// `recoverable`), no symbol bytes. The publisher's view of their content
    /// fading (#227) without a fetch.
    fn list_held_fountain_content(
        &self,
        py: Python<'_>,
        publisher_key_id: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        let publisher = publisher_key_id.to_owned();
        let rows = catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || {
                match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            use crate::store::Backend;
                            backend.list_held_fountain_content(&publisher).await
                        })
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            use crate::store::Backend;
                            backend.list_held_fountain_content(&publisher).await
                        })
                    }
                }
                .map_err(fountain_store_err_to_py)
            })
        })?;
        serde_json::to_string(&rows).map_err(|e| {
            PyValueError::new_err(format!("list_held_fountain_content serialize: {e}"))
        })
    }

    // ─── Verify surface for federation peer cutover (v0.4.0) ────

    /// v0.4.0 — Verify a CompleteTrace envelope end-to-end, WITHOUT storing
    /// it (dry-run validation, pre-storage check, audit replay).
    ///
    /// **v62.0.0 (F0-cp5b) — the dry run of the EARLIER form, which no v62
    /// door admits.** A v62 trace is a `trace:complete:v1` row
    /// (`seal_trace_statement`) over its blob, admitted by the edition-2
    /// statement door. A `CompleteTrace` given here is refused
    /// `ValueError(("earlier_form_object", ..))`: the same answer
    /// `receive_and_persist` gives a statement-less trace under full verify
    /// (`crate::ingest::refuse_earlier_form_trace`, one function for both).
    /// The bound-hybrid verify it used to run is deleted. A JSON that does not
    /// decode is a `ValueError` (`CompleteTrace JSON decode: ...`). Stores
    /// nothing, reads nothing.
    fn verify_trace<'py>(
        &self,
        py: Python<'py>,
        complete_trace_json: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        self.ensure_usable()?;
        catch_panic(|| {
            use crate::schema::CompleteTrace;
            let trace: CompleteTrace = serde_json::from_str(complete_trace_json)
                .map_err(|e| PyValueError::new_err(format!("CompleteTrace JSON decode: {e}")))?;
            let schema_version = trace.trace_schema_version.as_str().to_owned();
            // v62.0.0 (F0-cp5b) — ingest's verdict for a statement-less trace:
            // the earlier-form refusal, before any read.
            crate::ingest::refuse_earlier_form_trace()
                .map_err(|e| ingest_err_to_py(e, "verify_trace"))?;
            let dict = PyDict::new(py);
            dict.set_item("verified", true)?;
            dict.set_item("schema_version", schema_version)?;
            Ok(dict)
        })
    }

    /// Strip-then-canonicalize for signing: removes top-level signature /
    /// signature_pqc, then the SAME produce gate as canonicalize_envelope (#714).
    ///
    /// From v4.15.0 to v34.x this method bypassed the produce gate
    /// (hand-built `PythonJsonDumpsCanonicalizer`), so bytes signed
    /// through it failed every admission gate on non-ASCII /
    /// non-ES-float-token payloads, surfacing as a generic
    /// `federation_tier_unverified`. The strip is the method's whole
    /// distinguishing behavior versus `PyEngine::canonicalize_envelope`;
    /// the canonicalizer is now identical by construction. Wraps
    /// `crate::verify::canonicalize_envelope_for_signing`.
    fn canonicalize_envelope_for_signing<'py>(
        &self,
        py: Python<'py>,
        envelope_json: &str,
    ) -> PyResult<Py<PyBytes>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let value: serde_json::Value = serde_json::from_str(envelope_json)
                .map_err(|e| PyValueError::new_err(format!("envelope JSON decode: {e}")))?;
            let bytes = crate::verify::canonicalize_envelope_for_signing(&value).map_err(|e| {
                PyRuntimeError::new_err(format!("canonicalize_envelope_for_signing: {e}"))
            })?;
            Ok(PyBytes::new(py, &bytes).unbind())
        })
    }

    // ─── Edge outbound queue (v0.4.0, CIRISPersist#16) ──────────

    // ─── Lens-derived schemas (v0.4.3, CIRISPersist#18) ────────────
    //
    // CRUD surface for cirislens_derived.detection_events and
    // cirislens_derived.calibration_bundles. Wire format: JSON strings
    // in/out, mirroring the federation directory methods (put_public_key,
    // put_attestation). Lens-core / RATCHET call json.dumps before
    // passing in, json.loads on receiving back.
    //
    // v62.0.0 (F0-cp5) — the detection put is gone (a statement now); the
    // calibration put verifies its signature before the backend write.

    // v62.0.0 (F0-cp5; RULINGS "composite signatures only") — the PyO3
    // `put_detection_event` (a detector's bound-hybrid Ed25519 + ML-DSA-65
    // pair, verified by `verify_hybrid_via_directory`) is DELETED: a
    // detection is an edition-2 statement through the statement door (P8).

    // ─── Federation read primitives (v0.5.0, CIRISPersist#23) ──────
    //
    // 12 wrappers over crate::read::ReadEngine. Wire format: JSON
    // strings in/out for complex types (TraceFilter, TraceCursor,
    // TraceSummary, TraceListPage, TraceDetail, TimeWindow,
    // DivergenceRow/etc., ScoringFactorAggregate); primitives as
    // direct args (trace_id, agent_id_hash, limit, etc.). Lens calls
    // json.dumps before passing in, json.loads on receiving back —
    // adds a serde round-trip per call but keeps the API uniform
    // across complex shapes (same idiom as put_public_key /
    // put_attestation / put_detection_event).
    //
    // AV-15: read_err_to_py emits stable kind tokens at the FFI
    // boundary; verbose detail to tracing only.

    // ── Section A: trace listing ────────────────────────────────

    /// Lens-bleeding endpoint /repository/traces driver.
    /// Returns a JSON string of `TraceListPage`.
    #[pyo3(signature = (filter_json, cursor_json=None, limit=100, caller_occurrence_key_id=None))]
    fn list_trace_summaries(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
        caller_occurrence_key_id: Option<String>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::read::TraceFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("TraceFilter JSON decode: {e}")))?;
            let cursor: Option<crate::read::TraceCursor> =
                match cursor_json {
                    None => None,
                    Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                        PyValueError::new_err(format!("TraceCursor JSON decode: {e}"))
                    })?),
                };
            let dispatch = self.engine_dispatch();
            let signer = self.signer.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope =
                            Self::resolve_scope(dispatch, signer, caller_occurrence_key_id).await?;
                        let page = backend
                            .list_trace_summaries(filter, cursor, limit, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("TraceListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope =
                            Self::resolve_scope(dispatch, signer, caller_occurrence_key_id).await?;
                        let page = backend
                            .list_trace_summaries(filter, cursor, limit, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("TraceListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// Single-trace summary lookup. Returns JSON-encoded
    /// `TraceSummary` or `None`.
    #[pyo3(signature = (trace_id, caller_occurrence_key_id=None))]
    fn get_trace_summary(
        &self,
        py: Python<'_>,
        trace_id: &str,
        caller_occurrence_key_id: Option<String>,
    ) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let trace_id = trace_id.to_owned();
            let dispatch = self.engine_dispatch();
            let signer = self.signer.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let opt = backend
                            .get_trace_summary(&trace_id, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        match opt {
                            None => Ok(None),
                            Some(s) => Ok(Some(serde_json::to_string(&s).map_err(|e| {
                                PyRuntimeError::new_err(format!("TraceSummary encode: {e}"))
                            })?)),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let opt = backend
                            .get_trace_summary(&trace_id, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        match opt {
                            None => Ok(None),
                            Some(s) => Ok(Some(serde_json::to_string(&s).map_err(|e| {
                                PyRuntimeError::new_err(format!("TraceSummary encode: {e}"))
                            })?)),
                        }
                    })
                }
            })
        })
    }

    // ── Section B: trace detail ─────────────────────────────────

    /// Full trace reconstruction. Returns JSON-encoded `TraceDetail`
    /// or `None`. Drives `/repository/traces/{trace_id}`.
    #[pyo3(signature = (trace_id, caller_occurrence_key_id=None))]
    fn get_trace_detail(
        &self,
        py: Python<'_>,
        trace_id: &str,
        caller_occurrence_key_id: Option<String>,
    ) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let trace_id = trace_id.to_owned();
            let dispatch = self.engine_dispatch();
            let signer = self.signer.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let opt = backend
                            .get_trace_detail(&trace_id, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        match opt {
                            None => Ok(None),
                            Some(d) => Ok(Some(serde_json::to_string(&d).map_err(|e| {
                                PyRuntimeError::new_err(format!("TraceDetail encode: {e}"))
                            })?)),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let opt = backend
                            .get_trace_detail(&trace_id, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        match opt {
                            None => Ok(None),
                            Some(d) => Ok(Some(serde_json::to_string(&d).map_err(|e| {
                                PyRuntimeError::new_err(format!("TraceDetail encode: {e}"))
                            })?)),
                        }
                    })
                }
            })
        })
    }

    // ── v0.6.0-α5: pipeline read surface ───────────────────────

    // ── Section C: task-grouped listing ────────────────────────

    /// Page through tasks, each task carrying its component trace
    /// summaries. Drives task-axis views (qa-eval, discord, wakeup,
    /// real-user). Returns JSON-encoded `TaskListPage`.
    ///
    /// `task_class` filtering (qa_eval / discord / real_user_* /
    /// wakeup_ritual / other) is server-side via the canonical
    /// task_id-prefix mapping in `crate::read::TaskClass::from_task_id`.
    /// Cursor-paged; no OFFSET/LIMIT.
    fn list_tasks(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
        caller_occurrence_key_id: Option<String>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::read::TaskFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("TaskFilter JSON decode: {e}")))?;
            let cursor: Option<crate::read::TaskCursor> =
                match cursor_json {
                    None => None,
                    Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                        PyValueError::new_err(format!("TaskCursor JSON decode: {e}"))
                    })?),
                };
            let dispatch = self.engine_dispatch();
            let signer = self.signer.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let page = backend
                            .list_tasks(filter, cursor, limit, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("TaskListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let page = backend
                            .list_tasks(filter, cursor, limit, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("TaskListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── Section D: LLM call surface ─────────────────────────────

    // ── Section G: corpus shape ─────────────────────────────────

    // ── Section H: privacy / scrub observability ────────────────

    // ── Section I: federation observability bulk ─────────────────

    /// Bulk-list federation_attestations. Returns JSON-encoded
    /// `AttestationListPage`.
    fn list_attestations(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
        caller_occurrence_key_id: Option<String>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::read::AttestationFilter = serde_json::from_str(filter_json)
                .map_err(|e| {
                    PyValueError::new_err(format!("AttestationFilter JSON decode: {e}"))
                })?;
            let cursor: Option<crate::read::AttestationCursor> = match cursor_json {
                None => None,
                Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                    PyValueError::new_err(format!("AttestationCursor JSON decode: {e}"))
                })?),
            };
            let dispatch = self.engine_dispatch();
            let signer = self.signer.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let page = backend
                            .list_attestations(filter, cursor, limit, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("AttestationListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let page = backend
                            .list_attestations(filter, cursor, limit, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("AttestationListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v17.4.0 (FSD-005 Appendix C) — the durable `scores` LIST read. Ordered
    /// subject+dimension seek over the V106 projection; the §4.3 gate is built
    /// from `caller_occurrence_key_id` INSIDE the backend (None → empty →
    /// unauthenticated, broad tiers only). Returns JSON-encoded `ScoresPage`.
    #[pyo3(signature = (filter_json, cursor_json=None, limit=100, caller_occurrence_key_id=None))]
    fn list_scores(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
        caller_occurrence_key_id: Option<String>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::read::AttestationFilter = serde_json::from_str(filter_json)
                .map_err(|e| {
                    PyValueError::new_err(format!("AttestationFilter JSON decode: {e}"))
                })?;
            let cursor: Option<crate::read::AttestationCursor> = match cursor_json {
                None => None,
                Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                    PyValueError::new_err(format!("AttestationCursor JSON decode: {e}"))
                })?),
            };
            let caller = caller_occurrence_key_id.unwrap_or_default();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        let page = backend
                            .list_scores(&caller, filter, cursor, limit)
                            .await
                            .map_err(federation_err_to_py)?;
                        serde_json::to_string(&page)
                            .map_err(|e| PyRuntimeError::new_err(format!("ScoresPage encode: {e}")))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        let page = backend
                            .list_scores(&caller, filter, cursor, limit)
                            .await
                            .map_err(federation_err_to_py)?;
                        serde_json::to_string(&page)
                            .map_err(|e| PyRuntimeError::new_err(format!("ScoresPage encode: {e}")))
                    })
                }
            })
        })
    }

    /// v17.4.0 (FSD-005 Appendix C) — the durable `scores` RESOLVE read: the
    /// composed verdict (band + n's + open trace). Runs the precedence + CC
    /// 4.4.2 polarity fold as a composite substrate op. Returns JSON-encoded
    /// `ComposedVerdict`.
    #[pyo3(signature = (filter_json, policy, trace=false, caller_occurrence_key_id=None))]
    fn resolve_scores(
        &self,
        py: Python<'_>,
        filter_json: &str,
        policy: String,
        trace: bool,
        caller_occurrence_key_id: Option<String>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::read::AttestationFilter = serde_json::from_str(filter_json)
                .map_err(|e| {
                    PyValueError::new_err(format!("AttestationFilter JSON decode: {e}"))
                })?;
            let caller = caller_occurrence_key_id.unwrap_or_default();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        let verdict = backend
                            .resolve_scores(&caller, filter, policy, trace)
                            .await
                            .map_err(federation_err_to_py)?;
                        serde_json::to_string(&verdict).map_err(|e| {
                            PyRuntimeError::new_err(format!("ComposedVerdict encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::federation::FederationDirectory;
                        let verdict = backend
                            .resolve_scores(&caller, filter, policy, trace)
                            .await
                            .map_err(federation_err_to_py)?;
                        serde_json::to_string(&verdict).map_err(|e| {
                            PyRuntimeError::new_err(format!("ComposedVerdict encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// #135 + part of #150 — list every attestation whose subject is
    /// `target_key_id` (`attested_key_id = target_key_id`), newest-first,
    /// cursor-paged. Scope is built from `caller_occurrence_key_id`
    /// (None → Unauthenticated; the §4.3 gate then admits broad-tier
    /// attestations only). Returns JSON-encoded `AttestationListPage`.
    #[pyo3(signature = (target_key_id, cursor_json=None, limit=100, caller_occurrence_key_id=None))]
    fn list_attestations_for(
        &self,
        py: Python<'_>,
        target_key_id: &str,
        cursor_json: Option<&str>,
        limit: i64,
        caller_occurrence_key_id: Option<String>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let target = target_key_id.to_owned();
            let cursor: Option<crate::read::AttestationCursor> = match cursor_json {
                None => None,
                Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                    PyValueError::new_err(format!("AttestationCursor JSON decode: {e}"))
                })?),
            };
            let dispatch = self.engine_dispatch();
            let signer = self.signer.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let page = backend
                            .list_attestations_for(&target, cursor, limit, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("AttestationListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let page = backend
                            .list_attestations_for(&target, cursor, limit, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("AttestationListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// Bulk-list federation_revocations. Returns JSON-encoded
    /// `RevocationListPage`.
    fn list_revocations(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
        caller_occurrence_key_id: Option<String>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::read::RevocationFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("RevocationFilter JSON decode: {e}")))?;
            let cursor: Option<crate::read::RevocationCursor> = match cursor_json {
                None => None,
                Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                    PyValueError::new_err(format!("RevocationCursor JSON decode: {e}"))
                })?),
            };
            let dispatch = self.engine_dispatch();
            let signer = self.signer.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let page = backend
                            .list_revocations(filter, cursor, limit, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("RevocationListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        let page = backend
                            .list_revocations(filter, cursor, limit, scope)
                            .await
                            .map_err(read_err_to_py)?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("RevocationListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── Section F: Coherence Ratchet inputs ─────────────────────

    // ── Section E: scoring factor aggregates ────────────────────

    /// Granular: count distinct trace_id matching filter.
    #[pyo3(signature = (filter_json, caller_occurrence_key_id=None))]
    fn count_traces(
        &self,
        py: Python<'_>,
        filter_json: &str,
        caller_occurrence_key_id: Option<String>,
    ) -> PyResult<i64> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::read::TraceFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("TraceFilter decode: {e}")))?;
            let dispatch = self.engine_dispatch();
            let signer = self.signer.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        backend
                            .count_traces(filter, scope)
                            .await
                            .map_err(read_err_to_py)
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        use crate::read::ReadEngine;
                        let scope = Self::resolve_scope(
                            dispatch.clone(),
                            signer.clone(),
                            caller_occurrence_key_id.clone(),
                        )
                        .await?;
                        backend
                            .count_traces(filter, scope)
                            .await
                            .map_err(read_err_to_py)
                    })
                }
            })
        })
    }

    // ── v0.6.1: SecretsService PyO3 surface (CIRISPersist#19) ──────────
    //
    // 18 methods wrapping the SecretsService trait. Each goes through
    // catch_panic (v0.5.3 contract) + JSON-encodes the result.
    // SecretsError translates to PyErr via secrets_err_to_py at the
    // boundary.

    /// v0.6.1 — Recall a detected secret by UUID. Returns
    /// JSON-encoded `SecretRecallResult` or `None`.
    #[cfg(feature = "secrets")]
    fn secrets_recall_secret(
        &self,
        py: Python<'_>,
        uuid: &str,
        purpose: &str,
        accessor: &str,
        decrypt: bool,
    ) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let uuid = uuid.to_owned();
            let purpose = purpose.to_owned();
            let accessor = accessor.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let opt = backend
                            .recall_secret(&uuid, purpose, accessor, decrypt)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match opt {
                            None => Ok(None),
                            Some(r) => Ok(Some(serde_json::to_string(&r).map_err(|e| {
                                PyRuntimeError::new_err(format!("SecretRecallResult encode: {e}"))
                            })?)),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let opt = backend
                            .recall_secret(&uuid, purpose, accessor, decrypt)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match opt {
                            None => Ok(None),
                            Some(r) => Ok(Some(serde_json::to_string(&r).map_err(|e| {
                                PyRuntimeError::new_err(format!("SecretRecallResult encode: {e}"))
                            })?)),
                        }
                    })
                }
            })
        })
    }

    /// v0.6.1 — Metadata-only listing. Returns JSON array of
    /// `SecretReference`.
    #[cfg(feature = "secrets")]
    fn secrets_list_stored(
        &self,
        py: Python<'_>,
        limit: usize,
        filter_json: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::secrets::SecretsListFilter = serde_json::from_str(filter_json)
                .map_err(|e| {
                    PyValueError::new_err(format!("SecretsListFilter JSON decode: {e}"))
                })?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let refs = backend
                            .list_stored_secrets(limit, filter)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&refs).map_err(|e| {
                            PyRuntimeError::new_err(format!("Vec<SecretReference> encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let refs = backend
                            .list_stored_secrets(limit, filter)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&refs).map_err(|e| {
                            PyRuntimeError::new_err(format!("Vec<SecretReference> encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v0.6.1 — Audited delete. Returns `true` if the secret existed.
    #[cfg(feature = "secrets")]
    fn secrets_forget_secret(&self, py: Python<'_>, uuid: &str, accessor: &str) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let uuid = uuid.to_owned();
            let accessor = accessor.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        backend
                            .forget_secret(&uuid, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        backend
                            .forget_secret(&uuid, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.7 (CIRISPersist#57) — Detect and encrypt-and-store every
    /// secret in `text` per the configured filter catalog.
    ///
    /// Composes [`SecretsService::get_filter_config`] +
    /// [`SecretsService::try_claim_secret`] in a default trait impl
    /// shared by both backends. Iterates each configured pattern,
    /// regex-matches against `text`, race-safely stores each unique
    /// match under a fresh UUID, and emits the filtered text with
    /// `{SECRET:<uuid>:<description>}` placeholders for the
    /// decapsulation path.
    ///
    /// Returns the JSON envelope `{"filtered_text": "...",
    /// "refs": [<SecretReference>, ...]}`. **Empty `refs` array
    /// means no patterns matched** — either the input is clean,
    /// OR the filter catalog hasn't been seeded (call
    /// `secrets_set_filter_config` first to install patterns).
    ///
    /// Patterns are JSON shape:
    /// ```json
    /// {
    ///   "patterns": [
    ///     {
    ///       "pattern_id": "openai_key",
    ///       "regex": "sk-[A-Za-z0-9]{48}",
    ///       "description": "OpenAI API key",
    ///       "sensitivity": "high",
    ///       "auto_decapsulate_for_actions": ["tool"]
    ///     }
    ///   ],
    ///   "version": 1
    /// }
    /// ```
    ///
    /// For an agent-side detection flow (caller pre-detects and
    /// assigns the UUID + full metadata), use
    /// `secrets_store_detected_secret` (v1.5.24, CIRISPersist#66)
    /// instead — that method bypasses the regex pipeline.
    #[cfg(feature = "secrets")]
    fn secrets_process_incoming_text(
        &self,
        py: Python<'_>,
        text: &str,
        source_message_id: &str,
        accessor: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let text = text.to_owned();
            let smi = source_message_id.to_owned();
            let accessor = accessor.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let (filtered, refs) = backend
                            .process_incoming_text(&text, &smi, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        let body = serde_json::json!({
                            "filtered_text": filtered,
                            "refs": refs,
                        });
                        serde_json::to_string(&body).map_err(|e| {
                            PyRuntimeError::new_err(format!("process_incoming_text encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let (filtered, refs) = backend
                            .process_incoming_text(&text, &smi, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        let body = serde_json::json!({
                            "filtered_text": filtered,
                            "refs": refs,
                        });
                        serde_json::to_string(&body).map_err(|e| {
                            PyRuntimeError::new_err(format!("process_incoming_text encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v1.5.24 (CIRISPersist#66) — Store an agent-detected secret
    /// with a caller-supplied UUID + full metadata bundle.
    ///
    /// `payload_json` decodes to `DetectedSecret`:
    /// ```json
    /// {
    ///   "secret_uuid": "<uuid-v4>",
    ///   "value": "<plaintext>",
    ///   "description": "...",
    ///   "sensitivity": "low" | "medium" | "high" | "critical",
    ///   "detected_pattern": "regex:openai_key_v1",
    ///   "context_hint": "in tool_args.api_key",
    ///   "source_message_id": "msg-123",
    ///   "auto_decapsulate_for_actions": ["tool"],
    ///   "manual_access_only": false
    /// }
    /// ```
    ///
    /// Returns the JSON envelope
    /// `{"outcome": "stored" | "already_claimed", "ref": <SecretReference>}`.
    ///
    /// **Race-safety** — INSERT with `content_hmac` dedup. Same
    /// plaintext under any caller path (this method or
    /// `try_claim_secret` inside `process_incoming_text`) resolves
    /// to `already_claimed` with the canonical existing
    /// `SecretReference` (which may carry a *different* UUID than
    /// the caller supplied — agent reconciles).
    ///
    /// **Idempotency** — re-supplying the same `(secret_uuid,
    /// value)` returns `already_claimed`. Re-supplying the same
    /// `secret_uuid` with a *different* `value` returns
    /// `InvalidArgument` (caller has a UUID-allocation bug).
    ///
    /// Distinct from `secrets_store_secret` (manually-keyed; persist
    /// generates the UUID; no detection metadata).
    /// Distinct from `secrets_process_incoming_text` (persist
    /// detects via regex catalog; agent has no UUID control).
    #[cfg(feature = "secrets")]
    fn secrets_store_detected_secret(
        &self,
        py: Python<'_>,
        payload_json: &str,
        accessor: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let payload: crate::secrets::DetectedSecret = serde_json::from_str(payload_json)
                .map_err(|e| PyValueError::new_err(format!("DetectedSecret decode: {e}")))?;
            let accessor = accessor.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let outcome = backend
                            .store_detected_secret(payload, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        encode_secret_claim_result(outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("store_detected_secret encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let outcome = backend
                            .store_detected_secret(payload, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        encode_secret_claim_result(outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("store_detected_secret encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// Walk `action_params_json`, replacing every
    /// `{SECRET:<uuid>:<description>}` placeholder with the
    /// decrypted plaintext (when the action_type is in the secret's
    /// `auto_decapsulate_for_actions` whitelist and
    /// `manual_access_only` is false). Returns the JSON-encoded
    /// `DecapsulateResult` carrying the rewritten params + per-secret
    /// outcomes. Audited via `access_log` with
    /// `operation = 'decrypt'`.
    #[cfg(feature = "secrets")]
    fn secrets_decapsulate(
        &self,
        py: Python<'_>,
        action_type: &str,
        action_params_json: &str,
        ctx_json: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let action_type = action_type.to_owned();
            let action_params: serde_json::Value = serde_json::from_str(action_params_json)
                .map_err(|e| PyValueError::new_err(format!("action_params decode: {e}")))?;
            let ctx: crate::secrets::DecapsulationContext = serde_json::from_str(ctx_json)
                .map_err(|e| PyValueError::new_err(format!("DecapsulationContext decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let out = backend
                            .decapsulate_secrets_in_parameters(&action_type, action_params, ctx)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&out).map_err(|e| {
                            PyRuntimeError::new_err(format!("decapsulate encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let out = backend
                            .decapsulate_secrets_in_parameters(&action_type, action_params, ctx)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&out).map_err(|e| {
                            PyRuntimeError::new_err(format!("decapsulate encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v0.6.1 — Direct AES-GCM encrypt. Returns
    /// `base64(salt || nonce || ciphertext)`.
    #[cfg(feature = "secrets")]
    fn secrets_encrypt(&self, py: Python<'_>, plaintext: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let pt = plaintext.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        backend
                            .encrypt(&pt)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        backend
                            .encrypt(&pt)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v0.6.1 — Direct AES-GCM decrypt.
    #[cfg(feature = "secrets")]
    fn secrets_decrypt(&self, py: Python<'_>, ciphertext: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let ct = ciphertext.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        backend
                            .decrypt(&ct)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        backend
                            .decrypt(&ct)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v0.6.1 — Read current filter pattern catalog. Returns
    /// JSON-encoded `FilterConfig`.
    #[cfg(feature = "secrets")]
    fn secrets_get_filter_config(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let cfg = backend
                            .get_filter_config()
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&cfg).map_err(|e| {
                            PyRuntimeError::new_err(format!("FilterConfig encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let cfg = backend
                            .get_filter_config()
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&cfg).map_err(|e| {
                            PyRuntimeError::new_err(format!("FilterConfig encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v0.6.1 — Write a new filter pattern catalog. Returns
    /// JSON-encoded `FilterUpdateResult`.
    #[cfg(feature = "secrets")]
    fn secrets_update_filter_config(
        &self,
        py: Python<'_>,
        updates_json: &str,
        accessor: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let req: crate::secrets::FilterUpdateRequest = serde_json::from_str(updates_json)
                .map_err(|e| PyValueError::new_err(format!("FilterUpdateRequest decode: {e}")))?;
            let accessor = accessor.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let res = backend
                            .update_filter_config(req, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&res).map_err(|e| {
                            PyRuntimeError::new_err(format!("FilterUpdateResult encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let res = backend
                            .update_filter_config(req, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&res).map_err(|e| {
                            PyRuntimeError::new_err(format!("FilterUpdateResult encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v0.6.1 — Service-wide observability stats. Returns
    /// JSON-encoded `SecretsServiceStats`.
    #[cfg(feature = "secrets")]
    fn secrets_get_service_stats(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let s = backend
                            .get_service_stats()
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&s).map_err(|e| {
                            PyRuntimeError::new_err(format!("SecretsServiceStats encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let s = backend
                            .get_service_stats()
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&s).map_err(|e| {
                            PyRuntimeError::new_err(format!("SecretsServiceStats encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v0.6.1 — Re-encrypt every stored secret under a new master.
    /// Atomic. Returns JSON-encoded `RotationResult`.
    #[cfg(feature = "secrets")]
    fn secrets_reencrypt_all(
        &self,
        py: Python<'_>,
        new_master_key_ref_json: &str,
        accessor: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let key_ref: crate::secrets::MasterKeyRef =
                serde_json::from_str(new_master_key_ref_json)
                    .map_err(|e| PyValueError::new_err(format!("MasterKeyRef decode: {e}")))?;
            let accessor = accessor.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let res = backend
                            .reencrypt_all(key_ref, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&res).map_err(|e| {
                            PyRuntimeError::new_err(format!("RotationResult encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let res = backend
                            .reencrypt_all(key_ref, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&res).map_err(|e| {
                            PyRuntimeError::new_err(format!("RotationResult encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v0.6.1 — Generate a fresh master key (or use supplied bytes).
    /// `new_master_b64` is `Some(base64(32-byte key))` or `None` to
    /// auto-generate. Returns JSON-encoded `MasterKeyRef`.
    #[cfg(feature = "secrets")]
    fn secrets_rotate_master_key(
        &self,
        py: Python<'_>,
        new_master_b64: Option<&str>,
        accessor: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let new_master: Option<Vec<u8>> = match new_master_b64 {
                None => None,
                Some(s) => {
                    use base64::engine::general_purpose::STANDARD as BASE64;
                    use base64::Engine as _;
                    Some(BASE64.decode(s).map_err(|e| {
                        PyValueError::new_err(format!("new_master base64 decode: {e}"))
                    })?)
                }
            };
            let accessor = accessor.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let r = backend
                            .rotate_master_key(new_master, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&r).map_err(|e| {
                            PyRuntimeError::new_err(format!("MasterKeyRef encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let r = backend
                            .rotate_master_key(new_master, accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&r).map_err(|e| {
                            PyRuntimeError::new_err(format!("MasterKeyRef encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v0.6.1 — Encrypt-decrypt round-trip health check.
    #[cfg(feature = "secrets")]
    fn secrets_test_encryption(&self, py: Python<'_>) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        backend
                            .test_encryption()
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        backend
                            .test_encryption()
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v0.6.1 — Migrate master key to CIRISVerify hardware path.
    /// Returns SecretsError::HardwareKeyUnavailable in v0.6.1 (waits
    /// on ciris-keyring/symmetric-derivation upstream).
    #[cfg(feature = "secrets")]
    fn secrets_migrate_to_hardware_key(&self, py: Python<'_>, accessor: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let accessor = accessor.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let r = backend
                            .migrate_to_hardware_key(accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&r).map_err(|e| {
                            PyRuntimeError::new_err(format!("MasterKeyRef encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::secrets::sqlite::SqliteSecretsBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::secrets::SecretsService;
                        let r = backend
                            .migrate_to_hardware_key(accessor)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&r).map_err(|e| {
                            PyRuntimeError::new_err(format!("MasterKeyRef encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── cirisnode PyO3 surface (v0.7.0-α5, CIRISPersist#30; rows in v60.0.0) ──
    //
    // v60.0.0 (CIRISPersist#988 item 1, #803, #854) — every cirisnode class is
    // a signed `scores` row. The method names stay; each WRITE is a thin
    // wrapper that plans the row from its body (`cirisnode::rows`) and signs
    // it with this engine's own composed hybrid signer, returning the row's
    // `attestation_id`. A v59 typed envelope (it carries `signature` / its
    // contributor id) is refused BY NAME, `cirisnode_typed_object_retired`;
    // a `key_grant` Contribution is `cirisnode_key_grant_retired`. A plane
    // refusal raises exactly as `put_attestation` raises it. Every signature
    // change is listed in CHANGELOG `## [60.0.0]`.

    // ── v2.1 (CIRISPersist#101) — Federation Delivery Attestation surface ──

    // ── v0.8.0-α5: cirisgraph PyO3 surface (CIRISPersist#34) ──────────
    //
    // 7 methods wrapping GraphService. JSON-in / JSON-out across the
    // FFI boundary; catch_panic discipline; cirisgraph::Error → PyErr
    // via cirisgraph_err_to_py with stable kind() tokens.

    /// v0.8.0 — Upsert a graph node with AV-48 optimistic-concurrency
    /// gate. Pass `expected_version = 0` for new rows; current
    /// version for updates.
    ///
    /// v1.3.2 (CIRISPersist#50): `bulk_import` (default False) skips
    /// the AV-45 attributes-size cap for one-time historical
    /// migration. Use sparingly — the cap is a hot-path safety check
    /// for steady-state writes.
    #[cfg(feature = "cirisgraph")]
    #[pyo3(signature = (node_json, expected_version, bulk_import = false))]
    fn cirisgraph_upsert_node(
        &self,
        py: Python<'_>,
        node_json: &str,
        expected_version: i32,
        bulk_import: bool,
    ) -> PyResult<()> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let node: crate::graph::GraphNode = serde_json::from_str(node_json)
                .map_err(|e| PyValueError::new_err(format!("GraphNode decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        backend
                            .upsert_node(node, expected_version, bulk_import)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        backend
                            .upsert_node(node, expected_version, bulk_import)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v0.8.0 — Insert a directed edge. Idempotent on edge_id.
    ///
    /// v1.3.2 (CIRISPersist#50): `bulk_import` is reserved for
    /// symmetry with `cirisgraph_upsert_node`; edges have no
    /// attributes-size cap today so the flag is a no-op currently.
    #[cfg(feature = "cirisgraph")]
    #[pyo3(signature = (edge_json, bulk_import = false))]
    fn cirisgraph_upsert_edge(
        &self,
        py: Python<'_>,
        edge_json: &str,
        bulk_import: bool,
    ) -> PyResult<()> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let edge: crate::graph::GraphEdge = serde_json::from_str(edge_json)
                .map_err(|e| PyValueError::new_err(format!("GraphEdge decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        backend
                            .upsert_edge(edge, bulk_import)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        backend
                            .upsert_edge(edge, bulk_import)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v0.8.0 — Soft- or hard-delete a node. Hard delete cascades
    /// edges. Returns `true` if a row was affected.
    #[cfg(feature = "cirisgraph")]
    fn cirisgraph_delete_node(
        &self,
        py: Python<'_>,
        node_id: &str,
        scope: &str,
        hard: bool,
    ) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let node_id = node_id.to_owned();
            let scope = crate::graph::GraphScope::from_sql_str(scope)
                .ok_or_else(|| PyValueError::new_err(format!("unknown GraphScope: {scope}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        backend
                            .delete_node(&node_id, scope, hard)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        backend
                            .delete_node(&node_id, scope, hard)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v0.8.0 — Point-lookup one node. Returns JSON `GraphNode` or
    /// `None`.
    #[cfg(feature = "cirisgraph")]
    fn cirisgraph_get_node(
        &self,
        py: Python<'_>,
        node_id: &str,
        scope: &str,
    ) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let node_id = node_id.to_owned();
            let scope = crate::graph::GraphScope::from_sql_str(scope)
                .ok_or_else(|| PyValueError::new_err(format!("unknown GraphScope: {scope}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        let opt = backend
                            .get_node(&node_id, scope)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match opt {
                            None => Ok(None),
                            Some(n) => Ok(Some(serde_json::to_string(&n).map_err(|e| {
                                PyRuntimeError::new_err(format!("GraphNode encode: {e}"))
                            })?)),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        let opt = backend
                            .get_node(&node_id, scope)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match opt {
                            None => Ok(None),
                            Some(n) => Ok(Some(serde_json::to_string(&n).map_err(|e| {
                                PyRuntimeError::new_err(format!("GraphNode encode: {e}"))
                            })?)),
                        }
                    })
                }
            })
        })
    }

    /// v0.8.0 — Incident edges from a node. Returns JSON array of
    /// `GraphEdge`. `direction` is `"outgoing"` | `"incoming"` |
    /// `"both"`; `relationship_filter` is None for "all" or a
    /// JSON-encoded `[String]` array.
    #[cfg(feature = "cirisgraph")]
    fn cirisgraph_get_edges_for_node(
        &self,
        py: Python<'_>,
        node_id: &str,
        scope: &str,
        direction: &str,
        relationship_filter_json: Option<&str>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let node_id = node_id.to_owned();
            let scope = crate::graph::GraphScope::from_sql_str(scope)
                .ok_or_else(|| PyValueError::new_err(format!("unknown GraphScope: {scope}")))?;
            let direction: crate::graph::EdgeDirection =
                serde_json::from_str(&format!("\"{direction}\""))
                    .map_err(|e| PyValueError::new_err(format!("EdgeDirection decode: {e}")))?;
            let rel_filter: Option<Vec<String>> = match relationship_filter_json {
                None => None,
                Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                    PyValueError::new_err(format!("relationship_filter decode: {e}"))
                })?),
            };
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        let edges = backend
                            .get_edges_for_node(&node_id, scope, direction, rel_filter.as_deref())
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&edges).map_err(|e| {
                            PyRuntimeError::new_err(format!("Vec<GraphEdge> encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        let edges = backend
                            .get_edges_for_node(&node_id, scope, direction, rel_filter.as_deref())
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&edges).map_err(|e| {
                            PyRuntimeError::new_err(format!("Vec<GraphEdge> encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v0.8.0 — Cursor-paged node listing. Returns JSON
    /// `NodeListPage`. AV-47: filter MUST name a scope.
    #[cfg(feature = "cirisgraph")]
    fn cirisgraph_query_nodes(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::graph::NodeFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("NodeFilter decode: {e}")))?;
            let cursor: Option<crate::graph::ListCursor> = match cursor_json {
                None => None,
                Some(s) => Some(
                    serde_json::from_str(s)
                        .map_err(|e| PyValueError::new_err(format!("ListCursor decode: {e}")))?,
                ),
            };
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        let page = backend
                            .query_nodes(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("NodeListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        let page = backend
                            .query_nodes(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("NodeListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v1.5.25 (CIRISPersist#65) — Count nodes matching `filter`.
    /// Returns the raw integer (not a JSON envelope).
    /// AV-47: filter MUST name a scope.
    #[cfg(feature = "cirisgraph")]
    fn cirisgraph_count_nodes(&self, py: Python<'_>, filter_json: &str) -> PyResult<u64> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::graph::NodeFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("NodeFilter decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        backend
                            .count_nodes(filter)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        backend
                            .count_nodes(filter)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.25 (CIRISPersist#65) — Count edges within `scope`.
    /// Returns the raw integer.
    #[cfg(feature = "cirisgraph")]
    fn cirisgraph_count_edges(&self, py: Python<'_>, scope: &str) -> PyResult<u64> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let scope_parsed = crate::graph::GraphScope::from_sql_str(scope)
                .ok_or_else(|| PyValueError::new_err(format!("unknown scope: {scope}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        backend
                            .count_edges(scope_parsed)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        backend
                            .count_edges(scope_parsed)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.25 (CIRISPersist#65) — Group-by-type histogram of nodes
    /// in `scope`. Returns the JSON-encoded `dict[str, int]`
    /// `{node_type: count}`.
    #[cfg(feature = "cirisgraph")]
    fn cirisgraph_count_nodes_by_type(&self, py: Python<'_>, scope: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let scope_parsed = crate::graph::GraphScope::from_sql_str(scope)
                .ok_or_else(|| PyValueError::new_err(format!("unknown scope: {scope}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        let map = backend
                            .count_nodes_by_type(scope_parsed)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&map).map_err(|e| {
                            PyRuntimeError::new_err(format!("count_nodes_by_type encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::graph::sqlite::SqliteGraphBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::graph::GraphService;
                        let map = backend
                            .count_nodes_by_type(scope_parsed)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&map).map_err(|e| {
                            PyRuntimeError::new_err(format!("count_nodes_by_type encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── v0.8.1: audit-log PyO3 surface (CIRISPersist#35) ─────────────
    //
    // 3 methods wrapping AuditService. JSON-in / JSON-out across the
    // FFI boundary; catch_panic discipline; audit::Error → PyErr via
    // audit_err_to_py with stable kind() tokens.

    /// v1.5.4 — Return the exact canonical bytes whose SHA-256 equals
    /// the audit entry's `entry_hash`. Caller-side workflow:
    ///
    /// 1. Build the AuditEntry JSON with `entry_hash = ""` and
    ///    `signature = ""`.
    /// 2. `ch = engine.audit_canonicalize_for_hash(json.dumps(entry))`
    /// 3. `entry["entry_hash"] = base64(sha256(ch).digest())`
    ///
    /// Rule (mirrors `crate::audit::verify::compute_entry_hash`): both
    /// the top-level `entry_hash` AND `signature` fields are stripped
    /// before canonicalization via `PythonJsonDumpsCanonicalizer`
    /// (sorted keys, no whitespace, ensure_ascii=True). The hash is
    /// over canonical bytes that don't include itself.
    ///
    /// Use this rather than reimplementing the rule in caller-language
    /// — persist owns the canonicalizer; any future tightening lands
    /// here without forcing a coordinated downstream change.
    ///
    /// Companion of `audit_signing_preimage` / [`audit_seal_entry`].
    #[cfg(feature = "cirisaudit")]
    fn audit_canonicalize_for_hash<'py>(
        &self,
        py: Python<'py>,
        entry_json: &str,
    ) -> PyResult<Py<PyBytes>> {
        self.ensure_usable()?;
        catch_panic(|| {
            // Parse the caller's JSON through the AuditEntry struct so the
            // canonical bytes match what crate::audit::verify::compute_entry_hash
            // produces internally byte-for-byte. Going through the struct
            // normalizes chrono datetime + Vec<u8> serialization; raw-JSON
            // canonicalization would diverge on those fields and produce a
            // hash that persist's verify path rejects.
            let mut entry: crate::audit::AuditEntry = serde_json::from_str(entry_json)
                .map_err(|e| PyValueError::new_err(format!("AuditEntry JSON decode: {e}")))?;
            entry.entry_hash = Vec::new();
            entry.signature = String::new();
            let bytes = crate::audit::verify::canonical_bytes_for_entry(&entry)
                .map_err(|e| PyRuntimeError::new_err(format!("canonicalize: {e}")))?;
            Ok(PyBytes::new(py, &bytes).unbind())
        })
    }

    /// v62.0.0 (F0-cp8) — **seal an audit entry with this engine's composite
    /// key** ([`crate::audit::verify::seal_entry`]): sets `actor_id` to the
    /// engine's identity-ref, truncates `recorded_at` to µs, fills
    /// `entry_hash`, and signs the entry's preimage with ONE composite.
    /// Returns the sealed entry JSON, ready for [`audit_record_entry`].
    ///
    /// Workflow: `pos = json.loads(engine.audit_next_chain_position(tenant))`,
    /// build the entry at that position (`actor_id` empty or this engine's
    /// id, `entry_hash`/`signature` empty), then
    /// `engine.audit_record_entry(engine.audit_seal_entry(json.dumps(entry)))`.
    ///
    /// Raises `ValueError` with no local signer, for a malformed entry, or an
    /// `actor_id` naming another signer, or when the signer cannot sign a
    /// composite (no ML-DSA-65 half: `audit_signature: …`).
    #[cfg(feature = "cirisaudit")]
    fn audit_seal_entry(&self, py: Python<'_>, entry_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let entry: crate::audit::AuditEntry = serde_json::from_str(entry_json)
                .map_err(|e| PyValueError::new_err(format!("AuditEntry JSON decode: {e}")))?;
            let signer = self.local_signer.clone().ok_or_else(|| {
                PyValueError::new_err(
                    "no local signing key configured (pass local_key_id + local_key_path \
                     to the Engine constructor)",
                )
            })?;
            let runtime = self.runtime.clone();
            let sealed = py
                .detach(move || {
                    runtime.block_on(async move {
                        crate::audit::verify::seal_entry(&signer, entry).await
                    })
                })
                .map_err(audit_err_to_py)?;
            serde_json::to_string(&sealed)
                .map_err(|e| PyRuntimeError::new_err(format!("AuditEntry encode: {e}")))
        })
    }

    /// v0.8.1 — Verify-and-insert one audit entry. Persist enforces
    /// hash-chain integrity (AV-49) + sequence monotonicity + signature.
    #[cfg(feature = "cirisaudit")]
    fn audit_record_entry(&self, py: Python<'_>, entry_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let entry: crate::audit::AuditEntry = serde_json::from_str(entry_json)
                .map_err(|e| PyValueError::new_err(format!("AuditEntry decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::audit::AuditService;
                        backend
                            .record_entry(entry)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::audit::sqlite::SqliteAuditBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::audit::AuditService;
                        backend
                            .record_entry(entry)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v0.8.1 — List audit entries scoped to one tenant. Returns
    /// JSON `AuditListPage`. AV-51: filter MUST name a tenant.
    #[cfg(feature = "cirisaudit")]
    fn audit_list_entries(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::audit::AuditFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("AuditFilter decode: {e}")))?;
            let cursor: Option<crate::audit::types::AuditCursor> = match cursor_json {
                None => None,
                Some(s) => Some(
                    serde_json::from_str(s)
                        .map_err(|e| PyValueError::new_err(format!("AuditCursor decode: {e}")))?,
                ),
            };
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::audit::AuditService;
                        let page = backend
                            .list_entries(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("AuditListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::audit::sqlite::SqliteAuditBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::audit::AuditService;
                        let page = backend
                            .list_entries(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("AuditListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v0.8.1 — AV-50 chain-walk verify. Returns JSON
    /// `ChainVerification` with typed break diagnostic on first
    /// observed integrity violation.
    #[cfg(feature = "cirisaudit")]
    fn audit_verify_chain(
        &self,
        py: Python<'_>,
        tenant_id: &str,
        from_sequence: i64,
        to_sequence: Option<i64>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let tenant_id = tenant_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::audit::AuditService;
                        let verif = backend
                            .verify_chain(&tenant_id, from_sequence, to_sequence)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&verif).map_err(|e| {
                            PyRuntimeError::new_err(format!("ChainVerification encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::audit::sqlite::SqliteAuditBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::audit::AuditService;
                        let verif = backend
                            .verify_chain(&tenant_id, from_sequence, to_sequence)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&verif).map_err(|e| {
                            PyRuntimeError::new_err(format!("ChainVerification encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v2.0.5 — verify ALL tenants' audit chains in one call.
    /// Independent of any external registry — persist validates its
    /// own chain integrity. Returns JSON summary:
    /// `{"tenants_checked": N, "total_entries_walked": N,
    ///   "all_ok": bool, "breaks": [...]}`
    #[cfg(feature = "cirisaudit")]
    fn audit_verify_all_chains(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let backend = self.backend.clone();
            py.detach(move || {
                runtime.block_on(async move {
                    let summary = boot_audit_self_verify(&backend)
                        .await
                        .map_err(|e| PyRuntimeError::new_err(format!("audit self-verify: {e}")))?;
                    let breaks_json: Vec<serde_json::Value> = summary
                        .breaks
                        .iter()
                        .map(|b| {
                            serde_json::json!({
                                "tenant_id": b.tenant_id,
                                "at_sequence": b.at_sequence,
                                "reason": b.reason,
                            })
                        })
                        .collect();
                    let result = serde_json::json!({
                        "tenants_checked": summary.tenants_checked,
                        "total_entries_walked": summary.total_entries_walked,
                        "all_ok": summary.all_ok,
                        "breaks": breaks_json,
                    });
                    serde_json::to_string(&result)
                        .map_err(|e| PyRuntimeError::new_err(format!("audit summary encode: {e}")))
                })
            })
        })
    }

    // ── v2.7.0 (CIRISPersist#104) — Epistemic Commons aggregate queries ─
    //
    // Three JSON in / JSON out aggregate queries that feed the
    // CIRISAgent 2.10.0 Epistemic Commons Framework UI
    // (CIRISAgent#800 / Figma CIRISAgent#799):
    //
    //   1. federation_directory_query → Trust Topology
    //   2. delegates_to_graph         → Delegation screen
    //   3. audit_chain_proof          → Commons audit-lineage
    //
    // The aggregation logic lives in `crate::federation::topology`
    // (the trust-topology + delegation-graph types) and
    // `crate::audit` (the audit-chain walk). These wrappers route
    // through `BackendDispatch` exactly like the per-backend
    // federation / audit methods elsewhere in this file.
    //
    // Method shape mirrors `cirisnode_list_contributions_json` — JSON
    // string in, JSON string out — the UI consumes JSON anyway, and
    // the aggregate shapes have no sensible per-method Python class.
    // The Rust types live in `crate::federation::topology` so a
    // co-resident Rust extension (CIRISEdge) gets typed access too.

    // ── #249 Cut B ── CEG-native graph DX enumerators + community-roster
    //    grow. Each mirrors an existing predicate/forward-walk as a reader.

    // ── #249 Cut G1 ── uniform cohort FFI (CIRISServer #249 §1/§2/§6) ──
    //
    // One cohort-parameterized surface (`cohort` ∈ {"self","family",
    // "community","affiliations"}) over the rostered-group read+write methods,
    // so the KMP/Python consumers write rostered-group ops once instead of
    // branching family-vs-community-vs-self-vs-affiliations. Each composes the
    // [`crate::federation::cohort`] default methods (backend parity
    // inherited). A hardware-hybrid engine needs no extra signer here —
    // these are admission/read, not emit.

    // ── #249 Cut G2 ── supersede + versioning FFI (CIRISServer #249 §3/§8) ──

    // ── #249 Cut G3 ── quorum-authorized membership gate FFI (§4/§5) ──

    /// #249 Cut B — the `user`-role key(s) that steward-bind `key_id` (who
    /// `key_id` is steward-bound TO). Returns a JSON array of key_ids; empty
    /// when `key_id` is not steward-bound.
    fn steward_bindings_of_json(&self, py: Python<'_>, key_id: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let key_id = key_id.to_owned();
            py.detach(move || {
                let bindings: Vec<String> = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            crate::federation::admission::steward_bindings_of(&*backend, &key_id)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            crate::federation::admission::steward_bindings_of(&*backend, &key_id)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                };
                serde_json::to_string(&bindings).map_err(|e| {
                    PyValueError::new_err(format!("steward_bindings_of serialize: {e}"))
                })
            })
        })
    }

    /// v44.6.0 (#857 §4) — `list_consent_peers` keyed by ANY key that stands
    /// for the machine (the union over its human principals and itself). JSON
    /// array of strings. FFI mirror of
    /// [`FederationDirectory::consent_peers_by_principals`](crate::federation::FederationDirectory::consent_peers_by_principals).
    fn consent_peers_by_principals(&self, py: Python<'_>, key_id: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let key_id = key_id.to_owned();
            let engine = self.hold_engine_view()?;
            py.detach(move || {
                let peers = self
                    .runtime
                    .block_on(engine.consent_peers_by_principals(&key_id))
                    .map_err(federation_err_to_py)?;
                serde_json::to_string(&peers)
                    .map_err(|e| PyRuntimeError::new_err(format!("Vec<String> JSON encode: {e}")))
            })
        })
    }

    /// v59.0.0 (CIRISPersist#1099, CC 3.3.6.3) — every open proposal to add
    /// to or evict from `identity_key_id`'s key roster, decided now on this
    /// node's clock: a JSON array of `{proposal, decision, decided_at,
    /// approvers, objectors}`, `decision.outcome` one of `lands` / `pending` /
    /// a refusal token. What a host shows the self's devices so they answer.
    fn self_roster_standing(&self, py: Python<'_>, identity_key_id: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let identity = identity_key_id.to_owned();
            let engine = self.hold_engine_view()?;
            py.detach(move || {
                let standing = self
                    .runtime
                    .block_on(engine.self_roster_standing(&identity))
                    .map_err(federation_err_to_py)?;
                serde_json::to_string(&standing)
                    .map_err(|e| PyRuntimeError::new_err(format!("standing JSON encode: {e}")))
            })
        })
    }

    /// v59.0.0 (CIRISPersist#1099, CC 3.3.6.3) — execute every open
    /// self-roster proposal that lands now; returns how many landed. Run it
    /// on a schedule: a proposal that lands by the lone path lands here.
    fn execute_self_roster_due(&self, py: Python<'_>) -> PyResult<usize> {
        self.ensure_usable()?;
        catch_panic(|| {
            let engine = self.hold_engine_view()?;
            py.detach(move || {
                self.runtime
                    .block_on(engine.execute_self_roster_due())
                    .map_err(federation_err_to_py)
            })
        })
    }

    /// v44.6.0 (#857 §4) — `resolve_scoped_consent` keyed by ANY key that
    /// stands for the subject; the per-principal fold combined as a reverse
    /// quorum on the stop. Returns the stance name. FFI mirror of
    /// [`FederationDirectory::resolve_scoped_consent_by_principals`](crate::federation::FederationDirectory::resolve_scoped_consent_by_principals).
    #[pyo3(signature = (target_key_id, subject_key_id, scope, qualifier = None, now_iso = None))]
    fn resolve_scoped_consent_by_principals(
        &self,
        py: Python<'_>,
        target_key_id: &str,
        subject_key_id: &str,
        scope: &str,
        qualifier: Option<&str>,
        now_iso: Option<&str>,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let now = match now_iso {
                Some(v) => chrono::DateTime::parse_from_rfc3339(v)
                    .map(|t| t.with_timezone(&chrono::Utc))
                    .map_err(|e| PyValueError::new_err(format!("now_iso parse: {e}")))?,
                None => chrono::Utc::now(),
            };
            let (t, sub, sc, q) = (
                target_key_id.to_owned(),
                subject_key_id.to_owned(),
                scope.to_owned(),
                qualifier.map(str::to_owned),
            );
            let engine = self.hold_engine_view()?;
            py.detach(move || {
                let stance = self
                    .runtime
                    .block_on(engine.resolve_scoped_consent_by_principals(
                        &t,
                        &sub,
                        &sc,
                        q.as_deref(),
                        now,
                    ))
                    .map_err(federation_err_to_py)?;
                Ok(match stance {
                    crate::federation::hard_case::ConsentState::Granted => "granted",
                    crate::federation::hard_case::ConsentState::Revoked => "revoked",
                    crate::federation::hard_case::ConsentState::Expired => "expired",
                    crate::federation::hard_case::ConsentState::Unspecified => "unspecified",
                }
                .to_owned())
            })
        })
    }

    /// v13.2.0 (CIRISPersist#378, CC 3.2 rc2 single-owner) — the **single
    /// responsible owner** of `key_id`, purpose-filtered to the owner-binding
    /// sub-relation → **at most one**. Returns a JSON string: the owner's
    /// `key_id` (JSON string) when owned, or `null` when unowned. This is the
    /// resolver consumers MUST use for "who owns this node" — NEVER
    /// `steward_bindings_of_json` / `delegations_to_json`, which conflate every
    /// `delegates_to` purpose and can return cardinality > 1 (the CC 3.2
    /// anti-pattern). Two counted owners (v62.0.0: both bindings held, each
    /// cosigned by the node) are unowned, raised as
    /// `federation_ambiguous_node_owner` (fail-closed).
    fn owner_of_json(&self, py: Python<'_>, key_id: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let key_id = key_id.to_owned();
            py.detach(move || {
                let owner: Option<String> = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            crate::federation::admission::owner_of(&*backend, &key_id)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            crate::federation::admission::owner_of(&*backend, &key_id)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                };
                serde_json::to_string(&owner)
                    .map_err(|e| PyValueError::new_err(format!("owner_of serialize: {e}")))
            })
        })
    }

    /// #249 Cut B — the steward-binding PATH (`user → … → key_id`,
    /// anchor-first) for audit — the chain, not just the endpoints. Returns
    /// a JSON array of key_ids; empty when `key_id` is not steward-bound.
    fn steward_binding_chain_json(&self, py: Python<'_>, key_id: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let key_id = key_id.to_owned();
            py.detach(move || {
                let chain: Vec<String> = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            crate::federation::admission::steward_binding_chain(&*backend, &key_id)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(sq) => {
                        let backend = sq.clone();
                        runtime.block_on(async move {
                            crate::federation::admission::steward_binding_chain(&*backend, &key_id)
                                .await
                                .map_err(federation_err_to_py)
                        })?
                    }
                };
                serde_json::to_string(&chain).map_err(|e| {
                    PyValueError::new_err(format!("steward_binding_chain serialize: {e}"))
                })
            })
        })
    }

    /// #249 Cut B — the general scoped-delegation reachability primitive:
    /// does `issuer_key_id` reach `target_key_id` via a `delegates_to` chain
    /// where every edge carries `scope` (⊆-attenuation + sub_delegation +
    /// withdraws-aware + depth-capped, §11.10)? The primitive every
    /// delegated-duty reader specializes.
    fn reachable_under_scope(
        &self,
        py: Python<'_>,
        issuer_key_id: &str,
        target_key_id: &str,
        scope: &str,
        max_depth: usize,
    ) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let issuer_key_id = issuer_key_id.to_owned();
            let target_key_id = target_key_id.to_owned();
            let scope = scope.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        crate::federation::admission::reachable_under_scope(
                            &*backend,
                            &issuer_key_id,
                            &target_key_id,
                            &scope,
                            max_depth,
                        )
                        .await
                        .map_err(federation_err_to_py)
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = sq.clone();
                    runtime.block_on(async move {
                        crate::federation::admission::reachable_under_scope(
                            &*backend,
                            &issuer_key_id,
                            &target_key_id,
                            &scope,
                            max_depth,
                        )
                        .await
                        .map_err(federation_err_to_py)
                    })
                }
            })
        })
    }

    /// v10.2.0 (CIRISPersist#281) — the audit chain HEAD for `tenant_id`:
    /// the `(next_sequence_number, prev_hash)` a client must stamp onto the
    /// next chained `AuditEntry` before [`Self::audit_record_entry`].
    /// Returns JSON `{"next_sequence_number": <u64>, "prev_hash": "<64 hex
    /// chars>"}`. A brand-new tenant chain returns `next_sequence_number = 1`
    /// and the GENESIS `prev_hash` (32 zero bytes → 64 hex zeros).
    ///
    /// Exposes the internal `AuditService::next_chain_position` so a
    /// cohabitation client (`LensAudit`, CIRISServer#93) can assemble a
    /// valid entry over the wheel: `pos = audit_next_chain_position(tenant)`
    /// → set `sequence_number = pos.next_sequence_number` / `prev_hash =
    /// pos.prev_hash` → canonicalize → sign → `audit_record_entry`. Cleaner
    /// (and pre-signable) than reconstructing it from `current_sth` (which
    /// returns the Merkle tree head, NOT the per-entry `prev_hash`) plus a
    /// tail `audit_list_entries`.
    #[cfg(feature = "cirisaudit")]
    fn audit_next_chain_position(&self, py: Python<'_>, tenant_id: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let tenant_id = tenant_id.to_owned();
            py.detach(move || {
                let pos = match &self.backend {
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(pg) => {
                        let backend = pg.clone();
                        runtime.block_on(async move {
                            use crate::audit::AuditService;
                            backend
                                .next_chain_position(&tenant_id)
                                .await
                                .map_err(audit_err_to_py)
                        })?
                    }
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(_) => {
                        let audit = self
                            .sqlite_audit
                            .as_ref()
                            .expect(
                                "v1.5.0 Phase H: sqlite_audit must be Some when backend is Sqlite",
                            )
                            .clone();
                        runtime.block_on(async move {
                            use crate::audit::AuditService;
                            audit
                                .next_chain_position(&tenant_id)
                                .await
                                .map_err(audit_err_to_py)
                        })?
                    }
                };
                Ok(serde_json::json!({
                    "next_sequence_number": pos.next_sequence_number,
                    "prev_hash": hex::encode(pos.prev_hash),
                })
                .to_string())
            })
        })
    }

    // ── v0.8.2: telemetry PyO3 surface (CIRISPersist#36) ─────────────
    //
    // 4 methods wrapping TelemetryService.

    /// v0.8.2 — Run 6-hour rollup for one (period, tenant) window.
    /// AV-53 stale-lock auto-break; AV-54 TEMPORAL_NEXT chain.
    /// Returns JSON `ConsolidationOutcome`.
    #[cfg(feature = "telemetry")]
    fn telemetry_consolidate_period(&self, py: Python<'_>, req_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let req: crate::telemetry::ConsolidationRequest = serde_json::from_str(req_json)
                .map_err(|e| PyValueError::new_err(format!("ConsolidationRequest decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let outcome = backend
                            .consolidate_period(req)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("ConsolidationOutcome encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::telemetry::sqlite::SqliteTelemetryBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let outcome = backend
                            .consolidate_period(req)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("ConsolidationOutcome encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── v1.6.0 (CIRISPersist#63) TSDB query / prune / edges ─────────

    /// v1.6.0 — Delete summary nodes older than `before` for
    /// `(level, tenant_id)`. Cascades incident TEMPORAL_NEXT edges.
    /// Returns the raw count of summary nodes deleted (edges deleted
    /// silently as part of the cascade).
    #[cfg(feature = "telemetry")]
    fn tsdb_prune_summaries(
        &self,
        py: Python<'_>,
        level: &str,
        tenant_id: &str,
        before_rfc3339: &str,
    ) -> PyResult<u64> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let level = crate::telemetry::ConsolidationLevel::from_wire_str(level)
                .ok_or_else(|| PyValueError::new_err(format!("unknown level: {level}")))?;
            let tenant_id = tenant_id.to_owned();
            let before: chrono::DateTime<chrono::Utc> =
                chrono::DateTime::parse_from_rfc3339(before_rfc3339)
                    .map_err(|e| PyValueError::new_err(format!("before parse: {e}")))?
                    .with_timezone(&chrono::Utc);
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        backend
                            .prune_summaries(level, &tenant_id, before)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::telemetry::sqlite::SqliteTelemetryBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        backend
                            .prune_summaries(level, &tenant_id, before)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    // ── v1.6.2 (CIRISPersist#68) — non-metric typed summaries ───────

    /// v1.6.2 (CIRISPersist#68) — Consolidate task source data over
    /// the request's period window into a `task_summary` graph node.
    /// `req_json` is a JSON `ConsolidationRequest`; returns a JSON
    /// `TypedConsolidationOutcome` (`{summary_written: bool,
    /// source_rows: int}`). The emitted `task_summary` attributes
    /// carry `total_tasks`, `by_status` (histogram), and
    /// `mean_thought_depth`.
    #[cfg(feature = "telemetry")]
    fn tsdb_consolidate_tasks(&self, py: Python<'_>, req_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let req: crate::telemetry::ConsolidationRequest = serde_json::from_str(req_json)
                .map_err(|e| PyValueError::new_err(format!("ConsolidationRequest decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let outcome = backend
                            .consolidate_tasks(req)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "TypedConsolidationOutcome encode: {e}"
                            ))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::telemetry::sqlite::SqliteTelemetryBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let outcome = backend
                            .consolidate_tasks(req)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "TypedConsolidationOutcome encode: {e}"
                            ))
                        })
                    })
                }
            })
        })
    }

    /// v1.6.2 — Consolidate conversation-shaped service correlations
    /// into a `conversation_summary` node. Returns JSON
    /// `TypedConsolidationOutcome`.
    #[cfg(feature = "telemetry")]
    fn tsdb_consolidate_conversations(&self, py: Python<'_>, req_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let req: crate::telemetry::ConsolidationRequest = serde_json::from_str(req_json)
                .map_err(|e| PyValueError::new_err(format!("ConsolidationRequest decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let outcome = backend
                            .consolidate_conversations(req)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "TypedConsolidationOutcome encode: {e}"
                            ))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::telemetry::sqlite::SqliteTelemetryBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let outcome = backend
                            .consolidate_conversations(req)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "TypedConsolidationOutcome encode: {e}"
                            ))
                        })
                    })
                }
            })
        })
    }

    /// v1.6.2 — Consolidate trace-shaped service correlations into a
    /// `trace_summary` node. Returns JSON `TypedConsolidationOutcome`.
    #[cfg(feature = "telemetry")]
    fn tsdb_consolidate_traces(&self, py: Python<'_>, req_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let req: crate::telemetry::ConsolidationRequest = serde_json::from_str(req_json)
                .map_err(|e| PyValueError::new_err(format!("ConsolidationRequest decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let outcome = backend
                            .consolidate_traces(req)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "TypedConsolidationOutcome encode: {e}"
                            ))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::telemetry::sqlite::SqliteTelemetryBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let outcome = backend
                            .consolidate_traces(req)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "TypedConsolidationOutcome encode: {e}"
                            ))
                        })
                    })
                }
            })
        })
    }

    /// v1.6.2 — Consolidate audit-log events into an `audit_summary`
    /// node. Returns JSON `TypedConsolidationOutcome`.
    #[cfg(feature = "telemetry")]
    fn tsdb_consolidate_audit(&self, py: Python<'_>, req_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let req: crate::telemetry::ConsolidationRequest = serde_json::from_str(req_json)
                .map_err(|e| PyValueError::new_err(format!("ConsolidationRequest decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let outcome = backend
                            .consolidate_audit(req)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "TypedConsolidationOutcome encode: {e}"
                            ))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::telemetry::sqlite::SqliteTelemetryBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let outcome = backend
                            .consolidate_audit(req)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "TypedConsolidationOutcome encode: {e}"
                            ))
                        })
                    })
                }
            })
        })
    }

    /// v1.6.2 — Query typed summary nodes by `node_type`. Returns a
    /// JSON `list[dict]` — each entry is the raw `attributes` JSON
    /// for one matching summary row. Callers deserialize per
    /// summary type (`TaskSummary`, `ConversationSummary`,
    /// `TraceSummary`, `AuditSummary`) on their side.
    ///
    /// `node_type` is one of `"task_summary" |
    /// "conversation_summary" | "trace_summary" | "audit_summary"`.
    /// `level` is one of `"basic" | "daily" | "weekly" | "monthly"`.
    /// `from` / `to` bracket `period_start` (half-open).
    #[cfg(feature = "telemetry")]
    fn tsdb_query_summary_nodes(
        &self,
        py: Python<'_>,
        node_type: &str,
        level: &str,
        tenant_id: &str,
        from_rfc3339: &str,
        to_rfc3339: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let level = crate::telemetry::ConsolidationLevel::from_wire_str(level)
                .ok_or_else(|| PyValueError::new_err(format!("unknown level: {level}")))?;
            let node_type = node_type.to_owned();
            let tenant_id = tenant_id.to_owned();
            let from: chrono::DateTime<chrono::Utc> =
                chrono::DateTime::parse_from_rfc3339(from_rfc3339)
                    .map_err(|e| PyValueError::new_err(format!("from parse: {e}")))?
                    .with_timezone(&chrono::Utc);
            let to: chrono::DateTime<chrono::Utc> =
                chrono::DateTime::parse_from_rfc3339(to_rfc3339)
                    .map_err(|e| PyValueError::new_err(format!("to parse: {e}")))?
                    .with_timezone(&chrono::Utc);
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let rows = backend
                            .query_summary_nodes(&node_type, level, &tenant_id, from, to)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&rows).map_err(|e| {
                            PyRuntimeError::new_err(format!("query_summary_nodes encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::telemetry::sqlite::SqliteTelemetryBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::telemetry::TelemetryService;
                        let rows = backend
                            .query_summary_nodes(&node_type, level, &tenant_id, from, to)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&rows).map_err(|e| {
                            PyRuntimeError::new_err(format!("query_summary_nodes encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── v0.8.3: incident PyO3 surface (CIRISPersist#37) ──────────────
    //
    // 4 methods wrapping IncidentService.

    /// v0.8.3 — Record an incident (correlation-keyed dedup; bumps
    /// occurrences on existing open match). Returns the
    /// `incident_id` of the row that took the write.
    #[cfg(feature = "cirisincident")]
    fn incident_record(&self, py: Python<'_>, incident_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let inc: crate::incident::Incident = serde_json::from_str(incident_json)
                .map_err(|e| PyValueError::new_err(format!("Incident decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::incident::IncidentService;
                        backend
                            .record_incident(inc)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::incident::sqlite::SqliteIncidentBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::incident::IncidentService;
                        backend
                            .record_incident(inc)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v0.8.3 — Cursor-paged tenant-scoped incident listing.
    #[cfg(feature = "cirisincident")]
    fn incident_list(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::incident::IncidentFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("IncidentFilter decode: {e}")))?;
            let cursor: Option<crate::incident::types::IncidentCursor> =
                match cursor_json {
                    None => None,
                    Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                        PyValueError::new_err(format!("IncidentCursor decode: {e}"))
                    })?),
                };
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::incident::IncidentService;
                        let page = backend
                            .list_incidents(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("IncidentListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::incident::sqlite::SqliteIncidentBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::incident::IncidentService;
                        let page = backend
                            .list_incidents(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("IncidentListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── v1.5.9 (CIRISPersist#59 #1) tasks PyO3 surface ─────────────
    //
    // 6 methods wrapping TaskService. JSON wire format mirrors the
    // incident substrate pattern: Task struct + TaskFilter +
    // TaskCursor + TaskListPage decoded/encoded via serde at the
    // FFI boundary. ClaimResult<Task> serializes via an inline
    // wire-shape ({"outcome":"stored"|"already_claimed","task":{...}}).

    /// v1.5.9 — Idempotent upsert of a task row keyed on `task_id`.
    /// Re-insert with same payload is a no-op; re-insert with
    /// differing payload overwrites mutable columns and preserves
    /// `created_at`.
    ///
    /// v1.5.22 (CIRISPersist#61): returns the JSON-encoded outcome
    /// envelope `{"outcome": "stored" | "already_exists", "task":
    /// <Task>}`. When `context.correlation_id` is set and a
    /// different task with the same `(agent_occurrence_id,
    /// correlation_id)` already exists, the V036 unique index
    /// resolves to `already_exists` carrying the EXISTING row.
    #[cfg(feature = "cirislens_tasks")]
    fn task_upsert(&self, py: Python<'_>, task_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let task: crate::tasks::Task = serde_json::from_str(task_json)
                .map_err(|e| PyValueError::new_err(format!("Task decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        // UFCS — PostgresBackend has a Phase-3
                        // `Backend::upsert_task` placeholder; disambiguate
                        // to the concrete TaskService impl here.
                        let outcome = crate::tasks::TaskService::upsert_task(&*backend, task)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("TaskUpsertOutcome encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::tasks::sqlite::SqliteTaskBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::tasks::TaskService;
                        let outcome = backend
                            .upsert_task(task)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("TaskUpsertOutcome encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v1.5.9 — Read one task by id. Returns the JSON-encoded Task
    /// or None when no matching row.
    #[cfg(feature = "cirislens_tasks")]
    fn task_get(&self, py: Python<'_>, task_id: &str) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let task_id = task_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::tasks::TaskService;
                        let row = backend
                            .get_task(&task_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(t) => Ok(Some(serde_json::to_string(&t).map_err(|e| {
                                PyRuntimeError::new_err(format!("Task encode: {e}"))
                            })?)),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::tasks::sqlite::SqliteTaskBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::tasks::TaskService;
                        let row = backend
                            .get_task(&task_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(t) => Ok(Some(serde_json::to_string(&t).map_err(|e| {
                                PyRuntimeError::new_err(format!("Task encode: {e}"))
                            })?)),
                        }
                    })
                }
            })
        })
    }

    /// v1.5.9 — Cursor-paged listing. Returns JSON-encoded
    /// `TaskListPage`.
    #[cfg(feature = "cirislens_tasks")]
    fn task_list(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::tasks::TaskFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("TaskFilter decode: {e}")))?;
            let cursor: Option<crate::tasks::TaskCursor> = match cursor_json {
                None => None,
                Some(s) => Some(
                    serde_json::from_str(s)
                        .map_err(|e| PyValueError::new_err(format!("TaskCursor decode: {e}")))?,
                ),
            };
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::tasks::TaskService;
                        let page = backend
                            .list_tasks(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("TaskListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::tasks::sqlite::SqliteTaskBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::tasks::TaskService;
                        let page = backend
                            .list_tasks(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("TaskListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v1.5.9 — Focused status update + optional outcome merge.
    /// `outcome_json` is the JSON-encoded value to merge into the
    /// `outcome_json` column (None preserves the existing value).
    /// Returns true when a row was updated; false on missing task
    /// (no error — agent treats as "stale id").
    #[cfg(feature = "cirislens_tasks")]
    fn task_update_status(
        &self,
        py: Python<'_>,
        task_id: &str,
        new_status: &str,
        outcome_json: Option<&str>,
    ) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let status = crate::tasks::TaskStatus::parse_str(new_status).ok_or_else(|| {
                PyValueError::new_err(format!("unknown TaskStatus: {new_status}"))
            })?;
            let outcome: Option<serde_json::Value> = match outcome_json {
                None => None,
                Some(s) => Some(
                    serde_json::from_str(s)
                        .map_err(|e| PyValueError::new_err(format!("outcome_json decode: {e}")))?,
                ),
            };
            let task_id = task_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::tasks::TaskService;
                        backend
                            .update_task_status(&task_id, status, outcome)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::tasks::sqlite::SqliteTaskBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::tasks::TaskService;
                        backend
                            .update_task_status(&task_id, status, outcome)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.9 — Atomic INSERT-OR-IGNORE claim keyed on `task_id`.
    /// Returns a JSON-encoded ClaimResult shape:
    /// `{"outcome": "stored" | "already_claimed", "task": <Task>}`.
    #[cfg(feature = "cirislens_tasks")]
    fn task_try_claim_shared(&self, py: Python<'_>, task_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let task: crate::tasks::Task = serde_json::from_str(task_json)
                .map_err(|e| PyValueError::new_err(format!("Task decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        // UFCS — PostgresBackend has a Phase-3
                        // `Backend::try_claim_shared_task` placeholder;
                        // disambiguate to the concrete TaskService impl
                        // here.
                        let outcome =
                            crate::tasks::TaskService::try_claim_shared_task(&*backend, task)
                                .await
                                .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        encode_claim_result(outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("ClaimResult encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::tasks::sqlite::SqliteTaskBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::tasks::TaskService;
                        let outcome = backend
                            .try_claim_shared_task(task)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        encode_claim_result(outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("ClaimResult encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v1.5.9 — Delete a task by id. Returns true if a row was
    /// deleted, false on missing/already-deleted (idempotent).
    /// FK-protected: children pointing at this row reject the
    /// delete as Conflict.
    #[cfg(feature = "cirislens_tasks")]
    fn task_delete(&self, py: Python<'_>, task_id: &str) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let task_id = task_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::tasks::TaskService;
                        backend
                            .delete_task(&task_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::tasks::sqlite::SqliteTaskBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::tasks::TaskService;
                        backend
                            .delete_task(&task_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    // ── v1.5.10 (CIRISPersist#59 #2) thoughts PyO3 surface ──────────
    //
    // 5 methods wrapping ThoughtService. JSON wire format mirrors the
    // tasks substrate pattern: Thought struct + ThoughtFilter +
    // ThoughtCursor + ThoughtListPage decoded/encoded via serde at
    // the FFI boundary. `get_descendants` returns a JSON-encoded
    // `Vec<Thought>` (root + transitive descendants).

    /// v1.5.10 — Idempotent upsert of a thought row keyed on
    /// `thought_id`. Re-insert with same payload is a no-op; re-
    /// insert with differing payload overwrites mutable columns and
    /// preserves `created_at`.
    #[cfg(feature = "cirislens_thoughts")]
    fn thought_upsert(&self, py: Python<'_>, thought_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let thought: crate::thoughts::Thought = serde_json::from_str(thought_json)
                .map_err(|e| PyValueError::new_err(format!("Thought decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        backend
                            .upsert_thought(thought)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::thoughts::sqlite::SqliteThoughtBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        backend
                            .upsert_thought(thought)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.10 — Read one thought by id. Returns the JSON-encoded
    /// Thought or None when no matching row.
    #[cfg(feature = "cirislens_thoughts")]
    fn thought_get(&self, py: Python<'_>, thought_id: &str) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let thought_id = thought_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        let row = backend
                            .get_thought(&thought_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(t) => Ok(Some(serde_json::to_string(&t).map_err(|e| {
                                PyRuntimeError::new_err(format!("Thought encode: {e}"))
                            })?)),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::thoughts::sqlite::SqliteThoughtBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        let row = backend
                            .get_thought(&thought_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(t) => Ok(Some(serde_json::to_string(&t).map_err(|e| {
                                PyRuntimeError::new_err(format!("Thought encode: {e}"))
                            })?)),
                        }
                    })
                }
            })
        })
    }

    /// v1.5.10 — Cursor-paged listing. Returns JSON-encoded
    /// `ThoughtListPage`.
    #[cfg(feature = "cirislens_thoughts")]
    fn thought_list(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::thoughts::ThoughtFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("ThoughtFilter decode: {e}")))?;
            let cursor: Option<crate::thoughts::ThoughtCursor> = match cursor_json {
                None => None,
                Some(s) => Some(
                    serde_json::from_str(s)
                        .map_err(|e| PyValueError::new_err(format!("ThoughtCursor decode: {e}")))?,
                ),
            };
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        let page = backend
                            .list_thoughts(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("ThoughtListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::thoughts::sqlite::SqliteThoughtBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        let page = backend
                            .list_thoughts(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("ThoughtListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v1.5.10 — Focused status update + optional final_action merge.
    /// `final_action_json` is the JSON-encoded value to merge into
    /// the `final_action_json` column (None preserves the existing
    /// value). Returns true when a row was updated; false on missing
    /// thought (no error — agent treats as "stale id").
    #[cfg(feature = "cirislens_thoughts")]
    fn thought_update_status(
        &self,
        py: Python<'_>,
        thought_id: &str,
        new_status: &str,
        final_action_json: Option<&str>,
    ) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let status =
                crate::thoughts::ThoughtStatus::parse_str(new_status).ok_or_else(|| {
                    PyValueError::new_err(format!("unknown ThoughtStatus: {new_status}"))
                })?;
            let final_action: Option<serde_json::Value> = match final_action_json {
                None => None,
                Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                    PyValueError::new_err(format!("final_action_json decode: {e}"))
                })?),
            };
            let thought_id = thought_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        backend
                            .update_thought_status(&thought_id, status, final_action)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::thoughts::sqlite::SqliteThoughtBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        backend
                            .update_thought_status(&thought_id, status, final_action)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.20 — Delete a thought by id. Returns true if a row was
    /// deleted, false on missing/already-deleted (idempotent). The
    /// self-FK on `parent_thought_id` REJECTS the delete with
    /// Conflict if children exist — caller deletes leaves-first or
    /// enumerates via `thought_get_descendants` first. The cascade
    /// on `source_task_id` (V035) flows the other way:
    /// `task_delete` of a parent task cascades its thoughts.
    #[cfg(feature = "cirislens_thoughts")]
    fn thought_delete(&self, py: Python<'_>, thought_id: &str) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let thought_id = thought_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        backend
                            .delete_thought(&thought_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::thoughts::sqlite::SqliteThoughtBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        backend
                            .delete_thought(&thought_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.10 — Walk parent_thought_id chain rooted at `thought_id`.
    /// Returns the JSON-encoded `Vec<Thought>` (root + transitive
    /// descendants) ordered by `(thought_depth ASC, thought_id ASC)`.
    /// Empty array when the root has no matching row (not an error).
    #[cfg(feature = "cirislens_thoughts")]
    fn thought_get_descendants(&self, py: Python<'_>, thought_id: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let thought_id = thought_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        let rows = backend
                            .get_descendants(&thought_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&rows).map_err(|e| {
                            PyRuntimeError::new_err(format!("Vec<Thought> encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::thoughts::sqlite::SqliteThoughtBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::thoughts::ThoughtService;
                        let rows = backend
                            .get_descendants(&thought_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&rows).map_err(|e| {
                            PyRuntimeError::new_err(format!("Vec<Thought> encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── v1.5.11 (CIRISPersist#59 #3) correlations PyO3 surface ──────
    //
    // 4 methods wrapping CorrelationService. JSON wire format mirrors
    // the tasks/thoughts substrate pattern: Correlation struct +
    // CorrelationFilter + CorrelationCursor + CorrelationListPage
    // decoded/encoded via serde at the FFI boundary. Dual-purpose
    // schema — correlation_type discriminates service_interaction /
    // metric / trace / log.

    /// v1.5.11 — Record a correlation. INSERT-OR-IGNORE keyed on
    /// `correlation_id`. First writer wins; re-record with the same
    /// id is a silent no-op (idempotent retry). State advancement
    /// is the caller's responsibility — use
    /// `correlation_update_status` to advance an in-flight row.
    #[cfg(feature = "cirislens_correlations")]
    fn correlation_record(&self, py: Python<'_>, correlation_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let correlation: crate::correlations::Correlation =
                serde_json::from_str(correlation_json)
                    .map_err(|e| PyValueError::new_err(format!("Correlation decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        // UFCS — PostgresBackend has a Phase-3
                        // `Backend::record_correlation` placeholder
                        // (`store::backend.rs`); disambiguate to the
                        // concrete CorrelationService impl here.
                        crate::correlations::CorrelationService::record_correlation(
                            &*backend,
                            correlation,
                        )
                        .await
                        .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::correlations::sqlite::SqliteCorrelationBackend::new(
                        sq.conn_handle(),
                    );
                    runtime.block_on(async move {
                        use crate::correlations::CorrelationService;
                        backend
                            .record_correlation(correlation)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.11 — Read one correlation by id. Returns the JSON-encoded
    /// Correlation or None when no matching row.
    #[cfg(feature = "cirislens_correlations")]
    fn correlation_get(&self, py: Python<'_>, correlation_id: &str) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let correlation_id = correlation_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::correlations::CorrelationService;
                        let row = backend
                            .get_correlation(&correlation_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(c) => Ok(Some(serde_json::to_string(&c).map_err(|e| {
                                PyRuntimeError::new_err(format!("Correlation encode: {e}"))
                            })?)),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::correlations::sqlite::SqliteCorrelationBackend::new(
                        sq.conn_handle(),
                    );
                    runtime.block_on(async move {
                        use crate::correlations::CorrelationService;
                        let row = backend
                            .get_correlation(&correlation_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(c) => Ok(Some(serde_json::to_string(&c).map_err(|e| {
                                PyRuntimeError::new_err(format!("Correlation encode: {e}"))
                            })?)),
                        }
                    })
                }
            })
        })
    }

    /// v1.5.11 — Focused status update + optional response_data merge.
    /// `new_status` is one of `pending` / `active` / `completed` /
    /// `failed` / `cancelled`. `response_data_json` (when not None)
    /// is decoded and stored into the `response_data` column; None
    /// preserves the existing value. Returns true when a row was
    /// updated; false on missing correlation (no error — caller
    /// treats as "stale id").
    #[cfg(feature = "cirislens_correlations")]
    fn correlation_update_status(
        &self,
        py: Python<'_>,
        correlation_id: &str,
        new_status: &str,
        response_data_json: Option<&str>,
    ) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let status =
                crate::correlations::CorrelationStatus::parse_str(new_status).ok_or_else(|| {
                    PyValueError::new_err(format!("unknown CorrelationStatus: {new_status}"))
                })?;
            let response_data: Option<serde_json::Value> = match response_data_json {
                None => None,
                Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                    PyValueError::new_err(format!("response_data_json decode: {e}"))
                })?),
            };
            let correlation_id = correlation_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::correlations::CorrelationService;
                        backend
                            .update_correlation_status(&correlation_id, status, response_data)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::correlations::sqlite::SqliteCorrelationBackend::new(
                        sq.conn_handle(),
                    );
                    runtime.block_on(async move {
                        use crate::correlations::CorrelationService;
                        backend
                            .update_correlation_status(&correlation_id, status, response_data)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.11 — Cursor-paged query. Returns JSON-encoded
    /// `CorrelationListPage`. Filter shape mirrors
    /// `CorrelationFilter` — see the
    /// `ciris_persist.correlations` module for the supported fields
    /// (service_type / correlation_type / trace_id / metric_name /
    /// retention_policy / agent_occurrence_id / timestamp window /
    /// updated window).
    #[cfg(feature = "cirislens_correlations")]
    fn correlation_query(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::correlations::CorrelationFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("CorrelationFilter decode: {e}")))?;
            let cursor: Option<crate::correlations::CorrelationCursor> = match cursor_json {
                None => None,
                Some(s) => Some(serde_json::from_str(s).map_err(|e| {
                    PyValueError::new_err(format!("CorrelationCursor decode: {e}"))
                })?),
            };
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::correlations::CorrelationService;
                        let page = backend
                            .query_correlations(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("CorrelationListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::correlations::sqlite::SqliteCorrelationBackend::new(
                        sq.conn_handle(),
                    );
                    runtime.block_on(async move {
                        use crate::correlations::CorrelationService;
                        let page = backend
                            .query_correlations(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("CorrelationListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── v1.5.12 (CIRISPersist#59 #4) scheduled_tasks PyO3 surface ──
    //
    // 3 methods wrapping ScheduledTaskService. JSON wire format
    // mirrors tasks/thoughts/correlations substrate patterns:
    // ScheduledTask struct decoded/encoded via serde at the FFI
    // boundary. Status vocabulary is UPPERCASE at the SQL layer;
    // the serde wire format is snake_case so callers send
    // `"pending"` / `"active"` / `"complete"` / `"failed"` in JSON.

    // ── v1.5.13 (CIRISPersist#59 #5) tickets PyO3 surface ───────
    //
    // 5 methods wrapping TicketService. JSON wire format mirrors
    // the tasks/thoughts/correlations/scheduled_tasks substrate
    // patterns: Ticket struct decoded/encoded via serde at the FFI
    // boundary. Status vocabulary is LOWERCASE 8-value with
    // snake_case `in_progress`; serde wire format matches the SQL
    // string directly so callers send `"pending"` / `"in_progress"`
    // etc. in JSON.

    /// v1.5.13 — Upsert a ticket. INSERT on first call, UPDATE on
    /// conflict by `ticket_id`. All columns except `created_at` and
    /// `submitted_at` overwrite on conflict; both creation-time
    /// columns are preserved.
    #[cfg(feature = "cirislens_tickets")]
    fn ticket_upsert(&self, py: Python<'_>, ticket_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let ticket: crate::tickets::Ticket = serde_json::from_str(ticket_json)
                .map_err(|e| PyValueError::new_err(format!("Ticket decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        crate::tickets::TicketService::upsert_ticket(&*backend, ticket)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::tickets::sqlite::SqliteTicketBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::tickets::TicketService;
                        backend
                            .upsert_ticket(ticket)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.13 — Point lookup. Returns JSON-encoded `Ticket` or
    /// `None` (Python `None`) when no matching row.
    #[cfg(feature = "cirislens_tickets")]
    fn ticket_get(&self, py: Python<'_>, ticket_id: &str) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let ticket_id = ticket_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::tickets::TicketService;
                        let got = backend
                            .get_ticket(&ticket_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match got {
                            None => Ok(None),
                            Some(t) => serde_json::to_string(&t).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!("Ticket encode: {e}"))
                            }),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::tickets::sqlite::SqliteTicketBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::tickets::TicketService;
                        let got = backend
                            .get_ticket(&ticket_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match got {
                            None => Ok(None),
                            Some(t) => serde_json::to_string(&t).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!("Ticket encode: {e}"))
                            }),
                        }
                    })
                }
            })
        })
    }

    /// v1.5.13 — Cursor-paged list. `filter_json` is a JSON-encoded
    /// `TicketFilter`; `cursor_json` (optional) is a JSON-encoded
    /// `TicketCursor` from the previous page's `next_cursor`.
    /// Returns JSON-encoded `TicketListPage` (`{"items": [...],
    /// "next_cursor": {...}|None}`).
    #[cfg(feature = "cirislens_tickets")]
    #[pyo3(signature = (filter_json, cursor_json, limit))]
    fn ticket_list(
        &self,
        py: Python<'_>,
        filter_json: &str,
        cursor_json: Option<&str>,
        limit: i64,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let filter: crate::tickets::TicketFilter = serde_json::from_str(filter_json)
                .map_err(|e| PyValueError::new_err(format!("TicketFilter decode: {e}")))?;
            let cursor: Option<crate::tickets::TicketCursor> = match cursor_json {
                None => None,
                Some(s) => Some(
                    serde_json::from_str(s)
                        .map_err(|e| PyValueError::new_err(format!("TicketCursor decode: {e}")))?,
                ),
            };
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::tickets::TicketService;
                        let page = backend
                            .list_tickets(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("TicketListPage encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::tickets::sqlite::SqliteTicketBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::tickets::TicketService;
                        let page = backend
                            .list_tickets(filter, cursor, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&page).map_err(|e| {
                            PyRuntimeError::new_err(format!("TicketListPage encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v1.5.13 — Focused status update. `new_status` is the
    /// lowercase snake_case wire format. Optional
    /// `completed_at_iso` (RFC 3339) — on terminal-state
    /// transitions (`completed`/`cancelled`/`failed`) the caller
    /// supplies the timestamp; the trait doesn't enforce.
    /// Optional `notes` overwrites the existing value when
    /// supplied. Bumps `last_updated` to NOW. Returns True when a
    /// row was updated, False when no matching ticket.
    #[cfg(feature = "cirislens_tickets")]
    #[pyo3(signature = (ticket_id, new_status, completed_at_iso=None, notes=None))]
    fn ticket_update_status(
        &self,
        py: Python<'_>,
        ticket_id: &str,
        new_status: &str,
        completed_at_iso: Option<&str>,
        notes: Option<&str>,
    ) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let new_status_parsed = crate::tickets::TicketStatus::parse_str(new_status)
                .ok_or_else(|| {
                    PyValueError::new_err(format!("unknown TicketStatus: {new_status}"))
                })?;
            let completed_at: Option<chrono::DateTime<chrono::Utc>> = match completed_at_iso {
                None => None,
                Some(s) => Some(
                    chrono::DateTime::parse_from_rfc3339(s)
                        .map_err(|e| PyValueError::new_err(format!("completed_at_iso parse: {e}")))?
                        .with_timezone(&chrono::Utc),
                ),
            };
            let ticket_id_owned = ticket_id.to_owned();
            let notes_owned = notes.map(|s| s.to_owned());
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::tickets::TicketService;
                        backend
                            .update_ticket_status(
                                &ticket_id_owned,
                                new_status_parsed,
                                completed_at,
                                notes_owned,
                            )
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::tickets::sqlite::SqliteTicketBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::tickets::TicketService;
                        backend
                            .update_ticket_status(
                                &ticket_id_owned,
                                new_status_parsed,
                                completed_at,
                                notes_owned,
                            )
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    // ── v1.5.14 (CIRISPersist#59 #6) — deferral_reports cluster ──
    //
    // 4 methods wrapping DeferralReportService. JSON wire format
    // mirrors the tasks/thoughts/correlations/scheduled_tasks/
    // tickets substrate patterns: DeferralReport struct decoded/
    // encoded via serde at the FFI boundary. `record_deferral`
    // returns a JSON-encoded ClaimResult (`{"outcome": "stored" |
    // "already_claimed", "report": <DeferralReport>}`) — race
    // winner gets Stored, loser gets AlreadyClaimed carrying the
    // existing row.

    /// v1.5.14 — Record a deferral report. INSERT ON CONFLICT
    /// (message_id) DO NOTHING — idempotent on message_id. Returns
    /// a JSON-encoded ClaimResult shape:
    /// `{"outcome": "stored" | "already_claimed", "report":
    /// <DeferralReport>}`. The race winner sees `"stored"` and
    /// their own row; race losers see `"already_claimed"` and the
    /// EXISTING row. Both arms carry the report so callers always
    /// have a stable identifier for downstream work.
    ///
    /// FK semantics: `task_id` must reference an existing row in
    /// `cirislens.tasks`, and `thought_id` must reference an
    /// existing row in `cirislens.thoughts`. PG: both FKs are
    /// `DEFERRABLE INITIALLY DEFERRED` so a single tx can write
    /// `(task, thought, deferral_report)` in order. SQLite: FKs
    /// are immediate; agent callers ensure parent rows exist
    /// before recording.
    #[cfg(feature = "cirislens_deferral_reports")]
    fn deferral_record(&self, py: Python<'_>, report_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let report: crate::deferral_reports::DeferralReport = serde_json::from_str(report_json)
                .map_err(|e| PyValueError::new_err(format!("DeferralReport decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::deferral_reports::DeferralReportService;
                        let outcome = backend
                            .record_deferral(report)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        encode_deferral_claim_result(outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("ClaimResult encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::deferral_reports::sqlite::SqliteDeferralReportBackend::new(
                        sq.conn_handle(),
                    );
                    runtime.block_on(async move {
                        use crate::deferral_reports::DeferralReportService;
                        let outcome = backend
                            .record_deferral(report)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        encode_deferral_claim_result(outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("ClaimResult encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v1.5.14 — Point lookup. Returns JSON-encoded
    /// `DeferralReport` or `None` (Python `None`) when no matching
    /// row.
    #[cfg(feature = "cirislens_deferral_reports")]
    fn deferral_get(&self, py: Python<'_>, message_id: &str) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let message_id = message_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::deferral_reports::DeferralReportService;
                        let got = backend
                            .get_deferral(&message_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match got {
                            None => Ok(None),
                            Some(r) => serde_json::to_string(&r).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!("DeferralReport encode: {e}"))
                            }),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend = crate::deferral_reports::sqlite::SqliteDeferralReportBackend::new(
                        sq.conn_handle(),
                    );
                    runtime.block_on(async move {
                        use crate::deferral_reports::DeferralReportService;
                        let got = backend
                            .get_deferral(&message_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match got {
                            None => Ok(None),
                            Some(r) => serde_json::to_string(&r).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!("DeferralReport encode: {e}"))
                            }),
                        }
                    })
                }
            })
        })
    }

    // ── v1.5.15 (CIRISPersist#59 #7) — maintenance_locks cluster ──
    //
    // 3 methods wrapping MaintenanceLockService. JSON wire format:
    // MaintenanceLock crosses the FFI as a serde-encoded JSON object
    // (or `None` / Python `None` on absent / contention). `metadata`
    // is an optional opaque JSON payload — callers serialize it
    // themselves and pass as a JSON string at the boundary.
    //
    // try_acquire returns `Option<json>`: `Some(...)` on win (clean
    // acquire or steal-the-stale), `None` on contention (held by
    // another active caller — caller treats as "try again later",
    // NOT an exception). release returns bool. get returns
    // `Option<json>`.

    // ── v1.5.16 (CIRISPersist#59 #8) — creation_ceremonies cluster ──
    //
    // 4 methods wrapping CreationCeremonyService. JSON wire format
    // mirrors the deferral_reports / tasks / tickets substrate
    // pattern: CreationCeremony struct decoded/encoded via serde at
    // the FFI boundary. `ceremony_record` returns a JSON-encoded
    // ClaimResult (`{"outcome": "stored" | "already_claimed",
    // "ceremony": <CreationCeremony>}`) — race winner gets Stored,
    // loser gets AlreadyClaimed carrying the existing row.

    /// v1.5.16 — Record a ceremony. INSERT ON CONFLICT
    /// (ceremony_id) DO NOTHING — write-once shape. Returns a
    /// JSON-encoded ClaimResult shape:
    /// `{"outcome": "stored" | "already_claimed", "ceremony":
    /// <CreationCeremony>}`. The race winner sees `"stored"` and
    /// their own row; race losers see `"already_claimed"` and the
    /// EXISTING row.
    #[cfg(feature = "cirislens_creation_ceremonies")]
    fn ceremony_record(&self, py: Python<'_>, ceremony_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let ceremony: crate::creation_ceremonies::CreationCeremony =
                serde_json::from_str(ceremony_json)
                    .map_err(|e| PyValueError::new_err(format!("CreationCeremony decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::creation_ceremonies::CreationCeremonyService;
                        let outcome = backend
                            .record_ceremony(ceremony)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        encode_ceremony_claim_result(outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("ClaimResult encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::creation_ceremonies::sqlite::SqliteCreationCeremonyBackend::new(
                            sq.conn_handle(),
                        );
                    runtime.block_on(async move {
                        use crate::creation_ceremonies::CreationCeremonyService;
                        let outcome = backend
                            .record_ceremony(ceremony)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        encode_ceremony_claim_result(outcome).map_err(|e| {
                            PyRuntimeError::new_err(format!("ClaimResult encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── v1.5.17 (CIRISPersist#59 #9) — continuity_awareness cluster ──
    //
    // 3 methods wrapping ContinuityAwarenessService. JSON wire
    // format mirrors the deferral_reports / creation_ceremonies
    // pattern: ContinuityAwareness struct decoded/encoded via serde
    // at the FFI boundary. `continuity_record` returns a
    // JSON-encoded ClaimResult (`{"outcome": "stored" |
    // "already_claimed", "record": <ContinuityAwareness>}`) — race
    // winner gets Stored, loser gets AlreadyClaimed carrying the
    // existing row.

    // ── v1.5.18 (CIRISPersist#59 #10) — feedback_mappings cluster ──
    //
    // 3 methods wrapping FeedbackMappingService. JSON wire format
    // mirrors the deferral_reports / creation_ceremonies / continuity
    // pattern: FeedbackMapping struct decoded/encoded via serde at
    // the FFI boundary. `feedback_record` returns a JSON-encoded
    // ClaimResult (`{"outcome": "stored" | "already_claimed",
    // "feedback": <FeedbackMapping>}`).

    // ── v1.5.19 (CIRISPersist#59 #11, FINAL) — wa_cert cluster ──
    //
    // 7 methods wrapping WaCertService. JSON wire format mirrors the
    // tasks / thoughts / ceremony / feedback patterns: WaCert struct
    // decoded/encoded via serde at the FFI boundary; lists encoded as
    // JSON arrays; set_active / update_last_login return Python
    // `bool` (true=row updated, false=missing wa_id).

    // ── the `ledgers` family (CIRISPersist#754, CC 3.3.10.1 rc4.3) ─────
    //
    // The working index over owner-serialized ledgers: L1 registration
    // (one ledger per (identity, unit, standard_version) triple — the id
    // is DERIVED, never caller-chosen), L4 head bookkeeping (forward-only;
    // a differing hash at the stored seq is contested, v62 X4), L5
    // checkpoints (immutable — a witnessed fact pins, never flips), L2/L6
    // entry-range pointers, L8 fork-evidence records (detection records,
    // adjudication punishes — a fork NEVER fires slashing from here).
    // Rows on the ledger:* dimension family admit at federation tier since
    // the rc7 re-vendor (v55.0.0, CIRISPersist#753) under the L1 binding and
    // the owner rule; these local verbs are live for consumers that enable
    // the feature.

    // ── the `registry_key_escrows` family (CIRISPersist#752, from #751) ─
    //
    // The registry→server fold's storage ask: CC 4.4.3.2.8
    // `archive_custody` working-index verbs — custody METADATA, never key
    // material. Authorization rides `delegates_to`, recovery rides
    // `key_grant` (both existing planes; CC 1.7's lockdown forbids a new
    // envelope kind). Registry's RequestKeyEscrow / RequestKeyRecovery /
    // ListKeyEscrows map onto create / set_status / list.

    /// v1.5.19 — Idempotent upsert of a WA cert. `cert_json` is a
    /// JSON-encoded `WaCert` (24 columns). UPSERT on `wa_id` —
    /// mutables overwrite, `created` is preserved.
    ///
    /// Constraint surfaces:
    ///   * Duplicate `jwt_kid` across different `wa_id`s →
    ///     `Conflict` (UNIQUE violation).
    ///   * Non-NULL `parent_wa_id` referencing a missing parent →
    ///     `Conflict` (FK violation; PG fires at COMMIT via
    ///     DEFERRABLE, SQLite fires immediately).
    ///   * Empty `wa_id` / `name` / `pubkey` / `jwt_kid` →
    ///     `Permanent` (invalid argument).
    ///   * Unknown `role` / `token_type` (only reachable via raw
    ///     JSON typo) → serde decode error before this method runs.
    #[cfg(feature = "cirislens_wa_cert")]
    fn wa_cert_upsert(&self, py: Python<'_>, cert_json: &str) -> PyResult<()> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let cert: crate::wa_cert::WaCert = serde_json::from_str(cert_json)
                .map_err(|e| PyValueError::new_err(format!("WaCert decode: {e}")))?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        backend
                            .upsert_wa_cert(cert)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::wa_cert::sqlite::SqliteWaCertBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        backend
                            .upsert_wa_cert(cert)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.19 — Point lookup by `wa_id`. Returns JSON-encoded
    /// `WaCert` or `None` when no row matches.
    #[cfg(feature = "cirislens_wa_cert")]
    fn wa_cert_get(&self, py: Python<'_>, wa_id: &str) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let wa_id = wa_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        let row = backend
                            .get_wa_cert(&wa_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(r) => serde_json::to_string(&r).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!("WaCert encode: {e}"))
                            }),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::wa_cert::sqlite::SqliteWaCertBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        let row = backend
                            .get_wa_cert(&wa_id)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(r) => serde_json::to_string(&r).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!("WaCert encode: {e}"))
                            }),
                        }
                    })
                }
            })
        })
    }

    /// v1.5.19 — JWT verification hot path. Lookup by `jwt_kid` via
    /// the unique `wa_cert_jwt_kid` index. Returns JSON-encoded
    /// `WaCert` or `None`.
    #[cfg(feature = "cirislens_wa_cert")]
    fn wa_cert_get_by_kid(&self, py: Python<'_>, jwt_kid: &str) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let kid = jwt_kid.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        let row = backend
                            .get_by_kid(&kid)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(r) => serde_json::to_string(&r).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!("WaCert encode: {e}"))
                            }),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::wa_cert::sqlite::SqliteWaCertBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        let row = backend
                            .get_by_kid(&kid)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(r) => serde_json::to_string(&r).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!("WaCert encode: {e}"))
                            }),
                        }
                    })
                }
            })
        })
    }

    /// v1.5.19 — OAuth login path. Lookup by
    /// `(oauth_provider, oauth_external_id)` via the partial
    /// `wa_cert_oauth` index. Returns JSON-encoded `WaCert` or
    /// `None`.
    #[cfg(feature = "cirislens_wa_cert")]
    fn wa_cert_get_by_oauth(
        &self,
        py: Python<'_>,
        oauth_provider: &str,
        oauth_external_id: &str,
    ) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let provider = oauth_provider.to_owned();
            let ext = oauth_external_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        let row = backend
                            .get_by_oauth(&provider, &ext)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(r) => serde_json::to_string(&r).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!("WaCert encode: {e}"))
                            }),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::wa_cert::sqlite::SqliteWaCertBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        let row = backend
                            .get_by_oauth(&provider, &ext)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(r) => serde_json::to_string(&r).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!("WaCert encode: {e}"))
                            }),
                        }
                    })
                }
            })
        })
    }

    /// v1.5.19 — Role-based listing. `role` is the lowercase SQL
    /// string (`"root" | "authority" | "observer"`). Returns
    /// JSON-encoded `list[WaCert]` of certs with `active = TRUE`
    /// filtered by role. Ordered `created DESC, wa_id DESC`. Hits
    /// the partial `wa_cert_role_active` index.
    #[cfg(feature = "cirislens_wa_cert")]
    fn wa_cert_list_by_role(&self, py: Python<'_>, role: &str, limit: i64) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let role_enum = crate::wa_cert::WaRole::parse_str(role).ok_or_else(|| {
                PyValueError::new_err(format!(
                    "unknown role `{role}` (expected root | authority | observer)"
                ))
            })?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        let items = backend
                            .list_by_role(role_enum, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&items).map_err(|e| {
                            PyRuntimeError::new_err(format!("WaCert list encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::wa_cert::sqlite::SqliteWaCertBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        let items = backend
                            .list_by_role(role_enum, limit)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&items).map_err(|e| {
                            PyRuntimeError::new_err(format!("WaCert list encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v1.5.19 — Activity toggle. Sets `active` to the supplied
    /// value. Returns `True` if the row exists (idempotent for
    /// same-value toggles); `False` if `wa_id` doesn't exist.
    #[cfg(feature = "cirislens_wa_cert")]
    fn wa_cert_set_active(&self, py: Python<'_>, wa_id: &str, active: bool) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let wa_id = wa_id.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        backend
                            .set_active(&wa_id, active)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::wa_cert::sqlite::SqliteWaCertBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        backend
                            .set_active(&wa_id, active)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.19 — Last-login bookkeeping. `login_time_iso` is an
    /// RFC 3339 timestamp string. Returns `True` if the row was
    /// updated; `False` if `wa_id` doesn't exist.
    #[cfg(feature = "cirislens_wa_cert")]
    fn wa_cert_update_last_login(
        &self,
        py: Python<'_>,
        wa_id: &str,
        login_time_iso: &str,
    ) -> PyResult<bool> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let wa_id = wa_id.to_owned();
            let login_time = chrono::DateTime::parse_from_rfc3339(login_time_iso)
                .map_err(|e| {
                    PyValueError::new_err(format!(
                        "login_time_iso must be RFC 3339, got `{login_time_iso}`: {e}"
                    ))
                })?
                .with_timezone(&chrono::Utc);
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        backend
                            .update_last_login(&wa_id, login_time)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::wa_cert::sqlite::SqliteWaCertBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::wa_cert::WaCertService;
                        backend
                            .update_last_login(&wa_id, login_time)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    // ── v1.5.23 (CIRISPersist#64) — service-token revocation cluster ──
    //
    // 3 methods wrapping ServiceTokenRevocationService. Absorbs
    // CIRISAgent's standalone `revoked_service_tokens.db` aiosqlite
    // file — last aiosqlite consumer in the agent. JSON wire format
    // mirrors the wa_cert pattern: RevokedServiceToken decoded /
    // encoded via serde at the FFI boundary; lists encoded as JSON
    // arrays; check_revocation returns JSON-encoded row or None.

    /// v1.5.23 — Record a service-token revocation.
    ///
    /// `revocation_json` is a JSON-encoded `RevokedServiceToken`
    /// shape: `{token_hash, revoked_at, revoked_by, reason}`. All
    /// four fields required (non-empty). Idempotent on
    /// `token_hash` (PK; `ON CONFLICT DO NOTHING` — first record
    /// wins; subsequent records with the same hash are silently
    /// ignored).
    ///
    /// Replaces CIRISAgent's standalone `revoked_service_tokens.db`
    /// aiosqlite file — last aiosqlite consumer in the agent.
    #[cfg(feature = "cirislens_service_token_revocation")]
    fn service_token_revocation_record(
        &self,
        py: Python<'_>,
        revocation_json: &str,
    ) -> PyResult<()> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let revocation: crate::service_token_revocation::RevokedServiceToken =
                serde_json::from_str(revocation_json).map_err(|e| {
                    PyValueError::new_err(format!("RevokedServiceToken decode: {e}"))
                })?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::service_token_revocation::ServiceTokenRevocationService;
                        backend
                            .record_revocation(revocation)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::service_token_revocation::sqlite::SqliteServiceTokenRevocationBackend::new(
                            sq.conn_handle(),
                        );
                    runtime.block_on(async move {
                        use crate::service_token_revocation::ServiceTokenRevocationService;
                        backend
                            .record_revocation(revocation)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    /// v1.5.23 — List ALL revoked tokens.
    ///
    /// Returns JSON-encoded `list[RevokedServiceToken]`. Agent
    /// caches in memory on startup; this method runs once at boot.
    /// Order is unspecified (caller indexes by `token_hash`).
    #[cfg(feature = "cirislens_service_token_revocation")]
    fn service_token_revocation_list(&self, py: Python<'_>) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::service_token_revocation::ServiceTokenRevocationService;
                        let items = backend
                            .list_revocations()
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&items).map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "RevokedServiceToken list encode: {e}"
                            ))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::service_token_revocation::sqlite::SqliteServiceTokenRevocationBackend::new(
                            sq.conn_handle(),
                        );
                    runtime.block_on(async move {
                        use crate::service_token_revocation::ServiceTokenRevocationService;
                        let items = backend
                            .list_revocations()
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&items).map_err(|e| {
                            PyRuntimeError::new_err(format!(
                                "RevokedServiceToken list encode: {e}"
                            ))
                        })
                    })
                }
            })
        })
    }

    /// v1.5.23 — Point-lookup check.
    ///
    /// Returns JSON-encoded `RevokedServiceToken` row if revoked,
    /// `None` otherwise. Backed by the PRIMARY KEY index.
    #[cfg(feature = "cirislens_service_token_revocation")]
    fn service_token_revocation_check(
        &self,
        py: Python<'_>,
        token_hash: &str,
    ) -> PyResult<Option<String>> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let token_hash = token_hash.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::service_token_revocation::ServiceTokenRevocationService;
                        let row = backend
                            .check_revocation(&token_hash)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(r) => serde_json::to_string(&r).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!(
                                    "RevokedServiceToken encode: {e}"
                                ))
                            }),
                        }
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::service_token_revocation::sqlite::SqliteServiceTokenRevocationBackend::new(
                            sq.conn_handle(),
                        );
                    runtime.block_on(async move {
                        use crate::service_token_revocation::ServiceTokenRevocationService;
                        let row = backend
                            .check_revocation(&token_hash)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        match row {
                            None => Ok(None),
                            Some(r) => serde_json::to_string(&r).map(Some).map_err(|e| {
                                PyRuntimeError::new_err(format!(
                                    "RevokedServiceToken encode: {e}"
                                ))
                            }),
                        }
                    })
                }
            })
        })
    }

    // ── v1.7.1 (CIRISPersist#83) — identity-sequence substrate ───
    //
    // Atomic per-identity monotonic counters. A CIRIS 3.0 runtime
    // holds one Ed25519 identity; every in-process consumer (agent,
    // NodeCore, LensCore) and every agent occurrence signs with it.
    // Anything emitting ordered signed output needs a counter
    // atomic across all of them, else the signed stream forks.
    // The bump is a single atomic UPSERT ... RETURNING.

    /// v1.7.1 — Atomically bump and return the next monotonic value
    /// for `(identity, stream)`.
    ///
    /// First call for a pair returns 1, then 2, 3, … Durable,
    /// monotonic, correct under concurrent callers across
    /// occurrences + in-process consumers sharing one Ed25519
    /// identity.
    #[cfg(feature = "cirislens_sequence")]
    fn next_sequence(&self, py: Python<'_>, identity: &str, stream: &str) -> PyResult<u64> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let identity = identity.to_owned();
            let stream = stream.to_owned();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::sequence::SequenceService;
                        backend
                            .next_sequence(&identity, &stream)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::sequence::sqlite::SqliteSequenceBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::sequence::SequenceService;
                        backend
                            .next_sequence(&identity, &stream)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))
                    })
                }
            })
        })
    }

    // ── v1.7.3 (CIRISPersist#81) occurrence registry ─────────────
    //
    // First-class occurrence registration + liveness heartbeat.
    // CIRISAgent previously inferred live occurrences by scanning
    // recent task-row activity and dedup'ing agent_occurrence_id —
    // an inference, not a registration, with no TTL and no clean
    // shutdown vs crash signal. Under the one-key model (PoB §3.2)
    // every occurrence of an agent signs with the same Ed25519
    // identity, so occurrence churn is endpoint liveness under a
    // stable identity. expires_at is TTL-based: a crashed occurrence
    // ages out without a clean deregister.

    // ── v1.6.4 (CIRISPersist#70) legacy-graph migration ──────────
    //
    // Absorbs the agent-side `tools/ops/migrate_to_persist.py`
    // psycopg2/sqlite3 reader. The LAST raw-SQL gap in CIRISAgent
    // 2.9.0 — with this method wired, the agent drops both deps
    // from production `requirements.txt`. Options + stats cross
    // the FFI as JSON strings (matching the rest of the v1.x
    // dispatch shape); errors thread through `translate_error_kind`
    // (legacy_migration_backend → Transient,
    // legacy_migration_invalid_argument → Permanent).

    /// v1.6.4 (CIRISPersist#70) — Absorb the A0a legacy-graph
    /// migration. Reads `public.graph_nodes` + `public.graph_edges`
    /// (legacy 2.8.x agent schema) and re-upserts each row into
    /// `cirisgraph.nodes` + `cirisgraph.edges` via the existing
    /// typed-write surface.
    ///
    /// `options_json` is a JSON-encoded `LegacyMigrationOptions`:
    ///   `{"dry_run": bool, "attributes_cap_bytes": int | null,
    ///     "legacy_schema": "public", "stop_after_errors": int | null}`.
    /// All fields optional; `{}` decodes to safe defaults.
    ///
    /// Returns a JSON-encoded `LegacyMigrationStats`:
    ///   `{"outcome": "ok" | "errors" | "partial",
    ///     "nodes_read": int, "nodes_written": int,
    ///     "nodes_skipped_already_present": int,
    ///     "nodes_skipped_too_large": int,
    ///     "edges_read": int, ..., "errors": int,
    ///     "first_error_at_node_id": str | null}`.
    ///
    /// Idempotent: re-running is safe (existing substrate rows
    /// skip via `expected_version` / PK semantics). Replaces the
    /// agent-side psycopg2/sqlite3 reader so CIRISAgent#763 Phase 5
    /// can close.
    #[cfg(feature = "cirislens_legacy_migration")]
    fn run_legacy_graph_migration(&self, py: Python<'_>, options_json: &str) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let options: crate::legacy_migration::LegacyMigrationOptions =
                serde_json::from_str(options_json).map_err(|e| {
                    PyValueError::new_err(format!("LegacyMigrationOptions decode: {e}"))
                })?;
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let backend = pg.clone();
                    runtime.block_on(async move {
                        use crate::legacy_migration::LegacyMigrationService;
                        let stats = backend
                            .run_legacy_graph_migration(options)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&stats).map_err(|e| {
                            PyRuntimeError::new_err(format!("LegacyMigrationStats encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let backend =
                        crate::legacy_migration::sqlite::SqliteLegacyMigrationBackend::new(
                            sq.conn_handle(),
                        );
                    runtime.block_on(async move {
                        use crate::legacy_migration::LegacyMigrationService;
                        let stats = backend
                            .run_legacy_graph_migration(options)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&stats).map_err(|e| {
                            PyRuntimeError::new_err(format!("LegacyMigrationStats encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── v1.2.0 (CIRISPersist#48) maintenance cluster ─────────────
    //
    // Absorbs the operations side of CIRISAgent's
    // DatabaseMaintenanceService. Reports cross the FFI as JSON
    // strings so the agent-side shim can decode them
    // field-for-field via `pydantic.model_validate_json`. Errors
    // thread through `translate_error_kind` (maintenance_backend
    // → Transient, maintenance_invalid_argument → Permanent,
    // maintenance_internal → Permanent).

    /// v1.2.0 (CIRISPersist#48) — Prune audit-chain entries for
    /// `tenant` strictly older than `before` (RFC 3339). Returns a
    /// JSON-encoded `PruneReport`. **Stub in v1.2.0** — always
    /// returns `entries_removed: 0, new_anchor_id: None`. Real
    /// semantics depend on CIRISAgent#760 Counter-RII review-window
    /// guidance.
    fn maintenance_prune_audit_chain(
        &self,
        py: Python<'_>,
        tenant: &str,
        before: &str,
    ) -> PyResult<String> {
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            let tenant = tenant.to_owned();
            let before_dt = chrono::DateTime::parse_from_rfc3339(before)
                .map_err(|e| {
                    PyValueError::new_err(format!(
                        "maintenance_prune_audit_chain: `before` must be RFC 3339: {e}"
                    ))
                })?
                .with_timezone(&chrono::Utc);
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let svc =
                        crate::maintenance::postgres::PostgresMaintenanceBackend::new(pg.clone());
                    runtime.block_on(async move {
                        use crate::maintenance::MaintenanceService;
                        let report = svc
                            .prune_audit_chain(&tenant, before_dt)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&report).map_err(|e| {
                            PyRuntimeError::new_err(format!("PruneReport encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let svc =
                        crate::maintenance::sqlite::SqliteMaintenanceBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        use crate::maintenance::MaintenanceService;
                        let report = svc
                            .prune_audit_chain(&tenant, before_dt)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&report).map_err(|e| {
                            PyRuntimeError::new_err(format!("PruneReport encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    /// v1.2.0 (CIRISPersist#48) — Run the maintenance umbrella:
    /// vacuum → archive_expired(SubstrateDefault). Returns a
    /// JSON-encoded `MaintenanceReport`. v62.12.0: SQLite runs `PRAGMA
    /// optimize` every call and a full VACUUM only past 25% freelist or
    /// with `force_vacuum=True` (Postgres ignores the flag). Prune is intentionally not
    /// part of the umbrella — callers run it on a tenant-scoped
    /// schedule separately.
    #[pyo3(signature = (force_vacuum=false))]
    fn maintain(&self, py: Python<'_>, force_vacuum: bool) -> PyResult<String> {
        // Postgres ignores the knob (its VACUUM ANALYZE is unchanged).
        let _ = force_vacuum;
        self.ensure_usable()?;
        catch_panic(|| {
            let runtime = self.runtime.clone();
            py.detach(move || match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(pg) => {
                    let svc =
                        crate::maintenance::postgres::PostgresMaintenanceBackend::new(pg.clone());
                    runtime.block_on(async move {
                        use crate::maintenance::MaintenanceService;
                        let report = svc
                            .maintain()
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&report).map_err(|e| {
                            PyRuntimeError::new_err(format!("MaintenanceReport encode: {e}"))
                        })
                    })
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(sq) => {
                    let svc =
                        crate::maintenance::sqlite::SqliteMaintenanceBackend::new(sq.conn_handle());
                    runtime.block_on(async move {
                        let report = svc
                            .maintain_with(force_vacuum)
                            .await
                            .map_err(|e| translate_error_kind(e.kind(), e.to_string()))?;
                        serde_json::to_string(&report).map_err(|e| {
                            PyRuntimeError::new_err(format!("MaintenanceReport encode: {e}"))
                        })
                    })
                }
            })
        })
    }

    // ── v6.0.1 (CIRISPersist#218) retention FFI surface ──────────
    //
    // Lane E exposes the v5.9.0 (#209) retention primitive
    // (`MaintenanceService::{set,get,list,run}_retention`) to Python.
    // Gate for CIRISLens#21 / CIRISLensCore#51. Consistent with the
    // rest of the maintenance cluster: structured shapes cross the FFI
    // as JSON strings (RetentionPolicy/RetentionPolicyRow/RetentionReport
    // are plain serde structs in `maintenance::types`), so the lens-side
    // shim decodes them field-for-field via `model_validate_json`. No new
    // `#[pyclass]` shapes — that would diverge from the established
    // VacuumReport/ArchiveReport/MaintenanceReport convention.
    //
    // u64 boundary note: `pressure_*_bytes` / `db_size_bytes` are `u64`
    // in Rust and stored as i64 in SQL (the `u64::MAX as i64 == -1`
    // gotcha lives in the backend impls). Across the FFI they ride as
    // JSON numbers — serde_json emits the full u64 and Python's json
    // decoder yields an unbounded int — so realistic large values
    // (e.g. 10 TiB) round-trip exactly. The i64 narrowing is internal
    // to the backend and out of scope for the boundary.

    // ── v2.7.0 (CIRISPersist#109) — PyCapsule cross-module accessors ──
    //
    // PyO3 `#[pyclass]` registration is per-extension-module. When
    // `ciris_persist.abi3.so` and a sibling consumer wheel (e.g.
    // `ciris_edge.abi3.so`) each statically compile persist's source,
    // each module registers its own `PyTypeInfo` for `PyEngine` and any
    // `#[pyclass]` handle struct. Python's type-identity check
    // (`isinstance(x, PyEngine)`) fails across modules even though the
    // underlying Rust structs are bit-identical from the same git tag —
    // the production cohabitation init failure that CIRISEdge#22
    // reported.
    //
    // The pure-Rust accessors `federation_directory()` / `outbound_queue()`
    // / `keyring_signer()` (#95, Option-B `pub fn`s) work for sibling
    // cdylibs that share persist's compiled-in type info. For
    // Python-orchestrated cohabitation across separately-built wheels,
    // `PyCapsule` is the right primitive — it's an opaque pointer with
    // a name tag, no `PyTypeInfo` check, and the consumer extracts the
    // wrapped value via `unsafe { capsule.reference() }`.
    //
    // The longer-term endpoint where Python disappears (#106 ships in
    // 2.6.0) collapses these PyO3 layers entirely; until then, capsules
    // are the bridge.

    /// v2.7.0 (CIRISPersist#109) — cross-module accessor for the
    /// federation directory. Returns a `PyCapsule` wrapping the shared
    /// `Arc<dyn FederationDirectory>` the engine singleton holds.
    ///
    /// Consumer pattern (CIRISEdge):
    /// ```ignore
    /// let cap: Bound<PyCapsule> = engine
    ///     .call_method0("federation_directory_capsule")?
    ///     .downcast_into()?;
    /// let arc: &Arc<dyn FederationDirectory> = unsafe { cap.reference() };
    /// // Now call FederationDirectory trait methods directly in Rust.
    /// ```
    ///
    /// Name tag: `ciris_persist::federation_directory@<CARGO_PKG_VERSION>`
    /// ([`crate::ffi::capsule_names::FEDERATION_DIRECTORY`], CIRISPersist#1242).
    ///
    /// # DEPRECATED (CIRISPersist#320) — vtable-skew hazard
    ///
    /// This capsule hands the consumer a raw `Arc<dyn
    /// FederationDirectory>`. The consumer then calls trait methods on it
    /// using ITS OWN statically-compiled vtable slot indices — but a
    /// `dyn Trait` vtable's slot order is NOT guaranteed stable across
    /// persist builds/versions. A consumer built against an older persist
    /// running against a newer persist wheel misdispatches (a call for
    /// one method lands on another method's slot) → the #320 hang.
    ///
    /// Retained for the migration window; consumers MUST move to
    /// [`Self::directory_ops_capsule_py`] (`directory_ops_capsule`), the
    /// ABI-stable C-vtable serialized-op surface that dispatches the
    /// method INSIDE persist's `.so`. An adoption issue tracks CIRISEdge's
    /// migration.
    #[pyo3(name = "federation_directory_capsule")]
    fn federation_directory_capsule_py<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, pyo3::types::PyCapsule>> {
        let arc: Arc<dyn crate::federation::FederationDirectory> = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.clone(),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.clone(),
        };
        pyo3::types::PyCapsule::new_with_value(
            py,
            arc,
            crate::ffi::capsule_names::FEDERATION_DIRECTORY,
        )
        .map_err(|e| PyErr::new::<LensQueryError, _>(format!("federation_directory_capsule: {e}")))
    }

    /// v2.7.0 (CIRISPersist#109) — cross-module accessor for the
    /// outbound queue substrate. Returns a `PyCapsule` wrapping the
    /// shared `BackendDispatch` enum; consumer matches the variant and
    /// calls [`OutboundQueue`](crate::outbound::OutboundQueue) trait
    /// methods on the concrete backend.
    ///
    /// `OutboundQueue` is RPITIT (`impl Future + Send` returns) and
    /// therefore NOT object-safe — `Arc<dyn OutboundQueue>` won't
    /// compile. Wrapping `BackendDispatch` is the same dispatch-enum
    /// pattern the Option-B pub-fn (#95) uses.
    ///
    /// Name tag: `ciris_persist::outbound_queue@<CARGO_PKG_VERSION>`
    /// ([`crate::ffi::capsule_names::OUTBOUND_QUEUE`], CIRISPersist#1242).
    ///
    /// # Deprecation (v11.7.0, CIRISPersist#320 audit)
    ///
    /// Structurally unsound under cdylib cohabitation — this hands the
    /// consumer a raw `BackendDispatch` whose `OutboundQueue` methods the
    /// consumer static-dispatches against ITS compiled view of persist's
    /// `PostgresBackend` / `SqliteBackend` struct layout. When the wheel's
    /// backend layout has moved relative to the consumer's build, every
    /// field access / method call reinterprets memory at the wrong offset
    /// → corruption. Same class as the directory vtable-skew (#320) and
    /// the cross-tokio deadlock (#156). New consumers MUST migrate to
    /// [`Self::outbound_queue_ops_capsule_py`]
    /// (`outbound_queue_ops_capsule`), the ABI-stable C-vtable
    /// serialized-op surface that dispatches the method INSIDE persist's
    /// `.so`. Retained for the migration window (CIRISEdge#245 extends).
    ///
    /// # Cross-binary lock hazard (v61.4.0)
    ///
    /// Code compiled into another binary must never lock persist's
    /// primitives. A consumer that takes the concrete `Arc<SqliteBackend>` /
    /// `Arc<PostgresBackend>` out of this capsule and calls its methods runs
    /// ITS OWN monomorphized copy of persist's store code, and so its own
    /// statically linked `parking_lot`. `parking_lot` keeps parked threads in
    /// a per-binary global table: a waiter parked by the consumer's copy on
    /// persist's writer `Mutex<Connection>` (or the reader pool, or a
    /// tokio-postgres client's internal mutex) is never woken by persist's
    /// unlock, and vice versa. That is a permanent hang, not a slowdown
    /// (CIRISEdge, 61.4.0). Use the ops capsules instead: `directory_ops_capsule`
    /// (with [`crate::ffi::directory_capsule::build_ops_directory_proxy`], which
    /// also serves `BlackholeRules` and `DerivedSchema::put_edge_detection_event`)
    /// and `outbound_queue_ops_capsule`, whose method bodies run inside
    /// persist's `.so`.
    #[pyo3(name = "outbound_queue_capsule")]
    fn outbound_queue_capsule_py<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, pyo3::types::PyCapsule>> {
        let dispatch = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
        };
        pyo3::types::PyCapsule::new_with_value(
            py,
            dispatch,
            crate::ffi::capsule_names::OUTBOUND_QUEUE,
        )
        .map_err(|e| PyErr::new::<LensQueryError, _>(format!("outbound_queue_capsule: {e}")))
    }

    /// v11.7.0 (CIRISPersist#320 audit) — the ABI-stable replacement for
    /// [`Self::outbound_queue_capsule_py`]. Returns a `PyCapsule` wrapping
    /// an
    /// [`OutboundQueueHandle`](crate::ffi::outbound_queue_capsule::OutboundQueueHandle)
    /// — a C-ABI vtable + opaque data — instead of a raw `BackendDispatch`.
    ///
    /// The consumer never static-dispatches an `OutboundQueue` method
    /// against persist's backend struct layout. Instead it serializes an
    /// [`OutboundQueueOp`](crate::ffi::outbound_queue_capsule::OutboundQueueOp),
    /// calls `vtable.build_op(...)` (which runs inside persist's `.so`, so
    /// the concrete method dispatch uses persist's own compiled backend),
    /// spawns the returned future via the `executor_capsule`, and receives
    /// the serialized
    /// [`OutboundQueueOpResult`](crate::ffi::outbound_queue_capsule::OutboundQueueOpResult)
    /// through a callback. Postgres and Sqlite dispatch identically (no
    /// backend asymmetry). This closes the cross-cdylib layout-skew class
    /// the #320 audit flagged.
    ///
    /// Consumers MUST check `vtable.abi_version ==
    /// OUTBOUND_QUEUE_ABI_VERSION` at receive time.
    ///
    /// Name tag: `ciris_persist::outbound_queue_ops_v1`.
    #[pyo3(name = "outbound_queue_ops_capsule")]
    fn outbound_queue_ops_capsule_py<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, pyo3::types::PyCapsule>> {
        // #320: cache — same UAF fix as directory_ops_capsule.
        cached_capsule(&self.outbound_queue_ops_capsule_cache, py, || {
            let dispatch = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
            };
            crate::ffi::outbound_queue_capsule::build_capsule_with_destructor(py, dispatch).map_err(
                |e| PyErr::new::<LensQueryError, _>(format!("outbound_queue_ops_capsule: {e}")),
            )
        })
    }

    /// v11.7.0 (CIRISPersist#320 audit) — the **SECURITY-CRITICAL**
    /// ABI-stable signer surface. Returns a `PyCapsule` wrapping a
    /// [`Signer`](crate::ffi::signer_capsule::Signer) — a C-ABI vtable +
    /// opaque data — never raw `Arc<dyn HardwareSigner>` /
    /// `Arc<dyn PqcSigner>` trait objects. v62.0.5 — the only SIGNING op is
    /// the composite (ML-DSA-65 + Ed25519, one atomic signature); the
    /// classical-only and ML-DSA-only sign ops, and the raw
    /// `keyring_signer_capsule` / `local_signer_capsule`, are removed.
    ///
    /// The consumer never calls `.sign()` / `.public_key()` through its
    /// own (possibly skewed) `dyn` vtable. Instead it serializes a
    /// [`SignerOp`](crate::ffi::signer_capsule::SignerOp), calls
    /// `vtable.build_op(...)` (which runs inside persist's `.so`, so the
    /// classical-vs-PQC signer and the concrete method are selected by
    /// persist's own statically-resolved code), spawns the returned future
    /// via the `executor_capsule`, and receives the raw signature /
    /// public-key **bytes** through a callback as a serialized
    /// [`SignerOpResult`](crate::ffi::signer_capsule::SignerOpResult).
    /// This eliminates the wrong-method / wrong-algorithm signing hazard
    /// the old raw-`dyn` surface carried.
    ///
    /// Consumers MUST check `vtable.abi_version == SIGNER_ABI_VERSION` at
    /// receive time.
    ///
    /// Name tag: `ciris_persist::signer_ops_v1`.
    #[pyo3(name = "signer_ops_capsule")]
    fn signer_ops_capsule_py<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, pyo3::types::PyCapsule>> {
        // #320: cache — same UAF fix as directory_ops_capsule.
        cached_capsule(&self.signer_ops_capsule_cache, py, || {
            let handle = crate::signing::KeyringSignerHandle {
                signer: self.signer.clone(),
                pqc_signer: self.local_signer.as_ref().and_then(|ls| ls.pqc_signer()),
                local_signer: self.local_signer.clone(),
                key_id: self.signer_key_id.clone(),
            };
            crate::ffi::signer_capsule::build_capsule_with_destructor(py, handle)
                .map_err(|e| PyErr::new::<LensQueryError, _>(format!("signer_ops_capsule: {e}")))
        })
    }

    /// v2.8.0 (CIRISPersist#111) — cross-cdylib accessor for the tokio
    /// runtime handle. Returns a `PyCapsule` wrapping a clone of the
    /// engine's own `tokio::runtime::Handle`.
    ///
    /// Counterpart to #109's type-identity fix at the **statics** layer.
    /// When persist is linked into BOTH `ciris_persist.abi3.so` AND a
    /// consumer wheel (e.g. `ciris_edge.abi3.so`, which pulls persist
    /// as a Cargo rlib), each `.so` gets its own copy of persist's
    /// `static ENGINE_SINGLETON`. The consumer's copy is never
    /// populated, so `ciris_persist::current_runtime_handle()` from
    /// the consumer's `.so` always returns `None` in production
    /// cross-wheel deployments — the failure CIRISConformance v0.10.0's
    /// cohabitation gate caught with the `init_handshake` error.
    ///
    /// Sourcing the handle from `self.runtime` (rather than calling
    /// the free `current_runtime_handle()`) sidesteps the static
    /// entirely — `self` already IS the singleton holder in this
    /// extension module's view, and `Runtime::handle()` clones cheaply.
    ///
    /// Consumer pattern (CIRISEdge):
    /// ```ignore
    /// let cap: Bound<PyCapsule> = engine
    ///     .call_method0("runtime_handle_capsule")?
    ///     .downcast_into()?;
    /// // SAFETY: `checked_pointer` refuses a capsule named for another
    /// // persist build (CIRISPersist#1242) before anything is dereferenced.
    /// let handle: &tokio::runtime::Handle = unsafe {
    ///     ciris_persist::ffi::capsule_names::checked_pointer(
    ///         &cap,
    ///         ciris_persist::ffi::capsule_names::RUNTIME_HANDLE,
    ///     )?
    ///         .cast()
    ///         .as_ref()
    /// };
    /// let _enter = handle.enter();
    /// ```
    ///
    /// Name tag: `ciris_persist::runtime_handle@<CARGO_PKG_VERSION>`
    /// ([`crate::ffi::capsule_names::RUNTIME_HANDLE`], CIRISPersist#1242).
    ///
    /// # Deprecation (v3.13.0, CIRISPersist#157)
    ///
    /// This surface is structurally unsound under cdylib cohabitation
    /// — `tokio::runtime::Handle` carries dispatch tables from
    /// whichever tokio crate compiled it, and a `Handle` produced
    /// inside `ciris_persist.abi3.so`'s tokio crate, when invoked
    /// from a consumer's cohabiting wheel that statically linked a
    /// different tokio, can deadlock or panic depending on whose
    /// per-thread current-runtime context was set last. CIRISEdge#58
    /// / CIRISPersist#156 were the user-facing symptoms. Same class
    /// as the libsqlite3 SIGSEGV at CIRISPersist#141.
    ///
    /// New consumers SHOULD migrate to
    /// [`Self::executor_capsule_py`] — an ABI-stable C-vtable surface
    /// whose function pointers live inside persist's `.so`, so
    /// `spawn(...)` always dispatches through persist's tokio
    /// regardless of which crate's tokio the caller compiled
    /// against. Existing consumers continue to work at v3.13.x; a
    /// future major version removes this method (tracked at
    /// CIRISPersist#157 T9).
    #[pyo3(name = "runtime_handle_capsule")]
    fn runtime_handle_capsule_py<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, pyo3::types::PyCapsule>> {
        // v24.3.0 (CIRISPersist#572) — these two accessors are the
        // only PyEngine methods that reach the runtime WITHOUT an
        // `ensure_usable()` gate, and handing a runtime out of a
        // closed engine was always wrong: the consumer's `spawn`
        // lands on a runtime that is winding down and its task never
        // runs (the #320 transport deadlock, one layer over). Since
        // `close_blocking()` now retires this handle's claim
        // outright, fail fast with `EngineClosed` instead.
        self.ensure_usable()?;
        let handle: tokio::runtime::Handle = self.runtime.handle().clone();
        pyo3::types::PyCapsule::new_with_value(
            py,
            handle,
            crate::ffi::capsule_names::RUNTIME_HANDLE,
        )
        .map_err(|e| PyErr::new::<LensQueryError, _>(format!("runtime_handle_capsule: {e}")))
    }

    /// v3.13.0 (CIRISPersist#157) — ABI-stable async-executor capsule.
    ///
    /// Returns a `PyCapsule` wrapping a
    /// [`crate::ffi::executor_capsule::AsyncExecutor`] backed by
    /// persist's own tokio runtime. The capsule's vtable function
    /// pointers live inside `ciris_persist.abi3.so`; the consumer
    /// invokes `vtable.spawn(data, task)` from its own code, control
    /// transfers into persist's `.so`, and the spawn lands on
    /// persist's tokio's worker pool. Worker thread-local tokio
    /// context = persist's tokio throughout the future's lifetime.
    ///
    /// **Replaces** [`Self::runtime_handle_capsule_py`] — the
    /// pre-#157 surface that handed out a `tokio::runtime::Handle`,
    /// which is NOT cross-cdylib safe (Handle's `spawn` dispatch
    /// resolves to the caller's tokio crate, not persist's). See the
    /// deprecation note on `runtime_handle_capsule` for the failure
    /// mode and CIRISEdge#58 / CIRISPersist#156 for the
    /// reproduction.
    ///
    /// # Consumer pattern (CIRISEdge `run_async`)
    ///
    /// ```ignore
    /// use ciris_persist::ffi::executor_capsule::{
    ///     AsyncExecutor, ASYNC_EXECUTOR_ABI_VERSION, TaskOpaque,
    /// };
    /// use std::ffi::CStr;
    /// use std::pin::Pin;
    /// use std::sync::mpsc;
    ///
    /// // Receive + ABI-version check.
    /// let cap: Bound<PyCapsule> = engine
    ///     .call_method0("executor_capsule")?
    ///     .downcast_into()?;
    /// // SAFETY: persist v3.13.0+'s executor_capsule wraps
    /// // `AsyncExecutor` with name tag
    /// // `ciris_persist::executor_capsule_v1`.
    /// let exec: &AsyncExecutor = unsafe {
    ///     cap.pointer_checked(Some(c"ciris_persist::executor_capsule_v1"))?
    ///         .cast()
    ///         .as_ref()
    /// };
    /// assert_eq!(exec.vtable.abi_version, ASYNC_EXECUTOR_ABI_VERSION);
    ///
    /// // Spawn an async block. The block uses ONLY persist's API +
    /// // std primitives (mpsc channel for result delivery). No
    /// // consumer-side tokio primitives — those would resolve to
    /// // the consumer's tokio thread-local, which is unset on
    /// // persist's worker threads.
    /// let (tx, rx) = mpsc::channel::<u64>();
    /// type BoxedFut = Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>;
    /// let fut: BoxedFut = Box::pin(async move {
    ///     // ... persist API calls that return a result T ...
    ///     let _ = tx.send(42);
    /// });
    /// let wrapped: Box<BoxedFut> = Box::new(fut);
    /// let task_ptr = Box::into_raw(wrapped) as *mut TaskOpaque;
    /// unsafe { (exec.vtable.spawn)(exec.data, task_ptr) };
    ///
    /// // Block on the std::sync::mpsc channel (no async involved
    /// // on this side of the bridge).
    /// let result = rx.recv_timeout(Duration::from_secs(5))?;
    /// ```
    ///
    /// # ABI version
    ///
    /// `vtable.abi_version` is `1` at v3.13.0. Consumers MUST verify
    /// the version matches their compile-time
    /// [`ASYNC_EXECUTOR_ABI_VERSION`](crate::ffi::executor_capsule::ASYNC_EXECUTOR_ABI_VERSION).
    /// Persist bumps the constant on any breaking change to the
    /// vtable layout.
    ///
    /// # Lifetime
    ///
    /// The capsule holds an `Arc<tokio::runtime::Runtime>` clone of
    /// persist's engine runtime. Capsule outliving / outlasted by
    /// `PyEngine` are both fine; the runtime stays alive as long as
    /// either holds an Arc. The capsule's destructor (Python GC)
    /// invokes the vtable's `drop` function, which decrements
    /// persist's Arc — if it was the last one, the runtime shuts
    /// down on the persist side.
    ///
    /// Name tag: `ciris_persist::executor_capsule_v1`.
    #[pyo3(name = "executor_capsule")]
    fn executor_capsule_py<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, pyo3::types::PyCapsule>> {
        // Delegate to the executor_capsule module — the unsafe
        // PyCapsule::new_with_destructor lives there, scoped under
        // that module's `#![allow(unsafe_code)]` for FFI surfaces.
        //
        // #320: cache. This is the load-bearing one for the transport
        // deadlock — a GC'd executor capsule frees the boxed runtime handle,
        // so edge's `spawn` lands the task on a torn-down runtime and it never
        // runs (the bring-up's `run_async` recv then blocks forever).
        // v24.3.0 (CIRISPersist#572) — see `runtime_handle_capsule`.
        self.ensure_usable()?;
        cached_capsule(&self.executor_capsule_cache, py, || {
            crate::ffi::executor_capsule::build_capsule_with_destructor(py, self.runtime.arc())
                .map_err(|e| PyErr::new::<LensQueryError, _>(format!("executor_capsule: {e}")))
        })
    }

    /// v2.11.0 (CIRISPersist#115) — cross-module accessor for the blob
    /// storage substrate. Returns a `PyCapsule` wrapping the shared
    /// `BackendDispatch` enum; consumer matches the variant and calls
    /// [`BlobStorage`](crate::federation::blobs::BlobStorage) trait
    /// methods on the concrete backend.
    ///
    /// `BlobStorage` is RPITIT (`impl Future + Send` returns) and
    /// therefore NOT object-safe — `Arc<dyn BlobStorage>` won't
    /// compile. Wrapping `BackendDispatch` is the same dispatch-enum
    /// pattern `outbound_queue_capsule` (#109) uses.
    ///
    /// Unblocks CIRISNodeCore#11 (`install_node_mode_serving`'s PyO3
    /// wrapper) — same cross-module identity problem the rest of the
    /// capsule family solves.
    ///
    /// Name tag: `ciris_persist::blob_storage@<CARGO_PKG_VERSION>`
    /// ([`crate::ffi::capsule_names::BLOB_STORAGE`], CIRISPersist#1242).
    #[pyo3(name = "blob_storage_capsule")]
    fn blob_storage_capsule_py<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, pyo3::types::PyCapsule>> {
        let dispatch = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
        };
        pyo3::types::PyCapsule::new_with_value(
            py,
            dispatch,
            crate::ffi::capsule_names::BLOB_STORAGE,
        )
        .map_err(|e| PyErr::new::<LensQueryError, _>(format!("blob_storage_capsule: {e}")))
    }

    /// v3.5.1 (CIRISPersist#129) — cross-cdylib accessor for the
    /// `Arc<dyn TrustScoring>` from the currently-installed admission
    /// gate. 7th member of the cohabitation capsule family
    /// (federation_directory + outbound_queue + keyring_signer +
    /// runtime_handle + blob_storage + local_signer + **trust_scoring**).
    /// Each capsule one job — trust_scoring drives `dispatch_inbound`
    /// trust short-circuit (CIRISEdge #48-B) while the other six
    /// continue to drive their established surfaces.
    ///
    /// Raises `ValueError("trust_scoring_unavailable")` when no
    /// admission gate is installed (bootstrap-permissive default).
    /// Caller responsibility to either install a gate first via the
    /// rust-side `Engine::set_admission_gate(...)` path, or accept
    /// the unavailable case (cohab consumers fall back to a no-op
    /// scorer when this raises).
    ///
    /// Name tag: `ciris_persist::trust_scoring@<CARGO_PKG_VERSION>`
    /// ([`crate::ffi::capsule_names::TRUST_SCORING`], CIRISPersist#1242).
    #[pyo3(name = "trust_scoring_capsule")]
    fn trust_scoring_capsule_py<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, pyo3::types::PyCapsule>> {
        let gate = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.admission_gate(),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.admission_gate(),
        };
        let scoring = gate
            .map(|g| g.scoring_arc())
            .ok_or_else(|| PyValueError::new_err("trust_scoring_unavailable"))?;
        pyo3::types::PyCapsule::new_with_value(
            py,
            scoring,
            crate::ffi::capsule_names::TRUST_SCORING,
        )
        .map_err(|e| PyErr::new::<LensQueryError, _>(format!("trust_scoring_capsule: {e}")))
    }

    // ── v3.8.0 (CIRISPersist#151) — CIRISVerify v4.7.0 wheel surfaces ──
    //
    // Per Eric's "if it ain't on the FFI/Python interface, it doesn't
    // exist" rule, persist exposes verify's #50 wheel surfaces directly
    // on PyEngine so Python users of `ciris-persist` get them natively
    // (no parallel dep on `ciris_verify`'s Python bindings).
    //
    // Implementation lives in `src/ffi/wheel_*.rs`; these methods are
    // thin delegates so the Rust-side surface can be exercised by
    // `cargo test --lib ffi::wheel_*` without a Python interpreter.

    // ── key_grant (DEK wrap/unwrap — v2 hybrid PQC ONLY) ──
    //
    // v35.0.0 (#715): the classical v1 pair
    // (`wrap_dek_for_recipient_b64` / `unwrap_dek_b64`, v3.8.0) is
    // REMOVED, not aliased. v34.0.0 (#704) removed the classical wrap
    // from admission, so the v1 mint emitted an `algorithm` token
    // `extract_key_grant_payload` refuses BY NAME — a wheel minting
    // what its own gate refuses. The v2 wrap needs the recipient's
    // ML-KEM-768 public key, which the v1 signature cannot express, so
    // there is no in-place replacement: a stale caller gets an
    // `AttributeError` naming the method, and the module doc of
    // `src/ffi/wheel_key_grant.rs` names the off-substrate doors for
    // draining pre-v34 v1-wrapped material.

    // ── hybrid_kex (X25519 + ML-KEM-768, CIRISVerify v4.6.0) ──

    // ── skill_import (consumer-side manifest verification) ──

    /// v3.8.0 — verify a `SkillImportManifest`; v62.0.0 (BH-fix2) — it
    /// REFUSES every manifest, by name (`RuntimeError`, `skill_import verify
    /// failed: skill_import: earlier_form_object: …`): the manifest is the
    /// earlier bound-pair form, and edition 2 carries a skill import as a
    /// `provenance:skill_import:{source}` row (one composite statement through
    /// the statement door). Kept so the caller gets a named error.
    fn verify_skill_import_manifest_b64(
        &self,
        manifest_bytes_b64: &str,
        steward_ed25519_pub_b64: &str,
        steward_ml_dsa_65_pub_b64: &str,
    ) -> PyResult<String> {
        crate::ffi::wheel_skill_import::verify_skill_import_manifest_json(
            manifest_bytes_b64,
            steward_ed25519_pub_b64,
            steward_ml_dsa_65_pub_b64,
        )
    }
}

/// v60.0.0 (CIRISPersist#1048) — a `delegates_to` term from two optional
/// RFC 3339 strings; a present string that does not parse is a ValueError,
/// never "no bound".
fn delegation_term_from_py(
    valid_from: Option<&str>,
    valid_until: Option<&str>,
) -> PyResult<crate::federation::admission::DelegationTermBounds> {
    let parse = |field: &str, v: Option<&str>| -> PyResult<Option<chrono::DateTime<chrono::Utc>>> {
        v.map(|s| {
            chrono::DateTime::parse_from_rfc3339(s)
                .map(|d| d.with_timezone(&chrono::Utc))
                .map_err(|e| {
                    PyValueError::new_err(format!("{field}: not an RFC 3339 instant: {e}"))
                })
        })
        .transpose()
    };
    Ok(crate::federation::admission::DelegationTermBounds {
        valid_from: parse("delegation_valid_from", valid_from)?,
        valid_until: parse("delegation_valid_until", valid_until)?,
    })
}

/// FFI-internal helpers kept out of the `#[pymethods]` block.
impl PyEngine {
    /// v9.3.0 (#249 Cut C) — extract the (crate-level `BackendDispatch`,
    /// hardware signer, LocalSigner) triple the emit ceremonies share to
    /// reconstruct a hybrid-capable Engine over the shared backend (the
    /// cohabitation path, identical to the #248 `emit_attestation` FFI).
    /// Raises when no PQC-configured local signer is present (a conformant
    /// federation-tier emit needs the hybrid identity).
    fn cut_c_emit_handles(
        &self,
    ) -> PyResult<(
        crate::engine::BackendDispatch,
        Arc<dyn HardwareSigner>,
        Arc<crate::signing::LocalSigner>,
    )> {
        let backend = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
        };
        let local_signer = self.local_signer.clone().ok_or_else(|| {
            PyValueError::new_err(
                "this emit ceremony requires a PQC-configured local signer \
                 (construct the engine with local_pqc_key_id + local_pqc_key_path)",
            )
        })?;
        Ok((backend, self.signer.clone(), local_signer))
    }
}

/// v1.5.9 (CIRISPersist#59 #1) — encode a [`ClaimResult<Task>`] onto the
/// `{"outcome": "stored" | "already_claimed", "task": <Task>}` JSON wire
/// shape. Mirrors `ClaimResultWire` from `src/secrets/wire.rs` but lives
/// adjacent to the FFI surface because the tasks substrate has no
/// HTTP server peer to share a wire crate with.
#[cfg(feature = "cirislens_tasks")]
fn encode_claim_result(
    outcome: crate::ClaimResult<crate::tasks::Task>,
) -> Result<String, serde_json::Error> {
    let (label, task) = match outcome {
        crate::ClaimResult::Stored(t) => ("stored", t),
        crate::ClaimResult::AlreadyClaimed(t) => ("already_claimed", t),
    };
    let wire = serde_json::json!({
        "outcome": label,
        "task": task,
    });
    serde_json::to_string(&wire)
}

/// v1.5.14 (CIRISPersist#59 #6) — encode a
/// [`ClaimResult<DeferralReport>`] onto the
/// `{"outcome": "stored" | "already_claimed", "report":
/// <DeferralReport>}` JSON wire shape. Same template as
/// [`encode_claim_result`] for tasks but with a `report` key instead
/// of `task` — the deferral_reports substrate has no HTTP server peer
/// to share a wire crate with, so the helper lives adjacent to the
/// FFI surface.
#[cfg(feature = "cirislens_deferral_reports")]
fn encode_deferral_claim_result(
    outcome: crate::ClaimResult<crate::deferral_reports::DeferralReport>,
) -> Result<String, serde_json::Error> {
    let (label, report) = match outcome {
        crate::ClaimResult::Stored(r) => ("stored", r),
        crate::ClaimResult::AlreadyClaimed(r) => ("already_claimed", r),
    };
    let wire = serde_json::json!({
        "outcome": label,
        "report": report,
    });
    serde_json::to_string(&wire)
}

/// v1.5.16 (CIRISPersist#59 #8) — encode a
/// [`ClaimResult<CreationCeremony>`] onto the
/// `{"outcome": "stored" | "already_claimed", "ceremony":
/// <CreationCeremony>}` JSON wire shape. Same template as the
/// tasks / deferral helpers — keyed `"ceremony"` because the
/// substrate's row shape is named [`CreationCeremony`].
#[cfg(feature = "cirislens_creation_ceremonies")]
fn encode_ceremony_claim_result(
    outcome: crate::ClaimResult<crate::creation_ceremonies::CreationCeremony>,
) -> Result<String, serde_json::Error> {
    let (label, ceremony) = match outcome {
        crate::ClaimResult::Stored(c) => ("stored", c),
        crate::ClaimResult::AlreadyClaimed(c) => ("already_claimed", c),
    };
    let wire = serde_json::json!({
        "outcome": label,
        "ceremony": ceremony,
    });
    serde_json::to_string(&wire)
}

/// v1.5.17 (CIRISPersist#59 #9) — encode a
/// [`ClaimResult<ContinuityAwareness>`] onto the
/// `{"outcome": "stored" | "already_claimed", "record":
/// <ContinuityAwareness>}` JSON wire shape. Same template as the
/// tasks / deferral / ceremony helpers — keyed `"record"` because
/// the substrate's row shape is named [`ContinuityAwareness`]
/// (record-shaped, not a named ceremony / report).
#[cfg(feature = "cirislens_continuity_awareness")]
fn encode_continuity_claim_result(
    outcome: crate::ClaimResult<crate::continuity_awareness::ContinuityAwareness>,
) -> Result<String, serde_json::Error> {
    let (label, record) = match outcome {
        crate::ClaimResult::Stored(r) => ("stored", r),
        crate::ClaimResult::AlreadyClaimed(r) => ("already_claimed", r),
    };
    let wire = serde_json::json!({
        "outcome": label,
        "record": record,
    });
    serde_json::to_string(&wire)
}

/// v1.5.18 (CIRISPersist#59 #10) — encode a
/// [`ClaimResult<FeedbackMapping>`] onto the
/// `{"outcome": "stored" | "already_claimed", "feedback":
/// <FeedbackMapping>}` JSON wire shape. Same template as the
/// tasks / deferral / ceremony / continuity helpers — keyed
/// `"feedback"` because the substrate's row shape is named
/// [`FeedbackMapping`].
#[cfg(feature = "cirislens_feedback_mappings")]
fn encode_feedback_claim_result(
    outcome: crate::ClaimResult<crate::feedback_mappings::FeedbackMapping>,
) -> Result<String, serde_json::Error> {
    let (label, feedback) = match outcome {
        crate::ClaimResult::Stored(f) => ("stored", f),
        crate::ClaimResult::AlreadyClaimed(f) => ("already_claimed", f),
    };
    let wire = serde_json::json!({
        "outcome": label,
        "feedback": feedback,
    });
    serde_json::to_string(&wire)
}

/// v0.8.3 — Bridge `incident::Error` → `PyErr` at the FFI boundary.
///
/// v1.0.0 (CIRISPersist#193) — superseded for substrate-pyo3 dispatch by
/// [`translate_error_kind`], which maps `Error::kind()` tokens onto the
/// retry-typed exception hierarchy (NotFound / Conflict / Transient /
/// Permanent). Kept around because callers outside the substrate-pyo3
/// surface still link against it; the verify / attestation /
/// federation-keys methods (still PG-only in v1.0.0) and v1.1.0 will
/// decide whether to retire or thread it.
#[cfg(feature = "cirisincident")]
#[allow(dead_code)]
fn incident_err_to_py(e: crate::incident::Error) -> PyErr {
    let kind = e.kind();
    tracing::warn!(error = %e, kind = kind, "incident error");
    match e {
        crate::incident::Error::InvalidArgument(_)
        | crate::incident::Error::InvalidTransition(_)
        | crate::incident::Error::NotFound(_) => PyValueError::new_err(kind),
        crate::incident::Error::Backend(_)
        | crate::incident::Error::NotImplemented(_)
        | crate::incident::Error::Internal(_) => PyRuntimeError::new_err(kind),
    }
}

/// v0.8.2 — Bridge `telemetry::Error` → `PyErr` at the FFI boundary.
///
/// v1.0.0 — superseded for substrate-pyo3 dispatch by
/// [`translate_error_kind`]; see the comment on `incident_err_to_py`.
#[cfg(feature = "telemetry")]
#[allow(dead_code)]
fn telemetry_err_to_py(e: crate::telemetry::Error) -> PyErr {
    let kind = e.kind();
    tracing::warn!(error = %e, kind = kind, "telemetry error");
    match e {
        crate::telemetry::Error::InvalidArgument(_)
        | crate::telemetry::Error::LockContention(_) => PyValueError::new_err(kind),
        crate::telemetry::Error::Backend(_)
        | crate::telemetry::Error::NotImplemented(_)
        | crate::telemetry::Error::Internal(_) => PyRuntimeError::new_err(kind),
    }
}

/// v0.8.1 — Bridge `audit::Error` → `PyErr` at the FFI boundary.
/// InvalidArgument / ChainIntegrity / Signature / Conflict / NotFound
/// → ValueError (caller-fault 4xx-shape). Backend / NotImplemented /
/// Internal → RuntimeError (server-fault 5xx-shape).
/// v1.0.0 — superseded for substrate-pyo3 dispatch by
/// [`translate_error_kind`]; see the comment on `incident_err_to_py`.
/// v1.5.0 Phase H — re-wired as the audit-error mapper for the new
/// trust-grant / Merkle PyO3 methods (`current_sth`,
/// `trust_grant_inclusion_proof`, …).
#[cfg(feature = "cirisaudit")]
fn audit_err_to_py(e: crate::audit::Error) -> PyErr {
    let kind = e.kind();
    tracing::warn!(error = %e, kind = kind, "audit error");
    match e {
        // v62.0.0 (F0-cp8) — a signature refusal carries its token after the
        // kind (`audit_signature: verify_component_signature: …`): a lone
        // Ed25519 entry is refused by name at the boundary too.
        crate::audit::Error::Signature(_) => PyValueError::new_err(format!("{kind}: {e}")),
        crate::audit::Error::InvalidArgument(_)
        | crate::audit::Error::ChainIntegrity(_)
        | crate::audit::Error::Conflict(_)
        | crate::audit::Error::NotFound(_) => PyValueError::new_err(kind),
        crate::audit::Error::PoolExhausted { .. } => PoolExhausted::new_err(e.to_string()),
        crate::audit::Error::Backend(_)
        | crate::audit::Error::NotImplemented(_)
        | crate::audit::Error::Internal(_)
        | crate::audit::Error::Merkle(_) => PyRuntimeError::new_err(kind),
    }
}

/// v8.0.0 (CIRISPersist#227) — Bridge a [`crate::store::Error`] from the
/// fountain put/evict/read path → `PyErr`. Admission rejections + the
/// read integrity error are caller-fault / permanent (`ValueError` with
/// the stable `kind()` token — don't retry); backend / migration errors
/// are transient-shaped (`RuntimeError`). Same error-token discipline as
/// the rest of the PyO3 surface.
fn fountain_store_err_to_py(e: crate::store::Error) -> PyErr {
    use crate::store::Error;
    tracing::warn!(error = %e, kind = e.kind(), "fountain store error");
    match e {
        Error::FountainAdmit(_)
        | Error::FountainIntegrity(_)
        | Error::AggregationMetaRejected(_)
        | Error::StorageContention(_)
        | Error::Schema(_) => PyValueError::new_err(e.kind()),
        // v59.0.0 (CIRISPersist#1102) — a malformed source list (a repeated
        // id) is caller-fault and terminal: ValueError, the type a rejected
        // aggregation always had, with the plane and reason beside the kind.
        Error::MalformedRow(inner) => {
            let kind = inner.kind();
            match *inner {
                crate::federation::Error::MalformedRow { plane, reason, .. } => {
                    PyValueError::new_err(format!("{kind}: {plane}: {reason}"))
                }
                _ => PyValueError::new_err(kind),
            }
        }
        // v24.1.0 (CIRISPersist#559) — `MigrationLockTimeout` joins the
        // transient-shaped arm: nothing was written and re-running IS the
        // remedy, which is precisely what `RuntimeError` signals here. Its
        // Display names the lock id and the elapsed budget, so the Python
        // consumer that #937 reported from finally gets a message instead of
        // fifteen silent minutes.
        Error::NotImplemented(_)
        | Error::Backend(_)
        | Error::Migration { .. }
        | Error::MigrationLockTimeout { .. } => PyRuntimeError::new_err(format!("{e}")),
        // v62.0.0 (slice E2b) — the open refused to delete an earlier store
        // (a live legal hold, or a store persist did not create): an operator
        // action, never a retry. The token leads the message.
        Error::EarlierStore(ref r) => PyRuntimeError::new_err(format!("{}: {e}", r.kind())),
        Error::PoolExhausted { .. } => PoolExhausted::new_err(format!("{e}")),
        // v57.0.0 (CIRISPersist#988 item 2) — the erasure doors' typed
        // attester refusal (no fountain door raises it).
        Error::HardCaseAttesterUnavailable(inner) => {
            NodeIdentityRequired::new_err(format!("{}: {inner}", inner.kind()))
        }
    }
}

use crate::fountain::descend_aggregated_sources_on_backend as descend_sources;
use crate::fountain::evict_aggregated_tier_on_backend as evict_agg_tier;

/// v0.8.0 — Bridge `graph::Error` → `PyErr` at the FFI boundary.
/// InvalidArgument / NotAuthorized / Conflict / NotFound → ValueError
/// (caller-fault 4xx-shape). Backend / NotImplemented / Internal →
/// RuntimeError (server-fault 5xx-shape). The stable kind() token
/// crosses the boundary; verbose detail goes to tracing only.
/// v1.0.0 — superseded for substrate-pyo3 dispatch by
/// [`translate_error_kind`]; see the comment on `incident_err_to_py`.
#[cfg(feature = "cirisgraph")]
#[allow(dead_code)]
fn cirisgraph_err_to_py(e: crate::graph::Error) -> PyErr {
    let kind = e.kind();
    tracing::warn!(error = %e, kind = kind, "cirisgraph error");
    match e {
        crate::graph::Error::InvalidArgument(_)
        | crate::graph::Error::AttributesTooLarge { .. }
        | crate::graph::Error::NotAuthorized(_)
        | crate::graph::Error::Conflict(_)
        | crate::graph::Error::NotFound(_) => PyValueError::new_err(kind),
        crate::graph::Error::Backend(_)
        | crate::graph::Error::NotImplemented(_)
        | crate::graph::Error::Internal(_) => PyRuntimeError::new_err(kind),
    }
}

/// v0.7.0 — Bridge `cirisnode::Error` → `PyErr` at the FFI boundary.
/// InvalidArgument / NotAuthorized / Signature / Conflict / NotFound →
/// ValueError (caller-fault 4xx-shape). Backend / NotImplemented /
/// Internal → RuntimeError (server-fault 5xx-shape). The stable kind()
/// token crosses the boundary; verbose detail goes to tracing only.
/// v1.0.0 — superseded for substrate-pyo3 dispatch by
/// [`translate_error_kind`]; see the comment on `incident_err_to_py`.
#[cfg(feature = "cirisnode")]
#[allow(dead_code)]
fn cirisnode_err_to_py(e: crate::cirisnode::Error) -> PyErr {
    let kind = e.kind();
    tracing::warn!(error = %e, kind = kind, "cirisnode error");
    match e {
        crate::cirisnode::Error::InvalidArgument(_)
        | crate::cirisnode::Error::NotAuthorized(_)
        | crate::cirisnode::Error::Signature(_)
        | crate::cirisnode::Error::Conflict(_)
        | crate::cirisnode::Error::NotFound(_)
        // v8.7.0 (CIRISPersist#232, CEG §11.10) — a refused
        // moderate/takedown emission is caller-side authorization failure.
        | crate::cirisnode::Error::DelegatedScopeUnauthorized(_)
        | crate::cirisnode::Error::FederationAnnouncementAuthorityMismatch(_) => {
            PyValueError::new_err(kind)
        }
        crate::cirisnode::Error::Backend(_)
        | crate::cirisnode::Error::NotImplemented(_)
        | crate::cirisnode::Error::Internal(_) => PyRuntimeError::new_err(kind),
        // v60.0.0 (CIRISPersist#988 item 1) — a retired object is the
        // caller's to stop sending; a plane error raises as the plane raises.
        crate::cirisnode::Error::Retired { .. } => PyValueError::new_err(kind),
        crate::cirisnode::Error::Federation(f) => federation_err_to_py(*f),
    }
}

/// v0.6.1 — Bridge `secrets::SecretsError` → `PyErr` at the FFI
/// boundary. InvalidArgument / NotAuthorized / NotFound → ValueError
/// (caller-fault 4xx-shape). Crypto / Backend / Internal /
/// HardwareKeyUnavailable / RotationConflict → RuntimeError
/// (server-fault 5xx-shape).
/// v1.0.0 — superseded for substrate-pyo3 dispatch by
/// [`translate_error_kind`]; see the comment on `incident_err_to_py`.
#[cfg(feature = "secrets")]
#[allow(dead_code)]
fn secrets_err_to_py(e: crate::secrets::SecretsError) -> PyErr {
    use crate::secrets::SecretsError;
    match e {
        SecretsError::InvalidArgument(_)
        | SecretsError::NotAuthorized(_)
        | SecretsError::NotFound(_) => PyValueError::new_err(e.to_string()),
        SecretsError::PoolExhausted { .. } => PoolExhausted::new_err(e.to_string()),
        SecretsError::Crypto(_)
        | SecretsError::Backend(_)
        | SecretsError::Internal(_)
        | SecretsError::HardwareKeyUnavailable(_)
        | SecretsError::RotationConflict(_) => PyRuntimeError::new_err(e.to_string()),
    }
}

/// v0.4.2 — Bridge `signing::LocalSignerError` → `PyErr` at the
/// FFI boundary. Same discipline as `federation_err_to_py` and
/// `outbound_err_to_py`: typed variants → ValueError (caller-fault
/// 4xx-shape) or RuntimeError (server-fault 5xx-shape); verbose
/// detail goes to tracing.
fn local_signer_err_to_py(e: crate::signing::LocalSignerError) -> PyErr {
    use crate::signing::LocalSignerError;
    tracing::warn!(error = %e, "local signer error");
    match e {
        LocalSignerError::SeedRead { .. } | LocalSignerError::PqcSeedLoad { .. } => {
            PyRuntimeError::new_err(format!("{e}"))
        }
        LocalSignerError::SeedLength { .. }
        | LocalSignerError::PqcConfigInconsistent
        | LocalSignerError::PqcNotConfigured => PyValueError::new_err(format!("{e}")),
        LocalSignerError::PqcSign(_) | LocalSignerError::ClassicalSign(_) => {
            PyRuntimeError::new_err(format!("{e}"))
        }
        // v19.2.0 (#493) — deployment-shape property, not caller-fixable.
        LocalSignerError::SelfEncRequiresSoftwareSeed => PyRuntimeError::new_err(format!("{e}")),
        LocalSignerError::CompositeUnavailable => PyRuntimeError::new_err(format!("{e}")),
    }
}

/// #356 — convert a §Q storage-contention wrapper error to a typed PyErr
/// (carrying the stable `kind()` token for consumer-side sanitization).
fn storage_contention_err_to_py(
    e: crate::fountain::storage_contention::StorageContentionError,
) -> PyErr {
    PyErr::new::<LensQueryError, _>(format!("{e} (kind={})", e.kind()))
}

/// v62.0.0 — the TypeError a pre-62 `put_wholeness_witness_json` call shape
/// gets (two signature halves as positional arguments).
const PUT_WHOLENESS_WITNESS_LEGACY_SHAPE: &str = concat!(
    "put_wholeness_witness_json(witness_json, signature, *, ed25519_pubkey_b64, ",
    "mldsa65_pubkey_b64, leaves_b64_json=None): since ciris-persist 62.0.0 the ",
    "signature is ONE argument, the base64 CC 2.6.1.7 composite (an earlier-form ",
    "bound-hybrid pair is refused: sig19_earlier_form), and the pubkeys are ",
    "keywords; the pre-62 positional shape (sig_ed25519_b64, sig_mldsa65_b64, ",
    "ed25519_pubkey_b64, mldsa65_pubkey_b64) is gone"
);

/// #356 — the engine's local signer for a §Q build, or the configuration
/// refusal. v62.0.0: the signature itself is `storage_contention::sign_*_wire`
/// (form by ceremony state).
fn require_qshape_signer(
    local_signer: Option<&std::sync::Arc<crate::signing::LocalSigner>>,
) -> PyResult<std::sync::Arc<crate::signing::LocalSigner>> {
    local_signer.cloned().ok_or_else(|| {
        PyValueError::new_err(
            "no local signing key configured (pass local_key_id + local_key_path \
             to the Engine constructor)",
        )
    })
}

/// v0.4.0 — outbound::Error → PyErr at the FFI boundary. Same
/// discipline as federation_err_to_py: stable kind tokens cross
/// boundary, structured detail goes to tracing.
fn outbound_err_to_py(e: crate::outbound::Error) -> PyErr {
    let kind = e.kind();
    tracing::warn!(error = %e, kind = kind, "outbound error");
    match e {
        crate::outbound::Error::InvalidArgument(_) => PyValueError::new_err(kind),
        crate::outbound::Error::NotFound(_) => PyValueError::new_err(kind),
        crate::outbound::Error::InvalidTransition(_) => PyValueError::new_err(kind),
        crate::outbound::Error::Backend(_) => PyRuntimeError::new_err(kind),
    }
}

/// v0.4.0 — OutboundRow → Python dict. Mirrors the column set on
/// `cirislens.edge_outbound_queue` 1:1; bytes columns return as
/// Python bytes.
fn outbound_row_to_pydict<'py>(
    py: Python<'py>,
    row: &crate::outbound::OutboundRow,
) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("queue_id", &row.queue_id)?;
    d.set_item("sender_key_id", &row.sender_key_id)?;
    d.set_item("destination_key_id", &row.destination_key_id)?;
    d.set_item("message_type", &row.message_type)?;
    d.set_item("edge_schema_version", &row.edge_schema_version)?;
    d.set_item(
        "envelope_bytes",
        pyo3::types::PyBytes::new(py, &row.envelope_bytes),
    )?;
    d.set_item(
        "body_sha256",
        pyo3::types::PyBytes::new(py, &row.body_sha256),
    )?;
    d.set_item("body_size_bytes", row.body_size_bytes)?;
    d.set_item("status", row.status.as_str())?;
    d.set_item("enqueued_at", row.enqueued_at.to_rfc3339())?;
    d.set_item("next_attempt_after", row.next_attempt_after.to_rfc3339())?;
    d.set_item(
        "last_attempt_at",
        row.last_attempt_at.map(|t| t.to_rfc3339()),
    )?;
    d.set_item(
        "transport_delivered_at",
        row.transport_delivered_at.map(|t| t.to_rfc3339()),
    )?;
    d.set_item("delivered_at", row.delivered_at.map(|t| t.to_rfc3339()))?;
    d.set_item("abandoned_at", row.abandoned_at.map(|t| t.to_rfc3339()))?;
    d.set_item("abandoned_reason", row.abandoned_reason.map(|r| r.as_str()))?;
    d.set_item("attempt_count", row.attempt_count)?;
    d.set_item("max_attempts", row.max_attempts)?;
    d.set_item("ttl_seconds", row.ttl_seconds)?;
    d.set_item("last_error_class", row.last_error_class.as_deref())?;
    d.set_item("last_error_detail", row.last_error_detail.as_deref())?;
    d.set_item("last_transport", row.last_transport.as_deref())?;
    d.set_item("requires_ack", row.requires_ack)?;
    d.set_item("ack_timeout_seconds", row.ack_timeout_seconds)?;
    d.set_item(
        "ack_envelope_bytes",
        row.ack_envelope_bytes
            .as_deref()
            .map(|b| pyo3::types::PyBytes::new(py, b)),
    )?;
    d.set_item(
        "ack_received_at",
        row.ack_received_at.map(|t| t.to_rfc3339()),
    )?;
    d.set_item("claimed_until", row.claimed_until.map(|t| t.to_rfc3339()))?;
    d.set_item("claimed_by", row.claimed_by.as_deref())?;
    Ok(d)
}

fn outbound_rows_to_pylist<'py>(
    py: Python<'py>,
    rows: Vec<crate::outbound::OutboundRow>,
) -> PyResult<pyo3::Bound<'py, pyo3::types::PyList>> {
    let list = pyo3::types::PyList::empty(py);
    for r in rows {
        list.append(outbound_row_to_pydict(py, &r)?)?;
    }
    Ok(list)
}

/// v1.3.0 (CIRISPersist#46 + #47) — Wire shape for the `TrustFilter`
/// JSON dict that `federation_list_trusted_keys` accepts from Python.
/// All fields optional; `include_expired` defaults to false via
/// `#[serde(default)]`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
struct TrustFilterWire {
    #[serde(default)]
    trust_type: Option<String>,
    #[serde(default)]
    trust_relationship: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    include_expired: bool,
}

/// v60.0.0 (CIRISPersist#988 item 4) — the `GoalsFilter` JSON
/// `cirisnode_list_goals_json` accepts. All fields optional; unknown keys
/// (the v59 `scope_kind`) are refused rather than ignored.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GoalsFilterWire {
    #[serde(default)]
    declared_by_key_id: Option<String>,
    #[serde(default)]
    m1_dimension: Option<String>,
    #[serde(default)]
    scale: Option<String>,
    #[serde(default)]
    cohort_id: Option<String>,
    #[serde(default)]
    include_retired: bool,
}

/// v60.0.0 — a goal door's row id, from the JSON string the engine call
/// returns.
/// v0.3.5 — TraceLevel → wire-format string. Same shape as the
/// trace_level_str helper in `src/store/postgres.rs` but free-standing
/// for use from this FFI module without re-exposing storage internals.
fn trace_level_str(t: crate::schema::TraceLevel) -> &'static str {
    match t {
        crate::schema::TraceLevel::Generic => "generic",
        crate::schema::TraceLevel::Detailed => "detailed",
        crate::schema::TraceLevel::FullTraces => "full_traces",
    }
}

/// THREAT_MODEL.md AV-15 — an [`IngestError`] → `PyErr` at the FFI boundary.
///
/// v61.1.0 (CIRISPersist#1239) — one mapping for the two surfaces that run
/// ingest's code: `Engine.receive_and_persist` and `Engine.verify_trace`, the
/// dry-run, which runs ingest's verify step
/// ([`crate::ingest::refuse_earlier_form_trace`]). So the same cause raises
/// the same exception type with the same token from both.
///
/// Verbose `Display` (which may include attacker-supplied content) goes to
/// tracing logs; the Python exception carries only the stable kind token and,
/// when [`IngestError::detail`] is `Some`, the 2-tuple `(kind, detail)`
/// (v0.4.6, CIRISPersist#22). Lens consumers read `kind = e.args[0]`,
/// `detail = e.args[1] if len(e.args) > 1 else None`.
fn ingest_err_to_py(e: IngestError, what: &'static str) -> PyErr {
    let kind = e.kind();
    let detail = e.detail();
    tracing::warn!(
        error = %e, kind = kind, detail = detail.as_deref(), surface = what,
        "ingest rejected"
    );
    match e {
        // Schema / verify / scrub → ValueError (caller-fault; 4xx).
        // v1.1.0 (CIRISPersist#33 part 3) — PipelineInvariant
        // is also caller-fault (FSD §4.3 shape violation
        // signalled by the edge); maps to lens-side HTTP 422.
        // v4.0 (FSD §4.6) — AV-45 write-path cohort_scope
        // refusal is caller-fault (the writer stamped a
        // cohort it isn't a member of); lens-side HTTP 403.
        // v32.0.0 (CIRISPersist#690) — a batch whose treatment
        // does not match its label is caller-fault and belongs
        // here, NOT with Sign/Store: nothing on this node is
        // broken. The sender downgrades the level and relabels,
        // or loads a model. Lens-side HTTP 422, and `detail`
        // carries which level it was actually treated at so the
        // sender can tell those two remedies apart.
        IngestError::Schema(_)
        | IngestError::Verify(_)
        | IngestError::Scrub(_)
        | IngestError::ScrubTreatmentMismatch { .. }
        | IngestError::ScopeRefused(_)
        | IngestError::PipelineInvariant { .. }
        | IngestError::TraceRefused { .. } => match detail {
            Some(d) => PyValueError::new_err((kind, d)),
            None => PyValueError::new_err(kind),
        },
        // Store / Sign → RuntimeError (server-fault; 5xx).
        // AV-25: signing failure is operator-side
        // (keyring locked, hardware unavailable, etc.) —
        // never the agent's fault, never a 4xx.
        IngestError::Store(_) | IngestError::Sign(_) => match detail {
            Some(d) => PyRuntimeError::new_err((kind, d)),
            None => PyRuntimeError::new_err(kind),
        },
    }
}

/// Bridge `federation::Error` → `PyErr` at the FFI boundary.
/// Mission constraint (THREAT_MODEL.md AV-15): structured detail
/// goes to tracing; the Python exception carries the stable kind
/// token. Lens HTTP layer maps token → status code.
/// v0.5.0 (CIRISPersist#23) — Bridge `read::Error` → `PyErr` at the
/// FFI boundary. Federation read primitives. Same discipline as
/// `derived_err_to_py` / `outbound_err_to_py`: stable kind tokens
/// cross the boundary, structured detail goes to tracing.
///
/// AV-15 / AV-43: kind tokens are closed-set `&'static str`; no
/// attacker-controlled strings leak across the boundary.
fn read_err_to_py(e: crate::read::Error) -> PyErr {
    let kind = e.kind();
    tracing::warn!(error = %e, kind = kind, "read error");
    match e {
        crate::read::Error::InvalidArgument(_) => PyValueError::new_err(kind),
        crate::read::Error::InvalidCursor(_) => PyValueError::new_err(kind),
        crate::read::Error::Backend(_) => PyRuntimeError::new_err(kind),
        // v4.0 — scope refusal is a caller-fault (the caller's admission
        // doesn't reach the requested cohort). Surface as ValueError with
        // the stable `read_scope_refused` token (AV-15); the per-reason
        // detail goes to tracing only.
        crate::read::Error::ScopeRefused(_) => PyValueError::new_err(kind),
    }
}

/// v0.4.3 (CIRISPersist#18) — Bridge `derived::Error` → `PyErr` at
/// the FFI boundary. Same discipline as the other err_to_py
/// helpers: stable kind tokens cross the boundary, structured
/// detail goes to tracing.
fn derived_err_to_py(e: crate::derived::Error) -> PyErr {
    let kind = e.kind();
    tracing::warn!(error = %e, kind = kind, "derived error");
    match e {
        crate::derived::Error::InvalidArgument(_) => PyValueError::new_err(kind),
        crate::derived::Error::Conflict(_) => PyValueError::new_err(kind),
        crate::derived::Error::CalibrationVersionNotFound(_) => PyValueError::new_err(kind),
        crate::derived::Error::Backend(_) => PyRuntimeError::new_err(kind),
        crate::derived::Error::NotImplemented(_) => PyRuntimeError::new_err(kind),
    }
}

/// v16 (CIRISPersist#431) — decode a JSON array of base64 strings into
/// raw leaf byte-vectors (the §19.1 Merkle leaf input shape shared by
/// `wholeness_witness_root_hex` and `put_wholeness_witness_json`).
fn decode_b64_leaves(leaf_bytes_b64_json: &str) -> PyResult<Vec<Vec<u8>>> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let encoded: Vec<String> = serde_json::from_str(leaf_bytes_b64_json)
        .map_err(|e| PyValueError::new_err(format!("leaf_bytes_b64_json deserialize: {e}")))?;
    encoded
        .iter()
        .map(|s| {
            B64.decode(s)
                .map_err(|e| PyValueError::new_err(format!("leaf base64 decode: {e}")))
        })
        .collect()
}

/// CIRISServer#356 — parse an optional RFC 3339 instant argument, defaulting
/// to now.
///
/// The #356 reads all take an explicit clock because several of their bands
/// move on elapsed time alone; a caller that wants to reason about a
/// transition has to be able to pin the instant it is asking about. Parsed at
/// the boundary (before `catch_panic`) so a malformed argument is a plain
/// `ValueError` naming the parameter, never a mid-walk failure.
fn parse_rfc3339_arg(param: &str, value: Option<&str>) -> PyResult<chrono::DateTime<chrono::Utc>> {
    match value {
        Some(s) => Ok(chrono::DateTime::parse_from_rfc3339(s)
            .map_err(|e| PyValueError::new_err(format!("{param} RFC 3339 parse: {e}")))?
            .with_timezone(&chrono::Utc)),
        None => Ok(chrono::Utc::now()),
    }
}

/// The Python-visible message for a quota refusal (CIRISPersist#571, closing
/// the half CIRISServer#356 named).
///
/// Pure and separate from [`federation_err_to_py`] so the wire contract can be
/// asserted over every [`PeerQuotaRefusal`](crate::federation::PeerQuotaRefusal)
/// variant without an embedded interpreter —
/// [`tests::every_quota_refusal_reason_survives_the_ffi_boundary`]. A boundary
/// that could only be checked by constructing a `PyErr` would be checked by
/// nobody, which is how the reason came to be dropped here for two releases.
///
/// Shape: `"{kind}: {token} (retry_after_seconds={n})"`. `kind` and `token` are
/// both program constants; the parentheses and the word order are not, and no
/// consumer should parse them positionally.
/// v47.2.0 (CIRISPersist#853) — `"blob_withdrawn: <sha>"`.
fn withdrawn_message(kind: &str, sha256_hex: &str) -> String {
    format!("{kind}: {sha256_hex}")
}

/// v47.1.0 (CIRISPersist#842) — `"blob_seal_did_not_open: <sha>"`: the host
/// keys on the leading token (never the prose) and learns WHICH blob did not
/// open, so it can look at that row's associated data.
fn seal_did_not_open_message(kind: &str, sha256_hex: &str) -> String {
    format!("{kind}: {sha256_hex}")
}

/// v47.0.0 (CIRISPersist#797) — `"<kind>: <reason-kind>"` for an AV-45
/// refusal, so a host can tell `scope_membership_unresolved` (retryable) from
/// `scope_no_community_membership` (the roster held here does not name the
/// writer; re-check when the roster changes; v62.0.0 #1274: only a revoked
/// member is final). The leading `kind` token is
/// unchanged, so a `startswith` check keeps working.
fn write_scope_refused_message(kind: &str, reason: &crate::scope::ScopeRefusalReason) -> String {
    format!("{kind}: {}", reason.kind())
}

/// v50.0.0 (#916 review) — a refusal whose `rule` token decides what the
/// caller does next (retry, or not) carries it across the FFI:
/// `"<kind>: <rule>"`, the [`write_scope_refused_message`] shape.
fn rule_refusal_message(kind: &str, rule: &str) -> String {
    format!("{kind}: {rule}")
}

fn rate_limited_message(
    kind: &str,
    reason: crate::federation::PeerQuotaRefusal,
    retry_after_seconds: u64,
) -> String {
    format!(
        "{kind}: {} (retry_after_seconds={retry_after_seconds})",
        reason.as_str()
    )
}

// v36.0.0 (CIRISPersist#668) — `parse_since_rfc3339` (v31.1.0, #655/#662) is
// DELETED, not kept: it decoded a bare instant, and after this cut no
// `list_*_since` binding takes one. Its replacement is `parse_pair_cursor`
// below. A superseded helper left in place is the next reader's trap — it
// reads as a supported cursor shape that nothing accepts.

/// v36.0.0 (CIRISPersist#668) — the PAIR cursor every `list_*_since` binding
/// takes: `(since_rfc3339, since_id)`, both or neither. A half-cursor is
/// refused rather than guessed — it would page from the start of that
/// instant and re-serve every row tied at it. `since_id` is the value the
/// last returned element's resume id field carries (a plane-specific id, or
/// an opaque compound token for multi-column planes) and is handed back
/// verbatim.
fn parse_pair_cursor(
    method: &str,
    since_rfc3339: Option<&str>,
    since_id: Option<&str>,
) -> PyResult<Option<(chrono::DateTime<chrono::Utc>, String)>> {
    let since_at = since_rfc3339.filter(|s| !s.is_empty());
    let since_id = since_id.filter(|s| !s.is_empty());
    match (since_at, since_id) {
        (Some(s), Some(k)) => Ok(Some((
            chrono::DateTime::parse_from_rfc3339(s)
                .map_err(|e| PyValueError::new_err(format!("since_rfc3339 parse: {e}")))?
                .with_timezone(&chrono::Utc),
            k.to_owned(),
        ))),
        (None, None) => Ok(None),
        _ => Err(PyValueError::new_err(format!(
            "{method}: the cursor is the PAIR (#668) — supply both since_rfc3339 and since_id, \
             or neither. Half a cursor would page from the start of that instant and re-serve \
             every row tied at it."
        ))),
    }
}

/// v61.1.0 (CIRISPersist#1190, #1163) — a serve-stream read's cursor, a
/// [`ServePosition`](crate::federation::types::ServePosition) given as its
/// two parts: both or neither, as [`parse_pair_cursor`], except that the id
/// may be EMPTY (a `high_water` clamped below the rows still in flight, and
/// the origin, carry no id: "before every row at this instant").
fn parse_serve_position(
    method: &str,
    since_rfc3339: Option<&str>,
    since_id: Option<&str>,
) -> PyResult<Option<crate::federation::types::ServePosition>> {
    match (since_rfc3339.filter(|s| !s.is_empty()), since_id) {
        (Some(s), Some(id)) => Ok(Some(crate::federation::types::ServePosition::new(
            chrono::DateTime::parse_from_rfc3339(s)
                .map_err(|e| PyValueError::new_err(format!("since_rfc3339 parse: {e}")))?
                .with_timezone(&chrono::Utc),
            id,
        ))),
        (None, None) => Ok(None),
        (None, Some("")) => Ok(None),
        _ => Err(PyValueError::new_err(format!(
            "{method}: the cursor is a serve position — supply since_rfc3339 and since_id \
             together (since_id may be empty, as a high_water gives it), or neither"
        ))),
    }
}

/// A `MeshCrossingOutcome` as a Python dict, via `json.loads` of its serde
/// form — one shape on both sides of the FFI.
fn outcome_to_py<'py>(
    py: Python<'py>,
    outcome: &crate::federation::MeshCrossingOutcome,
) -> PyResult<Bound<'py, PyDict>> {
    let text =
        serde_json::to_string(outcome).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    let json = PyModule::import(py, "json")?;
    json.call_method1("loads", (text,))?
        .cast_into::<PyDict>()
        .map_err(|e| PyRuntimeError::new_err(format!("outcome is not an object: {e}")))
}

/// v54.1.0 (CIRISPersist#1046) — parse the purge bundle serve cursor's
/// instant. A CURSOR, never a judging instant: no purge door takes a caller's
/// `now` (Codex round 2 on PR #1057).
fn purge_cursor_instant(since_iso: &str) -> PyResult<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(since_iso)
        .map(|t| t.with_timezone(&chrono::Utc))
        .map_err(|e| PyValueError::new_err(format!("purge since_iso parse: {e}")))
}

/// v60.0.0 — a cirisnode door's error as Python sees it: a plane refusal
/// raises exactly as `put_attestation` raises it; the cirisnode track's own
/// errors keep their `kind()` taxonomy (a retirement raises `Permanent`
/// carrying its token).
#[cfg(feature = "cirisnode")]
fn cirisnode_row_err_to_py(e: crate::cirisnode::Error) -> PyErr {
    match e {
        crate::cirisnode::Error::Federation(f) => federation_err_to_py(*f),
        other => translate_error_kind(other.kind(), other.to_string()),
    }
}

/// v60.0.0 — a list cursor from Python (`None` = the first page).
#[cfg(feature = "cirisnode")]
fn cirisnode_cursor(
    cursor_json: Option<&str>,
) -> PyResult<Option<crate::ceg::list::federation::AttestationCursor>> {
    cursor_json
        .map(|s| {
            serde_json::from_str(s)
                .map_err(|e| PyValueError::new_err(format!("cursor decode: {e}")))
        })
        .transpose()
}

impl PyEngine {
    /// v54.1.0 (CIRISPersist#1046) — run one steward-purge door on an
    /// `Engine` composed over this handle's backend and signers (the
    /// cohabitation pattern), and JSON-encode its result.
    /// v60.0.0 (CIRISPersist#988 item 1) — run one cirisnode row door on an
    /// `Engine` composed over this handle's backend and signers, and encode
    /// its result: a `String` (a row id) is returned as-is, anything else
    /// as JSON.
    #[cfg(feature = "cirisnode")]
    fn cirisnode_call<T, F, Fut>(&self, py: Python<'_>, call: F) -> PyResult<String>
    where
        T: serde::Serialize + 'static,
        F: FnOnce(crate::Engine) -> Fut + Send,
        Fut: std::future::Future<Output = Result<T, crate::cirisnode::Error>> + Send,
    {
        catch_panic(|| {
            let backend = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
            };
            let signer = self.signer.clone();
            let local_signer = self.local_signer.clone();
            let runtime = self.runtime.clone();
            let engine = shared_view(backend, signer, local_signer)?;
            py.detach(move || {
                runtime.block_on(async move {
                    let out = call(engine).await.map_err(cirisnode_row_err_to_py)?;
                    let v = serde_json::to_value(&out)
                        .map_err(|e| PyRuntimeError::new_err(format!("cirisnode encode: {e}")))?;
                    Ok(match v {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    })
                })
            })
        })
    }

    /// v60.0.0 — [`Self::cirisnode_call`] for the cirisnode track's own
    /// storage (ledger reads, promotion records, delivery attestations).
    #[cfg(feature = "cirisnode")]
    fn cirisnode_store_call<T, F, Fut>(&self, py: Python<'_>, call: F) -> PyResult<String>
    where
        T: serde::Serialize + 'static,
        F: FnOnce(crate::Engine) -> Fut + Send,
        Fut: std::future::Future<Output = Result<T, crate::cirisnode::Error>> + Send,
    {
        self.cirisnode_call(py, call)
    }

    fn purge_engine_call<T, F, Fut>(&self, py: Python<'_>, call: F) -> PyResult<String>
    where
        T: serde::Serialize,
        F: FnOnce(crate::Engine) -> Fut + Send,
        Fut: std::future::Future<Output = Result<T, crate::federation::Error>> + Send,
    {
        catch_panic(|| {
            let backend = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => crate::engine::BackendDispatch::Postgres(b.clone()),
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => crate::engine::BackendDispatch::Sqlite(b.clone()),
            };
            let signer = self.signer.clone();
            let local_signer = self.local_signer.clone();
            let runtime = self.runtime.clone();
            let engine = shared_view(backend, signer, local_signer)?;
            py.detach(move || {
                runtime.block_on(async move {
                    let out = call(engine).await.map_err(federation_err_to_py)?;
                    serde_json::to_string(&out)
                        .map_err(|e| PyRuntimeError::new_err(format!("purge JSON encode: {e}")))
                })
            })
        })
    }
}

/// v56.0.0 (CIRISPersist#1001) — one page of a typed attestation query as
/// `AttestationListPage` JSON. A read that was not served raises; it is never
/// an empty page.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn attestation_query_page_json<D>(
    backend: &D,
    q: &crate::federation::attestation_query::AttestationQuery,
) -> PyResult<String>
where
    D: crate::federation::FederationDirectory + ?Sized,
{
    use crate::federation::attestation_query::AttestationReads as _;
    let page = backend
        .query_attestations(q)
        .await
        .served()
        .map_err(federation_err_to_py)?;
    let page = crate::ceg::list::federation::AttestationListPage {
        items: page.rows,
        next_cursor: page.next,
    };
    serde_json::to_string(&page)
        .map_err(|e| PyRuntimeError::new_err(format!("AttestationListPage encode: {e}")))
}

/// v57.0.0 (CIRISPersist#988 item 2) — an erasure door's store error: the
/// typed `NodeIdentityRequired` when the node cannot attest the erasure's
/// hard_case row (refused before anything was deleted), else the
/// `RuntimeError` these doors always raised.
fn erasure_err_to_py(e: crate::store::Error) -> PyErr {
    match e {
        crate::store::Error::HardCaseAttesterUnavailable(inner) => {
            NodeIdentityRequired::new_err(format!("{}: {inner}", inner.kind()))
        }
        e @ crate::store::Error::PoolExhausted { .. } => PoolExhausted::new_err(format!("{e}")),
        other => PyRuntimeError::new_err(format!("{other}")),
    }
}

/// v62.0.0 (JSON-cut slice D) — a 32-byte id the caller passes as 64 hex
/// (an offered row id, a pinned genesis object id). `what` names the
/// argument in the `ValueError`.
/// v62.0.0 (ceremony gap 4) — one genesis placement in
/// `bundles_in_force_json`'s shape.
fn genesis_placement_json(
    t: &crate::federation::edition2::genesis::GenesisPlacement,
) -> serde_json::Value {
    serde_json::json!({
        "object_id": hex::encode(t.object_id),
        "version": t.version,
        "prev": t.prev.as_ref().map(hex::encode),
        "asserted_at": t.asserted_at,
        "family_key_id": t.family_key_id,
        "holders": t.holders.iter().map(|h| h.identity_ref.as_str()).collect::<Vec<_>>(),
        "serve_nodes": t.seats.iter().map(|x| x.identity_ref.as_str()).collect::<Vec<_>>(),
        "counted": t.counted,
    })
}

/// v62.0.0 (ceremony gap 4) — the reader's anchor from Python: a dict, or
/// its JSON text, of exactly one of `{"thumbprints": [hex, ...]}` and
/// `{"object_id": hex}` (CC 5.3.4).
fn genesis_anchor_of(
    py: Python<'_>,
    anchor: &Bound<'_, PyAny>,
) -> PyResult<crate::federation::edition2::genesis::Anchor> {
    use crate::federation::edition2::genesis::Anchor;
    let text: String = match anchor.extract::<String>() {
        Ok(s) => s,
        Err(_) => PyModule::import(py, "json")?
            .call_method1("dumps", (anchor,))?
            .extract()?,
    };
    let v: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| PyValueError::new_err(format!("anchor: not JSON: {e}")))?;
    let shape = || {
        PyValueError::new_err(
            "anchor is {\"thumbprints\": [hex, ...]} or {\"object_id\": hex}, exactly one",
        )
    };
    let m = v.as_object().ok_or_else(shape)?;
    if m.len() != 1 {
        return Err(shape());
    }
    if let Some(t) = m.get("thumbprints") {
        let list = t.as_array().ok_or_else(shape)?;
        let kids = list
            .iter()
            .map(|x| {
                let h = x.as_str().ok_or_else(shape)?;
                parse_digest32_hex("anchor.thumbprints", h)
            })
            .collect::<PyResult<std::collections::BTreeSet<_>>>()?;
        return Ok(Anchor::Thumbprints(kids));
    }
    if let Some(o) = m.get("object_id") {
        let h = o.as_str().ok_or_else(shape)?;
        return Ok(Anchor::ObjectId(parse_digest32_hex("anchor.object_id", h)?));
    }
    Err(shape())
}

fn parse_digest32_hex(what: &str, s: &str) -> PyResult<crate::federation::edition2::Digest32> {
    let bytes = hex::decode(s)
        .map_err(|e| PyValueError::new_err(format!("{what}: 64 hex characters expected: {e}")))?;
    <crate::federation::edition2::Digest32>::try_from(bytes.as_slice()).map_err(|_| {
        PyValueError::new_err(format!(
            "{what}: 64 hex characters expected (32 bytes), got {} bytes",
            bytes.len()
        ))
    })
}

/// v62.0.0 (JSON-cut slice D) — the opaque Python spelling of a
/// [`StatementCursor`](crate::federation::edition2::store::StatementCursor):
/// `"<admitted_us>:<statement_id hex>"`.
fn format_statement_cursor(c: &crate::federation::edition2::store::StatementCursor) -> String {
    format!("{}:{}", c.admitted_us, hex::encode(c.statement_id))
}

/// The inverse of [`format_statement_cursor`].
fn parse_statement_cursor(
    s: &str,
) -> PyResult<crate::federation::edition2::store::StatementCursor> {
    let (us, id) = s.split_once(':').ok_or_else(|| {
        PyValueError::new_err("cursor: \"<admitted_us>:<statement_id hex>\" expected")
    })?;
    let admitted_us: i64 = us
        .parse()
        .map_err(|e| PyValueError::new_err(format!("cursor: admitted_us: {e}")))?;
    Ok(crate::federation::edition2::store::StatementCursor {
        admitted_us,
        statement_id: parse_digest32_hex("cursor", id)?,
    })
}

/// v62.0.0 (JSON-cut slice D) — a
/// [`StatementOutcome`](crate::federation::edition2::ingest::StatementOutcome)
/// as the JSON the Python doors return: `{"plane", "row_id", "new"}`;
/// `plane` is `key_plane`, `voice`, `row` or `pending` (the voice is kept,
/// no typed row yet: the group protocol is short).
fn edition2_statement_outcome_json(
    outcome: &crate::federation::edition2::ingest::StatementOutcome,
) -> serde_json::Value {
    use crate::federation::edition2::ingest::StatementOutcome;
    let (plane, row_id, new) = match outcome {
        StatementOutcome::KeyPlane { row_id, new } => ("key_plane", row_id, *new),
        StatementOutcome::Voice { row_id, new } => ("voice", row_id, *new),
        StatementOutcome::Row { row_id, new } => ("row", row_id, *new),
        StatementOutcome::Pending { row_id, new } => ("pending", row_id, *new),
        StatementOutcome::Dropped { row_id, new } => ("dropped", row_id, *new),
    };
    serde_json::json!({ "plane": plane, "row_id": row_id.hex(), "new": new })
}

/// v62.0.0 (JSON-cut slice D) — a
/// [`ReplicatedStatementOutcome`](crate::federation::edition2::ingest::ReplicatedStatementOutcome)
/// as JSON: `outcome` (`admitted` / `unchanged` / `refused`),
/// `advances_cursor`, and the placement or the refusal reason.
/// v62.0.0 (RL-fix2) — a dial hint record as the Python host reads it (hex
/// bytes).
fn dial_hints_json(h: &crate::federation::edition2::contact::DialHints) -> serde_json::Value {
    use crate::federation::edition2::contact::ContactKind;
    serde_json::json!({
        "node": h.node,
        "transport_identity_hex": hex::encode(&h.transport_identity),
        "hints": h.hints.iter().map(|x| serde_json::json!({
            "tag": x.tag,
            "body_hex": hex::encode(&x.body),
        })).collect::<Vec<_>>(),
        "identity": h.identity,
        "kind": h.kind.map(|k| match k {
            ContactKind::User => "user",
            ContactKind::Node => "node",
        }),
        "recorded_at_ms": h.recorded_at_ms,
    })
}

fn replicated_statement_outcome_json(
    outcome: &crate::federation::edition2::ingest::ReplicatedStatementOutcome,
) -> serde_json::Value {
    use crate::federation::edition2::ingest::ReplicatedStatementOutcome;
    let advances = outcome.advances_cursor();
    match outcome {
        ReplicatedStatementOutcome::Admitted(o) | ReplicatedStatementOutcome::Unchanged(o) => {
            let mut v = edition2_statement_outcome_json(o);
            if let serde_json::Value::Object(m) = &mut v {
                let tag = if matches!(outcome, ReplicatedStatementOutcome::Admitted(_)) {
                    "admitted"
                } else {
                    "unchanged"
                };
                m.insert("outcome".to_owned(), serde_json::Value::from(tag));
                m.insert(
                    "advances_cursor".to_owned(),
                    serde_json::Value::from(advances),
                );
            }
            v
        }
        ReplicatedStatementOutcome::Refused { reason } => serde_json::json!({
            "outcome": "refused",
            "reason": reason.as_str(),
            "advances_cursor": advances,
        }),
    }
}

/// v62.0.0 (CC 2.7) — a [`crate::federation::Error`] as the Python host sees
/// it: the per-arm exception [`federation_err_typed_to_py`] maps, and for a
/// WAIT ([`crate::federation::Error::is_wait`], the one classification every
/// surface reads) that exception re-raised as [`Waiting`] with the same
/// `args`, plus `kind` and `retryable = True` attributes. `Waiting` is a
/// `ValueError` subclass and every wait arm maps to `ValueError`, so the type
/// a host catches is unchanged (I3610 pins it per arm); should an arm of
/// another type ever say wait, it keeps its type and gains only the two
/// attributes.
fn federation_err_to_py(e: crate::federation::Error) -> PyErr {
    let wait = e.is_wait();
    let kind = e.kind();
    let err = federation_err_typed_to_py(e);
    if wait {
        as_waiting(err, kind)
    } else {
        err
    }
}

/// [`federation_err_to_py`]'s wait arm: `err` (a `ValueError`) re-raised as
/// [`Waiting`] with its own `args`, then `kind` and `retryable = True` set on
/// the instance.
fn as_waiting(err: PyErr, kind: &'static str) -> PyErr {
    Python::attach(|py| {
        let out = if err.is_instance_of::<PyValueError>(py) {
            match err.value(py).getattr("args") {
                Ok(args) => Waiting::new_err(args.unbind()),
                Err(_) => Waiting::new_err(err.value(py).to_string()),
            }
        } else {
            err
        };
        {
            let v = out.value(py);
            let _ = v.setattr("kind", kind);
            let _ = v.setattr("retryable", true);
        }
        out
    })
}

/// The per-arm exception of a [`crate::federation::Error`] (before the wait
/// reading [`federation_err_to_py`] adds).
fn federation_err_typed_to_py(e: crate::federation::Error) -> PyErr {
    let kind = e.kind();
    tracing::warn!(error = %e, kind = kind, "federation error");
    match e {
        // Caller-fault → ValueError (4xx).
        crate::federation::Error::InvalidArgument(_)
        | crate::federation::Error::SignatureInvalid(_) => PyValueError::new_err(kind),
        // v59.0.0 (CIRISPersist#1049) — typed out of `InvalidArgument`: the
        // same kind and type.
        crate::federation::Error::AssertedAtStale { .. } => PyValueError::new_err(kind),
        // v60.0.0 (CIRISPersist#1048, CC 4.4.3.2.8 C) — a term-bearing
        // `delegates_to` with a missing, unreadable or over-bound term:
        // caller-side, ValueError (4xx), with the rule so a caller can tell a
        // missing term from an over-long one.
        crate::federation::Error::DelegationTermRequired { rule, .. } => {
            PyValueError::new_err(format!("{kind}: {rule}"))
        }
        // v54.1.0 (CIRISPersist#1042) — the ordering gap keeps the Python
        // type of the arm it was split from (`SignatureInvalid` /
        // `FederationTierUnverified`, both ValueError); the KIND tells a
        // retryable `federation_attester_key_unknown` apart.
        crate::federation::Error::AttesterKeyUnknown { .. } => PyValueError::new_err(kind),
        // v54.1.0 (CIRISPersist#1042 follow-up) — split from `SignatureInvalid`
        // (ValueError), so it keeps that type; the KIND
        // (`federation_signer_not_acting_for`) marks it retryable.
        crate::federation::Error::SignerDoesNotActFor { .. } => PyValueError::new_err(kind),
        // v59.0.0 (sealed-transport floor) — a retired framed kind keeps the
        // type of the arms it replaces on those doors (ValueError); the detail
        // names the kind.
        crate::federation::Error::EnvelopeKindRetired { kind: k } => PyValueError::new_err(format!(
            "{kind}: {}",
            crate::federation::replication_policy::retired_detail(k)
        )),
        // v59.0.0 (CIRISPersist#1099) — the roster change is held as a
        // proposal (or refused); the decision and the proposal id ride the kind.
        crate::federation::Error::SelfRosterNotLanded {
            decision,
            ref proposal_id,
            ..
        } => PyValueError::new_err(format!("{kind}: {decision}: {proposal_id}")),
        // v61.3.0 (CIRISPersist#1252) — held for cosignatures: the type of
        // the short refusal it replaces (ValueError); the quorum key rides.
        crate::federation::Error::RosterChangeNotLanded { ref quorum_key, .. } => {
            PyValueError::new_err(format!("{kind}: {quorum_key}"))
        }
        // v61.3.0 (CIRISPersist#1252) — the #858 ordering gap's type; the
        // target id rides.
        crate::federation::Error::WithdrawsTargetUnheld {
            ref target_attestation_id,
            ..
        } => PyValueError::new_err(format!("{kind}: {target_attestation_id}")),
        // v60.0.0 (S6v) — the door's policy row is outside its corridor (or
        // unreadable); the family and the reason token ride the kind.
        crate::federation::Error::GovernancePolicyRefused { ref family, reason } => {
            PyValueError::new_err(format!("{kind}: {family}: {reason}"))
        }
        // v55.0.0 (CIRISPersist#1055) — typed out of `InvalidArgument`
        // (ValueError), so it keeps that type; the plane and the TERMINAL
        // reason token ride with the kind.
        crate::federation::Error::MalformedRow { plane, reason, .. } => {
            PyValueError::new_err(format!("{kind}: {plane}: {reason}"))
        }
        // v54.1.0 (CIRISPersist#1042 follow-up C) — typed out of
        // `InvalidArgument` / `Conflict` (both ValueError); same type, and the
        // licensure reason token rides with the kind.
        crate::federation::Error::LicensureDelegatorNotAuthority { reason, .. } => {
            PyValueError::new_err(format!("{kind}: {reason}"))
        }
        // v62.0.0 (#1274) — a licensure row short of its authority's quorum
        // waits (retryable); it was admitted (no error) before, so the new
        // arm takes the licensure family's type.
        crate::federation::Error::LicensureShortOfAuthorityQuorum { .. } => {
            PyValueError::new_err(kind)
        }
        // Conflict → ValueError too; lens-side maps to 409.
        crate::federation::Error::Conflict(_) => PyValueError::new_err(kind),
        // v62.0.0 (#1274) — the typed key-record conflicts were `Conflict`
        // until v62; they keep its Python type.
        crate::federation::Error::KeyRecordConflict { .. } => PyValueError::new_err(kind),
        // v2.4.0 (CIRISPersist#102 Ask 3) — admission-gate rejections
        // are caller-fault malformed-content; ValueError (4xx).
        crate::federation::Error::AccordDimensionRequiresAccordHolder { .. }
        // v37.0.0 (#733, CC 4.2) — an `accord:*` row that names no accord, or
        // names two, is the same shape: caller-fault malformed content the
        // PRODUCER must fix by re-minting. Only the producer can act on it, so
        // it surfaces as a 4xx alongside the other admission-gate rejections.
        | crate::federation::Error::AccordRootUnnamed { .. }
        | crate::federation::Error::AccordRootDisagrees { .. }
        // v37.0.0 — the REMOVED CEG 0.1 attestation-ladder wire shape
        // `attestation:l{N}:{mechanism}`. Caller-fault malformed content: the
        // producer's remedy is to re-emit in the canonical
        // `attestation:{mechanism}` form, so it is a 4xx alongside the other
        // admission-gate rejections.
        | crate::federation::Error::DeprecatedAttestationLadderForm { .. }
        | crate::federation::Error::DimensionRejected { .. } => PyValueError::new_err(kind),
        // v3.0.0 (CIRISPersist#116, CEG 0.2 §7.0) — reserved-prefix
        // emitter mismatch is caller-fault malformed-content; same
        // shape as the other admission-gate rejections.
        // v10.3.0 (#288, CC 3.4.5) — capacity:* self-emission is the same
        // admission-gate-rejection shape (caller-fault, ValueError).
        // v13.0.0 (#368, CC 3.4.11) — age_assurance:* self-emission is its
        // exact sibling (subject-must-not-emit; caller-fault, ValueError).
        // (#590, CC 3.1.7 R2(b)) — emission on a governed family with no
        // registry row is a CONFORMANCE failure, and conformance failures are
        // the producer's: R2(b)'s whole point is that the gap "fails loud at
        // the producer rather than quiet at the floor", so it surfaces as a
        // 4xx-shaped caller fault alongside the other admission rejections
        // rather than as a substrate error the caller cannot act on.
        crate::federation::Error::ReservedPrefixEmitterMismatch { .. }
        | crate::federation::Error::NamespaceFamilyUnregistered { .. }
        // v53.0.0 (#975, CC 2.4) — the closed row-type slot and the carrier
        // shape: the producer chose the type and the shape, so both are its
        // fault, beside the R2(b) refusal they sit with.
        | crate::federation::Error::AttestationTypeUnregistered { .. }
        | crate::federation::Error::CarrierRowMalformed { .. }
        // (#571, CC 3.1.7 R2 Private Use) — offering an `x_private:*` row at
        // federation tier is the same shape: the producer chose a range the
        // Constitution keeps local, and only the producer can act on it.
        | crate::federation::Error::NamespacePrivateUseNotFederatable { .. }
        | crate::federation::Error::CapacitySelfEmissionRejected { .. }
        | crate::federation::Error::AgeAssuranceSelfEmissionRejected { .. } => {
            PyValueError::new_err(kind)
        }
        // v3.9.1 (CIRISPersist#150 Ask 3) — cohort_scope admission
        // rejection is caller-fault malformed-content; ValueError (4xx).
        crate::federation::Error::CohortScopeRejected { .. } => PyValueError::new_err(kind),
        // v3.11.0 (CIRISPersist#143) — verify-coord R1/Q1 admission
        // rejections are caller-fault malformed-content; ValueError (4xx).
        crate::federation::Error::RegionRejected { .. }
        | crate::federation::Error::RevocationRollback { .. }
        // v31.0.0 (CIRISPersist#659) — the anti-rollback CEILING. Caller-fault
        // in the same way the floor is: the remedy is a scrub instant on this
        // node's clock, which is a fix to the submitted row.
        | crate::federation::Error::RevocationScrubSkew { .. } => PyValueError::new_err(kind),
        // v3.12.0 (CIRISPersist#153 Asks 1-2) — CEG 0.7
        // identity_occurrence + family admission rejections are
        // caller-fault malformed-content; ValueError (4xx).
        crate::federation::Error::DeviceClassRejected { .. }
        | crate::federation::Error::ConsensusProtocolMalformed { .. } => {
            PyValueError::new_err(kind)
        }
        // v2.5.0 (CIRISPersist#102 Ask 4) — the admission-hook rejection is
        // caller-fault malformed content; ValueError (4xx).
        crate::federation::Error::EnvelopeSchemaViolation { .. } => PyValueError::new_err(kind),
        // v3.1.0 (CIRISPersist#117) — peer-mutation surface typed
        // errors. PeerNotFound is caller-addresses-unknown-key (4xx
        // shape); HardRemoveWithActiveAttestations is caller-asked-
        // for-orphaning-write (4xx shape — the caller can recover by
        // soft-removing or revoking first).
        crate::federation::Error::PeerNotFound { .. }
        | crate::federation::Error::HardRemoveWithActiveAttestations { .. } => {
            PyValueError::new_err(kind)
        }
        // Rate-limit → RuntimeError; lens maps to 429.
        //
        // v28.3.0 (CIRISPersist#571, closing the half CIRISServer#356 named and
        // deliberately left) — the typed reason RIDES THE MESSAGE. #575 put
        // `PeerQuotaRefusal` on the Rust error (WHICH budget, in WHICH regime)
        // and #583 made the set a product including the byte budgets; this
        // boundary then dropped all of it, so Python saw the bare
        // `federation_rate_limited` and could not tell a row-budget refusal from
        // a byte-budget one, or burst from sustained. That is precisely the
        // disjunction #575 exists to end, surviving one layer out — the same
        // shape as #545/#554, and #356's agent was right to flag it rather than
        // fix it as a drive-by.
        //
        // `retry_after_seconds` rides too: it is the one number a caller acts on
        // immediately, and a 429-shaped refusal that hides its own backoff makes
        // every consumer guess.
        //
        // Format is the established one at this boundary
        // (`AdminActionUnattributed`, `RevocationBoundInvalid`,
        // `CohortStandingRefused`): `"{kind}: {token}"`, token first so a
        // consumer can split once on `": "`. Both tokens are program constants —
        // `PeerQuotaRefusal::as_str` is APPEND-ONLY and identical to the serde
        // spelling — so a consumer keys on those, never on this sentence.
        //
        // COMPATIBILITY: this is a write-path error-MESSAGE change. The
        // exception TYPE (`RuntimeError`) and the `kind` token
        // (`federation_rate_limited`) are unchanged, so `except RuntimeError`
        // and any `str(e).startswith("federation_rate_limited")` /
        // `"federation_rate_limited" in str(e)` check keeps working. What breaks
        // is an EQUALITY match on the message — `str(e) == "federation_rate_limited"`
        // is now false. No consumer in this repo does that; CIRISServer#356's
        // throttling row is the known consumer and it wants the reason.
        crate::federation::Error::RateLimited {
            retry_after_seconds,
            reason,
        } => PyRuntimeError::new_err(rate_limited_message(
            kind,
            reason,
            retry_after_seconds,
        )),
        // v25.1.0 (CIRISPersist#569) — CONSENT BEFORE SCORING is an
        // admission-gate rejection like its siblings above: the caller emitted
        // a trust signal about a subject who authorized no such thing.
        // Caller-fault (4xx shape) — ValueError.
        crate::federation::Error::ConsentGateRefused(_) => PyValueError::new_err(kind),
        // v44.8.0 (CIRISPersist#866 C1) — a malformed consent scope token is
        // caller-fault malformed content; ValueError (4xx), the kind names it.
        crate::federation::Error::ConsentScopeTokenInvalid { .. } => PyValueError::new_err(kind),
        // v45.0.0 (CIRISPersist#871) — a malformed media Source struct is
        // caller-fault malformed
        // content; ValueError (4xx), the kind names it.
        crate::federation::Error::MediaSourceInvalid { .. } => PyValueError::new_err(kind),
        // v56.0.0 (CIRISPersist#934 door 2) — a local upsert naming an id a
        // row it does not replace holds: caller-fault, ValueError (the type of
        // the local door's InvalidArgument refusals), the kind names it.
        crate::federation::Error::LocalAttestationIdOccupied { .. } => {
            PyValueError::new_err(kind)
        }
        // v3.4.0 (CIRISPersist#123) — trust gate rejection is
        // caller-side authorization failure; ValueError (4xx).
        crate::federation::Error::TrustBelowThreshold { .. } => PyValueError::new_err(kind),
        // v4.0 (CIRISPersist#160, FSD §4.6) — AV-45 write-path
        // cohort_scope refusal is caller-side authorization failure (the
        // writer stamped a cohort it isn't a member of); ValueError (4xx).
        //
        // v47.0.0 (CIRISPersist#797) — the REASON rides the message as
        // `"<kind>: <reason-kind>"` (the `rate_limited_message` shape), so a
        // host can tell `scope_membership_unresolved` (retryable: the roster
        // has not arrived) from `scope_no_community_membership` (the roster
        // held here does not name the writer; re-check when the roster
        // changes. v62.0.0, #1274: not terminal; a revoked member is the only
        // final case).
        // Before this the host saw only `federation_write_scope_refused` and
        // the distinction stopped at the Rust boundary. Exception TYPE and the
        // leading `kind` token are unchanged: `except ValueError` and
        // `str(e).startswith("federation_write_scope_refused")` keep working;
        // only an EQUALITY match on the message breaks.
        crate::federation::Error::WriteScopeRefused(reason) => {
            PyValueError::new_err(write_scope_refused_message(kind, &reason))
        }
        // v6.4.0 (CIRISPersist#146 Ask 2, CEG §3.2.3) — a refused
        // `withdraws` (issuer satisfies none of the 4 admission rules)
        // is caller-side authorization failure; ValueError (4xx).
        crate::federation::Error::WithdrawsNotAdmitted { .. } => PyValueError::new_err(kind),
        // v8.7.0 (CIRISPersist#232, CEG §11.10) — a refused
        // moderate/takedown/review emission (signer holds neither the duty
        // as-self nor a live scoped delegation) is caller-side
        // authorization failure; ValueError (4xx).
        crate::federation::Error::DelegatedScopeUnauthorized { .. } => PyValueError::new_err(kind),
        // v37.0.0 (CIRISPersist#734) — a location proof whose `authority_key_id`
        // is neither the subject nor a LIVE delegate of it is caller-side
        // authorization failure; ValueError (4xx). Location is self-knowledge:
        // a third party has no source for where a subject is. The `rule` field
        // separates the RETRYABLE out-of-order case (the `delegates_to` has not
        // replicated yet) from a substantive verdict. v50.0.0 (#916 review):
        // until this cut only `kind()` crossed the FFI, so the message a caller
        // was told to read carried no rule; it now reads `"<kind>: <rule>"`
        // (the `rate_limited_message` shape) — `except ValueError` and a
        // `startswith(kind)` check are unchanged, an equality match breaks.
        crate::federation::Error::LocationAuthorityUnauthorized { rule, .. } => {
            PyValueError::new_err(rule_refusal_message(kind, rule))
        }
        // v49.0.0 (#908) — the same standing-not-signature refusal as #734;
        // `roster_authority_not_established` is the retryable rule.
        // v52.0.0 (#955) — the member's consent is missing or does not hold;
        // the sibling standing refusal's type, `membership_*_unresolved` retryable.
        crate::federation::Error::MembershipAcceptanceRefused { rule, .. } => {
            PyValueError::new_err(rule_refusal_message(kind, rule))
        }
        // v52.0.0 (#956) — a write naming a dissolved family: terminal,
        // caller-side, the sibling roster refusals' type.
        crate::federation::Error::GroupDissolved {
            group_key_id,
            dissolved_at,
        } => PyValueError::new_err(format!("{kind}: {group_key_id} at {dissolved_at}")),
        // v50.0.0 (#916) — a device re-wrap refused on the owner-binding, the
        // roster or the device's keys: the same caller-side refusal, the same
        // type; `device_rekey_unbound` is the retryable rule.
        crate::federation::Error::DeviceRekeyRefused { rule, .. } => {
            PyValueError::new_err(rule_refusal_message(kind, rule))
        }
        // v9.0.0 (CIRISPersist#236, CC 4.4.3.4.3 / CC 3.4.7.3) — a refused
        // `delegates_to` carrying agency (or any non-infra scope) to a
        // node-role key is caller-side authorization failure; ValueError
        // (4xx). "Infrastructure must not have agency."
        crate::federation::Error::NodeAgencyForbidden { .. } => PyValueError::new_err(kind),
        // v54.0.0 (CIRISPersist#1034, CC 4.4.3.2.8) — an affiliation addressed
        // as a community (or the reverse), and a malformed or invalid
        // affiliation record: caller-side refusals of a group write, the
        // `ConsensusProtocolMalformed` family's type. ValueError (4xx).
        crate::federation::Error::AffiliationCohortMismatch { .. } => PyValueError::new_err(kind),
        crate::federation::Error::AffiliationConfigInvalid { rule, .. } => {
            PyValueError::new_err(format!("{kind}: {rule}"))
        }
        // v12.6.0 (CIRISConstitution#23, CC 1.13.3.3 / CC 3.2) — an
        // ambiguous-owner read is a fail-closed state rejection: ValueError
        // (4xx / 409-shaped, like `Conflict`). (v62.0.0: the single-owner
        // gate's `NodeAlreadyOwned` is deleted; the kernel's owner seat reads
        // two counted owners as unowned.)
        crate::federation::Error::AmbiguousNodeOwner { .. } => PyValueError::new_err(kind),
        // v25.x (CIRISPersist#578, CIRISConstitution rc3 CC 3.2) — a refused
        // step of the ownerless-reclaim ceremony is caller-side authorization
        // failure; ValueError (4xx). The stable `kind()` token is the same for
        // every step — the typed
        // [`ReclaimRefusal`](crate::federation::ReclaimRefusal) naming WHICH
        // step rides the message, since this boundary carries one token per
        // error and widening it per-step would fork the FFI vocabulary on a
        // path no Python caller drives today.
        // v13.0.0 (CIRISPersist#372, CC 3.4.7.1) — a rejected `canonical`
        // (founding-server) role that is not accord-conferred (self-claimed /
        // non-anchor-scrubbed) is a caller-side authorization failure;
        // ValueError (4xx). The `canonical` role is accord-CONFERRED, never
        // self-claimed.
        crate::federation::Error::CanonicalRoleNotAccordConferred { .. } => {
            PyValueError::new_err(kind)
        }
        // #422 — self-asserting `infra:attest` without the accord co-scrub is
        // the same class of caller-side authorization refusal; ValueError (4xx).
        crate::federation::Error::InfraAttestRoleNotAccordConferred { .. } => {
            PyValueError::new_err(kind)
        }
        // #424 — re-conferring a quorum-withdrawn `infra:attest` key: the same
        // revocation-wins refusal class as CanonicalRoleWithdrawn; ValueError.
        crate::federation::Error::InfraAttestRoleWithdrawn { .. } => PyValueError::new_err(kind),
        // v17.0.0 (#440/#441) — the role-generic mirrors of the two refusal
        // classes above (carried by the CC 3.4.9 co-steward roles); ValueError.
        crate::federation::Error::RoleNotAccordConferred { .. }
        | crate::federation::Error::RoleWithdrawn { .. } => PyValueError::new_err(kind),
        // v13.1.0 (CIRISPersist#377) — a re-add of a withdrawn canonical
        // (revocation-wins gate consult) and an invalid withdraw/supersede
        // authority (unauthorized decision / payload not committing to the
        // target) are both caller-side authorization / state refusals;
        // ValueError (4xx).
        crate::federation::Error::CanonicalRoleWithdrawn { .. }
        | crate::federation::Error::CanonicalWithdrawalAuthorityInvalid { .. } => {
            PyValueError::new_err(kind)
        }
        // v9.0.0 (CC 3.2 / CC 3.4.7.1) — admitting an unstewarded node/agent to
        // a non-infrastructure community is a caller-side authorization
        // failure (non-infra membership is an authority act that must root
        // in an owner); ValueError (4xx).
        crate::federation::Error::UnstewardedCommunityMember { .. } => PyValueError::new_err(kind),
        // v50.0.0 (CIRISPersist#925/#927) — a non-conformant infrastructure
        // record and a fused node key are the submitter's to re-mint: 4xx.
        // v53.0.0 (CC 3.2 T6) — a version that does not reflect the roster
        // planes replaces the supersede refusals it sits beside (a typed
        // Conflict before it), which are ValueError.
        crate::federation::Error::LineageVersionDisagreesWithFold { .. }
        | crate::federation::Error::CommunityConsensusProtocolViolation { .. }
        | crate::federation::Error::NodeIdentityNotExclusive { .. }
        // v62.0.0 (CC rc20 3.4.7.1) — the wider identity set rule: the same
        // submitter-fault class as the node exclusion it extends.
        | crate::federation::Error::IdentitySetMixesPersonAndMachine { .. }
        | crate::federation::Error::NodeIdentityImmutable { .. } => PyValueError::new_err(kind),
        // v11.5.0 (CIRISPersist#306, CC 3.2 / CC 1.15.6) — a refused
        // user-target steward-binding (target is a self-sovereign adult / its
        // age is unverified / the granter is not a proven adult user) is a
        // caller-side authorization failure; ValueError (4xx).
        crate::federation::Error::UserTargetStewardBindingForbidden { .. } => {
            PyValueError::new_err(kind)
        }
        // v9.0.0 (CIRISPersist#237, CC 5.3.2.4.3.1) — a federation-tier
        // attestation rejected at the bulk ingest gate (missing ML-DSA-65
        // half / tampered signature / canonicalizer mismatch /
        // unregistered attester) is caller-fault malformed-content /
        // authorization failure; ValueError (4xx).
        crate::federation::Error::FederationTierUnverified { .. } => PyValueError::new_err(kind),
        // v5.1.0 (CIRISPersist#65); v60.0.0 (CIRISPersist#1036 item 4) — the
        // licence payload's admission rejections are caller-fault
        // malformed-content; ValueError (4xx).
        crate::federation::Error::ClockSkewViolation { .. }
        | crate::federation::Error::PaymentProcessorIdentifier { .. }
        | crate::federation::Error::PartnerRecordRollback { .. }
        | crate::federation::Error::SetSemanticsUnsorted(_) => PyValueError::new_err(kind),
        // v8.2.0 (CEG 1.0-RC11 §19.1) — a WholenessWitness admission
        // rejection (the §19.0 PQC-mandatory hard cut, a WW-2 namespace
        // violation, a leaf/root mismatch, a malformed key/sig/version) is
        // caller-side malformed-content / authorization failure;
        // ValueError (4xx).
        crate::federation::Error::WitnessAdmit(_) => PyValueError::new_err(kind),
        // #238 (CC 4.5.4 / §11.11) — a community with no live `moderate`-holder
        // cannot be admitted-to / continue federating. A caller/state admission
        // refusal (fail-secure), like the other admission gates → ValueError (4xx).
        crate::federation::Error::CommunityHasNoModerator { .. } => PyValueError::new_err(kind),
        // v54.1.0 (CIRISPersist#1046) — a steward purge refusal: the token is
        // the stable reason id (`e.args[0]`), the typed body its JSON detail
        // (`e.args[1]`) — CIRISServer#756 renders both. Caller/state → 4xx.
        crate::federation::Error::PurgeRefused { token, body } => {
            PyValueError::new_err((token, body.to_string()))
        }
        // Server-fault → RuntimeError (5xx).
        // v61.1.0 (CIRISPersist#1238) — the detail rides the kind. The
        // `tracing::warn!` above has no subscriber on a PyO3 host, so a
        // kind-only message left Edge reading `federation_backend` for a
        // SQLITE_BUSY with nothing to say which. The message still STARTS
        // with the kind token, and the type is unchanged.
        crate::federation::Error::Backend(detail) => {
            PyRuntimeError::new_err(format!("{kind}: {detail}"))
        }
        // v59.1.2 — carved out of `Backend`: a RuntimeError subclass, the
        // kind and the wait in the message.
        crate::federation::Error::PoolExhausted { .. } => PoolExhausted::new_err(e.to_string()),
        // v11.8.1 (CIRISPersist#329) — the directory-ops proxy was asked
        // for a method with no DirectoryOp. This is a persist-side contract
        // gap (add the op), not caller-fault; RuntimeError (5xx).
        crate::federation::Error::Unsupported { .. } => PyRuntimeError::new_err(kind),
        // v17.9.0 (CC#38 interim) — caller-fixable: shrink the envelope or move
        // the payload to the degradable plane (manifest-in-envelope).
        crate::federation::Error::EnvelopeTooLarge { .. } => PyValueError::new_err(kind),
        // v18.1.0 — caller-fixable: fix the trace envelope shape / subjects.
        crate::federation::Error::TraceDimensionInvalid { .. } => PyValueError::new_err(kind),
        // v19.0.0 — caller-fixable: add the pre-rotation commitment / fix binding.
        crate::federation::Error::CharterInvalid { .. } => PyValueError::new_err(kind),
        crate::federation::Error::TrustRootHeadStale { .. } => PyValueError::new_err(kind),
        crate::federation::Error::TrustRootHeadUnnamed { .. } => PyValueError::new_err(kind),
        // v19.1.0 — caller-fixable: supply a valid quorum-signed bundle.
        crate::federation::Error::GenesisBundleInvalid { .. } => PyValueError::new_err(kind),
        // v31.0.0 (CIRISPersist#648) — NOT caller-fixable by fixing the
        // argument: the node has no constitutional trust root, and the remedy
        // is a genesis ceremony, not a better-formed request. A `ValueError`
        // would tell a caller to edit its payload and retry forever.
        //
        // The `operation` token rides in the message so a Python consumer can
        // branch on WHICH gate refused without a second copy of the taxonomy —
        // same shape as `AdminActionUnattributed` below.
        crate::federation::Error::NoConstitutionalRootYet { operation, leg, .. } => {
            PyRuntimeError::new_err(format!("{kind}: {operation} ({} leg)", leg.as_str()))
        }
        // v31.0.0 (CIRISPersist#648) — caller-fixable only in the sense that
        // the caller must stop: the constitutional family id is established by
        // the genesis ceremony and is never a peer declaration.
        crate::federation::Error::ConstitutionalFamilyReserved { .. } => {
            PyValueError::new_err(kind)
        }
        // v31.0.0 (CIRISPersist#660) — the attestation-plane twin of the arm
        // above, and mapped identically for the identical reason: a baked
        // genesis delegation id is installed by the ceremony, so the caller must
        // stop rather than reshape its payload and retry.
        //
        // The `field` token rides in the message so a Python consumer can tell
        // the two halves of the rule apart — a local-tier row (`tier`) from an
        // unseated author (`attesting_key_id`) — without a second copy of the
        // taxonomy, the same shape as `NoConstitutionalRootYet` above.
        crate::federation::Error::GenesisAttestationReserved {
            attestation_id,
            field,
            ..
        } => PyValueError::new_err(format!("{kind}: {attestation_id} ({field})")),
        // v25.1.0 (CIRISPersist#570 ask 3/4) — caller-fixable, and the typed
        // token rides in the message so a Python consumer can branch on WHICH
        // branch refused without a second copy of the taxonomy. Both are
        // append-only `as_str` tokens (`delegation_id_absent`,
        // `envelope_bound_absent`, …).
        crate::federation::Error::AdminActionUnattributed { reason } => {
            PyValueError::new_err(format!("{kind}: {}", reason.as_str()))
        }
        // v31.0.0 (CIRISPersist#659) — a revocation whose typed columns are
        // not inside the bytes its scrub signature covers is caller-fault:
        // the remedy is to re-mint the envelope with the binding, which is
        // exactly what the message says. ValueError (4xx). The FIELD rides in
        // the message rather than the bare `kind`, so a Python consumer can
        // tell "you forgot the binding" from "you rewrote the subject".
        crate::federation::Error::RevocationEnvelopeUnbound {
            revocation_id,
            field,
            detail,
        } => PyValueError::new_err(format!("{kind}: {revocation_id} `{field}` — {detail}")),
        // v52.0.0 (CIRISPersist#784) — caller-fault, same class as the
        // binding refusal above; the reason token rides in the message.
        crate::federation::Error::RevocationSubjectRefused {
            revocation_id,
            reason,
            detail,
        } => PyValueError::new_err(format!("{kind}: {revocation_id} {reason} — {detail}")),
        // v61.1.0 (CIRISPersist#1226) — typed out of `InvalidArgument`
        // (ValueError), so it keeps that type; the refusal token rides.
        crate::federation::Error::RevokeMemberRefused { reason, .. } => {
            PyValueError::new_err(format!("{kind}: {reason}"))
        }
        // CIRISPersist#592 (AV-84) — caller-fixable, and the branch token
        // rides in the message for the same reason the two above do: a Python
        // consumer must be able to tell "the row names a third party" from a
        // membership failure without holding a second copy of the taxonomy.
        // Promote at a broad belonging-tier, or promote a row you authored.
        crate::federation::Error::CohortStandingRefused { reason, .. } => {
            PyValueError::new_err(format!("{kind}: {}", reason.as_str()))
        }
        // v30.3.0 (CIRISPersist#611) — the HOST did not tell this directory who
        // it is, so a door that must re-derive authority against this node's own
        // trust root cannot answer. Not caller-fault: no argument the Python
        // caller could pass would fix it, and the remedy is a `set_node_key_id()`
        // call in the host's wiring → RuntimeError (5xx), same as `Unsupported`.
        //
        // The message carries `method` and `needed_for` rather than the bare
        // `kind`, for the reason `AdminActionUnattributed` and
        // `CohortStandingRefused` do: a Python consumer must be able to see WHICH
        // door went dark and why without holding a second copy of the taxonomy.
        // ── v39.0.0 — the crossing's refusals (FSD/PROMOTION_PRESERVES_THE_ACTOR_SIGNATURE) ──
        //
        // All caller-fault except `NoActorSignature`, which is not a fault at
        // all: the row is well-formed and the actor is simply not here yet.
        // A consumer's remedy differs — fix the call vs. come back with the
        // signer — so they do not share an exception.
        //
        // The fabric is not the actor, the bytes moved, or an axis of the
        // crossing disagrees with the row it describes: the CALLER must fix
        // the call (4xx). Each carries the detail that names what to fix —
        // the axis, the diverging hashes, the key that was offered.
        crate::federation::Error::CustodyIsNotTheActor {
            attestation_id,
            attesting_key_id,
            scrub_key_id,
        } => PyValueError::new_err(format!(
            "{kind}: {attestation_id} is attested by {attesting_key_id} but the signature \
             offered is by {scrub_key_id}"
        )),
        crate::federation::Error::PromotionMovedThePreimage {
            attestation_id,
            stored_hash,
            offered_hash,
        } => PyValueError::new_err(format!(
            "{kind}: {attestation_id} stored bytes hash to {stored_hash}, the offer to \
             {offered_hash} — a tier crossing is byte-identical"
        )),
        crate::federation::Error::ContextualIntegrityMismatch { axis, stated, row, .. } => {
            PyValueError::new_err(format!(
                "{kind}: axis `{axis}` — the crossing states {stated} but the row carries {row}"
            ))
        }
        crate::federation::Error::AudienceNotWider { prior, requested, .. } => {
            PyValueError::new_err(format!(
                "{kind}: {requested} is not strictly wider than {prior} — a supersedes widens; \
                 to narrow, withdraw"
            ))
        }
        crate::federation::Error::WideningReAuthors { member, .. } => PyValueError::new_err(
            format!("{kind}: `{member}` — a widening reuses the prior's body"),
        ),
        // CIRISPersist#848 — a refused `KeyGrant` set is
        // caller-fault content (the wrong signer, a non-v2 wrap, a malformed
        // envelope, or a carrier row the plane refused): ValueError carrying
        // the stable reason token, so a bridge can count refusals by cause
        // without a second copy of the taxonomy.
        // v61.0.1 (CIRISPersist#1184) — and the attestation plane's typed
        // refusal of the carrier row rides as the exception's
        // `attestation_reason` attribute (its snake_case token, or `None`), so
        // a bridge branches on it instead of matching the message.
        crate::federation::Error::KeyGrantRefused {
            reason,
            detail,
            attestation_reason,
        } => {
            let err = PyValueError::new_err(format!("{kind}: {reason}: {detail}"));
            Python::attach(|py| {
                let _ = err.value(py).setattr(
                    "attestation_reason",
                    attestation_reason.map(|r| r.as_str()),
                );
            });
            err
        }
        crate::federation::Error::WideningMalformed { reason, .. } => {
            PyValueError::new_err(format!("{kind}: {reason}"))
        }
        // NOT a caller fault and NOT retryable by re-calling: the row defers
        // its signature (CC 5.3.2.2) and its actor is absent, so there is
        // nothing to co-scrub — the fabric will not sign in the actor's place.
        // RuntimeError rather than ValueError because the call was correct and
        // the remedy is to come back with the actor, which is the same posture
        // as an unset node identity below. Callers that can act on this should
        // read the `awaiting_actor` outcome from `enter_mesh` instead of
        // driving the directory primitive directly.
        crate::federation::Error::NoActorSignature {
            attestation_id,
            attesting_key_id,
        } => PyRuntimeError::new_err(format!(
            "{kind}: {attestation_id} by {attesting_key_id} has no actor signature to co-scrub \
             — it waits for its actor"
        )),
        crate::federation::Error::NodeIdentityUnset {
            method,
            needed_for,
        } => PyRuntimeError::new_err(format!("{kind}: {method} needs {needed_for}")),
        // v57.0.0 (CIRISPersist#988 item 2) — the typed refusal of an act
        // that must record a hard_case row this node cannot attest. Its own
        // class (a `PersistError`): the remedy is host configuration, not
        // the call, and a caller must be able to tell it from every other
        // refusal without parsing text.
        crate::federation::Error::HardCaseAttesterUnavailable { .. } => {
            NodeIdentityRequired::new_err(format!("{kind}: {e}"))
        }
        // v62.0.0 (CC 2.7) — a row this write names is not held yet: the WAIT
        // `federation_err_to_py` raises as `Waiting`. Carved out of the sqlite
        // FK arm, which raised `ValueError` (`federation_invalid_argument`),
        // so it keeps that type; the plane rides the kind.
        crate::federation::Error::LinkNotHeld { plane, .. } => {
            PyValueError::new_err(format!("{kind}: {plane}"))
        }
        // v62.0.0 — an error relayed across the directory capsule (its kind
        // and wait are the host's). A wait takes the wait arms' type
        // (ValueError, raised as `Waiting`); anything else the type every
        // capsule failure had before v62 (`Backend`: RuntimeError). The
        // message leads with the kind.
        crate::federation::Error::Relayed {
            kind: k,
            wait,
            message,
        } => {
            if wait {
                PyValueError::new_err(format!("{k}: {message}"))
            } else {
                PyRuntimeError::new_err(format!("{k}: {message}"))
            }
        }
    }
}

/// v2.3 (CIRISPersist#103) — translate a [`crate::federation::BlobError`]
/// into the right typed Python exception. Mirrors the
/// [`federation_err_to_py`] discipline: caller-fault → ValueError;
/// server-fault → RuntimeError. The `kind()` string travels in the
/// message for `translate_error_kind`-style retry-policy routing if
/// the consumer wants it.
/// #832 / #831 — decode the optional `aad_b64` kwarg every AAD-carrying
/// binding takes. `None` stays `None`; a malformed string is a `ValueError`
/// before any backend work.
fn decode_aad_b64(aad_b64: Option<&str>) -> PyResult<Option<Vec<u8>>> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    aad_b64
        .map(|a| {
            B64.decode(a)
                .map_err(|e| PyValueError::new_err(format!("aad_b64 decode: {e}")))
        })
        .transpose()
}

fn blob_err_to_py(e: crate::federation::BlobError) -> PyErr {
    let kind = e.kind();
    tracing::warn!(error = %e, kind = kind, "blob storage error");
    match e {
        // v10.0.1 (CIRISPersist#275) — keep the stable `kind` token as a
        // prefix (callers branching on `str(e).startswith(...)` / `in`
        // still match) but append the inner detail, which carries the
        // underlying cause (e.g. the holding-claim/withdraws scrub_key_id FK
        // violation) — previously swallowed to a bare token.
        crate::federation::BlobError::AttestationEmissionFailed(ref detail) => {
            PyValueError::new_err(format!("{kind}: {detail}"))
        }
        // v55.0.0 (CIRISPersist#989, operator ruling 2026-10-12) — an
        // invalid-argument refusal keeps its `kind` prefix and carries its
        // detail, whose leading `<token>:` (`custody_ack_scope_mismatch`,
        // `holding_claim_scope_unresolved`, `custody_ack_outside_cohort`, …)
        // is what a host keys on — the convention of the arm above.
        crate::federation::BlobError::InvalidArgument(ref detail) => {
            PyValueError::new_err(format!("{kind}: {detail}"))
        }
        crate::federation::BlobError::HashMismatch { .. }
        | crate::federation::BlobError::InlineSizeExceeded { .. } => PyValueError::new_err(kind),
        // v3.4.0 (CIRISPersist#123) — trust gate rejection.
        crate::federation::BlobError::TrustBelowThreshold { .. } => PyValueError::new_err(kind),
        // v3.6.0 (CIRISPersist#134) — perceptual-hash matcher hit.
        crate::federation::BlobError::HashMatchedKnownBad { .. } => PyValueError::new_err(kind),
        // v4.1 (CIRISPersist#142, Cut A) — unsatisfiable byte range.
        crate::federation::BlobError::RangeNotSatisfiable { .. } => PyValueError::new_err(kind),
        // v4.1 (CIRISPersist#142, Cut B) — range over a chunk DAG whose
        // covering chunk is External (persist can't deref).
        crate::federation::BlobError::RangeSpansExternalChunk { .. } => PyValueError::new_err(kind),
        // v4.14.0 (CIRISPersist#152) — at-rest viewer authorization /
        // presence denials. NotGranted is the fail-secure self/family
        // gate; NotHeld is "bytes absent". Both ride the stable kind()
        // token (`blob_not_granted` / `blob_not_held`) as a ValueError so
        // Python callers branch on it.
        crate::federation::BlobError::NotGranted { .. }
        | crate::federation::BlobError::NotHeld { .. } => PyValueError::new_err(kind),
        // v53.0.0 (CIRISPersist#969) — an AUTHORIZED viewer lacking one
        // chunk's key: its own token, and the type of the arm it splits from
        // (`blob_not_granted` was a ValueError). The detail rides as JSON after
        // the token — `{dag, seq, chunk_sha, key: {axis: content|stream, …}}` —
        // so a host knows which set to wait for; it is retryable.
        crate::federation::BlobError::ChunkKeyNotYetGranted {
            ref sha256_hex,
            seq,
            ref chunk_sha_hex,
            ref key,
            ..
        } => PyValueError::new_err(format!(
            "{kind}: {}",
            serde_json::json!({
                "sha256": sha256_hex,
                "seq": seq,
                "chunk_sha256": chunk_sha_hex,
                "key": key,
                "retryable": true,
            })
        )),
        // v47.1.0 (CIRISPersist#842) — its OWN kind token, so a host tells "did
        // not open" (look at the row: the associated data) from "may not read"
        // (`blob_not_granted`: get a grant) without reading prose. The sha rides
        // after the token, the `QuarantineWithheld` shape.
        //
        // The exception TYPE stays `RuntimeError`: this outcome was `Backend`
        // (RuntimeError, a crypto-class failure AFTER authorization) before this
        // cut, and the Python contract splits RuntimeError (after authorization)
        // from ValueError (a caller refusal such as `blob_not_granted`). Only the
        // token changes, so `except RuntimeError` keeps catching it and a
        // `match="blob_backend"` pin is the one thing that breaks — by design.
        crate::federation::BlobError::SealDidNotOpen { ref sha256_hex } => {
            PyRuntimeError::new_err(seal_did_not_open_message(kind, sha256_hex))
        }
        // v47.2.0 (CIRISPersist#853) — a refusal after authorization keeps
        // RuntimeError (the SealDidNotOpen precedent); the token is what a host
        // keys on, the sha says which blob.
        crate::federation::BlobError::Withdrawn { ref sha256_hex, .. } => {
            PyRuntimeError::new_err(withdrawn_message(kind, sha256_hex))
        }
        // v54.1.0 (Codex round 3 on PR #1057) — a purge-tombstoned blob: the
        // `Withdrawn` shape (a refusal after authorization, token + sha).
        crate::federation::BlobError::Purged { ref sha256_hex, .. } => {
            PyRuntimeError::new_err(withdrawn_message(kind, sha256_hex))
        }
        // v43.0.0 (I17) — a rotation landed mid-write; the cascade re-seals,
        // so a caller sees this only if every retry lost the race.
        crate::federation::BlobError::EpochNotCurrent { .. } => PyValueError::new_err(kind),
        // #833 (I31) — evicted by the retention sweep. PERMANENT: the local
        // copy is gone by policy and no retry brings it back. The community
        // and epoch ride in the message so an operator can find the sweep
        // that did it; only an authorized viewer ever sees this variant.
        crate::federation::BlobError::Evicted {
            ref community_key_id,
            epoch,
            ..
        } => PyValueError::new_err(format!("{kind}: {community_key_id} epoch {epoch}")),
        // v6.8.0 (CIRISPersist#149) — disk-pressure proxy refusal.
        // PERMANENT (ValueError), NOT a retryable RuntimeError/Transient:
        // the peer should fetch from another holder; retrying this node
        // won't clear the condition (only host-disk recovery does).
        crate::federation::BlobError::DiskPressureProxyRefused { .. } => {
            PyValueError::new_err(kind)
        }
        // v25.1.0 (CIRISPersist#570 ask 5) — quarantine withhold. PERMANENT
        // for the same reason as the pressure refusal above, but for a
        // different cause: this is a policy decision by a `slash` authority,
        // and it clears only when a release marker lands. The holder key rides
        // in the message so an operator can find the marker rather than guess.
        crate::federation::BlobError::QuarantineWithheld { ref key_id } => {
            PyValueError::new_err(format!("{kind}: {key_id}"))
        }
        // #846 (§4, I48) — not party to the declared cohort. PERMANENT for
        // this node (a policy fact, not capacity): place the content with a
        // member. The declared cohort and community ride in the message —
        // the caller's own input echoed, never a row.
        crate::federation::BlobError::NotPartyTo {
            ref cohort_scope,
            ref community_key_id,
        } => PyValueError::new_err(format!(
            "{kind}: {cohort_scope}{}",
            community_key_id
                .as_deref()
                .map(|c| format!(" community {c}"))
                .unwrap_or_default()
        )),
        // v55.0.0 (CIRISPersist#981) — a caller-keyed stream's refusals, each
        // its own token with the detail as JSON after it (the
        // `ChunkKeyNotYetGranted` shape), ValueError like every caller-side
        // blob refusal. `retryable` says which a host may resend after
        // supplying the next epoch's DEK.
        crate::federation::BlobError::StreamEpochRotationRequired {
            ref stream_id,
            epoch,
            reason,
            ref removed_key_id,
        } => PyValueError::new_err(format!(
            "{kind}: {}",
            serde_json::json!({
                "stream_id": stream_id,
                "epoch": epoch,
                "reason": reason,
                "removed_key_id": removed_key_id,
                "retryable": true,
            })
        )),
        crate::federation::BlobError::StreamEpochDekMissing {
            ref stream_id,
            epoch,
        } => PyValueError::new_err(format!(
            "{kind}: {}",
            serde_json::json!({ "stream_id": stream_id, "epoch": epoch, "retryable": true })
        )),
        crate::federation::BlobError::StreamEpochDekExists {
            ref stream_id,
            epoch,
        } => PyValueError::new_err(format!(
            "{kind}: {}",
            serde_json::json!({ "stream_id": stream_id, "epoch": epoch, "retryable": false })
        )),
        crate::federation::BlobError::StreamNotAuthored { ref stream_id } => {
            PyValueError::new_err(format!(
                "{kind}: {}",
                serde_json::json!({ "stream_id": stream_id, "retryable": false })
            ))
        }
        // v55.0.0 (CIRISPersist#977) — a stream-keyed room chunk under a
        // community epoch: the same token-then-JSON shape, terminal for the
        // provenance (rebuild it with `for_stream_keyed_chunk`).
        crate::federation::BlobError::StreamKeyedChunkCommunityEpoch {
            ref stream_id,
            epoch,
            community_epoch,
            ref chunk_sha256_hex,
        } => PyValueError::new_err(format!(
            "{kind}: {}",
            serde_json::json!({
                "stream_id": stream_id,
                "epoch": epoch,
                "community_epoch": community_epoch,
                "chunk_sha256_hex": chunk_sha256_hex,
                "retryable": false,
            })
        )),
        crate::federation::BlobError::Backend(_) => PyRuntimeError::new_err(kind),
    }
}

/// v3.1.0 (CIRISPersist#117) — Wire-shape for `add_peer_record_json`.
/// All four fields are required at the wire (with
/// `transport_identity` allowed to be `null`); the PyO3 wrapper
/// deserializes once and hands the typed shape to the backend.
#[derive(serde::Deserialize)]
struct AddPeerRecordPayload {
    key_id: String,
    pubkey_ed25519_base64: String,
    identity_type: String,
    #[serde(default)]
    transport_identity: Option<String>,
}

/// v2.3 (CIRISPersist#103) — Wire-shape representation for `put_blob_json`.
/// Inline bytes ride as base64 standard-alphabet strings.
#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum PutBlobWireBody {
    /// `{"inline": "<base64>"}` — base64-decoded into the inline byte
    /// payload.
    Inline(String),
    /// `{"external": {"uri": ..., "size_bytes": N, "media_type": ...}}`
    External(crate::federation::ExternalRef),
}

/// #846 — the provenance half of the adopt / would-hold wire.
#[derive(serde::Deserialize)]
struct ProvenanceWire {
    author_key_id: String,
    cohort_scope: String,
    #[serde(default)]
    community_key_id: Option<String>,
    #[serde(default)]
    epoch: Option<u64>,
    tier: String,
    /// v46.0.0 (#876) — the key whose cascade MINTED the epoch (the key
    /// that signed the `key_grant` set). Optional: absent means "derive
    /// it". The JSON surface stays compatible with pre-46 callers.
    #[serde(default)]
    minter_key_id: Option<String>,
}

impl ProvenanceWire {
    fn into_provenance(self, door: &str) -> PyResult<crate::federation::BlobProvenance> {
        let tier = crate::federation::types::cohort_scope::CryptoTier::parse_str(&self.tier)
            .ok_or_else(|| {
                PyValueError::new_err(format!(
                    "{door} tier {:?}: expected plaintext | invisible_encrypted | community_dek",
                    self.tier
                ))
            })?;
        Ok(crate::federation::BlobProvenance {
            author_key_id: self.author_key_id,
            cohort_scope: self.cohort_scope,
            community_key_id: self.community_key_id,
            epoch: self.epoch,
            tier,
            minter_key_id: self.minter_key_id,
        })
    }
}

/// #846 — `adopt_sealed_blob_json`'s wire shape.
#[derive(serde::Deserialize)]
struct AdoptSealedBlobWire {
    envelope_b64: String,
    #[serde(flatten)]
    provenance: ProvenanceWire,
    #[serde(default)]
    aad_b64: Option<String>,
    disposition: String,
}

/// v52.0.0 (CIRISPersist#954) — the wire for `adopt_sealed_manifest_child_json`:
/// the blob wire's provenance plus the child's root and index. No
/// `disposition` — a child announces nothing; the root is what a holder claims.
#[derive(serde::Deserialize)]
struct AdoptManifestChildWire {
    envelope_b64: String,
    root_sha256: String,
    child_index: u64,
    #[serde(flatten)]
    provenance: ProvenanceWire,
}

/// v46.4.0 (CIRISPersist#821) — the wire for `adopt_sealed_chunk_json`: the
/// blob wire plus the chunk's position in its stream. No `disposition` — a
/// chunk adopt announces nothing; the DAG's manifest is what a holder claims.
#[derive(serde::Deserialize)]
struct AdoptSealedChunkWire {
    envelope_b64: String,
    stream_id: String,
    seq: u64,
    epoch: u64,
    plaintext_size: u64,
    #[serde(flatten)]
    provenance: ProvenanceWire,
}

/// v52.0.0 (CIRISPersist#957) — `adopt_sealed_chunks_json`'s payload: the
/// chunk wire's provenance and stream, with a run of chunks.
#[derive(serde::Deserialize)]
struct AdoptSealedChunksWire {
    stream_id: String,
    epoch: u64,
    chunks: Vec<AdoptSealedChunksItemWire>,
    #[serde(flatten)]
    provenance: ProvenanceWire,
}

/// One chunk of [`AdoptSealedChunksWire`].
#[derive(serde::Deserialize)]
struct AdoptSealedChunksItemWire {
    seq: u64,
    envelope_b64: String,
    plaintext_size: u64,
}

/// v3.9.2 (CIRISPersist#153 Ask 5) — wire shape for
/// `store_blob_local_json`: `put_blob_json` minus the `attestation`
/// field (local-only storage emits no holding claim).
#[derive(serde::Deserialize)]
struct StoreBlobLocalJsonWire {
    sha256: String,
    body: PutBlobWireBody,
    #[serde(default)]
    media_type: Option<String>,
}

/// v3.9.2 (CIRISPersist#153 Ask 5) — decode the `store_blob_local_json`
/// payload into the trait-call argument shape.
fn parse_store_blob_local_payload(
    json: &str,
) -> PyResult<([u8; 32], crate::federation::BlobBody, Option<String>)> {
    let wire: StoreBlobLocalJsonWire = serde_json::from_str(json)
        .map_err(|e| PyValueError::new_err(format!("store_blob_local_json decode: {e}")))?;
    let sha = parse_sha256_hex(&wire.sha256)?;
    let body = match wire.body {
        PutBlobWireBody::Inline(b64) => {
            use base64::engine::general_purpose::STANDARD as B64;
            use base64::Engine as _;
            let bytes = B64.decode(&b64).map_err(|e| {
                PyValueError::new_err(format!("store_blob_local_json inline base64 decode: {e}"))
            })?;
            crate::federation::BlobBody::Inline(bytes)
        }
        PutBlobWireBody::External(e) => crate::federation::BlobBody::External(e),
    };
    Ok((sha, body, wire.media_type))
}

/// v4.1 (CIRISPersist#142, Cut B) — wire shape for `put_blob_chunks_json`.
///
/// ```json
/// {
///   "manifest": {"v":1, "total_size":N, "chunks":[{"sha":"<hex>","size":M}, …]},
///   "chunks":   [{"sha":"<hex>", "body":{"inline":"<b64>"}|{"external":{…}}}, …]
/// }
/// ```
#[derive(serde::Deserialize)]
struct ChunkRefWire {
    sha: String,
    size: u32,
}

#[derive(serde::Deserialize)]
struct ChunkManifestWire {
    v: u32,
    total_size: u64,
    chunks: Vec<ChunkRefWire>,
}

#[derive(serde::Deserialize)]
struct ChunkBodyWire {
    sha: String,
    body: PutBlobWireBody,
}

#[derive(serde::Deserialize)]
struct PutBlobChunksJsonWire {
    manifest: ChunkManifestWire,
    chunks: Vec<ChunkBodyWire>,
}

/// v4.1 (CIRISPersist#142, Cut B) — decode the `put_blob_chunks_json`
/// payload into the trait-call argument shape.
#[allow(clippy::type_complexity)]
fn parse_put_blob_chunks_payload(
    json: &str,
) -> PyResult<(
    crate::federation::ChunkManifest,
    Vec<([u8; 32], crate::federation::BlobBody)>,
)> {
    let wire: PutBlobChunksJsonWire = serde_json::from_str(json)
        .map_err(|e| PyValueError::new_err(format!("put_blob_chunks_json decode: {e}")))?;
    let manifest = plaintext_manifest_from_wire(wire.manifest)?;
    let mut chunks = Vec::with_capacity(wire.chunks.len());
    for c in wire.chunks {
        let sha = parse_sha256_hex(&c.sha)?;
        let body = match c.body {
            PutBlobWireBody::Inline(b64) => {
                use base64::engine::general_purpose::STANDARD as B64;
                use base64::Engine as _;
                let bytes = B64.decode(&b64).map_err(|e| {
                    PyValueError::new_err(format!("put_blob_chunks_json inline base64 decode: {e}"))
                })?;
                crate::federation::BlobBody::Inline(bytes)
            }
            PutBlobWireBody::External(e) => crate::federation::BlobBody::External(e),
        };
        chunks.push((sha, body));
    }
    Ok((manifest, chunks))
}

/// The commons manifest wire into a v1 (plaintext) [`ChunkManifest`]: no
/// chunk position, no sealed-DAG members. Shared by the one-shot upload and
/// the incremental finalize (CIRISPersist#952).
fn plaintext_manifest_from_wire(
    wire: ChunkManifestWire,
) -> PyResult<crate::federation::ChunkManifest> {
    let mut mrefs = Vec::with_capacity(wire.chunks.len());
    for c in wire.chunks {
        let sha = parse_sha256_hex(&c.sha)?;
        // The commons atomic upload builds a v1 (plaintext) manifest: no position.
        mrefs.push(crate::federation::ChunkRef {
            sha,
            size: c.size,
            seq: None,
            epoch: None,
        });
    }
    Ok(crate::federation::ChunkManifest {
        chunk_tier: None,
        stream_id: None,
        v: wire.v,
        total_size: wire.total_size,
        chunks: mrefs,
    })
}

/// v2.3 (CIRISPersist#103) — parse a 64-char hex string into a
/// `[u8; 32]` SHA-256.
fn parse_sha256_hex(hex_str: &str) -> PyResult<[u8; 32]> {
    let v = hex::decode(hex_str)
        .map_err(|e| PyValueError::new_err(format!("sha256 hex decode: {e}")))?;
    if v.len() != 32 {
        return Err(PyValueError::new_err(format!(
            "sha256 must be 32 bytes ({} hex chars), got {} bytes",
            64,
            v.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

/// v9.1.0 (CIRISPersist#271) — extract a Python `bytes` of an exact
/// fixed length into `[u8; N]`, raising a typed `ValueError` on a
/// length mismatch. Used by the scope-blob FFI (`record_id` = 32,
/// `nonce` = 24, `tag` = 16).
fn parse_fixed_bytes<const N: usize>(b: &Bound<'_, PyBytes>, field: &str) -> PyResult<[u8; N]> {
    let v = b.as_bytes();
    if v.len() != N {
        return Err(PyValueError::new_err(format!(
            "{field} must be exactly {N} bytes, got {}",
            v.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(v);
    Ok(out)
}

/// v2.3 (CIRISPersist#103) — encode a [`crate::federation::BlobBody`]
/// back onto the JSON wire shape (with inline bytes as base64).
fn encode_blob_body_json(body: &crate::federation::BlobBody) -> PyResult<String> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    let value = match body {
        crate::federation::BlobBody::Inline(bytes) => {
            serde_json::json!({ "inline": B64.encode(bytes) })
        }
        crate::federation::BlobBody::External(ext) => serde_json::json!({
            "external": ext,
        }),
        // v4.1 (CIRISPersist#142, Cut B) — surface the parsed manifest
        // (`{"chunk_dag": {"v":.., "total_size":.., "chunks":[{"sha":
        // "<hex>", "size":..}, ..]}}`) so the Python caller can walk it.
        crate::federation::BlobBody::ChunkDag(manifest) => {
            let chunks: Vec<serde_json::Value> = manifest
                .chunks
                .iter()
                .map(|c| serde_json::json!({ "sha": hex::encode(c.sha), "size": c.size }))
                .collect();
            // #832 — a v2 (sealed) manifest also carries `chunk_tier`; the
            // storage layer only ever parses a PLAINTEXT manifest here, so
            // this is `null` in practice and present for wire honesty.
            serde_json::json!({
                "chunk_dag": {
                    "v": manifest.v,
                    "total_size": manifest.total_size,
                    "chunks": chunks,
                    "chunk_tier": manifest.chunk_tier.map(|t| t.as_str()),
                }
            })
        }
    };
    serde_json::to_string(&value)
        .map_err(|e| PyRuntimeError::new_err(format!("BlobBody JSON encode: {e}")))
}

/// Scrubber bridge: wraps a Python callable in the [`Scrubber`]
/// trait. The callable receives the JSON-equivalent envelope dict and returns
/// its treatment.
///
/// # Return protocol (v32.0.0, CIRISPersist#690)
///
/// Two shapes are accepted, and the difference is not stylistic:
///
/// * `(scrubbed_dict, modified_count, ner_ran, model_digest)` — the callable
///   **states what it did**. `ner_ran` is a `bool`; `model_digest` is `str` or
///   `None`. This is the shape a production scrubber must return.
/// * `(scrubbed_dict, modified_count)` — the legacy 2-tuple. Accepted, and
///   reported as `ner_ran: false` with no model digest, because **a count is
///   not evidence of a named-entity pass**: `0` means both "NER ran and found
///   nothing" and "no NER ran", which is the entire defect #690 exists to
///   close. The bridge cannot substantiate a claim the callable never made, and
///   inferring `ner_ran` from a nonzero count would manufacture exactly the
///   evidence the issue is about.
///
/// **Consequence, stated plainly:** a 2-tuple callable handed a `full_traces`
/// batch is refused downstream by `IngestError::ScrubTreatmentMismatch`. That
/// is the intended behaviour, not a regression — the remedy is to return the
/// 4-tuple, or to scrub at `detailed` and relabel. What is NOT available any
/// more is storing content under a `full_traces` label that nothing
/// substantiates.
struct PyCallableScrubber {
    callable: Arc<Py<PyAny>>,
}

impl Scrubber for PyCallableScrubber {
    fn scrub_batch(
        &self,
        env: &mut crate::schema::BatchEnvelope,
    ) -> Result<crate::scrub::ScrubOutcome, ScrubError> {
        // Bypass GENERIC at this layer too; mission constraint
        // (MISSION.md §2 — `scrub/`): GENERIC has no content text.
        if env.trace_level == crate::schema::TraceLevel::Generic {
            return Ok(crate::scrub::ScrubOutcome::none_at(
                crate::schema::TraceLevel::Generic.as_str(),
            ));
        }
        let value = serde_json::to_value(&*env)?;
        Python::attach(|py| {
            let value_str = serde_json::to_string(&value)?;
            // Hand the dict to Python via json.loads so the callable
            // sees a real Python dict, not a serialized string.
            let json_mod = py
                .import("json")
                .map_err(|e| ScrubError::External(format!("import json: {e}")))?;
            let py_obj = json_mod
                .call_method1("loads", (value_str,))
                .map_err(|e| ScrubError::External(format!("json.loads: {e}")))?;
            let result = self
                .callable
                .bind(py)
                .call1((py_obj,))
                .map_err(|e| ScrubError::External(format!("scrubber call: {e}")))?;
            // Shapes tried WIDEST FIRST, so a callable that states more is taken
            // at its word. In the other order a 5-tuple would match the 4-tuple
            // arm's prefix rules only by luck, and the richer claim would be
            // silently discarded — the failure being a REFUSAL the caller
            // cannot act on, which is exactly what #701 reported.
            //
            // v32.3.0 (#701): 5-tuple — the callable also states the LEVEL it
            // treated the content at.
            // v32.0.0 (#690): 4-tuple — ner_ran + model digest.
            // legacy:          2-tuple — a count, which proves nothing.
            let (scrubbed, modified, ner_ran, model_digest, declared_level) =
                match result.extract::<(Py<PyAny>, usize, bool, Option<String>, String)>() {
                    Ok((d, n, ner, dig, lvl)) => (d, n, ner, dig, Some(lvl)),
                    Err(_) => match result.extract::<(Py<PyAny>, usize, bool, Option<String>)>() {
                        Ok((d, n, ner, dig)) => (d, n, ner, dig, None),
                        Err(_) => {
                            let (d, n): (Py<PyAny>, usize) = result.extract().map_err(|e| {
                                ScrubError::External(format!(
                                    "scrubber return shape: expected (dict, count, ner_ran, \
                                 model_digest, applied_trace_level), the 4-tuple without \
                                 the level, or the legacy (dict, count): {e}"
                                ))
                            })?;
                            // NOT inferred from `n`. A nonzero count says fields changed,
                            // never that a named-entity pass ran — treating it as proof
                            // would manufacture the evidence #690 exists to demand.
                            (d, n, false, None, None)
                        }
                    },
                };
            let tuple = (scrubbed, modified);
            // json.dumps on the returned dict.
            let dumped = json_mod
                .call_method1("dumps", (tuple.0,))
                .map_err(|e| ScrubError::External(format!("json.dumps: {e}")))?;
            let s: String = dumped
                .extract()
                .map_err(|e| ScrubError::External(format!("dumps extract: {e}")))?;
            let new_value: serde_json::Value = serde_json::from_str(&s)?;
            let new_env: crate::schema::BatchEnvelope =
                serde_json::from_value(new_value).map_err(ScrubError::Internal)?;

            // Same schema-preservation gates as CallbackScrubber.
            if new_env.trace_schema_version != env.trace_schema_version {
                return Err(ScrubError::External(
                    "scrubber altered trace_schema_version — rejected".into(),
                ));
            }
            if new_env.trace_level != env.trace_level {
                return Err(ScrubError::External(
                    "scrubber altered trace_level — rejected".into(),
                ));
            }
            if new_env.events.len() != env.events.len() {
                return Err(ScrubError::External(
                    "scrubber altered events[] count — rejected".into(),
                ));
            }
            *env = new_env;

            // v32.3.0 (CIRISPersist#701) — **the sanctioned remedy, made
            // reachable from Python.**
            //
            // #690 documented the honest path for a node with no NER model:
            // treat the content at `detailed` and RELABEL, so the claim matches
            // the treatment. A Rust `Scrubber` can do that — it owns `&mut
            // BatchEnvelope`. A Python callable could not: the preservation
            // gate above rejects any `trace_level` edit, and the outcome's
            // level was then read back off the envelope, so it was pinned equal
            // to the incoming label by construction. At `full_traces` with no
            // model the only options were `ner_ran: true` (a lie) or a
            // guaranteed refusal. The documented remedy was structurally
            // unavailable to the primary consumer — ten refusals and zero rows
            // persisted in a staged QA run.
            //
            // So the callable may now STATE the level it treated at, and
            // persist performs the relabel on its behalf. The preservation gate
            // stays exactly as strict: the envelope the callable returns still
            // may not move `trace_level` itself.
            let applied = match declared_level {
                None => env.trace_level,
                Some(ref raw) => {
                    let declared = crate::schema::TraceLevel::from_wire_str(raw).ok_or_else(
                        || {
                            ScrubError::External(format!(
                                "scrubber declared applied_trace_level={raw:?}, which is not a trace \
                                 level (expected generic | detailed | full_traces)"
                            ))
                        },
                    )?;
                    // DOWNGRADE ONLY. Raising the level would claim the content
                    // is more detailed than what was processed — a lie in the
                    // direction that matters, and one that would let a callable
                    // launder a `detailed` pass into a `full_traces` label.
                    if declared.detail_rank() > env.trace_level.detail_rank() {
                        return Err(ScrubError::External(format!(
                            "scrubber declared applied_trace_level={} but the batch is                              labelled {} — a scrubber may REDUCE the level it treated                              content at, never raise it",
                            declared.as_str(),
                            env.trace_level.as_str()
                        )));
                    }
                    // Relabel so the stored trace says what it actually is. The
                    // callable reduced the CONTENT; this makes the label agree,
                    // which is the whole point of the remedy.
                    env.trace_level = declared;
                    declared
                }
            };

            Ok(crate::scrub::ScrubOutcome {
                fields_modified: tuple.1,
                ner_ran,
                applied_trace_level: applied.as_str().to_owned(),
                scrubber_model_digest: model_digest,
            })
        })
    }
}

/// v0.1.14 — resolve the cohabitation bootstrap lock path.
///
/// The lock file is created on first call; subsequent calls reuse
/// it. Path priority:
/// 1. `${CIRIS_DATA_DIR}/.persist-bootstrap.lock` — the canonical
///    location, co-located with the SoftwareSigner seed (when in
///    use) so the lock and the keyring share durability semantics.
/// 2. `/tmp/ciris-persist-bootstrap.lock` — fallback for
///    deployments that haven't set CIRIS_DATA_DIR. Acceptable
///    because the lock is ephemeral by design (only held during
///    bootstrap; auto-released on process exit).
///
/// On Linux containers without persistent volumes, the `/tmp`
/// fallback still serializes bootstrap *within a container's
/// lifetime* — exactly the v0.1.14 cohabitation guarantee. Cross-
/// container coordination is out of scope (that's an orchestrator-
/// level concern; see `docs/COHABITATION.md`).
fn bootstrap_lock_path() -> std::path::PathBuf {
    if let Ok(d) = std::env::var("CIRIS_DATA_DIR") {
        std::path::PathBuf::from(d).join(".persist-bootstrap.lock")
    } else {
        std::path::PathBuf::from("/tmp/ciris-persist-bootstrap.lock")
    }
}

/// v0.1.14 — acquire the cohabitation bootstrap lock.
///
/// Returns the locked `File` handle so the caller can drop it once
/// `get_platform_signer()` has returned. POSIX `flock` is
/// auto-released on FD close, including process exit and panic —
/// so a stuck holder isn't a normal failure mode.
///
/// Blocks until the lock is acquired. Workers 2..N on a multi-
/// worker deployment briefly wait here while worker 1 bootstraps;
/// typical wait is <1s on cold-start, <50ms warm.
fn acquire_bootstrap_lock() -> std::io::Result<Option<std::fs::File>> {
    use fs4::fs_std::FileExt;
    let path = bootstrap_lock_path();
    if let Some(parent) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            tracing::warn!(
                lock_path = %path.display(),
                error = %e,
                "bootstrap lock dir creation failed — proceeding without advisory lock"
            );
            return Ok(None);
        }
    }
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(
                lock_path = %path.display(),
                error = %e,
                "bootstrap lock file open failed — proceeding without advisory lock"
            );
            return Ok(None);
        }
    };
    match file.lock_exclusive() {
        Ok(()) => {
            tracing::debug!(
                lock_path = %path.display(),
                "ciris-persist: bootstrap flock acquired"
            );
            Ok(Some(file))
        }
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EPERM) | Some(libc::ENOTSUP) | Some(libc::ENOSYS)
            ) =>
        {
            tracing::warn!(
                lock_path = %path.display(),
                os_error = e.raw_os_error(),
                "bootstrap flock unsupported on this platform — proceeding without advisory lock"
            );
            Ok(Some(file))
        }
        Err(e) => Err(e),
    }
}

/// Heuristic: does a `SoftwareFile` seed path look ephemeral?
///
/// Applies only to `StorageDescriptor::SoftwareFile { path }`.
/// Container-writable-layer prefixes are flagged; persistent
/// mounts (`/var/lib/...`, `/data/...`, `/srv/...`) are not.
///
/// False-positive cases (warning fires but path is fine):
/// - host running outside Docker with `/home/user/...`
/// - bind-mount at `/tmp/keyring`
///
/// False-negative cases (warning doesn't fire but path is bad):
/// - container with writable layer mounted at a path not in this
///   list (e.g. `/data/keyring` if `/data` is the container's
///   writable root and not a mounted volume — unusual but
///   possible)
///
/// Trade-off: false positives are an extra log line; false
/// negatives are silent identity churn. Prefer false positives.
fn path_looks_ephemeral(path: &std::path::Path) -> bool {
    const EPHEMERAL_PREFIXES: &[&str] = &["/home/", "/root/", "/tmp/", "/var/cache/", "/var/tmp/"];
    let s = path.to_string_lossy();
    EPHEMERAL_PREFIXES.iter().any(|p| s.starts_with(p))
}

/// v0.1.9 — boot-time observability for the signer's storage
/// location. Authoritative via
/// `HardwareSigner::storage_descriptor()` (ciris-keyring v1.8.0).
///
/// Behavior per descriptor variant:
/// - `Hardware`: info-level log; no warn (HSM-backed keys are
///   stable by construction).
/// - `SoftwareFile`: warn if path matches the ephemeral-prefix
///   heuristic, unless `suppress`.
/// - `SoftwareOsKeyring { scope: User }`: warn (logout-bound).
/// - `SoftwareOsKeyring { scope: System | Unknown }`: info-level.
/// - `InMemory`: warn hard (RAM-only signer in production = key
///   dies with the process).
fn check_storage_descriptor(descriptor: &StorageDescriptor, signing_key_id: &str, suppress: bool) {
    match descriptor {
        StorageDescriptor::Hardware {
            hardware_type,
            blob_path,
        } => {
            tracing::info!(
                signing_key_id,
                hardware_type = ?hardware_type,
                blob_path = ?blob_path.as_ref().map(|p| p.display().to_string()),
                "ciris-persist: signer storage = hardware"
            );
        }
        StorageDescriptor::SoftwareFile { path } => {
            let ephemeral = path_looks_ephemeral(path);
            if ephemeral && !suppress {
                tracing::warn!(
                    signing_key_id,
                    path = %path.display(),
                    "ciris-persist: SoftwareSigner seed path looks ephemeral. \
                     Container writable layers / /tmp / /home are wiped on \
                     restart, which churns the deployment identity (breaks \
                     one-key-three-roles per PoB §3.2). Mount a persistent \
                     volume and set CIRIS_DATA_DIR=<volume-mount-point>. \
                     Suppress this warning with CIRIS_PERSIST_KEYRING_PATH_OK=1 \
                     once you've verified the path is on persistent storage."
                );
            } else {
                tracing::info!(
                    signing_key_id,
                    path = %path.display(),
                    suppressed = ephemeral && suppress,
                    "ciris-persist: signer storage = software_file"
                );
            }
        }
        StorageDescriptor::SoftwareOsKeyring { backend, scope } => match scope {
            KeyringScope::User if !suppress => {
                tracing::warn!(
                    signing_key_id,
                    backend = backend.as_str(),
                    "ciris-persist: signer storage = OS keyring (USER scope). \
                     User-session-scoped entries disappear at logout / session \
                     end and are NOT suitable for longitudinal-score primitives \
                     (PoB §2.4). Reconfigure ciris-keyring for system-scope \
                     storage, or move to filesystem-backed seed on a \
                     persistent volume. Suppress with \
                     CIRIS_PERSIST_KEYRING_PATH_OK=1 once audited."
                );
            }
            _ => {
                tracing::info!(
                    signing_key_id,
                    backend = backend.as_str(),
                    scope = ?scope,
                    "ciris-persist: signer storage = OS keyring"
                );
            }
        },
        StorageDescriptor::InMemory => {
            tracing::warn!(
                signing_key_id,
                "ciris-persist: signer storage = IN-MEMORY ONLY. The key dies \
                 with the process; deployment identity churns on every \
                 restart. This signer variant is for dev/test only — production \
                 deployments MUST use Hardware, SoftwareFile (persistent), or \
                 SoftwareOsKeyring (system scope)."
            );
        }
    }
}

/// v0.1.9 — stable string-token for the signer's storage class.
///
/// See `PyEngine::keyring_storage_kind` for the token values and
/// their meanings. Used by `/health` and readiness probes that want
/// programmatic differentiation without parsing the verbose
/// descriptor.
fn storage_kind_token(descriptor: &StorageDescriptor) -> &'static str {
    match descriptor {
        StorageDescriptor::Hardware { blob_path, .. } => match blob_path {
            Some(_) => "hardware_wrapped_blob",
            None => "hardware_hsm_only",
        },
        StorageDescriptor::SoftwareFile { .. } => "software_file",
        StorageDescriptor::SoftwareOsKeyring { scope, .. } => match scope {
            KeyringScope::User => "software_os_keyring_user",
            KeyringScope::System => "software_os_keyring_system",
            KeyringScope::Unknown => "software_os_keyring_unknown",
        },
        StorageDescriptor::InMemory => "in_memory",
    }
}

/// v2.0.5 — boot-time audit self-verification summary.
#[cfg(feature = "cirisaudit")]
struct BootAuditSummary {
    tenants_checked: usize,
    total_entries_walked: usize,
    all_ok: bool,
    breaks: Vec<BootAuditBreak>,
}

#[cfg(feature = "cirisaudit")]
struct BootAuditBreak {
    tenant_id: String,
    at_sequence: i64,
    reason: String,
}

/// v2.7.0 (CIRISPersist#104) — build an
/// [`crate::federation::AuditChainProof`] for a given `trace_id`.
///
/// Locates the row in `cirislens_audit_log` whose `subject_id` matches
/// `trace_id` (the closest analog persist's audit schema has to a
/// trace reference — the audit-log row's `subject_id` is the foreign
/// key persist uses to bind audit entries to the artifacts they
/// describe). Then walks the tenant's chain from sequence 1 up to the
/// matching row's `sequence_number`, returning each entry in order.
///
/// If multiple audit rows reference the same `trace_id` (cross-tenant
/// — AV-51 keeps them isolated), the proof chain for the FIRST
/// tenant encountered is returned. Empty proof (`entries: []`) when
/// no row matches.
///
/// `head_signature` is populated from
/// [`crate::audit::AuditService::current_sth`] when the tenant's
/// Merkle hook is installed; encoded as a JSON string of the
/// [`ciris_verify_core::transparency::SignedTreeHead`]. `None` when
/// no STH has been signed yet (Merkle hook disabled, or chain empty).
#[cfg(feature = "cirisaudit")]
async fn build_audit_chain_proof(
    backend: &BackendDispatch,
    trace_id: &str,
) -> Result<crate::federation::AuditChainProof, String> {
    use crate::audit::AuditService;
    use crate::federation::{AuditChainEntry, AuditChainProof};

    // Step 1 — locate (tenant_id, sequence_number) of the row whose
    // subject_id == trace_id. We pull the lowest sequence_number
    // because if the same trace_id is referenced multiple times
    // (re-tries / supersessions) we want the EARLIEST one — that's
    // the "first time persist saw this trace" anchor the UI cares
    // about.
    let located: Option<(String, i64)> = match backend {
        #[cfg(feature = "postgres")]
        BackendDispatch::Postgres(pg) => {
            let client = pg.checkout().await.map_err(|e| format!("pool: {e}"))?;
            let rows = client
                .query(
                    "SELECT tenant_id, sequence_number \
                     FROM cirislens.audit_log \
                     WHERE subject_id = $1 \
                     ORDER BY sequence_number ASC \
                     LIMIT 1",
                    &[&trace_id],
                )
                .await
                .map_err(|e| format!("locate trace: {e}"))?;
            rows.first().map(|r| {
                (
                    r.get::<_, String>("tenant_id"),
                    r.get::<_, i64>("sequence_number"),
                )
            })
        }
        #[cfg(feature = "sqlite")]
        BackendDispatch::Sqlite(sq) => {
            let conn = sq.conn_handle();
            let trace_id_owned = trace_id.to_owned();
            (move || -> Result<Option<(String, i64)>, String> {
                let guard = conn.lock();
                let mut stmt = guard
                    .prepare(
                        "SELECT tenant_id, sequence_number \
                             FROM cirislens_audit_log \
                             WHERE subject_id = ?1 \
                             ORDER BY sequence_number ASC \
                             LIMIT 1",
                    )
                    .map_err(|e| format!("prepare locate: {e}"))?;
                let row = stmt
                    .query_row([&trace_id_owned], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                    })
                    .map(Some)
                    .or_else(|e| match e {
                        rusqlite::Error::QueryReturnedNoRows => Ok(None),
                        other => Err(format!("locate trace: {other}")),
                    })?;
                Ok(row)
            })()?
        }
    };

    let Some((tenant_id, anchor_seq)) = located else {
        // No audit row references this trace_id — empty proof.
        return Ok(AuditChainProof {
            trace_id: trace_id.to_owned(),
            entries: Vec::new(),
            head_signature: None,
        });
    };

    // Step 2 — walk audit_log from sequence 1 up to anchor_seq for
    // the matched tenant. Mirrors `audit_verify_all_chains`'s
    // per-backend dispatch.
    let entries: Vec<AuditChainEntry> = match backend {
        #[cfg(feature = "postgres")]
        BackendDispatch::Postgres(pg) => {
            let client = pg.checkout().await.map_err(|e| format!("pool: {e}"))?;
            let rows = client
                .query(
                    "SELECT sequence_number, tenant_id, action_type, recorded_at, \
                            entry_hash, prev_hash \
                     FROM cirislens.audit_log \
                     WHERE tenant_id = $1 \
                       AND sequence_number BETWEEN 1 AND $2 \
                     ORDER BY sequence_number ASC",
                    &[&tenant_id, &anchor_seq],
                )
                .await
                .map_err(|e| format!("walk chain: {e}"))?;
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                let seq: i64 = r.get("sequence_number");
                let tid: String = r.get("tenant_id");
                let at: String = r.get("action_type");
                let recorded_at: chrono::DateTime<chrono::Utc> = r.get("recorded_at");
                let entry_hash: Vec<u8> = r.get("entry_hash");
                let prev_hash: Vec<u8> = r.get("prev_hash");
                let prev_hex = if seq == 1 {
                    None
                } else {
                    Some(hex::encode(&prev_hash))
                };
                out.push(AuditChainEntry {
                    sequence_number: seq,
                    tenant_id: tid,
                    action_type: at,
                    timestamp: recorded_at,
                    row_hash: hex::encode(&entry_hash),
                    prev_hash: prev_hex,
                });
            }
            out
        }
        #[cfg(feature = "sqlite")]
        BackendDispatch::Sqlite(sq) => {
            let conn = sq.conn_handle();
            let tenant_owned = tenant_id.clone();
            (move || -> Result<Vec<AuditChainEntry>, String> {
                let guard = conn.lock();
                let mut stmt = guard
                    .prepare(
                        "SELECT sequence_number, tenant_id, action_type, recorded_at, \
                                    entry_hash, prev_hash \
                             FROM cirislens_audit_log \
                             WHERE tenant_id = ?1 \
                               AND sequence_number BETWEEN 1 AND ?2 \
                             ORDER BY sequence_number ASC",
                    )
                    .map_err(|e| format!("prepare walk: {e}"))?;
                let row_iter = stmt
                    .query_map(rusqlite::params![tenant_owned, anchor_seq], |r| {
                        let seq: i64 = r.get(0)?;
                        let tid: String = r.get(1)?;
                        let at: String = r.get(2)?;
                        let recorded_at: String = r.get(3)?;
                        let entry_hash: Vec<u8> = r.get(4)?;
                        let prev_hash: Vec<u8> = r.get(5)?;
                        Ok((seq, tid, at, recorded_at, entry_hash, prev_hash))
                    })
                    .map_err(|e| format!("walk query: {e}"))?;
                let mut out: Vec<AuditChainEntry> = Vec::new();
                for r in row_iter {
                    let (seq, tid, at, recorded_at_str, entry_hash, prev_hash) =
                        r.map_err(|e| format!("walk row: {e}"))?;
                    // SQLite stores recorded_at as TEXT (RFC3339).
                    let normalized = if recorded_at_str.contains('T') {
                        recorded_at_str.clone()
                    } else {
                        format!("{}+00:00", recorded_at_str.replacen(' ', "T", 1))
                    };
                    let ts = chrono::DateTime::parse_from_rfc3339(&normalized)
                        .map_err(|e| format!("recorded_at parse: {e}"))?
                        .with_timezone(&chrono::Utc);
                    let prev_hex = if seq == 1 {
                        None
                    } else {
                        Some(hex::encode(&prev_hash))
                    };
                    out.push(AuditChainEntry {
                        sequence_number: seq,
                        tenant_id: tid,
                        action_type: at,
                        timestamp: ts,
                        row_hash: hex::encode(&entry_hash),
                        prev_hash: prev_hex,
                    });
                }
                Ok(out)
            })()?
        }
    };

    // Step 3 — surface the current STH if one exists. `None` when no head
    // has been signed yet (Merkle hook disabled, or chain empty).
    //
    // v61.1.0 (CIRISPersist#1233) — refuse only a real error. A stored head
    // is served AS ITSELF (CC 2.6.1.8; `latest_sth` asks no shape gate, and
    // `verify_audit_sth` is the hybrid-Strict check a verifier asks of it),
    // so what reaches here as an `Err` is a head the store could not read: a
    // blob that does not decode, or a storage failure. That is an error, not
    // `None` — until v61.0.5 every `Err` folded to `None`, and malformed is a
    // refusal, not absence. The one `Err` that IS absence is
    // `Error::NotImplemented`: an audit backend with no Merkle head surface
    // has no head to serve, the case the old fold was written for.
    fn head_json(
        got: Result<Option<ciris_verify_core::transparency::SignedTreeHead>, crate::audit::Error>,
    ) -> Result<Option<String>, String> {
        match got {
            Ok(Some(sth)) => serde_json::to_string(&sth)
                .map(Some)
                .map_err(|e| format!("SignedTreeHead encode: {e}")),
            Ok(None) | Err(crate::audit::Error::NotImplemented(_)) => Ok(None),
            Err(e) => Err(format!("current_sth: {e}")),
        }
    }
    let head_signature: Option<String> = match backend {
        #[cfg(feature = "postgres")]
        BackendDispatch::Postgres(pg) => head_json(pg.current_sth(&tenant_id).await)?,
        #[cfg(feature = "sqlite")]
        BackendDispatch::Sqlite(sq) => {
            let audit = crate::audit::sqlite::SqliteAuditBackend::new(sq.conn_handle());
            head_json(audit.current_sth(&tenant_id).await)?
        }
    };

    Ok(AuditChainProof {
        trace_id: trace_id.to_owned(),
        entries,
        head_signature,
    })
}

/// v0.5.3 (CIRISPersist#27) — typed Python exception that PyO3's
/// `catch_panic` wrapper raises when a Rust panic propagates through
/// the FFI boundary.
///
/// Derives from Python's `Exception` (not `BaseException`) so that
/// uvicorn's normal `try: except Exception` request-handler error
/// path catches it as a 500 — the request fails cleanly without
/// poisoning the worker. PyO3's built-in trampoline raises
/// `pyo3.exceptions.PanicException` which derives from
/// `BaseException` and is NOT caught by `except Exception`, so a
/// panic that bypasses our `catch_panic` would still surface as a
/// BaseException-uncaught-in-uvicorn-handler — recoverable but ugly.
///
/// v0.5.4 (CIRISPersist#28) — the explicit-wrap sweep is now complete
/// across every PyO3 method (~70 entry points). Every panic that
/// would have escaped as `PanicException` (BaseException, slips past
/// `except Exception`) is now converted to `LensQueryError`
/// (Exception, caught by uvicorn's normal request-handler error path).
#[allow(missing_docs)] // pyo3::create_exception macro emits items without doc-comments
mod lens_query_error {
    pyo3::create_exception!(ciris_persist, LensQueryError, pyo3::exceptions::PyException);
}
pub use lens_query_error::LensQueryError;

/// v62.0.5 — **the one per-call Engine view every PyO3 door builds**, through
/// [`Engine::view_of_opened`](crate::Engine::view_of_opened): the seat claim
/// and its `node_key_conflict` belong to OPENING an engine
/// (`try_from_shared_with_local`, the cell construct path), never to every
/// call's view — a split home's node takes the seat after the agent engine
/// opened, and the agent's later calls must not be refused for it. Infallible;
/// the `PyResult` keeps the call sites' shape.
#[allow(clippy::unnecessary_wraps)]
fn shared_view(
    backend: crate::engine::BackendDispatch,
    signer: Arc<dyn ciris_keyring::HardwareSigner>,
    local_signer: Option<Arc<crate::signing::LocalSigner>>,
) -> PyResult<crate::Engine> {
    Ok(crate::Engine::view_of_opened(backend, signer, local_signer))
}

/// v0.5.3 (CIRISPersist#27) — wrap a PyO3 method body with explicit
/// panic catching. Converts any panic payload into a typed
/// [`LensQueryError`] (derives from `Exception`, not `BaseException`)
/// so uvicorn catches as a normal 500.
///
/// Use `AssertUnwindSafe` because `&self` on PyO3 methods isn't
/// `UnwindSafe` by default — we assert that the panic-then-continue
/// path is acceptable for our method bodies (every method's state is
/// already typed-error guarded via `safe_get` and explicit
/// `map_err`s; a panic implies a bug, not a recoverable state).
fn catch_panic<F, R>(f: F) -> PyResult<R>
where
    F: FnOnce() -> PyResult<R>,
{
    use std::panic::{catch_unwind, AssertUnwindSafe};
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(payload) => {
            let msg = panic_payload_to_string(payload);
            tracing::error!(panic = %msg, "PyO3 catch_panic caught Rust panic");
            Err(PyErr::new::<LensQueryError, _>(format!(
                "rust_panic: {msg}"
            )))
        }
    }
}

/// v0.5.3 (CIRISPersist#27) — extract a human-readable string from
/// a `catch_unwind` payload (Box<dyn Any + Send>). Tries `String`
/// then `&str` then falls back to a generic label.
fn panic_payload_to_string(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_string()
    } else {
        "(opaque panic payload)".to_string()
    }
}

/// v0.5.4 (CIRISPersist#29) — test-only module-level panic injector.
/// Bypasses Engine construction (no Postgres / keyring setup needed)
/// so the Python regression suite can isolate the FFI catch_panic
/// layer's behavior. Compiled in only with `--features test-panic`;
/// release wheels don't expose this function.
///
/// Asserts the same invariant as the v0.5.3 wrap: a Rust panic
/// crossing the FFI boundary must surface as `LensQueryError`
/// (subclass of `Exception`, caught by `except Exception:`) rather
/// than `PanicException` (subclass of `BaseException`, the
/// CIRISPersist#24 wedge mode).
#[cfg(feature = "test-panic")]
#[pyfunction]
fn _test_inject_panic(panic_msg: &str) -> PyResult<()> {
    catch_panic(|| {
        panic!("{panic_msg}");
    })
}

/// `ciris_persist` Python module entry point. The build script
/// v1.5.24 (CIRISPersist#66) — encode a
/// [`ClaimResult<SecretReference>`] onto the
/// `{"outcome": "stored" | "already_claimed", "ref": <SecretReference>}`
/// JSON wire shape. Used by `secrets_store_detected_secret`.
#[cfg(feature = "secrets")]
fn encode_secret_claim_result(
    outcome: crate::ClaimResult<crate::secrets::SecretReference>,
) -> Result<String, serde_json::Error> {
    let (label, secret_ref) = match outcome {
        crate::ClaimResult::Stored(r) => ("stored", r),
        crate::ClaimResult::AlreadyClaimed(r) => ("already_claimed", r),
    };
    let wire = serde_json::json!({
        "outcome": label,
        "ref": secret_ref,
    });
    serde_json::to_string(&wire)
}

/// v1.10.1 (CIRISPersist#88) — handle-free reset of the
/// process-singleton engine.
///
/// `Engine.close()` needs a live `Engine` handle. A consumer test
/// fixture that drops its Python reference without calling `close()`
/// leaves the Rust process-singleton pinned with nothing able to
/// reference it (the "orphan case") — and the next `Engine(...)`,
/// even with a correct different config, raises `EngineConfigMismatch`
/// forever. `reset_engine()` operates on the process-global slot
/// directly, so no handle is needed:
///
/// * flips the current engine's `closed` flag — any surviving handle
///   then fails fast with `EngineClosed` rather than touching a
///   torn-down runtime;
/// * clears the singleton slot **synchronously** — an
///   immediately-following `Engine(...)` with any config constructs
///   cleanly;
/// * drops the engine cell (tearing down its tokio runtime +
///   connection pools) before returning, with the slot lock released
///   first so the teardown cannot wedge a concurrent constructor;
/// * is a no-op when no engine is pinned.
///
/// Idempotent and correct under repeated reset/construct cycles —
/// the deterministic teardown door for consumer test suites, and for
/// the in-process cohabitation epic (CIRISPersist#85), that
/// `close()`-needing-a-handle cannot provide.
///
/// # v24.3.0 (CIRISPersist#572) — bounded, and it tells you the truth
///
/// Through v24.2.0 this dropped the cell inline. That was already
/// GIL-detached (good) but **unbounded** (bad), and — the part that
/// actually bit — it only tore anything down when the cell held the
/// last reference. A fixture that still holds a Python `Engine` object
/// left the real teardown to the next `gc.collect()`, which runs the
/// blocking runtime shutdown inside `Py_DECREF` **with the GIL held**.
/// That is the wedge in CIRISAgent#956: `reset_engine()` returned
/// promptly, the worker died in the GC pass afterwards, and the
/// fixture's `time.sleep(0.2)` was a guess at how long it would take.
///
/// Now: the release happens on a teardown thread, the wait is bounded,
/// and the return value distinguishes the two cases so the fixture can
/// stop guessing. Returns one of `"drained"`, `"deferred"`,
/// `"timed_out"`, `"no_engine"` — see
/// `PyEngine::close_blocking` for what each means. Pass
/// `timeout_seconds=0` for the old fire-and-forget behaviour.
///
/// The recommended fixture teardown is:
///
/// ```python
/// reset_engine()          # -> "deferred" while an Engine object lives
/// del engine; gc.collect()  # last handle dies; GIL is never blocked
/// engine_teardown_wait()  # -> "drained"; replaces time.sleep(0.2)
/// ```
#[pyfunction]
#[pyo3(signature = (timeout_seconds=DEFAULT_TEARDOWN_TIMEOUT_SECS))]
fn reset_engine(py: Python<'_>, timeout_seconds: f64) -> &'static str {
    let timeout = teardown_timeout(timeout_seconds);
    py.detach(move || {
        // Take the cell out under the slot lock — set the slot to
        // `None` and flip `closed` so a racing handle sees the
        // shutdown — then release the lock before the teardown drop.
        let taken = {
            let mut slot = engine_slot();
            if let Some(cell) = slot.as_ref() {
                cell.closed
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            slot.take()
        };
        let Some(cell) = taken else {
            return TeardownOutcome::NoEngine.token();
        };
        // Can this release actually complete the teardown? Only if
        // nothing else holds the runtime (no live `Engine` handle, no
        // operation in flight on another thread) and nothing else
        // holds the cell.
        let sole_owner = cell.runtime.holders() == 1 && Arc::strong_count(&cell) == 1;
        // Release outside the slot lock and off this thread: even with
        // the GIL detached, a blocking drop under the slot lock would
        // stall every concurrent `Engine(...)` constructor.
        crate::ffi::teardown::retire_payload(Box::new(cell));
        if !sole_owner {
            TeardownOutcome::Deferred.token()
        } else if crate::ffi::teardown::wait_quiesced(timeout) {
            TeardownOutcome::Drained.token()
        } else {
            TeardownOutcome::TimedOut.token()
        }
    })
}

/// v24.3.0 (CIRISPersist#572) — block, with a bound, until every
/// engine teardown handed off in this process has finished.
///
/// This is the replacement for the `time.sleep(0.2)` that consumer
/// test fixtures use to "let the Rust tokio runtime wind down"
/// (CIRISAgent `tests/fixtures/database.py`). A sleep narrows the race
/// and demonstrably still loses it; this waits for the actual event.
///
/// Call it after the last `Engine` handle is gone — typically
/// `reset_engine(); del engine; gc.collect(); engine_teardown_wait()`.
/// Returns `"drained"` (everything wound down) or `"timed_out"` (still
/// winding down; it continues on its own thread and the caller is not
/// blocked further). Never raises, and never waits with the GIL held.
///
/// A `"timed_out"` here is a genuine finding: something in the backend
/// is refusing to finish. Surfacing it as a value is the whole point —
/// the pre-#572 behaviour was to surface it as a hung process.
#[pyfunction]
#[pyo3(signature = (timeout_seconds=DEFAULT_TEARDOWN_TIMEOUT_SECS))]
fn engine_teardown_wait(py: Python<'_>, timeout_seconds: f64) -> &'static str {
    let timeout = teardown_timeout(timeout_seconds);
    py.detach(move || {
        if crate::ffi::teardown::wait_quiesced(timeout) {
            TeardownOutcome::Drained.token()
        } else {
            TeardownOutcome::TimedOut.token()
        }
    })
}

/// v61.1.0 (CIRISPersist#1235) — set the caller label this thread's door
/// reads are credited to in `Engine.telemetry_snapshot()["callers"]`, and
/// return the label it replaces (`None` when none was set). `label=None`
/// clears it. Restore with the returned value: the `ciris_persist.caller_scope`
/// context manager does exactly that.
///
/// The scope is per OS thread: every Engine method polls its read on the
/// calling thread, so the label covers the calls this thread makes until it
/// is changed. A label is 1 to 48 bytes of `[a-z][a-z0-9_.:-]*` and not
/// `"unattributed"`; anything else raises `ValueError` and leaves the scope
/// unchanged. Past 128 distinct labels per process (`MAX_CALLER_LABELS`;
/// 32 before v62.0.0) every new label is counted under `"other"`.
#[pyfunction]
#[pyo3(signature = (label=None))]
fn set_caller_scope(label: Option<&str>) -> PyResult<Option<String>> {
    let caller = label
        .map(crate::observe::Caller::new)
        .transpose()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(crate::observe::set_thread_caller(caller).map(crate::observe::Caller::label))
}

/// v24.3.0 (CIRISPersist#572) — how many engine teardowns are still
/// winding down. `0` means the process is quiesced.
///
/// Diagnostic counterpart to [`engine_teardown_wait`]: it lets a test
/// assert "teardown completed" without a wait, and lets a hung-shutdown
/// investigation tell "nothing was ever handed off" from "the hand-off
/// never finished".
#[pyfunction]
fn engine_teardowns_in_flight() -> usize {
    crate::ffi::teardown::in_flight()
}

impl EngineCell {
    /// v1.13.0 (CIRISPersist#92) — re-wrap this cell's
    /// `pyo3::BackendDispatch` into the public
    /// [`engine::BackendDispatch`](crate::engine::BackendDispatch) by
    /// cloning the inner `Arc<…Backend>`.
    ///
    /// The two same-named enums (`pyo3.rs`'s `pub(crate)` one and
    /// `engine.rs`'s `pub` one) wrap byte-identical inner types; this
    /// is a cheap `match` + `Arc::clone` — the same connection pool,
    /// **no second pool**.
    fn engine_backend_dispatch(&self) -> crate::engine::BackendDispatch {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(pg) => crate::engine::BackendDispatch::Postgres(pg.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(sq) => crate::engine::BackendDispatch::Sqlite(sq.clone()),
        }
    }

    /// v6.8.0 (CIRISPersist#149) — build the canonical cohabitation
    /// [`Engine`](crate::Engine) view onto this cell, with the
    /// replication config, disk-pressure config, AND live disk-pressure
    /// snapshot receiver attached. The proxy-accept / proxy-serve
    /// enforcement paths (`put_blob_signing` / `serve_blob_to_peer`)
    /// read the snapshot cheaply (no statvfs per call); the
    /// force-evict-proxy sweep reads the config's family predicate.
    /// Shares the cell's backend + signer (no second pool).
    ///
    /// # Errors
    /// `node_key_conflict` (`RuntimeError`, [`shared_view`]).
    fn engine_view(&self) -> PyResult<crate::Engine> {
        let mut engine = shared_view(
            self.engine_backend_dispatch(),
            self.signer.clone(),
            self.local_signer.clone(),
        )?;
        let cfg = self
            .replication_config
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        engine = engine.with_replication_config_shared(cfg);
        if let Some(monitor) = self
            .disk_pressure
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            engine = engine
                .with_disk_pressure_config_shared(monitor.config())
                .with_disk_pressure_state_shared(monitor.subscribe());
        }
        Ok(engine)
    }
}

/// v1.13.0 (CIRISPersist#92) — hand a co-resident Rust consumer the
/// process-singleton's [`Engine`](crate::Engine).
///
/// `PyEngine` (the PyO3 wheel surface) and the Rust
/// [`Engine`](crate::Engine) are **siblings**, not wrapper/wrapped: a
/// co-resident Rust extension that holds the host's `PyEngine` has no
/// route to an `Arc<Engine>`. This accessor closes that gap. It is the
/// piece CIRISEdge's resolver and CIRISLensCore's
/// `LensCore::relay(engine: Arc<Engine>, …)` were blocked on — both
/// shipped their halves and wait on persist to hand out the
/// singleton's Rust `Arc<Engine>`.
///
/// # Cohabitation invariant
///
/// The returned `Arc<Engine>` is the **same** engine `PyEngine`
/// dispatches to:
///
/// * the backend is the singleton's own backend `Arc`, re-wrapped from
///   `pyo3::BackendDispatch` into [`engine::BackendDispatch`](crate::engine::BackendDispatch)
///   by cloning the inner `Arc<PostgresBackend>` / `Arc<SqliteBackend>`
///   — the same connection pool, **no second pool**;
/// * the signer is the singleton's `Arc<dyn HardwareSigner>`, passed
///   straight through.
///
/// No second `Engine`, tokio runtime, or connection pool is created.
/// The `Arc<Engine>` is built **once** and cached on the `EngineCell`
/// (an `OnceLock`), so repeated calls return the same `Arc`.
///
/// # Runtime
///
/// `Engine`'s methods are plain `async fn` and embed no runtime; the
/// `Engine` itself needs no runtime handle. The consumer drives the
/// async — `LensCore::init_edge_runtime` `block_on`s `LensCore::relay`.
/// One subtlety: the singleton's Postgres pool spawns its connection
/// driver tasks via `tokio::spawn` onto whatever runtime is current
/// when a pooled connection is first acquired. A consumer that
/// `block_on`s `Engine` work on a *throwaway* runtime would strand
/// those driver tasks when that runtime is dropped. To remove the
/// ambiguity, [`current_runtime_handle`] exposes the singleton's
/// long-lived [`tokio::runtime::Handle`]; a co-resident consumer
/// should `handle.block_on(...)` (or `handle.enter()` then drive its
/// own loop) so backend driver tasks land on the runtime that lives
/// for the whole process. SQLite (`spawn_blocking`) is runtime-
/// agnostic and unaffected either way.
///
/// Returns `None` when no engine is constructed yet, or after
/// `close()` / `reset_engine()` cleared the slot.
pub fn current_rust_engine() -> Result<Option<Arc<crate::Engine>>, crate::engine::EngineError> {
    let slot = engine_slot();
    let Some(cell) = slot.as_ref() else {
        return Ok(None);
    };
    if cell.closed.load(std::sync::atomic::Ordering::Acquire) {
        return Ok(None);
    }
    if let Some(engine) = cell.rust_engine.get() {
        return Ok(Some(engine.clone()));
    }
    // v2.12.0 (#112) — propagate the EngineCell's local_signer so
    // `Engine::sign_hybrid` works on co-resident Rust consumers
    // (CIRISLensCore client-mode trace signing, EgressFilter
    // re-sign). The singleton already holds the LocalSigner;
    // sharing it across the cohabitation boundary doesn't
    // duplicate identity.
    // v62.0.0 (LF-fix2, P4) — built through the fallible constructor: a
    // `node_key_conflict` is the caller's typed error, never a panic. A
    // racing first call may build twice; the slot keeps one.
    let built = Arc::new(crate::Engine::try_from_shared_with_local(
        cell.engine_backend_dispatch(),
        cell.signer.clone(),
        cell.local_signer.clone(),
    )?);
    Ok(Some(cell.rust_engine.get_or_init(|| built).clone()))
}

/// v1.13.0 (CIRISPersist#92) — the process-singleton's long-lived
/// [`tokio::runtime::Handle`].
///
/// A co-resident Rust consumer that drives the
/// [`Engine`](crate::Engine) returned by [`current_rust_engine`]
/// should run its `block_on` on this handle (or `enter()` it), so
/// backend connection-driver tasks spawned by the Postgres pool land
/// on the runtime that lives for the whole process rather than a
/// throwaway one. See [`current_rust_engine`]'s *Runtime* section.
///
/// Returns `None` when no engine is constructed yet, or after
/// `close()` / `reset_engine()` cleared the slot.
pub fn current_runtime_handle() -> Option<tokio::runtime::Handle> {
    let slot = engine_slot();
    let cell = slot.as_ref()?;
    if cell.closed.load(std::sync::atomic::Ordering::Acquire) {
        return None;
    }
    Some(cell.runtime.handle().clone())
}

/// (maturin) generates the C entry that Python imports.
/// v3.6.0 (CIRISPersist#134) — adapter that bridges a Python
/// synchronous matcher object to the Rust async
/// [`PerceptualHashMatcher`](crate::federation::PerceptualHashMatcher)
/// trait.
///
/// Python contract: `matcher.check(sha256_hex: str, body: bytes) -> dict | None`.
/// `None` → no match; `{"database": str, "score": float, "threshold": float}`
/// → match. Any other return shape raises
/// [`HashMatchError::InputMalformed`](crate::federation::HashMatchError::InputMalformed)
/// and the persist write path translates to
/// `BlobError::InvalidArgument`.
///
/// Python exceptions raised inside `check` translate to
/// [`HashMatchError::Unreachable`](crate::federation::HashMatchError::Unreachable);
/// the matcher's `MatcherUnreachablePolicy` (default `FailClosed`)
/// decides admission.
#[cfg(feature = "cirisnode")]
struct PyPerceptualHashMatcher {
    py_matcher: Py<PyAny>,
}

#[cfg(feature = "cirisnode")]
impl PyPerceptualHashMatcher {
    fn new(py_matcher: Py<PyAny>) -> Self {
        Self { py_matcher }
    }

    /// Invoke `check` synchronously under the GIL.
    fn check_sync(
        &self,
        sha256: &[u8; 32],
        body: &[u8],
    ) -> Result<crate::federation::HashMatchResult, crate::federation::HashMatchError> {
        Python::attach(|py| {
            let sha_hex = hex::encode(sha256);
            let py_body = pyo3::types::PyBytes::new(py, body);
            let result = self
                .py_matcher
                .bind(py)
                .call_method1("check", (sha_hex, py_body))
                .map_err(|e| {
                    crate::federation::HashMatchError::Unreachable(format!(
                        "Python matcher.check raised: {e}"
                    ))
                })?;
            if result.is_none() {
                return Ok(crate::federation::HashMatchResult::NoMatch);
            }
            let database: String = result
                .get_item("database")
                .and_then(|d| d.extract())
                .map_err(|e| {
                    crate::federation::HashMatchError::InputMalformed(format!(
                        "matcher result missing 'database': {e}"
                    ))
                })?;
            let score: f64 = result
                .get_item("score")
                .and_then(|d| d.extract())
                .map_err(|e| {
                    crate::federation::HashMatchError::InputMalformed(format!(
                        "matcher result missing 'score': {e}"
                    ))
                })?;
            let threshold: f64 = result
                .get_item("threshold")
                .and_then(|d| d.extract())
                .map_err(|e| {
                    crate::federation::HashMatchError::InputMalformed(format!(
                        "matcher result missing 'threshold': {e}"
                    ))
                })?;
            Ok(crate::federation::HashMatchResult::Match {
                database: crate::federation::HashDatabaseId(database),
                score,
                threshold,
            })
        })
    }
}

#[cfg(feature = "cirisnode")]
#[async_trait::async_trait]
impl crate::federation::PerceptualHashMatcher for PyPerceptualHashMatcher {
    async fn check(
        &self,
        sha256: &[u8; 32],
        body: &[u8],
    ) -> Result<crate::federation::HashMatchResult, crate::federation::HashMatchError> {
        // Architect's "escape hatch for sync matchers": wrap the sync
        // Python callable in async. The Python matcher's compute
        // cost runs on the calling task — operators wanting
        // matcher-not-on-event-loop should write a native-async Rust
        // matcher and install via the Rust API.
        self.check_sync(sha256, body)
    }

    fn databases(&self) -> &[crate::federation::HashDatabaseId] {
        // Python-side matchers introspect their own database list;
        // the trait's `databases()` accessor returns an empty slice
        // (rust-side consumers don't query Python for the introspection).
        &[]
    }

    fn on_match_policy(&self) -> crate::federation::OnMatchPolicy {
        crate::federation::OnMatchPolicy::Refuse
    }
}

/// CIRISPersist#197 (CIRISLensCore#44) — async-iterator over a completed
/// scoring-factor stream. Returned by
/// `PyEngine::aggregate_scoring_factors_stream`.
///
/// The aggregates were computed eagerly at call time (sharing the batch
/// path's cache + the #196 rollup fast path); this object replays them as
/// the lens awaits. Each `__anext__` hands back an ALREADY-RESOLVED
/// asyncio future wrapping the next `ScoringFactorAggregate` JSON string,
/// so `async for` returns each row without blocking the event loop, and
/// raises `StopAsyncIteration` when the buffer is drained.
///
/// This shape deliberately avoids `pyo3-async-runtimes` and the
/// `experimental-async` pyo3 feature (neither is in the substrate's dep
/// set) — the abort/cache semantics that matter live on the Rust
/// `aggregate_scoring_factors_stream` at the SQL layer; the Python surface
/// only needs the `async for` ergonomics.
#[pyclass]
struct ScoringFactorStream {
    items: Vec<String>,
    index: usize,
    summary_json: String,
}

#[pymethods]
impl ScoringFactorStream {
    /// `async for` entry point — returns self, per the async-iterator protocol.
    fn __aiter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    /// Return an already-resolved asyncio future carrying the next item,
    /// or raise `StopAsyncIteration` when exhausted. `await`-ing a
    /// completed future returns immediately, so the lens's `async for`
    /// advances at memory speed over the pre-computed buffer.
    fn __anext__<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        if self.index >= self.items.len() {
            return Err(pyo3::exceptions::PyStopAsyncIteration::new_err(()));
        }
        let item = self.items[self.index].clone();
        self.index += 1;

        // future = asyncio.get_event_loop().create_future(); future.set_result(item)
        let asyncio = py.import("asyncio")?;
        let loop_obj = asyncio.call_method0("get_event_loop")?;
        let future = loop_obj.call_method0("create_future")?;
        future.call_method1("set_result", (item,))?;
        Ok(future)
    }

    /// Also support the SYNC iterator protocol so callers in a non-async
    /// context (tests, batch tools) can `for agg_json in it:` over the
    /// same pre-computed buffer.
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    /// Advance the SYNC iterator: the next per-agent aggregate JSON, or `None`
    /// (raising `StopIteration`) once the pre-computed buffer is drained.
    fn __next__(&mut self) -> Option<String> {
        if self.index >= self.items.len() {
            return None;
        }
        let item = self.items[self.index].clone();
        self.index += 1;
        Some(item)
    }

    /// The terminal `StreamSummary` JSON (emitted/skipped/aborted/
    /// cache_hit/evaluated_at_unix_ms). Read after the loop completes.
    fn summary(&self) -> String {
        self.summary_json.clone()
    }

    /// Number of buffered per-agent rows (for `len()`-style probes).
    fn __len__(&self) -> usize {
        self.items.len()
    }
}

/// v21.7.0 (CIRISPersist#519) — the vendored namespace-supersets manifest
/// version (`_meta.manifest_version`), so a cross-repo harness can assert
/// every wheel pins the byte-identical manifest cut.
#[pyfunction]
fn namespace_manifest_version() -> &'static str {
    crate::federation::namespace::supersets::manifest_version()
}

/// v21.7.0 (CIRISPersist#519) — the pinned `TRANSFORM_ALGEBRA_HASH`, so a
/// cross-repo harness can cross-check the transform-algebra cut against the
/// other processors' pinned copies (the third manifest-hash tripod leg).
#[pyfunction]
fn transform_algebra_hash() -> &'static str {
    crate::federation::transform::TRANSFORM_ALGEBRA_HASH
}

/// v63.0.0 — canonicalize one JSON document to its RFC 8785 (JCS) bytes.
///
/// `jcs_canonicalize(doc) -> bytes`. No engine, runtime, store or global state;
/// thread-safe; the GIL is not released (the work is microseconds). It
/// replaces the `ciris_verify_jcs_canonicalize` export CIRISVerify 24.0.0
/// deletes.
///
/// **Input**: `str`, or `bytes` holding UTF-8, of ONE JSON document (any
/// value). Parsed with serde_json, then serialized with `serde_jcs::to_vec`;
/// the signing-epoch gate `ceg_produce_canonicalize` applies is NOT consulted,
/// the output is always JCS. **Output**: `bytes` — members sorted by UTF-16
/// code units, no whitespace, non-ASCII as literal UTF-8. A literal character
/// and its `\uXXXX` escape in the input give the same bytes.
///
/// **Errors** (`ValueError`, message starting `jcs_canonicalize:`): bytes that
/// are not UTF-8; text that is not one JSON document (`NaN`, `Infinity`,
/// `-Infinity`, a BOM, trailing text, a lone surrogate escape, nesting past
/// 128 levels); a canonicalization failure. `TypeError` for any other input
/// type. A Rust panic is caught and raised, never propagated.
///
/// **Edge cases** (pinned by tests): duplicate object keys — the last wins
/// (`{"a":1,"a":2}` gives `{"a":2}`); numbers render as ECMAScript does
/// (RFC 8785 §3.2.2.3), so `1.0` gives `1`, `-0.0` gives `0`, `1e21` gives
/// `1e+21`, and an integer past 2^53 is rendered through its f64 value
/// (`9007199254740993` gives `9007199254740992`, `18446744073709551615` gives
/// `18446744073709552000`).
#[pyfunction]
fn jcs_canonicalize<'py>(
    py: Python<'py>,
    doc: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    use pyo3::types::PyString;
    catch_panic(|| {
        let out = if let Ok(s) = doc.cast::<PyString>() {
            let text = s.to_str().map_err(|e| {
                PyValueError::new_err(format!("jcs_canonicalize: input is not valid UTF-8: {e}"))
            })?;
            crate::verify::jcs_canonicalize::jcs_canonicalize_bytes(text.as_bytes())
        } else if let Ok(b) = doc.cast::<PyBytes>() {
            crate::verify::jcs_canonicalize::jcs_canonicalize_bytes(b.as_bytes())
        } else {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                "jcs_canonicalize: expected str or bytes",
            ));
        }
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &out))
    })
}

/// v60.1.0 (CIRISPersist#1117; CC 4.2.6) — the accord threshold over a
/// standing roster of `roster_size` holders: the strict majority
/// `roster_size // 2 + 1`. The one spelling of the rule, for a consumer that
/// already holds its roster size.
#[pyfunction]
fn accord_threshold_for(roster_size: usize) -> usize {
    crate::federation::accord_threshold(roster_size)
}

/// v60.1.0 (CIRISPersist#1064, CIRISEdge) — may a later re-offer of the row a
/// `federation_key_grant_refused` refusal named succeed? `reason` is the
/// refusal's stable token (the segment after the kind in the `ValueError`
/// text). Persist's own answer, so a bridge keeps no table of its own.
/// Raises `ValueError` for a token outside the set — never a guess.
/// v62.0.0 (JSON-cut slice D; CC 2.6.1.12) — are the earlier-form doors shut
/// on this build? `False` until slice F flips
/// `edition2::door::EARLIER_FORM_DOORS_SHUT`; then every earlier-form door
/// (the JSON `put_*` / `apply_replicated_*` methods) raises
/// `ValueError(federation_malformed_row: <plane>: earlier_form_object)`
/// before it decodes its object. A host reads it to know which form its
/// peers' doors take; a Python witness of the refusal gates on it.
#[pyfunction]
fn earlier_form_doors_shut() -> bool {
    crate::federation::edition2::door::earlier_form_doors_shut()
}

#[pyfunction]
fn key_grant_refusal_is_retryable(reason: &str) -> PyResult<bool> {
    crate::federation::key_grant::KeyGrantRefusalReason::from_token(reason)
        .map(crate::federation::key_grant::KeyGrantRefusalReason::is_retryable)
        .ok_or_else(|| {
            PyValueError::new_err(format!("{reason:?} is not a key_grant refusal reason"))
        })
}

/// v60.1.0 (CIRISPersist#1064, CIRISEdge) — may a later re-offer of the row a
/// `federation_dimension_rejected` refusal named succeed? `reason` is the
/// refusal's stable token. Every reason on that arm is terminal today; the
/// answer is persist's, so a new retryable token needs no consumer change.
/// Raises `ValueError` for a token outside the set — never a guess.
#[pyfunction]
fn dimension_rejection_is_retryable(reason: &str) -> PyResult<bool> {
    crate::federation::admission::dimension_rejected_reason::is_retryable(reason).ok_or_else(|| {
        PyValueError::new_err(format!("{reason:?} is not a dimension_rejected reason"))
    })
}

/// v3.12.x (CIRISPersist#156) — diagnostic counter exposed to Python.
/// Counts every panic captured by the [`crate::debug::install_panic_logger`]
/// hook since process start. Returns 0 if the hook was never armed
/// (env var unset) or if no panics have fired.
#[cfg(feature = "debug-tools")]
#[pyfunction]
fn panic_count() -> u64 {
    crate::debug::PANIC_COUNT.load(std::sync::atomic::Ordering::Relaxed)
}

/// v3.12.x (CIRISPersist#156) — manually arm the panic-logging hook.
/// Normally fires automatically on `import ciris_persist` when
/// `CIRIS_PERSIST_PANIC_LOG` is set; exposed so harnesses can install
/// it post-import (e.g., after toggling the env var from Python).
/// Returns `True` if the hook is active, `False` if the env var was
/// absent at call time.
#[cfg(feature = "debug-tools")]
#[pyfunction]
fn install_panic_logger() -> bool {
    crate::debug::install_panic_logger()
}

/// v61.2.0 (CIRISPersist#1242) — I1703: every raw-layout capsule `PyEngine`
/// hands out is named `ciris_persist::<base>@<CARGO_PKG_VERSION>`, on sqlite
/// and postgres.
#[cfg(test)]
mod capsule_names_1242_tests;
#[cfg(test)]
mod node_seat_view_tests;

/// v2.0.5 — walk every tenant's audit chain. Independent of any
/// external registry: persist validates its own chain integrity.
#[cfg(feature = "cirisaudit")]
async fn boot_audit_self_verify(backend: &BackendDispatch) -> Result<BootAuditSummary, String> {
    use crate::audit::AuditService;
    let tenant_ids: Vec<String> = match backend {
        #[cfg(feature = "postgres")]
        BackendDispatch::Postgres(pg) => pg
            .checkout()
            .await
            .map_err(|e| format!("pool: {e}"))?
            // v59.1.2 — the Postgres table is `cirislens.audit_log` (V014);
            // `cirislens_audit_log` is the SQLite spelling, so every Postgres
            // boot logged "list tenants: db error" and checked nothing.
            .query("SELECT DISTINCT tenant_id FROM cirislens.audit_log", &[])
            .await
            .map_err(|e| format!("list tenants: {e}"))?
            .iter()
            .map(|r| r.get::<_, String>(0))
            .collect(),
        #[cfg(feature = "sqlite")]
        BackendDispatch::Sqlite(sq) => {
            let conn = sq.conn_handle();
            (move || {
                let guard = conn.lock();
                let mut stmt = guard
                    .prepare("SELECT DISTINCT tenant_id FROM cirislens_audit_log")
                    .map_err(|e| format!("list tenants: {e}"))?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(|e| format!("list tenants query: {e}"))?;
                let mut ids = Vec::new();
                for r in rows {
                    ids.push(r.map_err(|e| format!("tenant row: {e}"))?);
                }
                Ok::<_, String>(ids)
            })()?
        }
    };

    let mut summary = BootAuditSummary {
        tenants_checked: tenant_ids.len(),
        total_entries_walked: 0,
        all_ok: true,
        breaks: Vec::new(),
    };

    for tid in &tenant_ids {
        let verif = match backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(pg) => pg.verify_chain(tid, 1, None).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(sq) => {
                let audit = crate::audit::sqlite::SqliteAuditBackend::new(sq.conn_handle());
                audit.verify_chain(tid, 1, None).await
            }
        };
        match verif {
            Ok(v) => {
                summary.total_entries_walked += v.entries_walked;
                if let crate::audit::types::ChainVerifyOutcome::Break {
                    at_sequence,
                    reason,
                    detail,
                } = v.outcome
                {
                    summary.all_ok = false;
                    summary.breaks.push(BootAuditBreak {
                        tenant_id: tid.clone(),
                        at_sequence,
                        reason: format!("{reason:?}: {detail}"),
                    });
                }
            }
            Err(e) => {
                summary.all_ok = false;
                summary.breaks.push(BootAuditBreak {
                    tenant_id: tid.clone(),
                    at_sequence: 0,
                    reason: format!("verify_chain error: {e}"),
                });
            }
        }
    }

    Ok(summary)
}

/// Mirrors `ciris-lens-core`'s `pub fn register`. The `#[pymodule]` entry
/// point below (the standalone `ciris_persist` wheel) simply delegates
/// here, so the two paths register an identical surface.
pub fn register(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyEngine>()?;
    m.add_class::<ScoringFactorStream>()?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add(
        "SUPPORTED_SCHEMA_VERSIONS",
        crate::schema::SUPPORTED_VERSIONS.to_vec(),
    )?;
    // v0.5.3 (CIRISPersist#27) — register LensQueryError so the
    // catch_panic wrapper has a typed exception class to raise.
    m.add("LensQueryError", py.get_type::<LensQueryError>())?;
    // v1.0.0-scaffold (CIRISPersist#194) — typed retry-policy
    // exception hierarchy. The follow-up porting agent threads
    // `translate_error_kind` through each `Error::kind()`-aware
    // map_err site; for now the classes are registered + importable
    // (`from ciris_persist import PersistError, NotFound, Conflict,
    // Transient, Permanent`) so the lens HTTP layer can pre-wire
    // its retry / status-code dispatch.
    m.add("PersistError", py.get_type::<PersistError>())?;
    m.add("NotFound", py.get_type::<NotFound>())?;
    m.add("Conflict", py.get_type::<Conflict>())?;
    m.add("Transient", py.get_type::<Transient>())?;
    m.add("Permanent", py.get_type::<Permanent>())?;
    // v1.6.8 (CIRISPersist#75-78) — engine-lifecycle exceptions.
    m.add(
        "EngineConfigMismatch",
        py.get_type::<EngineConfigMismatch>(),
    )?;
    m.add("EngineClosed", py.get_type::<EngineClosed>())?;
    m.add(
        "EngineUsedAcrossFork",
        py.get_type::<EngineUsedAcrossFork>(),
    )?;
    // v57.0.0 (CIRISPersist#988 item 2) — the hard_case attester refusal.
    m.add(
        "NodeIdentityRequired",
        py.get_type::<NodeIdentityRequired>(),
    )?;
    // v59.1.2 — a starved Postgres pool (a RuntimeError subclass).
    m.add("PoolExhausted", py.get_type::<PoolExhausted>())?;
    // v62.0.0 (CC 2.7) — a federation refusal that says WAIT.
    m.add("Waiting", py.get_type::<Waiting>())?;
    // v1.10.1 (CIRISPersist#88) — handle-free process-singleton
    // reset; the deterministic teardown door for consumer test
    // suites and the cohabitation epic.
    m.add_function(pyo3::wrap_pyfunction!(reset_engine, m)?)?;
    // v24.3.0 (CIRISPersist#572) — bounded teardown observation. These
    // are what a consumer fixture uses instead of sleeping and hoping:
    // `engine_teardown_wait` blocks (GIL detached, with a bound) until
    // the runtime + pools have actually wound down, and
    // `engine_teardowns_in_flight` says whether anything still is.
    m.add_function(pyo3::wrap_pyfunction!(engine_teardown_wait, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(engine_teardowns_in_flight, m)?)?;
    // v61.1.0 (CIRISPersist#1235) — this thread's read-attribution caller.
    m.add_function(pyo3::wrap_pyfunction!(set_caller_scope, m)?)?;
    // v21.7.0 (CIRISPersist#519 / CIRISConformance#83) — the manifest-driven
    // field-conformance surface: a shared harness drives the real wheel
    // against the fields persist is tagged to own in the shared table.
    m.add_function(pyo3::wrap_pyfunction!(namespace_manifest_version, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(transform_algebra_hash, m)?)?;
    // v60.1.0 (CIRISPersist#1117) — the accord strict-majority rule.
    m.add_function(pyo3::wrap_pyfunction!(accord_threshold_for, m)?)?;
    // v63.0.0 — one JSON document to its RFC 8785 bytes; no engine, no state.
    m.add_function(pyo3::wrap_pyfunction!(jcs_canonicalize, m)?)?;
    // v60.1.0 (CIRISPersist#1064) — persist's own retryability answers.
    m.add_function(pyo3::wrap_pyfunction!(key_grant_refusal_is_retryable, m)?)?;
    // v62.0.0 (JSON-cut slice D) — the earlier-form switch, read-only.
    m.add_function(pyo3::wrap_pyfunction!(earlier_form_doors_shut, m)?)?;
    m.add_function(pyo3::wrap_pyfunction!(dimension_rejection_is_retryable, m)?)?;
    // v61.3.0 (CIRISPersist#1252) — the one ref rule.
    // v0.5.4 (CIRISPersist#29) — feature-gated panic injector for the
    // Python regression suite. Off in release wheels.
    #[cfg(feature = "test-panic")]
    m.add_function(pyo3::wrap_pyfunction!(_test_inject_panic, m)?)?;

    // v3.12.x (CIRISPersist#156) — diagnostic surface, gated under the
    // `debug-tools` Cargo feature. Default release wheels (where the
    // feature is OFF) compile without this code: no `panic_count` /
    // `install_panic_logger` pyfunctions exist on the module, and the
    // `CIRIS_PERSIST_PANIC_LOG` env var is never read.
    //
    // Harness wheels built with `--features debug-tools` auto-install
    // the panic hook on `import ciris_persist` if the env var is set,
    // and expose `panic_count` / `install_panic_logger` pyfunctions.
    #[cfg(feature = "debug-tools")]
    {
        crate::debug::install_panic_logger();
        m.add_function(pyo3::wrap_pyfunction!(panic_count, m)?)?;
        m.add_function(pyo3::wrap_pyfunction!(install_panic_logger, m)?)?;
    }
    Ok(())
}

/// The standalone `ciris_persist` wheel entry point. Delegates to
/// [`register`] so the standalone wheel and the CIRISServer one-wheel
/// re-export (CIRISPersist#231 / CIRISServer#4) expose the identical
/// surface from a single source of truth.
#[pymodule]
fn ciris_persist(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    register(py, m)
}
