//! v1.1.0 (CIRISPersist#43) — Rust-side substrate composition handle.
//!
//! Composes a storage backend (Postgres or SQLite, behind a public
//! [`BackendDispatch`] enum) with a pre-loaded
//! [`LocalSigner`](crate::signing::LocalSigner) `Arc`. Used by
//! sovereign-mode Reticulum agents (CIRISEdge) and in-process lens-core
//! consumers (CIRISLensCore) that want to construct substrate primitives
//! without dragging in the full PyO3 [`PyEngine`](crate::ffi::pyo3::PyEngine)
//! wheel surface.
//!
//! # Why this lives alongside (not inside) PyEngine
//!
//! PyEngine is purely additive's older sibling: it bundles ciris-keyring
//! bootstrap, scrub-signer init, scrubber pipeline wiring, cold-path PQC
//! sweep scheduler, ingest pipeline, and tokio runtime ownership behind
//! a Python-callable surface. Sovereign-mode and lens-core consumers
//! want *substrate handles only* — just the FederationDirectory +
//! OutboundQueue trait surfaces, plus a signer they can sign with.
//!
//! Keeping `Engine` and `PyEngine` separate keeps the wheel surface
//! frozen while landing the Rust-side composition primitive consumers
//! actually need.
//!
//! # Trait-object note
//!
//! v2.6.0 (CIRISPersist#106): [`FederationDirectory`](crate::federation::FederationDirectory)
//! is annotated with `#[async_trait]` and IS object-safe —
//! [`Engine::federation_directory`] returns `Arc<dyn FederationDirectory>`
//! directly, the symmetric read-side accessor for
//! [`Engine::node_core_service`] (#90).
//!
//! `OutboundQueue` still uses Rust 1.75+ `impl Future + Send`
//! return-position syntax and is NOT object-safe. Consumers either:
//!
//! 1. Match on [`Engine::backend()`] to dispatch per concrete backend
//!    (`Arc<PostgresBackend>` / `Arc<SqliteBackend>`), or
//! 2. Call the `*_sqlite` / `*_postgres` accessors directly when the
//!    deployment shape pins one backend.
//!
//! # Example
//!
//! ```ignore
//! use std::sync::Arc;
//! use ciris_persist::{Engine, signing::LocalSigner};
//!
//! let signer = Arc::new(LocalSigner::from_config(/* … */)?);
//! let engine = Engine::with_signer(signer.clone(), "sqlite:///agent.db").await?;
//!
//! // Sign a canonical envelope with the engine's composite signer (ML-DSA-65
//! // + Ed25519, one atomic signature; v62.0.5 — there is no classical-only
//! // signing door on the Engine):
//! let sig = engine.sign_composite(canonical_bytes).await?;
//!
//! // Dispatch on the backend to use the federation directory.
//! match engine.backend() {
//!     ciris_persist::BackendDispatch::Sqlite(sq) => {
//!         use ciris_persist::federation::FederationDirectory;
//!         sq.put_public_key(signed_record).await?;
//!     }
//!     #[cfg(feature = "postgres")]
//!     ciris_persist::BackendDispatch::Postgres(pg) => {
//!         use ciris_persist::federation::FederationDirectory;
//!         pg.put_public_key(signed_record).await?;
//!     }
//! }
//! ```
#![allow(clippy::redundant_closure_call)]
// v3.14.0 (CIRISPersist#158) — inline-sync rewrite of all
// tokio::task::spawn_blocking sites uses (closure)() to invoke
// the closure inline. Clippy's redundant_closure_call lint flags
// this; we allow it because the mechanical transformation kept
// each closure's typed return signature load-bearing for error
// propagation and any other refactor would be a much larger diff.
// each closure's typed return signature load-bearing for error

use std::sync::Arc;

use ciris_keyring::HardwareSigner;

use crate::signing::{LocalSigner, LocalSignerHardwareAdapter};
// Re-exported so `Engine::receive_and_persist`'s signature resolves
// for consumers that `use ciris_persist::Engine` without separately
// importing the scrub module.
pub use crate::scrub::Scrubber;
#[cfg(feature = "postgres")]
use crate::store::PostgresBackend;
#[cfg(feature = "sqlite")]
use crate::store::SqliteBackend;
// `Backend` is only reachable via the postgres / sqlite trait impls;
// gate the import so a no-backend build (e.g.
// `cargo test --test wire_format_fixtures`) doesn't see it as
// unused under the CI's `-D warnings`.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
use crate::store::Backend;
use crate::store::Error as StoreError;

// v62.0.3 (CIRISPersist#1283) — a large file's bytes: the chunked-file verbs.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod chunk_doors;

// v62.0.3 — the two reads about one person.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod claim_doors;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod person_doors;

// v62.0.3 — the MLS reads.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod mls_doors;

/// v1.1.0 (CIRISPersist#43) — public dispatch enum over the
/// substrate's storage backends.
///
/// Held internally by [`Engine`]; exposed publicly so consumers can
/// `match` on the variant and use the concrete backend's trait
/// implementations (`FederationDirectory`, `OutboundQueue`, `Backend`).
///
/// Variants are gated behind the corresponding cargo feature
/// (`postgres` / `sqlite`); a build with both features sees both arms.
#[derive(Clone)]
pub enum BackendDispatch {
    /// Postgres-backed substrate. Available when the `postgres`
    /// cargo feature is enabled.
    #[cfg(feature = "postgres")]
    Postgres(Arc<PostgresBackend>),
    /// SQLite-backed substrate. Available when the `sqlite` cargo
    /// feature is enabled.
    #[cfg(feature = "sqlite")]
    Sqlite(Arc<SqliteBackend>),
}

impl BackendDispatch {
    /// v53.1.8 (CIRISPersist#1014) — the backend's substrate-cache counters
    /// ([`Engine::cache_stats`]).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    #[must_use]
    pub fn cache_stats(&self) -> EngineCacheStats {
        match self {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => EngineCacheStats {
                repository_statistics: b.repo_stats_cache().stats(),
                scoring_factors: b.scoring_factors_cache().stats(),
            },
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => EngineCacheStats {
                repository_statistics: b.repo_stats_cache().stats(),
                scoring_factors: b.scoring_factors_cache().stats(),
            },
        }
    }
}

/// v53.1.8 (CIRISPersist#1014) — [`Engine::cache_stats`]: one
/// [`CacheStats`](crate::cache::CacheStats) per substrate cache the backend
/// holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EngineCacheStats {
    /// The repository-statistics aggregate cache.
    pub repository_statistics: crate::cache::CacheStats,
    /// The scoring-factors aggregate cache.
    pub scoring_factors: crate::cache::CacheStats,
}

/// v1.1.0 (CIRISPersist#43) — Rust-side substrate handle composing
/// a storage backend plus a federation signer.
///
/// v1.13.0 (CIRISPersist#92): the signer is held as
/// `Arc<dyn HardwareSigner>` — the federation signer abstraction —
/// rather than the concrete `Arc<LocalSigner>` it carried through
/// v1.12.x. This makes `Engine` and the PyO3 process-singleton's
/// `EngineCell` signer-compatible (the singleton already holds an
/// `Arc<dyn HardwareSigner>`), so the singleton can hand a co-resident
/// Rust consumer an `Arc<Engine>` view via
/// [`current_rust_engine`](crate::current_rust_engine), and makes
/// `Engine` correct on hardware-attested deployments — not just
/// software [`LocalSigner`](crate::signing::LocalSigner) ones.
///
/// The `with_signer*` constructors stay source-compatible: they still
/// accept an `Arc<LocalSigner>` and wrap it in
/// [`LocalSignerHardwareAdapter`](crate::signing::LocalSignerHardwareAdapter)
/// before storing.
///
/// See module-level documentation for usage.
#[derive(Clone)]
pub struct Engine {
    backend: BackendDispatch,
    signer: Arc<dyn HardwareSigner>,
    /// v2.12.0 (CIRISPersist#112) — preserved `LocalSigner`, when the
    /// Engine was constructed from one. The `signer` field above is
    /// the hybrid `HardwareSigner` trait object (post v1.13.0 / #92);
    /// for [`Engine::sign_composite`] we need the underlying
    /// [`LocalSigner`](crate::signing::LocalSigner) to reach
    /// `sign_hybrid` (which combines Ed25519 + ML-DSA-65 into a
    /// [`HybridSignature`](ciris_crypto::HybridSignature)). When the
    /// Engine was constructed via [`Engine::from_shared`] without a
    /// LocalSigner (the cohabitation accessor path), this is `None`
    /// and `sign_hybrid` returns [`SignError::LocalSignerUnavailable`].
    local_signer: Option<Arc<crate::signing::LocalSigner>>,
    /// v3.4.0 (CIRISPersist#123) — replication-layer config (trust
    /// threshold, recursion depth, storage budget, eviction cadence).
    /// `None` = defaults (bootstrap-permissive, sweeper inactive).
    /// Cheaply clonable into the spawned sweeper task.
    replication_config: Option<Arc<crate::federation::ReplicationConfig>>,
    /// v6.8.0 (CIRISPersist#149) — disk-pressure operator config. `None`
    /// = the disk-pressure response is not installed on this Engine view
    /// (the monitor + cached tier live on the PyO3 `EngineCell` /
    /// sovereign owner). Carried here so the eviction sweeper's
    /// force-evict-proxy-first classification can consult the
    /// local/family predicate. Cheaply clonable into spawned tasks.
    disk_pressure_config: Option<Arc<crate::federation::DiskPressureConfig>>,
    /// v6.8.0 (CIRISPersist#149) — live disk-pressure snapshot receiver,
    /// fed by the background monitor loop on the `EngineCell` /
    /// sovereign owner. The proxy-accept (`put_blob_signing`) and
    /// proxy-serve (`serve_blob_to_peer`) enforcement paths read
    /// `borrow()` from this — O(1), no statvfs per call. `None` ⇒ no
    /// monitor installed on this view (enforcement is a no-op: the
    /// substrate refuses nothing).
    disk_pressure_state:
        Option<tokio::sync::watch::Receiver<crate::federation::DiskPressureSnapshot>>,
    /// v62.0.0 (P7-fix6; CC 3.1.5, key_roles R4, CC 3.4.7.3 Clause A) —
    /// further composite keys this Engine may sign a TRACE with, beside its
    /// own ([`Self::local_signer`]). A trace row is signed by the AGENT's key
    /// and nothing else signs it; a host whose Engine key is its node
    /// identity carries the agent key here ([`Self::with_trace_signer`]).
    /// [`Self::seal_trace`] selects among all of them by REGISTERED kind.
    /// Empty by default (the Agent's Engine key IS its agent key).
    trace_signers: Arc<[Arc<crate::signing::LocalSigner>]>,
    /// v62.0.0 (WD-fix1) — the withdrawn-content sweep's IN-MEMORY cursor
    /// ([`Self::sweep_withdrawn_content_once`]), shared by every view of
    /// this Engine and fresh at each construction: a restart rescans (one
    /// paged pass over the held statements), deleting nothing twice.
    withdrawn_sweep: Arc<tokio::sync::Mutex<crate::federation::withdrawn_content::SweepCursor>>,
    /// v62.0.0 (WD-fix1; CC 2.4.1.1 "What the signer keeps" / "What a named
    /// party keeps") — this node's keep opt-in, node configuration fixed at
    /// open and read by every descent BEFORE it deletes. Default: descend
    /// (both `false`); WD-fix2 adds the host's setter and the kept copy.
    withdrawn_keep: crate::federation::withdrawn_content::KeepPolicy,
    /// v62.0.0 — file bytes offered before their file row is held
    /// ([`Self::park_file_bytes`]): in memory, bounded, expiring; handed to
    /// the blob plane when a file row naming their digest is admitted.
    file_park: Arc<std::sync::Mutex<crate::ask::blobs::FilePark>>,
    /// v62.8.0 — statements admitted before the row that proves their
    /// signer, kept in memory (bounded, shared by clones) so the
    /// after-admission steps run again when the proof lands
    /// ([`Self::after_admission`]).
    awaiting_proof: Arc<std::sync::Mutex<AwaitingProof>>,
}

/// v62.8.0 — the steps an admission runs once the statement is held (each
/// idempotent): cut a retracted file's bytes and adopt parked bytes
/// (`files`), keep the presented disclosures (`disclosures`), project a
/// content grant and re-grant a touched cohort (`grants`). Run in that order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Steps {
    files: bool,
    disclosures: bool,
    grants: bool,
}

impl Steps {
    /// The statement door: every step.
    const ALL: Steps = Steps {
        files: true,
        disclosures: true,
        grants: true,
    };
    /// The second-signer-voice put and the feed put: disclosures only.
    const DISCLOSURES: Steps = Steps {
        files: false,
        disclosures: true,
        grants: false,
    };
    /// The two replicated puts: files and disclosures.
    const FILES_AND_DISCLOSURES: Steps = Steps {
        files: true,
        disclosures: true,
        grants: false,
    };
}

/// [`crate::ask::disclosures::Presenter`], owned, to wait in a queue.
#[derive(Clone, Debug)]
enum OwnedPresenter {
    Local,
    Peer(crate::present::Key),
    Unknown,
}

impl OwnedPresenter {
    fn of(p: crate::ask::disclosures::Presenter<'_>) -> Self {
        match p {
            crate::ask::disclosures::Presenter::Local => OwnedPresenter::Local,
            crate::ask::disclosures::Presenter::Peer(k) => OwnedPresenter::Peer(k.clone()),
            crate::ask::disclosures::Presenter::Unknown => OwnedPresenter::Unknown,
        }
    }

    fn borrowed(&self) -> crate::ask::disclosures::Presenter<'_> {
        match self {
            OwnedPresenter::Local => crate::ask::disclosures::Presenter::Local,
            OwnedPresenter::Peer(k) => crate::ask::disclosures::Presenter::Peer(k),
            OwnedPresenter::Unknown => crate::ask::disclosures::Presenter::Unknown,
        }
    }
}

/// One statement waiting for the row that proves its signer.
struct Awaited {
    seq: u64,
    statement_id: [u8; 32],
    kid: Option<[u8; 32]>,
    /// As received, with its presented disclosures.
    statement: Vec<u8>,
    presenter: OwnedPresenter,
    steps: Steps,
}

/// v62.8.0 — at most this many statements wait per signing key.
const MAX_WAITING_PER_KEY: usize = 64;

/// v62.8.0 — the bounded queue of [`Awaited`] statements, oldest first.
struct AwaitingProof {
    queue: std::collections::VecDeque<Awaited>,
    bytes: usize,
    next_seq: u64,
    /// This engine's own counts (the process-wide counters are shared by
    /// every engine in the process): statements let go, and re-runs made.
    dropped: u64,
    reruns: u64,
    max_entries: usize,
    max_bytes: usize,
}

impl Default for AwaitingProof {
    fn default() -> Self {
        AwaitingProof {
            queue: std::collections::VecDeque::new(),
            bytes: 0,
            next_seq: 0,
            dropped: 0,
            reruns: 0,
            max_entries: 1024,
            max_bytes: 32 << 20,
        }
    }
}

impl AwaitingProof {
    /// Let the oldest go until both bounds hold; each one is counted.
    fn trim(&mut self) {
        while self.queue.len() > self.max_entries || self.bytes > self.max_bytes {
            let Some(old) = self.queue.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(old.statement.len());
            self.dropped += 1;
            crate::ask::counters::bump(&crate::ask::counters::AWAITING_PROOF_DROPPED);
        }
    }

    /// Hold `a` (at its age, when it has one), unless its statement waits
    /// already. At most [`MAX_WAITING_PER_KEY`] statements wait per signing
    /// key: the oldest of that key goes (counted) to make room, so one key
    /// cannot buy many re-proofs with one landing.
    fn hold(&mut self, mut a: Awaited, aged: bool) {
        if self.queue.iter().any(|x| x.statement_id == a.statement_id) {
            return;
        }
        if let Some(k) = a.kid {
            let same: Vec<usize> = self
                .queue
                .iter()
                .enumerate()
                .filter(|(_, x)| x.kid == Some(k))
                .map(|(i, _)| i)
                .collect();
            if same.len() >= MAX_WAITING_PER_KEY {
                if let Some(old) = self.queue.remove(same[0]) {
                    self.bytes = self.bytes.saturating_sub(old.statement.len());
                    self.dropped += 1;
                    crate::ask::counters::bump(&crate::ask::counters::AWAITING_PROOF_DROPPED);
                }
            }
        }
        if !aged {
            a.seq = self.next_seq;
            self.next_seq += 1;
        }
        self.bytes += a.statement.len();
        let at = self.queue.partition_point(|x| x.seq < a.seq);
        self.queue.insert(at, a);
        self.trim();
    }

    /// Take out every entry SIGNED BY a key in `keys`.
    fn take_matching(&mut self, keys: &std::collections::BTreeSet<[u8; 32]>) -> Vec<Awaited> {
        let mut out = Vec::new();
        let mut keep = std::collections::VecDeque::new();
        for a in self.queue.drain(..) {
            let hit = a.kid.is_some_and(|k| keys.contains(&k));
            if hit {
                self.bytes = self.bytes.saturating_sub(a.statement.len());
                out.push(a);
            } else {
                keep.push_back(a);
            }
        }
        self.queue = keep;
        out
    }
}

/// v2.12.0 (CIRISPersist#112) — error from [`Engine::sign_composite`].
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    /// The Engine has no `LocalSigner` to reach Ed25519 + ML-DSA-65
    /// signing through. This happens when the Engine was constructed
    /// via [`Engine::from_shared`] with only an
    /// `Arc<dyn HardwareSigner>` — the cohabitation accessor path
    /// hands the singleton's hybrid signer to a co-resident Rust
    /// consumer but does not carry the LocalSigner through. Construct
    /// the Engine via [`Engine::with_signer`] /
    /// [`Engine::with_signer_arcs`] (or rebuild a LocalSigner from
    /// a `LocalSigner`) for `sign_composite` to be available.
    #[error(
        "Engine has no LocalSigner — sign_composite requires construction via with_signer / \
         with_signer_arcs, not from_shared."
    )]
    LocalSignerUnavailable,

    /// The underlying [`LocalSigner::sign_composite`] call failed —
    /// typically [`LocalSignerError::PqcNotConfigured`](crate::signing::LocalSignerError::PqcNotConfigured)
    /// when the engine's local signer is Ed25519-only.
    #[error(transparent)]
    LocalSigner(#[from] crate::signing::LocalSignerError),
}

/// v6.5.0 (CIRISPersist#183, CEG §8.1.12.7) — one occurrence (app or
/// agent) being co-admitted at login. The `occurrence_key_id` must
/// already exist as a `federation_keys` row.
#[derive(Debug, Clone, Default)]
pub struct SelfAtLoginOccurrence {
    /// The occurrence's signing key — a `federation_keys.key_id`.
    pub occurrence_key_id: String,
    /// v62.0.0 (v62 P8) — the identity this occurrence binds under. The app:
    /// `None` is the login identity. The agent: `None` is the agent key
    /// itself (identity = occurrence, authored by its owner, the login
    /// identity); an agent key is never bound under a person.
    pub identity_key_id: Option<String>,
    /// v62.0.0 (v62 P8) — the occurrence key's own signer, when the caller
    /// holds it: its voice over the bind is the proof of possession (O1).
    /// Absent, that voice is returned in [`SelfAtLoginOutcome::bind_drafts`].
    /// Never serialized.
    pub occurrence_signer: Option<Arc<crate::signing::LocalSigner>>,
    /// v62.0.0 (v62 P8) — the bind's transport members and X-Wing keys
    /// (CC 3.3.6.2), carried in the signed bind.
    pub transport: Option<crate::federation::edition2::occurrence::BindTransport>,
    /// Closed-set per [`crate::federation::device_class`] —
    /// `phone`/`laptop` for the app, `agent` for the agent.
    pub device_class: String,
    /// Optional opaque hardware-attestation blob (TPM / Secure Enclave
    /// / StrongBox / …).
    pub hardware_attestation: Option<String>,
    /// The occurrence's content-encryption pubkeys (the §8.1.12.4 Self
    /// DEK wrap-target). `None` ⇒ fail-secure excluded from the DEK
    /// cascade (reported in
    /// [`SelfAtLoginOutcome::self_dek_excluded`]).
    pub encryption_pubkeys: Option<crate::federation::EncryptionPubkeys>,
    /// Reachability addresses to register for this occurrence
    /// (§5.6.8.8.1): `(transport_kind, destination)` pairs, e.g.
    /// `("reticulum", "<dest-hash>")`. May be empty.
    pub transport_destinations: Vec<(String, String)>,
}

/// v6.5.0 (CIRISPersist#183, CEG §8.1.12.7) — inputs to the
/// [`Engine::self_at_login`] flow.
#[derive(Debug, Clone)]
pub struct SelfAtLoginInput {
    /// The user's root identity key — a `federation_keys.key_id`. Both
    /// occurrences are bound under it.
    pub identity_key_id: String,
    /// v39.0.0 — the identity key's signer, when the caller holds it: the
    /// `delegates_to` FROM the identity TO the agent is the identity's claim,
    /// and the identity signs it (three-key model: FedID ≠ NodeID). Absent,
    /// the delegation is emitted only if the identity IS this node's composed
    /// signer; otherwise it is staged local and waits (`delegation_promoted =
    /// false`). Never serialized.
    pub identity_signer: Option<Arc<crate::signing::LocalSigner>>,
    /// The app occurrence (`device_class: phone | laptop`).
    pub app: SelfAtLoginOccurrence,
    /// The agent occurrence (`device_class: agent`).
    pub agent: SelfAtLoginOccurrence,
    /// The shared `bilateral_pair_id` linking the partnership
    /// grant/accept + delegation. Caller-minted (e.g.
    /// `Uuid::new_v4()`).
    pub bilateral_pair_id: String,
    /// Override the delegation scope set. `None` ⇒ the full §8.1.12.7
    /// set `[act_on_behalf, message_io, network_presence,
    /// sub_delegation]`.
    pub delegation_scope: Option<Vec<String>>,
}

/// v6.5.0 (CIRISPersist#183, CEG §8.1.12.7) — what
/// [`Engine::self_at_login`] landed.
#[derive(Debug, Clone)]
pub struct SelfAtLoginOutcome {
    /// `attestation_id` of the user-side `consent:partnership_grant`.
    pub partnership_grant_id: String,
    /// `attestation_id` of the agent-side `consent:partnership_accept`.
    pub partnership_accept_id: String,
    /// `attestation_id` of the `delegates_to` delegation.
    pub delegation_id: String,
    /// `true` if the delegation was promoted to the federation tier
    /// (`false` if it was already federation — idempotent).
    pub delegation_promoted: bool,
    /// Count of occurrences the Self DEK cascade granted to (newly).
    pub self_dek_granted: usize,
    /// Occurrence keys fail-secure **excluded** from the DEK cascade
    /// (registered no `encryption_pubkeys`). Empty in the happy path.
    pub self_dek_excluded: Vec<String>,
    /// Count of `transport_destination` rows registered across both
    /// occurrences.
    pub transport_destinations_registered: usize,
    /// v44.5.0 (CIRISPersist#856, §21.3) — occurrence keys published through
    /// the GATED door as identity-signed content-only occurrences, so they
    /// are on the plane and a far node's cascade can wrap to them. Non-empty
    /// only when `identity_signer` was supplied.
    pub occurrences_published: Vec<String>,
    /// v62.0.0 (WD-fix9; replaces `occurrences_local_only`, retired with the
    /// unsigned trusted-local occurrence write) — occurrence keys whose bind
    /// did NOT land at this call: its voices are kept (stated here) or
    /// drafted ([`Self::bind_drafts`]) and it concludes when the missing
    /// voice is submitted (or, for a self with two or more roster keys, when
    /// the two paths decide). Until then the key is no device of the
    /// identity: no self-DEK grant, no roster seat, it does not act for the
    /// identity. v62.0.0 (WD-fix9b; CC 3.3.6, "an UNOWNED agent has no
    /// occurrence") — an agent key with no live owner binding is listed
    /// here with NOTHING stated and no draft: its bind is its owner's to
    /// author, and a later call with the owner's pen states the binding and
    /// then the bind.
    pub occurrences_pending: Vec<String>,
    /// v62.0.0 (v62 P8) — the bind voices still to be signed:
    /// `(occurrence_key_id, draft)`. The device / agent / owner signs the
    /// draft's `sig_structure` and submits `Draft::assemble(signature)`
    /// through [`Engine::put_edition2_statement`].
    pub bind_drafts: Vec<(String, crate::federation::edition2::emit::Draft)>,
    /// v62.0.0 (v62 P8) — the identity the agent's occurrence binds under.
    pub agent_identity_key_id: String,
}

/// A LIVE egress grant that survived the fail-closed parse + the
/// direction/kinds/expiry pre-filter — the "still counts" unit shared by
/// BOTH consent-repair motions ([`Engine::promote_consented_backlog`] and
/// [`Engine::repair_stranded_scope_backlog`], CIRISPersist#530). Lifted to
/// module scope precisely so the two motions resolve a row's placement
/// through ONE code path and can never drift on the audience/restriction
/// rules.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
struct ConsentActiveGrant {
    attestation_id: String,
    policy: crate::federation::consent_grammar::ConsentTransferPolicy,
    /// The cohort the grant names (a cohort-target alias on its envelope),
    /// when its audience is `family` / `community`.
    cohort_target: Option<String>,
}

/// What the consent sweep does with ONE row: the audience its covering
/// grants place it at, the grant that is the crossing's `transmission_principle`,
/// and the members a `StripField` restriction removes on the way (each becomes
/// a `differs_in` entry of the widening `supersedes`).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
struct RowPlacement {
    audience: String,
    /// The cohort the basis grant names, for a `family` / `community` audience.
    cohort_target: Option<String>,
    grant_id: String,
    strip: Vec<String>,
}

/// v62.0.3 — a content-grant walk's report in the shape the 0.5 re-key
/// surface (`rekey_*_json`) answers: envelopes visited, grants written per
/// recipient, keyless recipients, envelopes that gained a grant. No stream
/// epoch is walked on this layer.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
fn rekey_result_of(
    r: &crate::ask::content_grants::GrantReport,
) -> crate::federation::at_rest_cascade::orchestrate::RekeyResult {
    let mut granted: Vec<(String, usize)> = Vec::new();
    let mut changed: Vec<[u8; 32]> = Vec::new();
    for g in &r.granted {
        match granted.iter_mut().find(|(k, _)| *k == g.to.key) {
            Some((_, n)) => *n += 1,
            None => granted.push((g.to.key.clone(), 1)),
        }
        if !changed.contains(&g.at_rest_sha256) {
            changed.push(g.at_rest_sha256);
        }
    }
    crate::federation::at_rest_cascade::orchestrate::RekeyResult {
        blobs_scanned: r.envelopes,
        granted,
        excluded: r.keyless.clone(),
        changed_blobs: changed,
        changed_streams: Vec::new(),
    }
}

/// v62.0.0 (v62 P8-fix15) — is a held crossing's `reason` an absent or
/// unresolved roster (CIRISPersist#797's `awaiting_roster`)? Any other fold
/// condition is counted `awaiting_voices`.
fn held_for_a_roster(reason: &str) -> bool {
    use crate::federation::edition2::fold::reason as r;
    [r::SCOPE_MEMBERSHIP_UNRESOLVED, r::ROSTER_UNHELD].contains(&reason)
}

/// v50.0.0 (CIRISPersist#924 review, MEDIUM-3) — a row the grants' PREFIXES
/// cover but whose dimension the one matcher refuses: counted and sampled on
/// the report, never promoted or widened.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
fn note_if_grammar_stranded(
    prefixes: &[String],
    row: &crate::federation::Attestation,
    report: &mut crate::federation::ConsentSweepReport,
) {
    let Some(dimension) =
        crate::federation::admission::envelope_dimension(&row.attestation_envelope)
    else {
        return;
    };
    if prefixes.iter().any(|p| dimension.starts_with(p.as_str()))
        && crate::federation::namespace::matcher::match_family(dimension)
            .refusal
            .is_some()
    {
        tracing::debug!(
            attestation_id = %row.attestation_id,
            dimension,
            "consent sweep: a grant's prefix covers this row but the CC 3.1.7 R3 grammar refuses \
             its dimension; not promoted (CIRISPersist#924)"
        );
        report.note_unmatched_dimension(dimension);
    }
}

/// Resolve a row's placement under the live egress grants. `None` when no
/// grant covers its dimension. Audience: the covering grants' common audience;
/// if they disagree, `federation` when every one says so, else the first by
/// `attestation_id` (the P1 determinism rule, CIRISPersist#510). The basis
/// grant is the first (by `attestation_id`) covering grant naming the chosen
/// audience. Strips are the union of every covering grant's `StripField`
/// restrictions, sorted and deduplicated.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
fn resolve_row_placement(
    active: &[ConsentActiveGrant],
    prefixes: &[String],
    row: &crate::federation::Attestation,
) -> Option<RowPlacement> {
    use crate::federation::{consent_grammar, types::cohort_scope};

    let dimension = crate::federation::admission::envelope_dimension(&row.attestation_envelope)?;
    if !consent_grammar::covers(prefixes, dimension) {
        return None;
    }
    let mut covering: Vec<&ConsentActiveGrant> = active
        .iter()
        .filter(|g| consent_grammar::covers(&g.policy.attestation_prefixes, dimension))
        .collect();
    if covering.is_empty() {
        return None;
    }
    covering.sort_by(|a, b| a.attestation_id.cmp(&b.attestation_id));

    let all_same = covering
        .iter()
        .all(|g| g.policy.audience == covering[0].policy.audience);
    let audience: String = if all_same {
        covering[0].policy.audience.clone()
    } else if covering
        .iter()
        .all(|g| g.policy.audience == cohort_scope::FEDERATION)
    {
        cohort_scope::FEDERATION.to_string()
    } else {
        tracing::warn!(
            attestation_id = %row.attestation_id,
            covering_grants = ?covering
                .iter()
                .map(|g| (g.attestation_id.clone(), g.policy.audience.clone()))
                .collect::<Vec<_>>(),
            "consent sweep: covering grants disagree on audience; picking the first \
             by attestation_id (P1 determinism rule — CIRISPersist#510 issue refines this)"
        );
        covering[0].policy.audience.clone()
    };
    let basis = covering
        .iter()
        .find(|g| g.policy.audience == audience)
        .unwrap_or(&covering[0]);
    let grant_id = basis.attestation_id.clone();
    let cohort_target = basis.cohort_target.clone();
    let mut strip: Vec<String> = covering
        .iter()
        .flat_map(|g| g.policy.restrictions.iter())
        .filter_map(|r| match r {
            consent_grammar::RestrictionOp::StripField { path } => Some(path.clone()),
            consent_grammar::RestrictionOp::RecipientCapability { .. } => None,
        })
        .collect();
    strip.sort();
    strip.dedup();
    Some(RowPlacement {
        audience,
        cohort_target,
        grant_id,
        strip,
    })
}

/// #846 (`BLOB_REPLICATION.md` §5) — the local-or-family predicate every
/// proxy classification on this Engine runs: this node's DERIVED key (I23),
/// or the operator's family predicate. Built once per decision or sweep
/// cycle; passed to [`is_proxy_content`](crate::federation::is_proxy_content).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) fn local_or_family_predicate(
    our_key: String,
    family: Option<crate::federation::FamilyPredicate>,
) -> impl Fn(&str) -> bool {
    move |k: &str| k == our_key || family.as_ref().is_some_and(|f| f(k))
}

/// v62.0.0 (KB-fix4) — what [`Engine::accept_root`] stated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootAcceptance {
    /// The root accepted: the lineage's `family_key_id`.
    pub root: String,
    /// The bundle the edge names for audit (object id, hex); `None` when no
    /// bundle of the lineage was held when it was stated.
    pub bundle: Option<String>,
    /// The acceptance edge's row id (hex).
    pub row_id: String,
    /// `true`: the edge landed. `false`: it WAITS (held, kept) for the
    /// lineage's bundle, and lands when the bundle is imported.
    pub landed: bool,
}

/// v62.0.0 (KB-fix4) — what [`Engine::root_standing`] reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootStanding {
    /// The root this node's own chain reaches (`family_key_id`); `None`:
    /// rootless.
    pub root: Option<String>,
    /// v62.0.0 (KB-fix5; CC 3.2 T8) — whose acceptance edge roots it: the
    /// node's own, or its owner's (once the owner has signed any acceptance
    /// edge, the node's own is never read again). `None` while rootless.
    pub through: Option<RootedThrough>,
    /// While rootless, the plane that waits ([`Self::WAITING_PLANE`]).
    pub waiting: Option<&'static str>,
    /// v62.0.0 (GB-fix2) — set when this store holds a genesis that is NOT
    /// the one this build bakes (nor its lineage): the stable token
    /// `genesis_store_root_is_not_the_baked_genesis`, the held root(s) and the
    /// baked bundle. Reported only: what the held genesis roots is unchanged.
    pub foreign_genesis: Option<crate::federation::edition2::genesis::ForeignGenesis>,
}

/// v62.0.0 (KB-fix5) — whose acceptance edge a rooted node's chain reads
/// (CC 3.2 T8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootedThrough {
    /// The node's own edge (its owner has signed no acceptance edge).
    Own,
    /// Its owner's edge (the owner's identity-ref).
    Owner(String),
}

impl RootStanding {
    /// The plane a rootless node withholds: the federation tier, from third
    /// parties (CC 5.3.4). The mesh planes run.
    pub const WAITING_PLANE: &'static str = "federation_tier";
}

impl Engine {
    /// Construct an Engine with a pre-loaded
    /// [`LocalSigner`](crate::signing::LocalSigner) `Arc` plus a
    /// backend DSN.
    ///
    /// DSN URL-sniff (mirrors
    /// [`PyEngine`](crate::ffi::pyo3::PyEngine) for cross-surface
    /// consistency):
    ///
    /// - `postgresql://…` / `postgres://…` → Postgres
    /// - `sqlite:///path.db` → SQLite (file at `/path.db`)
    /// - `sqlite::memory:` / `sqlite:///:memory:` → SQLite in-memory
    ///
    /// Runs the backend's migrations as part of construction (the
    /// same `Backend::run_migrations` path the PyO3 surface uses), so
    /// the returned Engine is ready to read/write immediately.
    pub async fn with_signer(signer: Arc<LocalSigner>, dsn: &str) -> Result<Self, EngineError> {
        Self::with_signer_on_host(signer, dsn, crate::store::HostStoreProfile::Native).await
    }

    /// v62.0.0 (WASM_NODE FSD §6.2, P7) — [`Self::with_signer`] on a host
    /// that declares what it is. `HostStoreProfile::SingleProcess` (a browser
    /// worker over OPFS, a UEFI image) opens a SQLite store with
    /// `locking_mode = EXCLUSIVE` first, WAL, and **no reader pool**, end to
    /// end through the migrations and the open legs; no
    /// environment knob or cgroup limit is read. `Native` is `with_signer`.
    /// Postgres ignores the profile. The host's capability answer decides,
    /// never a compile target.
    pub async fn with_signer_on_host(
        signer: Arc<LocalSigner>,
        dsn: &str,
        host: crate::store::HostStoreProfile,
    ) -> Result<Self, EngineError> {
        let backend = build_backend(dsn, host).await?;
        // v2.12.0 (#112): preserve the original `LocalSigner` Arc so
        // `Engine::sign_hybrid` can reach `LocalSigner::sign_hybrid`.
        let local_signer = Some(signer.clone());
        // v1.13.0 (#92): the stored field is `Arc<dyn HardwareSigner>`;
        // wrap the caller's `Arc<LocalSigner>` so the constructor stays
        // source-compatible.
        let signer: Arc<dyn HardwareSigner> = Arc::new(LocalSignerHardwareAdapter::new(signer));
        let engine = Engine {
            backend,
            signer,
            local_signer,
            replication_config: None,
            disk_pressure_config: None,
            disk_pressure_state: None,
            trace_signers: Arc::from(Vec::new()),
            withdrawn_sweep: Arc::default(),
            file_park: Arc::default(),
            awaiting_proof: Arc::default(),
            withdrawn_keep: crate::federation::withdrawn_content::KeepPolicy::default(),
        };
        // v30.2.0 (CIRISPersist#607) — a node knows who it IS at construction,
        // so the backend is told here rather than waiting on
        // `register_self_federation_key`. Reserved-prefix rules that resolve a
        // delegation need this identity, and a gate that only becomes reachable
        // if the host remembers an optional call is a gate that passes its
        // tests and protects nothing in production (AV-77's shape).
        if let Ok(id) = engine.local_derived_key_id().await {
            engine.set_backend_node_key_id(&id);
        }
        // CIRISPersist#848 (I66) — the V145 minter sentinel resolves
        // to this node's key HERE, before any read; a survivor is boot-fatal.
        engine.resolve_minter_sentinels_at_boot().await?;
        // v61 — the open legs every open runs, the Python `Engine(...)`
        // included ([`Self::settle_at_open`]). Never boot-fatal.
        // v62.0.0 (GB-fix1) — a fresh node imports the BAKED genesis through
        // the import door (`Self::import_baked_genesis_at_boot`; never in lib
        // unit tests, which root the test ceremony's bundle below).
        #[cfg(not(test))]
        let _ = engine.import_baked_genesis_at_boot().await;
        // v62.0.0 (JSON-cut slice C) — the genesis posture, read from the
        // bundles held. Never boot-fatal.
        engine.report_genesis_at_boot().await;
        // v62.0.0 (JSON-cut slice C) — lib unit tests only: root the test
        // ceremony's bundle/2 (`Self::install_test_genesis_at_boot`).
        #[cfg(test)]
        engine.install_test_genesis_at_boot().await;
        Ok(engine)
    }

    /// v31.0.0 (CIRISPersist#648) — **the pre-genesis constructor**.
    ///
    /// v62.0.0 (GB-fix1): every OTHER production constructor imports the
    /// baked genesis at open ([`Self::import_baked_genesis`]: the real
    /// HUMANITY_ACCORD bundle through the import door, on a store that holds
    /// none). This one never does: it is "a fresh node" that holds no bundle
    /// until one arrives at the import door (CC 2.6.1.11, CC 5.3.4).
    ///
    /// It stays, under its name, as the one constructor that NEVER installs a
    /// genesis, in any build: in lib unit tests the other constructors root
    /// the test ceremony's bundle/2 at boot
    /// (`install_test_genesis_at_boot`, `cfg(test)`),
    /// and this one is "a fresh node".
    ///
    /// # This is not a relaxation
    ///
    /// A node with no bundle in force holds no accord roster and no canonical
    /// seat: every read that resolves authority to the accord root finds none
    /// and refuses. A node with no trust root is a node that trusts nothing —
    /// it is NOT a node that therefore checks nothing.
    pub async fn with_signer_pre_genesis(
        signer: Arc<LocalSigner>,
        dsn: &str,
    ) -> Result<Self, EngineError> {
        let backend = build_backend(dsn, crate::store::HostStoreProfile::Native).await?;
        let local_signer = Some(signer.clone());
        let signer: Arc<dyn HardwareSigner> = Arc::new(LocalSignerHardwareAdapter::new(signer));
        let engine = Engine {
            backend,
            signer,
            local_signer,
            replication_config: None,
            disk_pressure_config: None,
            disk_pressure_state: None,
            trace_signers: Arc::from(Vec::new()),
            withdrawn_sweep: Arc::default(),
            file_park: Arc::default(),
            awaiting_proof: Arc::default(),
            withdrawn_keep: crate::federation::withdrawn_content::KeepPolicy::default(),
        };
        // v30.2.0 (CIRISPersist#607) — a node knows who it IS at construction,
        // so the backend is told here rather than waiting on
        // `register_self_federation_key`. Reserved-prefix rules that resolve a
        // delegation need this identity, and a gate that only becomes reachable
        // if the host remembers an optional call is a gate that passes its
        // tests and protects nothing in production (AV-77's shape).
        if let Ok(id) = engine.local_derived_key_id().await {
            engine.set_backend_node_key_id(&id);
        }
        // CIRISPersist#848 (I66) — see `with_signer`. The I66 boot
        // witness found this constructor without the hook: a pre-genesis
        // node with V145 sentinels would have served a minter of nobody.
        engine.resolve_minter_sentinels_at_boot().await?;
        // v61 — the open legs every open runs, the Python `Engine(...)`
        // included ([`Self::settle_at_open`]). Never boot-fatal.
        // v62.0.0 (JSON-cut slice C) — the genesis posture, read from the
        // bundles held (never seeded). Never boot-fatal.
        engine.report_genesis_at_boot().await;
        Ok(engine)
    }

    /// v62.0.0 (JSON-cut slice C) — **a test Engine that holds a root**:
    /// [`with_signer`](Self::with_signer), then the test ceremony's bundle/2
    /// installed through the real doors
    /// ([`fixture_genesis::install_v2`](crate::federation::edition2::fixture_genesis::install_v2)).
    /// For integration tests and `test-anchor` hosts, where the lib-test boot
    /// hook does not run. Idempotent where it does.
    ///
    /// # Errors
    /// [`with_signer`](Self::with_signer)'s; [`EngineError::GenesisSeed`]
    /// with the import door's refusal.
    #[cfg(all(
        any(test, feature = "test-anchor"),
        any(feature = "postgres", feature = "sqlite")
    ))]
    pub async fn with_signer_test_genesis(
        signer: Arc<LocalSigner>,
        dsn: &str,
    ) -> Result<Self, EngineError> {
        let engine = Self::with_signer(signer, dsn).await?;
        crate::federation::edition2::fixture_genesis::install_v2_engine(&engine)
            .await
            .map_err(|e| EngineError::GenesisSeed(e.to_string()))?;
        Ok(engine)
    }

    /// v62.0.0 (JSON-cut slice C) — **the lib-test boot hook**: every
    /// constructor but [`with_signer_pre_genesis`](Self::with_signer_pre_genesis)
    /// ends here under `cfg(test)`, so a unit test's Engine holds
    /// [`fixture_genesis::bundle_v2`](crate::federation::edition2::fixture_genesis::bundle_v2)
    /// in force, as the earlier boot held the baked JSON genesis, with no edit
    /// at the call site. A failed install panics, naming the refusal: a test
    /// Engine that silently booted without its root would fail later, far
    /// from the cause.
    #[cfg(test)]
    pub(crate) async fn install_test_genesis_at_boot(&self) {
        #[cfg(any(feature = "postgres", feature = "sqlite"))]
        crate::federation::edition2::fixture_genesis::install_v2_engine(self)
            .await
            .unwrap_or_else(|e| panic!("test_ceremony_v2 install: {e}"));
    }

    /// v62.0.0 (GB-fix1; CC 2.6.1.11, CC 5.3.4) — **import the genesis this
    /// build bakes** ([`BAKED_BUNDLES`](crate::federation::edition2::genesis::BAKED_BUNDLES))
    /// through the import door, under the baked object id as its anchor
    /// ([`import_baked_genesis`](crate::federation::edition2::genesis::import_baked_genesis)):
    /// only when this node holds no genesis bundle (idempotent on reopen; a
    /// node holding a later bundle of the lineage, or any bundle, is left as
    /// it is). Importing is not accepting: the node stays rootless until
    /// [`Self::accept_root`] (its own edge, or its owner's,
    /// [`Self::accept_root_draft`]).
    ///
    /// # Errors
    /// The import door's refusal of the baked bytes, unchanged; directory
    /// reads.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn import_baked_genesis(
        &self,
    ) -> Result<crate::federation::edition2::genesis::BakedImport, crate::federation::Error> {
        crate::federation::edition2::genesis::import_baked_genesis(
            self.federation_directory().as_ref(),
        )
        .await
    }

    /// v62.0.0 (GB-fix1) — the open leg of [`Self::import_baked_genesis`]
    /// ([`import_baked_genesis_at_boot`](crate::federation::edition2::genesis::import_baked_genesis_at_boot),
    /// the one the Python wheel's open runs too).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub(crate) async fn import_baked_genesis_at_boot(
        &self,
    ) -> crate::federation::edition2::genesis::BootImport {
        crate::federation::edition2::genesis::import_baked_genesis_at_boot(
            self.federation_directory().as_ref(),
        )
        .await
    }

    /// No backend: nothing to import into.
    #[cfg(not(any(feature = "postgres", feature = "sqlite")))]
    #[cfg_attr(test, allow(dead_code))]
    async fn import_baked_genesis_at_boot(&self) {}

    /// v62.0.0 (JSON-cut slice C) — **the boot's genesis read**: the bundles
    /// this node holds, read through Verify's bundle reader
    /// ([`genesis_in_force`](crate::federation::edition2::genesis::genesis_in_force)).
    /// Nothing is seeded. A node holding no Valid bundle boots pre-genesis
    /// and says so with a structured `posture = "pre_genesis"` warning, the
    /// line a node-mode host renders as its banner; a read that fails is
    /// warned the same way, since an unanswered question is not a root.
    /// Never boot-fatal: a node must come up to receive its bundle.
    async fn report_genesis_at_boot(&self) {
        #[cfg(any(feature = "postgres", feature = "sqlite"))]
        {
            let dir = self.federation_directory();
            let held = crate::federation::edition2::genesis::genesis_in_force(dir.as_ref()).await;
            match held {
                // v62.0.0 (GB-fix1) — what is in force, by object id (the
                // baked genesis on a fresh node): held, and not yet accepted
                // unless the node's own edge says so (`root_standing`).
                Ok(state) if state.is_held() => tracing::info!(
                    posture = "genesis_held",
                    bundles = ?state
                        .tips()
                        .iter()
                        .map(|t| hex::encode(t.object_id))
                        .collect::<Vec<_>>(),
                    family_key_id = ?state.family_key_id(),
                    "GENESIS HELD: the bundle(s) in force; the node is rooted only once it \
                     accepts the root"
                ),
                Ok(_) => tracing::warn!(
                    posture = "pre_genesis",
                    "PRE-GENESIS BOOT: this node holds no ceg-genesis-bundle/2. It roots \
                     nothing until a bundle arrives at the import door under its anchor; \
                     every operation that resolves authority to the accord root is refused \
                     until then."
                ),
                Err(e) => tracing::warn!(
                    posture = "pre_genesis",
                    error = %e,
                    "PRE-GENESIS BOOT: the held genesis bundles could not be read; this \
                     node treats itself as holding no root."
                ),
            }
        }
    }

    /// v62.0.0 (JSON-cut slice C) — **the bundle/2 import door** on this
    /// node: one statement list (bundle voices and the rows they name),
    /// read by Verify's reader under `anchor` for a first bundle (CC 2.6.1.11,
    /// CC 5.3.4). Replaces the bundle/1 `install_genesis_bundle_roster` and
    /// `bake_assembled_genesis`. See
    /// [`put_genesis_bundle`](crate::federation::edition2::genesis::put_genesis_bundle).
    ///
    /// # Errors
    /// The door's refusals.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_genesis_bundle(
        &self,
        statements: &[Vec<u8>],
        anchor: Option<&crate::federation::edition2::genesis::Anchor>,
    ) -> Result<crate::federation::edition2::genesis::GenesisAdmission, crate::federation::Error>
    {
        let dir = self.federation_directory();
        crate::federation::edition2::genesis::put_genesis_bundle(dir.as_ref(), statements, anchor)
            .await
    }

    /// v62.0.0 (JSON-cut slice C) — the genesis state this node holds,
    /// re-derived from its held bundles on every call
    /// ([`genesis_in_force`](crate::federation::edition2::genesis::genesis_in_force)).
    ///
    /// # Errors
    /// Directory read failures.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn genesis_in_force(
        &self,
    ) -> Result<crate::federation::edition2::genesis::GenesisInForce, crate::federation::Error>
    {
        let dir = self.federation_directory();
        crate::federation::edition2::genesis::genesis_in_force(dir.as_ref()).await
    }

    /// v62.12.0 (CIRISEdge#1108; CC rc24 relay rules) — **the relay
    /// candidates**, a page at a time in node-key order: the nodes an Edge
    /// seat may refer a peer to as a relay, each with the facts the rows say
    /// about it ([`crate::ask::relay::NodeFacts`]). The rule applied is
    /// [`crate::ask::relay::eligible_for_relay_referral`] (CC 5.4.3: a route in
    /// force); the relay offer and the 600 s free-slot report are the caller's
    /// live facts and are not read.
    ///
    /// This is the FULL SYNC. The delta is
    /// [`crate::ask::reads::node_routes_changed_since`]; Edge pairs the two:
    /// it reads every page once, then follows the route-change feed from its
    /// cursor and re-reads a node's facts when one of its route rows changes.
    /// `limit` is cut to [`crate::ask::relay::MAX_PAGE`]; a page may be short
    /// with a cursor (see [`crate::ask::relay::MAX_EXAMINED`]): only
    /// `next == None` is the end.
    ///
    /// # Errors
    /// [`crate::ask::relay::RelayError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn relay_candidates(
        &self,
        cursor: Option<crate::ask::relay::Cursor>,
        limit: usize,
    ) -> Result<
        crate::ask::relay::Page<crate::ask::relay::RelayCandidate>,
        crate::ask::relay::RelayError,
    > {
        let dir = self.federation_directory();
        let at_ms = crate::host::clock::now().timestamp_millis();
        // The node's own acknowledgements: with several bundles held, the
        // bundle in force is unreadable without them.
        let reader = self
            .node_root_reader()
            .await
            .map_err(|e| crate::ask::relay::RelayError::Read(e.to_string()))?;
        Box::pin(crate::ask::relay::relay_candidates(
            dir.as_ref(),
            at_ms,
            reader.as_ref(),
            cursor.as_ref(),
            limit,
        ))
        .await
    }

    /// v62.0.0 (ceremony gap 2; CC 3.3.6.2, CC 3.4.7) — **the counted
    /// re-bind live for a seat**, the edition-2 answer to a pre-roll gate:
    /// the re-bind whose `transit_xwing_pubkey` is the seat's live key, or
    /// `None` (no bundle held, not a seat of the bundle in force, no re-bind
    /// counted, or every counted one left behind by a re-seat). See
    /// [`rebind_held_for`](crate::federation::edition2::transport_rebind::rebind_held_for).
    ///
    /// # Errors
    /// Directory read failures.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn rebind_held_for(
        &self,
        seat_identity_ref: &str,
    ) -> Result<
        Option<crate::federation::edition2::transport_rebind::HeldRebind>,
        crate::federation::Error,
    > {
        let dir = self.federation_directory();
        crate::federation::edition2::transport_rebind::rebind_held_for(
            dir.as_ref(),
            seat_identity_ref,
        )
        .await
    }

    /// Variant accepting raw signer Arcs — matches the issue's
    /// `Engine::with_signer_arcs(classical, pqc, dsn)` shape from
    /// CIRISPersist#43.
    ///
    /// Wraps the components into a
    /// [`LocalSigner`](crate::signing::LocalSigner) via
    /// [`LocalSigner::from_parts`] before composing the Engine. Use
    /// [`Engine::with_signer`] when you already hold an
    /// `Arc<LocalSigner>`.
    pub async fn with_signer_arcs(
        signing_key: ed25519_dalek::SigningKey,
        key_id: String,
        pqc_signer: Option<Arc<dyn ciris_keyring::PqcSigner>>,
        pqc_key_id: Option<String>,
        dsn: &str,
    ) -> Result<Self, EngineError> {
        let signer = Arc::new(LocalSigner::from_parts(
            signing_key,
            key_id,
            pqc_signer,
            pqc_key_id,
        ));
        Self::with_signer(signer, dsn).await
    }

    /// v6.6.0 (CIRISPersist#220) — construct a fresh Engine (connect + run
    /// migrations, exactly like [`Engine::with_signer`]) whose federation
    /// signing identity is an externally-supplied [`HardwareSigner`] — a TPM /
    /// Secure-Enclave / StrongBox key obtained via
    /// [`ciris_keyring::get_platform_signer`] (which itself falls back to a
    /// software signer when no hardware is present). Unlike `with_signer`, no
    /// raw seed is read into the process when the signer is hardware-backed.
    ///
    /// `local_signer` is `None` (as in [`Engine::from_shared`]), so
    /// [`Engine::sign_composite`] is unavailable on Engines built this way — a
    /// hardware signer performs its own signing through the [`HardwareSigner`]
    /// trait. This is the from-scratch counterpart to `from_shared` (which is
    /// cohabitation-only and runs no migrations).
    pub async fn with_hardware_signer(
        signer: Arc<dyn HardwareSigner>,
        dsn: &str,
    ) -> Result<Self, EngineError> {
        let backend = build_backend(dsn, crate::store::HostStoreProfile::Native).await?;
        let engine = Engine {
            backend,
            signer,
            local_signer: None,
            replication_config: None,
            disk_pressure_config: None,
            disk_pressure_state: None,
            trace_signers: Arc::from(Vec::new()),
            withdrawn_sweep: Arc::default(),
            file_park: Arc::default(),
            awaiting_proof: Arc::default(),
            withdrawn_keep: crate::federation::withdrawn_content::KeepPolicy::default(),
        };
        // CIRISPersist#848 (I66) — see `with_signer`.
        if let Ok(id) = engine.local_derived_key_id().await {
            engine.set_backend_node_key_id(&id);
        }
        engine.resolve_minter_sentinels_at_boot().await?;
        // v61 — the open legs every open runs, the Python `Engine(...)`
        // included ([`Self::settle_at_open`]). Never boot-fatal.
        // v62.0.0 (GB-fix1) — a fresh node imports the BAKED genesis through
        // the import door (`Self::import_baked_genesis_at_boot`; never in lib
        // unit tests, which root the test ceremony's bundle below).
        #[cfg(not(test))]
        let _ = engine.import_baked_genesis_at_boot().await;
        // v62.0.0 (JSON-cut slice C) — the genesis posture, read from the
        // bundles held. Never boot-fatal.
        engine.report_genesis_at_boot().await;
        // v62.0.0 (JSON-cut slice C) — lib unit tests only: root the test
        // ceremony's bundle/2 (`Self::install_test_genesis_at_boot`).
        #[cfg(test)]
        engine.install_test_genesis_at_boot().await;
        Ok(engine)
    }

    /// v7.1.0 (CIRISPersist#224) — construct a fresh Engine (connect + run
    /// migrations, like [`Engine::with_signer`]) whose federation signing
    /// identity is **hybrid with a hardware-sealed classical key**: the
    /// Ed25519 half is custodied by `classical` (a TPM / Secure-Enclave /
    /// StrongBox key reached through [`HardwareSigner`]) and the
    /// ML-DSA-65 half is supplied by `pqc`.
    ///
    /// This closes the last Ed25519-only path for a hardware-custodied
    /// node: unlike [`Engine::with_hardware_signer`] (classical-only —
    /// `sign_hybrid` returns [`SignError::LocalSignerUnavailable`]) and
    /// unlike [`Engine::with_signer_arcs`] (hybrid but with a **plaintext**
    /// Ed25519, defeating custody), an Engine built here produces a real
    /// [`ciris_crypto::HybridSignature`] — Ed25519 from the
    /// [`HardwareSigner`], ML-DSA-65 from the [`PqcSigner`](ciris_keyring::PqcSigner) — so the
    /// storage-tier scrub signature (the produce/promote path that calls
    /// [`Engine::sign_composite`]) is hybrid **without ever unsealing the
    /// Ed25519 key**.
    ///
    /// The `LocalSigner` is composed via
    /// [`LocalSigner::from_hardware_parts`] (reads + caches the classical
    /// pubkey via the async [`HardwareSigner::public_key`]) and stored as
    /// `local_signer: Some(..)`; `signer` is the same hardware classical
    /// `Arc` (as in [`Engine::with_signer`], where `signer` is the
    /// classical-signing identity). The `key_id` is read from
    /// [`HardwareSigner::current_alias`].
    ///
    /// When `pqc` is `None`, the Engine behaves like a non-PQC
    /// [`Engine::with_signer`]: [`Engine::sign_composite`] returns
    /// [`SignError::LocalSigner(LocalSignerError::PqcNotConfigured)`](crate::signing::LocalSignerError::PqcNotConfigured).
    pub async fn with_hardware_signer_hybrid(
        classical: Arc<dyn HardwareSigner>,
        pqc: Option<Arc<dyn ciris_keyring::PqcSigner>>,
        pqc_key_id: Option<String>,
        dsn: &str,
    ) -> Result<Self, EngineError> {
        let key_id = classical.current_alias().to_owned();
        // Compose the LocalSigner with the SEALED classical half + the
        // PQC half. `from_hardware_parts` reads the classical pubkey once
        // (async) and caches it; the Ed25519 private key is never read.
        let local = Arc::new(
            crate::signing::LocalSigner::from_hardware_parts(
                classical.clone(),
                key_id,
                pqc,
                pqc_key_id,
            )
            .await?,
        );
        let backend = build_backend(dsn, crate::store::HostStoreProfile::Native).await?;
        let engine = Engine {
            backend,
            // `signer` is the hardware classical itself — same shape as
            // the other ctors (the classical-signing federation identity).
            signer: classical,
            // `local_signer` carries the hybrid-composition surface so
            // `Engine::sign_hybrid` composes the sealed-classical hybrid.
            local_signer: Some(local),
            replication_config: None,
            disk_pressure_config: None,
            disk_pressure_state: None,
            trace_signers: Arc::from(Vec::new()),
            withdrawn_sweep: Arc::default(),
            file_park: Arc::default(),
            awaiting_proof: Arc::default(),
            withdrawn_keep: crate::federation::withdrawn_content::KeepPolicy::default(),
        };
        // CIRISPersist#848 (I66) — see `with_signer`.
        if let Ok(id) = engine.local_derived_key_id().await {
            engine.set_backend_node_key_id(&id);
        }
        engine.resolve_minter_sentinels_at_boot().await?;
        // v61 — the open legs every open runs, the Python `Engine(...)`
        // included ([`Self::settle_at_open`]). Never boot-fatal.
        // v62.0.0 (GB-fix1) — a fresh node imports the BAKED genesis through
        // the import door (`Self::import_baked_genesis_at_boot`; never in lib
        // unit tests, which root the test ceremony's bundle below).
        #[cfg(not(test))]
        let _ = engine.import_baked_genesis_at_boot().await;
        // v62.0.0 (JSON-cut slice C) — the genesis posture, read from the
        // bundles held. Never boot-fatal.
        engine.report_genesis_at_boot().await;
        // v62.0.0 (JSON-cut slice C) — lib unit tests only: root the test
        // ceremony's bundle/2 (`Self::install_test_genesis_at_boot`).
        #[cfg(test)]
        engine.install_test_genesis_at_boot().await;
        Ok(engine)
    }

    /// Borrow the public [`BackendDispatch`] enum the Engine
    /// composes. Consumers `match` on the variant and call the
    /// concrete backend's trait methods (`FederationDirectory`,
    /// `OutboundQueue`, `Backend`).
    ///
    /// Cloning the inner `Arc<...Backend>` is cheap and is the
    /// idiomatic way to hand a backend handle to a worker task.
    pub fn backend(&self) -> &BackendDispatch {
        &self.backend
    }

    /// v53.1.8 (CIRISPersist#1014) — the read-telemetry counters: every
    /// attestation door read by `(backend, door)` and every fold entry, with
    /// the rows and envelope bytes attributed to it ([`crate::observe`]),
    /// and (v61.1.0, CIRISPersist#1235) each door's reads split by the
    /// caller scope they ran under ([`crate::observe::caller_scope`]).
    /// Process-wide: every Engine in the process reads the same counters.
    #[must_use]
    pub fn telemetry_snapshot(&self) -> crate::observe::TelemetrySnapshot {
        crate::observe::snapshot()
    }

    /// v53.2.0 (CIRISPersist#1027) — write the read-telemetry counters to the
    /// `metrics` facade ([`crate::observe::emit_metrics`]); call it at scrape
    /// time. A no-op when the host has installed no `metrics` 0.24 recorder.
    pub fn emit_telemetry_metrics(&self) {
        crate::observe::emit_metrics();
    }

    /// v53.1.8 (CIRISPersist#1014) — the substrate caches' counters (FSD V4.0
    /// §7.2): the per-backend repository-statistics and scoring-factor caches.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    #[must_use]
    pub fn cache_stats(&self) -> EngineCacheStats {
        self.backend.cache_stats()
    }

    /// v53.1.8 (CIRISPersist#1014) — the admission cache's counters (FSD
    /// V4.0 §7.5). `None`: no Engine installs an
    /// [`AdmissionCache`](crate::cache::AdmissionCache) today, so there is
    /// nothing to count; a zeroed struct would read as an idle cache.
    #[must_use]
    pub fn admission_cache_stats(&self) -> Option<crate::cache::AdmissionStats> {
        None
    }

    /// v1.13.0 (CIRISPersist#92) — construct an `Engine` from
    /// **already-live** parts: a connected + migrated backend and a
    /// federation signer.
    ///
    /// Unlike [`Engine::with_signer`], this opens **no** connection and
    /// runs **no** migrations — the caller's `backend` is presumed
    /// already connected and migrated. It is the constructor the
    /// process-singleton accessor
    /// [`current_rust_engine`](crate::current_rust_engine) uses to hand
    /// a co-resident Rust consumer an `Arc<Engine>` view onto the
    /// singleton's backend + signer, with no second connection pool,
    /// runtime, or migration run.
    ///
    /// `backend` is this module's [`BackendDispatch`]; cloning it (or
    /// re-wrapping the singleton's own `BackendDispatch` by cloning the
    /// inner `Arc<…Backend>`) shares the same connection pool.
    pub fn from_shared(backend: BackendDispatch, signer: Arc<dyn HardwareSigner>) -> Engine {
        let engine = Engine {
            backend,
            signer,
            // v2.12.0 (#112) — `from_shared` only takes the hybrid
            // `HardwareSigner` (the cohabitation singleton path);
            // `sign_hybrid` is unavailable on Engines built this way.
            // Use [`Engine::try_from_shared_with_local`] to propagate a
            // `LocalSigner` through.
            local_signer: None,
            // v3.4.0 (#123) — cohabitation views do NOT spawn a
            // second sweeper; the singleton owns the JoinHandle.
            replication_config: None,
            disk_pressure_config: None,
            disk_pressure_state: None,
            trace_signers: Arc::from(Vec::new()),
            withdrawn_sweep: Arc::default(),
            file_park: Arc::default(),
            awaiting_proof: Arc::default(),
            withdrawn_keep: crate::federation::withdrawn_content::KeepPolicy::default(),
        };
        // v62.0.0 (LF-fix2, P4) — an engine with no composite local signer
        // tells the shared backend NOTHING: on v62 a node's key id is its
        // edition-2 identity-ref, which only a composite signer names, and an
        // earlier derived id names no row. The handle keeps what it knows.
        engine
    }

    /// v2.12.0 (CIRISPersist#112) — variant of [`Engine::from_shared`]
    /// that ALSO propagates the host's `LocalSigner`, enabling
    /// [`Engine::sign_composite`] on the resulting Engine. The
    /// process-singleton accessor
    /// [`current_rust_engine`](crate::current_rust_engine) uses this
    /// when the host singleton has a LocalSigner (the typical
    /// software-rooted deployment); for hardware-rooted deployments
    /// with no LocalSigner present, `from_shared` (no propagation) is
    /// the right constructor.
    ///
    /// v62.0.0 (LF-fix2, P4) — **fallible**, and the only form: the
    /// infallible `from_shared_with_local` is gone (clean break). A shared
    /// backend that already knows a DIFFERENT identity-ref as its node key
    /// is `node_key_conflict`, a typed error on every host path (PyO3 maps
    /// it to `RuntimeError`, as it maps the engine-open errors).
    ///
    /// # Errors
    /// [`EngineError::NodeKeyConflict`] when the shared backend already
    /// knows an identity-ref as its node key and this engine's composite
    /// signer names a different one. Nothing is told; the handle is
    /// unchanged.
    pub fn try_from_shared_with_local(
        backend: BackendDispatch,
        signer: Arc<dyn HardwareSigner>,
        local_signer: Option<Arc<LocalSigner>>,
    ) -> Result<Engine, EngineError> {
        let engine = Engine {
            backend,
            signer,
            local_signer,
            replication_config: None,
            disk_pressure_config: None,
            disk_pressure_state: None,
            trace_signers: Arc::from(Vec::new()),
            withdrawn_sweep: Arc::default(),
            file_park: Arc::default(),
            awaiting_proof: Arc::default(),
            withdrawn_keep: crate::federation::withdrawn_content::KeepPolicy::default(),
        };
        engine.tell_shared_backend_its_node_key()?;
        Ok(engine)
    }

    /// v62.0.5 — **a per-call view of an engine that is already open**: the
    /// same fields as [`Self::try_from_shared_with_local`], with NO
    /// node-seat conflict. Opening an engine claims (and conflict-checks) the
    /// seat; a view built on every PyO3 call must not, or the agent engine of
    /// a split home — whose node took the seat after the agent opened — is
    /// refused `node_key_conflict` on every later call. It may fill an EMPTY
    /// seat (the signer answers on the first poll); a held seat is never
    /// moved or refused. A signer that answers `Pending` leaves the seat to
    /// the lazy path, as the open constructors.
    pub(crate) fn view_of_opened(
        backend: BackendDispatch,
        signer: Arc<dyn HardwareSigner>,
        local_signer: Option<Arc<LocalSigner>>,
    ) -> Engine {
        let engine = Engine {
            backend,
            signer,
            local_signer,
            replication_config: None,
            disk_pressure_config: None,
            disk_pressure_state: None,
            trace_signers: Arc::from(Vec::new()),
            withdrawn_sweep: Arc::default(),
            file_park: Arc::default(),
            awaiting_proof: Arc::default(),
            withdrawn_keep: crate::federation::withdrawn_content::KeepPolicy::default(),
        };
        #[cfg(any(feature = "postgres", feature = "sqlite"))]
        if engine.backend_node_key_id().is_none() {
            // An empty seat: the open path's claim, never a conflict (none
            // is held to conflict with).
            let _ = engine.tell_shared_backend_its_node_key();
        }
        engine
    }

    /// v62.0.3 — **the split home's node engine**: an engine over THIS
    /// engine's backend whose signer is `node`, the node key split off from
    /// this engine's key (CIRISServer's split home: the engine signs as the
    /// agent, the node key signs every row a peer must admit as this
    /// machine's). It restores what `from_shared_with_local(backend,
    /// adapter(node), Some(node))` was before v62 made the shared
    /// constructor refuse a second identity-ref on one handle.
    ///
    /// The backend's node key becomes `node`'s identity-ref when the handle
    /// holds none, an earlier-form id, `node`'s own identity-ref, or THIS
    /// engine's own identity-ref (the key the node was split from hands the
    /// node seat to it). Nothing else moves it: a handle holding any other
    /// identity-ref is [`EngineError::NodeKeyConflict`], as
    /// [`Self::try_from_shared_with_local`]. The host states which key is the
    /// node; persist decides no owner or seat here (those are the rule
    /// crate's, asked through `ask::seats`).
    ///
    /// # Errors
    /// [`EngineError::NodeKeyConflict`] as above. A signer that does not
    /// answer its identity-ref on the first poll tells nothing (the lazy
    /// path, as the shared constructors).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn try_split_node_engine(&self, node: Arc<LocalSigner>) -> Result<Engine, EngineError> {
        let engine = Engine {
            backend: self.backend.clone(),
            signer: Arc::new(crate::signing::LocalSignerHardwareAdapter::new(
                node.clone(),
            )),
            local_signer: Some(node),
            replication_config: None,
            disk_pressure_config: None,
            disk_pressure_state: None,
            trace_signers: Arc::from(Vec::new()),
            withdrawn_sweep: Arc::default(),
            file_park: Arc::default(),
            awaiting_proof: Arc::default(),
            withdrawn_keep: crate::federation::withdrawn_content::KeepPolicy::default(),
        };
        #[cfg(any(feature = "postgres", feature = "sqlite"))]
        {
            let poll = |e: &Engine| -> Option<String> {
                let local = e.composite_local_signer()?;
                let fut = std::pin::pin!(local.federation_id());
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                match std::future::Future::poll(fut, &mut cx) {
                    std::task::Poll::Ready(i) => Some(i),
                    std::task::Poll::Pending => None,
                }
            };
            let Some(node_ref) = poll(&engine) else {
                return Ok(engine);
            };
            let held = engine.backend_node_key_id();
            let mine = poll(self);
            let held = match held {
                Some(h) if mine.as_deref() == Some(h.as_str()) => None,
                other => other,
            };
            match node_key_to_tell(held.as_deref(), &node_ref) {
                Ok(Some(k)) => engine.set_backend_node_key_id(&k),
                Ok(None) => {}
                Err((held, local)) => return Err(EngineError::NodeKeyConflict { held, local }),
            }
        }
        Ok(engine)
    }

    /// v53.0.0 (CIRISPersist#966) — a shared constructor tells the backend
    /// its node key, as [`Engine::with_signer`] does (#607): the backend's
    /// receive doors (an owner-binding or a device's occurrence landing over
    /// sync, no signer in hand) re-wrap "this node's" epochs only under a
    /// known node key, and a host that hands persist a backend it opened
    /// itself never calls a door that would tell it.
    ///
    /// v62.0.0 (LF-fix2, P4) — the rule is [`node_key_to_tell`]: only a
    /// composite local signer names a node key (its identity-ref); with none,
    /// nothing is told. An identity-ref REPLACES an earlier-form value the
    /// handle holds, and is never replaced by a different identity-ref
    /// (`node_key_conflict`).
    ///
    /// The constructors stay synchronous (Edge and the pyo3 singleton call
    /// them outside a runtime), so the identity-ref is read by polling
    /// [`LocalSigner::federation_id`](crate::signing::LocalSigner::federation_id)
    /// ONCE: a software signer answers on the first poll. A signer that does
    /// not leaves the key to the lazy path the #916 doors already run
    /// ([`Self::ensure_backend_node_key`]) — never a guessed id.
    fn tell_shared_backend_its_node_key(&self) -> Result<(), EngineError> {
        #[cfg(any(feature = "postgres", feature = "sqlite"))]
        {
            let Some(local) = self.composite_local_signer() else {
                return Ok(());
            };
            let fut = std::pin::pin!(local.federation_id());
            // One poll that never wakes (`Waker::noop`, stable since 1.85).
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match std::future::Future::poll(fut, &mut cx) {
                std::task::Poll::Ready(identity_ref) => {
                    let held = self.backend_node_key_id();
                    match node_key_to_tell(held.as_deref(), &identity_ref) {
                        Ok(Some(k)) => self.set_backend_node_key_id(&k),
                        Ok(None) => {}
                        Err((held, local)) => {
                            return Err(EngineError::NodeKeyConflict { held, local })
                        }
                    }
                }
                std::task::Poll::Pending => tracing::debug!(
                    "from_shared: the signer answers asynchronously; the #916 doors derive the node key lazily"
                ),
            }
        }
        Ok(())
    }

    /// The node key the composed backend already knows, if any.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    fn backend_node_key_id(&self) -> Option<String> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::federation::FederationDirectory::node_key_id(b.as_ref())
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::federation::FederationDirectory::node_key_id(b.as_ref())
            }
        }
    }

    /// v3.4.0 (CIRISPersist#123) — opt-in constructor that composes a
    /// [`ReplicationConfig`](crate::federation::ReplicationConfig)
    /// onto a freshly-built Engine. The config governs the
    /// trust-weighted [`AdmissionGate`](crate::federation::AdmissionGate)
    /// applied to write paths and the eviction-sweeper cadence /
    /// budget. **Does not** spawn the sweeper task; sovereign Rust
    /// callers drive single passes via [`Engine::sweep_evictions_once`].
    pub async fn with_replication_config(
        signer: Arc<LocalSigner>,
        dsn: &str,
        replication_config: crate::federation::ReplicationConfig,
    ) -> Result<Self, EngineError> {
        let mut engine = Self::with_signer(signer, dsn).await?;
        engine.replication_config = Some(Arc::new(replication_config));
        Ok(engine)
    }

    /// v3.4.0 (CIRISPersist#123) — snapshot of the active replication
    /// config. Returns `None` when the Engine was constructed without
    /// one (defaults: bootstrap-permissive trust gate, sweeper off).
    pub fn replication_config(&self) -> Option<Arc<crate::federation::ReplicationConfig>> {
        self.replication_config.clone()
    }

    /// v3.4.0 (CIRISPersist#123) — variant of
    /// [`Self::with_replication_config`] for the cohabitation path
    /// (no DSN, no migrations). Consumes `self` because the field is
    /// not interior-mutable; cheap (Arc clones).
    pub fn with_replication_config_shared(
        mut self,
        cfg: Arc<crate::federation::ReplicationConfig>,
    ) -> Self {
        self.replication_config = Some(cfg);
        self
    }

    /// v6.8.0 (CIRISPersist#148) — opt-in constructor that composes a
    /// [`CacheMode`](crate::federation::CacheMode) preset onto a
    /// freshly-built Engine. The preset is folded onto the default
    /// [`ReplicationConfig`](crate::federation::ReplicationConfig) via
    /// [`CacheMode::apply_to`](crate::federation::CacheMode::apply_to)
    /// (Proxy → small budget + aggressive sweep; Cache → standard;
    /// Server → unbounded + idle sweeper).
    pub async fn with_cache_mode(
        signer: Arc<LocalSigner>,
        dsn: &str,
        mode: crate::federation::CacheMode,
    ) -> Result<Self, EngineError> {
        let cfg = mode.apply_to(crate::federation::ReplicationConfig::default());
        Self::with_replication_config(signer, dsn, cfg).await
    }

    /// v6.8.0 (CIRISPersist#149) — install / replace the disk-pressure
    /// operator config on this Engine view. Carried so the eviction
    /// sweeper's force-evict-proxy-first classification can consult the
    /// local/family predicate. Consumes `self` (Arc clones; cheap).
    pub fn with_disk_pressure_config_shared(
        mut self,
        cfg: Arc<crate::federation::DiskPressureConfig>,
    ) -> Self {
        self.disk_pressure_config = Some(cfg);
        self
    }

    /// v6.8.0 (CIRISPersist#149) — snapshot of the installed
    /// disk-pressure config, if any.
    pub fn disk_pressure_config(&self) -> Option<Arc<crate::federation::DiskPressureConfig>> {
        self.disk_pressure_config.clone()
    }

    /// v6.8.0 (CIRISPersist#149) — install the live disk-pressure
    /// snapshot receiver (fed by the background monitor loop). The
    /// proxy-accept / proxy-serve enforcement paths read it cheaply.
    /// Consumes `self` (cheap — a watch receiver clone).
    pub fn with_disk_pressure_state_shared(
        mut self,
        rx: tokio::sync::watch::Receiver<crate::federation::DiskPressureSnapshot>,
    ) -> Self {
        self.disk_pressure_state = Some(rx);
        self
    }

    /// v62.0.0 (P7-fix6) — **carry an agent key for traces** on this Engine
    /// view: a host whose Engine key is NOT its agent key (its node identity,
    /// CC 3.4.7.3 Clause A: the node key is a separate key, never a re-typed
    /// agent key) adds the agent's composite [`LocalSigner`] here, and
    /// [`Self::seal_trace`] signs the trace row with it. Selection is by the
    /// key's REGISTERED `identity_type` (its live `key:record` on this node),
    /// never by position. Consumes `self` (Arc clones; cheap).
    #[must_use]
    pub fn with_trace_signer(mut self, signer: Arc<LocalSigner>) -> Self {
        let mut all: Vec<Arc<LocalSigner>> = self.trace_signers.iter().cloned().collect();
        all.push(signer);
        self.trace_signers = Arc::from(all);
        self
    }

    /// v6.8.0 (CIRISPersist#149) — the current cached disk-pressure
    /// snapshot. When no monitor is installed on this view, returns the
    /// all-clear (`Normal`) snapshot so enforcement is a no-op.
    pub fn current_disk_pressure(&self) -> crate::federation::DiskPressureSnapshot {
        match &self.disk_pressure_state {
            Some(rx) => *rx.borrow(),
            None => crate::federation::DiskPressureSnapshot::normal(),
        }
    }

    /// v22.0.0 (CIRISPersist#543 / AV-77) — declare THIS NODE'S OWN key id on
    /// the underlying backend, which is what activates the peer de-admission
    /// gate ([`crate::federation::admission::check_peer_deadmission`]).
    ///
    /// # Why this accessor has to exist
    ///
    /// AV-77 shipped the gate wired at all three backends and proven by a
    /// `{gate} × {backend}` witness matrix — and **unreachable by any host.**
    /// `set_self_key_id` lived only on the concrete backend types and had no
    /// caller outside the test modules, so an embedder holding an [`Engine`]
    /// (or reaching persist through the PyO3 FFI, which is how CIRISEdge and
    /// CIRISServer reach it) could not turn the gate on at all. A sanction
    /// nobody can enable is not a sanction.
    ///
    /// That is the "accepted but not projected" class this repo has hit before
    /// (v17.0.0 / CIRISPersist#444, the signed route table that was admitted
    /// and then never surfaced). A gate is not shipped when its code path
    /// exists; it is shipped when a host can reach it.
    ///
    /// # Semantics
    ///
    /// `None` clears the declaration and the gate goes dormant — a node that
    /// does not know its own identity cannot evaluate its own de-admissions,
    /// which is fail-open **by construction and deliberately**: de-admission
    /// is a judgement this node authored, so absent that identity there is no
    /// judgement to enforce, and refusing everything would be an outage rather
    /// than a gate. Set it to the node's federation key id at startup.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn set_self_key_id(&self, key_id: Option<String>) {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.set_self_key_id(key_id),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.set_self_key_id(key_id),
        }
    }

    /// v22.0.0 (CIRISPersist#543 / AV-77) — this node's declared own key id,
    /// or `None` when the host has not declared one (gate dormant).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    #[must_use]
    pub fn self_key_id(&self) -> Option<String> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.self_key_id(),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.self_key_id(),
        }
    }

    /// v44.8.0 (CIRISPersist#866 C3, `FSD/CONTEXTUAL_INTEGRITY_ENVELOPE.md`
    /// §5.7) — **the consent expiry sweep**: record every lapsed
    /// `consent:state:granted` (its `expires_at` or its `retain:<window>`
    /// passed) as a `consent:state:expired` row signed by this node, carrying
    /// `consent_supersedes` naming the grant and asserted AT the lapse. See
    /// [`crate::federation::consent_expiry`]. Idempotent; `now` is a parameter
    /// so a pass can be replayed. Nothing is deleted.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn run_consent_expiry_sweep(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::consent_expiry::ConsentExpirySweepReport, crate::federation::Error>
    {
        let dir = self.federation_directory();
        crate::federation::consent_expiry::run_consent_expiry_sweep(
            &*dir,
            now,
            |input| async move {
                self.emit_attestation_self(input)
                    .await
                    // VD-step2b: this verb still answers the row id alone.
                    .map(
                        crate::federation::edition2::second_signer_voice::VoiceOutcome::into_row_id,
                    )
            },
        )
        .await
    }

    /// v24.2.0 (CIRISPersist#564 stage 1) — **is this CEG object load-bearing
    /// on THIS node?**
    ///
    /// The host handle for
    /// [`crate::federation::load_bearing::is_load_bearing`]. An object is load
    /// bearing iff removing our copy would change an answer this node can give;
    /// the verdict is a derivation trace, never a bare bool, and an undeclared
    /// family resolves fail-secure
    /// [`Unknown`](crate::federation::load_bearing::LoadBearing::Unknown).
    ///
    /// Exposed here because a capability no host can call is not shipped —
    /// the AV-77 lesson, and the reason #563's three unwired primitives
    /// (`sweep_consent_decay_once`, `seed_accord_family`,
    /// `repair_stranded_scope_backlog`) were worth filing on their own.
    ///
    /// **Read-only.** It releases, evicts and mutates NOTHING, and a `No` is
    /// not a licence to drop anything: release needs #564 stage 2's
    /// `anti_entropy_satisfied` conjunct, which does not exist yet.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn is_load_bearing(
        &self,
        object: crate::federation::load_bearing::ObjectRef,
    ) -> Result<crate::federation::load_bearing::LoadBearing, crate::federation::Error> {
        let dir = self.federation_directory();
        crate::federation::load_bearing::is_load_bearing(&*dir, object).await
    }

    /// CIRISPersist#564 stage 2 — **may this node release its copy of
    /// `object`?**
    ///
    /// The host handle for
    /// [`crate::federation::load_bearing::may_release_copy`]:
    /// `is_load_bearing(X) == No ∧ anti_entropy_satisfied(X)`. Both halves,
    /// never one — dropping a copy that has nowhere else to live is data loss
    /// wearing a GC costume, so a `No` from the reachability half alone is not
    /// permission.
    ///
    /// **Read-only, and today the answer is always
    /// [`MayRelease::No`](crate::federation::load_bearing::MayRelease::No).**
    /// Persist cannot verify that any object resides elsewhere — it has no
    /// peer transport, its replication surface is inbound-apply plus
    /// outbound-pull, and nothing records a peer acknowledging a holding — so
    /// the second conjunct is structurally unsatisfiable here. That is the
    /// fail-secure posture, not a stub: closing it needs an acknowledgment
    /// plane written by the layer that talks to peers.
    ///
    /// Exposed for the same reason as
    /// [`Self::is_load_bearing`] — a predicate no host can call is not
    /// shipped (AV-77).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn may_release_copy(
        &self,
        object: crate::federation::load_bearing::ObjectRef,
    ) -> Result<crate::federation::load_bearing::MayRelease, crate::federation::Error> {
        let dir = self.federation_directory();
        crate::federation::load_bearing::may_release_copy(&*dir, object).await
    }

    /// v3.4.0 (CIRISPersist#123) — install / clear the trust-weighted
    /// admission gate on the Engine's underlying storage backend. The
    /// four write paths consult this gate BEFORE any DB work.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn set_admission_gate(&self, gate: Option<crate::federation::AdmissionGate>) {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.set_admission_gate(gate),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.set_admission_gate(gate),
        }
    }

    /// v3.5.1 (CIRISPersist#129) — extract a clone of the inner
    /// `Arc<dyn TrustScoring>` from the currently-installed admission
    /// gate. Returns `None` when no gate is configured (the bootstrap-
    /// permissive default).
    ///
    /// CIRISEdge `init_edge_runtime` (cohabitation) consumes this for
    /// the v0.19.x trust short-circuit auto-derivation — non-cohab
    /// `EdgeBuilder` callers wire `Arc<dyn TrustScoring>` directly,
    /// but cohabitation needs to pull it out of the live persist
    /// engine.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn trust_scoring(&self) -> Option<std::sync::Arc<dyn crate::federation::TrustScoring>> {
        let gate = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.admission_gate(),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.admission_gate(),
        };
        gate.map(|g| g.scoring_arc())
    }

    /// v3.4.0 (CIRISPersist#123) — backend-dispatched candidate fetch.
    /// Per-backend ranking strategy:
    /// - PG ranks by full decay-weighted score in SQL.
    /// - SQLite ranks by the monotone composite bound; the caller
    ///   re-ranks in Rust by full score.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn sweep_candidates_batch(
        &self,
        cfg: &crate::federation::ReplicationConfig,
    ) -> Result<Vec<crate::federation::EvictionCandidate>, crate::federation::BlobError> {
        let limit = crate::federation::DEFAULT_SWEEP_BATCH;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                b.sweep_candidates(limit, cfg.eviction_decay_half_life_days)
                    .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                let _ = cfg; // SQLite computes the score Rust-side; cfg unused at SQL layer.
                b.sweep_candidates(limit).await
            }
        }
    }

    /// v62.0.0 (slice D, readiness P11) — **open an encrypted key/value store
    /// in its own database file, keyed by a root the CALLER supplies.**
    ///
    /// The node shape of [`open_mls_state`](Self::open_mls_state): on a WASM
    /// node the key root comes from the host's seal (`ciris:node/seal`
    /// `unwrap`, or a WebAuthn PRF output), never from a file persist reads
    /// or an environment variable. `passphrase` is that root; persist
    /// derives the store's keys from it (HKDF-SHA3-256, as
    /// [`XChaChaKvStore::open`](crate::encrypted_kv::XChaChaKvStore::open))
    /// and keeps no copy. A wrong root is
    /// [`KVError::WrongPassphrase`](crate::encrypted_kv::KVError::WrongPassphrase).
    ///
    /// `path` must name a database OTHER than this Engine's: on the browser
    /// host (OPFS `opfs-sahpool`) two connections to one database do not
    /// coordinate locks, and the Engine's writer holds it exclusively, so the
    /// store is its own file (its own sahpool slot). The Engine's own file is
    /// refused ([`KVError::InvalidArgument`](crate::encrypted_kv::KVError::InvalidArgument),
    /// `encrypted_kv_shares_the_engine_database`) before anything opens. The
    /// open runs through the host's blocking dispatch (inline on a
    /// single-thread node). Native behaviour of every existing opener is
    /// unchanged.
    #[cfg(feature = "encrypted-kv")]
    pub async fn open_encrypted_kv(
        &self,
        path: impl AsRef<std::path::Path>,
        passphrase: zeroize::Zeroizing<Vec<u8>>,
    ) -> Result<crate::encrypted_kv::XChaChaKvStore, crate::encrypted_kv::KVError> {
        use crate::encrypted_kv::{KVError, XChaChaKvStore};
        let path = path.as_ref().to_path_buf();
        if let Some(own) = self.sqlite_main_database_file().await {
            if crate::encrypted_kv::same_database_file(&own, &path) {
                return Err(KVError::InvalidArgument(format!(
                    "encrypted_kv_shares_the_engine_database: {} is this Engine's own \
                     database; an encrypted key/value store is its own file",
                    path.display()
                )));
            }
        }
        crate::host::rt::dispatch_blocking(move || XChaChaKvStore::open(&path, &passphrase)).await
    }

    /// The main database file of a sqlite-backed Engine (`PRAGMA
    /// database_list`), or `None` for an in-memory database or another
    /// backend.
    #[cfg(feature = "encrypted-kv")]
    async fn sqlite_main_database_file(&self) -> Option<std::path::PathBuf> {
        match &self.backend {
            BackendDispatch::Sqlite(b) => b
                .read(|conn| {
                    conn.query_row(
                        "SELECT file FROM pragma_database_list WHERE name = 'main'",
                        [],
                        |r| r.get::<_, String>(0),
                    )
                    .ok()
                })
                .await
                .filter(|f| !f.is_empty())
                .map(std::path::PathBuf::from),
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(_) => None,
        }
    }

    /// v50.0.0 (CIRISPersist#920, `FSD/SECOND_DEVICE.md` §2) — **open the
    /// durable MLS-state store at `path`, keyed from the root the content
    /// master resolves to on this host**, and report which.
    ///
    /// The key is HKDF(root, [`MLS_STATE_CONTEXT`](crate::encrypted_kv::MLS_STATE_CONTEXT))
    /// where the root is named by the persisted `federation_content_master`
    /// row: the hardware-sealed seed (`key_kind='hardware'`) or the persisted
    /// software content master (`key_kind='software'`). **The row wins**
    /// (`BLOB_ENCRYPTION_AT_REST.md` §10.2): a store created on a software
    /// host keeps opening after a TPM appears. A node with no row yet gets
    /// one here, exactly as its first encrypted blob write would create it —
    /// the MLS store is content at rest. There is no seed file and no third
    /// root. A v49 store (keyed from the hardware seed whatever the row) under
    /// a software row still opens, reported `Hardware` with a
    /// `legacy-v49-hardware-keyed-under-software-row` descriptor and not
    /// re-keyed — see `XChaChaKvStore::open_mls_state_from_row`.
    ///
    /// Returns the store and its [`MlsStateCustody`](crate::encrypted_kv::MlsStateCustody)
    /// (`Hardware` | `Software` plus a descriptor) so the host logs the class
    /// by name. [`KVError::HardwareCustodyUnavailable`](crate::encrypted_kv::KVError::HardwareCustodyUnavailable)
    /// is §11.7 only: the row says hardware and the seed is unreachable;
    /// nothing is written and nothing is minted. A failure to load the row
    /// is `KVError::Backend`.
    ///
    /// **Clean break:** replaces v49's `XChaChaKvStore::open_mls_state(path)`,
    /// which asked the hardware seed only and so could only refuse on a
    /// software host.
    #[cfg(feature = "encrypted-kv")]
    pub async fn open_mls_state(
        &self,
        path: impl AsRef<std::path::Path>,
    ) -> Result<
        (
            crate::encrypted_kv::XChaChaKvStore,
            crate::encrypted_kv::MlsStateCustody,
        ),
        crate::encrypted_kv::KVError,
    > {
        self.open_mls_state_with(path, crate::encrypted_kv::hardware_mls_state_key)
            .await
    }

    /// [`open_mls_state`](Self::open_mls_state) over a supplied hardware
    /// derivation, so the Engine-level witnesses (I187) can drive the
    /// hardware and v49-compat arms over the storage double.
    #[cfg(feature = "encrypted-kv")]
    pub(crate) async fn open_mls_state_with(
        &self,
        path: impl AsRef<std::path::Path>,
        hardware: impl FnOnce(bool) -> crate::encrypted_kv::HardwareRootResult + Send + 'static,
    ) -> Result<
        (
            crate::encrypted_kv::XChaChaKvStore,
            crate::encrypted_kv::MlsStateCustody,
        ),
        crate::encrypted_kv::KVError,
    > {
        use crate::encrypted_kv::{KVError, XChaChaKvStore};
        use crate::federation::BlobStorage as _;
        // The row init's own derivation runs on the blocking pool inside
        // the backend (§11.8).
        let row = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.load_or_init_content_master_row().await,
            BackendDispatch::Sqlite(b) => b.load_or_init_content_master_row().await,
        }
        .map_err(|e| KVError::Backend(format!("content master row: {e}")))?;
        let path = path.as_ref().to_path_buf();
        // TPM + filesystem I/O off the async workers — through sqlite's
        // dispatcher (`encrypted-kv` implies `sqlite`), so it runs inline
        // rather than panicking when no tokio runtime is current (#158).
        crate::host::rt::dispatch_blocking(move || {
            XChaChaKvStore::open_mls_state_from_row(
                path,
                &row.key_kind,
                row.master_key_b64.as_ref().map(|b64| b64.as_str()),
                &row.descriptor,
                hardware,
            )
        })
        .await
    }

    /// v3.4.0 (CIRISPersist#123) — delete one blob row by SHA from
    /// the underlying backend.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn delete_blob(&self, sha256: &[u8; 32]) -> Result<bool, crate::federation::BlobError> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.delete_blob(sha256).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.delete_blob(sha256).await,
        }
    }

    /// v7.0.0 (CIRISPersist#222) — GDPR Art. 17 / DSAR **full erasure**
    /// of an agent's trace corpus, keyed on `agent_id_hash` alone (all
    /// signing keys).
    ///
    /// v58.0.0 (CIRISPersist#1094 item 2; CC 4.5.3, CLM-erasure-subject-route)
    /// — in one atomic transaction the backend hard-deletes the agent's
    /// `trace_events` + `trace_llm_calls`, tombstones pre-v57 silo detections
    /// in place (V080), and erases each row-backed `detection:*` row about the
    /// agent under its PRODUCER's rule-1 `withdraws` (the controller
    /// withdrawing its own row on the subject's request — no subject path
    /// reaches an adverse row): the withdraws is the detector's local-tier
    /// row, signature deferred to the crossing as the detection's own is, and
    /// each erased row leaves a tombstone citing it that is served to peers. A
    /// row whose producer key the host does not hold is refused with a reason
    /// (`ErasureSummary::detection_rows_refused`, GDPR Art. 17(3)). The
    /// `hard_case:trace_erasure` row names nobody. Returns an
    /// [`ErasureSummary`](crate::store::types::ErasureSummary) with the
    /// per-table counts.
    ///
    /// **Idempotent**: a second call returns all-zero counts (`Ok`); a
    /// not-found is never an error. Persist owns the atomic substrate
    /// erasure; the caller (CIRISServer's absorbed-lens slice) owns the
    /// DSAR-request authority + signature verification.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn delete_traces_for_agent_id_hash(
        &self,
        agent_id_hash: &str,
    ) -> Result<crate::store::types::ErasureSummary, crate::store::Error> {
        use crate::store::Backend;
        // v62.0.0 (v62 P8; CC 4.5.3) — the same authority, a new form: this
        // node, the PRODUCER of the detection rows its own key signed, states
        // its rule-1 withdraws of each as an edition-2 statement first; the
        // door then cites them. Rows another producer signed are refused with
        // reason until that producer states theirs.
        if let Ok(_signer) = self.composite_signer("dsar_erasure") {}
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.delete_traces_for_agent_id_hash(agent_id_hash).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.delete_traces_for_agent_id_hash(agent_id_hash).await,
        }
    }

    // ─── v8.0.0 — fountain content primitive (CIRISPersist#227) ─────

    /// v8.0.0 (CIRISPersist#227) — admit a fountain-coded content unit
    /// (manifest + N+K symbols). v62.0.0 (F0-cp6d): NODE-LOCAL — the
    /// manifest must be this node's own (`pqc_key_id` = its identity); a
    /// peer's is refused `fountain_manifest_not_cc_object`. Then the
    /// structure and per-symbol SHA-256 auth; on any failure NOTHING is
    /// written. Dispatches to the backend's
    /// [`Backend::put_fountain_content`](crate::store::Backend::put_fountain_content).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_fountain_content(
        &self,
        manifest: &crate::fountain::FountainManifestV1,
        symbols: &[crate::fountain::FountainSymbolV1],
    ) -> Result<(), crate::store::Error> {
        use crate::store::Backend;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.put_fountain_content(manifest, symbols).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.put_fountain_content(manifest, symbols).await,
        }
    }

    /// v8.0.0 (CIRISPersist#227) — typed degraded read of a fountain
    /// content unit. `Ok(None)` when no manifest exists. Dispatches to
    /// [`Backend::get_fountain_content`](crate::store::Backend::get_fountain_content).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn get_fountain_content(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<Option<crate::fountain::FountainContent>, crate::store::Error> {
        use crate::store::Backend;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.get_fountain_content(content_id, corpus_kind).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.get_fountain_content(content_id, corpus_kind).await,
        }
    }

    /// #227 — list the fountain-coded content a **publisher** holds (filtered
    /// to `pqc_key_id = publisher_key_id`), as
    /// [`FountainHeldMeta`](crate::fountain::FountainHeldMeta): the manifest
    /// essentials + the current degradation state (`held_symbols` vs
    /// `min_viable_symbols` ⇒ `recoverable`), so a publisher can watch their
    /// content fade (#227) without fetching symbol bytes.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn list_held_fountain_content(
        &self,
        publisher_key_id: &str,
    ) -> Result<Vec<crate::fountain::FountainHeldMeta>, crate::store::Error> {
        use crate::store::Backend;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.list_held_fountain_content(publisher_key_id).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.list_held_fountain_content(publisher_key_id).await,
        }
    }

    /// v8.0.0 (CIRISPersist#227) — evict a content unit's symbols down to
    /// the given [`FountainTier`](crate::fountain::FountainTier) keep-
    /// count (highest `retention_priority` first). The manifest is never
    /// touched. The persist-owned eviction mechanism both the
    /// DiskPressure and the consent-decay triggers call. Returns the
    /// number of symbol rows evicted.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn evict_fountain_content_to_tier(
        &self,
        content_id: &str,
        corpus_kind: &str,
        tier: crate::fountain::FountainTier,
    ) -> Result<u64, crate::store::Error> {
        use crate::store::Backend;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                b.evict_fountain_content_to_tier(content_id, corpus_kind, tier)
                    .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                b.evict_fountain_content_to_tier(content_id, corpus_kind, tier)
                    .await
            }
        }
    }

    /// v8.1.0 (CEG 1.0-RC11 §19 / CIRISPersist#228 N5) — **revocation
    /// HardDelete**: drop ALL symbols for a withdrawn /
    /// `consent:state:revoked` content_id, leaving the manifest as
    /// `EnvelopeOnly` provenance. A separate path from
    /// [`evict_fountain_content_to_tier`](Self::evict_fountain_content_to_tier)
    /// that never consults `retention_priority` — so rarity reweight can
    /// never resurrect a revoked content (revocation overrides rarity;
    /// the §8.1.11.3 deletion-SLA always wins). Returns the symbol rows
    /// dropped.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn evict_fountain_content_hard_delete(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<u64, crate::store::Error> {
        use crate::store::Backend;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                b.evict_fountain_content_hard_delete(content_id, corpus_kind)
                    .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                b.evict_fountain_content_hard_delete(content_id, corpus_kind)
                    .await
            }
        }
    }

    /// v8.0.0 (CIRISPersist#227) — the **DiskPressure trigger**: evict a
    /// content unit to the tier the Engine's CURRENT disk-pressure
    /// snapshot maps to (#149 `PressureTier` →
    /// [`FountainTier::from_pressure`](crate::fountain::FountainTier::from_pressure)).
    /// When no disk-pressure monitor is installed on this Engine view the
    /// snapshot is `normal` ⇒ `Full` ⇒ a no-op keep-everything.
    ///
    /// The **consent-decay trigger** calls
    /// [`evict_fountain_content_to_tier`](Self::evict_fountain_content_to_tier)
    /// directly with the consent-clock's tier; FULL Consensual-Evolution
    /// stream scheduling is a documented follow-on (see CHANGELOG
    /// [8.0.0]).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn evict_fountain_content_for_disk_pressure(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<u64, crate::store::Error> {
        let snapshot = self.current_disk_pressure();
        let tier = crate::fountain::FountainTier::from_pressure(snapshot.tier);
        self.evict_fountain_content_to_tier(content_id, corpus_kind, tier)
            .await
    }

    // ─── v13.0.0 — §Q pin-INSTALL surface (CC 6.1.5.2 / CIRISPersist#370) ──

    /// v13.0.0 (CC 6.1.5.2 §Q B2/B3 / CIRISPersist#370) — **install** a
    /// signed `StorageBudgetV1` so it GOVERNS this node's capacity
    /// eviction (#356 shipped build/verify as wire-negotiation only).
    /// Three gates, in order:
    ///
    /// 1. **PQC-mandatory bound-hybrid verify at ingest, BEFORE
    ///    persistence** (CC 5.3.2.4.3.1 store-path / CC 6.1.3): the wire's
    ///    Ed25519 + ML-DSA-65 halves must verify against the owner pubkeys
    ///    — reuses
    ///    [`verify_storage_budget_wire`](crate::fountain::storage_contention::verify_storage_budget_wire).
    ///    This also re-runs the
    ///    structural validation (no `self`/`family` scope, `pin_reserve ≤
    ///    budget`, sorted + deduped lists).
    /// 2. **§Q B3 anti-rollback**: a candidate whose `revision` does not
    ///    STRICTLY supersede the installed one for the same `node_id` is
    ///    rejected with
    ///    [`StorageContentionError::RevisionRollback`](crate::fountain::storage_contention::StorageContentionError)
    ///    — enforced atomically inside the backend's conditional upsert
    ///    ([`Backend::put_installed_storage_budget`](crate::store::Backend::put_installed_storage_budget)),
    ///    so racing installs cannot roll back either.
    /// 3. Persist (V093 `storage_budget_installed`, both backends): the
    ///    signed wire VERBATIM + denormalized `revision`/`scopes`/
    ///    `pinned_class`.
    ///
    /// The installed budget is what [`Self::sweep_evictions_once`] reads to
    /// order candidates CACHE-BEFORE-PINNED (§Q B5) and to hold the
    /// `pin_reserve_bytes` floor. It is **capacity-only** state: the
    /// revocation path ([`Self::evict_fountain_content_hard_delete`])
    /// never reads it — §Q B6, pinning never defeats revocation.
    ///
    /// Returns the accepted `revision`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn install_storage_budget_v1(
        &self,
        wire_json: &str,
        ed25519_pubkey_base64: &str,
        ml_dsa_65_pubkey_base64: &str,
    ) -> Result<u64, crate::store::Error> {
        use crate::fountain::storage_contention::{
            verify_storage_budget_wire, InstalledStorageBudget, StorageContentionError,
        };
        use crate::store::Backend;
        // Gate 1 — verify at the gate; nothing persists on failure.
        verify_storage_budget_wire(wire_json, ed25519_pubkey_base64, ml_dsa_65_pubkey_base64)?;
        let budget = InstalledStorageBudget::from_wire_json(wire_json, crate::host::clock::now())?;
        // Gates 2+3 — the backend's conditional upsert IS the anti-rollback
        // check (atomic at the row).
        let written = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.put_installed_storage_budget(&budget).await?,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.put_installed_storage_budget(&budget).await?,
        };
        if !written {
            // Refused: read the incumbent revision back for the typed error
            // (best-effort — the row existed a moment ago).
            let installed = self
                .get_installed_storage_budget(&budget.node_id)
                .await?
                .map(|b| b.revision)
                .unwrap_or(budget.revision);
            return Err(StorageContentionError::RevisionRollback {
                node_id: budget.node_id,
                installed,
                candidate: budget.revision,
            }
            .into());
        }
        Ok(budget.revision)
    }

    /// #370 — read back the installed budget for `node_id` (typed).
    /// `Ok(None)` when none installed. Dispatches to
    /// [`Backend::get_installed_storage_budget`](crate::store::Backend::get_installed_storage_budget).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn get_installed_storage_budget(
        &self,
        node_id: &str,
    ) -> Result<
        Option<crate::fountain::storage_contention::InstalledStorageBudget>,
        crate::store::Error,
    > {
        use crate::store::Backend;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.get_installed_storage_budget(node_id).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.get_installed_storage_budget(node_id).await,
        }
    }

    /// #370 — the installed budget's signed wire JSON, VERBATIM as accepted
    /// (re-verifiable end-to-end with
    /// [`verify_storage_budget_wire`](crate::fountain::storage_contention::verify_storage_budget_wire)).
    /// `Ok(None)` when none installed for `node_id`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn get_installed_storage_budget_json(
        &self,
        node_id: &str,
    ) -> Result<Option<String>, crate::store::Error> {
        Ok(self
            .get_installed_storage_budget(node_id)
            .await?
            .map(|b| b.wire_json))
    }

    /// #370 (§Q B5) — every installed budget. The capacity sweep folds
    /// these into the effective `pinned_class` set + `pin_reserve_bytes`
    /// floor once per cycle.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn list_installed_storage_budgets(
        &self,
    ) -> Result<Vec<crate::fountain::storage_contention::InstalledStorageBudget>, crate::store::Error>
    {
        use crate::store::Backend;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.list_installed_storage_budgets().await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.list_installed_storage_budgets().await,
        }
    }

    /// #370 (§Q B5) — backend-dispatched pinned-consumption accounting:
    /// total `federation_blobs` bytes whose `media_type` is in the
    /// installed `pinned_class` set. Recomputed from held content (§Q:
    /// consumption accounting is edge-internal, never trusted from the
    /// wire).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn pinned_blob_bytes(
        &self,
        media_types: &[String],
    ) -> Result<u64, crate::federation::BlobError> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.pinned_blob_bytes(media_types).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.pinned_blob_bytes(media_types).await,
        }
    }

    // ─── v8.3.0 — §19.7 inter-object aggregation (CIRISPersist#230) ──

    /// v8.3.0 (CEG 1.0-RC12 §19.7 / CIRISPersist#230) — admit an aggregate
    /// composite (a `FountainContentV1`) + record its §19.7 aggregation
    /// provenance in ONE transaction. The composite reuses the EXISTING
    /// #225 hybrid-manifest admit gate (classical-only REJECTED, hard cut);
    /// verify-before-mutation means nothing is written if the composite
    /// admit fails. `agg.aggregation_meta` is stored OPAQUE (persist never
    /// parses it — the §19.7 wire-shape firewall) and `agg.member_commitment`
    /// is stored but NOT verified this cut (§19.7-freeze-gated). Dispatches
    /// to [`Backend::put_aggregated_tier`](crate::store::Backend::put_aggregated_tier).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_aggregated_tier(
        &self,
        manifest: &crate::fountain::FountainManifestV1,
        symbols: &[crate::fountain::FountainSymbolV1],
        agg: &crate::fountain::AggregationMetaV1,
        aggregated_at_unix_ms: i64,
    ) -> Result<(), crate::store::Error> {
        use crate::store::Backend;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                b.put_aggregated_tier(manifest, symbols, agg, aggregated_at_unix_ms)
                    .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                b.put_aggregated_tier(manifest, symbols, agg, aggregated_at_unix_ms)
                    .await
            }
        }
    }

    /// v8.3.0 (CIRISPersist#230) — read a composite's aggregation record
    /// (opaque `aggregation_meta` as bytes). `Ok(None)` when none. The
    /// O(log T) pyramid-walk point read. Dispatches to
    /// [`Backend::get_aggregation`](crate::store::Backend::get_aggregation).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn get_aggregation(
        &self,
        aggregate_content_id: &str,
    ) -> Result<Option<crate::fountain::AggregationRecordV1>, crate::store::Error> {
        use crate::store::Backend;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.get_aggregation(aggregate_content_id).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.get_aggregation(aggregate_content_id).await,
        }
    }

    /// v8.3.0 (CIRISPersist#230) — list the aggregation records at a
    /// pyramid `level`, ordered by recency then id, capped at `limit` —
    /// the level-walk for the O(log T) forever-memory navigation.
    /// Dispatches to
    /// [`Backend::list_aggregations_at_level`](crate::store::Backend::list_aggregations_at_level).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn list_aggregations_at_level(
        &self,
        level: i64,
        limit: i64,
    ) -> Result<Vec<crate::fountain::AggregationRecordV1>, crate::store::Error> {
        use crate::store::Backend;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.list_aggregations_at_level(level, limit).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.list_aggregations_at_level(level, limit).await,
        }
    }

    /// v8.4.0 (CEG 1.0-RC14 §19.7 / CIRISPersist#230) — **descent
    /// orchestration** for a completed fold, gated on §19.7.1.1 descent
    /// integrity. After N sources fold into the `aggregate_content_id`
    /// composite, each source's gist lives BELOW the noise floor (its detail
    /// is now in the composite). The descent is driven by the canonical
    /// §19.7.3 verdict and the §19.7.1.1 member-commitment gate:
    ///
    /// 1. **Descent-integrity gate (§19.7.1.1).** Load the stored aggregation
    ///    record for `aggregate_content_id` and call
    ///    [`verify_member_commitment`](crate::fountain::verify_member_commitment)
    ///    over the caller-supplied source content_ids: the provided source set
    ///    MUST re-derive the committed `member_commitment` byte-for-byte. A
    ///    forged member set (one that does not match the commitment) is
    ///    REJECTED — it cannot drive eviction. Sources are then descended in
    ///    the canonical
    ///    [`descend_order`](crate::fountain::descend_order).
    /// 2. **Verdict (§19.7.3).** The per-source step is the canonical
    ///    [`ejection_verdict`](crate::fountain::ejection_verdict)`(consent,
    ///    under_capacity_pressure)`: `Withdrawn → EjectHardDelete` (the §19.3
    ///    N5 fastest descent, never tier-shed), capacity pressure →
    ///    `EjectToTier` (degrade to `target_tier`), else `Keep` (no-op). For a
    ///    tier-shed, `target_tier = None`/`Full` is a no-op `Keep`.
    ///
    /// The composite (the collective blur) is NEVER touched — **descent does
    /// not terminate at zero**. Returns total symbol rows evicted across all
    /// sources. Reconciles with the v8.2.0
    /// [`evict_fountain_content_by_consent`](Self::evict_fountain_content_by_consent)
    /// path: both route a revoked subject to the hard-delete primitive (no
    /// double logic — the verdict decides).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn descend_aggregated_sources(
        &self,
        aggregate_content_id: &str,
        sources: &[(String, String)],
        consent: ciris_verify_core::substrate::ConsentState,
        under_capacity_pressure: bool,
        target_tier: Option<crate::fountain::FountainTier>,
    ) -> Result<u64, crate::store::Error> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::fountain::descend_aggregated_sources_on_backend(
                    b.as_ref(),
                    aggregate_content_id,
                    sources,
                    consent,
                    under_capacity_pressure,
                    target_tier,
                )
                .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::fountain::descend_aggregated_sources_on_backend(
                    b.as_ref(),
                    aggregate_content_id,
                    sources,
                    consent,
                    under_capacity_pressure,
                    target_tier,
                )
                .await
            }
        }
    }

    /// v8.6.0 (§19.7.3 / verify v5.11.0 / CEG RC16) — execute an
    /// [`EjectAggregatedTierOnly`](crate::fountain::EjectionAction::EjectAggregatedTierOnly):
    /// shed **exactly one** pyramid stratum — the tier-`tier`
    /// `content_aggregation` composite — leaving BOTH the finer (lower-level)
    /// AND coarser (higher-level) composites intact. The tier-granular form of
    /// `EjectToTier`.
    ///
    /// `aggregate_content_id` names the tier-`tier` composite; its stored
    /// `aggregation_level` MUST equal `tier` or NOTHING is shed (`Ok(0)`).
    /// Mechanically hard-deletes that ONE composite's symbols (its manifest
    /// survives as `EnvelopeOnly` provenance) via
    /// [`evict_aggregated_tier_on_backend`](crate::fountain::evict_aggregated_tier_on_backend).
    /// Composites at other levels are separate rows and are never touched.
    /// Composes with hard-delete: an unknown / already-erased stratum is a
    /// no-op — this never resurrects erased content. Returns the symbol rows
    /// shed.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn evict_aggregated_tier(
        &self,
        aggregate_content_id: &str,
        tier: u32,
    ) -> Result<u64, crate::store::Error> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::fountain::evict_aggregated_tier_on_backend(
                    b.as_ref(),
                    aggregate_content_id,
                    tier,
                )
                .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::fountain::evict_aggregated_tier_on_backend(
                    b.as_ref(),
                    aggregate_content_id,
                    tier,
                )
                .await
            }
        }
    }

    /// v3.4.0 (CIRISPersist#123) — total bytes currently held by
    /// `federation_blobs`. Feeds the eviction-sweeper watermark.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn federation_blob_bytes(&self) -> Result<u64, crate::federation::BlobError> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                let client = b
                    .checkout()
                    .await
                    .map_err(|e| crate::federation::BlobError::Backend(format!("pool get: {e}")))?;
                let row = client
                    .query_one(
                        "SELECT COALESCE(SUM(size_bytes), 0)::BIGINT AS total \
                         FROM cirislens.federation_blobs",
                        &[],
                    )
                    .await
                    .map_err(|e| {
                        crate::federation::BlobError::Backend(format!("federation_blob_bytes: {e}"))
                    })?;
                let total: i64 = row.get("total");
                Ok(u64::try_from(total).unwrap_or(0))
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                let conn = b.conn_handle();
                let total = (move || -> Result<i64, rusqlite::Error> {
                    let conn = conn.lock();
                    conn.query_row(
                        "SELECT COALESCE(SUM(size_bytes), 0) FROM federation_blobs",
                        [],
                        |r| r.get::<_, i64>(0),
                    )
                })()
                .map_err(|e| {
                    crate::federation::BlobError::Backend(format!("federation_blob_bytes: {e}"))
                })?;
                Ok(u64::try_from(total).unwrap_or(0))
            }
        }
    }

    /// v62.0.0 (v62 P8; CC 2.6.1) — **this engine's composite signature**
    /// (ML-DSA-65 ‖ Ed25519, one atomic signature) over `message`, which
    /// for a statement is its COSE `Sig_structure`. The edition-2 successor
    /// of [`Self::sign_composite`].
    ///
    /// # Errors
    /// [`SignError::LocalSignerUnavailable`] without a local signer;
    /// [`SignError::LocalSigner`] (`PqcNotConfigured`) without its ML-DSA-65
    /// half.
    pub async fn sign_composite(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let local = self
            .local_signer
            .as_ref()
            .ok_or(SignError::LocalSignerUnavailable)?;
        Ok(local.sign_composite(message).await?)
    }

    /// v62.0.0 (F0-cp8; CC 2.6.1.7) — **this engine's composite signature
    /// over a host artefact in a registered signing domain**: ONE composite
    /// over [`domain_preimage`](crate::federation::edition2::signing_domain::domain_preimage)`(domain, message)`,
    /// the form
    /// [`verify_domain_composite_via_directory`](crate::federation::edition2::signing_domain::verify_domain_composite_via_directory)
    /// admits under this engine's identity-ref.
    ///
    /// # Errors
    /// As [`Self::sign_composite`].
    pub async fn sign_domain(
        &self,
        domain: crate::federation::edition2::signing_domain::SigningDomain,
        message: &[u8],
    ) -> Result<Vec<u8>, SignError> {
        self.sign_composite(
            &crate::federation::edition2::signing_domain::domain_preimage(domain, message),
        )
        .await
    }

    /// v62.0.0 (v62 P8) — **sign a drafted statement** with this engine's
    /// composite key: the `COSE_Sign1` statement over the draft's
    /// `sig_structure` ([`crate::federation::edition2::emit::Draft`]), ready
    /// for the statement door. The draft must name this engine's key (its
    /// protected header carries the signer); a draft for another key yields a
    /// statement the door refuses (`kid_not_of_iss` / signature invalid).
    ///
    /// # Errors
    /// As [`Self::sign_composite`].
    pub async fn sign_draft(
        &self,
        draft: &crate::federation::edition2::emit::Draft,
    ) -> Result<Vec<u8>, SignError> {
        let sig = self.sign_composite(&draft.sig_structure).await?;
        Ok(draft.assemble(sig))
    }

    /// v62.0.4 (CC 2.6.1.10) — **sign a blind draft** with this engine's
    /// composite key: the statement over the draft's `sig_structure`
    /// PRESENTING its disclosures in `sd_claims`
    /// ([`crate::federation::erasable::BlindDraft::assemble`]). This is the
    /// statement to put through the door, which keeps the set and stores the
    /// statement bare; a blind draft signed as its inner draft
    /// ([`Self::sign_draft`]) loses the set, and nobody holds it.
    ///
    /// # Errors
    /// As [`Self::sign_composite`].
    pub async fn sign_blind_draft(
        &self,
        blind: &crate::federation::erasable::BlindDraft,
    ) -> Result<Vec<u8>, SignError> {
        let sig = self.sign_composite(blind.sig_structure()).await?;
        Ok(blind.assemble(sig))
    }

    /// v9.3.0 (CIRISPersist#247) — the local signer's **registered
    /// (derived) federation key_id**: `derive_key_id(<keystore alias>,
    /// <ed25519 pubkey>)` = `"<label>-<fingerprint>"`.
    ///
    /// This is the value that FKs to `federation_keys(key_id)` after
    /// CIRISVerify FSD-003 — distinct from the keystore alias
    /// ([`HardwareSigner::current_alias`](ciris_keyring::HardwareSigner::current_alias),
    /// the `derive_key_id` *input*). Every federation-tier emit
    /// ([`Self::attestation_promote`]'s `scrub_key_id`,
    /// [`Self::emit_attestation`]'s attester/scrub) must use this, NOT the
    /// alias — using the alias FK-violates on any node whose alias ≠
    /// derived id (i.e. every real node — CIRISPersist#247).
    ///
    /// Reaches the Ed25519 pubkey through the composed
    /// `Arc<dyn HardwareSigner>` (`self.signer.public_key()`), so it works
    /// uniformly for software ([`Self::with_signer`]) and hardware
    /// ([`Self::with_hardware_signer_hybrid`]) engines alike — the alias
    /// is [`HardwareSigner::current_alias`].
    ///
    /// v62.0.0 (JSON-cut slice B) — on an engine that holds a composite
    /// signer ([`Self::composite_signer`]) this is the composite key's
    /// **identity-ref** (`urn:ietf:params:oauth:ckt:sha-256:…`, RFC 9679):
    /// the `iss` every edition-2 statement this node produces carries, and the
    /// key id its `key:record` projects under. A classical-only engine keeps
    /// the earlier derived id; it produces nothing on the mesh.
    pub async fn local_derived_key_id(&self) -> Result<String, SignError> {
        if let Some(local) = self.composite_local_signer() {
            // Reads (and memoizes on the signer) its identity-ref.
            return Ok(local.federation_id().await);
        }
        crate::signing::federation_key_id_of(&*self.signer).await
    }

    /// v62 — **the pen of this engine's own composite key** (`kid` its
    /// thumbprint, `iss` its identity-ref): the signer a draft from
    /// [`crate::ask::produce`] is made for when the node itself speaks.
    ///
    /// # Errors
    /// `composite_signing_unavailable` (`producer` names the caller).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn own_pen(
        &self,
        producer: &str,
    ) -> Result<crate::ask::produce::Pen, crate::federation::Error> {
        let signer = self.composite_signer(producer)?;
        let (kid, iss) = crate::federation::edition2::produce::signer_identity(signer)
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("{producer}: {e}")))?;
        Ok(crate::ask::produce::Pen { kid, iss })
    }

    /// v62 — does the crate conclude an owner binding of `agent`? (A held
    /// owner-binding row of the agent that `ask::seats::row_concluded` reads
    /// as counted.)
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn agent_is_owned(
        directory: &dyn crate::federation::FederationDirectory,
        agent: &str,
    ) -> Result<bool, crate::federation::Error> {
        let set = crate::ask::hello::owner_binding_set(
            directory,
            agent,
            &std::collections::BTreeSet::new(),
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("agent_is_owned: {e}")))?;
        for b in &set.bindings {
            if crate::ask::seats::row_concluded(directory, b)
                .await
                .map_err(|e| crate::federation::Error::Backend(format!("agent_is_owned: {e}")))?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// v62 — put one signed statement through the statement door and read the
    /// row's state back.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn put_and_status(
        &self,
        statement: &[u8],
    ) -> Result<
        (
            crate::federation::edition2::ingest::StatementOutcome,
            crate::federation::edition2::second_signer_voice::VoiceOutcome,
        ),
        crate::federation::Error,
    > {
        let directory = self.federation_directory();
        let outcome = crate::federation::edition2::ingest::put_statement(
            directory.as_ref(),
            statement,
            None,
            crate::federation::edition2::ingest::INGEST_TIER,
        )
        .await?;
        self.after_admission(
            statement,
            crate::ask::disclosures::Presenter::Local,
            Steps::DISCLOSURES,
        )
        .await;
        let status = crate::federation::edition2::second_signer_voice::outcome_of(
            directory.as_ref(),
            &outcome,
        )
        .await?;
        Ok((outcome, status))
    }

    /// The local signer when it can sign a composite (its PQC half is
    /// configured).
    fn composite_local_signer(&self) -> Option<&crate::signing::LocalSigner> {
        self.local_signer
            .as_deref()
            .filter(|l| l.pqc_signer().is_some())
    }

    /// v62.0.0 (JSON-cut slice B) — **this engine's composite signer**, the
    /// one key every edition-2 statement it produces is signed with (CC
    /// 2.6.1.7: composite signatures only).
    ///
    /// # Errors
    /// `composite_signing_unavailable` (`InvalidArgument`, Python
    /// `ValueError`) for an engine with no local signer, or one without its
    /// ML-DSA-65 half: a classical-only engine refuses to produce.
    pub fn composite_signer(
        &self,
        producer: &str,
    ) -> Result<&crate::signing::LocalSigner, crate::federation::Error> {
        use crate::federation::edition2::emit::composite_signing_unavailable;
        match self.local_signer.as_deref() {
            None => Err(composite_signing_unavailable(producer, "no local signer")),
            Some(l) if l.pqc_signer().is_none() => Err(composite_signing_unavailable(
                producer,
                "the local signer has no ML-DSA-65 half",
            )),
            Some(l) => Ok(l),
        }
    }

    /// v62.0.0 (JSON-cut slice B) — **register THIS engine's own key on the
    /// clean mesh**: a self-signed `key:record` statement (CC 2.4.1.1) of the
    /// engine's composite key, admitted through the statement door. Returns
    /// the key's **identity-ref** (= [`Self::local_derived_key_id`]), which
    /// the caller threads back as the attester of its emits.
    ///
    /// - `identity_type` is the identity SET, comma-separated (`"node"`,
    ///   `"steward,witness"`); CC 2.4.1.1's set rules are the door's.
    /// - `valid_until`: a `node` / `agent` record ends at most 365 days out;
    ///   with none, persist writes that end. A `user` / `accord_holder`
    ///   record carries none.
    /// - `attestation_evidence`: the optional `{hardware_class, pq_custody,
    ///   chain}` the record carries (the chain as hex DER, leaf first).
    ///
    /// There are no `roles`, no caller `identity_ref` and no
    /// `registration_envelope`: the record's identity is its key, and `act`
    /// is derived by the reader, never a payload member.
    ///
    /// A RESTART re-registers the same key (CIRISPersist#1146): when a held
    /// self-signed record of this key already states this identity set and
    /// evidence, and (with no `valid_until` asked) still has more than 30
    /// days to run, nothing is signed and the held record stands.
    ///
    /// # Errors
    /// `composite_signing_unavailable` on a classical-only engine; the
    /// door's refusals (`key_record_out_of_window`, a mixed identity set).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn register_self_federation_key(
        &self,
        identity_type: &str,
        valid_until: Option<chrono::DateTime<chrono::Utc>>,
        attestation_evidence: Option<serde_json::Value>,
    ) -> Result<String, crate::federation::Error> {
        use crate::federation::edition2::emit::{
            key_record_statement_draft, produce_error, self_key_record_payload,
        };
        use ciris_verify_core::edition2::{identity_ref, thumbprint};

        const PRODUCER: &str = "register_self_federation_key";
        const RENEW_BEFORE_MS: u64 = 30 * 24 * 3600 * 1000;
        let signer = self.composite_signer(PRODUCER)?;
        let key = crate::federation::edition2::produce::composite_public_key(signer)
            .await
            .map_err(|e| {
                crate::federation::edition2::emit::composite_signing_unavailable(
                    PRODUCER,
                    &e.to_string(),
                )
            })?;
        let kid = thumbprint(&key);
        let iref = identity_ref(&kid);

        let roles: Vec<&str> = identity_type
            .split(',')
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .collect();
        let now_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).map_err(|_| {
            crate::federation::Error::InvalidArgument(
                "register_self: the clock is before 1970".into(),
            )
        })?;
        let must_end = roles.iter().any(|r| matches!(*r, "node" | "agent"));
        let asked_end = valid_until
            .map(|t| {
                u64::try_from(t.timestamp_millis()).map_err(|_| {
                    crate::federation::Error::InvalidArgument(
                        "register_self: valid_until is before 1970".into(),
                    )
                })
            })
            .transpose()?;
        // v62.0.0 (CE-fix1) — the one payload producer the offline ceremony
        // calls too (`crate::ceremony::key_record_draft`): the end rule and
        // the members, from the instant passed in.
        let payload = self_key_record_payload(
            &key,
            &roles,
            now_ms,
            asked_end,
            attestation_evidence.as_ref(),
        )
        .map_err(|e| produce_error(PRODUCER, e))?;

        // v61 (CIRISPersist#1146) — a restart is not a new registration.
        let dir = self.federation_directory();
        let held =
            crate::federation::edition2::ingest::held_keys_for_kid(dir.as_ref(), &kid).await?;
        let _ = held;
        // v62.0.5 — one key, one identity set. A second own record that states
        // another set does not replace the first: the two disagree and the
        // key's type reads undetermined (`ask::admit::identity_types_of` →
        // None), so every row it authors is Held. CIRISServer's split home
        // (the folded agent's engine key is "agent"; the node mints its own
        // key) relies on a mistaken re-type failing loudly, before anything
        // is signed and before the backend is told this key is the node's.
        for held_statement in dir.edition2_statements_about("key:record", &iref).await? {
            if crate::federation::edition2::ingest::statement_kid(&held_statement) != Some(kid) {
                continue;
            }
            let Some((_, p)) =
                crate::federation::edition2::liveness::statement_parts(&held_statement)
            else {
                continue;
            };
            let held_type = p.get_text("identity_type");
            if held_type != payload.get_text("identity_type") {
                let shown = |v: Option<&ciris_verify_core::cde::Value>| {
                    v.and_then(ciris_verify_core::cde::Value::as_text)
                        .unwrap_or("?")
                        .to_string()
                };
                return Err(crate::federation::Error::InvalidArgument(format!(
                    "key_record_identity_type_change: this key's held key record states \
                     identity_type \"{}\"; registering it as \"{}\" would leave its type \
                     undetermined and hold every row it signs. One key, one identity set: \
                     register the other role on its own key",
                    shown(held_type),
                    shown(payload.get_text("identity_type")),
                )));
            }
        }
        // v30.2.0 (CIRISPersist#607) — tell the backend WHO THIS NODE IS, when
        // this registration says so. The node seat is the key the backend's
        // node-keyed readers act for: `ingest`'s run_kind=mock refusal asks
        // `is_canonical_effective(seat)` (a seat on the agent key would answer
        // "not canonical" and let a signed mock trace through on a canonical
        // node), fountain admission's `me`, the rotation-on-removal bump's own
        // counter. A split home's agent engine registering `agent` must not
        // move it off the node key; only an identity set that includes `node`
        // states "this key is the node". Constructors tell the seat for an
        // engine's own key (`with_signer*`, the shared constructors, and
        // `ensure_backend_node_key`), so nothing here is the only way in.
        if roles.contains(&"node") {
            self.set_backend_node_key_id(&iref);
        }
        // A restart is not a new registration: a held record of this key with the
        // same members, whose end is the one asked for or still far enough off.
        for held_statement in dir.edition2_statements_about("key:record", &iref).await? {
            if crate::federation::edition2::ingest::statement_kid(&held_statement) != Some(kid) {
                continue;
            }
            let Some((_, p)) =
                crate::federation::edition2::liveness::statement_parts(&held_statement)
            else {
                continue;
            };
            let same = |member: &str| p.get_text(member) == payload.get_text(member);
            let held_end = p
                .get_text("valid_until")
                .and_then(ciris_verify_core::cde::Value::as_u64);
            let window = match (asked_end, held_end) {
                (Some(a), e) => e == Some(a),
                (None, None) => !must_end,
                (None, Some(u)) => u > now_ms.saturating_add(RENEW_BEFORE_MS),
            };
            if same("identity_type") && same("attestation_evidence") && window {
                return Ok(iref);
            }
        }

        // v62.0.0 (CE-fix1) — the same draft the offline ceremony hands its
        // hardware signer, signed here by the engine's composite signer.

        // v62.0.0 (CE-fix1) — the same draft the offline ceremony hands its
        // hardware signer, signed here by the engine's composite signer.
        let draft =
            key_record_statement_draft(&key, &payload).map_err(|e| produce_error(PRODUCER, e))?;
        let signature = signer
            .sign_composite(&draft.sig_structure)
            .await
            .map_err(|e| produce_error(PRODUCER, e.into()))?;
        let statement = draft.assemble(signature);
        // A held statement is KEPT but not admitted (`Pending`): the node's
        // own key is not registered until the door concludes it.
        let out = crate::federation::edition2::ingest::put_statement(
            dir.as_ref(),
            &statement,
            None,
            crate::federation::edition2::ingest::INGEST_TIER,
        )
        .await?;
        if matches!(
            out,
            crate::federation::edition2::ingest::StatementOutcome::Pending { .. }
                | crate::federation::edition2::ingest::StatementOutcome::Dropped { .. }
        ) {
            return Err(crate::federation::Error::InvalidArgument(format!(
                "register_self_federation_key: the statement door held the key record \
                 and did not admit it ({out:?})"
            )));
        }
        Ok(iref)
    }

    /// v19.2.0 (CIRISPersist#493) — the node's own content-tier
    /// self-encryption pubkeys (x25519 + ML-KEM-768), derived internally
    /// from the engine's local signing seed via `ciris_crypto::self_enc`.
    /// Public halves only — the private halves never leave (derived,
    /// used, zeroized). Guarantees `published enc pubkey ⟷ decrypt
    /// privkey` by construction in both standalone and fold, exactly as
    /// `local_derived_key_id` + `sign_hybrid` do for the signing identity
    /// (CIRISServer#313: the reverse-path KEX stall was publishing enc
    /// pubkeys minted from a DIFFERENT seed than the engine decrypts with).
    pub fn self_enc_pubkeys(
        &self,
    ) -> Result<crate::federation::types::EncryptionPubkeys, crate::signing::LocalSignerError> {
        let signer = self
            .local_signer
            .as_ref()
            .ok_or(crate::signing::LocalSignerError::SelfEncRequiresSoftwareSeed)?;
        signer.self_enc_pubkeys()
    }

    /// v62.0.0 (v62 P8; CC 2.4.1.1, T1's group plane) — **found a community
    /// on the clean mesh**: its roster version 1 (`group:roster`) signed by
    /// this engine's composite key (`sign_row`) and offered through the
    /// statement door (`put_statement`). `Row` when it landed; `Pending`
    /// while members the founding roster lists have not voiced it (each
    /// voices the same payload). It replaced `put_community_self_signed`,
    /// the earlier form, deleted in v62.0.0 (VA-pair-signing).
    ///
    /// v62.0.0 (GID-prod, GID-prod.fix1; CIRISConstitution "THE DERIVED
    /// GROUP ID") — the community's id is DERIVED, never passed in (a clean
    /// break: the input carries no id field): this verb mints the 32-byte
    /// nonce ([`group_id::fresh_nonce`](crate::federation::edition2::group_id::fresh_nonce)),
    /// derives the id from the kind, the members' keys, `founded_at` and the
    /// nonce (`group::founding_payload`), and RETURNS it beside the outcome
    /// (the CWT `sub` and `group` of the first version).
    ///
    /// # Errors
    /// `composite_signing_unavailable`; the randomness source failing; the
    /// group door's refusals.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn state_community_founding(
        &self,
        founding: crate::federation::edition2::group::CommunityFounding,
    ) -> Result<crate::federation::edition2::group::GroupFounding, crate::federation::Error> {
        // v62: `ask::produce::found_room`, the node as the first founder's voice;
        // the id is DERIVED (never passed in) and returned with the door's
        // outcome. `policy_blob` and `charter_digest` have no member of the
        // new founding row and are not stated.
        use crate::ask::produce::{found_room, Founder, Founding, GroupKind};
        let pen = self.own_pen("state_community_founding").await?;
        let at_ms = u64::try_from(founding.founded_at.timestamp_millis()).unwrap_or(0);
        let founders: Vec<Founder> = founding
            .members
            .iter()
            .map(|m| Founder {
                key: m.key_id.clone(),
                role: m.role.clone(),
            })
            .collect();
        let nonce = crate::federation::edition2::group_id::fresh_nonce()?;
        let room = found_room(
            &pen,
            &Founding {
                kind: GroupKind::Community,
                name: &founding.name,
                founders: &founders,
                duty_holders: &[],
                consensus_protocol: &founding.consensus_protocol,
                founded_at_ms: at_ms,
                nonce: &nonce,
                membership: None,
                cites: &[],
                voice: None,
            },
        )?;
        let statement = self.sign_draft(&room.draft).await.map_err(|e| {
            crate::federation::Error::Backend(format!("state_community_founding: {e}"))
        })?;
        let (outcome, _) = self.put_and_status(&statement).await?;
        Ok(crate::federation::edition2::group::GroupFounding {
            group_id: room.group,
            outcome,
        })
    }

    /// v20.1.0 (CIRISPersist#478, envelope-native P5) — one-time idempotent
    /// BACKFILL: mint the envelope-native `scores` attestation for every
    /// pre-18.0 trace that has projection rows but no attestation.
    ///
    /// Reassembles each trace from its `trace_events` rows (best-effort —
    /// the envelope carries `"reassembled_from_projection": true` so
    /// consumers know the provenance; a byte-exact CompleteTrace is not
    /// reconstructible from decomposed rows), derives the SAME
    /// deterministic id as the live mint
    /// ([`crate::ingest::trace_attestation_id`]), and mints via the
    /// local funnel — whichever of backfill/replay runs second no-ops on
    /// the conflict-ignore, so the two paths CONVERGE. Traces whose
    /// producer key is not registered skip with honest per-item
    /// accounting (same posture as the live mint's relay skip).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn backfill_trace_attestations(
        &self,
    ) -> Result<crate::federation::TraceBackfillReport, crate::federation::Error> {
        use crate::federation::Error;
        let mut report = crate::federation::TraceBackfillReport::default();
        // Group rows per trace by paging the projection.
        let mut after = 0i64;
        let mut by_trace: std::collections::BTreeMap<String, Vec<crate::store::TraceEventRow>> =
            std::collections::BTreeMap::new();
        loop {
            let page = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => {
                    crate::store::Backend::fetch_trace_events_page(&**b, after, 512, None).await
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => {
                    crate::store::Backend::fetch_trace_events_page(&**b, after, 512, None).await
                }
            }
            .map_err(|e| Error::Backend(format!("backfill page: {e}")))?;
            if page.is_empty() {
                break;
            }
            for (eid, row) in page {
                after = after.max(eid);
                by_trace.entry(row.trace_id.clone()).or_default().push(row);
            }
        }

        for (trace_id, mut rows) in by_trace {
            rows.sort_by_key(|r| (r.ts, r.attempt_index));
            let Some(first) = rows.first() else { continue };
            let attesting = first.signing_key_id.clone();
            let agent_id_hash = first.agent_id_hash.clone();
            // Best-effort reassembly, provenance-marked.
            let components: Vec<serde_json::Value> = rows
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "event_type": r.event_type.as_str(),
                        "step_point": r.step_point,
                        "attempt_index": r.attempt_index,
                        "ts": r.ts.to_rfc3339(),
                        "data": serde_json::Value::Object(r.payload.clone()),
                    })
                })
                .collect();
            let mut envelope = crate::federation::envelope::EnvelopeCore {
                dimension: Some(crate::ingest::TRACE_ATTESTATION_DIMENSION.to_owned()),
                ..Default::default()
            };
            envelope
                .extra
                .insert("trace_id".into(), serde_json::json!(trace_id));
            envelope
                .extra
                .insert("agent_id_hash".into(), serde_json::json!(agent_id_hash));
            envelope.extra.insert(
                "reassembled_from_projection".into(),
                serde_json::json!(true),
            );
            envelope.extra.insert(
                "trace".into(),
                serde_json::json!({
                    "trace_id": trace_id,
                    "thought_id": first.thought_id,
                    "task_id": first.task_id,
                    "agent_id_hash": agent_id_hash,
                    "trace_level": first.trace_level,
                    "schema_version": first.schema_version,
                    "components": components,
                }),
            );
            // CC#38 size discipline — oversize reassemblies take the
            // manifest form, same as the live mint.
            //
            // v31.0.0 (CIRISPersist#653) — and it inherits the live mint's caveat with
            // it: these are the PRODUCER's bytes, not the stored ones, which
            // also carry persist's own #643 mirror and #598 instants stamped
            // at the local write door. See
            // `ingest::IngestPipeline::build_trace_attestation_input` for why
            // the headroom is not reserved on this side of the door.
            let value = envelope.to_value();
            let canonical = crate::verify::canonical::ceg_produce_canonicalize(&value)
                .map_err(|e| Error::InvalidArgument(format!("backfill canonicalize: {e}")))?;
            if canonical.len() > crate::federation::admission::MAX_ATTESTATION_ENVELOPE_BYTES {
                use sha2::Digest as _;
                let hash = hex::encode(sha2::Sha256::digest(&canonical));
                envelope.extra.remove("trace");
                envelope.extra.insert(
                    "manifest".into(),
                    serde_json::json!({
                        "schema": "trace_manifest:v1",
                        "content_hash": format!("sha256:{hash}"),
                        "byte_len": canonical.len(),
                        "component_count": components.len(),
                    }),
                );
            }

            let input = crate::federation::types::LocalAttestationInput {
                attestation_id: Some(crate::ingest::trace_attestation_id(&trace_id)),
                attesting_key_id: attesting.clone(),
                attested_key_id: None,
                attestation_type: crate::federation::types::attestation_type::SCORES.to_owned(),
                weight: None,
                expires_at: None,
                attestation_envelope: envelope,
                subject_key_ids: vec![attesting],
                cohort_scope: crate::federation::types::cohort_scope::SELF.to_owned(),
                scrub_signature_classical: None,
                scrub_signature_pqc: None,
            };
            let outcome = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => {
                    crate::federation::FederationDirectory::attestation_insert_local(&**b, input)
                        .await
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => {
                    crate::federation::FederationDirectory::attestation_insert_local(&**b, input)
                        .await
                }
            };
            match outcome {
                Ok(_) => report.minted += 1,
                Err(e) => {
                    // v31.0.0 (CIRISPersist#598) — the refusal REACHES A LOG,
                    // not only the report. `TraceBackfillReport::skipped`
                    // carries `(trace_id, error KIND)` and is a public
                    // serde-stable shape, so the gate's own sentence — the one
                    // naming the column and the issue — had nowhere to go and
                    // was dropped on the floor at the only site that saw it.
                    //
                    // Same lesson as the live mint's warn in
                    // `ingest::receive_and_persist_with`, one door over: when
                    // #598 made the local write door refuse every durable mint,
                    // this loop reported one `(trace_id,
                    // "federation_invalid_argument")` pair per trace in the
                    // corpus and said nothing else. A backfill is an
                    // operator-run repair;
                    // it must be able to tell an operator why it repaired
                    // nothing.
                    tracing::warn!(
                        write_path = "trace_backfill",
                        trace_id = %trace_id,
                        reason = %e.kind(),
                        error = %e,
                        "ciris-persist: trace attestation backfill skipped (#478)"
                    );
                    report.skipped.push((trace_id, e.kind().to_owned()));
                }
            }
        }
        Ok(report)
    }

    /// "The payload follows the consent edge" (v21.2.0, CIRISPersist#509) —
    /// v39.0.0 — **enter the mesh**: flip a local-tier row to the federation
    /// tier over the SAME bytes (CC 5.3.2.4.2). Replaces `attestation_promote`,
    /// which re-signed the row with this node's key and replaced the actor's.
    ///
    /// `ci` is the nine-axis description of the crossing
    /// ([`crate::federation::ContextualIntegrity`]; start from
    /// [`crate::federation::crossing::describe`]) — every axis is cross-checked
    /// against the row and a mismatch is refused by axis name. `actor` is the
    /// signer of the row's attester, when the caller holds it; the engine's own
    /// composed signer stands in when this node IS the attester.
    ///
    /// v62.0.0 (VA-pair-signing): a row crosses on its own edition-2
    /// statement (`TierPromotionCustody::Statement`), or an earlier-form
    /// local row is RESTATED as one (`restate_local_row`, signed by its
    /// actor's composite key). The earlier-form custody table (a node
    /// co-scrub, a re-offered base scrub, an actor's separate pair; the
    /// deleted `custody_for`) is gone.
    ///
    /// Everything the directory then verifies and refuses is in
    /// [`crate::federation::crossing`]. Returns the typed
    /// [`crate::federation::MeshCrossingOutcome`]; `Crossed` carries what edge
    /// will do next.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn enter_mesh(
        &self,
        _attestation_id: &str,
        _ci: &crate::federation::ContextualIntegrity,
        _actor: Option<&crate::signing::LocalSigner>,
    ) -> Result<crate::federation::MeshCrossingOutcome, crate::federation::Error> {
        // v62: retired (the JSON-envelope crossing of a consent-placed row; the clean mesh states a row at its own scope and the door places it); replacement: none
        Err(crate::federation::Error::Unsupported {
            method: "enter_mesh",
        })
    }

    /// v62.0.0 (v62 P8) — **the composite signer of a row's actor**, or
    /// `Ok(None)` when it is not in hand (the row waits): this engine's own
    /// composite signer when `attesting_key_id` is this node (its
    /// identity-ref, or its earlier derived id), else `actor` when it is that
    /// key; another signer is refused (`CustodyIsNotTheActor`), never
    /// ignored.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn actor_composite_signer<'a>(
        &'a self,
        producer: &str,
        attestation_id: &str,
        attesting_key_id: &str,
        actor: Option<&'a crate::signing::LocalSigner>,
    ) -> Result<Option<&'a crate::signing::LocalSigner>, crate::federation::Error> {
        use crate::federation::Error;
        let node = self
            .local_derived_key_id()
            .await
            .map_err(|e| Error::Backend(format!("{producer} derive key_id: {e}")))?;
        if attesting_key_id == node {
            return self.composite_signer(producer).map(Some);
        }
        if let Ok(own) = self.composite_signer(producer) {
            if own.derived_key_id() == attesting_key_id {
                return Ok(Some(own));
            }
        }
        match actor {
            Some(a)
                if a.federation_id().await == attesting_key_id
                    || a.derived_key_id() == attesting_key_id =>
            {
                Ok(Some(a))
            }
            Some(a) => Err(Error::CustodyIsNotTheActor {
                attestation_id: attestation_id.to_owned(),
                attesting_key_id: attesting_key_id.to_owned(),
                scrub_key_id: a.federation_id().await,
            }),
            None => Ok(None),
        }
    }

    /// v39.0.0 — **widen the audience** of a row in the mesh by a `supersedes`
    /// the actor signs (CC 4.4.3.3.1 / 8.1.5). The prior row is untouched; a
    /// NEW row appears at `ci.recipient_see`. `strip` names payload members the
    /// widening omits (a consent `StripField` restriction) — each is listed in
    /// `differs_in`; everything else is the prior's body, reused.
    ///
    /// The signer is the prior's attester: this node's composed signer when
    /// this node authored the claim, else `actor` (refused if it is not that
    /// key), else `AwaitingActor` — there is no delegated widening. The row is
    /// built by [`crate::federation::crossing::build_widening`] →
    /// `stamp_and_canonicalize` → sign → `assemble`, and written through
    /// [`FederationDirectory::widen_audience`], which runs the shape rule, the
    /// nine-axis cross-check and the ordinary put door.
    ///
    /// v50.0.0 (CIRISPersist#919) — **the one deliberate widening path.** This
    /// verb widens whatever row it is handed, including a row that names its
    /// cohort target: a host calling it is the member choosing to publish that
    /// row wider, which is theirs to choose (CC 3.1.9). Nothing in persist
    /// calls it automatically for a placed row: its only automatic caller is
    /// the consent sweep ([`Self::promote_consented_backlog`]), whose widening
    /// step refuses a row naming a cohort target
    /// ([`crate::federation::admission::envelope_names_cohort_target`]) on
    /// both passes. I186 pins both halves.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn widen_audience(
        &self,
        _prior_attestation_id: &str,
        _ci: &crate::federation::ContextualIntegrity,
        _actor: Option<&crate::signing::LocalSigner>,
        _strip: &[String],
    ) -> Result<crate::federation::MeshCrossingOutcome, crate::federation::Error> {
        // v62: retired (a widening re-states a JSON row at a wider audience; consent rows and consent reads are not on day one); replacement: `ask::produce::counted_widening` for a room roster; none for a row audience
        Err(crate::federation::Error::Unsupported {
            method: "widen_audience",
        })
    }

    /// re-cut in v39.0.0 over the two crossing verbs. Fires at both ends of
    /// the #509 design: right after THIS node admits a self-authored
    /// `consent:replication:v1` grant ([`Self::emit_attestation`]'s (c) hook)
    /// and on every ingest batch ((a)). Idempotent; a per-row error is logged
    /// and counted, never wedging the walk.
    ///
    /// Two passes, one predicate ([`resolve_row_placement`]):
    ///
    /// 1. **Local rows** covered by a live grant [`Self::enter_mesh`] over the
    ///    same bytes — a `(local, self)` row becomes `(federation, self)` — and,
    ///    when the grant's audience is wider and discoverable, are widened by a
    ///    `supersedes` ([`Self::widen_audience`]) carrying the grant's
    ///    `StripField` restrictions as `differs_in` members.
    /// 2. **Rows already in the mesh at an undiscoverable scope** with no
    ///    widening yet ([`FederationDirectory::list_widening_candidates`]) —
    ///    the sealed-before-grant case #530 found — are widened the same way.
    ///
    /// Neither pass widens a row whose signed envelope names a cohort target
    /// (CIRISPersist#919): its audience was placed by its emitter, and a
    /// covering grant does not re-place it — a self file row's filename and
    /// pointer never leave the self room this way.
    ///
    /// The node signs only what it authored. A row by another key is entered
    /// by node co-scrub if the actor signed at write, else it WAITS
    /// (`awaiting_actor`); a widening of another key's claim always waits —
    /// no delegated widening (subsidiarity, CC part 3 §308). The report says
    /// which, per row.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn promote_consented_backlog(
        &self,
    ) -> Result<crate::federation::ConsentSweepReport, crate::federation::Error> {
        // v62: retired (the consent sweep over placed JSON rows; no consent rows or consent reads on day one); replacement: none
        Err(crate::federation::Error::Unsupported {
            method: "promote_consented_backlog",
        })
    }

    /// Pass-1 step: enter the mesh. Returns whether the row is now in the mesh
    /// (crossed now, or already), i.e. whether a widening may follow.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn sweep_enter(
        &self,
        row: &crate::federation::Attestation,
        placement: &RowPlacement,
        report: &mut crate::federation::ConsentSweepReport,
    ) -> bool {
        use crate::federation::{crossing, CrossingBasis, MeshCrossingOutcome};
        let basis = CrossingBasis::ConsentGrant {
            attestation_id: placement.grant_id.clone(),
        };
        let ci = match crossing::Audience::of_row(row)
            .and_then(|audience| crossing::describe(row, audience, basis))
        {
            Ok(ci) => ci,
            Err(e) => {
                tracing::warn!(attestation_id = %row.attestation_id, error = %e,
                    "promote_consented_backlog: row is not describable; skipping");
                report.skipped += 1;
                return false;
            }
        };
        match self.enter_mesh(&row.attestation_id, &ci, None).await {
            // v62.0.0 (v62 P3) — a crossing that STATED a new row (a local
            // hard_case restated at `federation`) leaves the local row
            // local: there is nothing of it to widen.
            Ok(MeshCrossingOutcome::Crossed(crossed)) => {
                report.promoted += 1;
                crossed.attestation_id == row.attestation_id
            }
            Ok(MeshCrossingOutcome::AlreadyInMesh { .. })
            | Ok(MeshCrossingOutcome::AlreadyWidened { .. }) => true,
            Ok(MeshCrossingOutcome::AwaitingActor { .. }) => {
                report.awaiting_actor += 1;
                false
            }
            // v62.0.0 (v62 P8-fix5, fix15) — held: not yet. An absent roster
            // is `awaiting_roster` (#797), any other fold condition
            // `awaiting_voices`.
            Ok(MeshCrossingOutcome::Held { reason, .. }) => {
                if held_for_a_roster(&reason) {
                    report.awaiting_roster += 1;
                } else {
                    report.awaiting_voices += 1;
                }
                false
            }
            Err(e) => {
                tracing::warn!(attestation_id = %row.attestation_id, error = %e,
                    "promote_consented_backlog: enter_mesh failed; skipping");
                report.skipped += 1;
                false
            }
        }
    }

    /// Widen a row in the mesh to its grant's audience — when that audience is
    /// discoverable (a `self`/`family` grant matches the row's own invisibility;
    /// nothing to widen) and wider than the row's scope.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn sweep_widen(
        &self,
        row: &crate::federation::Attestation,
        placement: &RowPlacement,
        report: &mut crate::federation::ConsentSweepReport,
    ) {
        use crate::federation::{
            crossing, types::cohort_scope, CrossingBasis, MeshCrossingOutcome,
        };
        if cohort_scope::is_structurally_invisible(&placement.audience)
            || placement.audience == row.cohort_scope
        {
            return;
        }
        // v50.0.0 (CIRISPersist#919) — a row naming a cohort target was PLACED
        // by its emitter; a covering grant does not re-place it. Pass 2's page
        // already excludes it (`list_widening_candidates`), but pass 1 widens
        // a local row right after it enters the mesh, from the local page, so
        // the rule is asked here too — the one place both passes widen. The
        // row still enters the mesh at its own scope: it replicates to the
        // room it names, and its metadata never leaves that room.
        if crate::federation::admission::envelope_names_cohort_target(&row.attestation_envelope) {
            tracing::debug!(attestation_id = %row.attestation_id,
                "promote_consented_backlog: the row names its cohort target (placed); not widened");
            return;
        }
        let basis = CrossingBasis::ConsentGrant {
            attestation_id: placement.grant_id.clone(),
        };
        // A `family`/`community` audience must name its cohort: the grant
        // carries it (a cohort-target alias on the grant envelope) or the
        // widening cannot prove membership at the put door (AV-45).
        let ci = match crossing::Audience::from_cohort_scope(
            &placement.audience,
            placement.cohort_target.as_deref(),
        )
        .and_then(|audience| crossing::describe(row, audience, basis))
        {
            Ok(ci) => ci,
            Err(e) => {
                tracing::warn!(attestation_id = %row.attestation_id, error = %e,
                    "promote_consented_backlog: the grant's audience cannot place this row; skipping");
                report.skipped += 1;
                return;
            }
        };
        match self
            .widen_audience(&row.attestation_id, &ci, None, &placement.strip)
            .await
        {
            Ok(MeshCrossingOutcome::Crossed(_)) => report.widened += 1,
            Ok(MeshCrossingOutcome::AlreadyWidened { .. })
            | Ok(MeshCrossingOutcome::AlreadyInMesh { .. }) => {}
            Ok(MeshCrossingOutcome::AwaitingActor { .. }) => report.awaiting_actor += 1,
            // v62.0.0 (v62 P8-fix5, fix15) — held: an absent roster is
            // `awaiting_roster` (#797), any other fold condition
            // `awaiting_voices`.
            Ok(MeshCrossingOutcome::Held { reason, .. }) => {
                if held_for_a_roster(&reason) {
                    report.awaiting_roster += 1;
                } else {
                    report.awaiting_voices += 1;
                }
            }
            // v47.0.0 (CIRISPersist#797) — the room's roster has not arrived:
            // wait for it, and do not log "not a member" for a room this node
            // simply has not received yet.
            Err(crate::federation::Error::WriteScopeRefused(
                crate::scope::ScopeRefusalReason::MembershipUnresolved,
            )) => {
                tracing::debug!(attestation_id = %row.attestation_id,
                    "promote_consented_backlog: the grant's room is not held here yet; awaiting roster");
                report.awaiting_roster += 1;
            }
            Err(e) => {
                tracing::warn!(attestation_id = %row.attestation_id, error = %e,
                    "promote_consented_backlog: widen_audience failed; skipping");
                report.skipped += 1;
            }
        }
    }

    /// v9.4.0 (CIRISPersist#253) — node-self emit over the engine's OWN
    /// **composed signer** (`Arc<dyn HardwareSigner>`), the common case: a
    /// node emitting a federation-tier row about itself with its configured
    /// identity. Same canonicalize → hybrid-sign → 20-field
    /// [`Attestation`](crate::federation::Attestation)
    /// → [`put_attestation`](crate::federation::FederationDirectory::put_attestation)
    /// recipe as [`Self::emit_attestation`], but signs via
    /// [`Self::sign_composite`] and derives `attesting_key_id`/`scrub_key_id`
    /// from [`Self::local_derived_key_id`] — so it works for **software**
    /// ([`Self::with_signer`]) AND **hardware-hybrid**
    /// ([`Self::with_hardware_signer_hybrid`]) engines alike.
    ///
    /// This is the surface a hardware-hybrid node uses to fold its own
    /// federation-tier emits onto the #249 helpers: such an engine holds
    /// only the composed signer (no [`LocalSigner`](crate::signing::LocalSigner)
    /// to pass to [`Self::emit_attestation`]), so it could not previously
    /// emit without constructing a parallel signer mirroring its identity
    /// (CIRISPersist#253, CIRISServer#45).
    ///
    /// Returns [`crate::federation::Error::Backend`] wrapping
    /// [`SignError::LocalSignerUnavailable`] (no signer composed) or the
    /// signer's own [`PqcNotConfigured`](crate::signing::LocalSignerError::PqcNotConfigured)
    /// (no ML-DSA half) — a conformant emit requires a hybrid signer.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn emit_attestation_self(
        &self,
        _input: crate::federation::EmitAttestationInput,
    ) -> Result<
        crate::federation::edition2::second_signer_voice::VoiceOutcome,
        crate::federation::Error,
    > {
        // v62: retired (the JSON-envelope producer; every row is a statement made by an `ask::produce` draft and signed); replacement: `ask::produce::*` + `Engine::sign_draft` + `Engine::put_edition2_statement`
        Err(crate::federation::Error::Unsupported {
            method: "emit_attestation_self",
        })
    }

    /// The Engine-only step after an emit (CIRISPersist#509): a SELF-authored
    /// `consent:replication:v1` grant fires the promote-on-consent sweep.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn after_emit(
        &self,
        emitted: crate::federation::attestation_emit::EmittedAttestation,
    ) -> Result<
        crate::federation::edition2::second_signer_voice::VoiceOutcome,
        crate::federation::Error,
    > {
        let outcome = emitted.outcome;
        // v21.2.0 (CIRISPersist#509 FLOOR) — chokepoint (c): what the
        // promote-on-consent sweep needs to know about the row just written.
        let is_grant_dimension = emitted.is_grant_dimension;
        let attester_key_id = emitted.attesting_key_id;

        // v21.2.0 (CIRISPersist#509 FLOOR) — "the payload follows the
        // consent edge": a newly-admitted SELF-authored
        // `consent:replication:v1` grant fires the promote-on-consent
        // sweep right here (chokepoint (c) of 2; (a) is every ingest
        // batch — see `Self::promote_consented_backlog`). Gated on BOTH
        // the dimension AND `attester_key_id == this node's own derived
        // key_id`: a `consent:replication:v1` row this call merely
        // RELAYED for a distinct attester (e.g. `emit_attestation` signing
        // on behalf of a different identity than this Engine's own) is
        // NOT our own consent and must never trigger our sweep. A
        // `local_derived_key_id` lookup failure is treated the same as a
        // mismatch — conservatively skip rather than risk sweeping under
        // the wrong identity. Replicated third-party grants arriving via
        // raw `put_attestation` (bypassing this assemble path entirely)
        // never reach here at all — consistent with the same posture.
        //
        // NEVER fail the emit over a sweep hiccup: the grant is already
        // durably admitted (the `put_attestation` above succeeded), and
        // promotion self-heals at the very next chokepoint. Mirrors the
        // #473 mint's skip-and-log posture; it matters here because
        // CIRISServer's consent route is idempotent-no-op on retry, so a
        // hard error surfaced from this best-effort step would strand
        // the backlog with no way for the caller to force a retry.
        //
        // v62.0.0 (VD-step2) — only a grant that LANDED is "durably admitted":
        // a held grant (`Waiting`) concludes nothing and fires no sweep.
        if is_grant_dimension && outcome.is_seated() {
            match self.local_derived_key_id().await {
                Ok(derived) if derived == attester_key_id => {
                    if let Err(e) = self.promote_consented_backlog().await {
                        tracing::warn!(
                            error = %e,
                            "after_emit: consent-sweep chokepoint (c) failed; \
                             backlog self-heals at the next chokepoint"
                        );
                    }
                }
                _ => {}
            }
        }
        Ok(outcome)
    }

    // ── #249 Cut C ── delegates_to / moderation emit ceremonies ───────
    //
    // v9.3.0 (CIRISPersist#249, CEG §3.2.1 / §11.10 / CC 4.4.3.4.3) — the
    // typed emit conveniences over the #248 [`Self::emit_attestation`]
    // primitive. Each builds the right `delegates_to` / `withdraws` /
    // `scores` envelope and calls `emit_attestation` — NONE re-hand-rolls
    // the canonicalize→sign→assemble→put recipe (the #247 derived-key_id
    // floor is inherited: the attester/scrub key is always the signer's
    // DERIVED federation key_id, never a caller alias). `grant_delegation`
    // is the general primitive; `steward_bind` / `add_moderator` specialize
    // it with the CC 4.4.3.4.3 `infra:*` and §11.10 duty scopes; the
    // `revoke_*` pair emit a producer-self `withdraws` (rule-1 admitted)
    // against the prior edge.

    /// v62.0.0 (KR-fix11; CC 3.2 "the first binding", CC 3.1.3.2) — **an
    /// owner binding of `node_key_id`, drafted for an owner whose key is not
    /// in this process** (the operator's own person key, on hardware): the
    /// row [`Self::steward_bind`] states with
    /// `Some(owner_binding::PURPOSE)`, at the scope given, with the
    /// caller's `infra:*` scope list, under a protected header naming
    /// `owner_iss` / `owner_kid_hex`
    /// ([`owner_binding_draft_envelope`](crate::federation::self_at_login::owner_binding_draft_envelope)
    /// through [`Self::statement_draft`], the one payload builder).
    ///
    /// The host has the owner's key sign `sig_structure`, assembles
    /// (`Draft::assemble`), may run
    /// [`check_owner_binding_statement`](crate::federation::self_at_login::check_owner_binding_statement),
    /// and submits with [`Self::submit_voice`]: `Waiting` (`count_short`)
    /// until the NODE's own voice. The node voices it with
    /// [`Self::voice_held_row`] (its key in this Engine) or
    /// [`Self::voice_draft`] + [`Self::submit_voice`]; it finds the row with
    /// `held_rows_for(Some(node), Some("bound_node"), ..)`. Then
    /// [`Self::owner_of`] names the owner and
    /// [`Self::serve_seat_owner_announced`] is true.
    ///
    /// # Errors
    /// A scope list that is empty or not `infra:*` only; as
    /// [`Self::statement_draft`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    #[allow(clippy::too_many_arguments)] // the one producer's arguments, stated flat
    pub async fn owner_binding_draft(
        &self,
        node_key_id: &str,
        infra_scopes: &[String],
        owner_iss: &str,
        owner_kid_hex: &str,
        at: &crate::ask::produce::BindingScope<'_>,
        to: Option<&crate::ask::produce::Addressed<'_>>,
        asserted_at_ms: u64,
    ) -> Result<crate::federation::edition2::emit::Draft, crate::federation::Error> {
        // v62: the owner binding is a draft of `ask::produce::owner_binding_for`
        // (the one producer), authored by the owner (whose key signs it
        // elsewhere); the node's own voice is added by `submit_owner_binding`.
        let kid: ciris_verify_core::edition2::Digest32 = hex::decode(owner_kid_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| {
                crate::federation::Error::InvalidArgument(
                    "owner_binding_draft: owner_kid_hex is not 32 bytes of hex".to_owned(),
                )
            })?;
        let pen = crate::ask::produce::Pen {
            kid,
            iss: owner_iss.to_owned(),
        };
        crate::ask::produce::owner_binding_for(
            &pen,
            node_key_id,
            infra_scopes,
            at,
            to,
            asserted_at_ms,
        )
    }

    /// v62.0.0 (KR-fix12; CC 3.2, CC 5.4.6) — **who owns `node_key_id`, by
    /// which row, with which scopes, and is it announced at federation
    /// scope?** One read for a ceremony tool
    /// ([`node_owner_binding`](crate::federation::admission::node_owner_binding)).
    /// `None`: no counted owner yet.
    ///
    /// # Errors
    /// Two counted owners; directory reads.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn node_owner_binding(
        &self,
        node_key_id: &str,
    ) -> Result<Option<crate::federation::admission::NodeOwnerBinding>, crate::federation::Error>
    {
        crate::federation::admission::node_owner_binding(
            self.federation_directory().as_ref(),
            node_key_id,
        )
        .await
    }

    /// v62.0.0 (KR-fix12; CC 3.2 "the first binding", CC 2.6.1.9) — **the
    /// node's host takes an owner binding signed elsewhere**: `statement` is
    /// the OWNER's half (an assembled [`Self::owner_binding_draft`]). It is
    /// put through the statement door, and when the node it binds is THIS
    /// Engine's own key the Engine adds the node's own voice, as
    /// [`Self::steward_bind`] does for a software owner. One behaviour for
    /// both producers: on the node's own host, an owner-binding verb carries
    /// the node's voice.
    ///
    /// On any OTHER host (the node is not this Engine's key) it only keeps
    /// the owner's half: `Waiting` (`count_short`).
    ///
    /// This is a deliberate act of the node's host: it makes the node agree
    /// to the owner the statement names. A host does not expose it to callers
    /// it would not let name the node's owner. [`Self::submit_voice`] never
    /// adds a voice of its own.
    ///
    /// **What it checks before anything is kept or voiced** (rev 3;
    /// [`Self::check_owner_binding`] with the statement's own `sub` as the
    /// node), each refused by its own name
    /// ([`OwnerBindingFault::token`](crate::federation::self_at_login::OwnerBindingFault::token)):
    /// the bytes are an owner binding (`owner_binding_wrong_row`); the
    /// signature verifies under the key this node holds for the signer, live
    /// at the statement's instant (`owner_binding_signature_invalid`,
    /// `owner_binding_owner_key_not_live`); the signer is a person
    /// (`owner_binding_owner_not_a_person`); it is placed at a scope the ownership family lists
    /// (`self`, `family`, `community`, `affiliations`, `species`, `biosphere`,
    /// `federation`, each with the id member CC 2.1 gives it:
    /// `owner_binding_scope_not_listed`); its scope is `infra:*` only
    /// (`owner_binding_scope_not_infra`). The node's own voice is added only
    /// when the statement's `sub` is THIS Engine's key.
    ///
    /// **The node's voice is due from the Engine whose key is `sub`** — in a
    /// split home that is the node engine
    /// ([`Self::try_split_node_engine`]), not the agent's. Submitted through
    /// an Engine whose key is not `sub`, a row held with no reason of its own
    /// answers `Waiting { reason: "waits_on_node_voice", detail: <sub> }`
    /// (a row held for a real reason keeps that reason); submit the same
    /// statement through the node's Engine to seat it.
    ///
    /// # Errors
    /// `InvalidArgument` naming the fault above; the door's refusals;
    /// `composite_signing_unavailable` when the node's voice is due and this
    /// Engine has no composite signer.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn submit_owner_binding(
        &self,
        statement: &[u8],
    ) -> Result<
        crate::federation::edition2::second_signer_voice::VoiceOutcome,
        crate::federation::Error,
    > {
        use crate::federation::edition2::emit::{family_of_dimension, family_of_statement};
        use crate::federation::edition2::liveness::statement_parts;
        let bad = |what: &str| {
            crate::federation::Error::InvalidArgument(format!("submit_owner_binding: {what}"))
        };
        let (family, row_type) =
            family_of_statement(statement).ok_or_else(|| bad("not a row statement"))?;
        if row_type != crate::federation::types::attestation_type::DELEGATES_TO
            || family_of_dimension(crate::federation::types::owner_binding::DIMENSION).as_deref()
                != Some(family.as_str())
        {
            return Err(bad(
                "not an owner binding (a delegates_to of the ownership family)",
            ));
        }
        let claim = |label: i64| {
            statement_parts(statement).and_then(|(protected, _)| {
                protected
                    .get_int(15)?
                    .get_int(label)?
                    .as_text()
                    .map(str::to_owned)
            })
        };
        let sub = claim(2).ok_or_else(|| bad("the statement names no sub"))?;
        let owner_iss = claim(1).ok_or_else(|| bad("the statement names no iss"))?;
        // The shape: a scope the ownership family lists, `infra:*` scopes only, authored by its signer.
        if let Err(e) = crate::federation::self_at_login::check_owner_binding_statement(
            statement,
            &owner_iss,
            &sub,
            &[],
        ) {
            return Err(bad(&format!("{e} (nothing kept, the node voiced nothing)")));
        }
        // The owner is a person: one row of the owner's own key record.
        let directory = self.federation_directory();
        let types = crate::ask::admit::identity_types_of(directory.as_ref(), &owner_iss).await?;
        if types.is_some_and(|t| !t.iter().any(|x| x == "user")) {
            return Err(bad(&format!(
                "{} (nothing kept, the node voiced nothing)",
                crate::federation::admission::OWNER_BINDING_OWNER_NOT_A_PERSON
            )));
        }
        let (_, out) = self.put_and_status(statement).await?;
        if out.is_seated() {
            return Ok(out);
        }
        if self.local_derived_key_id().await.ok().as_deref() != Some(&sub) {
            // v62.0.5 — this Engine is not the binding's node, so the node's
            // own voice is not due from it. A row held with no reason of its
            // own is waiting for that voice: name it (a real held reason
            // keeps its own name).
            return Ok(match out {
                crate::federation::edition2::second_signer_voice::VoiceOutcome::Waiting {
                    row_id,
                    reason,
                    ..
                } if reason.is_empty() => {
                    crate::federation::edition2::second_signer_voice::VoiceOutcome::Waiting {
                        row_id,
                        reason: WAITS_ON_NODE_VOICE.to_owned(),
                        detail: sub,
                    }
                }
                other => other,
            });
        }
        // The node is this Engine's key: add its own voice over the same payload.
        let pen = self.own_pen("submit_owner_binding").await?;
        let voice = crate::ask::produce::further_voice(statement, &pen)?;
        let signed = self
            .sign_draft(&voice)
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("submit_owner_binding: {e}")))?;
        Ok(self.put_and_status(&signed).await?.1)
    }

    /// v62 — **draft a row from its JSON members** for a signer whose key is
    /// not in this process: `sig_structure` is signed elsewhere and
    /// `Draft::assemble` makes the statement. `target_row_id_hex` names the row a
    /// composer answers (it must be held here). Drafted without the held-room
    /// context the deleted rule layer read.
    ///
    /// # Errors
    /// `InvalidArgument` for a kid that is not 32 bytes of hex or a target not
    /// held; the draft's refusals.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    #[allow(clippy::too_many_arguments)]
    pub async fn statement_draft(
        &self,
        row_type: &str,
        envelope: &serde_json::Value,
        signer_iss: &str,
        signer_kid_hex: &str,
        sub: &str,
        asserted_at_ms: u64,
        target_row_id_hex: Option<&str>,
    ) -> Result<crate::federation::edition2::emit::Draft, crate::federation::Error> {
        let bad = |what: &str| {
            crate::federation::Error::InvalidArgument(format!("statement_draft: {what}"))
        };
        let kid: ciris_verify_core::edition2::Digest32 = hex::decode(signer_kid_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .ok_or_else(|| bad("signer_kid_hex is not 32 bytes of hex"))?;
        // CC 2.1 at pre12: every row states its placement. A composer that
        // names a held target and states none is placed as its target is: the
        // target's `cohort_scope` and its group id member are copied into the
        // envelope (the caller's own statement is never overridden).
        let mut placed_envelope: Option<serde_json::Value> = None;
        let target = match target_row_id_hex {
            None => None,
            Some(t) => {
                let rid = Self::voice_row_id(t)?;
                let dir = self.federation_directory();
                let family = match crate::federation::edition2::second_signer_voice::held_statement(
                    &*dir, &rid,
                )
                .await?
                {
                    Some(st) => {
                        if let (Some((_, payload)), Some(obj)) = (
                            crate::federation::edition2::liveness::statement_parts(&st),
                            envelope.as_object(),
                        ) {
                            if !obj.contains_key("cohort_scope") {
                                let mut e = obj.clone();
                                for member in ["cohort_scope", "community_id", "family_id"] {
                                    if let Some(v) =
                                        payload.get_text(member).and_then(|v| v.as_text())
                                    {
                                        e.insert(member.to_owned(), serde_json::json!(v));
                                    }
                                }
                                placed_envelope = Some(serde_json::Value::Object(e));
                            }
                        }
                        crate::federation::edition2::emit::family_of_statement(&st)
                            .ok_or_else(|| bad("the held target is not a row statement"))?
                            .0
                    }
                    // v62.0.3 (CC 2.7.10) — a target dropped whole (a
                    // withdrawal its family descends to `row`, a takedown)
                    // is named by its kept set: a recants of a withdrawn row
                    // still names it.
                    None => crate::ask::takedown::stub_row(&*dir, &rid)
                        .await?
                        .map(|stub| stub.family)
                        .ok_or_else(|| bad(&format!("no statement of the target {t} is held")))?,
                };
                Some((rid.0, family))
            }
        };
        let envelope = placed_envelope.as_ref().unwrap_or(envelope);
        // (CIRISPersist#1331) A widening drafted from JSON is under the same
        // duty as one drafted by `produce::counted_widening`.
        if envelope.get("dimension").and_then(|v| v.as_str()) == Some("membership:widening:v1") {
            let mut cites = Vec::new();
            Self::cited_rows(envelope, &mut cites);
            if let Some(t) = target_row_id_hex {
                cites.extend(Self::voice_row_id(t).ok());
            }
            crate::ask::replies::duty_over_cites(&*self.federation_directory(), &cites)
                .await
                .map_err(|e| Self::widening_refusal(e, "statement_draft"))?;
        }
        crate::federation::edition2::emit::draft_from_envelope(
            &kid,
            signer_iss,
            sub,
            row_type,
            envelope,
            asserted_at_ms,
            target.as_ref().map(|(r, f)| (r, f.as_str())),
        )
    }

    /// v62 — **put one signed statement (a further voice, a drafted
    /// statement) through the statement door** and read the row's state back.
    /// It never adds a voice of its own.
    ///
    /// # Errors
    /// The door's refusals.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn submit_voice(
        &self,
        statement: &[u8],
    ) -> Result<
        crate::federation::edition2::second_signer_voice::VoiceOutcome,
        crate::federation::Error,
    > {
        Ok(self.put_and_status(statement).await?.1)
    }

    /// v62.0.3 (CIRISServer#915) — **state a capacity score** under this
    /// node's composite key: [`crate::ask::scoring::capacity_score`] drafted
    /// for this engine's pen, signed ([`Self::sign_draft`]) and put through
    /// the statement door. The 0.5 scorer's `emit_attestation_self`, on the
    /// statement layer. The subject's consent to be scored is the caller's
    /// to have asked first.
    ///
    /// # Errors
    /// `composite_signing_unavailable`; the producer's refusals; the door's.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn state_capacity_score(
        &self,
        score: &crate::ask::scoring::CapacityScore<'_>,
    ) -> Result<
        crate::federation::edition2::second_signer_voice::VoiceOutcome,
        crate::federation::Error,
    > {
        let pen = self.own_pen("state_capacity_score").await?;
        let draft = crate::ask::scoring::capacity_score(&pen, score)?;
        let signed = self
            .sign_draft(&draft)
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("state_capacity_score: {e}")))?;
        Ok(self.put_and_status(&signed).await?.1)
    }

    /// v62.0.3 (CIRISServer#915, Server 0.6 REV16) — **one equivocation
    /// pass**: [`crate::ask::scoring::equivocations`] over the rows this node
    /// holds, and each one found recorded as a
    /// `hard_case:attestation_equivocation` row
    /// ([`record_hard_case`](crate::federation::FederationDirectory::record_hard_case),
    /// idempotent on the event id: a re-scan records nothing new). Retain and
    /// surface (CC 6.1.1 N4): no penalty is attached. Returns the pass.
    ///
    /// # Errors
    /// A read failure (`federation_backend`); `record_hard_case`'s refusals
    /// (a node with no attester records nothing and is refused).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn record_equivocations(
        &self,
    ) -> Result<crate::ask::scoring::EquivocationScan, crate::federation::Error> {
        let directory = self.federation_directory();
        let scan = crate::ask::scoring::equivocations(directory.as_ref())
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("record_equivocations: {e}")))?;
        let now = crate::host::clock::now();
        for e in &scan.found {
            directory.record_hard_case(e.hard_case(now)).await?;
        }
        Ok(scan)
    }

    /// v62 — **voice a held row**: this node's composite key (or `signer`)
    /// states a further voice over the held row's payload
    /// (`ask::produce::further_voice`) and the door takes it.
    ///
    /// # Errors
    /// No statement of the row held; `composite_signing_unavailable`; the
    /// door's refusals.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn voice_held_row(
        &self,
        row_id_hex: &str,
        signer: Option<&crate::signing::LocalSigner>,
    ) -> Result<
        crate::federation::edition2::second_signer_voice::VoiceOutcome,
        crate::federation::Error,
    > {
        let rid = Self::voice_row_id(row_id_hex)?;
        let held = crate::federation::edition2::second_signer_voice::held_statement(
            &*self.federation_directory(),
            &rid,
        )
        .await?
        .ok_or_else(|| {
            crate::federation::Error::InvalidArgument(format!(
                "voice_held_row: no statement of row {row_id_hex} is held"
            ))
        })?;
        // (CIRISPersist#1331) The signer's duty over a widening: this door
        // cosigns whatever row is held, so a held `membership:widening` is
        // judged here, with the CC's tokens, before any key signs it.
        if let Err(e) = crate::ask::replies::cosign_duty(&*self.federation_directory(), &held).await
        {
            return Err(Self::widening_refusal(e, row_id_hex));
        }
        let signed = match signer {
            None => {
                let pen = self.own_pen("voice_held_row").await?;
                let draft = crate::ask::produce::further_voice(&held, &pen)?;
                self.sign_draft(&draft).await.map_err(|e| {
                    crate::federation::Error::Backend(format!("voice_held_row: {e}"))
                })?
            }
            Some(s) => {
                let (kid, iss) = crate::federation::edition2::produce::signer_identity(s)
                    .await
                    .map_err(|e| {
                        crate::federation::edition2::emit::composite_signing_unavailable(
                            "voice_held_row",
                            &e.to_string(),
                        )
                    })?;
                let draft = crate::ask::produce::further_voice(
                    &held,
                    &crate::ask::produce::Pen { kid, iss },
                )?;
                let sig = s.sign_composite(&draft.sig_structure).await.map_err(|e| {
                    crate::federation::Error::Backend(format!("voice_held_row: {e}"))
                })?;
                draft.assemble(sig)
            }
        };
        Ok(self.put_and_status(&signed).await?.1)
    }

    /// A widening duty's refusal as the door's error: the CC's token in
    /// `MembershipAcceptanceRefused`, anything else as `InvalidArgument`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    fn widening_refusal(
        e: crate::ask::replies::WideningError,
        subject: &str,
    ) -> crate::federation::Error {
        match e {
            crate::ask::replies::WideningError::Refused { rule, proposal } => {
                crate::federation::Error::MembershipAcceptanceRefused {
                    group_key_id: format!("proposal:{}", proposal.hex()),
                    member_key_id: subject.to_owned(),
                    rule,
                }
            }
            other => crate::federation::Error::InvalidArgument(format!("{subject}: {other}")),
        }
    }

    /// Every 64-hex row id under a `cites` member of a JSON envelope.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    fn cited_rows(v: &serde_json::Value, out: &mut Vec<crate::federation::edition2::names::RowId>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    if k == "cites" {
                        for c in x.as_array().into_iter().flatten() {
                            if let Some(r) = c.as_str().and_then(|h| Self::voice_row_id(h).ok()) {
                                out.push(r);
                            }
                        }
                    }
                    Self::cited_rows(x, out);
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| Self::cited_rows(x, out)),
            _ => {}
        }
    }

    /// The row id (64 hex) a voice surface names, as a [`RowId`].
    ///
    /// [`RowId`]: crate::federation::edition2::names::RowId
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    fn voice_row_id(
        row_id_hex: &str,
    ) -> Result<crate::federation::edition2::names::RowId, crate::federation::Error> {
        crate::federation::edition2::store::id_of_hex(row_id_hex)
            .map(crate::federation::edition2::names::RowId)
            .ok_or_else(|| {
                crate::federation::Error::InvalidArgument(format!(
                    "second-signer voice: {row_id_hex:?} is not an edition-2 row id (64 lowercase hex)"
                ))
            })
    }

    /// v62.0.0 (v62 P8-fix5) — **the state of a row a voice concerns**:
    /// `Seated`, or `Waiting` with its held reason
    /// ([`crate::federation::FederationDirectory::voice_status`]).
    ///
    /// # Errors
    /// A row id that is not 64 hex; directory reads.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn voice_status(
        &self,
        row_id_hex: &str,
    ) -> Result<
        crate::federation::edition2::second_signer_voice::VoiceOutcome,
        crate::federation::Error,
    > {
        let rid = Self::voice_row_id(row_id_hex)?;
        self.federation_directory().voice_status(&rid).await
    }

    /// v62.0.0 (v62 P8-fix5) — **a held row's voice, drafted** for a hardware
    /// or remote signer whose identity-ref is `signer_iss` (the
    /// `self_at_login` draft shape): sign `sig_structure`, then submit
    /// `Draft::assemble(signature)` with [`Self::submit_voice`]. A host with
    /// only a [`crate::federation::edition2::second_signer_voice::HeldRow`] drafts from its `statement` with
    /// [`crate::federation::edition2::second_signer_voice::voice_draft`].
    ///
    /// # Errors
    /// No statement of the row held; `signer_iss` not an identity-ref.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn voice_draft(
        &self,
        row_id_hex: &str,
        signer_iss: &str,
    ) -> Result<crate::federation::edition2::emit::Draft, crate::federation::Error> {
        let rid = Self::voice_row_id(row_id_hex)?;
        let st = crate::federation::edition2::second_signer_voice::held_statement(
            &*self.federation_directory(),
            &rid,
        )
        .await?
        .ok_or_else(|| {
            crate::federation::Error::InvalidArgument(format!(
                "voice_draft: no statement of row {row_id_hex} is held"
            ))
        })?;
        crate::federation::edition2::second_signer_voice::voice_draft(&st, signer_iss)
    }

    /// v62.0.0 (WD-fix3 rev 2) — run a statement door under THIS Engine's
    /// bytes plane: the descent the door runs in its own admission
    /// ([`withdrawn_content::descend_at_admission`](crate::federation::withdrawn_content::descend_at_admission))
    /// evicts through [`Self::purge_evict_blob`] (which retracts this node's
    /// holding claims when it has a LocalSigner) instead of the directory's
    /// own eviction (bytes only).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn with_own_bytes<T, Fut>(&self, fut: Fut) -> T
    where
        Fut: std::future::Future<Output = T>,
    {
        crate::federation::withdrawn_content::with_door_bytes(
            std::sync::Arc::new(EngineBytesOwned(self.clone())),
            Box::pin(fut),
        )
        .await
    }

    /// v62.0.0 (WD-fix1) — **a row id as this node holds it**, as a NAMED
    /// state ([`HeldRowState`](crate::federation::withdrawn_content::HeldRowState)):
    /// held; withdrawn (descended under an admitted withdrawal, which it
    /// names); purged under another basis; or not held. `get_attestation`
    /// answers `None` alike for a descended row and one never seen; a host
    /// that reads by id asks this to tell them apart.
    ///
    /// # Errors
    /// Directory reads.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn held_row_state(
        &self,
        attestation_id: &str,
    ) -> Result<crate::federation::withdrawn_content::HeldRowState, crate::federation::Error> {
        crate::federation::withdrawn_content::held_row_state(
            self.federation_directory().as_ref(),
            attestation_id,
        )
        .await
    }

    /// v62.8.0 — **why a row reads or does not**: each statement this node
    /// holds of `row_id` with whether it is a voice of its `iss`
    /// ([`VoiceReading`](crate::ask::admit::VoiceReading)): proven, or what
    /// its proof waits on. A statement that is not proven is stored, is
    /// served to peers as before, and is no part of any reading (CC 2.6.1.7,
    /// CC 2.6.1.8 step 8). Empty where the row is not held.
    ///
    /// # Errors
    /// Directory reads.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn voice_readings(
        &self,
        row_id: &[u8; 32],
    ) -> Result<Vec<([u8; 32], crate::ask::admit::VoiceReading)>, crate::federation::Error> {
        crate::ask::voice_gate::why(
            self.federation_directory().as_ref(),
            &crate::federation::edition2::names::RowId(*row_id),
        )
        .await
    }

    /// v62.0.0 (WD-fix1) — the sweep's state: not yet run (since this
    /// Engine was constructed), caught up (nothing to do), or behind.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn withdrawn_content_sweep_state(
        &self,
    ) -> crate::federation::withdrawn_content::SweepState {
        self.withdrawn_sweep.lock().await.state()
    }

    /// The landed row a withdrawal names.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn withdrawal_target(
        &self,
        row_id_hex: &str,
    ) -> Result<crate::federation::Attestation, crate::federation::Error> {
        self.federation_directory()
            .get_attestation(row_id_hex)
            .await?
            .ok_or_else(|| {
                crate::federation::Error::InvalidArgument(format!(
                    "withdraw_statement: no row {row_id_hex} has landed here"
                ))
            })
    }

    /// v30.2.0 (CIRISPersist#607) — push this node's federation key id down to
    /// whichever concrete backend is wired, so admission gates can resolve
    /// "does THIS NODE trust that root" instead of asking the attester about
    /// itself.
    ///
    /// Covers every backend the Engine can hold. A gate reachable on one
    /// backend and silently absent on another is this repo's recurring class
    /// (#541, AV-77), so the fan-out is exhaustive rather than
    /// whichever-one-the-test-used.
    fn set_backend_node_key_id(&self, key_id: &str) {
        // v30.3.1 — on the NO-BACKEND build every arm below is configured out,
        // so `key_id` is genuinely unused and `-D warnings` (set workflow-wide
        // in ci.yml) makes that an error. Said explicitly here rather than
        // renaming the parameter `_key_id`, which would read as "unused" in the
        // builds where it is the entire point of the method.
        #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
        let _ = key_id;
        #[cfg(feature = "sqlite")]
        if let Some(b) = self.sqlite_backend() {
            b.set_node_key_id(key_id);
        }
        #[cfg(feature = "postgres")]
        if let Some(b) = self.postgres_backend() {
            b.set_node_key_id(key_id);
        }
    }

    /// Borrow the SQLite backend Arc, if this Engine was constructed
    /// with a `sqlite://` DSN. Returns `None` for Postgres-backed
    /// Engines (or when the `sqlite` feature is off).
    ///
    /// The returned `Arc<SqliteBackend>` implements
    /// [`FederationDirectory`](crate::federation::FederationDirectory)
    /// and [`OutboundQueue`](crate::outbound::OutboundQueue)
    /// directly — consumers call those trait methods through the
    /// concrete handle.
    #[cfg(feature = "sqlite")]
    pub fn sqlite_backend(&self) -> Option<&Arc<SqliteBackend>> {
        match &self.backend {
            BackendDispatch::Sqlite(b) => Some(b),
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(_) => None,
        }
    }

    /// Borrow the Postgres backend Arc, if this Engine was
    /// constructed with a `postgresql://` / `postgres://` DSN.
    /// Returns `None` for SQLite-backed Engines (or when the
    /// `postgres` feature is off).
    ///
    /// The returned `Arc<PostgresBackend>` implements
    /// [`FederationDirectory`](crate::federation::FederationDirectory)
    /// and [`OutboundQueue`](crate::outbound::OutboundQueue)
    /// directly — consumers call those trait methods through the
    /// concrete handle.
    #[cfg(feature = "postgres")]
    pub fn postgres_backend(&self) -> Option<&Arc<PostgresBackend>> {
        match &self.backend {
            BackendDispatch::Postgres(b) => Some(b),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(_) => None,
        }
    }

    /// v1.2.0 (CIRISPersist#48) — borrow a per-backend
    /// [`MaintenanceService`](crate::maintenance::MaintenanceService)
    /// handle wrapping the Engine's underlying backend Arc.
    ///
    /// Returns an [`EngineMaintenance`] enum that mirrors the
    /// [`BackendDispatch`] variants. Consumers `match` on the
    /// returned variant to call the trait methods (the trait isn't
    /// object-safe — RPITIT precludes `&dyn MaintenanceService`).
    ///
    /// Cheap: each variant clones the inner backend `Arc` once.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn maintenance(&self) -> EngineMaintenance {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => EngineMaintenance::Postgres(
                crate::maintenance::postgres::PostgresMaintenanceBackend::new(b.clone()),
            ),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => EngineMaintenance::Sqlite(
                crate::maintenance::sqlite::SqliteMaintenanceBackend::new(b.conn_handle()),
            ),
        }
    }

    /// v1.11.0 (CIRISPersist#89) — Rust-public ingest facade: run the
    /// FSD §3.3 pipeline (`schema → verify → scrub → decompose →
    /// backend insert`) over a raw wire body.
    ///
    /// This is the Rust-side sibling of the PyO3
    /// `Engine.receive_and_persist`: relay consumers (CIRISLensCore,
    /// sovereign-mode CIRISEdge) that hold an [`Engine`] can ingest
    /// without going through the Python wheel.
    ///
    /// # Caller-supplied scrubber
    ///
    /// The `scrubber` is NOT owned by the `Engine` and is NOT
    /// defaulted. A relay consumer (already-scrubbed upstream) passes
    /// `&NullScrubber`; a first-hop deployment passes its real
    /// PII-scrubber. `Scrubber` is object-safe, so `&dyn Scrubber`
    /// works for any impl.
    ///
    /// # Facade-internal dependencies
    ///
    /// - **Canonicalizer**: persist's default
    ///   [`PythonJsonDumpsCanonicalizer`](crate::verify::PythonJsonDumpsCanonicalizer)
    ///   — a stateless unit struct; no `Engine` state.
    /// - **Key id**: the scrub-envelope `scrub_key_id` is the Engine's derived
    ///   federation key id (the signer's
    ///   [`current_alias`](ciris_keyring::HardwareSigner::current_alias) when it
    ///   cannot resolve). v62.0.5 — the pipeline signs nothing (the scrub
    ///   signature is retired); it takes the key id and no signer.
    ///
    /// Adds zero new `Engine` fields — every dependency is either
    /// already composed or facade-internal.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn receive_and_persist(
        &self,
        bytes: &[u8],
        scrubber: &dyn Scrubber,
    ) -> Result<crate::ingest::BatchSummary, crate::ingest::IngestError> {
        self.receive_and_persist_with(bytes, scrubber, crate::ingest::VerifyMode::Full)
            .await
    }

    /// v2.0 (CIRISPersist#91) — relay ingest facade for batches that arrived
    /// **already Edge-verified**: [`Self::receive_and_persist`] under
    /// [`VerifyMode::TrustPreVerified`](crate::ingest::VerifyMode::TrustPreVerified).
    /// Legitimate only for a relay holding an Edge `verify_outcome` for the
    /// batch; the direct-ingest path keeps `VerifyMode::Full`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn receive_and_persist_pre_verified(
        &self,
        bytes: &[u8],
        scrubber: &dyn Scrubber,
    ) -> Result<crate::ingest::BatchSummary, crate::ingest::IngestError> {
        self.receive_and_persist_with(bytes, scrubber, crate::ingest::VerifyMode::TrustPreVerified)
            .await
    }

    /// v2.0 (CIRISPersist#91) — [`Self::receive_and_persist`] with an explicit
    /// [`VerifyMode`](crate::ingest::VerifyMode).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn receive_and_persist_with(
        &self,
        bytes: &[u8],
        scrubber: &dyn Scrubber,
        verify_mode: crate::ingest::VerifyMode,
    ) -> Result<crate::ingest::BatchSummary, crate::ingest::IngestError> {
        // The scrub envelopes' `scrub_key_id` FKs to `federation_keys(key_id)`:
        // the DERIVED federation key id, the alias only when it cannot resolve.
        let key_id = self
            .local_derived_key_id()
            .await
            .unwrap_or_else(|_| self.signer.current_alias().to_owned());
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                let pipeline = crate::ingest::IngestPipeline {
                    backend: &**arc,
                    canonicalizer: &crate::verify::PythonJsonDumpsCanonicalizer,
                    scrubber,
                    signer_key_id: &key_id,
                };
                pipeline.receive_and_persist_with(bytes, verify_mode).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                let pipeline = crate::ingest::IngestPipeline {
                    backend: &**arc,
                    canonicalizer: &crate::verify::PythonJsonDumpsCanonicalizer,
                    scrubber,
                    signer_key_id: &key_id,
                };
                pipeline.receive_and_persist_with(bytes, verify_mode).await
            }
        }
    }

    /// v62.0.2 — keep this node's own trace as the agent emitted it, unscrubbed
    /// and local-only ([`crate::ingest::keep_trace_local`]). Share it with
    /// [`crate::ingest::seal_trace_row`] (scrubs at the trace's level and
    /// signs the federation copy) and the batch door.
    ///
    /// # Errors
    /// As [`crate::ingest::keep_trace_local`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn keep_trace_local(
        &self,
        trace: &serde_json::Value,
    ) -> Result<crate::ingest::KeptLocal, crate::ingest::IngestError> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => crate::ingest::keep_trace_local(&**arc, trace).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => crate::ingest::keep_trace_local(&**arc, trace).await,
        }
    }

    /// #846 (`BLOB_REPLICATION.md` §5) — this node's derived key and the
    /// operator's family predicate: the two halves of "local-or-family",
    /// as the one predicate every proxy classification runs.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn local_or_family_parts(
        &self,
    ) -> Result<(String, Option<crate::federation::FamilyPredicate>), crate::federation::BlobError>
    {
        let our_key = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("local derived key id: {e}"))
        })?;
        let fam = self
            .disk_pressure_config()
            .and_then(|c| c.is_family.clone());
        Ok((our_key, fam))
    }

    /// #846 (§5) — the row's provenance (delegates to the backend's
    /// [`blob_provenance`](crate::federation::BlobStorage::blob_provenance)).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn blob_provenance(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<crate::federation::BlobProvenanceRow>, crate::federation::BlobError> {
        use crate::federation::BlobStorage;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => arc.blob_provenance(sha256).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => arc.blob_provenance(sha256).await,
        }
    }

    /// v52.0.0 (CIRISPersist#955) — **invite `invitee` into `group`**: emit a
    /// `membership:proposal:v1` row under this engine's signer (the inviter;
    /// a founder under `founder_only`, any member otherwise), placed at the
    /// group (`scope` = `family` or `community`), naming the invitee and the
    /// offered `role`, live until `expires_at` (at most 30 days out). Returns
    /// the proposal's attestation id — what the invitee's reply references.
    /// The group's quorum is NOT asked here: it signs the widening that
    /// admits the member once they accept.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn propose_membership(
        &self,
        scope: &str,
        group_key_id: &str,
        invitee_key_id: &str,
        role: Option<&str>,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<
        crate::federation::edition2::second_signer_voice::VoiceOutcome,
        crate::federation::Error,
    > {
        self.emit_attestation_self(crate::federation::membership_acceptance::proposal_input(
            scope,
            group_key_id,
            invitee_key_id,
            role,
            expires_at,
        ))
        .await
    }

    /// CIRISPersist#973 (CC 3.2 T3 / T4a) — **the signed envelope of a new
    /// acceptance edge toward `root_key_id`**: `dimension: trust:accepts:v1`,
    /// the `scope` this node accepts the root for, and the
    /// `attached_head_digest` of the lineage head it attaches on (omitted for
    /// a key root). Emit it as a `delegates_to` with `attested_key_id` = the
    /// root. A `delegates_to` toward a root without the label gives no
    /// acceptance; a labelled one without the head is refused
    /// `trust_root_head_unnamed`. See
    /// [`acceptance_edge_envelope`](crate::federation::canonical_community::acceptance_edge_envelope).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn trust_acceptance_envelope(
        &self,
        _root_key_id: &str,
        _scope: &[&str],
    ) -> Result<serde_json::Value, crate::federation::Error> {
        // v62: retired (a JSON envelope for a `delegates_to` acceptance edge; the edge is a statement); replacement: `ask::produce::accept_root` (`Engine::accept_root`)
        Err(crate::federation::Error::Unsupported {
            method: "trust_acceptance_envelope",
        })
    }

    /// v52.0.0 (CIRISPersist#946; CC 3.3.1) — **the standing
    /// `consent:community_trust` grant for `node`**, or `None`: the capture
    /// gate's answer, read over the held v62 rows about the node by causal
    /// past (a grant stands where no withdrawal of it, or standing revoke of
    /// its party, causally follows it; `None` is "no grant held here"). See
    /// [`community_trust_consent`](crate::federation::community_trust_consent).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn community_trust_consent_for(
        &self,
        node_key_id: &str,
    ) -> Result<Option<crate::federation::Attestation>, crate::federation::Error> {
        use crate::federation::community_trust_consent::community_trust_consent_for;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                community_trust_consent_for(arc.as_ref(), node_key_id).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                community_trust_consent_for(arc.as_ref(), node_key_id).await
            }
        }
    }

    /// v52.0.0 (CIRISPersist#950, for CIRISEdge#734) — **mint this node's
    /// Signed Tree Head over a chunk-DAG file's stream**, under the engine's
    /// PQC LocalSigner (the announcing signer; its derived key is the
    /// producer `put_stream_sth` verifies against). `chunk_shas` are the
    /// stream's chunk shas in `seq` order; the STH covers the first
    /// `tree_size`. Nothing is stored — publish it with `put_stream_sth`,
    /// which recomputes the root from this node's chunks and refuses a
    /// disagreeing one by name. See
    /// [`stream_sth::produce_stream_sth`](crate::federation::stream_sth::produce_stream_sth).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn sign_stream_sth(
        &self,
        stream_id: &str,
        chunk_shas: &[[u8; 32]],
        tree_size: u64,
    ) -> Result<ciris_verify_core::transparency::SignedTreeHead, crate::federation::BlobError> {
        let local = self.announcing_signer().await?;
        crate::federation::stream_sth::produce_stream_sth(
            local,
            stream_id,
            chunk_shas,
            tree_size,
            crate::host::clock::now(),
        )
        .await
    }

    /// v52.0.0 (CIRISPersist#954) — **abandon an unsealed stream this node
    /// owns.** A streaming publish refused midway leaves chunk rows, index
    /// rows and per-chunk content key-grant sets that replicate to the
    /// owner's devices for bytes that will never be sealed. This door, for
    /// the stream's OWNER only (this Engine's derived key) and only before a
    /// seal: tombstones the stream (the id is never reused; the chunk door
    /// and the seal refuse it as `stream_abandoned`), drops its index rows,
    /// evicts its sealed chunk rows (a plaintext chunk's bytes stay: they are
    /// content-addressed and may be shared). The content key-grant sets
    /// already emitted for those chunks are NOT withdrawn: CC 3 says a shared
    /// key cannot be retroactively un-shared, and the withdraws gate refuses
    /// one naming a `key_grant` row. On a peer that never received the bytes
    /// such a set stays an inert pending row; nothing opens with it.
    /// Idempotent: a second call answers `already: true`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn abandon_stream(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::chunk_dag_cascade::AbandonReport, crate::federation::BlobError>
    {
        use crate::federation::BlobStorage;
        let me = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("abandon_stream: signer: {e}"))
        })?;
        let floor = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => arc.abandon_stream_floor(stream_id, &me).await?,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => arc.abandon_stream_floor(stream_id, &me).await?,
        };
        Ok(crate::federation::chunk_dag_cascade::AbandonReport {
            already: floor.already,
            chunks_dropped: floor.chunks_dropped,
            bytes_evicted: floor.bytes_evicted,
        })
    }

    /// v43.0.0 (`FSD/BLOB_ENCRYPTION_AT_REST.md` §11.2) — **THE write door.**
    ///
    /// Store `plaintext` at `cohort_scope`, and let the substrate decide
    /// everything else. The caller supplies the cohort and, for
    /// `community` / `affiliations`, WHICH community; it never supplies the
    /// tier, and it never supplies sealed bytes.
    ///
    /// The tier is resolved from the DIRECTORY (`resolve_write_tier`):
    /// - **Plaintext** (commons, an AUTHORIZED infrastructure community — CC
    ///   4.4.3.2.1 — or a `public` room, CC 3.2) → stored as given, the
    ///   holding claim at `federation`, row records the scope;
    /// - **InvisibleEncrypted** (`self` / `family`) → the self/family cascade:
    ///   fresh DEK, wrapped to every active occurrence, the holding claim at
    ///   `self` / the family (v55.0.0, CIRISPersist#989);
    /// - **CommunityDek** → the community cascade under the current epoch DEK,
    ///   wrapped to every active member, AND the holding claim announced at
    ///   the community's scope — it reaches the roster only (v55.0.0,
    ///   CIRISPersist#989; the retired `holds_bytes` claim was at
    ///   `federation`).
    ///
    /// There is no other consumer-reachable write that accepts an encrypted
    /// cohort. The commons doors (`put_blob_signing`, `put_blob_json`) record
    /// `federation` by construction and cannot be pointed at a private
    /// cohort. That is what makes I1 (§11.10) true rather than checked.
    ///
    /// `aad` (#831, §11.2 (7)) — caller-supplied associated data, bound into
    /// the seal and NEVER stored; [`read_blob_as`](Engine::read_blob_as) must
    /// be given the same bytes or the open fails. Bind the referencing row
    /// (author, signed instant, epoch) so a ciphertext lifted onto another
    /// row does not open there. Refused (`InvalidArgument`) at a plaintext
    /// tier: nothing to bind to. Pass `None` for the v43 behaviour.
    ///
    /// `pqc` — CIRISPersist#851 §20.5: a classical-only claim is confined to
    /// local tier (CC 5.3.2.4.3.1); with a LocalSigner the claim is
    /// hybrid-signed so peers admit it.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_blob_scoped(
        &self,
        cohort_scope: &str,
        community_key_id: Option<&str>,
        plaintext: &[u8],
        media_type: Option<&str>,
        aad: Option<&[u8]>,
    ) -> Result<crate::federation::PutBlobScopedResult, crate::federation::BlobError> {
        self.ensure_minter_sentinels_resolved().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("V145 minter sentinel (#848): {e}"))
        })?;
        // §20.5 — hybrid-only: no PQC LocalSigner, no announcement.
        let local = self.announcing_signer().await?;
        use crate::federation::at_rest_cascade::orchestrate::put_blob_scoped;
        let r = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                put_blob_scoped(
                    arc.as_ref(),
                    local,
                    cohort_scope,
                    community_key_id,
                    plaintext,
                    media_type,
                    aad,
                )
                .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                put_blob_scoped(
                    arc.as_ref(),
                    local,
                    cohort_scope,
                    community_key_id,
                    plaintext,
                    media_type,
                    aad,
                )
                .await
            }
        }?;
        // #848 (§14) — the key follows the bytes: the set the cascade
        // reported is emitted through the attestation store so it replicates.
        if let Some(_axis) = &r.key_grant_emission {}
        Ok(r)
    }

    /// CIRISPersist#851 §20.5 (operator ruling) — **the announcing signer:
    /// hybrid/PQC only, no legacy fallback.** Every door that emits a
    /// holding claim signs with this node's PQC
    /// `LocalSigner`; an Engine without one (a classical `with_hardware_signer`
    /// build, or `from_shared` with no local key) holds and reads but does not
    /// announce, and says so here rather than storing bytes under a claim no
    /// peer will admit (CC 5.3.2.4.3.1).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn announcing_signer(
        &self,
    ) -> Result<&crate::signing::LocalSigner, crate::federation::BlobError> {
        // PR #852 review — ONE identity per announcing engine. In the
        // `from_shared_with_local` shape the composed signer and the LocalSigner
        // may be different keys; the cascades record the node (composed) as
        // author / minter / stream-owner while claims and KeyGrant sets are
        // signed by the LocalSigner, so peers reject every set and
        // `check_stream_head_matches` rejects every seal. Refuse here rather
        // than store content whose key can never follow it.
        let local = self.local_signer.as_deref().ok_or_else(|| {
            crate::federation::BlobError::AttestationEmissionFailed(
                "hybrid-only: this engine has no PQC LocalSigner and cannot announce a \
                 holding claim (CIRISPersist#851 §20.5 / CC 5.3.2.4.3.1); \
                 construct with `with_signer` / `with_hardware_signer_hybrid` / \
                 `try_from_shared_with_local` to announce"
                    .into(),
            )
        })?;
        let node = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("announcing signer: node key: {e}"))
        })?;
        // §20.5 — ONE predicate, asked by every announcing door (Rust and
        // PyO3 alike). It lives in `federation::blobs` because keeping it here
        // is what let the PyO3 door keep announcing through a foreign key for
        // a whole review round after this one was fixed.
        crate::federation::blobs::check_announcing_signer(local, &node)?;
        Ok(local)
    }

    /// CIRISPersist#851 (`BLOB_REPLICATION.md` §20.3) — **publish this
    /// node's own content-only occurrence under `identity_key_id`**, signed
    /// with this Engine's LocalSigner and admitted through the gated door, so
    /// it is born replicable: the IdentityOccurrence plane advertises it and
    /// a far node admits it through the same gate, lifting this node to its
    /// owner through the live owner binding (§20.2). What a node runs once
    /// its owner binding exists — the node-class occurrence CIRISEdge's
    /// `provision_engine_occurrence` used to write through the trusted-local
    /// door, where nothing could carry it. Requires a LocalSigner.
    ///
    /// `valid_until` — v44.5.0 (CIRISPersist#855, §21.2): carried into the
    /// signed envelope and the typed row, truncated to the millisecond before
    /// signing. `put_identity_occurrence` is a last-signed-wins upsert whose
    /// `DO UPDATE` carries `valid_until`, so a republish with `None` REPLACES
    /// a stored expiry with none; a caller healing a row onto the plane passes
    /// the expiry the row already carries.
    ///
    /// v62.0.0 (v62 P8; O1's bind, CC 3.3.6) — an edition-2
    /// `identity:occurrence` bind: this node's key states its OWN voice; the
    /// AUTHOR (the identity, or an agent identity's owner) signs with
    /// `author_signer`, or its voice comes back as `author_draft` for the
    /// owner's pen (submit the signed statement through
    /// [`Self::put_edition2_statement`]). Never authored by the node alone for
    /// another identity; the self pair (`identity_key_id` = this node) lands on
    /// its one statement. See
    /// [`crate::federation::key_grant::publish_self_occurrence_with_local_signer`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn publish_self_occurrence(
        &self,
        identity_key_id: &str,
        device_class: &str,
        valid_until: Option<chrono::DateTime<chrono::Utc>>,
        author_signer: Option<&crate::signing::LocalSigner>,
    ) -> Result<
        crate::federation::edition2::occurrence::OccurrenceBindOutcome,
        crate::federation::Error,
    > {
        let local = self.local_signer.as_ref().ok_or_else(|| {
            crate::federation::Error::InvalidArgument(
                "publish_self_occurrence requires a LocalSigner to hybrid-sign the occurrence \
                 (BLOB_REPLICATION.md §20.3); this engine has none"
                    .into(),
            )
        })?;
        // The occurrence published is THIS NODE's: the LocalSigner must be the
        // node's identity (an Engine over a shared backend may compose a
        // different classical signer — PR #852 review, round five).
        let me = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::Error::Backend(format!("publish_self_occurrence: node key: {e}"))
        })?;
        let local_id = local.federation_id().await;
        // v62.0.0 (E11 round 3, reviewed by P8 fix3) — since cut B
        // `local_derived_key_id` IS the LocalSigner's identity-ref on a
        // composite engine, so `local_id != me` alone can never fire. Two
        // further facts make the LocalSigner this node's:
        // - its classical half is the COMPOSED signer's key (the earlier
        //   check's content: the composite identity-ref binds that Ed25519
        //   half, so an engine composing one classical key and signing with
        //   another holds two identities). `with_signer`,
        //   `with_hardware_signer_hybrid` (`from_hardware_parts` over the same
        //   classical) and an Edge keyring rebuild all satisfy it;
        // - it is the node key the store already knows (`node_key_id`, set by
        //   the Engine that opened it): a shared backend opened by another
        //   identity is not this signer's node.
        let composed = self.signer.public_key().await.map_err(|e| {
            crate::federation::Error::Backend(format!(
                "publish_self_occurrence: the composed signer's public key: {e}"
            ))
        })?;
        self.ensure_backend_node_key().await;
        let store_node = crate::federation::FederationDirectory::node_key_id(
            self.federation_directory().as_ref(),
        );
        if local_id != me
            || composed.as_slice() != local.ed25519_public_key_bytes().as_slice()
            || store_node.as_deref().is_some_and(|k| k != local_id)
        {
            return Err(crate::federation::Error::InvalidArgument(format!(
                "publish_self_occurrence: the LocalSigner ({local_id}) is not this node's identity \
                 ({me}); a node publishes only its own occurrence (BLOB_REPLICATION.md §20.3)",
            )));
        }
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::federation::key_grant::publish_self_occurrence_with_local_signer(
                    b.as_ref(),
                    local,
                    identity_key_id,
                    device_class,
                    valid_until,
                    author_signer,
                )
                .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::federation::key_grant::publish_self_occurrence_with_local_signer(
                    b.as_ref(),
                    local,
                    identity_key_id,
                    device_class,
                    valid_until,
                    author_signer,
                )
                .await
            }
        }
    }

    /// CIRISPersist#848 (`BLOB_REPLICATION.md` §16, I66) — **resolve
    /// the V145 minter sentinel to this node's own key**, at construction,
    /// the first moment the backend and the signer exist together. Runs before any read; a sentinel that survives aborts the
    /// boot. Idempotent: a no-op on every boot but the first after V145.
    /// #848 (I66) — **resolve V145's minter sentinel before the first door
    /// that reads or writes the community-DEK plane.** The DSN constructors
    /// resolve at boot; an `Engine` over a shared backend
    /// ([`from_shared`](Self::from_shared) / [`try_from_shared_with_local`](Self::try_from_shared_with_local)) is
    /// synchronous and cannot, so every DEK-plane door calls this first: an
    /// atomic load once the backend reports resolved, the same resolver
    /// otherwise — and a survivor fails THIS call (fail-secure) rather than
    /// leaving old bindings unreadable in silence (CIRISPersist#850 review).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn ensure_minter_sentinels_resolved(&self) -> Result<(), EngineError> {
        let resolved = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.minter_sentinel_resolved(),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.minter_sentinel_resolved(),
        };
        if resolved {
            return Ok(());
        }
        self.resolve_minter_sentinels_at_boot().await
    }

    /// v61 (CIRISPersist#1122) — the boot leg of
    /// [`transport_routes::sweep_agent_routes`](crate::federation::transport_routes::sweep_agent_routes):
    /// a route an agent key published before v61 is deleted. Logged, never an
    /// abort.
    async fn sweep_agent_routes_at_boot(&self) {
        #[cfg(any(feature = "postgres", feature = "sqlite"))]
        {
            let dir = self.federation_directory();
            match crate::federation::transport_routes::sweep_agent_routes(dir.as_ref()).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(
                    removed = n,
                    "agent-key transport routes removed at open (CIRISPersist#1122)"
                ),
                Err(e) => tracing::warn!(
                    error = %e,
                    "agent-key route sweep could not run at open; the next open retries (#1122)"
                ),
            }
        }
    }

    async fn resolve_minter_sentinels_at_boot(&self) -> Result<(), EngineError> {
        // No Ed25519 federation identity ⇒ nothing to resolve TO — but a
        // sentinel that exists is still a minter of nobody, and the boot must
        // not proceed on it (fail-secure: the backend counts and refuses).
        let key = self.local_derived_key_id().await.ok();
        #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
        let _ = key;
        #[cfg(feature = "sqlite")]
        if let Some(b) = self.sqlite_backend() {
            let n = b
                .repair_minter_sentinel(key.as_deref())
                .await
                .map_err(EngineError::Store)?;
            if n > 0 {
                tracing::info!(rows = n, node = ?key, "V145 minter sentinel resolved (#848)");
            }
        }
        #[cfg(feature = "postgres")]
        if let Some(b) = self.postgres_backend() {
            let n = b
                .repair_minter_sentinel(key.as_deref())
                .await
                .map_err(EngineError::Store)?;
            if n > 0 {
                tracing::info!(rows = n, node = ?key, "V145 minter sentinel resolved (#848)");
            }
        }
        Ok(())
    }

    /// v43.0.0 (§11.6) — **the retention policy the sweep enforces.**
    /// `Some(n)`: the sweep may evict and destroy epochs more than `n` behind
    /// the current one; `None` (the default): retain indefinitely, the sweep
    /// only disables. Without this on the surface a deployment could run a
    /// sweep that was structurally unable to evict anything (C3-4).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn community_dek_set_retain_past_epochs(
        &self,
        community_key_id: &str,
        retain_past_epochs: Option<u64>,
    ) -> Result<(), crate::federation::BlobError> {
        self.ensure_minter_sentinels_resolved().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("V145 minter sentinel (#848): {e}"))
        })?;
        use crate::federation::BlobStorage as _;
        // #848 — the policy rides this node's own pointer row.
        let minter = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("local derived key id: {e}"))
        })?;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                arc.community_dek_set_retain_past_epochs(
                    community_key_id,
                    &minter,
                    retain_past_epochs,
                )
                .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                arc.community_dek_set_retain_past_epochs(
                    community_key_id,
                    &minter,
                    retain_past_epochs,
                )
                .await
            }
        }
    }

    /// #832 (§12.5, I37) — **the live-stream handle**: the chunks of
    /// `stream_id` so far in `seq` order, each with the tier its row records
    /// and its plaintext size, plus the latest producer-signed STH's
    /// `tree_size` — one snapshot. The DVR / catch-up read: a blob is
    /// addressable only once immutable, and this is the join between the
    /// STH plane and the chunk rows that exist before any seal.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn stream_chunks(
        &self,
        stream_id: &str,
    ) -> Result<crate::federation::StreamChunks, crate::federation::BlobError> {
        use crate::federation::BlobStorage;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => arc.stream_chunks(stream_id).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => arc.stream_chunks(stream_id).await,
        }
    }

    /// v6.1.0 (CIRISPersist#161 Ask 2/4, CEG §11.7.1 / §10.1.4) — the
    /// **retroactive key-grant ADD re-wrap** for a **family** member-add.
    ///
    /// Run *after* `put_family` admits a new member: for every existing
    /// family-scope at-rest blob the cohort already holds grants on, recover
    /// the DEK (via persist's content-master self-retention grant), wrap it
    /// to the new member's active occurrences, and record the grants —
    /// making the pre-existing family content reachable to the newcomer.
    /// Idempotent (re-running adds nothing) and fail-secure (a keyless
    /// newcomer occurrence is excluded, never granted — surfaced as
    /// `hard_case:recipient_excluded`). Emits one
    /// `hard_case:family_membership_change` per newcomer.
    ///
    /// Does NOT retroactively revoke past grants of *removed* members —
    /// forward secrecy is automatic (the per-write fresh DEK means future
    /// writes simply exclude them). Returns the
    /// [`RekeyResult`](crate::federation::at_rest_cascade::orchestrate::RekeyResult).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn rekey_family_member_add(
        &self,
        family_key_id: &str,
        new_member_identity_key_id: &str,
    ) -> Result<
        crate::federation::at_rest_cascade::orchestrate::RekeyResult,
        crate::federation::BlobError,
    > {
        // v62.0.3: the family's recipients are the Kernel's (the concluded
        // room's seated keys and their live keys), not the member named here;
        // the walk is `regrant_content` over the family, which runs by itself
        // when the seating is admitted. Kept as the host's explicit re-run.
        let _ = new_member_identity_key_id;
        let report = self
            .regrant_content(Some(&crate::ask::content_grants::Cohort::Family(
                family_key_id.to_owned(),
            )))
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        Ok(rekey_result_of(&report))
    }

    /// v50.0.0 (CIRISPersist#916 review, N1) — an `Engine` over a shared
    /// backend (`from_shared*`) is built synchronously and never told the
    /// backend its key; the #916 doors tell it before they need it.
    ///
    /// v62.0.0 (LF-fix2, P4) — the same rule as the constructors
    /// ([`node_key_to_tell`]): no composite local signer tells nothing; an
    /// identity-ref replaces an earlier-form value and never a different
    /// identity-ref. A conflict is not overwritten: it is logged at `error`
    /// and the held key stands, so a door that compares this signer with the
    /// store's node (`publish_self_occurrence`) refuses on it.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn ensure_backend_node_key(&self) {
        let Some(local) = self.composite_local_signer() else {
            return;
        };
        let identity_ref = local.federation_id().await;
        let held = self.backend_node_key_id();
        match node_key_to_tell(held.as_deref(), &identity_ref) {
            Ok(Some(k)) => self.set_backend_node_key_id(&k),
            Ok(None) => {}
            Err((held, local)) => tracing::error!(
                held = %held,
                local = %local,
                "{}: the shared backend's node key is a different identity-ref; not replaced",
                NODE_KEY_CONFLICT
            ),
        }
    }

    /// v61.4.0 — **the seat door (CC C559, DERIVED, pending text)**: call it
    /// when this node's roster fold gains `member_key_id` in
    /// `community_key_id`. Where THIS node is a minter in the room it gives
    /// the newcomer the current epoch key now, without a content write:
    /// nothing due → its current epoch DEK is wrapped to the newcomer's live
    /// devices (no mint); a rotation due (a removal effective after its
    /// current epoch was minted) → its own counter rotates at the seat, the
    /// new epoch is minted with no content and wrapped to every current
    /// member's live devices. Either way the epoch-axis `key_grant` rows are
    /// emitted through the path a seal uses ([`Self::emit_key_grant`]).
    /// A keyless device is excluded (never a plaintext fallback); an epoch
    /// another node minted is reported, never touched; a re-run adds nothing.
    /// See [`community_dek::orchestrate::seat_community_member`](crate::federation::community_dek::orchestrate::seat_community_member).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn seat_community_member(
        &self,
        community_key_id: &str,
        _member_key_id: &str,
    ) -> Result<
        crate::federation::community_dek::orchestrate::SeatOutcome,
        crate::federation::BlobError,
    > {
        // v62: the community DEK epoch logic is deleted: epochs are minted by
        // devices, and a device's `key_grant` is a row it signs (`ask::produce::key_grant`
        // with a DEK it wrapped). This node mints no epoch in the room, so it
        // seats no one into one: the report's own word for that is `not_a_minter`.
        let minter = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("local derived key id: {e}"))
        })?;
        Ok(crate::federation::community_dek::orchestrate::SeatOutcome {
            seat: crate::federation::community_dek::orchestrate::SeatReport {
                community_key_id: community_key_id.to_owned(),
                minter_key_id: minter,
                skipped: Some("not_a_minter"),
                ..Default::default()
            },
            emission: None,
        })
    }

    /// v6.1.0 (CIRISPersist#161 Ask 2/4, CEG §11.7.1 / §10.1.4) — the
    /// retroactive ADD re-wrap for a **self** occurrence-add: a person
    /// admitting new device-occurrence(s) into their self-collective. Same
    /// idempotent + fail-secure contract as
    /// [`rekey_family_member_add`](Engine::rekey_family_member_add); the
    /// newcomers are `new_occurrence_key_ids`, the existing cohort is the
    /// identity's other active occurrences.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn rekey_self_occurrence_add(
        &self,
        identity_key_id: &str,
        new_occurrence_key_ids: &[String],
    ) -> Result<
        crate::federation::at_rest_cascade::orchestrate::RekeyResult,
        crate::federation::BlobError,
    > {
        // v62.0.3: the person's recipients are the Kernel's live devices
        // (`seat::person_keys`), not the keys named here; the walk is
        // `regrant_content` over the person, which runs by itself when the
        // device add is admitted. Kept as the host's explicit re-run.
        let _ = new_occurrence_key_ids;
        let report = self
            .regrant_content(Some(&crate::ask::content_grants::Cohort::Person(
                identity_key_id.to_owned(),
            )))
            .await
            .map_err(|e| crate::federation::BlobError::Backend(e.to_string()))?;
        Ok(rekey_result_of(&report))
    }

    /// v6.5.0 (CIRISPersist#183, CEG §8.1.12.7) — drive the full
    /// **"self at login"** flow: co-admit the app + agent occurrences of
    /// one user identity, cascade the Self DEK to both, partner +
    /// delegate, promote the delegation to the federation tier, and
    /// register reachability rows. Returns a [`SelfAtLoginOutcome`]
    /// summarizing what landed.
    ///
    /// **Precondition** (upstream of this call): the user's identity key
    /// and BOTH occurrence keys (app + agent) already exist as
    /// `federation_keys` rows (key registration is the steward/keyring
    /// path, not this flow). This method binds occurrences over those
    /// keys, it does not mint them.
    ///
    /// What it composes (none of this is reinvented here):
    /// 1. **Co-admit** — `put_identity_occurrence` for the app
    ///    (`device_class: phone|laptop`) and the agent
    ///    (`device_class: agent`) under one `identity_key` (#153).
    /// 2. **Self-DEK cascade** — [`Engine::rekey_self_occurrence_add`]
    ///    (v6.2.0) retroactively key-grant-wraps every existing
    ///    `cohort_scope: self` DEK to both newcomers (§8.1.12.4), so the
    ///    app and agent both decrypt. Fail-secure: a newcomer with no
    ///    `encryption_pubkeys` is excluded, reported in the outcome.
    /// 3. **Partner** — a `consent:partnership_grant` (user side) +
    ///    `consent:partnership_accept` (agent side) sharing one
    ///    `bilateral_pair_id`, written local-tier via
    ///    `attestation_upsert_local`.
    /// 4. **Delegate** — a `delegates_to(user → agent occurrence)` with
    ///    scope `[act_on_behalf, message_io, network_presence,
    ///    sub_delegation]` (§8.1.12.7), written local-tier.
    /// 5. **Promote** — [`Engine::attestation_promote`] (#172) flips the
    ///    delegation to the federation tier + hybrid-signs it so peers
    ///    verify the agent's authority (§10.1.5 — "show up on network").
    /// 6. **Reachability** — a `transport_destination` row per occurrence
    ///    that supplied one (§5.6.8.8.1).
    ///
    /// The `identity_type` of the user's key is expected to carry at
    /// least `{user}` per §7.0.1 (a set encoded in the TEXT column via
    /// [`crate::federation::types::identity_type::join_set`]); this flow
    /// reads occurrences, it does not rewrite the identity key's type.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn self_at_login(
        &self,
        input: SelfAtLoginInput,
    ) -> Result<SelfAtLoginOutcome, crate::federation::Error> {
        use crate::federation::edition2::occurrence::{
            current_roster_heads, publish_bind, BindTerms,
        };
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        // v62: the login's bind step on the new layer. What it did of consent
        // (the partnership grant and accept), the JSON delegation, the self-DEK
        // cascade and the `transport_destination` side table has no source in
        // v62 and is reported neutral (see `SelfAtLoginOutcome` fields below).
        let now = crate::host::clock::now();
        let directory = self.federation_directory();
        if let Some(signer) = &input.identity_signer {
            let signer_id = signer.federation_id().await;
            if signer_id != input.identity_key_id {
                return Err(crate::federation::Error::CustodyIsNotTheActor {
                    attestation_id: String::new(),
                    attesting_key_id: input.identity_key_id.clone(),
                    scrub_key_id: signer_id,
                });
            }
        }
        for key in [
            &input.identity_key_id,
            &input.app.occurrence_key_id,
            &input.agent.occurrence_key_id,
        ]
        .into_iter()
        .chain(input.app.identity_key_id.iter())
        .chain(input.agent.identity_key_id.iter())
        {
            if crate::federation::edition2::ingest::kid_of_identity_ref(key).is_none() {
                return Err(crate::federation::Error::malformed_row(
                    "identity_occurrence",
                    crate::federation::edition2::token::EARLIER_FORM_OBJECT,
                    format!("self_at_login: {key} is not an identity-ref (an earlier-form key id)"),
                ));
            }
        }
        let at_ms = u64::try_from(now.timestamp_millis()).unwrap_or(0);
        let agent_identity = input
            .agent
            .identity_key_id
            .clone()
            .unwrap_or_else(|| input.agent.occurrence_key_id.clone());
        let app_identity = input
            .app
            .identity_key_id
            .clone()
            .unwrap_or_else(|| input.identity_key_id.clone());
        let mut occurrences_published = Vec::new();
        let mut occurrences_pending = Vec::new();
        let mut bind_drafts = Vec::new();
        for (occ, identity, agent_leg) in [
            (&input.app, app_identity, false),
            (&input.agent, agent_identity.clone(), true),
        ] {
            // An agent bound under its OWN identity is authored by its owner:
            // an owner binding of the agent that the crate concludes. Without
            // one the agent has no occurrence (CC 3.3.6): pending, nothing stated.
            let author = if agent_leg && identity != input.identity_key_id {
                if Self::agent_is_owned(directory.as_ref(), &identity).await? {
                    input.identity_key_id.clone()
                } else {
                    occurrences_pending.push(occ.occurrence_key_id.clone());
                    continue;
                }
            } else {
                identity.clone()
            };
            let decode = |what: &str, b64: &str| {
                B64.decode(b64).map_err(|e| {
                    crate::federation::Error::InvalidArgument(format!(
                        "self_at_login: {what} is not base64: {e}"
                    ))
                })
            };
            let (head, further_heads) = current_roster_heads(directory.as_ref(), &identity)
                .await?
                .map_or((None, Vec::new()), |(h, f)| (Some(h), f));
            let terms = BindTerms {
                author: author.clone(),
                identity_key_id: identity.clone(),
                occurrence_key_id: occ.occurrence_key_id.clone(),
                device_class: occ.device_class.clone(),
                asserted_at_ms: at_ms,
                hardware_attestation: occ
                    .hardware_attestation
                    .as_deref()
                    .map(|h| decode("hardware_attestation", h))
                    .transpose()?,
                encryption_pubkeys: match &occ.encryption_pubkeys {
                    Some(e) => Some((
                        decode("encryption_pubkeys.x25519", &e.x25519_base64)?,
                        decode("encryption_pubkeys.ml_kem_768", &e.ml_kem_768_base64)?,
                    )),
                    None => None,
                },
                transport: occ.transport.clone(),
                head,
                further_heads,
                // CC 2.1 at pre12: the bind states its placement. A node's or
                // agent's own route (identity = occurrence) is carried at the
                // commons; a person's device is at the person's own cohort.
                cohort_scope: Some(
                    if identity == occ.occurrence_key_id {
                        "federation"
                    } else {
                        "self"
                    }
                    .to_owned(),
                ),
                ..BindTerms::default()
            };
            let author_signer = match &input.identity_signer {
                Some(signer) if signer.federation_id().await == terms.author => {
                    Some(signer.as_ref())
                }
                _ => None,
            };
            let out = publish_bind(
                directory.as_ref(),
                occ.occurrence_signer.as_deref(),
                author_signer,
                &terms,
            )
            .await?;
            for d in [out.own_draft, out.author_draft].into_iter().flatten() {
                bind_drafts.push((occ.occurrence_key_id.clone(), d));
            }
            if out.landed {
                occurrences_published.push(occ.occurrence_key_id.clone());
            } else {
                occurrences_pending.push(occ.occurrence_key_id.clone());
            }
        }
        Ok(SelfAtLoginOutcome {
            bind_drafts,
            agent_identity_key_id: agent_identity,
            // No source in v62 (consent rows and the JSON delegation are retired).
            partnership_grant_id: String::new(),
            partnership_accept_id: String::new(),
            delegation_id: String::new(),
            delegation_promoted: false,
            // The self-DEK cascade is not re-sourced (`rekey_self_occurrence_add`).
            self_dek_granted: 0,
            self_dek_excluded: Vec::new(),
            // The route rides the signed bind's `transport_destination`.
            transport_destinations_registered: 0,
            occurrences_published,
            occurrences_pending,
        })
    }

    /// v4.14.0 (CIRISPersist#152, CEG 0.18 §10.1.4) — the **default-tier**
    /// read for an at-rest self/family blob: recover the plaintext body
    /// for a granted `viewer_key_id`.
    ///
    /// Persist holds the DEK (OQ-4, default tier): it checks the viewer's
    /// grant (authorization), recovers the DEK via its own content-master
    /// self-retention grant, AES-GCM-decrypts the ciphertext envelope, and
    /// returns the plaintext. The zero-trust-of-host mode (return the
    /// wrapped DEK + ciphertext for in-enclave unwrap) is a LATER phase.
    ///
    /// - [`BlobError::NotGranted`](crate::federation::BlobError::NotGranted)
    ///   — the viewer holds no grant (non-recipient, revoked, or
    ///   fail-secure-excluded at write).
    /// - [`BlobError::NotHeld`](crate::federation::BlobError::NotHeld) —
    ///   the at-rest bytes are absent.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn get_blob_for_viewer(
        &self,
        at_rest_sha256: &[u8; 32],
        viewer_key_id: &str,
    ) -> Result<Vec<u8>, crate::federation::BlobError> {
        use crate::federation::at_rest_cascade::orchestrate::read_for_viewer;
        // v62.0.0 (wave G0 v4) — kept-but-not-served bytes reach no viewer.
        self.check_bytes_concluded(at_rest_sha256).await?;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                read_for_viewer(arc.as_ref(), at_rest_sha256, viewer_key_id).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                read_for_viewer(arc.as_ref(), at_rest_sha256, viewer_key_id).await
            }
        }
    }

    /// v62.0.0 (wave G0 v4; CC 2.7.3) — **kept but not served**: `Ok` when
    /// the fold concludes some row carrying these bytes, or no folded row
    /// names them (`edition2::fold::bytes_servable`); otherwise
    /// [`BlobError::NotHeld`](crate::federation::BlobError::NotHeld), so a
    /// peer asks another holder.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn check_bytes_concluded(
        &self,
        sha256: &[u8; 32],
    ) -> Result<(), crate::federation::BlobError> {
        let directory = self.federation_directory();
        let servable =
            crate::federation::edition2::fold::bytes_servable(directory.as_ref(), sha256)
                .await
                .map_err(|e| {
                    crate::federation::BlobError::InvalidArgument(format!(
                        "fold consult for {}: {e} ({})",
                        hex::encode(sha256),
                        e.kind()
                    ))
                })?;
        if servable {
            Ok(())
        } else {
            Err(crate::federation::BlobError::NotHeld {
                sha256_hex: hex::encode(sha256),
            })
        }
    }

    /// v5.4.0 (CIRISPersist#198, CEG 1.0 §5.6.8.8.2) — assemble this
    /// node's [`LocalIdentityAggregate`](crate::federation::LocalIdentityAggregate):
    /// a single-call snapshot of the federation hybrid identity across
    /// the three §5.6.8.8.2 keypair roles.
    ///
    /// - **Signing** (Ed25519 + ML-DSA-65) — from this Engine's local
    ///   signer. Ed25519 is required (an Engine with no local signer
    ///   errors); ML-DSA-65 is `Some` only when a PQC signer is wired.
    /// - **RET-transport** (X25519 + Ed25519) — **`None` in v1**. (#199):
    ///   populate from `engine.edge.transport_identity_pubkeys()` once
    ///   ciris-edge >= 2.1.0 is wired.
    /// - **Content-KEM** (X25519 + ML-KEM-768) — a freshly-minted,
    ///   persist-sealed keypair (NOT derived from the signing key —
    ///   §5.6.8.8.2), loaded via
    ///   [`load_or_init_content_kem_identity`](crate::federation::BlobStorage::load_or_init_content_kem_identity).
    ///
    /// The `identity_hash` is computed over the present role pubkeys; the
    /// `aggregate_version` is `1`; `evaluated_at_unix_ms` is now.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    /// v5.5.0 (CIRISPersist#199, CIRISEdge#65 v2.1.0) — the **RET-transport
    /// role** is supplied by the caller, not reached for: persist is the
    /// substrate and does not hold an edge handle (cohabitation runs
    /// edge→persist via `PyEdge::engine()` + persist's PyCapsule exporters).
    /// The cohabiting consumer reads `edge.transport_identity_pubkeys()` and
    /// passes the two classical pubkeys in; persist validates + hashes them
    /// into the single authoritative aggregate.
    ///
    /// `transport_x25519_b64` / `transport_ed25519_b64` are **both-or-neither**
    /// (32 raw bytes each, base64-standard). `None`/`None` ⇒ RET-transport
    /// stays absent (transport-less Edge). A §5.6.8.8.2 key-separation guard
    /// rejects a transport x25519 that equals the content-KEM x25519 (the
    /// wire-checkable #71-C4 reuse case).
    pub async fn local_identity_aggregate(
        &self,
        transport_x25519_b64: Option<String>,
        transport_ed25519_b64: Option<String>,
    ) -> Result<crate::federation::LocalIdentityAggregate, crate::federation::BlobError> {
        use crate::federation::blobs::BlobStorage;
        use crate::federation::LocalIdentityAggregate;

        // ── Signing role — Ed25519 required, ML-DSA-65 optional. ──
        // v7.1.0 (CIRISPersist#223): an Engine built with
        // `with_hardware_signer` (classical-only) has `local_signer: None`
        // — the signing key is the sealed `Arc<dyn HardwareSigner>` reachable
        // via `self.signer`. Fall back to it so a hardware-custodied node can
        // still produce its six-key aggregate (CIRISServer's `/v1/identity`)
        // instead of erroring. The Ed25519 pubkey is read from the seal (never
        // the private key); a classical-only HW signer carries no ML-DSA half.
        // (A `with_hardware_signer_hybrid` engine populates `local_signer`, so
        // it takes the `Some` arm and surfaces its PQC half — #224.)
        let (key_id, pqc_key_id, ed25519_pubkey_b64, ml_dsa_65_pubkey_b64) = match self
            .local_signer
            .as_ref()
        {
            Some(signer) => (
                signer.key_id().to_string(),
                signer.pqc_key_id().map(str::to_owned),
                signer.public_key_b64(),
                signer.pqc_public_key_b64().await.map_err(|e| {
                    crate::federation::BlobError::Backend(format!("ml-dsa-65 pubkey: {e}"))
                })?,
            ),
            None => {
                use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
                let hw = &self.signer;
                let pk = hw.public_key().await.map_err(|e| {
                    crate::federation::BlobError::Backend(format!("hardware ed25519 pubkey: {e}"))
                })?;
                (hw.current_alias().to_string(), None, B64.encode(&pk), None)
            }
        };

        // ── Content-KEM role — persist-minted + sealed (stable). ──
        let content = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => arc.load_or_init_content_kem_identity().await?,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => arc.load_or_init_content_kem_identity().await?,
        };

        // ── RET-transport role — caller-supplied (#199), validated. ──
        let (reticulum_x25519_pubkey_b64, reticulum_ed25519_pubkey_b64) =
            crate::federation::identity_aggregate::validate_transport_pubkeys(
                transport_x25519_b64,
                transport_ed25519_b64,
                &content.x25519_pubkey_b64,
            )?;

        let now_ms = crate::host::clock::now().timestamp_millis();
        Ok(LocalIdentityAggregate::assemble(
            key_id,
            pqc_key_id,
            ed25519_pubkey_b64,
            ml_dsa_65_pubkey_b64,
            reticulum_x25519_pubkey_b64,
            reticulum_ed25519_pubkey_b64,
            Some(content.x25519_pubkey_b64),
            Some(content.ml_kem_768_pubkey_b64),
            now_ms,
        ))
    }

    /// v53.1.0 (CIRISPersist#979, CIRISEdge#771) — **the chunks of a sealed
    /// manifest**, `(seq, chunk_sha)` in seq order (terminators included), from
    /// the relation persist wrote when the manifest became a DAG on this node:
    /// at the seal, or at the promote of an adopted manifest. Empty for a
    /// whole blob, or for a DAG from before v53.1.0 that no viewer has promoted
    /// again. Nothing is opened, so a relay holder answers too.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn chunks_of_manifest(
        &self,
        manifest_sha256: &[u8; 32],
    ) -> Result<Vec<(u64, [u8; 32])>, crate::federation::BlobError> {
        use crate::federation::BlobStorage;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => arc.dag_chunks_of_manifest(manifest_sha256).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => arc.dag_chunks_of_manifest(manifest_sha256).await,
        }
    }

    /// v53.1.0 (CIRISPersist#979, CIRISEdge#766) — **does this node's relation
    /// put `chunk_sha256` in the sealed DAG `manifest_sha256`?** The point
    /// query behind [`chunks_of_manifest`](Self::chunks_of_manifest) (a v3
    /// root answers for its children as well), for a serve gate that would
    /// otherwise cache each file's chunk list.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn dag_contains_chunk(
        &self,
        manifest_sha256: &[u8; 32],
        chunk_sha256: &[u8; 32],
    ) -> Result<bool, crate::federation::BlobError> {
        use crate::federation::FederationDirectory;
        let manifests = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => arc.dag_manifests_of_chunk(chunk_sha256).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => arc.dag_manifests_of_chunk(chunk_sha256).await,
        }
        .map_err(|e| crate::federation::BlobError::Backend(format!("dag_contains_chunk: {e}")))?;
        Ok(manifests.contains(manifest_sha256))
    }

    /// v3.5.0 (CIRISPersist#125) — Engine-facade for
    /// [`BlobStorage::evict_actor`](crate::federation::BlobStorage::evict_actor).
    /// Sources the signer from the engine's local signer and delegates to the
    /// backend's trait impl.
    ///
    /// See the trait method's doc-comment for the fail-honest contract
    /// and race-tolerance posture; see
    /// [`crate::federation::EvictActorReport`] for the return shape.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn evict_actor(
        &self,
        attesting_key_id: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::EvictActorReport, crate::federation::BlobError> {
        use crate::federation::BlobStorage;
        // v9.0.0 (#237, CC 5.3.2.4.3.1) — eviction emits federation-tier
        // `withdraws`, which the ingest gate requires be hybrid-signed.
        // That needs the LocalSigner (PQC-capable); an Engine built via
        // `from_shared` (cohabitation accessor, no LocalSigner) cannot
        // emit a conformant withdraws — surface that honestly rather than
        // silently skip or downgrade.
        let signer = self.local_signer.as_ref().ok_or_else(|| {
            crate::federation::BlobError::Backend(
                "evict_actor requires a LocalSigner to hybrid-sign federation-tier withdraws \
                 (CC 5.3.2.4.3.1); this Engine has none (constructed via from_shared)"
                    .to_string(),
            )
        })?;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => arc.evict_actor(attesting_key_id, signer, now).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => arc.evict_actor(attesting_key_id, signer, now).await,
        }
    }

    // ── v54.1.0 (CIRISPersist#1046) — the generic steward purge door ──────
    //
    // `crate::federation::steward_purge` holds the door; these are its host
    // surface (the pyo3 `purge_*` methods and CIRISServer#756's
    // `/v1/accord/purge/*` routes call them). The Engine supplies what the
    // generic door cannot: this node's derived key id (the ledger's actor)
    // and the bytes plane's retract-then-delete (`evict_blob`).

    /// v54.1.0 (CIRISPersist#1046) — the executed purge's ledger as TSV, for
    /// `evidence/purges/<date>-<selection-digest>.tsv`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn purge_ledger_tsv(
        &self,
        notice_id: &str,
    ) -> Result<String, crate::federation::Error> {
        let directory = self.federation_directory();
        crate::federation::steward_purge::purge_ledger_tsv(directory.as_ref(), notice_id).await
    }

    /// v54.1.0 (CIRISPersist#1046) — **serve** the purge tombstone plane:
    /// [`PurgeBundle`](crate::federation::steward_purge::PurgeBundle)s since a
    /// `(admitted_at, notice_id)` cursor.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn list_purge_bundles_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::steward_purge::PurgeBundle>, crate::federation::Error> {
        let directory = self.federation_directory();
        crate::federation::steward_purge::list_purge_bundles_since(directory.as_ref(), since, limit)
            .await
    }

    /// v9.1.0 (CC 1.13.3 / FSD §2.4, CIRISPersist#243) — Engine-facade for
    /// [`BlobStorage::put_scope_blob`](crate::federation::BlobStorage::put_scope_blob):
    /// admit one caller-pre-encrypted (XChaCha20-Poly1305) RaptorQ symbol
    /// addressed by `(record_id, symbol_index)`. Persist never
    /// encrypts/decrypts; it stores opaque ciphertext only. See the trait
    /// method's doc for the first-write-wins idempotency contract and the
    /// opaque-holder property.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
        tag: [u8; 16],
        group_dek_ref: crate::federation::GroupDekRef,
    ) -> Result<(), crate::federation::BlobError> {
        use crate::federation::BlobStorage;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                arc.put_scope_blob(
                    record_id,
                    symbol_index,
                    nonce,
                    ciphertext,
                    tag,
                    group_dek_ref,
                )
                .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                arc.put_scope_blob(
                    record_id,
                    symbol_index,
                    nonce,
                    ciphertext,
                    tag,
                    group_dek_ref,
                )
                .await
            }
        }
    }

    /// v9.1.0 (FSD §2.4, CIRISPersist#243) — Engine-facade for
    /// [`BlobStorage::get_scope_blob`](crate::federation::BlobStorage::get_scope_blob):
    /// read one scope-blob symbol back by `(record_id, symbol_index)`, or
    /// `None` if absent. Bumps the row's `last_accessed_at` (the LRU
    /// signal). Bytes round-trip exactly what `put_scope_blob` admitted.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn get_scope_blob(
        &self,
        record_id: [u8; 32],
        symbol_index: u16,
    ) -> Result<Option<crate::federation::ScopeBlobSymbol>, crate::federation::BlobError> {
        use crate::federation::BlobStorage;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => arc.get_scope_blob(record_id, symbol_index).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => arc.get_scope_blob(record_id, symbol_index).await,
        }
    }

    /// v1.11.0 (CIRISPersist#90) — borrow a per-backend
    /// [`NodeCoreService`](crate::cirisnode::NodeCoreService) handle
    /// wrapping the Engine's underlying backend Arc.
    ///
    /// This is the [`Engine`]-side sibling of
    /// [`PyEngine::node_core_service`](crate::ffi::pyo3::PyEngine::node_core_service);
    /// see that accessor's doc-comment for the issue-#90 Option B
    /// rationale. Returns a [`NodeCoreDispatch`] enum mirroring the
    /// [`BackendDispatch`] variants — `NodeCoreService` uses RPITIT
    /// and is not object-safe, so an enum is the object-safe form.
    ///
    /// Cheap: each variant clones / wraps the inner backend handle
    /// once.
    #[cfg(all(feature = "cirisnode", any(feature = "postgres", feature = "sqlite")))]
    pub fn node_core_service(&self) -> NodeCoreDispatch {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => NodeCoreDispatch::Postgres(b.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => NodeCoreDispatch::Sqlite(Arc::new(
                crate::cirisnode::sqlite::SqliteNodeCoreBackend::new(b.conn_handle()),
            )),
        }
    }

    /// v2.0 (CIRISPersist#93) — borrow a per-backend
    /// [`AuditService`](crate::audit::AuditService) handle wrapping
    /// the Engine's underlying storage backend.
    ///
    /// This is the [`audit`](crate::audit) analog of
    /// [`Engine::node_core_service`] — see that accessor's doc-comment
    /// for the issue-#90 Option B / RPITIT-not-object-safe rationale.
    /// [`AuditService`](crate::audit::AuditService) likewise uses
    /// RPITIT and is not object-safe, so `audit_service()` returns an
    /// [`AuditDispatch`] enum mirroring the [`BackendDispatch`]
    /// variants rather than an `Arc<dyn AuditService>`.
    ///
    /// NodeCore's trust-hierarchy resolution (`crate::trust::resolve_trust`
    /// / `crate::routing::route_deferral` over the
    /// `federation_trust_grants` projection) consumes this handle the
    /// same way the cohabitation bootstrap consumes
    /// [`node_core_service`](Engine::node_core_service).
    ///
    /// Cheap: each variant clones / wraps the inner backend handle
    /// once.
    #[cfg(all(feature = "cirisaudit", any(feature = "postgres", feature = "sqlite")))]
    pub fn audit_service(&self) -> AuditDispatch {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => AuditDispatch::Postgres(b.clone()),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => AuditDispatch::Sqlite(Arc::new(
                crate::audit::sqlite::SqliteAuditBackend::new(b.conn_handle()),
            )),
        }
    }

    /// v62.0.0 (CC 3.3.13, 5.3.3.8) — keep a file's bytes for the held file
    /// row `row`: hashed here and kept only when they are the blob the row
    /// names ([`crate::ask::blobs`]).
    ///
    /// # Errors
    /// [`crate::ask::blobs::BlobPlaneError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_file_bytes(
        &self,
        row: &crate::federation::edition2::names::RowId,
        bytes: &[u8],
    ) -> Result<crate::ask::blobs::PutOutcome, crate::ask::blobs::BlobPlaneError> {
        let out = match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::blobs::put_for_row(b.as_ref(), row, bytes).await?
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::blobs::put_for_row(b.as_ref(), row, bytes).await?
            }
        };
        // v62.12.0 -- a file-tree manifest row's blob (adopted by a pull) is
        // listed for eviction as `put_file_tree_bytes` lists it.
        if let crate::ask::blobs::PutOutcome::Stored(sha)
        | crate::ask::blobs::PutOutcome::AlreadyHeld(sha) = &out
        {
            let tree = match &self.backend {
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => {
                    crate::ask::blobs::is_tree_row(b.as_ref(), row).await?
                }
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => {
                    crate::ask::blobs::is_tree_row(b.as_ref(), row).await?
                }
            };
            if tree {
                self.note_tree_cache(row, sha, bytes.len() as u64).await?;
            }
        }
        Ok(out)
    }

    /// v62.0.3 (CC 4.5.3 step 2, CC 4.5.5; restored from v55–v61) — **take
    /// content down on the bytes plane on THIS node** under the held
    /// `takedown_notice:{basis}:v1` row `notice`
    /// ([`crate::ask::produce::takedown_notice`]). The rule crate is asked
    /// whether the notice is in force (its signer holds `takedown` over the
    /// room, it names a content row of the room, no reversal or lift); then
    /// this node records its ONE tombstone (bytes plane, by the content
    /// digest), which withholds the bytes, and a small file's row whole, at
    /// every read at once. An immediate-removal basis destroys them now; a
    /// counter-notice basis waits for [`Self::purge_finalize`] after its
    /// window. Idempotent on the notice. See [`crate::ask::takedown`].
    ///
    /// # Errors
    /// `takedown_unauthorised` (not in force), `takedown_content_unbound`
    /// (retryable: the notice, its room or its content row is not held),
    /// `takedown_not_a_notice`; directory errors.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn takedown_tombstone(
        &self,
        notice: &crate::federation::edition2::names::RowId,
    ) -> Result<crate::ask::takedown::TakedownReport, crate::federation::Error> {
        let node = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::Error::Backend(format!("takedown_tombstone signer: {e}"))
        })?;
        let now = crate::host::clock::now();
        let from = crate::ask::takedown::origin::LOCAL;
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::takedown::execute(b.as_ref(), notice, &node, from, now).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::takedown::execute(b.as_ref(), notice, &node, from, now).await
            }
        }
    }

    /// v62.0.3 — **the takedown sweep**: every held takedown notice this node
    /// has not executed is executed where the rule crate reads it in force
    /// (a member's node applying a replicated notice). Run it on a tick.
    ///
    /// # Errors
    /// Directory errors; a notice's own refusal is a `skipped` entry.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn takedown_sweep(
        &self,
    ) -> Result<crate::ask::takedown::SweepReport, crate::federation::Error> {
        let node = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::Error::Backend(format!("takedown_sweep signer: {e}"))
        })?;
        let now = crate::host::clock::now();
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::ask::takedown::sweep(b.as_ref(), &node, now).await,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::takedown::sweep(b.as_ref(), &node, now).await
            }
        }
    }

    /// v62.0.3 — **finalize** (hard-delete) an executed takedown once its
    /// window closed on THIS node's clock: the blob, and a small file's row
    /// whole. A notice no longer in force deletes nothing (`voided`).
    /// `notice_id` is the notice's row id, lowercase hex.
    ///
    /// # Errors
    /// `purge_notice_unknown`, `purge_not_settled`; directory errors.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn purge_finalize(
        &self,
        notice_id: &str,
    ) -> Result<crate::ask::takedown::TakedownFinalized, crate::federation::Error> {
        let mut id = [0u8; 32];
        hex::decode_to_slice(notice_id, &mut id).map_err(|_| {
            crate::federation::Error::PurgeRefused {
                token: crate::ask::takedown::token::NOTICE_UNKNOWN,
                body: serde_json::json!({"notice_id": notice_id}),
            }
        })?;
        let notice = crate::federation::edition2::names::RowId(id);
        let now = crate::host::clock::now();
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::takedown::finalize(b.as_ref(), &notice, now).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::takedown::finalize(b.as_ref(), &notice, now).await
            }
        }
    }

    /// v62.0.3 — **`purge_withheld`**: the takedown notice (row id, hex) that
    /// withholds the bytes `sha256` on this node now, or `None`. Read on every
    /// call from the held tombstones and the rule crate, never stored.
    ///
    /// # Errors
    /// Directory reads.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn purge_withheld(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<String>, crate::federation::Error> {
        let directory = self.federation_directory();
        crate::ask::takedown::withheld(directory.as_ref(), sha256).await
    }

    /// v62.0.3 (CC 3.1.3.4) — a file's bytes by their digest
    /// ([`crate::ask::blobs::bytes_of`]): the blob at `sha256`, else the
    /// `bytes` a held `file:v1` row of that digest carries in its row.
    ///
    /// # Errors
    /// [`crate::ask::blobs::BlobPlaneError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn file_bytes(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::ask::blobs::BlobPlaneError> {
        // v62.12.0 -- while the read runs the blob is being served (eviction
        // skips it), and a cached file-tree blob's last-served minute moves.
        let _serving = crate::ask::tree_cache::TreeServeGuard::new(sha256);
        let bytes = match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::ask::blobs::bytes_of(b.as_ref(), sha256).await?,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::ask::blobs::bytes_of(b.as_ref(), sha256).await?,
        };
        if bytes.is_some() {
            match &self.backend {
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => {
                    crate::ask::tree_cache::touch(b.as_ref(), sha256).await?;
                }
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => {
                    crate::ask::tree_cache::touch(b.as_ref(), sha256).await?;
                }
            }
        }
        Ok(bytes)
    }

    /// v62.12.0 -- **hold a blob as being served**: while the guard lives,
    /// [`Self::evict_file_tree_cache`] skips the blob. [`Self::file_bytes`]
    /// holds one for its own read; a caller that streams the bytes on holds one
    /// for the stream.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    #[must_use]
    pub fn file_tree_serve_guard(
        &self,
        sha256: &[u8; 32],
    ) -> crate::ask::tree_cache::TreeServeGuard {
        crate::ask::tree_cache::TreeServeGuard::new(sha256)
    }

    /// v62.12.0 -- **the cached file-tree bytes held**: the sum of the sizes of
    /// the blobs [`Self::put_file_tree_bytes`] kept and this node still holds.
    ///
    /// # Errors
    /// [`crate::ask::blobs::BlobPlaneError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn file_tree_cache_held_bytes(
        &self,
    ) -> Result<u64, crate::ask::blobs::BlobPlaneError> {
        Ok(match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::ask::tree_cache::held_bytes(b.as_ref()).await?,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::ask::tree_cache::held_bytes(b.as_ref()).await?,
        })
    }

    /// v62.12.0 -- **evict cached file-tree blobs** until the cached bytes held
    /// are within `budget_bytes`, least recently served first (last-served at
    /// minute resolution; the caller tightens the budget under disk pressure,
    /// persist reads none). Never taken: a blob whose tree row this node's own
    /// key authored, a blob being served now (a live guard), a blob a custody
    /// claim cites. After eviction [`Self::file_bytes`] answers `None` for the
    /// digest and [`Self::put_file_tree_bytes`] keeps it again. Only blobs kept
    /// by `put_file_tree_bytes` are in scope.
    ///
    /// # Errors
    /// [`crate::ask::blobs::BlobPlaneError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn evict_file_tree_cache(
        &self,
        budget_bytes: u64,
    ) -> Result<crate::ask::tree_cache::TreeCacheEviction, crate::ask::blobs::BlobPlaneError> {
        Ok(match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::tree_cache::evict(b.as_ref(), budget_bytes).await?
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::tree_cache::evict(b.as_ref(), budget_bytes).await?
            }
        })
    }

    /// v62.6.0 (CIRISPersist#1325; CC 3.1.2.1) — keep a build manifest blob
    /// for the held build row `row` ([`crate::ask::blobs`]): Verify reads the
    /// row and checks the blob against it (length, SHA-256, decode within
    /// 1 MiB, project, version and target) before the bytes are kept,
    /// public, at the row's `manifest_hash`. Served by digest with
    /// [`Self::file_bytes`].
    ///
    /// # Errors
    /// [`crate::ask::blobs::BlobPlaneError`]; `Waiting` naming the row where
    /// Verify's reading of it waits on a key record not held yet.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_build_manifest_bytes(
        &self,
        row: &crate::federation::edition2::names::RowId,
        bytes: &[u8],
    ) -> Result<crate::ask::blobs::PutOutcome, crate::ask::blobs::BlobPlaneError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::blobs::put_for_build_row(b.as_ref(), row, bytes).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::blobs::put_for_build_row(b.as_ref(), row, bytes).await
            }
        }
    }

    /// v62.8.0 (CIRISPersist#1325; CC rc24, 3.1.2.1) — keep a file-tree
    /// manifest blob for the held tree row `row` ([`crate::ask::blobs`]): its
    /// length is checked against `file_manifest_max_bytes` (8 MiB) before it is
    /// read, then Verify reads the row and checks the blob against it, and the
    /// bytes are kept, public, at the row's `manifest_hash`. Served by digest
    /// with [`Self::file_bytes`].
    ///
    /// # Errors
    /// [`crate::ask::blobs::BlobPlaneError`]; `Waiting` naming the row where
    /// Verify's reading of it waits on a key record not held yet.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_file_tree_bytes(
        &self,
        row: &crate::federation::edition2::names::RowId,
        bytes: &[u8],
    ) -> Result<crate::ask::blobs::TreePutOutcome, crate::ask::blobs::BlobPlaneError> {
        let out = match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::blobs::put_for_tree_row(b.as_ref(), row, bytes).await?
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::blobs::put_for_tree_row(b.as_ref(), row, bytes).await?
            }
        };
        // v62.12.0 -- list the blob for eviction.
        if let crate::ask::blobs::TreePutOutcome::Stored(sha)
        | crate::ask::blobs::TreePutOutcome::AlreadyHeld(sha) = &out
        {
            self.note_tree_cache(row, sha, bytes.len() as u64).await?;
        }
        Ok(out)
    }

    /// v62.12.0 -- list a kept tree blob in the cache table, noting whether
    /// this node's own key authored the tree row (such a blob is never
    /// evicted).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn note_tree_cache(
        &self,
        row: &crate::federation::edition2::names::RowId,
        sha: &[u8; 32],
        size: u64,
    ) -> Result<(), crate::ask::blobs::BlobPlaneError> {
        let own = self.tree_row_is_own(row).await;
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::tree_cache::note(b.as_ref(), sha, &row.hex(), own, size).await?;
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::tree_cache::note(b.as_ref(), sha, &row.hex(), own, size).await?;
            }
        }
        Ok(())
    }

    /// v62.12.0 -- did this node's own key author the held tree row `row`?
    /// `false` where the node has no signer or the row is not held.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn tree_row_is_own(&self, row: &crate::federation::edition2::names::RowId) -> bool {
        let Ok(pen) = self.own_pen("put_file_tree_bytes").await else {
            return false;
        };
        let Ok(voices) = self.federation_directory().edition2_voices(row).await else {
            return false;
        };
        voices.iter().any(|v| {
            crate::ask::rows::decode_statement(v).is_ok_and(|a| {
                a.payload
                    .get_text("author")
                    .and_then(ciris_verify_core::cde::Value::as_text)
                    .map_or(a.iss == pen.iss, |au| au == pen.iss)
            })
        })
    }

    /// v62.8.0 (CIRISPersist#1325) — **does the `agent_files:build:{target}`
    /// approval `row` stand?** Verify's verdict; it waits until the tree blob it names is held
    /// ([`crate::ask::file_trees::approval_standing`]).
    ///
    /// # Errors
    /// [`crate::ask::root::RootError`]: not held, or a failed read.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn approval_standing(
        &self,
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<crate::ask::file_trees::ApprovalEntry, crate::ask::root::RootError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::file_trees::approval_standing(b.as_ref(), row).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::file_trees::approval_standing(b.as_ref(), row).await
            }
        }
    }

    /// v62.8.0 (CIRISPersist#1325) — **does the file-tree row `row` stand?**
    /// Verify's verdict ([`crate::ask::file_trees::file_tree_standing`]).
    ///
    /// # Errors
    /// [`crate::ask::root::RootError`]: a read failure, never a verdict.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn file_tree_standing(
        &self,
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<crate::ask::file_trees::TreeEntry, crate::ask::root::RootError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::file_trees::file_tree_standing(b.as_ref(), row).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::file_trees::file_tree_standing(b.as_ref(), row).await
            }
        }
    }

    /// v62.8.0 (CIRISPersist#1325) — **the file-tree manifest rows held for
    /// `project` at `version`** (every target, or `target`), each with
    /// Verify's verdict ([`crate::ask::file_trees::file_trees_of`]).
    ///
    /// # Errors
    /// [`crate::ask::root::RootError`]: a read failure, never "none".
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn file_trees_of(
        &self,
        project: &str,
        version: &str,
        target: Option<&str>,
    ) -> Result<Vec<crate::ask::file_trees::TreeEntry>, crate::ask::root::RootError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::file_trees::file_trees_of(b.as_ref(), project, version, target).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::file_trees::file_trees_of(b.as_ref(), project, version, target).await
            }
        }
    }

    /// v62.6.0 (CIRISPersist#1325) — **does the build row `row` stand?**
    /// Verify's verdict ([`crate::ask::builds::build_standing`]).
    ///
    /// # Errors
    /// [`crate::ask::root::RootError`]: a read failure, never a verdict.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn build_standing(
        &self,
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<crate::ask::builds::BuildEntry, crate::ask::root::RootError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::ask::builds::build_standing(b.as_ref(), row).await,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::builds::build_standing(b.as_ref(), row).await
            }
        }
    }

    /// v62.6.0 (CIRISPersist#1325) — **the build manifest rows held for
    /// `project` at `version`** (every target, or `target`), each with
    /// Verify's verdict ([`crate::ask::builds::builds_of`]).
    ///
    /// # Errors
    /// [`crate::ask::root::RootError`]: a read failure, never "none".
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn builds_of(
        &self,
        project: &str,
        version: &str,
        target: Option<&str>,
    ) -> Result<Vec<crate::ask::builds::BuildEntry>, crate::ask::root::RootError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::builds::builds_of(b.as_ref(), project, version, target).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::builds::builds_of(b.as_ref(), project, version, target).await
            }
        }
    }

    /// v62.2.0 (CIRISPersist#1292) — the length of the stored object at
    /// `sha256`, without reading an inline body ([`crate::ask::blobs::len`]);
    /// for a chunked file's manifest, the length of the manifest's own bytes.
    ///
    /// # Errors
    /// [`crate::ask::blobs::BlobPlaneError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn blob_len(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<u64>, crate::ask::blobs::BlobPlaneError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::ask::blobs::len(b.as_ref(), sha256).await,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::ask::blobs::len(b.as_ref(), sha256).await,
        }
    }

    /// v62.0.3 (CC 2.4.1.1, CC 4.5.3) — **execute a steward purge** on this
    /// node: `notice` is a held `takedown_notice:steward_purge:v1` row,
    /// `selection` its `"plane:id"` record ids (the tombstone bundle's; their
    /// digest must be the notice's). Where the rule crate counts the notice's
    /// voices (a strict majority of the holders of the bundle in force) this
    /// node records its tombstones; the hard delete is
    /// [`Self::purge_finalize`] after the 72 h dwell. `from` is
    /// [`origin::LOCAL`](crate::ask::takedown::origin::LOCAL) or
    /// [`origin::REPLICATED`](crate::ask::takedown::origin::REPLICATED).
    ///
    /// # Errors
    /// `purge_selection_digest_mismatch`, `purge_selection_malformed`,
    /// `purge_retraction_inadmissible`, `purge_unauthorised`,
    /// `purge_count_waiting` (retryable; the notice or the root lane is not held
    /// here), `takedown_not_a_notice`; directory errors.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn steward_purge_execute(
        &self,
        notice: &crate::federation::edition2::names::RowId,
        selection: &[String],
        from: &str,
    ) -> Result<crate::ask::steward::StewardReport, crate::federation::Error> {
        let node = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::Error::Backend(format!("steward_purge_execute signer: {e}"))
        })?;
        let now = crate::host::clock::now();
        let directory = self.federation_directory();
        crate::ask::steward::execute(directory.as_ref(), notice, selection, &node, from, now).await
    }

    /// v62.0.3 — **does a counted steward row count?** (a purge notice, or
    /// a ruling on one): the rule crate's answer over the root lane held
    /// here (Kernel K44 `erasure::purge_counted`); `Waiting` only when the row or
    /// the root lane is not held.
    ///
    /// # Errors
    /// Directory reads.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn steward_purge_counted(
        &self,
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<crate::ask::steward::StewardCount, crate::federation::Error> {
        let directory = self.federation_directory();
        crate::ask::steward::steward_purge_counted(directory.as_ref(), row).await
    }

    /// v2.6.0 (CIRISPersist#106) — Rust-tier accessor returning an
    /// `Arc<dyn FederationDirectory>` over the Engine's underlying
    /// backend.
    ///
    /// Symmetric with the existing [`node_core_service`](Self::node_core_service)
    /// (write-side, CIRISPersist#90) — this is the read-side
    /// equivalent for the federation directory. Lets co-resident
    /// crates (NodeCore, LensCore, registry-core) call persist's
    /// federation directory in Rust without PyO3 method dispatch,
    /// the structural unlock for the Rust-native end-state per the
    /// CIRISAgent#800 cohabitation trajectory.
    ///
    /// # Why this returns `Arc<dyn FederationDirectory>` (and the
    /// `node_core_service`/`audit_service` accessors return enums)
    ///
    /// As of v2.6.0 the [`FederationDirectory`](crate::federation::FederationDirectory)
    /// trait is annotated with `#[async_trait]` — every method returns
    /// `Pin<Box<dyn Future<Output = …> + Send + '_>>` rather than a
    /// per-method RPITIT — so the trait is object-safe.
    /// `NodeCoreService` and `AuditService` still use RPITIT and
    /// therefore stay on the dispatch-enum shape.
    ///
    /// Cheap: clones the inner backend `Arc` once and coerces.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn federation_directory(&self) -> Arc<dyn crate::federation::FederationDirectory> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.clone(),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.clone(),
        }
    }

    /// v31.0.0 (CIRISPersist#648) — **does this node hold a constitutional
    /// trust root?**
    ///
    /// The read a host consults before deciding what it may run.
    /// [`GenesisPosture::entrenched`](crate::federation::genesis::GenesisPosture::entrenched)
    /// is the boolean; [`GenesisPosture::banner`](crate::federation::genesis::GenesisPosture::banner)
    /// is the warning line a node-mode host renders; the `leg` and `detail`
    /// name what is missing.
    ///
    /// # Persist reports; the host decides
    ///
    /// The operator's rule is per-MODE: node mode ("brainless", no agent) boots
    /// pre-genesis with a banner, agent mode must not, and the agent-mode
    /// refusal is enforced in CIRISServer. This crate has no `node_mode` /
    /// `agent_mode` concept and #648 deliberately does not introduce one. What
    /// persist owes the layer above is an accurate, fail-closed answer — and it
    /// enforces the consequences it CAN enforce itself, which is that every gate
    /// in [`ROOT_REQUIRING_GATES`](crate::federation::genesis::ROOT_REQUIRING_GATES)
    /// refuses while this reads anything but `entrenched`.
    ///
    /// Re-derived from the directory on every call, never cached from boot: an
    /// operator boots pre-genesis, runs the ceremony against the live node, and
    /// this flips to `entrenched` without a restart. A posture captured at
    /// construction would keep warning about a condition that had passed.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn genesis_posture(&self) -> crate::federation::genesis::GenesisPosture {
        let dir = self.federation_directory();
        crate::federation::genesis::genesis_posture(dir.as_ref()).await
    }

    /// v53.0.0 (CIRISPersist#975, CC 2.4 ask 4) — what the closed row-type
    /// slot sees on this node: held rows of an unregistered `attestation_type`
    /// (by exact type, never deleted), and since process start the unregistered
    /// admissions and composer dimensions the gate reported rather than
    /// refused. See [`crate::federation::row_type::row_type_report`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn row_type_report(
        &self,
    ) -> Result<crate::federation::row_type::RowTypeReport, crate::federation::Error> {
        crate::federation::row_type::row_type_report(&*self.federation_directory()).await
    }

    // ── #249 Cut B ── CEG-native graph DX enumerators + community-roster
    //    grow, surfaced as Engine convenience wrappers over the
    //    `federation_directory()` reader + the admission free functions.

    /// #249 Cut B — active member roster of `community_key_id` (`members`
    /// MINUS effective membership revocations). See
    /// [`FederationDirectory::active_community_members`](crate::federation::FederationDirectory::active_community_members).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn active_community_members(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::types::CommunityMember>, crate::federation::Error> {
        self.federation_directory()
            .active_community_members(community_key_id)
            .await
    }

    /// #249 Cut B — active member roster of `family_key_id`. See
    /// [`FederationDirectory::active_family_members`](crate::federation::FederationDirectory::active_family_members).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn active_family_members(
        &self,
        family_key_id: &str,
    ) -> Result<Vec<crate::federation::types::FamilyMember>, crate::federation::Error> {
        self.federation_directory()
            .active_family_members(family_key_id)
            .await
    }

    /// #249 Cut B — the `user`-role key(s) that steward-bind `key_id`. See
    /// [`admission::steward_bindings_of`](crate::federation::admission::steward_bindings_of).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn steward_bindings_of(
        &self,
        key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        crate::federation::admission::steward_bindings_of(
            self.federation_directory().as_ref(),
            key_id,
        )
        .await
    }

    /// CIRISPersist#299 — the **outbound** steward-binding reader: the nodes
    /// `steward_user_key_id` owns. The exact inverse of [`Self::steward_bindings_of`]
    /// (`n ∈ nodes_stewarded_by(U)` ⟺ `U ∈ steward_bindings_of(n)`), so "list the
    /// nodes I own" (the client node-switcher) is one substrate call instead of
    /// a consumer-side scan-then-confirm. Inherits the
    /// liveness/`withdraws`-`recants`-retraction/live-`user`-role-anchor logic
    /// verbatim (membership is decided by `steward_bindings_of` itself). See
    /// [`crate::federation::admission::nodes_stewarded_by`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn nodes_stewarded_by(
        &self,
        steward_user_key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        crate::federation::admission::nodes_stewarded_by(
            self.federation_directory().as_ref(),
            steward_user_key_id,
        )
        .await
    }

    /// v13.2.0 (CIRISPersist#378, CC 3.2 rc2 single-owner) — the **single
    /// responsible owner** of `node_key_id`, purpose-filtered to the
    /// owner-binding sub-relation → **at most one** (`Some(owner)`), or `None`
    /// when the node is unowned. This is the resolver consumers MUST use for
    /// "who owns this node" — NEVER the purpose-conflating
    /// [`steward_bindings_of`](Self::steward_bindings_of) /
    /// [`delegations_to`](Self::delegations_to) readers, which return every
    /// `delegates_to` granter (cardinality > 1, the anti-pattern CC 3.2
    /// forbids). Two counted owners (v62.0.0: both bindings held, each
    /// cosigned by the node; the kernel's owner seat reads them as unowned)
    /// resolve **fail-closed** with
    /// [`Error::AmbiguousNodeOwner`](crate::federation::Error::AmbiguousNodeOwner).
    /// See [`admission::owner_of`](crate::federation::admission::owner_of).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn owner_of(
        &self,
        node_key_id: &str,
    ) -> Result<Option<String>, crate::federation::Error> {
        crate::federation::admission::owner_of(self.federation_directory().as_ref(), node_key_id)
            .await
    }

    /// **The self-declared age band, answered to this node's owner about
    /// themselves only** (CC ruling 2026-12-04). `caller` is the
    /// authenticated session's key id; the read answers only when
    /// `caller == subject` AND `caller` is this node's owner, else
    /// [`Error::InvalidArgument`](crate::federation::Error::InvalidArgument)
    /// naming `age_band_read_not_subject` or `age_band_read_not_owner`. There
    /// is no read by another's key id.
    ///
    /// # Errors
    /// The two refusals; the node's own key; directory reads.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn age_band_fine(
        &self,
        caller: &str,
        subject: &str,
    ) -> Result<crate::federation::age::AgeBandFine, crate::federation::Error> {
        let node = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::Error::Backend(format!("age_band_fine: node key: {e}"))
        })?;
        crate::federation::age::age_band_fine_for_owner(
            self.federation_directory().as_ref(),
            &node,
            caller,
            subject,
        )
        .await
    }

    /// v44.6.0 (#857 §4); v62.0.3 re-sourced on the crate — the peers some
    /// class moves to from `key_id`: `consent::replication_set` over every
    /// held grant ([`ask::claims::consent_peers_by_principals`](crate::ask::claims::consent_peers_by_principals),
    /// read over every held row at this node's clock for a grant's term). A
    /// steward's grant is read only at a row: call the ask read with `at`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn consent_peers_by_principals(
        &self,
        key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        crate::ask::claims::consent_peers_by_principals(
            self.federation_directory().as_ref(),
            key_id,
            None,
            Some(crate::host::clock::now().timestamp_millis()),
        )
        .await
        .map_err(|e| crate::federation::Error::Backend(format!("consent_peers_by_principals: {e}")))
    }

    /// v59.0.0 (CIRISPersist#1099, CC 3.3.6.3) — every open proposal to add
    /// to or evict from `identity_key_id`'s key roster, decided now on this
    /// node's clock. See
    /// [`self_roster::standing`](crate::federation::self_roster::standing).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn self_roster_standing(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::Standing>, crate::federation::Error> {
        crate::federation::self_roster::standing(
            self.federation_directory().as_ref(),
            identity_key_id,
        )
        .await
    }

    /// v59.0.0 (CIRISPersist#1099, CC 3.3.6.3) — the sweep: execute every
    /// open self-roster proposal that lands now (the lone path lands here,
    /// when its window closes). Returns how many landed. See
    /// [`self_roster::execute_due`](crate::federation::self_roster::execute_due).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn execute_self_roster_due(&self) -> Result<usize, crate::federation::Error> {
        // v62: retired (the old window sweep over self-roster proposals; the crate counts the rows); replacement: `ask::seats::pending_of`
        Err(crate::federation::Error::Unsupported {
            method: "execute_self_roster_due",
        })
    }

    /// v44.6.0 (#857 §4) — see
    /// [`consent_by_humans::resolve_scoped_consent_by_principals`](crate::federation::consent_by_humans::resolve_scoped_consent_by_principals).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn resolve_scoped_consent_by_principals(
        &self,
        target_key_id: &str,
        subject_key_id: &str,
        scope: &str,
        qualifier: Option<&str>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::hard_case::ConsentState, crate::federation::Error> {
        crate::federation::consent_by_humans::resolve_scoped_consent_by_principals(
            self.federation_directory().as_ref(),
            target_key_id,
            subject_key_id,
            scope,
            qualifier,
            now,
        )
        .await
    }

    /// v62.0.5 (CIRISServer#931) — does `subject`'s consent cover
    /// `analyze:capacity`, and which rows decide it. The parties are the
    /// subject and its owner's whole identity; `scorer` is read only for
    /// anti-self (a key cannot score itself, CC 3.4.5). See
    /// [`ask::consent::capacity_consent`](crate::ask::consent::capacity_consent).
    ///
    /// # Errors
    /// As [`ask::consent::capacity_consent`](crate::ask::consent::capacity_consent).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn capacity_consent(
        &self,
        scorer: &str,
        subject: &str,
        at: Option<&crate::federation::edition2::names::RowId>,
        now_ms: Option<i64>,
    ) -> Result<crate::ask::consent::CapacityConsent, crate::ask::seats::AskError> {
        crate::ask::consent::capacity_consent(
            self.federation_directory().as_ref(),
            scorer,
            subject,
            at,
            now_ms,
        )
        .await
    }

    /// v62.0.5 (CIRISServer#931; CC 3.1.8.1) -- **the instant a change of
    /// `agent`'s owner shows in `window`** (`(from, to]` on each trace's
    /// completion instant), POSIX ms, or `None`: the completion instant of the
    /// first trace, in completion order, whose own causal past reads a
    /// different owner from an earlier trace's. `agent` is the agent's identity
    /// reference (the thumbprint URI a row names it by, and an admitted
    /// trace's `signing_key_id`). See
    /// [`ask::scoring::owner_change_in`](crate::ask::scoring::owner_change_in).
    ///
    /// # Errors
    /// [`PeopleCountError`](crate::ask::scoring::PeopleCountError).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn owner_change_in(
        &self,
        agent: &str,
        window: crate::read::CompletedWindow,
    ) -> Result<Option<u64>, crate::ask::scoring::PeopleCountError> {
        let dir = self.federation_directory();
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::scoring::owner_change_in(dir.as_ref(), b.as_ref(), agent, window).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::scoring::owner_change_in(dir.as_ref(), b.as_ref(), agent, window).await
            }
        }
    }

    /// v62.0.5 (CC ruling T1) -- **the owner bindings a trace row of `agent`
    /// names** (`refs.head`, `refs.further_heads`): the agent's live bindings
    /// by the existing owner reading, the newest first. Pass the result to
    /// [`crate::ingest::seal_trace_row`]. An agent with no owner names none.
    ///
    /// # Errors
    /// As [`ask::seats::owner_heads`](crate::ask::seats::owner_heads).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn trace_owner_heads(
        &self,
        agent: &str,
    ) -> Result<crate::ask::seats::OwnerHeads, crate::ask::seats::AskError> {
        crate::ask::seats::owner_heads(self.federation_directory().as_ref(), &agent.to_owned())
            .await
    }

    /// v62.0.5 (CIRISServer#931; CC 3.1.8.1 "the people count") -- **how many
    /// distinct people `agent` served in `window`** (`(from, to]` on each
    /// trace's completion instant), the number of distinct non-empty
    /// `requester_id` among its production traces whose `benefit_exchanged` is
    /// true. `agent` is the agent's identity reference, as in
    /// [`Self::owner_change_in`]. Refused with
    /// [`PeopleCountError::OwnerChangedInWindow`](crate::ask::scoring::PeopleCountError)
    /// (no number) where the traces it reads do not all belong to one owner,
    /// and [`PeopleCountError::NoOwnerAtCompletion`](crate::ask::scoring::PeopleCountError)
    /// where one belongs to none.
    ///
    /// # Errors
    /// [`PeopleCountError`](crate::ask::scoring::PeopleCountError).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn distinct_requesters(
        &self,
        agent: &str,
        window: crate::read::CompletedWindow,
    ) -> Result<u64, crate::ask::scoring::PeopleCountError> {
        let dir = self.federation_directory();
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::scoring::people_count(dir.as_ref(), b.as_ref(), agent, window).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::scoring::people_count(dir.as_ref(), b.as_ref(), agent, window).await
            }
        }
    }

    /// v62.0.5 (RATCHET crc-v1e §7) -- **the agents that have traces admitted
    /// in `window`**: the distinct agent identity references (the admitted
    /// trace row's `iss`, [`TraceSummary::agent_identity_ref`](crate::read::TraceSummary))
    /// of the trace rows this node admitted in `window` (`since <= admitted_at
    /// < until`, the rule of
    /// [`TraceFilter::admitted_window`](crate::read::TraceFilter)), sorted
    /// ascending. A trace with no identity reference (kept local) names no
    /// agent. Gated by `scope` as every trace read is (§4.3), where
    /// [`Self::distinct_requesters`] (a count) is not: this lists identities.
    ///
    /// # Errors
    /// [`crate::read::Error::Backend`] on a store failure.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn trace_agents(
        &self,
        window: crate::read::TimeWindow,
        scope: crate::scope::CallerScope,
    ) -> Result<Vec<String>, crate::read::Error> {
        use crate::ceg::ReadEngine;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.trace_agents(window, scope).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.trace_agents(window, scope).await,
        }
    }

    /// v62.0.5 — **the party `signer` speaks for at the held row `row`**
    /// (CC C1.8; the Kernel's `party_of` over the seat lane's reading): the
    /// person at THAT row, never at the head, so an evicted device's earlier
    /// rows still name its person. See [`ask::party::party_at`](crate::ask::party::party_at).
    ///
    /// # Errors
    /// [`crate::ask::seats::AskError::Waiting`] where `row` is not held.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn party_at(
        &self,
        signer: &crate::present::Key,
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<crate::ask::party::Party<crate::present::Key>, crate::ask::seats::AskError> {
        crate::ask::party::party_at(
            self.federation_directory().as_ref(),
            &signer.to_owned(),
            row,
        )
        .await
    }

    /// v62.0.5 (CC R1, M10.6) — **the rows to name in `refs.trusted_through`**
    /// when ending `key` (an eviction, a revocation, a resignation): the tips of
    /// the rows `key` signed that this node holds, at most 64. See
    /// [`ask::party::trusted_through_of`](crate::ask::party::trusted_through_of).
    ///
    /// # Errors
    /// As [`ask::party::trusted_through_of`](crate::ask::party::trusted_through_of).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn trusted_through_of(
        &self,
        key: &crate::present::Key,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::ask::seats::AskError> {
        crate::ask::party::trusted_through_of(self.federation_directory().as_ref(), key).await
    }

    /// v62.0.5 — the `refs` a consent row of `signer` for `for_key` must name
    /// (`head`, `also.voice`, `prev`, `also.cites`; CC C2). See
    /// [`ask::consent::consent_refs`](crate::ask::consent::consent_refs).
    ///
    /// # Errors
    /// As [`ask::consent::consent_refs`](crate::ask::consent::consent_refs).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn consent_refs(
        &self,
        signer: &str,
        for_key: &str,
    ) -> Result<crate::ask::consent::ConsentRefs, crate::ask::seats::AskError> {
        crate::ask::consent::consent_refs(
            self.federation_directory().as_ref(),
            &signer.to_owned(),
            &for_key.to_owned(),
        )
        .await
    }

    /// v62.0.5 — the `refs` a `consent:community_trust` grant of `signer`
    /// about `node` must name (`also.voice`, `prev`, `also.cites`): the
    /// latest held row of the leaf about the node and its concurrent
    /// withdrawals, so a fresh grant after a withdrawal follows it. See
    /// [`ask::consent::community_trust_refs`](crate::ask::consent::community_trust_refs).
    ///
    /// # Errors
    /// As [`ask::consent::community_trust_refs`](crate::ask::consent::community_trust_refs).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn community_trust_refs(
        &self,
        signer: &str,
        node: &str,
    ) -> Result<crate::ask::consent::ConsentRefs, crate::ask::seats::AskError> {
        crate::ask::consent::community_trust_refs(
            self.federation_directory().as_ref(),
            &signer.to_owned(),
            &node.to_owned(),
        )
        .await
    }

    /// #249 Cut B — inbound `delegates_to` edges naming `key_id` as
    /// recipient. See
    /// [`FederationDirectory::delegations_to`](crate::federation::FederationDirectory::delegations_to).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn delegations_to(
        &self,
        key_id: &str,
    ) -> Result<Vec<crate::federation::Attestation>, crate::federation::Error> {
        self.federation_directory().delegations_to(key_id).await
    }

    /// #249 Cut B — the general scoped-delegation reachability primitive:
    /// does `issuer_key_id` reach `target_key_id` via a `delegates_to` chain
    /// where every edge carries `scope` (⊆-attenuation + sub_delegation +
    /// withdraws-aware + depth-capped, §11.10)? See
    /// [`admission::reachable_under_scope`](crate::federation::admission::reachable_under_scope).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn reachable_under_scope(
        &self,
        issuer_key_id: &str,
        target_key_id: &str,
        scope: &str,
        max_depth: usize,
    ) -> Result<bool, crate::federation::Error> {
        crate::federation::admission::reachable_under_scope(
            self.federation_directory().as_ref(),
            issuer_key_id,
            target_key_id,
            scope,
            max_depth,
        )
        .await
    }

    /// #249 Cut B — the steward-binding PATH (`user → … → key_id`, anchor-
    /// first) for audit. See
    /// [`admission::steward_binding_chain`](crate::federation::admission::steward_binding_chain).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn steward_binding_chain(
        &self,
        key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        crate::federation::admission::steward_binding_chain(
            self.federation_directory().as_ref(),
            key_id,
        )
        .await
    }

    /// v8.8.0 (CIRISPersist#234, CEG 1.0-RC28/RC29 §5.6.8.15) — the
    /// **single canonical federation-key registration admission gate**.
    ///
    /// §5.6.8.15 (`consent:replication`) pins the normative-honesty
    /// layering for out-of-group peering: the substrate gate that lets
    /// peer **P**'s corpus admit granting node **G**'s replicated rows
    /// is **G's key existing in P's `federation_keys`** (registration),
    /// plus the §7 reserved-prefix identity rules — *not* the
    /// `consent:replication` attestation (that is the auditable,
    /// revocable governance record of intent, and stays CEG-side). So
    /// the load-bearing security check for every peering is this one
    /// operation. This method is the one canonical implementation
    /// CIRISServer / CIRISStatus call rather than re-derive (the DRY
    /// fix; previously `src/peer.rs` and `src/ceg.rs` reached the gate
    /// from two sides independently).
    ///
    /// Order (fail-secure — BEFORE any store):
    /// 1. [`verify_key_registration`](crate::federation::verify_key_registration)
    ///    — hybrid-verify (Ed25519 + ML-DSA-65, `Strict`) the scrub
    ///    signature over `ceg_produce_canonicalize(registration_envelope)`
    ///    against **`scrub_key_id`'s** pubkeys (self-attested
    ///    proof-of-possession when `scrub_key_id == key_id`; resolved
    ///    from the directory for a granting-authority signature),
    ///    cross-checking `original_content_hash`. ANY failure ⇒ typed
    ///    [`Error`](crate::federation::Error) and the row is NOT stored.
    /// 2. On success ⇒ [`put_public_key`](crate::federation::FederationDirectory::put_public_key),
    ///    which keeps its own `accord_holder` hardware-attestation gate
    ///    (§7.2 / §9.1) and `algorithm == hybrid` check — this method
    ///    composes them, it does not weaken or duplicate them.
    ///
    /// Unknown / unverified ⇒ not registered ⇒ that peer's replicated
    /// rows are not admitted. That is the whole point of §5.6.8.15.
    ///
    /// # Retired on 62
    /// v62.0.5 — **this door is retired**, as `put_public_key` has been since
    /// 62.0.4 (a key is an edition-2 `key:record` statement, not a JSON
    /// record). It refuses [`Error::Unsupported`](crate::federation::Error::Unsupported)
    /// (`method: "register_federation_key"`), the same as the Python
    /// `register_federation_key`, BEFORE the directory is asked, so nothing
    /// is written. Use [`Self::register_self_federation_key`] for this
    /// engine's own key, or [`Self::put_edition2_statement`] for a statement.
    ///
    /// # Errors
    /// Always [`Error::Unsupported`](crate::federation::Error::Unsupported).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn register_federation_key(
        &self,
        record: crate::federation::SignedKeyRecord,
    ) -> Result<(), crate::federation::Error> {
        let _ = record;
        Err(crate::federation::Error::Unsupported {
            method: "register_federation_key",
        })
    }

    /// v13.0.0 (CIRISPersist#371) — **upgrade-aware replicated Key-plane
    /// apply**: the anti-entropy apply the edge replication bridge routes
    /// `apply_key` to instead of raw
    /// [`put_public_key`](crate::federation::FederationDirectory::put_public_key)
    /// (which keeps its insert-only semantics for direct
    /// claim/peering/registration — no behavior change there). With this,
    /// an accord-holder-scrubbed record for a node the receiver already
    /// holds a **self-signed** row for auto-upgrades that row in place, so
    /// the genesis-mesh seed becomes pure owned-node replication and stale
    /// self-signed copies on sibling nodes heal — no per-node
    /// `adopt-scrubbed` endpoint call (the Engine's `adopt_scrub_upgrade`
    /// wrapper is removed in v62.0.0).
    ///
    /// Decision table + gate composition live in the shared
    /// [`plan_replicated_key_apply`](crate::federation::register::plan_replicated_key_apply):
    /// fresh `key_id` ⇒ insert with every `put_public_key` admission gate
    /// intact; existing self-signed row + incoming anchor-scrubbed record ⇒
    /// upgrade iff same hybrid pubkeys AND the scrub verifies through the
    /// [`verify_key_registration`](crate::federation::verify_key_registration)
    /// `Strict` gate (scrubber resolved from the directory — the seeded
    /// HUMANITY_ACCORD anchor) AND
    /// [`owner_of`](crate::federation::admission::owner_of) resolves exactly
    /// one live owner (v12.6.0; unowned/ambiguous ⇒ fail-closed);
    /// byte-identical ⇒ `Unchanged`; anything else (downgrade, re-scrub,
    /// pubkey swap, conflicting version) ⇒ `Refused`, row untouched.
    ///
    /// Unlike the removed `adopt_scrub_upgrade` wrapper's
    /// Engine-layer verify split, the verification is INSIDE the backend
    /// method (it only binds on the upgrade transition — a fresh insert
    /// keeps `put_public_key`'s as-today semantics), so no caller can reach
    /// the upgrade unverified. This wrapper is pure dispatch.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    ///
    /// v59.0.0 (sealed-transport floor, operator ruling 2026-10-19) — RETIRED
    /// as a wire door: refused [`Error::EnvelopeKindRetired`](crate::federation::Error::EnvelopeKindRetired)
    /// (`key`). A key replicates as its `key:record:v1` row
    /// ([`Self::apply_replicated_attestation`]), whose door runs the same apply.
    pub async fn apply_replicated_key_record(
        &self,
        record: crate::federation::SignedKeyRecord,
    ) -> Result<crate::federation::register::ReplicatedKeyOutcome, crate::federation::Error> {
        let _ = record;
        Err(crate::federation::Error::EnvelopeKindRetired {
            kind: crate::federation::replication_policy::EnvelopeKind::Key,
        })
    }

    /// v62.0.0 (RL-fix1, lead ruling (B)) — **the replicated statement door
    /// with the host's feed position**
    /// ([`apply_replicated_statement_at_feed`](crate::federation::edition2::ingest::apply_replicated_statement_at_feed)):
    /// an accord row this node cannot judge (no genesis bundle held) is
    /// `Refused { accord_root_not_held }`, the cursor advances, and the
    /// feed's first such position is kept for [`Self::accord_rescan_needed`].
    ///
    /// # Errors
    /// As the replicated door; a feed field empty or too long.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn apply_replicated_statement_at_feed(
        &self,
        statement: &[u8],
        offered_row_id: &ciris_verify_core::edition2::Digest32,
        feed: &crate::federation::edition2::accord_rescan::FeedPosition,
    ) -> Result<
        crate::federation::edition2::ingest::ReplicatedStatementOutcome,
        crate::federation::Error,
    > {
        // v62.0.0 (WD-fix3 rev 2) — the door descends in its own admission
        // (`withdrawn_content::descend_at_admission`), whichever of the
        // withdrawal and its target arrived first; here under this Engine's
        // bytes plane.
        let directory = self.federation_directory();
        let out = self
            .with_own_bytes(
                crate::federation::edition2::ingest::apply_replicated_statement_at_feed(
                    directory.as_ref(),
                    statement,
                    offered_row_id,
                    feed,
                ),
            )
            .await?;
        // v62.0.3 (CC 2.6.1.10) — a set presented beside the statement is
        // kept when the feed's peer may see it.
        self.after_admission(
            statement,
            crate::ask::disclosures::Presenter::Peer(&feed.peer),
            Steps::DISCLOSURES,
        )
        .await;
        Ok(out)
    }

    /// v62.0.3 (CC 2.6.1.10) — [`Self::apply_replicated_statement`] from a
    /// known peer (`peer`, the sending node's key): a disclosure set the
    /// statement presents in `sd_claims` is kept when that peer is in the
    /// row's audience ([`crate::ask::disclosures::keep_set`]); a withdrawal
    /// it carries cuts as on every admission.
    ///
    /// # Errors
    /// As the replicated door.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn apply_replicated_statement_from(
        &self,
        statement: &[u8],
        offered_row_id: &ciris_verify_core::edition2::Digest32,
        peer: &crate::present::Key,
    ) -> Result<
        crate::federation::edition2::ingest::ReplicatedStatementOutcome,
        crate::federation::Error,
    > {
        let directory = self.federation_directory();
        let out = self
            .with_own_bytes(
                crate::federation::edition2::ingest::apply_replicated_statement(
                    directory.as_ref(),
                    statement,
                    offered_row_id,
                ),
            )
            .await?;
        self.after_admission(
            statement,
            crate::ask::disclosures::Presenter::Peer(peer),
            Steps::FILES_AND_DISCLOSURES,
        )
        .await;
        Ok(out)
    }

    /// v62.0.3 (CC 2.6.1.10) — the statement of row `row` as `peer` is sent
    /// it: with its disclosure set in `sd_claims` where the set is at most
    /// 16,384 bytes and the peer may read it, else bare
    /// ([`crate::ask::disclosures::statement_for_peer`]).
    ///
    /// # Errors
    /// [`crate::ask::disclosures::DisclosureError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn statement_for_peer(
        &self,
        peer: &crate::present::Key,
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<Vec<u8>>, crate::ask::disclosures::DisclosureError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::disclosures::statement_for_peer(b.as_ref(), peer, row).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::disclosures::statement_for_peer(b.as_ref(), peer, row).await
            }
        }
    }

    /// v62.0.3 (CC 2.6.1.10) — the statement `statement_id` (the digest of
    /// its signed bytes) as `peer` is sent it; `None` alike for an id not held
    /// and for a peer the row is not placed for
    /// ([`crate::ask::disclosures::statement_for_peer_by_statement`]).
    ///
    /// # Errors
    /// [`crate::ask::disclosures::DisclosureError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn statement_for_peer_by_statement(
        &self,
        peer: &crate::present::Key,
        statement_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::ask::disclosures::DisclosureError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::disclosures::statement_for_peer_by_statement(
                    b.as_ref(),
                    statement_id,
                    peer,
                )
                .await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::disclosures::statement_for_peer_by_statement(
                    b.as_ref(),
                    statement_id,
                    peer,
                )
                .await
            }
        }
    }

    /// v62.0.3 (CC 2.6.1.10) — a late reader's feed: the ids of rows held
    /// without a disclosure this node may now read, after `cursor`, at most
    /// `limit` statements scanned; erased sets are left out
    /// ([`crate::ask::disclosures::disclosures_wanted_since`]).
    ///
    /// # Errors
    /// [`crate::ask::disclosures::DisclosureError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn disclosures_wanted_since(
        &self,
        me: &crate::present::Key,
        cursor: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<
        (
            Vec<crate::federation::edition2::names::RowId>,
            Option<[u8; 32]>,
        ),
        crate::ask::disclosures::DisclosureError,
    > {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::disclosures::disclosures_wanted_since(b.as_ref(), me, cursor, limit)
                    .await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::disclosures::disclosures_wanted_since(b.as_ref(), me, cursor, limit)
                    .await
            }
        }
    }

    /// v62.0.0 (WD-fix3) — [`Self::apply_replicated_statement_at_feed`]
    /// without a feed position: the replicated statement door
    /// ([`apply_replicated_statement`](crate::federation::edition2::ingest::apply_replicated_statement))
    /// under this Engine's bytes plane (the PyO3 feed method's door).
    ///
    /// # Errors
    /// As the replicated door.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn apply_replicated_statement(
        &self,
        statement: &[u8],
        offered_row_id: &ciris_verify_core::edition2::Digest32,
    ) -> Result<
        crate::federation::edition2::ingest::ReplicatedStatementOutcome,
        crate::federation::Error,
    > {
        let directory = self.federation_directory();
        let out = self
            .with_own_bytes(
                crate::federation::edition2::ingest::apply_replicated_statement(
                    directory.as_ref(),
                    statement,
                    offered_row_id,
                ),
            )
            .await?;
        self.after_admission(
            statement,
            crate::ask::disclosures::Presenter::Unknown,
            Steps::FILES_AND_DISCLOSURES,
        )
        .await;
        Ok(out)
    }

    /// v62.0.0 (RL-fix1, lead ruling (B)) — **the feeds to re-pull** for
    /// accord rows skipped while this node held no accord root
    /// ([`rescan_needed`](crate::federation::edition2::accord_rescan::rescan_needed)):
    /// empty (a state) until a genesis bundle is in force.
    ///
    /// # Errors
    /// Directory reads.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn accord_rescan_needed(
        &self,
    ) -> Result<
        Vec<crate::federation::edition2::accord_rescan::AccordRescan>,
        crate::federation::Error,
    > {
        crate::federation::edition2::accord_rescan::rescan_needed(
            self.federation_directory().as_ref(),
        )
        .await
    }

    /// v62.0.0 (RL-fix1, lead ruling (B)) — **the host re-pulled** `plane`
    /// from `peer` past `from_position`: clear that watermark
    /// ([`ack_rescan`](crate::federation::edition2::accord_rescan::ack_rescan)).
    ///
    /// # Errors
    /// The store.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn ack_accord_rescan(
        &self,
        plane: &str,
        peer: &str,
        from_position: &str,
    ) -> Result<bool, crate::federation::Error> {
        crate::federation::edition2::accord_rescan::ack_rescan(
            self.federation_directory().as_ref(),
            plane,
            peer,
            from_position,
        )
        .await
    }

    /// v62.0.0 (KB-fix4; CC 3.2 at rc22 `87abd2d`, T3) — **this node accepts
    /// the root `family_key_id`**: its OWN `trust:accepts:v1` edge to the
    /// lineage of a genesis bundle (`sub` = `family_key_id`), signed by THIS
    /// engine's composite key and admitted through the statement door like
    /// every host producer (`attestation_emit::emit_statement`). When a
    /// bundle of that lineage is held, the edge names its newest tip for
    /// audit (`attached_head_digest`); when none is, it names none (optional
    /// to Verify) and WAITS: held, kept, and landing with no further act when
    /// the bundle is imported (`put_genesis_bundle`). A later bundle of the
    /// lineage (an amend, a re-seat, a recovery) needs no new edge.
    ///
    /// A node's own act: no person's consent is asked (KR-fix10's consent
    /// reader, `admission::consenting_identity`, is not on this door). When
    /// the node is owned and its owner accepts a root, the owner's edges
    /// govern its chain instead (CC 3.2 T3, `trust_root::accepted_roots_of`).
    ///
    /// # Errors
    /// `composite_signing_unavailable`; the door's refusals.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn accept_root(
        &self,
        family_key_id: &str,
    ) -> Result<RootAcceptance, crate::federation::Error> {
        // v62: `ask::produce::accept_root`, signed by this node's own key and put
        // through the door. When a bundle of the lineage is held its newest tip
        // is named for audit (`attached_head_digest`).
        let pen = self.own_pen("accept_root").await?;
        let dir = self.federation_directory();
        let tip = crate::federation::edition2::genesis::bundles_in_force(dir.as_ref())
            .await?
            .into_iter()
            .filter(|t| t.family_key_id == family_key_id)
            .max_by_key(|t| t.asserted_at)
            .map(|t| t.object_id);
        let at_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
        let draft = crate::ask::produce::accept_root(
            &pen,
            family_key_id,
            tip.as_ref(),
            &[],
            at_ms,
            &crate::ask::produce::BindingScope::SelfScope,
        )?;
        let statement = self
            .sign_draft(&draft)
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("accept_root: {e}")))?;
        let (outcome, status) = self.put_and_status(&statement).await?;
        let _ = outcome;
        Ok(RootAcceptance {
            root: family_key_id.to_owned(),
            bundle: tip.map(hex::encode),
            row_id: status.row_id().to_owned(),
            landed: status.is_seated(),
        })
    }

    /// v62.0.0 (RL-fix2; restored v62.0.3) — **record a contact's dial hint**
    /// from a decoded node code ([`record_dial_hints`](crate::federation::edition2::contact::record_dial_hints)):
    /// local, unsigned, never a transit pair, never served. Replaces the
    /// node's list.
    ///
    /// # Errors
    /// `dial_hint_out_of_bounds`, `fedcode_transport_is_federation_key`;
    /// the store.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn record_dial_hints(
        &self,
        hints: crate::federation::edition2::contact::DialHints,
    ) -> Result<(), crate::federation::Error> {
        crate::federation::edition2::contact::record_dial_hints(
            self.federation_directory().as_ref(),
            hints,
        )
        .await
    }

    /// v62.0.0 (RL-fix2; restored v62.0.3 on the `ask::admit` door; CC
    /// 5.3.3.10 E1 steps 5–9) — **the checked admission of a pre-seal
    /// answer** for the dialled node
    /// ([`admit_pre_seal_answer`](crate::federation::edition2::contact::admit_pre_seal_answer)).
    /// `dialled` is the code's node kid as an identity-ref. A host holding
    /// the hello as a set picks the pair with
    /// [`pre_seal_rows`](crate::federation::edition2::contact::pre_seal_rows).
    ///
    /// # Errors
    /// `code_node_key_mismatch`, `code_route_signer_mismatch`,
    /// `code_route_carries_no_transit_key` (nothing stored); the door's.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn admit_pre_seal_answer(
        &self,
        dialled: &str,
        key_record: &[u8],
        route: &[u8],
    ) -> Result<crate::federation::edition2::contact::PreSealAdmission, crate::federation::Error>
    {
        crate::federation::edition2::contact::admit_pre_seal_answer(
            self.federation_directory().as_ref(),
            dialled,
            key_record,
            route,
        )
        .await
    }

    /// v62.0.0 (RL-fix2; restored v62.0.3) — **the post-seal owner check**
    /// of a `user` code
    /// ([`admit_contact_owner_rows`](crate::federation::edition2::contact::admit_contact_owner_rows)).
    /// A `node` code has no owner step. Whether the binding concludes is the
    /// Kernel's owner reading, reported in the answer.
    ///
    /// # Errors
    /// `code_owner_mismatch`, `code_owner_binding_not_for_node` (nothing of
    /// the owner rows stored); the door's.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn admit_contact_owner_rows<B: AsRef<[u8]> + Sync>(
        &self,
        node: &str,
        identity: &str,
        owner_key_record: &[u8],
        binding: &[B],
    ) -> Result<crate::federation::edition2::contact::ContactOwner, crate::federation::Error> {
        crate::federation::edition2::contact::admit_contact_owner_rows(
            self.federation_directory().as_ref(),
            node,
            identity,
            owner_key_record,
            binding,
        )
        .await
    }

    /// v62.0.0 (RL-fix2) — the dial hint held for `node`, if any.
    ///
    /// # Errors
    /// The store.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn dial_hints_for(
        &self,
        node: &str,
    ) -> Result<Option<crate::federation::edition2::contact::DialHints>, crate::federation::Error>
    {
        crate::federation::edition2::contact::dial_hints_for(
            self.federation_directory().as_ref(),
            node,
        )
        .await
    }

    /// v62.0.0 (RL-fix2) — every dial hint held, by node.
    ///
    /// # Errors
    /// The store.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn list_dial_hints(
        &self,
    ) -> Result<Vec<crate::federation::edition2::contact::DialHints>, crate::federation::Error>
    {
        crate::federation::edition2::contact::list_dial_hints(self.federation_directory().as_ref())
            .await
    }

    /// v62.0.0 (RL-fix2) — remove a contact's dial hint (call it when the
    /// contact is removed). `false` when none was held.
    ///
    /// # Errors
    /// The store.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn remove_dial_hints(&self, node: &str) -> Result<bool, crate::federation::Error> {
        crate::federation::edition2::contact::remove_dial_hints(
            self.federation_directory().as_ref(),
            node,
        )
        .await
    }

    /// v62.0.0 (wave P7; CC 3.1.5; option A) — **seal a trace as its
    /// `trace:complete:v1` row, through the Engine** (the one producer for a
    /// `self` / `family` trace).
    ///
    /// 1. Scrub with persist's own scrubber at `level` and JCS the scrubbed
    ///    trace ([`crate::ingest::scrubbed_trace_blob`]): nothing unscrubbed
    ///    reaches the bytes.
    /// 2. A `self` / `family` trace is SEALED through
    ///    [`put_blob_scoped`](Self::put_blob_scoped): a fresh DEK wrapped to
    ///    every active occurrence of the owner (`self`: the signer's
    ///    identity; `family`: the trace's `cohort_target_id`), the key grants
    ///    emitted. The blob is the stored at-rest envelope, and the row names
    ///    ITS digest (the bytes exactly as stored and served). Any other
    ///    trace's blob is the scrubbed JSON itself.
    /// 3. The row payload over that blob ([`crate::ingest::trace_row_payload`])
    ///    is signed once by the AGENT's composite key (P7-fix6; CC 3.1.5,
    ///    key_roles R4): the held key whose registered kind is `agent`
    ///    ([`Self::trace_signer_for`]), never the host's node or primitive key
    ///    (which may carry the trace, never sign it).
    ///
    /// Returns the statement and the blob, for the batch event's
    /// `statement` / `trace_blob`.
    ///
    /// # Errors
    /// No live agent-kind key held ([`crate::ingest::TRACE_AGENT_SIGNER_NOT_HELD`],
    /// never a silent fallback to the host's key) or several
    /// ([`crate::ingest::TRACE_AGENT_SIGNER_AMBIGUOUS`]); the scrubber's
    /// and the binding's refusals; a `family` trace without its
    /// `cohort_target_id`; the sealed write's failure.
    #[cfg(all(feature = "scrub", any(feature = "postgres", feature = "sqlite")))]
    pub async fn seal_trace(
        &self,
        trace: &serde_json::Value,
        level: crate::schema::TraceLevel,
    ) -> Result<crate::ingest::SealedTrace, crate::ingest::IngestError> {
        self.seal_trace_as(trace, level, None).await
    }

    /// v62.0.0 (P7-fix6) — [`Self::seal_trace`] signed by the agent key
    /// `agent_key_id` names (an identity-ref), or, with `None`, by the ONE
    /// agent-kind key this Engine holds ([`Self::trace_signer_for`]).
    ///
    /// # Errors
    /// As [`Self::seal_trace`], and [`Self::trace_signer_for`]'s.
    #[cfg(all(feature = "scrub", any(feature = "postgres", feature = "sqlite")))]
    pub async fn seal_trace_as(
        &self,
        trace: &serde_json::Value,
        level: crate::schema::TraceLevel,
        agent_key_id: Option<&str>,
    ) -> Result<crate::ingest::SealedTrace, crate::ingest::IngestError> {
        // v62.0.0: sealing a trace as an edition-2 row needs the live agent
        // key at the trace's instant and the owner binding it acts under; both
        // were reads of the deleted model. Refused until 62.1 re-sources them.
        let _ = (trace, level, agent_key_id);
        Err(crate::ingest::IngestError::TraceRefused {
            kind: "trace_sealing_unsupported",
            detail: "seal_trace_as is not supported in v62.0".to_owned(),
        })
    }

    /// v62.0.0 (slice E2a, CIRISPersist#1274; CC 2.6.1, 2.6.1.12) — **the
    /// edition-2 statement door**, local or replicated: one `COSE_Sign1`
    /// statement as received. It runs the edition-2 door, which:
    /// - refuses an earlier-form object or bytes in no form
    ///   (`earlier_form_object`) and an edition-1 `row-ref`
    ///   (`row_ref_edition_1`);
    /// - runs Verify's verdict;
    /// - computes the row id, refusing an `offered_row_id` that differs
    ///   (`row_id_mismatch`);
    /// - applies the key record's end rule.
    ///
    /// Every row is then held as its statement bytes in the edition-2 store,
    /// under its row id, with its names indexed (`ask::admit`); no row is
    /// mapped onto the typed attestation table, so the earlier typed readers
    /// never see it (read it through `ask::in_force` and the other `ask`
    /// reads). A key-plane row (`key:record`, `key:revocation`) also
    /// refreshes its key's `federation_keys` and `federation_revocations`
    /// rows. A further voice of a held row joins its fold. Replication and
    /// tier ingest deliver edition-2 statements here.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_edition2_statement(
        &self,
        statement: &[u8],
        offered_row_id: Option<[u8; 32]>,
    ) -> Result<crate::federation::edition2::ingest::StatementOutcome, crate::federation::Error>
    {
        // v62: the statement door (`ask::admit`), through `ingest::put_statement`.
        let directory = self.federation_directory();
        let out = crate::federation::edition2::ingest::put_statement(
            directory.as_ref(),
            statement,
            offered_row_id.as_ref(),
            crate::federation::edition2::ingest::INGEST_TIER,
        )
        .await?;
        self.after_admission(
            statement,
            crate::ask::disclosures::Presenter::Local,
            Steps::ALL,
        )
        .await;
        Ok(out)
    }

    /// v62.8.0 — **what an admission does once the statement is held**, in
    /// one place: the [`Steps`] a put runs (cut a retracted file's bytes,
    /// adopt parked bytes, keep presented disclosures, project a content
    /// grant), then the late-proof bookkeeping.
    ///
    /// A row is read only from proven statements, so a statement that arrives
    /// BEFORE the row that proves its signer (a device's first row before its
    /// `key:record`, or before the `identity:occurrence` binding it) finds its
    /// steps reading nothing. Such a statement waits, as received, in a
    /// bounded in-memory queue (1024 statements, 32 MiB, and at most 64 per
    /// signing key; the oldest goes, counted in `awaiting_proof_dropped`).
    /// Three rules decide what runs again:
    ///
    /// 1. **Only a proven landing drains.** A `key:record` or
    ///    `identity:occurrence` that is itself unproven (a forged one) proves
    ///    nothing and drains nothing.
    /// 2. **Match by signing key only.** A landed row makes provable the
    ///    statements SIGNED BY the key it proves: a key record's recorded key,
    ///    an occurrence's `occurrence_key_id`. A waiting statement is matched
    ///    on its signing key alone, never on its issuer. The chain follows:
    ///    a re-run entry that is itself a key record or an occurrence adds the
    ///    keys it proves, so a person's record landing last re-runs the
    ///    occurrence that adds a device, then the device's own rows.
    /// 3. **Per-key cap.** One key holds at most 64 places.
    ///
    /// Each waiting statement a landing names, and whose voice is now proven,
    /// has its steps run again (the same steps, the same presenter). A
    /// statement no landed row names is never judged again, so a statement
    /// that never proves costs nothing on unrelated puts.
    ///
    /// Every step is idempotent (keeping a disclosure, re-granting a cohort,
    /// cutting and adopting bytes), so a second run is harmless. The queue is
    /// memory only: a restart between a statement and its proof loses the
    /// re-run; a host's boot sweep ([`Self::regrant_content`] with `None`)
    /// and a re-fetch of the row's disclosures recover it.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn after_admission(
        &self,
        statement: &[u8],
        presenter: crate::ask::disclosures::Presenter<'_>,
        steps: Steps,
    ) {
        self.run_steps(statement, presenter, steps).await;
        let directory = self.federation_directory();
        // (a) a row statement whose voice is not proven yet waits. The proof
        // is the loader's own, memoised: a statement the steps' `load_row`
        // just proved is a memo hit. A statement that does not decode as a row
        // is judged by the plain proof (a key record, say).
        let own_proven = match crate::ask::rows::decode_statement(statement) {
            Ok(decoded) => {
                let proven = Self::voice_proven(directory.as_ref(), &decoded).await;
                if let Ok(false) = proven {
                    let a = Awaited {
                        seq: 0,
                        statement_id: decoded.statement_id,
                        kid: Some(decoded.kid),
                        statement: statement.to_vec(),
                        presenter: OwnedPresenter::of(presenter),
                        steps,
                    };
                    self.awaiting_proof
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .hold(a, false);
                }
                matches!(proven, Ok(true))
            }
            Err(_) => matches!(
                crate::ask::admit::voice_is_proven(directory.as_ref(), statement).await,
                Ok(true)
            ),
        };
        // (b) a PROVEN row that proves a key: run what it unblocks.
        if !own_proven {
            return;
        }
        let landed = crate::ask::admit::keys_proved_by(statement);
        if landed.is_empty() {
            return;
        }
        let mut keys: std::collections::BTreeSet<[u8; 32]> = landed.into_iter().collect();
        let mut pending = {
            let mut q = self
                .awaiting_proof
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if q.queue.is_empty() {
                return;
            }
            q.take_matching(&keys)
        };
        loop {
            let mut progressed = false;
            let mut still = Vec::new();
            for a in pending {
                let proven = match crate::ask::rows::decode_statement(&a.statement) {
                    Ok(decoded) => {
                        matches!(
                            Self::voice_proven(directory.as_ref(), &decoded).await,
                            Ok(true)
                        )
                    }
                    Err(_) => false,
                };
                if proven {
                    self.run_steps(&a.statement, a.presenter.borrowed(), a.steps)
                        .await;
                    crate::ask::counters::bump(&crate::ask::counters::AWAITING_PROOF_RERUN);
                    self.awaiting_proof
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .reruns += 1;
                    keys.extend(crate::ask::admit::keys_proved_by(&a.statement));
                    progressed = true;
                } else {
                    still.push(a);
                }
            }
            pending = still;
            if !progressed {
                break;
            }
            let more = self
                .awaiting_proof
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take_matching(&keys);
            pending.extend(more);
        }
        if !pending.is_empty() {
            let mut q = self
                .awaiting_proof
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for a in pending {
                q.hold(a, true);
            }
        }
    }

    /// Whether `voice` is proven, as the loader judges it (the memoised
    /// proof of the store's generation).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn voice_proven(
        directory: &dyn crate::federation::FederationDirectory,
        voice: &crate::federation::edition2::door::AdmittedRow,
    ) -> Result<bool, crate::federation::Error> {
        let state = crate::ask::rows::proof_state(directory).await;
        crate::ask::voice_gate::is_proven(directory, state.as_deref(), voice).await
    }

    /// The statements waiting for a proof now (a witness reads it).
    #[doc(hidden)]
    #[must_use]
    pub fn awaiting_proof_len(&self) -> usize {
        self.awaiting_proof
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .queue
            .len()
    }

    /// Statements this engine's queue has let go (a witness reads it).
    #[doc(hidden)]
    #[must_use]
    pub fn awaiting_proof_drops(&self) -> u64 {
        self.awaiting_proof
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dropped
    }

    /// Re-runs this engine has made on a proof landing (a witness reads it).
    #[doc(hidden)]
    #[must_use]
    pub fn awaiting_proof_reruns(&self) -> u64 {
        self.awaiting_proof
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reruns
    }

    /// Lower the awaiting-proof queue's bounds (a witness; the defaults are
    /// 1024 statements and 32 MiB).
    #[doc(hidden)]
    pub fn set_awaiting_proof_bounds(&self, max_entries: usize, max_bytes: usize) {
        let mut q = self
            .awaiting_proof
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.max_entries = max_entries;
        q.max_bytes = max_bytes;
        q.trim();
    }

    /// [`Self::after_admission`]'s steps, in their order: cut, adopt,
    /// disclosures, grants.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn run_steps(
        &self,
        statement: &[u8],
        presenter: crate::ask::disclosures::Presenter<'_>,
        steps: Steps,
    ) {
        if steps.files {
            self.cut_retracted_file_bytes(statement).await;
            self.adopt_parked_file_bytes(statement).await;
        }
        if steps.disclosures {
            self.after_admission_disclosures(statement, presenter).await;
        }
        if steps.grants {
            self.after_admission_content_grants(statement).await;
        }
    }

    /// v62.0.3 — the self/family content-grant cascade after an admission
    /// ([`crate::ask::content_grants`]): an admitted `key_grant:content:v1`
    /// is projected into the grant table; a row that may have grown a
    /// cohort's recipients (a device added to a person, a member seated in a
    /// family) re-grants every DEK this node self-retains for that cohort to
    /// the recipients the Kernel reads now, and the new grants are emitted.
    /// Best effort: a failure is logged; the row stands either way, and the
    /// next walk (idempotent) completes it.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn after_admission_content_grants(&self, statement: &[u8]) {
        use crate::ask::content_grants as cg;
        let Some(row) = crate::federation::edition2::names::RowId::of_statement(statement) else {
            return;
        };
        let directory = self.federation_directory();
        let Ok(crate::ask::rows::Loaded::Row(p)) =
            crate::ask::rows::load_row(directory.as_ref(), &row).await
        else {
            return;
        };
        let projected = match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => cg::project_grant_row(b.as_ref(), &row).await,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => cg::project_grant_row(b.as_ref(), &row).await,
        };
        match projected {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(error = %e, "projecting a content grant failed");
                return;
            }
        }
        let Some(cohort) = cg::cohort_touched(&p) else {
            return;
        };
        if let Err(e) = self.regrant_content(Some(&cohort)).await {
            tracing::warn!(error = %e, ?cohort, "re-granting a cohort's content failed");
        }
    }

    /// v62.0.3 — **re-grant every sealed `self` / `family` disclosure this
    /// node self-retains** for `cohort` (every cohort when `None`) to the
    /// recipients the Kernel's seat lane reads now, and emit each new grant
    /// as a `key_grant:content:v1` row this node signs. Idempotent: a
    /// recipient already holding a grant is skipped. Runs by itself after an
    /// admitted device add or family seating ([`Self::put_edition2_statement`]);
    /// a host may call it at any time (a boot sweep).
    ///
    /// # Errors
    /// [`crate::ask::content_grants::GrantError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn regrant_content(
        &self,
        cohort: Option<&crate::ask::content_grants::Cohort>,
    ) -> Result<crate::ask::content_grants::GrantReport, crate::ask::content_grants::GrantError>
    {
        use crate::ask::content_grants as cg;
        let report = match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => cg::regrant(b.as_ref(), cohort).await,
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => cg::regrant(b.as_ref(), cohort).await,
        }?;
        self.emit_content_grants(&report.granted).await;
        Ok(report)
    }

    /// v62.0.3 — each grant this node just wrote, as a `key_grant:content:v1`
    /// row (`ask::produce::key_grant`) signed by this node and admitted
    /// through the statement door, so it replicates to its recipient. Placed
    /// at `self`, or at the family with its roster head (the Kernel's tips;
    /// a family whose head the Kernel does not answer is not emitted, its
    /// local grant stands). Best effort, logged.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn emit_content_grants(&self, granted: &[crate::ask::content_grants::NewGrant]) {
        use crate::ask::content_grants::Cohort;
        use crate::ask::produce::{key_grant_signed, GrantAt, GrantAxis, GroupKind};
        if granted.is_empty() {
            return;
        }
        let pen = match self.own_pen("emit_content_grants").await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "content grants are not emitted: no composite key");
                return;
            }
        };
        let directory = self.federation_directory();
        let now_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
        // This node signs as a key of a voice (a device of a person) or as its
        // own identity (an agent, a server node: no person names its key, and
        // nothing is cited). A device's grant cites its OWN voice's roster
        // heads, so the key's seating is in the row's causal past.
        let signer_roster: Vec<crate::federation::edition2::names::RowId> =
            match crate::ask::seats::person_of_key(directory.as_ref(), &pen.iss).await {
                Ok(Some(person)) => {
                    crate::ask::seats::devices_of(directory.as_ref(), &person, false)
                        .await
                        .ok()
                        .and_then(|d| d.into_iter().find(|d| d.key == pen.iss))
                        .map(|d| d.roster_heads)
                        .unwrap_or_default()
                }
                _ => Vec::new(),
            };
        for g in granted {
            let head = match &g.cohort {
                Cohort::Person(_) => None,
                Cohort::Family(f) => {
                    let heads = match crate::ask::seats::group_id32(f) {
                        Some(gid) => crate::ask::seats::roster_heads(directory.as_ref(), &gid)
                            .await
                            .ok(),
                        None => None,
                    };
                    match heads.and_then(|h| h.heads.first().copied()) {
                        Some(h) => Some(h.0),
                        None => {
                            tracing::warn!(family = %f, "no roster head: content grant not emitted");
                            continue;
                        }
                    }
                }
            };
            let placement = match (&g.cohort, head.as_ref()) {
                (Cohort::Family(f), Some(h)) => GrantAt::Room {
                    kind: GroupKind::Family,
                    id: f,
                    head: h,
                },
                _ => GrantAt::SelfScope,
            };
            let draft = match key_grant_signed(
                &pen,
                &signer_roster,
                &g.to.grant_to(),
                &GrantAxis::Content {
                    at_rest_sha256: g.at_rest_sha256,
                    owner: g.cohort.owner(),
                },
                &placement,
                crate::federation::at_rest_cascade::WRAP_ALGORITHM_V2,
                g.wrapped_dek.as_bytes(),
                now_ms,
            ) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!(error = %e, "content grant draft refused");
                    continue;
                }
            };
            let st = match self.sign_draft(&draft).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "content grant not signed");
                    continue;
                }
            };
            match crate::federation::edition2::ingest::put_statement(
                directory.as_ref(),
                &st,
                None,
                crate::federation::edition2::ingest::INGEST_TIER,
            )
            .await
            {
                Err(e) => tracing::warn!(error = %e, "content grant row not admitted"),
                // Kept but held: not in force until the door concludes it.
                Ok(crate::federation::edition2::ingest::StatementOutcome::Pending { .. }) => {
                    tracing::warn!("content grant row held, not admitted");
                }
                Ok(_) => {}
            }
        }
    }

    /// v62.0.3 — **keep sealed disclosures a peer served this node**
    /// ([`crate::ask::disclosures::Fetched::Sealed`]) for held row `row`:
    /// each wrap is opened with this node's content-KEM key (addressed to
    /// this node's own key), the plain bytes checked against their digest and
    /// the row ([`crate::ask::content_grants::keep_sealed`]).
    ///
    /// # Errors
    /// [`crate::ask::content_grants::GrantError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_sealed_disclosures(
        &self,
        presenter: &crate::present::Key,
        row: &crate::federation::edition2::names::RowId,
        items: &[crate::ask::content_grants::SealedDisclosure],
    ) -> Result<crate::ask::content_grants::KeepSealed, crate::ask::content_grants::GrantError>
    {
        let me = self.local_derived_key_id().await.map_err(|e| {
            crate::ask::content_grants::GrantError::AtRest(format!("local key: {e}"))
        })?;
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::content_grants::keep_sealed(b.as_ref(), &me, presenter, row, items)
                    .await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::content_grants::keep_sealed(b.as_ref(), &me, presenter, row, items)
                    .await
            }
        }
    }

    /// v62.0.3 (CC 2.6.1.10) — blind members are minted as disclosures and
    /// held on the bytes plane. After an admission: keep the disclosures the
    /// `statement` presented ([`crate::ask::disclosures::keep`], by
    /// `presenter`), and drop what an admitted withdrawal now held takes from
    /// the statement's own row and, when it is a `withdraws`, from each row
    /// it names as its target, as the row's family descends
    /// ([`crate::ask::disclosures::cut_if_withdrawn`]). The
    /// statement itself is held without its disclosures. A failure is
    /// logged; the row stands either way.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn after_admission_disclosures(
        &self,
        statement: &[u8],
        presenter: crate::ask::disclosures::Presenter<'_>,
    ) {
        let kept = match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::disclosures::keep(b.as_ref(), statement, presenter).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::disclosures::keep(b.as_ref(), statement, presenter).await
            }
        };
        let sealed_now = matches!(
            &kept,
            Ok(crate::ask::disclosures::KeepOutcome::Kept { sealed: true, stored, .. })
                if !stored.is_empty()
        );
        match kept {
            Ok(o) => tracing::debug!(outcome = ?o, "disclosures kept"),
            Err(e) => tracing::warn!(error = %e, "keeping a statement's disclosures failed"),
        }
        // A `self` / `family` row's disclosures were sealed: each DEK is
        // wrapped to the cohort's recipients and the grants emitted.
        if sealed_now {
            if let Some(row) = crate::federation::edition2::names::RowId::of_statement(statement) {
                let granted = match &self.backend {
                    #[cfg(feature = "sqlite")]
                    BackendDispatch::Sqlite(b) => {
                        crate::ask::content_grants::grant_row(b.as_ref(), &row).await
                    }
                    #[cfg(feature = "postgres")]
                    BackendDispatch::Postgres(b) => {
                        crate::ask::content_grants::grant_row(b.as_ref(), &row).await
                    }
                };
                match granted {
                    Ok(r) => self.emit_content_grants(&r.granted).await,
                    Err(e) => tracing::warn!(error = %e, "granting a sealed row's content failed"),
                }
            }
        }
        // The rows a withdrawal now held may take: the statement's own row
        // (its withdrawal may have arrived first), and, for a `withdraws`,
        // each row it names as its target.
        let mut rows: Vec<crate::federation::edition2::names::RowId> =
            crate::federation::edition2::names::RowId::of_statement(statement)
                .into_iter()
                .collect();
        let withdraws = crate::federation::edition2::emit::family_of_statement(statement)
            .is_some_and(|(_, row_type)| row_type == "withdraws");
        if withdraws {
            if let Some((_, payload)) =
                crate::federation::edition2::liveness::statement_parts(statement)
            {
                if let Ok(names) = crate::federation::edition2::names::names_of(&payload) {
                    rows.extend(names.iter().filter(|n| n.role == "target").map(|n| n.row));
                }
            }
        }
        let node = self.local_derived_key_id().await.unwrap_or_default();
        let at = crate::host::clock::now();
        for row in &rows {
            let cut = match &self.backend {
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => {
                    crate::ask::disclosures::cut_if_withdrawn(b.as_ref(), row, &node, at).await
                }
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => {
                    crate::ask::disclosures::cut_if_withdrawn(b.as_ref(), row, &node, at).await
                }
            };
            match cut {
                Ok(c) => tracing::debug!(cut = ?c, "withdrawn row's disclosures"),
                Err(e) => {
                    tracing::warn!(error = %e, "cutting a withdrawn row's disclosures failed")
                }
            }
        }
    }

    /// v62.0.3 (CC 2.6.1.10) — row `row`'s disclosures for `peer` (a node
    /// key), only where the Kernel places the row for it
    /// ([`crate::ask::disclosures::fetch`]).
    ///
    /// # Errors
    /// [`crate::ask::disclosures::DisclosureError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn fetch_disclosures(
        &self,
        peer: &crate::present::Key,
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<crate::ask::disclosures::Fetched, crate::ask::disclosures::DisclosureError> {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::disclosures::fetch(b.as_ref(), peer, row).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::disclosures::fetch(b.as_ref(), peer, row).await
            }
        }
    }

    /// v62.0.4 (CC 2.7.10, CC 6.1.5) — the kind of a row this node dropped
    /// whole (an admitted withdrawal of a family that descends to `row`, a
    /// takedown, a purge): its family, row type, dimension and `asserted_at`,
    /// and nothing of its content ([`crate::ask::takedown::erased_row`]).
    /// `None` where the row is held or no kept set stands for it; a small
    /// file dropped under its author's withdrawal keeps none, and the held
    /// `withdraws` row (written under the target's own family) names it.
    ///
    /// # Errors
    /// Directory reads.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn erased_row(
        &self,
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::ask::takedown::ErasedRow>, crate::federation::Error> {
        let dir = self.federation_directory();
        crate::ask::takedown::erased_row(dir.as_ref(), row).await
    }

    /// v62.0.4 (CC 2.6.1.10) — held row `row`'s payload as THIS node may
    /// read it: every blind member whose disclosure this node holds is put
    /// back in place, at every scope (`self` / `family` included)
    /// ([`crate::ask::disclosures::payload_opened`]). The host's read of its
    /// own rows; a member not held or erased stays blind. `None` when the
    /// row is not held.
    ///
    /// # Errors
    /// [`crate::ask::disclosures::DisclosureError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn row_payload_opened(
        &self,
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<ciris_verify_core::cde::Value>, crate::ask::disclosures::DisclosureError>
    {
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::disclosures::payload_opened(b.as_ref(), row).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::disclosures::payload_opened(b.as_ref(), row).await
            }
        }
    }

    /// v62.0.3 (CC 2.6.1.10) — keep a disclosure set `presenter` (a peer
    /// node) handed this node for held row `row`: the bytes of the row,
    /// travelling peer to peer ([`crate::ask::disclosures::keep_set`]: the
    /// presenter must be in the row's audience; nothing is kept where a
    /// tombstone stands or an admitted withdrawal of the row is held).
    ///
    /// # Errors
    /// [`crate::ask::disclosures::DisclosureError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_disclosures(
        &self,
        presenter: &crate::present::Key,
        row: &crate::federation::edition2::names::RowId,
        set: &crate::federation::erasable::DisclosureSet,
    ) -> Result<crate::ask::disclosures::KeepOutcome, crate::ask::disclosures::DisclosureError>
    {
        let p = crate::ask::disclosures::Presenter::Peer(presenter);
        match &self.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::ask::disclosures::keep_set(b.as_ref(), row, set, p).await
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::ask::disclosures::keep_set(b.as_ref(), row, set, p).await
            }
        }
    }

    /// v62.0.0 — **park a file's bytes before its file row is held**: they are
    /// kept in memory (bounded, expiring after ten minutes) and handed to the
    /// blob plane when a file row naming their digest is admitted here. The
    /// digest is returned; the writer puts it in the row.
    ///
    /// # Errors
    /// [`crate::ask::blobs::ParkRefusal`]: the park is full, or the bytes are
    /// over the inline cap.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn park_file_bytes(
        &self,
        bytes: &[u8],
    ) -> Result<[u8; 32], crate::ask::blobs::ParkRefusal> {
        let cap = crate::federation::DEFAULT_INLINE_BYTES_CAP;
        self.file_park
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .park(bytes, cap)
    }

    /// A file row just admitted whose digest is parked: its bytes go to the
    /// blob plane now. Best effort, as [`Self::cut_retracted_file_bytes`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn adopt_parked_file_bytes(&self, statement: &[u8]) {
        let Some(row) = crate::federation::edition2::names::RowId::of_statement(statement) else {
            return;
        };
        let directory = self.federation_directory();
        let Ok(Some(f)) = crate::ask::blobs::file_row_of(directory.as_ref(), &row).await else {
            return;
        };
        let crate::ask::blobs::FileAddress::Digest(sha) = f.address else {
            return;
        };
        let parked = self
            .file_park
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take(&sha);
        if let Some(bytes) = parked {
            if let Err(e) = self.put_file_bytes(&row, &bytes).await {
                tracing::warn!(error = %e, "a parked file's bytes could not be kept");
            }
        }
    }

    /// v62.0.0 — a `withdraws` or `recants` just admitted that names a held
    /// file row: that file's bytes are cut now, not at the next read
    /// (`ask::blobs::cut_if_withdrawn`, which cuts nowhere the Kernel
    /// reads the copy as the signer's own). Best effort: a failure here leaves the bytes to the next
    /// read's check, which refuses to serve them.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn cut_retracted_file_bytes(&self, statement: &[u8]) {
        let Some((_, row_type)) = crate::federation::edition2::emit::family_of_statement(statement)
        else {
            return;
        };
        if !matches!(row_type.as_str(), "withdraws" | "recants") {
            return;
        }
        let Some((_, payload)) = crate::federation::edition2::liveness::statement_parts(statement)
        else {
            return;
        };
        let Ok(names) = crate::federation::edition2::names::names_of(&payload) else {
            return;
        };
        let node = self.local_derived_key_id().await.unwrap_or_default();
        for n in names.iter().filter(|n| n.role == "target") {
            let cut = match &self.backend {
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => {
                    crate::ask::blobs::cut_if_withdrawn(b.as_ref(), &n.row, &node).await
                }
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => {
                    crate::ask::blobs::cut_if_withdrawn(b.as_ref(), &n.row, &node).await
                }
            };
            if let Err(e) = cut {
                tracing::warn!(error = %e, "cutting a retracted file's bytes failed; the read refuses them");
            }
            // v62.0.3 (CIRISPersist#1283) — a chunked file's manifest and
            // chunks, on the same answer.
            if let Err(e) = self.cut_withdrawn_file_chunks(&n.row).await {
                tracing::warn!(error = %e, "cutting a retracted chunked file failed; its rows refuse it");
            }
        }
    }

    /// v62.0.0 (wave G0; CC 2.7.3) — **why a held edition-2 row concludes
    /// nothing**: its reason token (`edition2::fold::reason`), the refusal
    /// the gate would have raised, and since when. `None` when the row is
    /// concluded (its typed row is in its table) or not held here. A
    /// `put_edition2_statement` that answered `Pending` is held.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn edition2_held_reason(
        &self,
        row_id: [u8; 32],
    ) -> Result<Option<crate::federation::edition2::fold::HeldReason>, crate::federation::Error>
    {
        // v62.0.0: the row's state is read from the held rows and the door
        // (`verdict::row_state`); nothing is stored for it.
        Ok(
            match crate::federation::edition2::verdict::row_state(
                self.federation_directory().as_ref(),
                &crate::federation::edition2::names::RowId(row_id),
            )
            .await?
            {
                crate::federation::edition2::verdict::RowState::Held(h) => Some(h),
                _ => None,
            },
        )
    }

    /// v62.0.0 (wave G0) — the held edition-2 rows that conclude nothing, in
    /// row-id order after `after`, at most `limit` (clamped to 1000).
    /// KR-fix2 rev 5 — seat re-binds are not listed here
    /// (`fold::held_rows_listed`): read one with
    /// [`Self::edition2_held_reason`] or [`Self::voice_status`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn edition2_held_rows(
        &self,
        after: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::fold::HeldReason>, crate::federation::Error> {
        let after = after.map(crate::federation::edition2::names::RowId);
        crate::federation::edition2::fold::held_rows_listed(
            self.federation_directory().as_ref(),
            after.as_ref(),
            limit,
        )
        .await
    }

    /// v36.0.0 (CIRISPersist#624) — the **typed, pre-write replicated
    /// ATTESTATION-plane apply**: the Key plane's
    /// [`apply_replicated_key_record`](Self::apply_replicated_key_record)
    /// twin, for the plane that had none. The apply a replication bridge
    /// routes an incoming attestation to instead of raw `put_attestation`
    /// (which keeps its insert-only `Result<(), Error>` semantics for direct
    /// writes).
    ///
    /// Pure dispatch to
    /// [`FederationDirectory::apply_replicated_attestation`](crate::federation::FederationDirectory::apply_replicated_attestation)
    /// — the decision core is
    /// [`plan_replicated_attestation_apply`](crate::federation::attestation_apply)
    /// (pre-write, pure over `(existing, incoming)`, backend-uniform), so a
    /// same-id convergence conflict is a typed
    /// [`AttestationRefusalReason`](crate::federation::attestation_apply::AttestationRefusalReason)
    /// outcome rather than a `federation_backend` storage error.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn apply_replicated_attestation(
        &self,
        _attestation: crate::federation::SignedAttestation,
    ) -> Result<
        crate::federation::attestation_apply::ReplicatedAttestationOutcome,
        crate::federation::Error,
    > {
        // v62: retired (the JSON replicated-attestation door; replication delivers statements); replacement: `Engine::put_edition2_statement` (`ingest::put_statement`)
        Err(crate::federation::Error::Unsupported {
            method: "apply_replicated_attestation",
        })
    }

    /// v13.0.0 (CIRISPersist#372, CC 3.4.7.1) — is `key_id` a **canonical /
    /// founding bootstrap server**? True iff its `federation_keys` row's
    /// `identity_type` set contains `canonical`. Because the admission gate
    /// [`check_canonical_role_admission`](crate::federation::check_canonical_role_admission)
    /// only ever admits `canonical` on an anchor-scrub-conferred record, a
    /// `true` here means the node was conferred the role by a HUMANITY_ACCORD
    /// holder — it cannot be self-claimed. `false` for an unknown key or a
    /// non-canonical row.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn is_canonical(&self, key_id: &str) -> Result<bool, crate::federation::Error> {
        // v62.0.3 — a seat in force for THIS node's reader (the kernel's
        // answer, `ask::root::in_force` with `node_root_reader`): a withdrawn
        // or superseded seat reads `false` once this node acknowledges the
        // bundle that drops it. An earlier-form key id is never canonical.
        if !ciris_verify_core::edition2::is_identity_ref(key_id) {
            return Ok(false);
        }
        let as_err = |e: crate::ask::root::RootError| {
            crate::federation::Error::Backend(format!("is_canonical: {e}"))
        };
        let reader = self.node_root_reader().await.map_err(as_err)?;
        let r =
            crate::ask::root::in_force(self.federation_directory().as_ref(), reader.as_ref(), None)
                .await
                .map_err(as_err)?;
        Ok(r.seats.iter().any(|s| s.key == key_id))
    }

    /// v60.1.0 (CIRISPersist#1117; CC 4.2.6 / CC 4.5.1.2) — the accord
    /// threshold over this node's standing accord-holder roster: `n` holders
    /// whose keys this node holds, `m = ⌊n/2⌋ + 1` signatures required
    /// ([`crate::federation::accord_threshold_now`]). The number every accord
    /// gate in this crate counts against, for a consumer's wire gate to call
    /// instead of restating it.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn accord_threshold(
        &self,
    ) -> Result<crate::federation::AccordThreshold, crate::federation::Error> {
        // v62.0.3 — `n` is the holders in force for THIS node's reader (the
        // kernel's answer, `Self::accord_holders`).
        let n = self
            .accord_holders()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("accord_threshold: {e}")))?
            .len();
        Ok(crate::federation::AccordThreshold {
            m: crate::federation::admission::accord_threshold(n),
            n,
        })
    }

    /// v62.0.5 (CSD-067 §2 `accord:holders`, §3 "the holder roster") —
    /// **who the accord is on this node**, in one read: the bundle(s) in force
    /// (object id, version, `asserted_at`, `prev`, halt fuse, scope), the
    /// holders (identity reference, `kid`, hardware class, post-quantum
    /// custody, recovery commitment, key-record row id), the serve seats, and
    /// the threshold `(m, n)` exactly as [`Self::accord_threshold`] answers
    /// it. A host no longer decodes `trust_root_bundle_response_json` itself.
    ///
    /// Only what the bundle SIGNS is served: no name for a holder (the
    /// ceremony's `A1`/`B1`/`C1` ride no wire) and no key bytes (fetch the
    /// `record`). A node holding no genesis answers `held: false` with empty
    /// lists, never an error: "no accord" and "could not read" are opposite
    /// facts.
    ///
    /// # Errors
    /// A directory read failure.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn accord_roster(
        &self,
    ) -> Result<crate::federation::edition2::genesis::AccordRoster, crate::federation::Error> {
        // The threshold is the one `accord_threshold` answers (the kernel's
        // holders in force, not this roster's list); with no genesis held it
        // is not asked (`accord_roster_with`).
        let dir = self.federation_directory();
        crate::federation::edition2::genesis::accord_roster_with(dir.as_ref(), || {
            self.accord_threshold()
        })
        .await
    }

    /// v13.0.0 (CIRISPersist#372) — enumerate the **canonical / founding
    /// bootstrap servers**, stable-sorted by `key_id`. v62.0.0 (CC rc20 4.2.1,
    /// #1274): a server is canonical by the accord's verified conferral, never
    /// by a `canonical` label in `identity_type`
    /// ([`is_canonical`](crate::federation::is_canonical)). v62.12.0: the
    /// answer is the serve seats of the genesis bundle in force, each paired
    /// with its stored key record (a seat with no stored record is not
    /// listed), on both backends. It no longer scans every node key record
    /// (a LIKE scan of `federation_keys`, over 20 s on canonical-1).
    ///
    /// # Errors
    /// Directory read failures.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn list_canonical_servers(
        &self,
    ) -> Result<Vec<crate::federation::KeyRecord>, crate::federation::Error> {
        let dir = self.federation_directory();
        crate::federation::admission::canonical_servers_by_seats(dir.as_ref()).await
    }

    /// v62.0.0 (CE-fix3; Eric's ruling: trust-root dial hints go SIGNED in
    /// the bundle) — **the trust-root bootstrap dial set**: every seat of the
    /// genesis in force paired with each of its signed `dial_hints`
    /// (`(identity_ref, Hint)`, most preferred first per seat), read from
    /// [`genesis_in_force`](Self::genesis_in_force)`.seats()`
    /// ([`edition2::genesis::bootstrap_hints`](crate::federation::edition2::genesis::bootstrap_hints)).
    /// A pre-genesis node answers empty. CLEAN BREAK (v62.0): this was
    /// `Vec<(key_id, TransportHint)>` from the earlier-form canonical
    /// records' `registration_envelope`; there is no alias. The mutable
    /// `TransportDestination` overlay still wins at runtime.
    ///
    /// # Errors
    /// Directory read failures.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn canonical_bootstrap_hints(
        &self,
    ) -> Result<Vec<(String, ciris_verify_core::edition2::fedcode::Hint)>, crate::federation::Error>
    {
        let g = self.genesis_in_force().await?;
        Ok(crate::federation::edition2::genesis::bootstrap_hints(&g))
    }

    /// v13.1.0 (CIRISPersist#377) — enumerate the canonical-role withdrawal
    /// tombstones (V095), stable-sorted by `key_id` — the withdrawn-history view
    /// alongside [`list_canonical_servers`](Self::list_canonical_servers).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn list_canonical_withdrawals(
        &self,
    ) -> Result<Vec<crate::federation::CanonicalWithdrawal>, crate::federation::Error> {
        let directory = self.federation_directory();
        directory.list_canonical_withdrawals().await
    }

    /// v62.0.3 — **this node's root reader**: its acknowledgements of genesis
    /// bundles (the attached head of each `trust:accepts:v1` edge this
    /// engine's composite key authored), anchored at the baked genesis
    /// ([`crate::ask::accord_root::node_reader`]). `None` where it authored
    /// none, or holds no composite key to author one: it reads at the anchor.
    ///
    /// # Errors
    /// The root lane's read.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn node_root_reader(
        &self,
    ) -> Result<Option<crate::ask::root::ReaderAcks>, crate::ask::root::RootError> {
        let Ok(pen) = self.own_pen("node_root_reader").await else {
            return Ok(None);
        };
        crate::ask::accord_root::node_reader(self.federation_directory().as_ref(), &pen.iss).await
    }

    /// v62.0.3 — **the accord holders in force** for this node's reader, as the
    /// kernel's root lane answers them, each with Verify's placement (its
    /// identity-ref and composite key). Replaces the deleted
    /// `genesis::effective_accord_holder_records()` (the baked roster): the
    /// host's "is this key a holder" check reads this.
    ///
    /// # Errors
    /// The root lane's read ([`crate::ask::root::RootError`]).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn accord_holders(
        &self,
    ) -> Result<Vec<crate::federation::edition2::genesis::PlacedHolder>, crate::ask::root::RootError>
    {
        let reader = self.node_root_reader().await?;
        crate::ask::accord_root::holders_in_force(
            self.federation_directory().as_ref(),
            reader.as_ref(),
        )
        .await
    }

    /// v62.0.3 — **verify an accord holder's signature over exact bytes**: the
    /// kernel says `identity_ref` is a holder in force for this node, and ONE
    /// composite (ML-DSA-65-Ed25519) signature verifies under the holder's
    /// live edition-2 key now
    /// ([`crate::ask::accord_root::verify_holder_signature`]). The host's
    /// self-verify after `accord sign-bytes`. Replaces the earlier
    /// `verify_bound_hybrid` two-half check, which the composite rule retires.
    ///
    /// # Errors
    /// [`crate::ask::accord_root::HolderSignatureError`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn verify_accord_holder_signature(
        &self,
        message: &[u8],
        identity_ref: &str,
        composite_sig: &[u8],
    ) -> Result<
        crate::federation::edition2::composite_verify::LiveSigner,
        crate::ask::accord_root::HolderSignatureError,
    > {
        let reader = self.node_root_reader().await?;
        crate::ask::accord_root::verify_holder_signature(
            self.federation_directory().as_ref(),
            message,
            identity_ref,
            composite_sig,
            crate::federation::edition2::composite_verify::now_ms(),
            reader.as_ref(),
        )
        .await
    }

    /// v62.0.3 (restored #377 onto v62) — **withdraw the canonical seat
    /// `key_id`**: the holders' later genesis bundle that drops the seat
    /// (`bundle_statements`: its voices and the rows it names, as
    /// [`Self::put_genesis_bundle`] takes them). The bundle is imported, this
    /// node acknowledges it (its own `trust:accepts:v1` edge naming the
    /// bundle), and the kernel's root lane is asked whether the bundle is a
    /// head in force and `key_id` no seat in force
    /// ([`crate::ask::accord_root::seat_change`]). The authority is the
    /// bundle's count (the crate's), never a caller's proposal digest: the
    /// V095 tombstone and the separate-pair tally are retired (CC rc21 4.2.1).
    ///
    /// # Errors
    /// [`crate::federation::Error::CanonicalWithdrawalAuthorityInvalid`]
    /// leading with the token (`canonical_bundle_not_placed`,
    /// `canonical_bundle_seats_it`, `canonical_bundle_not_in_force`,
    /// `canonical_still_seated`, `canonical_never_seated`, or the root lane's);
    /// the import door's and the acknowledgement's refusals.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn withdraw_canonical_role(
        &self,
        key_id: &str,
        bundle_statements: &[Vec<u8>],
    ) -> Result<crate::ask::accord_root::SeatChange, crate::federation::Error> {
        self.canonical_seat_change(key_id, None, bundle_statements)
            .await
    }

    /// v62.0.3 (restored #377 onto v62) — **supersede the canonical seat
    /// `old_key_id` by `new_key_id`**: as [`Self::withdraw_canonical_role`],
    /// and the bundle must seat `new_key_id` (its key record and binding are
    /// rows the bundle names, so they arrive in `bundle_statements`; the
    /// earlier `SignedKeyRecord` argument is retired with the earlier form).
    ///
    /// # Errors
    /// As [`Self::withdraw_canonical_role`], and
    /// `canonical_successor_not_seated`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn supersede_canonical(
        &self,
        old_key_id: &str,
        new_key_id: &str,
        bundle_statements: &[Vec<u8>],
    ) -> Result<crate::ask::accord_root::SeatChange, crate::federation::Error> {
        self.canonical_seat_change(old_key_id, Some(new_key_id), bundle_statements)
            .await
    }

    /// v62.0.3 (the add-canonical / serve-node co-scrub, restored onto v62) —
    /// **seat `new_key_id` as a serve node**: a serve node's standing is the
    /// bundle's own count of each key in its `serve_nodes` (CC 4.2.1; there
    /// is no grant row, `trust:blessing:v1` is retired). The holders' later
    /// bundle seating the key is imported, this node acknowledges it, and the
    /// kernel is asked whether the bundle is a head in force seating the key.
    ///
    /// # Errors
    /// [`crate::federation::Error::CanonicalWithdrawalAuthorityInvalid`]
    /// leading with `canonical_bundle_not_placed`,
    /// `canonical_successor_not_seated` or `canonical_bundle_not_in_force`;
    /// the import door's and the acknowledgement's refusals.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn add_canonical(
        &self,
        new_key_id: &str,
        bundle_statements: &[Vec<u8>],
    ) -> Result<crate::federation::edition2::names::RowId, crate::federation::Error> {
        use crate::federation::edition2::names::RowId;
        let refused =
            |reason: String| crate::federation::Error::CanonicalWithdrawalAuthorityInvalid {
                key_id: new_key_id.to_owned(),
                reason,
            };
        let adm = self.put_genesis_bundle(bundle_statements, None).await?;
        let [placed] = adm.placed.as_slice() else {
            return Err(refused(format!(
                "canonical_bundle_not_placed: {} bundle(s) placed, {} not placed ({:?})",
                adm.placed.len(),
                adm.not_placed.len(),
                adm.not_placed
            )));
        };
        if !placed.seats.iter().any(|p| p.identity_ref == new_key_id) {
            return Err(refused(format!(
                "canonical_successor_not_seated: bundle {} does not seat {new_key_id}",
                hex::encode(placed.object_id)
            )));
        }
        let pen = self.own_pen("add_canonical").await?;
        let at_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
        let draft = crate::ask::produce::accept_root(
            &pen,
            &placed.family_key_id,
            Some(&placed.object_id),
            &[],
            at_ms,
            // CC 2.1 at pre12: placement REQUIRED. This node's own
            // acknowledgement of a bundle is the node's own: `self`.
            &crate::ask::produce::BindingScope::SelfScope,
        )?;
        let statement = self
            .sign_draft(&draft)
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("add_canonical: {e}")))?;
        self.put_and_status(&statement).await?;
        let dir = self.federation_directory();
        let reader = crate::ask::accord_root::node_reader(dir.as_ref(), &pen.iss)
            .await
            .map_err(|e| refused(e.to_string()))?;
        let r = crate::ask::root::in_force(dir.as_ref(), reader.as_ref(), None)
            .await
            .map_err(|e| refused(e.to_string()))?;
        let bundle = RowId(placed.object_id);
        if !r.heads.contains(&bundle) || !r.seats.iter().any(|s| s.key == new_key_id) {
            return Err(refused(format!(
                "canonical_bundle_not_in_force: bundle {} seating {new_key_id} is not in force \
                 for this node (heads {:?})",
                hex::encode(placed.object_id),
                r.heads
            )));
        }
        Ok(bundle)
    }

    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn canonical_seat_change(
        &self,
        key_id: &str,
        successor: Option<&str>,
        bundle_statements: &[Vec<u8>],
    ) -> Result<crate::ask::accord_root::SeatChange, crate::federation::Error> {
        use crate::federation::edition2::names::RowId;
        let refused =
            |reason: String| crate::federation::Error::CanonicalWithdrawalAuthorityInvalid {
                key_id: key_id.to_owned(),
                reason,
            };
        // 1. import: exactly one bundle placed (Verify read it Valid).
        let adm = self.put_genesis_bundle(bundle_statements, None).await?;
        let [placed] = adm.placed.as_slice() else {
            return Err(refused(format!(
                "canonical_bundle_not_placed: {} bundle(s) placed, {} not placed ({:?})",
                adm.placed.len(),
                adm.not_placed.len(),
                adm.not_placed
            )));
        };
        // 2. the bundle's own seats (one statement's content, Verify's
        //    placement): refuse before acknowledging a bundle that does not
        //    make the change asked for.
        if placed.seats.iter().any(|s| s.identity_ref == key_id) {
            return Err(refused(format!(
                "canonical_bundle_seats_it: bundle {} seats {key_id}",
                hex::encode(placed.object_id)
            )));
        }
        if let Some(s) = successor {
            if !placed.seats.iter().any(|p| p.identity_ref == s) {
                return Err(refused(format!(
                    "canonical_successor_not_seated: bundle {} does not seat {s}",
                    hex::encode(placed.object_id)
                )));
            }
        }
        // 3. this node acknowledges THAT bundle.
        let pen = self.own_pen("canonical_seat_change").await?;
        let at_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
        let draft = crate::ask::produce::accept_root(
            &pen,
            &placed.family_key_id,
            Some(&placed.object_id),
            &[],
            at_ms,
            // CC 2.1 at pre12: placement REQUIRED. This node's own
            // acknowledgement of a bundle is the node's own: `self`.
            &crate::ask::produce::BindingScope::SelfScope,
        )?;
        let statement = self.sign_draft(&draft).await.map_err(|e| {
            crate::federation::Error::Backend(format!("canonical_seat_change: {e}"))
        })?;
        self.put_and_status(&statement).await?;
        // 4. ask the kernel, for this node's reader.
        let dir = self.federation_directory();
        let reader = crate::ask::accord_root::node_reader(dir.as_ref(), &pen.iss)
            .await
            .map_err(|e| refused(e.to_string()))?;
        crate::ask::accord_root::seat_change(
            dir.as_ref(),
            key_id,
            successor,
            &RowId(placed.object_id),
            reader.as_ref(),
        )
        .await
        .map_err(|e| refused(e.to_string()))
    }

    /// v62.0.3 (restored CI-key co-scrub onto v62) — **draft the accord's
    /// pipeline grant** (`trust:confers:v1`,
    /// [`crate::ask::produce::pipeline_grant`]) conferring `scope`
    /// (`infra:attest` or `infra:attest:provenance:build_manifest`) for
    /// `projects` on the pipeline key `key`, for a holder whose key is not in
    /// this process (`holder_iss`, `holder_kid_hex`): the holder signs
    /// `sig_structure` with its composite key, `Draft::assemble` makes the
    /// statement, and [`Self::submit_voice`] puts it. The grant names the
    /// bundle in force for this node's reader (`refs.head`, the crate's one
    /// head). The other holders voice it with
    /// [`Self::root_grant_further_voice_draft`]; the key's owner accepts it
    /// with [`Self::grant_acceptance_draft`]. Replaces the earlier
    /// `adopt_scrub_upgrade` of a co-scrubbed `SignedKeyRecord` for a CI key.
    /// A serve node has no grant: its seat moves by a later bundle
    /// ([`Self::supersede_canonical`]).
    ///
    /// # Errors
    /// `InvalidArgument` for a kid that is not 32 bytes of hex, or no single
    /// bundle in force; the producer's refusals (`pipeline_grant_out_of_role`).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn pipeline_grant_draft(
        &self,
        holder_iss: &str,
        holder_kid_hex: &str,
        key: &str,
        scope: &[&str],
        projects: &[&str],
    ) -> Result<crate::federation::edition2::emit::Draft, crate::federation::Error> {
        let bad = |what: String| {
            crate::federation::Error::InvalidArgument(format!("pipeline_grant_draft: {what}"))
        };
        let kid = hex::decode(holder_kid_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .ok_or_else(|| bad("holder_kid_hex is not 32 bytes of hex".into()))?;
        let reader = self
            .node_root_reader()
            .await
            .map_err(|e| bad(e.to_string()))?;
        let r =
            crate::ask::root::in_force(self.federation_directory().as_ref(), reader.as_ref(), None)
                .await
                .map_err(|e| bad(e.to_string()))?;
        let head = r
            .bundle
            .ok_or_else(|| bad(format!("no single bundle in force (heads {:?})", r.heads)))?;
        let at_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
        crate::ask::produce::pipeline_grant(
            &crate::ask::produce::Pen {
                kid,
                iss: holder_iss.to_owned(),
            },
            key,
            scope,
            projects,
            &head.0,
            at_ms,
        )
    }

    /// v62.0.3 — a further holder's voice over a held or assembled root grant
    /// statement ([`crate::ask::produce::further_voice`]): the same payload,
    /// signed by `holder_iss`'s composite key (`holder_kid_hex`) elsewhere.
    ///
    /// # Errors
    /// `InvalidArgument` for a bad kid or bytes that are no row statement.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn root_grant_further_voice_draft(
        &self,
        statement: &[u8],
        holder_iss: &str,
        holder_kid_hex: &str,
    ) -> Result<crate::federation::edition2::emit::Draft, crate::federation::Error> {
        let kid = hex::decode(holder_kid_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .ok_or_else(|| {
                crate::federation::Error::InvalidArgument(
                    "root_grant_further_voice_draft: holder_kid_hex is not 32 bytes of hex".into(),
                )
            })?;
        crate::ask::produce::further_voice(
            statement,
            &crate::ask::produce::Pen {
                kid,
                iss: holder_iss.to_owned(),
            },
        )
    }

    /// v62.0.3 — **the owner's acceptance of a pipeline grant**
    /// ([`crate::ask::produce::grant_acceptance`]), for an owner whose key is
    /// not in this process (`owner_iss`, `owner_kid_hex`): it answers the
    /// grant and cites the ONE live owner binding of the grant's key (the seat
    /// lane's owner reading). The owner signs `sig_structure`;
    /// [`Self::submit_voice`] puts it.
    ///
    /// # Errors
    /// `InvalidArgument` for a bad kid or row id, a grant not held, an owner
    /// that is not `owner_iss`, or not exactly one live binding.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn grant_acceptance_draft(
        &self,
        owner_iss: &str,
        owner_kid_hex: &str,
        grant_row_hex: &str,
    ) -> Result<crate::federation::edition2::emit::Draft, crate::federation::Error> {
        let bad = |what: String| {
            crate::federation::Error::InvalidArgument(format!("grant_acceptance_draft: {what}"))
        };
        let kid = hex::decode(owner_kid_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .ok_or_else(|| bad("owner_kid_hex is not 32 bytes of hex".into()))?;
        let rid = Self::voice_row_id(grant_row_hex)?;
        let dir = self.federation_directory();
        let crate::ask::rows::Loaded::Row(row) = crate::ask::rows::load_row(dir.as_ref(), &rid)
            .await
            .map_err(|e| bad(e.to_string()))?
        else {
            return Err(bad(format!("the grant {grant_row_hex} is not held")));
        };
        let reading = crate::ask::accord_root::owner_of(dir.as_ref(), &row.sub)
            .await
            .map_err(|e| bad(e.to_string()))?;
        if reading.owner.as_deref() != Some(owner_iss) {
            return Err(bad(format!(
                "{owner_iss} is not the one live owner of {} ({:?})",
                row.sub, reading.owner
            )));
        }
        let [binding] = reading.live.as_slice() else {
            return Err(bad(format!(
                "{} live owner bindings of {}; exactly one is cited",
                reading.live.len(),
                row.sub
            )));
        };
        let at_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
        crate::ask::produce::grant_acceptance(
            &crate::ask::produce::Pen {
                kid,
                iss: owner_iss.to_owned(),
            },
            &row.sub,
            &rid.0,
            &binding.0,
            at_ms,
        )
    }

    /// v62.6.0 (CIRISPersist#1325) — **does any root grant held here confer
    /// `wanted` (and `project`) on `key`, for this node?** The grant found by
    /// the key ([`crate::ask::accord_root::key_confers`]); a build pipeline's
    /// standing for a project asks
    /// `"infra:attest:provenance:build_manifest"` with `Some(project)`.
    ///
    /// # Errors
    /// [`crate::ask::root::RootError`]: a read failure, never a "no".
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn key_confers(
        &self,
        key: &str,
        wanted: &str,
        project: Option<&str>,
    ) -> Result<crate::ask::accord_root::KeyConfers, crate::ask::root::RootError> {
        let reader = self.node_root_reader().await?;
        crate::ask::accord_root::key_confers(
            self.federation_directory().as_ref(),
            reader.as_ref(),
            key,
            wanted,
            project,
        )
        .await
    }

    /// v62.0.3 — **does the root grant `grant_row_hex` confer `wanted` (and
    /// `project`) on its key, for this node?** The kernel's
    /// `Root::grant_in_force` for this node's reader, then the crate's
    /// directional `seat::covers(duty, wanted)`, the `projects` member, and the
    /// owner's acceptance of the grant
    /// ([`crate::ask::accord_root::grant_confers`]).
    ///
    /// # Errors
    /// [`crate::ask::accord_root::GrantRefusal`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn root_grant_confers(
        &self,
        grant_row_hex: &str,
        wanted: &str,
        project: Option<&str>,
    ) -> Result<crate::ask::root::GrantReading, crate::ask::accord_root::GrantRefusal> {
        let rid = Self::voice_row_id(grant_row_hex).map_err(|e| {
            crate::ask::accord_root::GrantRefusal::Root(crate::ask::root::RootError::Present {
                id: None,
                why: e.to_string(),
            })
        })?;
        let reader = self.node_root_reader().await?;
        crate::ask::accord_root::grant_confers(
            self.federation_directory().as_ref(),
            reader.as_ref(),
            &rid,
            wanted,
            project,
        )
        .await
    }

    // ── v31.1.0 (CIRISPersist#655 / CIRISPersist#662) — the exclusion
    //    planes' carriage, host-reachable.
    //
    //    A capability that exists only on the `FederationDirectory` trait is
    //    not shipped: #542's lesson was a full {gate}×{backend} matrix passing
    //    while NO host could enable the thing. These four are the doors an
    //    operator or a carrier actually calls.

    /// v31.1.0 (CIRISPersist#662) — **serve** the signed accord EVIDENCE
    /// plane: the proposal + its hybrid-signed participation set, bundled per
    /// proposal.
    ///
    /// # Resume from `evidence_at`, which is the ONLY field that works
    ///
    /// `since` filters on
    /// [`AccordQuorumEvidence::evidence_at`](crate::federation::accord_carriage::AccordQuorumEvidence)
    /// — the bundle's visibility instant,
    /// `max(created_at, max(server_arrival_at))` — and bundles are ordered
    /// `(evidence_at ASC, proposal_digest ASC)`. **Resume from the last
    /// element's `evidence_at` and nothing else.**
    ///
    /// This doc previously said the cursor was "the proposal's local
    /// `created_at`", which a carrier cannot even obtain — the bundle does not
    /// carry the proposal table's `created_at` — and which is wrong in the
    /// direction that costs evidence. A bundle is an AGGREGATE: its content
    /// changes every time a holder's vote lands. Cursoring on the proposal's
    /// creation instant pins a bundle at the moment it had NO votes, so a
    /// consumer that read it pre-quorum advances past it and is never offered
    /// the quorum-bearing version again. `evidence_at` moves forward when a
    /// vote arrives, which is what re-offers the bundle exactly when it has
    /// something new to say.
    ///
    /// This is what a peer needs in order to reconstruct the exclusion half
    /// of the `infra:attest` closure. The withdrawal tombstones themselves are
    /// NOT served and never will be — see
    /// [`accord_carriage`](crate::federation::accord_carriage) for why a plane
    /// with no signature of its own must not be replicated.
    /// v36.0.0 (CIRISPersist#668) — `since` is the
    /// `(evidence_at, proposal.digest())` PAIR: two proposals whose latest
    /// vote landed in one instant tie, and a resume on the instant alone
    /// dropped the tie's remainder at a page boundary.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn list_signed_accord_quorum_evidence_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<
        Vec<crate::federation::accord_carriage::AccordQuorumEvidence>,
        crate::federation::Error,
    > {
        self.federation_directory()
            .list_signed_accord_quorum_evidence_since(since, limit)
            .await
    }

    /// v31.1.0 (CIRISPersist#662) — **apply** a replicated accord evidence
    /// bundle by re-deriving its quorum against this node's own accord roster,
    /// then re-deriving this node's own withdrawal tombstones.
    ///
    /// The receive-axis counterpart of
    /// [`Self::list_signed_accord_quorum_evidence_since`], and the reason the
    /// serve side is safe: nothing is stored that this node has not re-tallied
    /// itself. Returns what the re-tally found, so a carrier logs a supply
    /// decision rather than inferring one from `Ok(())`. Fail-closed with
    /// [`Error::AccordEvidenceUnverified`](crate::federation::Error::AccordEvidenceUnverified),
    /// or — v36.0.0 (CIRISPersist#674) — with
    /// [`Error::AccordEvidenceCarrierMalformed`](crate::federation::Error::AccordEvidenceCarrierMalformed)
    /// when the bundle is refused pre-tally for what the carrier sent (more
    /// participations than the roster has seats / duplicate `member_id`s).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn apply_replicated_accord_quorum_evidence(
        &self,
        evidence: &crate::federation::accord_carriage::AccordQuorumEvidence,
    ) -> Result<crate::federation::accord_carriage::AccordEvidenceAdmission, crate::federation::Error>
    {
        let directory = self.federation_directory();
        crate::federation::accord_carriage::admit_replicated_accord_evidence(
            directory.as_ref(),
            evidence,
        )
        .await
    }

    /// v31.1.0 (CIRISPersist#662) — **the repair door**: re-derive every
    /// role-withdrawal tombstone this node's stored accord evidence supports,
    /// returning the `(role, key_id)` pairs projected.
    ///
    /// This is what makes the exclusion plane genuinely rebuildable rather
    /// than merely re-fetchable — after a purge, a restore from an older
    /// backup, or a fresh node catching up through the evidence cursor, the
    /// tombstones are RECOMPUTED from signed evidence rather than accepted
    /// from a peer. Idempotent; O(|proposals| × |keys|) digest computations,
    /// the same backfill shape as `rebuild_signed_wire_index`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn rematerialize_role_withdrawals(
        &self,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        let directory = self.federation_directory();
        crate::federation::accord_carriage::rematerialize_role_withdrawals(directory.as_ref()).await
    }

    /// v8.8.0 (CIRISPersist#234, CEG 1.0-RC28/RC29 §5.6.8.15) — the
    /// symmetric **deregister** path: the revocation teeth a withdrawn
    /// `consent:replication` relies on.
    ///
    /// §5.6.8.15 revocation (normative): on revoke, the granting node
    /// MUST cease replicating the named prefixes **and SHOULD
    /// deregister/expire P's directory authorization** — admission is
    /// key-rooted, so revocation has teeth only if the directory
    /// authorization is withdrawn here. This composes the existing
    /// revocation substrate
    /// ([`put_revocation`](crate::federation::FederationDirectory::put_revocation));
    /// it does NOT invent a parallel shape. A consumer applying its
    /// revocation policy on read (`revocations_for` + the row's
    /// `valid_until`) then ceases admitting the deregistered peer's
    /// rows.
    ///
    /// The submitted [`SignedRevocation`](crate::federation::SignedRevocation)
    /// is the same signed-row shape the directory already stores; the
    /// store path keeps its trust gate, region closed-set check, and
    /// anti-rollback monotonicity. (Time-boxed peering — a key's
    /// `valid_until` lapsing — needs no call here: it is honored on
    /// read by the consumer's freshness policy.)
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn deregister_federation_key(
        &self,
        revocation: crate::federation::SignedRevocation,
    ) -> Result<(), crate::federation::Error> {
        self.federation_directory().put_revocation(revocation).await
    }

    /// v28.3.0 (CIRISPersist#570 ask 1) — admit and store one **mesh-config**
    /// row (see [`mesh_config`](crate::federation::mesh_config)).
    ///
    /// The host-reachable half of the config plane. `node_key_id` is the node
    /// whose subscription and consent are judged: its live `trust:accepts:v1`
    /// edges decide whether the named root may speak to it at all, and
    /// `baseline` is what its owner consented to — the ceiling CC 4.2.1's
    /// **relieve-never-expand** is measured against.
    ///
    /// Verify-before-mutation — a refused row writes nothing, and the returned
    /// [`MeshConfigOutcome`](crate::federation::MeshConfigOutcome) names WHICH
    /// branch refused rather than making the caller parse a message.
    /// v62.0.0 (WD-fix6) — a row the statement door HOLDS answers the gate's
    /// error as before, but its statement is KEPT and concludes when what it
    /// waits for arrives (`edition2_held_reason` names why); do not re-submit
    /// on that error.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn record_mesh_config_row(
        &self,
        node_key_id: &str,
        baseline: &crate::federation::MeshConfigBaseline,
        row: &crate::federation::Attestation,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::MeshConfigOutcome, crate::federation::Error> {
        let directory = self.federation_directory();
        crate::federation::mesh_config::record_mesh_config_row(
            directory.as_ref(),
            node_key_id,
            baseline,
            row,
            now,
        )
        .await
    }

    /// v3.2.0 (CIRISPersist#120) — Rust-tier accessor returning an
    /// `Arc<dyn BlackholeRules>` over the Engine's underlying backend.
    ///
    /// Sibling to [`federation_directory`](Self::federation_directory)
    /// — both traits live on the same connection pool, distinct
    /// surfaces. The blackhole surface lets co-resident crates
    /// (CIRISEdge v0.15.0's `ReticulumTransport`) call persist's
    /// per-identity deny-list in Rust without PyO3 method dispatch.
    ///
    /// Cheap: clones the inner backend `Arc` once and coerces.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn blackhole_rules(&self) -> Arc<dyn crate::federation::BlackholeRules> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.clone(),
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.clone(),
        }
    }

    /// v3.2.0 (CIRISPersist#120) — list every blackhole rule. Thin
    /// dispatch facade over
    /// [`BlackholeRules::blackhole_list`](crate::federation::BlackholeRules::blackhole_list).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn blackhole_list(
        &self,
    ) -> Result<Vec<crate::federation::BlackholeRecord>, crate::federation::Error> {
        self.blackhole_rules().blackhole_list().await
    }

    /// v3.2.0 (CIRISPersist#120) — upsert a blackhole rule. Thin
    /// dispatch facade over
    /// [`BlackholeRules::blackhole_upsert`](crate::federation::BlackholeRules::blackhole_upsert).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn blackhole_upsert(
        &self,
        identity_hash: &[u8],
        until: Option<chrono::DateTime<chrono::Utc>>,
        reason: Option<&str>,
    ) -> Result<(), crate::federation::Error> {
        self.blackhole_rules()
            .blackhole_upsert(identity_hash, until, reason)
            .await
    }

    /// v3.2.0 (CIRISPersist#120) — remove a blackhole rule. Thin
    /// dispatch facade over
    /// [`BlackholeRules::blackhole_remove`](crate::federation::BlackholeRules::blackhole_remove).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn blackhole_remove(
        &self,
        identity_hash: &[u8],
    ) -> Result<(), crate::federation::Error> {
        self.blackhole_rules().blackhole_remove(identity_hash).await
    }

    /// v3.2.0 (CIRISPersist#120) — record one hit on a blackhole
    /// rule. Race-tolerant: silent no-op when the rule was removed
    /// between the send-path check and this call.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn blackhole_record_hit(
        &self,
        identity_hash: &[u8],
    ) -> Result<(), crate::federation::Error> {
        self.blackhole_rules()
            .blackhole_record_hit(identity_hash)
            .await
    }

    /// v3.2.0 (CIRISPersist#120) — drop rules whose `until` is in the
    /// past. Permanent rules (`until IS NULL`) are NEVER pruned.
    /// Returns the rows-affected count.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn blackhole_prune_expired(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, crate::federation::Error> {
        self.blackhole_rules().blackhole_prune_expired(now).await
    }

    /// v2.7.0 (CIRISPersist#107) — read-only snapshot of disk + row +
    /// age across the cohabitation store.
    ///
    /// One [`crate::retention::TableUsage`] per substrate table
    /// (`trace_events`, `trace_llm_calls`, `detection_events`,
    /// `audit_log`, `edge_outbound_queue`, `federation_keys`) plus
    /// the whole-database byte total. Used by lens-core's v0.4
    /// retention scheduler (CIRISLensCore#13) to decide whether to
    /// evict and how much.
    ///
    /// Per-table timestamp column choices:
    /// - `trace_events.ts` (broadcast wall-clock)
    /// - `trace_llm_calls.ts` (call wall-clock; linked to parent
    ///   trace event)
    /// - `cirislens_derived.detection_events.ts` (detection wall-clock)
    /// - `audit_log.recorded_at` (signing wall-clock)
    /// - `edge_outbound_queue.enqueued_at` (row birth)
    /// - `federation_keys.valid_from` (key validity-window start)
    ///
    /// v38.7.0 (CIRISPersist#775) — the summary WITH per-table byte
    /// localisation. Ask for this only when you want the bytes.
    ///
    /// On SQLite this walks every page of the database (`dbstat`), so it is
    /// O(database size) rather than O(tables) — on a 1.3 GiB store that is a
    /// long, blocking read holding the connection guard, and a
    /// `#[tokio::main]` runtime sizes to core count, so on a 2-vCPU host it
    /// occupies half the executor while it runs. Call it from a maintenance
    /// path, never from a request or a tight monitoring loop.
    ///
    /// [`Self::storage_summary`] is the routine shape: same rows, same
    /// timestamps, same whole-DB total, no page walk.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn storage_summary_with_table_bytes(
        &self,
    ) -> Result<crate::retention::StorageSummary, crate::retention::RetentionError> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::retention::postgres::storage_summary_pg_with(b, true).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::retention::sqlite::storage_summary_sqlite_with(b, true).await
            }
            #[allow(unreachable_patterns)]
            _ => Err(crate::retention::RetentionError::Backend(
                "storage_summary_with_table_bytes: unsupported backend".into(),
            )),
        }
    }

    /// # Per-table bytes are NOT collected here
    ///
    /// `TableUsage.bytes` is `0` from this call on both backends, and
    /// [`StorageSummary::bytes_measurable`](crate::retention::StorageSummary::bytes_measurable)
    /// says so. Use
    /// [`Self::storage_summary_with_table_bytes`] when you actually want the
    /// byte localisation — on SQLite that walks every page of the database
    /// (`dbstat`), which is O(database size) and blocking, and this call is
    /// the routine-monitoring shape that must not pay for it
    /// (CIRISPersist#775).
    ///
    /// Two earlier claims that stood here were wrong and are recorded so the
    /// next reader does not re-derive them: stock rusqlite DOES enable
    /// `SQLITE_ENABLE_DBSTAT_VTAB` in this crate's build (probed —
    /// CIRISPersist#767, where `bytes: 0` had been hardcoded on the opposite
    /// belief), and Postgres reports `pg_total_relation_size`, not
    /// `pg_relation_size`, so index and TOAST bytes are included.
    ///
    /// [`StorageSummary::total_disk_bytes`](crate::retention::StorageSummary::total_disk_bytes)
    /// is always present and is cheap on both backends.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn storage_summary(
        &self,
    ) -> Result<crate::retention::StorageSummary, crate::retention::RetentionError> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => crate::retention::postgres::storage_summary_pg(b).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => crate::retention::sqlite::storage_summary_sqlite(b).await,
        }
    }

    /// v38.4.0 (CIRISPersist#767 Ask 2, PR #769 review) — prune `announced_peers` rows not seen since `cutoff`, bounded.
    ///
    /// The backend-dispatching facade. Without it a consumer holding an
    /// ordinary `Engine` could not call the advertised prune without
    /// feature-gated backend extraction — `delete_traces_older_than` has had
    /// this shape since v2.7.0 and the new prunes must match it. Re-invoke
    /// until it returns less than `max_rows`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn prune_announced_peers_not_seen_since(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
        max_rows: usize,
    ) -> Result<usize, crate::retention::RetentionError> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::retention::postgres::prune_announced_peers_not_seen_since_pg(
                    b, cutoff, max_rows,
                )
                .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::retention::sqlite::prune_announced_peers_not_seen_since_sqlite(
                    b, cutoff, max_rows,
                )
                .await
            }
            #[allow(unreachable_patterns)]
            _ => Err(crate::retention::RetentionError::Backend(
                "prune_announced_peers_not_seen_since: unsupported backend".into(),
            )),
        }
    }

    /// v38.4.0 (CIRISPersist#767 Ask 2, PR #769 review) — the `transport_destinations` twin; never removes a V105 replicated tombstone.
    ///
    /// The backend-dispatching facade. Without it a consumer holding an
    /// ordinary `Engine` could not call the advertised prune without
    /// feature-gated backend extraction — `delete_traces_older_than` has had
    /// this shape since v2.7.0 and the new prunes must match it. Re-invoke
    /// until it returns less than `max_rows`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn prune_transport_destinations_not_seen_since(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
        max_rows: usize,
    ) -> Result<usize, crate::retention::RetentionError> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::retention::postgres::prune_transport_destinations_not_seen_since_pg(
                    b, cutoff, max_rows,
                )
                .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::retention::sqlite::prune_transport_destinations_not_seen_since_sqlite(
                    b, cutoff, max_rows,
                )
                .await
            }
            #[allow(unreachable_patterns)]
            _ => Err(crate::retention::RetentionError::Backend(
                "prune_transport_destinations_not_seen_since: unsupported backend".into(),
            )),
        }
    }

    /// v2.7.0 (CIRISPersist#107) — bounded-batch DELETE on
    /// `trace_events` for rows whose `ts < threshold`, capped at
    /// `max_rows`. Returns the actual rows deleted.
    ///
    /// Lets the caller drive bounded-eviction loops with predictable
    /// transaction sizes: "delete 1000, sleep, delete 1000" until
    /// the returned count is less than `max_rows` (no more rows
    /// older than the threshold).
    ///
    /// # SQL
    ///
    /// PG: `DELETE FROM cirislens.trace_events WHERE (event_id, ts)
    /// IN (SELECT … ORDER BY ts LIMIT $2)` — PG doesn't honor
    /// `ORDER BY ... LIMIT` on DELETE directly; the CTE subquery
    /// pattern is the idiomatic workaround.
    ///
    /// SQLite: `DELETE FROM trace_events WHERE rowid IN (SELECT
    /// rowid … ORDER BY ts LIMIT ?2)`.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn delete_traces_older_than(
        &self,
        ts: chrono::DateTime<chrono::Utc>,
        max_rows: usize,
    ) -> Result<usize, crate::retention::RetentionError> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::retention::postgres::delete_traces_older_than_pg(b, ts, max_rows).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::retention::sqlite::delete_traces_older_than_sqlite(b, ts, max_rows).await
            }
        }
    }

    /// v2.7.0 (CIRISPersist#107) — "archive + truncate" the
    /// `audit_log` over `[from_ts, to_ts)`, preserving the
    /// per-tenant hash chain via a chain-anchored archive blob.
    ///
    /// The audit chain (V014; `prev_hash` linking adjacent rows by
    /// `entry_hash`) cannot tolerate a plain DELETE: the live row
    /// after the archived range would point to a now-absent
    /// predecessor. The primitive preserves the chain by writing
    /// the archived rows to `audit_archives` (canonical JSON,
    /// SHA-256 keyed) with the LAST archived row's `entry_hash`
    /// captured as `ArchiveHandle.chain_anchor`. The live row
    /// after the archived range KEEPS its original `prev_hash` —
    /// which equals `chain_anchor` — so verifiers walk seq[k+1] →
    /// archive[seq_k] without breaking the chain.
    ///
    /// # Multi-tenant handling
    ///
    /// The audit chain is per-tenant (V014 `UNIQUE(tenant_id,
    /// sequence_number)`). `archive_audit_range` rejects ranges
    /// that span more than one `tenant_id` with
    /// [`RetentionError::MultiTenant`](crate::retention::RetentionError::MultiTenant).
    /// Callers archiving across multiple tenants issue one call
    /// per tenant.
    ///
    /// # Empty range
    ///
    /// When the range captures zero rows the returned handle has
    /// `rows_archived = 0`, `archive_id = Uuid::nil()`,
    /// `chain_anchor = [0; 32]` — no archive blob row is written.
    /// The call is a no-op.
    ///
    /// # Atomicity
    ///
    /// All steps (SELECT archived rows → INSERT archive row →
    /// DELETE archived rows from `audit_log`) run in one
    /// transaction. A failure at any step rolls back the entire
    /// archive — the live chain is unchanged.
    #[cfg(all(feature = "cirisaudit", any(feature = "postgres", feature = "sqlite")))]
    pub async fn archive_audit_range(
        &self,
        from_ts: chrono::DateTime<chrono::Utc>,
        to_ts: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::retention::ArchiveHandle, crate::retention::RetentionError> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::retention::postgres::archive_audit_range_pg(b, from_ts, to_ts).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::retention::sqlite::archive_audit_range_sqlite(b, from_ts, to_ts).await
            }
        }
    }

    /// v2.7.0 (CIRISPersist#107) — fetch a previously-written audit
    /// archive blob by `archive_id`. Returns the canonical JSON
    /// bytes — `Vec<AuditEntry>` — or `Ok(None)` when no archive
    /// with that id exists. Used by offline verifiers walking the
    /// chain across an archive and by tests asserting archive
    /// content.
    ///
    /// Decode with [`crate::retention::decode_archive_bytes`].
    #[cfg(all(feature = "cirisaudit", any(feature = "postgres", feature = "sqlite")))]
    pub async fn lookup_audit_archive(
        &self,
        archive_id: uuid::Uuid,
    ) -> Result<Option<Vec<u8>>, crate::retention::RetentionError> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::retention::postgres::lookup_audit_archive_pg(b, archive_id).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::retention::sqlite::lookup_audit_archive_sqlite(b, archive_id).await
            }
        }
    }

    /// v2.13.0 (CIRISPersist#113) — convenience facade over
    /// [`DerivedSchema::get_detection_events`](crate::derived::DerivedSchema::get_detection_events).
    ///
    /// Thin wrapper that dispatches via the [`BackendDispatch`] enum
    /// so consumers (CIRISLensCore#15 node UX, #19 scoring oracle,
    /// #25 ECF UI ProfileScorecard) don't have to `match` on the
    /// backend themselves. Behavior + ordering + default LIMIT match
    /// the per-backend impl (newest-first `ORDER BY ts DESC`, LIMIT
    /// 1000).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn get_detection_events(
        &self,
        filter: crate::derived::EventFilter,
    ) -> Result<Vec<crate::derived::DetectionEvent>, crate::derived::Error> {
        use crate::derived::DerivedSchema;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.get_detection_events(filter).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.get_detection_events(filter).await,
        }
    }

    /// v2.13.0 (CIRISPersist#113) — read facade over
    /// `cirislens.edge_detection_events` (V020).
    ///
    /// LensCore's detector signals (`UnconsentedExternalProbe`,
    /// `ExcessiveRecursion`, `ConsentGateLeak`) land in this table;
    /// persist owns the read side. The Counter-RII joint-correlation
    /// path (CIRISLensCore#21) reads via this facade for evidence
    /// joins across detection events + the wider audit chain.
    ///
    /// Ordering is stable ASC `(tenant_id, observed_at,
    /// detection_id)` — the change-feed cursor in
    /// [`Engine::subscribe_detection_events`] depends on monotone ASC
    /// to advance without re-yielding rows.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn get_edge_detection_events(
        &self,
        filter: crate::derived::EdgeEventFilter,
    ) -> Result<Vec<crate::derived::EdgeDetectionEvent>, crate::derived::Error> {
        use crate::derived::DerivedSchema;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.get_edge_detection_events(filter).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.get_edge_detection_events(filter).await,
        }
    }

    /// v6.3.0 (CIRISPersist#135, Lane C) — Rust-public read facade over
    /// [`ReadEngine::list_attestations`](crate::ceg::ReadEngine::list_attestations).
    ///
    /// CIRISLensCore#29.1's content-class-misclassification detector
    /// reads quality / authenticity / production attestations against an
    /// admitted content row to catch "declared as `film` but lacks
    /// distributor + production-credits + festival attestations." The
    /// attestation *class* is the open-vocabulary
    /// [`AttestationFilter::dimension_prefixes`](crate::ceg::AttestationFilter)
    /// axis (`content_rating:*`, CEG §10.1.5.4); the *scope* is gated by
    /// `scope` against the row's `cohort_scope` (§4.3). Newest-first
    /// `(asserted_at, attestation_id)` DESC, cursor-paged.
    ///
    /// Thin dispatch over the [`BackendDispatch`] enum so co-resident
    /// Rust consumers (LensCore client-mode) don't `match` on the backend
    /// themselves — the read-side sibling of the PyO3
    /// `list_attestations` wrapper. Behaviour + ordering + scope gate
    /// match the per-backend [`ReadEngine`](crate::ceg::ReadEngine) impl.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn list_attestations(
        &self,
        filter: crate::ceg::AttestationFilter,
        cursor: Option<crate::ceg::AttestationCursor>,
        limit: i64,
        scope: crate::scope::CallerScope,
    ) -> Result<crate::ceg::AttestationListPage, crate::ceg::Error> {
        use crate::ceg::ReadEngine;
        // v32.2.0 (CIRISPersist#605) — refuse a window bound that does not sort
        // the way it reads, BEFORE any backend pushes it down.
        //
        // Here rather than in each backend: the predicate is a lexicographic
        // comparison over RFC-3339 text in every one of them, so the invariant
        // belongs to the filter, and a per-backend check is three chances to
        // implement it differently — the parity gap this codebase keeps finding.
        filter.validate()?;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.list_attestations(filter, cursor, limit, scope).await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.list_attestations(filter, cursor, limit, scope).await,
        }
    }

    /// v31.0.0 (CIRISPersist#658) — the `subscribe_detection_events` polling
    /// cadence, hoisted out of that function's body.
    ///
    /// It is here because the witnesses in this file need it. Their delivery
    /// budgets are multiples of THIS constant, not re-spelled seconds, so
    /// changing the cadence moves the budgets with it instead of silently
    /// eating their headroom — which is how the 6-second budget below came to
    /// sit at three poll cycles and fail on a loaded box.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub(crate) const DETECTION_POLL_INTERVAL: std::time::Duration =
        std::time::Duration::from_secs(2);

    /// v2.13.0 (CIRISPersist#113) — push-based change feed scoped to
    /// `detection_events`. Backs CIRISLensCore#20's `lens.alerts.*`
    /// subscription delivery.
    ///
    /// # v0.1 simplifications
    ///
    /// The issue body's contract — in-process tokio task model +
    /// at-least-once delivery + per-tenant ordering — is preserved.
    /// The v0.1 implementation is a **polling** loop with the
    /// following characteristics:
    ///
    /// - **Cursor**: initialized to `Utc::now()` at subscribe time, so
    ///   the subscriber sees only NEW events; no historical replay.
    ///   On each poll, the cursor advances past the newest yielded
    ///   row's `ts` (by 1 microsecond) to avoid re-yielding the
    ///   boundary row.
    /// - **Cadence**: 2 seconds between polls (hardcoded; configurable
    ///   in a v0.2 cut via a `SubscriptionOptions` struct).
    /// - **Channel**: bounded `tokio::sync::mpsc::channel` of capacity
    ///   256. When full, the polling task awaits on `send` —
    ///   coarse-but-honest backpressure (the subscriber draining
    ///   throttles the poll loop). A v0.2 cut may add per-tenant
    ///   queues or lossy variants.
    /// - **Drop discipline**: dropping the returned `Stream` closes
    ///   the mpsc receiver; the polling task observes the closed
    ///   channel on its next `send` and exits. No leaked task.
    /// - **Error surfacing**: a DB error on a poll is forwarded as
    ///   `Err(DerivedError)` on the stream; the polling task does NOT
    ///   terminate (a transient outage shouldn't kill long-lived
    ///   subscribers). Repeated failures keep emitting errors at the
    ///   cadence interval.
    ///
    /// A WAL-hook / LISTEN-NOTIFY backed implementation lives in
    /// scope of persist#84 — that issue tracks the broader
    /// `engine.subscribe(substrate, callback)` substrate; this v0.1
    /// is the LensCore-scoped slice that satisfies #20 without
    /// blocking on the broader change-feed work.
    ///
    /// # Python consumers
    ///
    /// No PyO3 surface is exposed in v0.1 — a Python-callable polling
    /// subscription needs a queue across the FFI boundary. The Rust
    /// `Stream` path is for co-resident Rust consumers (CIRISLensCore
    /// client-mode) until a Python-side design lands.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub fn subscribe_detection_events(
        &self,
        filter: crate::derived::EventFilter,
    ) -> impl futures_core::Stream<
        Item = Result<crate::derived::DetectionEvent, crate::derived::Error>,
    > + Send {
        // v0.1 channel capacity. See doc-comment for the v0.2 ask
        // (configurable cadence + channel shape). The cadence itself is
        // [`Self::DETECTION_POLL_INTERVAL`] — hoisted out of this body in
        // v31.0.0 (#658) so the witnesses derive their budgets from it.
        const POLL_INTERVAL: std::time::Duration = Engine::DETECTION_POLL_INTERVAL;
        const CHANNEL_CAPACITY: usize = 256;

        let (tx, rx) = tokio::sync::mpsc::channel::<
            Result<crate::derived::DetectionEvent, crate::derived::Error>,
        >(CHANNEL_CAPACITY);
        let engine = self.clone();
        // Subscribe-time cursor: only NEW events are yielded. Polling
        // bumps `since` past the newest yielded row's `ts` by 1 µs
        // each iteration so the inclusive `>=` filter on the existing
        // `EventFilter.since` doesn't re-yield the boundary row.
        let mut since: chrono::DateTime<chrono::Utc> = crate::host::clock::now();
        // The poll task detaches; it ends when the subscriber drops `rx`.
        drop(crate::host::rt::spawn(async move {
            loop {
                crate::host::rt::sleep(POLL_INTERVAL).await;
                // Channel-closed detection: if the receiver is dropped,
                // `send` errors → exit. Pre-check via `is_closed` so we
                // skip the DB poll entirely once the subscriber is gone.
                if tx.is_closed() {
                    break;
                }

                let poll_filter = crate::derived::EventFilter {
                    trace_id: filter.trace_id.clone(),
                    detector: filter.detector.clone(),
                    since: Some(since),
                };
                let rows_res = engine.get_detection_events(poll_filter).await;
                match rows_res {
                    Ok(mut rows) => {
                        // Per-backend impls ORDER BY ts DESC; reverse so
                        // we yield oldest-first within the poll batch
                        // (subscribers expect monotone-ASC delivery).
                        rows.reverse();
                        for ev in rows {
                            // Advance cursor past this row's ts (existing
                            // EventFilter.since is inclusive `>=`, so we
                            // need a strict step to avoid re-yielding).
                            let next_since = ev.ts + chrono::Duration::microseconds(1);
                            if tx.send(Ok(ev)).await.is_err() {
                                // Subscriber dropped — terminate.
                                return;
                            }
                            if next_since > since {
                                since = next_since;
                            }
                        }
                    }
                    Err(e) => {
                        // Surface error on the stream; keep the poller
                        // alive. Transient DB outages must not kill a
                        // long-lived subscriber.
                        if tx.send(Err(e)).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }));

        tokio_stream::wrappers::ReceiverStream::new(rx)
    }
}

/// v2.0 (CIRISPersist#93) — per-backend
/// [`AuditService`](crate::audit::AuditService) handle returned by
/// [`Engine::audit_service`] /
/// [`PyEngine::audit_service`](crate::ffi::pyo3::PyEngine::audit_service).
///
/// `AuditService` uses RPITIT and is therefore NOT object-safe — you
/// cannot build `Arc<dyn AuditService>`. This enum is the object-safe
/// dispatch form: callers `match` on the variant and call the trait
/// methods on the concrete backend. Exact sibling of
/// [`NodeCoreDispatch`].
#[cfg(all(feature = "cirisaudit", any(feature = "postgres", feature = "sqlite")))]
pub enum AuditDispatch {
    /// Postgres-backed audit handle. `PostgresBackend` implements
    /// [`AuditService`](crate::audit::AuditService) directly.
    #[cfg(feature = "postgres")]
    Postgres(Arc<PostgresBackend>),
    /// SQLite-backed audit handle wrapping
    /// [`SqliteAuditBackend`](crate::audit::sqlite::SqliteAuditBackend).
    #[cfg(feature = "sqlite")]
    Sqlite(Arc<crate::audit::sqlite::SqliteAuditBackend>),
}

/// v1.11.0 (CIRISPersist#90) — per-backend
/// [`NodeCoreService`](crate::cirisnode::NodeCoreService) handle
/// returned by [`Engine::node_core_service`] /
/// [`PyEngine::node_core_service`](crate::ffi::pyo3::PyEngine::node_core_service).
///
/// `NodeCoreService` uses RPITIT (`fn put_contribution(...) -> impl
/// Future + Send`) and is therefore NOT object-safe — you cannot
/// build `Arc<dyn NodeCoreService>`. This enum is the object-safe
/// dispatch form: callers `match` on the variant and call the trait
/// methods on the concrete backend. Mirrors [`EngineMaintenance`].
#[cfg(all(feature = "cirisnode", any(feature = "postgres", feature = "sqlite")))]
pub enum NodeCoreDispatch {
    /// Postgres-backed NodeCore handle. `PostgresBackend` implements
    /// [`NodeCoreService`](crate::cirisnode::NodeCoreService)
    /// directly.
    #[cfg(feature = "postgres")]
    Postgres(Arc<PostgresBackend>),
    /// SQLite-backed NodeCore handle wrapping
    /// [`SqliteNodeCoreBackend`](crate::cirisnode::sqlite::SqliteNodeCoreBackend).
    #[cfg(feature = "sqlite")]
    Sqlite(Arc<crate::cirisnode::sqlite::SqliteNodeCoreBackend>),
}

/// v1.2.0 (CIRISPersist#48) — per-backend
/// [`MaintenanceService`](crate::maintenance::MaintenanceService)
/// handle returned by [`Engine::maintenance`].
///
/// The trait uses RPITIT and isn't object-safe; this enum lets
/// callers dispatch over the concrete backend without rebuilding
/// the [`BackendDispatch`] match each time.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub enum EngineMaintenance {
    /// Postgres-backed maintenance handle.
    #[cfg(feature = "postgres")]
    Postgres(crate::maintenance::postgres::PostgresMaintenanceBackend),
    /// SQLite-backed maintenance handle.
    #[cfg(feature = "sqlite")]
    Sqlite(crate::maintenance::sqlite::SqliteMaintenanceBackend),
}

/// Build the backend dispatch for an `Engine` from a DSN string: connect,
/// then run the migrations.
///
/// Factored out so `Engine::with_signer` and any future Engine
/// constructors share the same URL-sniff + migration shape.
///
/// v62.0.0 (JSON-cut slice C) — **no genesis is seeded here.** A node boots
/// pre-genesis and roots nothing until a `ceg-genesis-bundle/2` arrives at
/// the import door (CC 2.6.1.11, CC 5.3.4). The earlier boot seeded the
/// baked bundle/1 JSON (the accord holders, the family, the canonical
/// servers) and classified its faults; there is no baked bundle to seed any
/// more, so there is nothing to classify, and no genesis fault can refuse a
/// boot. Lib unit tests root `fixture_genesis::bundle_v2` after the
/// constructor returns (`Engine::install_test_genesis_at_boot`, `cfg(test)`).
async fn build_backend(
    dsn: &str,
    // Read only by the sqlite arm; postgres has no host profile.
    #[cfg_attr(not(feature = "sqlite"), allow(unused_variables))]
    host: crate::store::HostStoreProfile,
) -> Result<BackendDispatch, EngineError> {
    if dsn.starts_with("postgresql://") || dsn.starts_with("postgres://") {
        #[cfg(feature = "postgres")]
        {
            let pg = PostgresBackend::connect(dsn)
                .await
                .map_err(EngineError::Store)?;
            pg.run_migrations().await.map_err(EngineError::Store)?;
            Ok(BackendDispatch::Postgres(Arc::new(pg)))
        }
        #[cfg(not(feature = "postgres"))]
        {
            Err(EngineError::FeatureMissing {
                dsn: dsn.to_string(),
                feature: "postgres",
            })
        }
    } else if dsn.starts_with("sqlite://") || dsn == "sqlite::memory:" {
        #[cfg(feature = "sqlite")]
        {
            let in_memory = dsn == "sqlite::memory:"
                || dsn == "sqlite:///:memory:"
                || dsn == "sqlite://:memory:";
            let sq = if in_memory {
                SqliteBackend::open_in_memory()
                    .await
                    .map_err(EngineError::Store)?
            } else {
                let path = dsn
                    .strip_prefix("sqlite:///")
                    .or_else(|| dsn.strip_prefix("sqlite://"))
                    .unwrap_or(dsn);
                SqliteBackend::open_on_host(path, host)
                    .await
                    .map_err(EngineError::Store)?
            };
            sq.run_migrations().await.map_err(EngineError::Store)?;
            Ok(BackendDispatch::Sqlite(Arc::new(sq)))
        }
        #[cfg(not(feature = "sqlite"))]
        {
            Err(EngineError::FeatureMissing {
                dsn: dsn.to_string(),
                feature: "sqlite",
            })
        }
    } else {
        Err(EngineError::UnrecognizedDsn(dsn.to_string()))
    }
}

/// Errors from [`Engine`] construction.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// DSN didn't match any recognized scheme. Expected
    /// `postgresql://…`, `postgres://…`, `sqlite:///…`, or
    /// `sqlite::memory:`.
    #[error("unrecognized DSN scheme: {0} (expected postgresql:// or sqlite:///...)")]
    UnrecognizedDsn(String),

    /// DSN scheme is recognized but the corresponding cargo feature
    /// wasn't compiled into this build of ciris-persist. Rebuild
    /// with `--features "<feature>"`.
    #[error("DSN `{dsn}` requires the `{feature}` cargo feature, which is not compiled in")]
    FeatureMissing {
        /// The DSN string the caller passed.
        dsn: String,
        /// The cargo feature flag the build is missing
        /// (`"postgres"` or `"sqlite"`).
        feature: &'static str,
    },

    /// Wraps a [`store::Error`](crate::store::Error) from
    /// connect / open / migrate.
    #[error("store: {0}")]
    Store(#[from] StoreError),

    /// v7.1.0 (CIRISPersist#224) — composing the local signing identity
    /// failed during [`Engine::with_hardware_signer_hybrid`] (e.g. the
    /// hardware classical signer's public key could not be read, or it
    /// wasn't a 32-byte Ed25519 key).
    #[error("local signer: {0}")]
    LocalSigner(#[from] crate::signing::LocalSignerError),

    /// v62.0.0 (JSON-cut slice C) — a genesis install a constructor was
    /// asked to make failed. No production constructor installs a genesis
    /// (a node boots pre-genesis); only
    /// `Engine::with_signer_test_genesis` (`test-anchor`) raises this, with
    /// the import door's refusal. (Was the v12.0.2 baked accord-holder
    /// seed's failure, CIRISPersist#347; that seed is gone.)
    #[error("genesis install: {0}")]
    GenesisSeed(String),

    /// v62.0.0 (LF-fix2, P4) — `node_key_conflict`: a shared constructor
    /// (`Engine::try_from_shared_with_local`) met a backend that already
    /// knows an identity-ref as its node key, and this engine's composite
    /// signer names a different one. An identity-ref is never replaced
    /// silently; nothing was told.
    #[error(
        "node_key_conflict: the shared backend's node key is {held}; this engine's composite key is {local}"
    )]
    NodeKeyConflict {
        /// The identity-ref the backend already knows.
        held: String,
        /// This engine's composite signer's identity-ref.
        local: String,
    },
}

/// v62.0.0 (LF-fix2, P4) — the refusal token of [`EngineError::NodeKeyConflict`].
pub const NODE_KEY_CONFLICT: &str = "node_key_conflict";

/// v62.0.5 — the held reason `submit_owner_binding` names when the binding
/// was submitted through an Engine whose key is not the binding's `sub`: the
/// node's own voice is due from the Engine whose key is `sub`.
pub const WAITS_ON_NODE_VOICE: &str = "waits_on_node_voice";

/// v62.0.0 (TB2-prod5) — the refusal token of [`Engine::file_moderation`]
/// asked for a duty other than `moderate`: the argument is honoured for
/// `moderate` only in v62.0 (a `moderation:*` row states no duty; naming
/// another is a wire change). An `Error::InvalidArgument` whose message
/// starts with the token (Python `ValueError`).
pub const FILE_MODERATION_DUTY_UNSUPPORTED: &str = "file_moderation_duty_unsupported";

/// v62.0.0 (LF-fix2, P4) — **what a shared engine tells its backend** as the
/// node key, given the key the handle `held` and this engine's composite
/// `identity_ref`:
///
/// - nothing held → the identity-ref;
/// - the same identity-ref held → nothing (kept);
/// - a value that is not an identity-ref held (an earlier derived id names no
///   v62 row) → the identity-ref REPLACES it;
/// - a different identity-ref held → `Err((held, identity_ref))`, the
///   conflict. Never a silent keep, never a silent replace.
///
/// An engine with no composite signer has no identity-ref and never asks; a
/// composite signer whose identity-ref could not be read
/// ([`LocalSigner::federation_id`](crate::signing::LocalSigner::federation_id)
/// falls back to the earlier derived id) tells nothing either.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) fn node_key_to_tell(
    held: Option<&str>,
    identity_ref: &str,
) -> Result<Option<String>, (String, String)> {
    if !ciris_verify_core::edition2::is_identity_ref(identity_ref) {
        return Ok(None);
    }
    match held {
        None => Ok(Some(identity_ref.to_owned())),
        Some(h) if h == identity_ref => Ok(None),
        Some(h) if ciris_verify_core::edition2::is_identity_ref(h) => {
            Err((h.to_owned(), identity_ref.to_owned()))
        }
        Some(_) => Ok(Some(identity_ref.to_owned())),
    }
}

/// The body of [`Engine::evict_blob`], generic over the backend.
///
/// v53.1.0 (CIRISPersist#979, CIRISEdge#771) — evicting a WITHDRAWN sealed
/// manifest reaches its chunks: every chunk the V176 relation names whose
/// own fold is withdrawn (every manifest it belongs to is withdrawn) is
/// evicted the same way, retract-then-delete. A chunk another live (or
/// unbound) manifest still holds stays. Bytes only: the relation rows and the
/// at-rest grants stay, as for any eviction.
/// The provenance a plaintext chunk DAG's WILL decision is asked of: the
/// commons (`federation`, plaintext), authored by `author_key_id`. One
/// spelling for the one-shot door, the chunk door and the finalize.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
fn plaintext_dag_provenance(author_key_id: &str) -> crate::federation::BlobProvenance {
    crate::federation::BlobProvenance {
        author_key_id: author_key_id.to_owned(),
        cohort_scope: crate::federation::types::cohort_scope::FEDERATION.to_owned(),
        community_key_id: None,
        epoch: None,
        tier: crate::federation::types::cohort_scope::CryptoTier::Plaintext,
        minter_key_id: None,
    }
}

/// The Engine's bytes plane as the purge's evictor
/// ([`Engine::purge_evict_blob`]): the ONE evictor [`Engine::purge_finalize`]
/// and the withdrawn-content descent (v62.0.0 WD-fix1) both finalize with.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
struct EngineBytes<'a>(&'a Engine);

/// v62.0.0 (WD-fix3 rev 2) — [`EngineBytes`] owning its Engine (a cheap
/// clone), for the door-scoped bytes plane
/// ([`withdrawn_content::with_door_bytes`](crate::federation::withdrawn_content::with_door_bytes)).
#[cfg(any(feature = "postgres", feature = "sqlite"))]
struct EngineBytesOwned(Engine);

#[cfg(any(feature = "postgres", feature = "sqlite"))]
#[async_trait::async_trait]
impl crate::federation::steward_purge::BytesEvictor for EngineBytesOwned {}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
#[async_trait::async_trait]
impl crate::federation::steward_purge::BytesEvictor for EngineBytes<'_> {}

#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod shared_node_key_tests {
    //! v62.0.0 (LF-fix2, P4) — the node key a shared engine tells its
    //! backend ([`super::node_key_to_tell`]), over a real backend handle.
    use super::*;

    /// A fresh handle onto `dsn`: no Engine has told it a node key.
    async fn fresh(dsn: &str) -> BackendDispatch {
        build_backend(dsn, crate::store::HostStoreProfile::Native)
            .await
            .expect("a fresh backend handle")
    }

    fn adapter(local: &Arc<LocalSigner>) -> Arc<dyn HardwareSigner> {
        Arc::new(LocalSignerHardwareAdapter::new(local.clone()))
    }

    /// **I2114 (LF-fix2, P4)** — on v62 a node's key id IS its edition-2
    /// identity-ref:
    ///
    /// 1. `from_shared` (no composite signer) over a fresh handle tells it
    ///    NOTHING — the node key stays unset (was: the earlier derived id);
    /// 2. `from_shared_with_local(Some)` over that SAME handle tells it the
    ///    identity-ref, and the classical-only view sees it too;
    /// 3. a handle already holding the identity-ref keeps it (a second
    ///    constructor, and `from_shared` over it, change nothing);
    /// 4. a handle holding an earlier-form id has it REPLACED by the
    ///    identity-ref;
    /// 5. a handle holding a DIFFERENT identity-ref refuses the constructor
    ///    with `node_key_conflict` and is left unchanged, and the lazy path
    ///    (`ensure_backend_node_key`) does not overwrite it either;
    /// 6. the lazy path of an engine with no composite signer tells nothing.
    async fn i2114_body(dsn: &str) {
        let run = uuid::Uuid::new_v4().simple().to_string();
        let local = crate::federation::tier_ingest::test_support::local_signer(&format!(
            "i2114-node-{run}"
        ));
        let iref = local.federation_id().await;
        assert!(
            ciris_verify_core::edition2::is_identity_ref(&iref),
            "fixture: a PQC-configured local signer names an identity-ref, got {iref}"
        );
        let hw = adapter(&local);

        // (1) fresh handle + from_shared → unset.
        let plain = Engine::from_shared(fresh(dsn).await, hw.clone());
        assert_eq!(
            plain.backend_node_key_id(),
            None,
            "I2114(1) from_shared tells a fresh handle nothing"
        );

        // (2) then from_shared_with_local over the same handle → the identity-ref.
        let with_local = Engine::try_from_shared_with_local(
            plain.backend().clone(),
            hw.clone(),
            Some(local.clone()),
        )
        .expect("I2114(2) no conflict on an unset handle");
        assert_eq!(
            with_local.backend_node_key_id().as_deref(),
            Some(iref.as_str()),
            "I2114(2) from_shared_with_local tells the handle its identity-ref"
        );
        assert_eq!(
            plain.backend_node_key_id().as_deref(),
            Some(iref.as_str()),
            "I2114(2) the same handle: the classical-only view sees the identity-ref"
        );

        // (3) a handle already holding the identity-ref keeps it.
        let again = Engine::try_from_shared_with_local(
            plain.backend().clone(),
            hw.clone(),
            Some(local.clone()),
        )
        .expect("I2114(3) the same identity-ref is not a conflict");
        let plain_again = Engine::from_shared(again.backend().clone(), hw.clone());
        assert_eq!(
            plain_again.backend_node_key_id().as_deref(),
            Some(iref.as_str()),
            "I2114(3) a handle holding the identity-ref keeps it"
        );

        // (4) an earlier-form id is replaced.
        let earlier = local.derived_key_id();
        assert!(
            !ciris_verify_core::edition2::is_identity_ref(&earlier),
            "fixture: the derived id is the earlier form, got {earlier}"
        );
        assert_ne!(earlier, iref, "fixture: two different ids");
        let held_earlier = Engine::from_shared(fresh(dsn).await, hw.clone());
        held_earlier.set_backend_node_key_id(&earlier);
        assert_eq!(
            held_earlier.backend_node_key_id().as_deref(),
            Some(earlier.as_str()),
            "fixture: the handle holds the earlier id"
        );
        let replaced = Engine::try_from_shared_with_local(
            held_earlier.backend().clone(),
            hw.clone(),
            Some(local.clone()),
        )
        .expect("I2114(4) an earlier-form id is not a conflict");
        assert_eq!(
            replaced.backend_node_key_id().as_deref(),
            Some(iref.as_str()),
            "I2114(4) the identity-ref replaces the earlier-form id"
        );

        // (5) a different identity-ref is a conflict, never a keep or a replace.
        let other = crate::federation::tier_ingest::test_support::local_signer(&format!(
            "i2114-other-{run}"
        ));
        let other_iref = other.federation_id().await;
        assert!(ciris_verify_core::edition2::is_identity_ref(&other_iref));
        assert_ne!(other_iref, iref, "fixture: two different composite keys");
        let held_other = Engine::from_shared(fresh(dsn).await, hw.clone());
        held_other.set_backend_node_key_id(&other_iref);
        let err = Engine::try_from_shared_with_local(
            held_other.backend().clone(),
            hw.clone(),
            Some(local.clone()),
        )
        .err()
        .expect("I2114(5) a different identity-ref on the handle is a conflict");
        match &err {
            EngineError::NodeKeyConflict { held, local: mine } => {
                assert_eq!(
                    held, &other_iref,
                    "I2114(5) the conflict names the held key"
                );
                assert_eq!(mine, &iref, "I2114(5) the conflict names this engine's key");
            }
            e => panic!("I2114(5) expected node_key_conflict, got {e:?}"),
        }
        assert!(
            err.to_string().starts_with(NODE_KEY_CONFLICT),
            "I2114(5) the refusal is named: {err}"
        );
        assert_eq!(
            held_other.backend_node_key_id().as_deref(),
            Some(other_iref.as_str()),
            "I2114(5) the refused constructor told the handle nothing"
        );
        // The lazy path over the same handle, from an engine that names the
        // other identity-ref, does not overwrite it either.
        let lazy = Engine {
            backend: held_other.backend().clone(),
            signer: hw.clone(),
            local_signer: Some(local.clone()),
            replication_config: None,
            disk_pressure_config: None,
            disk_pressure_state: None,
            trace_signers: Arc::from(Vec::new()),
            withdrawn_sweep: Arc::default(),
            file_park: Arc::default(),
            awaiting_proof: Arc::default(),
            withdrawn_keep: crate::federation::withdrawn_content::KeepPolicy::default(),
        };
        lazy.ensure_backend_node_key().await;
        assert_eq!(
            held_other.backend_node_key_id().as_deref(),
            Some(other_iref.as_str()),
            "I2114(5) the lazy path never replaces an identity-ref with a different one"
        );

        // (6) the lazy path of an engine with no composite signer tells nothing.
        let lazy_plain = Engine::from_shared(fresh(dsn).await, hw.clone());
        lazy_plain.ensure_backend_node_key().await;
        assert_eq!(
            lazy_plain.backend_node_key_id(),
            None,
            "I2114(6) no composite signer, no node key — even lazily"
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn i2114_shared_node_key_rule_sqlite() {
        i2114_body("sqlite::memory:").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn i2114_shared_node_key_rule_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        i2114_body(&dsn).await;
    }
}
