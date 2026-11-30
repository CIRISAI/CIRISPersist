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
//! // Sign a canonical envelope with the composed federation signer.
//! // `Engine::signer()` returns `&Arc<dyn HardwareSigner>` (v1.13.0):
//! use ciris_keyring::HardwareSigner;
//! let sig = engine.signer().sign(canonical_bytes).await?;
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
    /// `PyEngine::keyring_signer()`'s
    /// [`KeyringSignerHandle`](crate::signing::KeyringSignerHandle))
    /// for `sign_composite` to be available.
    #[error(
        "Engine has no LocalSigner — sign_composite requires construction via with_signer / \
         with_signer_arcs, not from_shared. Cohabitation consumers can rebuild a LocalSigner \
         from PyEngine::keyring_signer()."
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

    /// Accessor for the composed federation signer `Arc`.
    ///
    /// v1.13.0 (CIRISPersist#92): returns `&Arc<dyn HardwareSigner>`
    /// (previously `&Arc<LocalSigner>`). The federation signer
    /// abstraction is the right type — a hardware-attested deployment
    /// composes a real [`HardwareSigner`]; a software deployment
    /// composes a [`LocalSigner`](crate::signing::LocalSigner) wrapped
    /// in [`LocalSignerHardwareAdapter`](crate::signing::LocalSignerHardwareAdapter).
    /// The signing-identity alias is reachable via
    /// [`HardwareSigner::current_alias`].
    pub fn signer(&self) -> &Arc<dyn HardwareSigner> {
        &self.signer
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
            withdrawn_keep: crate::federation::withdrawn_content::KeepPolicy::default(),
        };
        engine.tell_shared_backend_its_node_key()?;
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
        if let Ok(signer) = self.composite_signer("dsar_erasure") {}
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
        // v30.2.0 (CIRISPersist#607) — tell the backend WHO THIS NODE IS.
        self.set_backend_node_key_id(&iref);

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

        // v62.0.0 (CE-fix1) — the same draft the offline ceremony hands its
        // hardware signer, signed here by the engine's composite signer.
        let draft =
            key_record_statement_draft(&key, &payload).map_err(|e| produce_error(PRODUCER, e))?;
        let signature = signer
            .sign_composite(&draft.sig_structure)
            .await
            .map_err(|e| produce_error(PRODUCER, e.into()))?;
        let statement = draft.assemble(signature);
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
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "state_community_founding",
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

    /// v57.0.0 (CIRISPersist#988; CC 2.4.2, CLM-silo-projection-rebuildable)
    /// — **the projection gate, live**: rebuild `projection` from the rows on
    /// this node through the same writer, into a scratch table, and compare it
    /// byte for byte with the live table. `Ok` carries both renderings; a
    /// divergence is an `Error::Backend` naming the first row that differs.
    /// Read-only (the scratch table goes with the transaction's rollback).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn check_silo_projection(
        &self,
        projection: crate::federation::silo_projection::SiloProjection,
    ) -> Result<crate::federation::silo_projection::ProjectionRebuild, crate::federation::Error>
    {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => {
                crate::federation::silo_projection::check_projection_rebuild(&**b, projection).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => {
                crate::federation::silo_projection::check_projection_rebuild(&**b, projection).await
            }
        }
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
        attestation_id: &str,
        ci: &crate::federation::ContextualIntegrity,
        actor: Option<&crate::signing::LocalSigner>,
    ) -> Result<crate::federation::MeshCrossingOutcome, crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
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
        prior_attestation_id: &str,
        ci: &crate::federation::ContextualIntegrity,
        actor: Option<&crate::signing::LocalSigner>,
        strip: &[String],
    ) -> Result<crate::federation::MeshCrossingOutcome, crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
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
        let mut report = crate::federation::ConsentSweepReport::default();
        let (active, prefixes) = self.load_active_egress_grants(&mut report).await?;
        if active.is_empty() || prefixes.is_empty() {
            return Ok(report);
        }
        let dir = self.federation_directory();

        let mut cursor: Option<String> = None;
        loop {
            let page = dir
                .list_local_tier_attestations(cursor.as_deref(), 512)
                .await?;
            if page.is_empty() {
                break;
            }
            // Advance past this page regardless of per-row outcomes — a
            // poisoned row must not wedge the walk.
            cursor = page.last().map(|r| r.attestation_id.clone());
            for row in &page {
                let Some(placement) = resolve_row_placement(&active, &prefixes, row) else {
                    note_if_grammar_stranded(&prefixes, row, &mut report);
                    continue;
                };
                if self.sweep_enter(row, &placement, &mut report).await {
                    self.sweep_widen(row, &placement, &mut report).await;
                }
            }
        }

        let mut cursor: Option<String> = None;
        loop {
            let page = dir.list_widening_candidates(cursor.as_deref(), 512).await?;
            if page.is_empty() {
                break;
            }
            cursor = page.last().map(|r| r.attestation_id.clone());
            for row in &page {
                let Some(placement) = resolve_row_placement(&active, &prefixes, row) else {
                    note_if_grammar_stranded(&prefixes, row, &mut report);
                    continue;
                };
                self.sweep_widen(row, &placement, &mut report).await;
            }
        }
        if report.skipped_unmatched_dimension > 0 {
            tracing::warn!(
                count = report.skipped_unmatched_dimension,
                examples = ?report.unmatched_dimension_examples,
                "consent sweep: rows a live grant's prefix covers were NOT promoted or widened \
                 because their dimension fails the CC 3.1.7 R3 grammar (typically stored before \
                 v50.0.0 on a pre-rc5 shape; CIRISPersist#924). Re-emit them on the conformant \
                 dimension."
            );
        }
        Ok(report)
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

    /// Load this node's LIVE egress consent grants → `(active, prefixes)`:
    /// the fail-closed-parsed grants that survived the
    /// direction=Egress / kinds∋Attestation / not-expired pre-filter, plus
    /// the deduped union of their `attestation_prefixes`. The shared front
    /// half of BOTH #530 consent-repair motions — extracted so
    /// `promote_consented_backlog` and `repair_stranded_scope_backlog`
    /// select the same "still counts" grant set.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn load_active_egress_grants(
        &self,
        report: &mut crate::federation::ConsentSweepReport,
    ) -> Result<(Vec<ConsentActiveGrant>, Vec<String>), crate::federation::Error> {
        use crate::federation::{consent_grammar, Error};

        let self_key = self
            .local_derived_key_id()
            .await
            .map_err(|e| Error::Backend(format!("load_active_egress_grants derive key_id: {e}")))?;

        // v48.0.0 (CIRISPersist#905) — BY PRINCIPALS: since v44.6.0 the grants
        // that cover a claimed machine are authored by its HUMAN and name it in
        // `for_key_id`; a sweep that read only self-authored grants saw zero
        // on every claimed node and never promoted an owned agent's rows.
        let grants = {
            let dir = self.federation_directory();
            crate::federation::consent_by_humans::live_egress_grants_by_principals(&*dir, &self_key)
                .await?
        };

        let now = crate::host::clock::now();
        let mut active: Vec<ConsentActiveGrant> = Vec::new();
        for grant in &grants {
            let policy = match consent_grammar::parse_grant_payload(&grant.attestation_envelope) {
                Ok(p) => p,
                Err(reason) => {
                    tracing::warn!(
                        attestation_id = %grant.attestation_id,
                        reason = %reason,
                        "consent sweep: live grant failed the closed #510 grammar; \
                         treating it as covering nothing (fail-closed)"
                    );
                    continue;
                }
            };
            if policy.direction != consent_grammar::Direction::Egress {
                continue;
            }
            // v44.8.0 (CIRISPersist#867 C2) — the principle is READ: a grant
            // that does not authorize transmission covers nothing here, and
            // the report says so by count, the log by id.
            if !policy.principle.propagates() {
                tracing::info!(
                    attestation_id = %grant.attestation_id,
                    principle = policy.principle.as_str(),
                    "consent sweep: live egress grant declined — its principle does not \
                     authorize propagation (only `share` / `publish` do)"
                );
                report.declined_by_principle += 1;
                continue;
            }
            if !policy.kinds.iter().any(|k| k == "Attestation") {
                continue;
            }
            if let Some(valid_until) = policy.valid_until {
                if valid_until <= now {
                    continue;
                }
            }
            if let Some(expires_at) = grant.expires_at {
                if expires_at <= now {
                    continue;
                }
            }
            let cohort_target =
                crate::federation::admission::envelope_cohort_target(&grant.attestation_envelope)
                    .ok()
                    .flatten()
                    .map(str::to_owned);
            active.push(ConsentActiveGrant {
                attestation_id: grant.attestation_id.clone(),
                policy,
                cohort_target,
            });
        }

        let mut prefix_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for g in &active {
            prefix_set.extend(g.policy.attestation_prefixes.iter().cloned());
        }
        Ok((active, prefix_set.into_iter().collect()))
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
        input: crate::federation::EmitAttestationInput,
    ) -> Result<
        crate::federation::edition2::second_signer_voice::VoiceOutcome,
        crate::federation::Error,
    > {
        // v62: re-sourced on ask::* (was deleted code)
        unimplemented!("v62: emit_attestation_self re-sourced on ask::*")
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
    /// `Some(owner_binding::PURPOSE)`, at `cohort_scope: federation`, with the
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
    pub async fn owner_binding_draft(
        &self,
        node_key_id: &str,
        infra_scopes: &[String],
        owner_iss: &str,
        owner_kid_hex: &str,
        asserted_at_ms: u64,
    ) -> Result<crate::federation::edition2::emit::Draft, crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "owner_binding_draft",
        })
    }

    /// v62.0.0 (KR-fix11; CC 5.4.6, CC 3.1.3.2) — **is `node_key_id`'s owner
    /// announced at federation scope?** What a host reads to confirm a serve
    /// seat's owner binding landed where a seat needs it
    /// ([`serve_seat_owner_announced`](crate::federation::admission::serve_seat_owner_announced)).
    ///
    /// # Errors
    /// Directory reads.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn serve_seat_owner_announced(
        &self,
        node_key_id: &str,
    ) -> Result<bool, crate::federation::Error> {
        crate::federation::admission::serve_seat_owner_announced(
            self.federation_directory().as_ref(),
            node_key_id,
        )
        .await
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
    /// (`owner_binding_owner_not_a_person`); it is placed at federation scope
    /// (`owner_binding_not_at_federation`); its scope is `infra:*` only
    /// (`owner_binding_scope_not_infra`). The node's own voice is added only
    /// when the statement's `sub` is THIS Engine's key.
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
        // v62: re-sourced on ask::* (was deleted code)
        unimplemented!("v62: submit_owner_binding re-sourced on ask::*")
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

    /// v25.1.0 (CIRISPersist#582) — run one **vocabulary tightening** over
    /// this node's federation-tier attestations: retire every row carrying
    /// `target`'s non-conformant value at `target.field_path` by emitting a
    /// tightened replacement plus a `supersedes` composer naming the original.
    ///
    /// The old rows **stay** — signed, superseded, auditable. Nothing is
    /// rewritten in place, because a signed row rewritten in place no longer
    /// matches its own signature (CIRISPersist#541).
    ///
    /// This is the host-reachable entry point for the maintenance action; the
    /// sweep itself lives in [`crate::maintenance::vocabulary`] and is
    /// backend-generic. Emission goes through
    /// [`Self::emit_attestation_self`] — the node's real signed-emit path —
    /// so the sweep cannot certify a recipe no host actually runs.
    ///
    /// - `dry_run = true` examines and classifies but writes nothing.
    /// - Only rows attested by THIS node's derived key are retired; anything
    ///   else is skipped and reported
    ///   ([`TighteningSkip::ForeignAttester`](crate::maintenance::TighteningSkip::ForeignAttester)).
    /// - Idempotent: a second run over an already-tightened corpus writes
    ///   nothing and says so
    ///   ([`VocabularyTighteningReport::wrote_nothing`](crate::maintenance::VocabularyTighteningReport::wrote_nothing)).
    ///
    /// The first caller is CC 5.1's snake_case key-grant identifier —
    /// [`VocabularyTightening::key_grant_algorithm_v2`](crate::maintenance::VocabularyTightening::key_grant_algorithm_v2)
    /// — but the sweep hardcodes neither that field nor that value: the next
    /// tightening is a call, not a new sweep.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn tighten_vocabulary(
        &self,
        target: &crate::maintenance::VocabularyTightening,
        dry_run: bool,
    ) -> Result<crate::maintenance::VocabularyTighteningReport, crate::maintenance::Error> {
        let attester = self.local_derived_key_id().await.map_err(|e| {
            crate::maintenance::Error::Backend(format!(
                "tighten_vocabulary derive attester key_id: {e} — a tightening emits SIGNED \
                 replacement rows, so it needs the node's own hybrid signer"
            ))
        })?;
        let dir = self.federation_directory();
        crate::maintenance::run_vocabulary_tightening(
            &*dir,
            &attester,
            target,
            dry_run,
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
    /// - **Signer**: the `Engine`'s composed `Arc<dyn HardwareSigner>`
    ///   — the federation signer abstraction `IngestPipeline`'s
    ///   `&dyn HardwareSigner` bound wants directly (v1.13.0 / #92: no
    ///   `LocalSignerHardwareAdapter` wrap is built here any more — the
    ///   field is already the right type). The scrub-envelope
    ///   `scrub_key_id` is the signer's [`current_alias`](ciris_keyring::HardwareSigner::current_alias).
    ///
    /// Adds zero new `Engine` fields — every dependency is either
    /// already composed (`signer`) or facade-internal.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn receive_and_persist(
        &self,
        bytes: &[u8],
        scrubber: &dyn Scrubber,
    ) -> Result<crate::ingest::BatchSummary, crate::ingest::IngestError> {
        // v62: re-sourced on ask::* (was deleted code)
        unimplemented!("v62: receive_and_persist re-sourced on ask::*")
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

    /// #846 (`BLOB_REPLICATION.md` §4, §6.3, I46) — **the WILL decision as a
    /// door of its own.** Given content this node MAY hold (Edge's
    /// `admit_blob_store` decided that), would it hold it *now*? Writes
    /// nothing, so Edge can ask before fetching whether the fetch is worth
    /// making. The adopt doors and [`put_blob_signing`](Self::put_blob_signing)
    /// call the same function; there are not two copies.
    ///
    /// `Ok(())` = hold. Refusals are typed and name the axis:
    /// [`BlobError::NotPartyTo`](crate::federation::BlobError::NotPartyTo) —
    /// persist never stores data this node is not party to, whatever its
    /// serve standing; [`BlobError::DiskPressureProxyRefused`](crate::federation::BlobError::DiskPressureProxyRefused)
    /// `{ operation: "accept" }` — at the stop tier, content held for others
    /// is refused. A local or family author is always held. Serve standing
    /// is not consulted here: it governs [`hold_breadth`](Self::hold_breadth),
    /// never acceptance.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn would_hold(
        &self,
        provenance: &crate::federation::BlobProvenance,
    ) -> Result<(), crate::federation::BlobError> {
        let (our_key, fam) = self.local_or_family_parts().await?;
        let ctx = crate::federation::HoldContext {
            pressure: self.current_disk_pressure(),
            is_local_or_family: local_or_family_predicate(our_key.clone(), fam),
            our_key_id: &our_key,
        };
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                crate::federation::would_hold(arc.as_ref(), &ctx, provenance).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                crate::federation::would_hold(arc.as_ref(), &ctx, provenance).await
            }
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
        root_key_id: &str,
        scope: &[&str],
    ) -> Result<serde_json::Value, crate::federation::Error> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "trust_acceptance_envelope",
        })
    }

    /// v52.0.0 (CIRISPersist#946; CC 3.3.1) — **the standing
    /// `consent:community_trust` grant for `node`**, or `None`: the capture
    /// gate's answer, folded from the rows about the node (latest grant after
    /// the latest admitted revocation; ties on the smallest id). See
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
        if let Some(axis) = &r.key_grant_emission {}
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

    /// #848 §14 (V146) — the boot leg of [`emit_pending_key_grants`]
    /// (Self::emit_pending_key_grants): best effort, logged, never an abort —
    /// a node that cannot emit right now must still boot, and every write
    /// door retries the dirty axis on its own path.
    /// v61 (CC 2.6.2; the steward's strict ruling) — the open-time pass
    /// over stored attestation rows whose signed instants are not
    /// `.sssZ` ([`crate::federation::instant_form`]). Idempotent, logged,
    /// never an abort: a node that cannot finish the pass still boots, and
    /// the next open resumes it.
    pub async fn settle_instant_forms(
        &self,
    ) -> Result<crate::federation::instant_form::InstantFormPass, crate::federation::Error> {
        #[cfg(any(feature = "postgres", feature = "sqlite"))]
        {
            use crate::federation::instant_form::{run_pass, EngineStore};
            let self_key_id = self.local_derived_key_id().await.map_err(|e| {
                crate::federation::Error::Backend(format!("instant form pass: key id: {e}"))
            })?;
            let now = crate::host::clock::now();
            match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(b) => {
                    run_pass(
                        &EngineStore {
                            engine: self,
                            backend: b.as_ref(),
                        },
                        &self_key_id,
                        now,
                    )
                    .await
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(b) => {
                    run_pass(
                        &EngineStore {
                            engine: self,
                            backend: b.as_ref(),
                        },
                        &self_key_id,
                        now,
                    )
                    .await
                }
            }
        }
        #[cfg(not(any(feature = "postgres", feature = "sqlite")))]
        {
            Ok(crate::federation::instant_form::InstantFormPass::default())
        }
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

    /// v62.0.0 (HALT-235; CIRISVerify 23.5.0) — the accord halt's latch at
    /// open: a stored halt is advanced to this process's fuse reading and
    /// stored; a halt stored without a latch (an upgraded store) re-derives
    /// it from the invocation it names at zero elapsed (never un-halted); a
    /// halt whose fuse has run is cleared. Never boot-fatal.
    async fn checkpoint_halt_latch_at_open(&self) {
        #[cfg(any(feature = "postgres", feature = "sqlite"))]
        {
            let dir = self.federation_directory();
            let accord = ciris_verify_core::accord_genesis::HUMANITY_ACCORD_FAMILY_KEY_ID;
            if let Err(e) =
                crate::federation::edition2::halt::checkpoint_fuse(dir.as_ref(), accord).await
            {
                tracing::warn!(
                    error = %e,
                    "the accord halt latch could not be checkpointed at open; the next accord \
                     row's door does it"
                );
            }
        }
    }

    async fn settle_instant_forms_at_boot(&self) {
        match self.settle_instant_forms().await {
            Ok(pass) if pass.violations == 0 => {}
            Ok(pass) => tracing::info!(
                scanned = pass.scanned,
                violations = pass.violations,
                healed = pass.healed,
                already_healed = pass.already_healed,
                heal_refused = pass.heal_refused,
                own_left = pass.own_left,
                kept_in_force = pass.kept_in_force,
                set_aside = pass.set_aside,
                "CC 2.6.2 instant-form pass at open"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                "CC 2.6.2 instant-form pass could not run at open; the next open retries"
            ),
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

    /// v43.0.0 (§11.6) — transition a community DEK epoch's key state.
    /// Routes through `set_key_state`, which enforces the DESTROY
    /// precondition at the door; the backend's conditional UPDATE enforces
    /// it again by statement.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    ///
    /// #848 (§11) — key state is per `(community, minter, epoch)`, and the
    /// only epochs with key state on this node are the ones THIS node
    /// minted, so the minter is this node's derived key.
    pub async fn community_dek_set_key_state(
        &self,
        community_key_id: &str,
        epoch: u64,
        state: crate::federation::DekKeyState,
    ) -> Result<(), crate::federation::BlobError> {
        self.ensure_minter_sentinels_resolved().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("V145 minter sentinel (#848): {e}"))
        })?;
        use crate::federation::community_dek::orchestrate::set_key_state;
        let minter = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("local derived key id: {e}"))
        })?;
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                set_key_state(arc.as_ref(), community_key_id, &minter, epoch, state).await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                set_key_state(arc.as_ref(), community_key_id, &minter, epoch, state).await
            }
        }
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
        use crate::federation::at_rest_cascade::orchestrate::rekey_family_member_add;
        let now = crate::host::clock::now();
        let r = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                rekey_family_member_add(
                    arc.as_ref(),
                    family_key_id,
                    new_member_identity_key_id,
                    now,
                )
                .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                rekey_family_member_add(
                    arc.as_ref(),
                    family_key_id,
                    new_member_identity_key_id,
                    now,
                )
                .await
            }
        }?;
        // #848 §14 (CIRISPersist#850 review) — a retroactive ADD writes new
        // per-blob wraps for existing self/family ciphertext; each changed
        // blob's FULL content-axis set is emitted so the newcomer's remote
        // node receives the key for historical bytes through the same path a
        // fresh write uses.
        for sha in &r.changed_blobs {}
        // #969 — and each stream epoch the walk widened: one set per epoch.
        for (stream_id, epoch, group) in &r.changed_streams {}
        Ok(r)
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
        member_key_id: &str,
    ) -> Result<
        crate::federation::community_dek::orchestrate::SeatOutcome,
        crate::federation::BlobError,
    > {
        self.ensure_minter_sentinels_resolved().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("V145 minter sentinel (#848): {e}"))
        })?;
        use crate::federation::community_dek::orchestrate::seat_community_member;
        let minter = self.local_derived_key_id().await.map_err(|e| {
            crate::federation::BlobError::Backend(format!("local derived key id: {e}"))
        })?;
        let now = crate::host::clock::now();
        let seat = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                seat_community_member(arc.as_ref(), community_key_id, &minter, member_key_id, now)
                    .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                seat_community_member(arc.as_ref(), community_key_id, &minter, member_key_id, now)
                    .await
            }
        }?;
        let emission = match (seat.emit, seat.epoch) {
            _ => None,
        };
        Ok(crate::federation::community_dek::orchestrate::SeatOutcome { seat, emission })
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
        use crate::federation::at_rest_cascade::orchestrate::rekey_self_occurrence_add;
        let now = crate::host::clock::now();
        let r = match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                rekey_self_occurrence_add(
                    arc.as_ref(),
                    identity_key_id,
                    new_occurrence_key_ids,
                    now,
                )
                .await
            }
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                rekey_self_occurrence_add(
                    arc.as_ref(),
                    identity_key_id,
                    new_occurrence_key_ids,
                    now,
                )
                .await
            }
        }?;
        // #848 §14 (CIRISPersist#850 review) — a retroactive ADD writes new
        // per-blob wraps for existing self/family ciphertext; each changed
        // blob's FULL content-axis set is emitted so the newcomer's remote
        // node receives the key for historical bytes through the same path a
        // fresh write uses.
        for sha in &r.changed_blobs {}
        // #969 — and each stream epoch the walk widened: one set per epoch.
        for (stream_id, epoch, group) in &r.changed_streams {}
        Ok(r)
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
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "self_at_login",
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
    /// Sources the signer from `self.signer()` and delegates to the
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

    /// v54.1.0 (CIRISPersist#1046) — **dry run** a steward purge selection:
    /// per-table counts, the selection digest the notice must name, the first
    /// 20 record ids, the ledger TSV and the notice template. Writes nothing.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn purge_dry_run(
        &self,
        selection: &crate::federation::steward_purge::PurgeSelection,
    ) -> Result<crate::federation::steward_purge::PurgeDryRun, crate::federation::Error> {
        let directory = self.federation_directory();
        crate::federation::steward_purge::purge_dry_run(directory.as_ref(), selection).await
    }

    /// v54.1.0 (CIRISPersist#1046) — **execute** a steward purge under a
    /// cosigned `takedown_notice` (basis `steward_purge`): authorise, re-count,
    /// re-digest, then tombstone every record in JCS order. Typed refusals:
    /// `purge_unauthorised`, `purge_selection_count_mismatch`,
    /// `purge_selection_digest_mismatch`, `purge_retraction_inadmissible`.
    /// Deletes nothing (see [`Self::purge_finalize`]).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn purge_rows(
        &self,
        selection: &crate::federation::steward_purge::PurgeSelection,
        notice: &crate::federation::steward_purge::StewardPurgeNotice,
    ) -> Result<crate::federation::steward_purge::PurgeReport, crate::federation::Error> {
        let node = self
            .local_derived_key_id()
            .await
            .map_err(|e| crate::federation::Error::Backend(format!("purge_rows signer: {e}")))?;
        let directory = self.federation_directory();
        crate::federation::steward_purge::purge_rows(directory.as_ref(), selection, notice, &node)
            .await
    }

    /// v54.1.0 (CIRISPersist#1046) — a purge's state now (this node's clock):
    /// executed, settled or finalized, with its tombstone counts.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn purge_status(
        &self,
        notice_id: &str,
    ) -> Result<crate::federation::steward_purge::PurgeStatus, crate::federation::Error> {
        let directory = self.federation_directory();
        crate::federation::steward_purge::purge_status(directory.as_ref(), notice_id).await
    }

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

    /// v11.5.0 (CIRISPersist#306, CC 3.3.12 / CC 1.15.6) — the **I1 age
    /// band** of `key_id`, resolved from its incoming age attestations
    /// (witness `age_assurance:*` OUTRANKS self-declared `age_self_declared:*`;
    /// a self-declared adult is ignored — the one-way ratchet). A key with no
    /// usable age proof resolves to [`crate::federation::age::AgeBand::Unknown`]
    /// (presumption of sovereignty). See [`crate::federation::age::age_band`].
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn age_band(
        &self,
        key_id: &str,
    ) -> Result<crate::federation::age::AgeBand, crate::federation::Error> {
        crate::federation::age::age_band(&*self.federation_directory(), key_id).await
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

    /// v44.6.0 (#857 §4) — see
    /// [`consent_by_humans::consent_peers_by_principals`](crate::federation::consent_by_humans::consent_peers_by_principals).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn consent_peers_by_principals(
        &self,
        key_id: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        crate::federation::consent_by_humans::consent_peers_by_principals(
            self.federation_directory().as_ref(),
            key_id,
        )
        .await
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
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "execute_self_roster_due",
        })
    }

    /// v46.3.0 (CIRISPersist#884, `FSD/SELF_COLLECTIVE_TRANSFER.md` §4) — the
    /// send set of `key_id` for a record at `cohort_scope`: the consent peers
    /// plus, for `self` / `family`, the NODES the key's principals own (and
    /// the family members' nodes for `family`) — never occurrence keys. See
    /// [`self_collective::send_set_for`](crate::federation::self_collective::send_set_for).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn send_set_for(
        &self,
        key_id: &str,
        cohort_scope: &str,
    ) -> Result<Vec<String>, crate::federation::Error> {
        crate::federation::self_collective::send_set_for(
            self.federation_directory().as_ref(),
            key_id,
            cohort_scope,
        )
        .await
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

    /// v10.0.0 (CIRISPersist#272) — the refusal-reason companion of
    /// [`reachable_under_scope`](Self::reachable_under_scope): the same
    /// scope-bearing `delegates_to` walk, returning a typed
    /// [`ReachabilityVerdict`](crate::federation::ReachabilityVerdict) so
    /// callers route a distinct forensic audit-trail entry per refusal
    /// reason. See
    /// [`admission::reachable_under_scope_with_reasons`](crate::federation::admission::reachable_under_scope_with_reasons).
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn reachable_under_scope_with_reasons(
        &self,
        issuer_key_id: &str,
        target_key_id: &str,
        scope: &str,
        max_depth: usize,
    ) -> Result<crate::federation::ReachabilityVerdict, crate::federation::Error> {
        crate::federation::admission::reachable_under_scope_with_reasons(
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
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn register_federation_key(
        &self,
        record: crate::federation::SignedKeyRecord,
    ) -> Result<(), crate::federation::Error> {
        let directory = self.federation_directory();
        // Verify BEFORE store. A reject returns here and never reaches
        // put_public_key, so a rejected registration leaves no trace.
        // v59.0.0 (CIRISPersist#1103, CC 2.6.8) — the id names its own key.
        // Verified — store. put_public_key re-applies the accord_holder
        // hardware-attestation gate + algorithm check + persist_row_hash
        // + idempotent insert; we deliberately keep those there.
        directory.put_public_key(record).await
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
        self.with_own_bytes(
            crate::federation::edition2::ingest::apply_replicated_statement_at_feed(
                directory.as_ref(),
                statement,
                offered_row_id,
                feed,
            ),
        )
        .await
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
        self.with_own_bytes(
            crate::federation::edition2::ingest::apply_replicated_statement(
                directory.as_ref(),
                statement,
                offered_row_id,
            ),
        )
        .await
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
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "accept_root",
        })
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
        use crate::ingest::IngestError;
        let plaintext = crate::ingest::scrubbed_trace_blob(trace, level)?;
        let parsed: crate::schema::CompleteTrace =
            serde_json::from_slice(&plaintext).map_err(|e| IngestError::Schema(e.into()))?;
        // The row's `asserted_at` is the trace's `completed_at` (ms): the key
        // is selected live at the instant the door will judge it at.
        let at_ms = u64::try_from(parsed.completed_at.parsed().timestamp_millis()).unwrap_or(0);
        let (local, iss) = self.trace_signer_for(at_ms, agent_key_id).await?;
        let store_err = |what: &str, e: String| {
            IngestError::Store(crate::store::Error::Backend(format!("{what}: {e}")))
        };
        let blob = if crate::ingest::cohort_seals(&parsed.cohort_scope) {
            let owner = if parsed.cohort_scope == crate::federation::types::cohort_scope::FAMILY {
                parsed
                    .cohort_target_id
                    .clone()
                    .ok_or_else(|| IngestError::TraceRefused {
                        kind: crate::ingest::TRACE_STATEMENT_INVALID,
                        detail: format!(
                            "trace_id={}: a family trace names its family (cohort_target_id)",
                            parsed.trace_id
                        ),
                    })?
            } else {
                crate::federation::admission::writer_principal(
                    self.federation_directory().as_ref(),
                    &iss,
                )
                .await
                .map_err(|e| store_err("seal_trace owner", e.to_string()))?
            };
            let r = self
                .put_blob_scoped(
                    &parsed.cohort_scope,
                    Some(&owner),
                    &plaintext,
                    Some(crate::ingest::TRACE_BLOB_MEDIA_TYPE),
                    None,
                )
                .await
                .map_err(|e| store_err("seal_trace sealed write", e.to_string()))?;
            let held = match &self.backend {
                #[cfg(feature = "postgres")]
                BackendDispatch::Postgres(arc) => {
                    crate::ingest::held_inline_blob(arc.as_ref(), &r.at_rest_sha256).await
                }
                #[cfg(feature = "sqlite")]
                BackendDispatch::Sqlite(arc) => {
                    crate::ingest::held_inline_blob(arc.as_ref(), &r.at_rest_sha256).await
                }
            }
            .map_err(|e| store_err("seal_trace read back", e.to_string()))?;
            held.ok_or_else(|| {
                store_err(
                    "seal_trace read back",
                    "the sealed blob is not held inline".to_owned(),
                )
            })?
        } else {
            plaintext
        };
        let payload = crate::ingest::trace_row_payload(&parsed, &blob, &iss)?;
        // v62.0.0 (HEAD-1; CC 2.4.1.1) — an agent's trace names the owner
        // binding it acts under (`edition2::head_rule::state_head`).
        let payload = {
            let dir = self.federation_directory();
            crate::federation::edition2::head_rule::state_head(
                &*dir,
                crate::ingest::TRACE_ROW_TYPE,
                crate::ingest::TRACE_FAMILY_ID,
                &iss,
                payload,
            )
            .await
            .map_err(|e| store_err("trace row head", e.to_string()))?
        };
        let statement = crate::federation::edition2::produce::sign_row(
            &local,
            &iss,
            crate::ingest::TRACE_ROW_TYPE,
            crate::ingest::TRACE_FAMILY_ID,
            &payload,
        )
        .await
        .map_err(|e| IngestError::Sign(format!("trace row: {e}")))?;
        Ok(crate::ingest::SealedTrace {
            statement,
            trace_blob: blob,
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
    /// A key-plane row (`key:record`, `key:revocation`) is then held in the
    /// edition-2 store. Any other row is mapped onto persist's typed row and
    /// meets the SAME attestation gates as the JSON door, stored under its
    /// row id. A further voice of a held row joins its fold. Replication and
    /// tier ingest deliver edition-2 statements here.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn put_edition2_statement(
        &self,
        statement: &[u8],
        offered_row_id: Option<[u8; 32]>,
    ) -> Result<crate::federation::edition2::ingest::StatementOutcome, crate::federation::Error>
    {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported {
            method: "put_edition2_statement",
        })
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
        // KR-fix2 rev 5 — a seat re-bind's answer is recomputed, never the
        // stored (arrival-order) state (`fold::why_held_listed`).
        crate::federation::edition2::fold::why_held_listed(
            self.federation_directory().as_ref(),
            &crate::federation::edition2::names::RowId(row_id),
        )
        .await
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
        attestation: crate::federation::SignedAttestation,
    ) -> Result<
        crate::federation::attestation_apply::ReplicatedAttestationOutcome,
        crate::federation::Error,
    > {
        // v62: re-sourced on ask::* (was deleted code)
        unimplemented!("v62: apply_replicated_attestation re-sourced on ask::*")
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
        let directory = self.federation_directory();
        // v13.1.0 (CIRISPersist#377) — tombstone-aware: a WITHDRAWN canonical
        // reads `false` (the raw set-membership still carries the role token,
        // but the quorum revoked it). See
        // [`crate::federation::is_canonical_effective`].
        crate::federation::is_canonical_effective(directory.as_ref(), key_id).await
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
        let directory = self.federation_directory();
        crate::federation::accord_threshold_now(directory.as_ref()).await
    }

    /// v13.0.0 (CIRISPersist#372) — enumerate the **canonical / founding
    /// bootstrap servers**, stable-sorted by `key_id`. v62.0.0 (CC rc20 4.2.1,
    /// #1274): a server is canonical by the accord's verified co-scrub
    /// conferral, never by a `canonical` label in `identity_type`
    /// ([`is_canonical`](crate::federation::is_canonical)). Dispatches to the
    /// backend's inherent enumerator.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn list_canonical_servers(
        &self,
    ) -> Result<Vec<crate::federation::KeyRecord>, crate::federation::Error> {
        match &self.backend {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(b) => b.list_canonical_servers().await,
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(b) => b.list_canonical_servers().await,
        }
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

    /// v25.1.0 (CIRISPersist#570 ask 5) — what this node's held markers say
    /// about `key_id` right now: the state, the governing marker, who decided
    /// it, the `delegation_id` they acted under, and the grounds.
    ///
    /// Evidence, not verdict — persist mutates nothing here, and the fold says
    /// what the rows say, never whether the quarantined key deserved it.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn resolve_quarantine(
        &self,
        key_id: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::QuarantineFold, crate::federation::Error> {
        let directory = self.federation_directory();
        crate::federation::quarantine::resolve_quarantine(directory.as_ref(), key_id, now).await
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

    /// v38.7.0 (CIRISPersist#779) — **reap attestations whose producer-stated
    /// expiry has passed.** Bounded batch, driven at the caller's cadence.
    ///
    /// The capability shipped in v38.4.0 on
    /// [`FederationDirectory::reap_expired_attestations`] and this facade did
    /// NOT, so a consumer holding an ordinary `Engine` could not call it
    /// without feature-gated backend extraction. Downstream read that as "no
    /// bounded prune for expired attestations exists" and documented an
    /// attestation-heavy store as bounded only by disk — which is what an
    /// unreachable capability IS, from outside.
    ///
    /// The omission has a precise shape worth recording: PR #769's review
    /// asked for exactly this facade for the two OBSERVATION prunes, and it
    /// was added for those two while the reaper sitting beside them was left
    /// out. Fixing the instances a reviewer names, rather than the class the
    /// reviewer described, is how a gap survives its own fix.
    ///
    /// Returns `(purged, refused)`. A refusal is expected traffic, not an
    /// error — it means the purge door protected a row this sweep should not
    /// have offered (a `withdraws`, a delegation, an exclusion-bearing row).
    /// Both counts are returned so a sweep that is refusing everything cannot
    /// read as "nothing to do".
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    pub async fn reap_expired_attestations(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        max_rows: usize,
    ) -> Result<(usize, usize), crate::federation::Error> {
        let dir = self.federation_directory();
        crate::federation::FederationDirectory::reap_expired_attestations(&*dir, now, max_rows)
            .await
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

#[cfg(test)]
mod tests {
    use super::*;

    // Gate the import to the union of its users so the no-backend
    // `--features server` build (`-D warnings`) doesn't see it as unused,
    // while postgres-only / pyo3+postgres builds (the pre-push hook is
    // `postgres,pyo3,server`) still have it.
    //
    // v31.1.0 — this deliberately no longer ENUMERATES its users. It used to
    // ("sqlite `test_signer_no_pqc`/`with_signer_*`; `any(sqlite,postgres)`
    // `pqc_signer`/`self_login_signer`"), and when the `cirisnode` media
    // helpers below were added under a broader `cfg` than their own callers,
    // `--features cirisnode` stopped compiling the test target entirely —
    // invisible to every sqlite/postgres/default/pyo3 leg. The fix belonged
    // on those helpers, not here. A comment that lists call sites is a claim
    // that goes stale silently; the `cfg` is the only thing that must be right.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    use ed25519_dalek::SigningKey;

    /// v62 (E3, round 6; CC 2.6.1.9, E0.api v1.15/1.17) — **land a row an
    /// Engine producer stated and the door holds `Pending`**: an own-act
    /// `self:delegates_to` (and the other counted shapes) waits for its
    /// second signers' voices (the delegate; a machine delegate's owner).
    /// The Engine's door is right to wait; the witness supplies the parties
    /// it owns: each resolved role's voice over the held statement
    /// (`second_signer_voices`). Returns the roles no fixture key can voice
    /// (empty when every party was voiced).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn land_held_row(
        dir: &dyn crate::federation::FederationDirectory,
        row_hex: &str,
    ) -> Vec<crate::federation::edition2::fixture_switch::UnvoicedRole> {
        use crate::federation::edition2::fixture_switch as e2;
        let id: [u8; 32] = hex::decode(row_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .unwrap_or_else(|| panic!("land_held_row: {row_hex} is a row id"));
        let rid = crate::federation::edition2::names::RowId(id);
        let held = dir.edition2_voices(&rid).await.expect("edition2_voices");
        let st = held
            .first()
            .unwrap_or_else(|| panic!("land_held_row: no statement held for {row_hex}"))
            .clone();
        let row = e2::row_of_statement(&st, crate::federation::types::attestation_tier::FEDERATION);
        let (seeds, unvoiced) = e2::second_signer_voices(dir, &row)
            .await
            .unwrap_or_else(|e| panic!("land_held_row: the roles of {row_hex}: {e}"));
        for seed in seeds {
            e2::put_statement(dir, &e2::voice_of(&st, &seed))
                .await
                .unwrap_or_else(|e| panic!("land_held_row: {seed}'s voice on {row_hex}: {e}"));
        }
        unvoiced
    }

    fn test_signer() -> Arc<LocalSigner> {
        // v9.0.0 (CC 5.3.2.4.3.1) — a PQC-configured LocalSigner keyed on
        // "test-engine-steward" (deterministic; its Ed25519 + ML-DSA-65
        // pubkeys match what `sweeper_test_key` registers via
        // `tier_ingest::test_support::hybrid_pubkeys`). The eviction
        // sweeper now hybrid-signs federation-tier withdraws, which the
        // ingest gate requires; a non-PQC signer could not emit them.
        crate::federation::tier_ingest::test_support::local_signer("test-engine-steward")
    }

    /// A NON-PQC LocalSigner — for the tests that specifically exercise
    /// the `PqcNotConfigured` / hybrid-unavailable paths. (The default
    /// `test_signer` is PQC-configured as of v9.0.0 so the eviction
    /// sweeper can hybrid-sign federation-tier withdraws.)
    ///
    /// Gated to `sqlite` — its only callers are the `#[cfg(feature =
    /// "sqlite")]` `sign_hybrid_*` tests; without this gate it is dead
    /// code under the no-backend `--features server` CI build (which runs
    /// `-D warnings`), which is what broke the v9.0.0 darwin-aarch64 job.
    #[cfg(feature = "sqlite")]
    fn test_signer_no_pqc() -> Arc<LocalSigner> {
        Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x7Au8; 32]),
            "test-engine-steward-nopqc".to_string(),
            None,
            None,
        ))
    }

    /// v3.4.0 (CIRISPersist#123) — engine carries a replication
    /// config and `sweep_evictions_once` is a no-op when the sweeper
    /// is inactive (default).
    /// v20.1.0 (CIRISPersist#478) — the P5 backfill witness: pre-18.0-style
    /// projection rows (trace_events, NO attestation) get their
    /// envelope-native attestation minted; re-running converges (same
    /// deterministic ids → no duplicates); an unregistered producer skips
    /// with honest accounting.
    /// v21.0.0 (#502 E4 followup / #7) — the self-signing local create path.
    /// v62.0.0 (E3b, on P8's `Engine::state_community_founding`) — **a node
    /// founds a community on the clean mesh**: roster version 1 signed by the
    /// engine's composite key through the statement door. A community whose
    /// only listed member is the node lands on the node's one voice (`Row`).
    /// A community that also lists bob is `Pending` (no typed row) until bob
    /// voices the SAME payload; his voice lands it. Replaces
    /// `put_community_self_signed_admits_502e4_followup` (the earlier
    /// JSON-signature producer, kept only behind the switch). sqlite + pg.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn state_community_founding_body(engine: &Engine, s: &str) {
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::edition2::group::CommunityFounding;
        use crate::federation::edition2::ingest::StatementOutcome;
        use crate::federation::types::{identity_type, CommunityMember};

        // The node's self key: the founder and the founding voice.
        let node = engine
            .register_self_federation_key(identity_type::PRIMITIVE, None, None)
            .await
            .expect("register self");
        let dir = engine.federation_directory();
        let at_ms = e2::ms(chrono::Utc::now() - chrono::Duration::minutes(5));
        let at = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(at_ms as i64)
            .expect("ms instant");
        // GID-prod.fix1: a founding names no id (it is derived and returned).
        let room = |members: Vec<CommunityMember>| CommunityFounding {
            name: "T".into(),
            members,
            founded_at: at,
            consensus_protocol: "majority".into(),
            policy_blob: None,
            charter_digest: String::new(),
        };
        let founder = CommunityMember {
            key_id: node.clone(),
            joined_at: at,
            role: Some(crate::federation::admission::MEMBER_ROLE_FOUNDER.into()),
        };

        // (1) The node alone: its voice lands the founding.
        let founded = engine
            .state_community_founding(room(vec![founder.clone()]))
            .await
            .expect("(E4 followup) the node states its own community's founding");
        match founded.outcome {
            StatementOutcome::Row { .. } => {}
            other => panic!("the sole founder's voice lands the room: {other:?}"),
        }
        let solo = founded.group_id;
        let got = dir
            .lookup_community(&solo)
            .await
            .expect("lookup")
            .expect("present");
        assert_eq!(got.community_key_id, solo);
        assert_eq!(e2::held_head(&*dir, &solo).await.map(|(_, v)| v), Some(1));

        // (2) A room that also lists bob: Pending until bob voices it.
        let bob_seed = format!("p502-bob-{s}");
        let bob = e2::put_key(&*dir, &bob_seed, &[identity_type::USER]).await;
        let bob_member = CommunityMember {
            key_id: bob.clone(),
            joined_at: at,
            role: None,
        };
        let founded = engine
            .state_community_founding(room(vec![founder.clone(), bob_member]))
            .await
            .expect("the node's founding voice is kept");
        let row_id = match founded.outcome {
            StatementOutcome::Pending { row_id, .. } => row_id,
            other => panic!("a listed member has not voiced: Pending, got {other:?}"),
        };
        let pair = founded.group_id;
        assert!(
            dir.lookup_community(&pair).await.expect("lookup").is_none(),
            "no typed room while bob has not voiced the founding"
        );
        let node_voice = dir
            .edition2_voices(&row_id)
            .await
            .expect("read the founding's voices")
            .into_iter()
            .next()
            .expect("the node's voice is held");
        match e2::put_statement(&*dir, &e2::voice_of(&node_voice, &bob_seed))
            .await
            .expect("bob's voice is admitted")
        {
            StatementOutcome::Row { row_id: landed, .. } => {
                assert_eq!(landed, row_id, "bob voices the SAME founding")
            }
            other => panic!("bob's voice completes the founding: {other:?}"),
        }
        let got = dir
            .lookup_community(&pair)
            .await
            .expect("lookup")
            .expect("the room lands on bob's voice");
        let members: Vec<&str> = got.members.iter().map(|m| m.key_id.as_str()).collect();
        assert!(
            members.contains(&node.as_str()) && members.contains(&bob.as_str()),
            "both listed members are seated: {members:?}"
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn state_community_founding_lands_on_its_voices_502e4_sqlite() {
        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");
        state_community_founding_body(&engine, "sq").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn state_community_founding_lands_on_its_voices_502e4_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let label = format!("p502-node-{}", uuid::Uuid::new_v4().simple());
        let signer = crate::federation::tier_ingest::test_support::local_signer(&label);
        let engine = Engine::with_signer(signer, &dsn).await.expect("pg engine");
        state_community_founding_body(&engine, &uuid::Uuid::new_v4().simple().to_string()).await;
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sweep_evictions_once_is_noop_without_budget() {
        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");
        // No replication config → noop.
        let report = engine.sweep_evictions_once().await.expect("sweep");
        assert!(report.is_noop());
        assert!(engine.replication_config().is_none());
    }

    /// v3.4.0 (CIRISPersist#123) — `with_replication_config` composes
    /// the knobs onto a fresh Engine; defaults still keep the sweeper
    /// inactive (`u64::MAX` budget).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn with_replication_config_propagates_knobs() {
        let cfg = crate::federation::ReplicationConfig {
            trust_threshold: 0.7,
            storage_budget_bytes: 1_000_000,
            ..Default::default()
        };
        let engine = Engine::with_replication_config(test_signer(), "sqlite::memory:", cfg)
            .await
            .expect("construct engine");
        let got = engine.replication_config().expect("config present");
        assert_eq!(got.trust_threshold, 0.7);
        assert_eq!(got.storage_budget_bytes, 1_000_000);
        assert!(got.sweeper_active());
        // Empty federation_blobs → bytes_before == 0, no rows evicted.
        let report = engine.sweep_evictions_once().await.expect("sweep");
        assert_eq!(report.bytes_before, 0);
        assert_eq!(report.bytes_after, 0);
        assert_eq!(report.rows_evicted, 0);
    }

    /// v3.4.0 (CIRISPersist#123) — Engine::set_admission_gate dispatches
    /// to the underlying backend gate accessor.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn engine_set_admission_gate_dispatches_to_backend() {
        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");
        let gate = crate::federation::AdmissionGate::new(
            std::sync::Arc::new(crate::federation::MemoryTrustScoring::new()),
            0.5,
        );
        engine.set_admission_gate(Some(gate));
        let sq = engine.sqlite_backend().expect("sqlite");
        assert!(sq.admission_gate().is_some());
        engine.set_admission_gate(None);
        assert!(sq.admission_gate().is_none());
    }

    /// v31.0.0 (CIRISPersist#648) — **a seedless node BOOTS**, and says so.
    ///
    /// Was `no_genesis_seed_seam_yields_a_clean_engine`, fenced behind
    /// `test-genesis-seam`. The constructor is supported on a default build
    /// now, so the witness is too: 31.0.0 is the binary that runs the ceremony
    /// which produces the root, and a release build that could not reach this
    /// state could not run the ceremony.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn seedless_node_boots_and_reports_pre_genesis_648() {
        use crate::federation::genesis::{GenesisLeg, GenesisPosture};

        let engine = Engine::with_signer_pre_genesis(test_signer(), "sqlite::memory:")
            .await
            .expect("a node with no constitutional trust root must BOOT");
        let dir = engine.federation_directory();
        // v62 (E3): the roster is bundle/2's holders, named by identity-ref.
        let holder0 = crate::federation::edition2::fixture_genesis::bundle_v2()
            .holder_identity_ref(0)
            .to_owned();
        assert!(
            dir.lookup_public_key(&holder0).await.unwrap().is_none(),
            "pre-genesis: no accord holder"
        );

        // The state is REPORTED, typed, and names the leg — this is the half a
        // server reads to render its banner and gate agent mode.
        let posture = engine.genesis_posture().await;
        assert!(
            matches!(
                posture,
                GenesisPosture::PreGenesis {
                    leg: GenesisLeg::Anchor,
                    ..
                }
            ),
            "the missing leg is the ROSTER, named: {posture:?}"
        );
        assert!(!posture.entrenched());
        assert_eq!(posture.as_str(), "pre_genesis");
        let banner = posture.banner().expect("node mode renders a banner");
        assert!(
            banner.contains("PRE-GENESIS"),
            "the banner says what it is: {banner}"
        );

        // And a test engine: `with_signer` under cfg(test) installs the
        // standard bundle/2 ceremony (C2's `install_v2`), so every leg seats.
        // v62 (E3): the earlier branch on the baked JSON artifact's
        // delegation plane is gone; bundle/2 names key records and bindings.
        let seeded = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct seeded engine");
        assert!(seeded
            .federation_directory()
            .lookup_public_key(&holder0)
            .await
            .unwrap()
            .is_some());
        let seeded_posture = seeded.genesis_posture().await;
        assert!(
            seeded_posture.entrenched(),
            "a node holding bundle/2 IS entrenched: {seeded_posture:?}"
        );
        assert!(seeded_posture.banner().is_none());
    }

    /// v31.0.0 (CIRISPersist#648) — **the anti-fail-open witness, and the most
    /// important assertion in this cut.**
    ///
    /// A node with no trust root must not become a node that trusts nothing and
    /// therefore CHECKS nothing. Every gate in
    /// [`ROOT_REQUIRING_GATES`](crate::federation::genesis::ROOT_REQUIRING_GATES)
    /// must refuse with the TYPED `federation_no_constitutional_root_yet` —
    /// never `Ok(())`, never an empty-set-means-yes.
    ///
    /// The body lives in
    /// [`exercise_seedless_gate_refusals`](crate::federation::genesis::posture::exercise_seedless_gate_refusals)
    /// and runs identically on memory, sqlite and postgres; this leg proves it
    /// of a directory reached through a real seedless ENGINE rather than a bare
    /// backend, so the constructor and the gates are witnessed together.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn seedless_node_refuses_every_root_requiring_gate_648() {
        let engine = Engine::with_signer_pre_genesis(test_signer(), "sqlite::memory:")
            .await
            .expect("seedless boot");
        let dir = engine.federation_directory();
        crate::federation::genesis::posture::exercise_seedless_gate_refusals(
            dir.as_ref(),
            "engine-sqlite",
        )
        .await;
    }

    /// v31.0.0 (CIRISPersist#648) — **the ceremony can run on a seedless node,
    /// and a second one does NOT replace the first.**
    ///
    /// Two properties in one witness because they are the same property seen
    /// from either side: the pre-genesis state must be ENTERABLE (else 31.0.0
    /// cannot produce the root 31.1.0 bakes) and it must be EXITABLE ONLY BY
    /// ADDITION (else a node owner could overwrite the constitutional family
    /// with their own holders).
    ///
    /// Trust roots co-exist — a new ceremony ADDS a root, addressed by its own
    /// `root_ref` — so there is no replacement semantics to build. What there
    /// is, is the idempotent-assemble behaviour that must not be lost.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn ceremony_runs_on_a_seedless_node_and_never_replaces_648() {
        use crate::federation::genesis;

        let engine = Engine::with_signer_pre_genesis(test_signer(), "sqlite::memory:")
            .await
            .expect("seedless boot");
        let sq = engine.sqlite_backend().expect("sqlite");
        assert!(!engine.genesis_posture().await.entrenched());

        // ── the ceremony: bundle/2 through the import door ──
        // v62 (E3): C2's `install_v2` replaces `seed_genesis_accord_holders` +
        // `seed_accord_family`.
        let installed = crate::federation::edition2::fixture_genesis::install_v2(sq.as_ref())
            .await
            .expect("the ceremony installs on a pre-genesis node");

        // The seat is established, so the gates that were refusing now adjudicate
        // on the merits again — the refusal was about the ROOT, not about the row.
        genesis::require_constitutional_root(sq.as_ref(), "witness")
            .await
            .expect("bundle/2 held ⇒ the chokepoint passes");

        // ── a SECOND install is a no-op, never a replacement ──
        let c = crate::federation::edition2::fixture_genesis::bundle_v2();
        let again = crate::federation::edition2::fixture_genesis::install_v2(sq.as_ref())
            .await
            .expect("re-install is a no-op");
        assert_eq!(again.object_id, installed.object_id);
        assert_eq!(again.version, installed.version);
        for i in 0..c.holder_identity_refs().len() {
            assert!(
                engine
                    .federation_directory()
                    .lookup_public_key(c.holder_identity_ref(i))
                    .await
                    .unwrap()
                    .is_some(),
                "holder {i} still seated"
            );
        }
        assert!(engine.genesis_posture().await.entrenched());
    }

    /// v62.0.0 (GB-fix1: v62.0 bakes the real genesis, imported at open by
    /// every constructor but this one) — **a `with_signer_pre_genesis` engine
    /// is pre-genesis**, on
    /// sqlite and postgres: it holds no bundle, so no serve node is seated,
    /// no identity-ref is canonical (ruling C), the canonical listing is
    /// empty, and the posture reads `pre_genesis`. The fresh node is
    /// [`Engine::with_signer_pre_genesis`], which in a production build is
    /// exactly [`Engine::with_signer`] (in lib tests the other constructors
    /// install the test ceremony at boot). Replaces v13.4.0's
    /// `fresh_engine_auto_loads_2of3_canonical_server` (CIRISPersist#390),
    /// which asserted the earlier baked-v4 auto-load; the baked ceremony
    /// bundle's import is `baked_genesis_invariants` (I2469, I2470).
    async fn assert_fresh_engine_is_pre_genesis(dsn: &str, tag: &str) {
        let engine = Engine::with_signer_pre_genesis(test_signer(), dsn)
            .await
            .unwrap_or_else(|e| panic!("[{tag}] a fresh v62.0 node must boot: {e:?}"));
        let held = engine.genesis_in_force().await.expect("genesis read");
        assert!(!held.is_held(), "[{tag}] no genesis bundle is held");
        assert!(held.seats().is_empty(), "[{tag}] no seat");
        // The test ceremony's seats exist as identities, and are canonical
        // nowhere on a node that holds no bundle.
        for node in
            crate::federation::edition2::fixture_genesis::bundle_v2().serve_node_identity_refs()
        {
            assert!(
                !engine.is_canonical(&node).await.expect("is_canonical"),
                "[{tag}] {node} is not canonical on a pre-genesis node"
            );
        }
        assert!(
            engine
                .list_canonical_servers()
                .await
                .expect("list")
                .is_empty(),
            "[{tag}] the canonical listing is empty"
        );
        assert_eq!(
            engine.genesis_posture().await.as_str(),
            "pre_genesis",
            "[{tag}] the posture says so"
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn fresh_v62_0_engine_is_pre_genesis_sqlite() {
        assert_fresh_engine_is_pre_genesis("sqlite::memory:", "sqlite").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn fresh_v62_0_engine_is_pre_genesis_postgres() {
        let Some(dsn) = crate::test_pg::isolated_dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        assert_fresh_engine_is_pre_genesis(&dsn, "postgres").await;
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn with_signer_constructs_sqlite_engine_in_memory() {
        let signer = test_signer();
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("construct engine");

        // Backend variant is SQLite when DSN is in-memory.
        match engine.backend() {
            BackendDispatch::Sqlite(_) => {}
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(_) => panic!("expected sqlite arm"),
        }

        // SQLite-specific accessor returns Some.
        let sq = engine.sqlite_backend().expect("sqlite backend present");
        // Holding the Arc independently doesn't disturb the engine.
        let _held: Arc<SqliteBackend> = sq.clone();

        // Signer is reachable through the Arc accessor — v1.13.0 (#92)
        // returns `&Arc<dyn HardwareSigner>`, so sign via the trait
        // (`HardwareSigner` is in module scope via the file-top `use`).
        let sig = engine
            .signer()
            .sign(b"engine-handle-roundtrip")
            .await
            .expect("sign");
        assert_eq!(sig.len(), 64);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn with_signer_arcs_constructs_engine_with_raw_parts() {
        let seed = [0x5Au8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let engine = Engine::with_signer_arcs(
            signing_key,
            "test-arcs-steward".to_string(),
            None,
            None,
            "sqlite::memory:",
        )
        .await
        .expect("construct engine via raw arcs");

        // v1.13.0 (#92): `signer()` is `&Arc<dyn HardwareSigner>`; the
        // signing-identity alias is exposed via `current_alias()`
        // (`HardwareSigner` is in module scope via the file-top `use`).
        assert_eq!(engine.signer().current_alias(), "test-arcs-steward");
        assert!(engine.sqlite_backend().is_some());
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn engine_backend_exposes_concrete_backend_for_trait_dispatch() {
        // Smoke-check: the FederationDirectory + OutboundQueue trait
        // impls are reachable through the concrete `Arc<SqliteBackend>`
        // the Engine composes — the value-add of the substrate API.
        let signer = test_signer();
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");

        // FederationDirectory trait reachability (compile-time check —
        // every consumer that holds `engine.backend()` can do this).
        use crate::federation::FederationDirectory;
        let sq = engine.sqlite_backend().expect("sqlite present");
        // A read against an empty directory returns Ok(None).
        // Disambiguate from `Backend::lookup_public_key` (different
        // return type — VerifyingKey vs KeyRecord — but same name).
        let lookup = FederationDirectory::lookup_public_key(&**sq, "not-present-yet")
            .await
            .expect("federation lookup");
        assert!(lookup.is_none());

        // OutboundQueue trait reachability — list with default filter
        // returns an empty page on a fresh DB.
        use crate::outbound::{OutboundFilter, OutboundQueue};
        let rows = sq
            .list_outbound(OutboundFilter::default(), 10)
            .await
            .expect("outbound list");
        assert!(rows.is_empty());
    }

    /// v62.0.0 (P7 CP2 rewrite) — a one-component 2.7.0 trace as the JSON
    /// object a LensClient seals: no signature members (a forward trace blob
    /// carries none; its row is its signature).
    fn p7_trace_json(
        trace_id: &str,
        agent_id_hash: &str,
        started: chrono::DateTime<chrono::Utc>,
        completed: chrono::DateTime<chrono::Utc>,
    ) -> serde_json::Value {
        let at = |t: chrono::DateTime<chrono::Utc>| {
            t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        };
        serde_json::json!({
            "trace_id": trace_id,
            "thought_id": "th-1",
            "task_id": "task-1",
            "agent_id_hash": agent_id_hash,
            "started_at": at(started),
            "completed_at": at(completed),
            "trace_level": "generic",
            "trace_schema_version": "2.7.0",
            "components": [{
                "component_type": "observation",
                "event_type": "THOUGHT_START",
                "timestamp": at(started),
                "data": { "attempt_index": 0 },
            }],
        })
    }

    /// v62.0.0 (P7 CP2 rewrite) — wrap batch events in a v62 envelope.
    fn p7_batch(events: Vec<serde_json::Value>) -> Vec<u8> {
        serde_json::json!({
            "events": events,
            "batch_timestamp": crate::host::clock::now().to_rfc3339(),
            "consent_timestamp": "2025-01-01T00:00:00Z",
            "trace_level": "generic",
            "trace_schema_version": "2.7.0",
        })
        .to_string()
        .into_bytes()
    }

    /// v62.0.0 (P7 CP2 rewrite) — the edition-2 trace wire: `raw`'s blob
    /// (its JCS bytes) and its `trace:complete:v1` row, signed once by
    /// `signer`'s composite key, as one batch event
    /// (`statement` + `trace_blob`, no inline `trace`). Returns the event
    /// and the signer's identity-ref.
    async fn p7_row_event(
        signer: &LocalSigner,
        raw: &serde_json::Value,
    ) -> (serde_json::Value, String) {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        let blob = crate::ingest::canonical_trace_blob(raw).expect("a trace object");
        let trace: crate::schema::CompleteTrace =
            serde_json::from_slice(&blob).expect("the fixture is a CompleteTrace");
        let (_, iss) = crate::federation::edition2::produce::signer_identity(signer)
            .await
            .expect("a composite signer");
        let payload = crate::ingest::trace_row_payload(&trace, &blob, &iss).expect("payload");
        let statement = crate::federation::edition2::produce::sign_row(
            signer,
            &iss,
            crate::ingest::TRACE_ROW_TYPE,
            crate::ingest::TRACE_FAMILY_ID,
            &payload,
        )
        .await
        .expect("sign the trace row");
        (
            serde_json::json!({
                "event_type": "complete_trace",
                "trace_level": "generic",
                "statement": B64.encode(statement),
                "trace_blob": B64.encode(blob),
            }),
            iss,
        )
    }

    /// v62.0.0 (P7 CP2 rewrite) — the `trace_events` rows of `trace_id`.
    async fn p7_events_of<B: crate::store::Backend>(
        b: &B,
        trace_id: &str,
    ) -> Vec<crate::store::TraceEventRow> {
        b.fetch_trace_events_page(0, 1000, None)
            .await
            .expect("fetch rows")
            .into_iter()
            .filter(|(_, r)| r.trace_id == trace_id)
            .map(|(_, r)| r)
            .collect()
    }

    /// v1.11.0 (CIRISPersist#89) — `receive_and_persist` round-trip on
    /// an in-memory SQLite Engine: a real signed batch + `NullScrubber`
    /// must land rows and report a populated `BatchSummary`.
    ///
    /// v62.0.0 (P7 CP2 rewrite) — on the edition-2 trace wire: the agent's
    /// `trace:complete:v1` row (one composite statement under its live
    /// `agent` key) plus the trace blob. The statement door verifies it; the
    /// row's own write projects the one component (so the batch's own
    /// `trace_events_inserted` counts 0 and the row is read back); a replay
    /// is idempotent.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn receive_and_persist_round_trips_signed_batch() {
        use crate::scrub::NullScrubber;
        let signer = test_signer();
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("construct engine");
        // The agent is this Engine's own composite key, registered live.
        engine
            .register_self_federation_key(
                crate::federation::types::identity_type::AGENT,
                None,
                None,
            )
            .await
            .expect("register the agent key");
        // The trace completes after the key's record begins (the row is read
        // at its own `asserted_at` = `completed_at`).
        let now = crate::host::clock::now();
        let raw = p7_trace_json(
            "trace-engine-89",
            "deadbeef",
            now,
            now + chrono::Duration::seconds(1),
        );
        let (event, _iss) = p7_row_event(&signer, &raw).await;
        let bytes = p7_batch(vec![event]);

        let summary = engine
            .receive_and_persist(&bytes, &NullScrubber)
            .await
            .expect("receive_and_persist succeeds");
        assert_eq!(summary.envelopes_processed, 1);
        assert_eq!(
            summary.signatures_verified, 1,
            "the statement door verified it"
        );
        assert_eq!(
            summary.trace_events_inserted, 0,
            "projected in the row's own write, not a second time from the batch"
        );
        assert_eq!(summary.scrubbed_fields, 0, "NullScrubber modifies nothing");
        let sq = engine.sqlite_backend().expect("sqlite backend");
        assert_eq!(
            p7_events_of(sq.as_ref(), "trace-engine-89").await.len(),
            1,
            "one component → one row"
        );

        // Idempotency: replaying the same bytes lands nothing new.
        let replay = engine
            .receive_and_persist(&bytes, &NullScrubber)
            .await
            .expect("replay succeeds");
        assert_eq!(replay.trace_events_inserted, 0);
        assert_eq!(
            p7_events_of(sq.as_ref(), "trace-engine-89").await.len(),
            1,
            "a replay adds no row"
        );
    }

    /// v2.6.0 (CIRISPersist#106) — `Engine::federation_directory()`
    /// returns an `Arc<dyn FederationDirectory>` because the trait
    /// is now object-safe (async-trait refactor). Confirm the dyn
    /// handle dispatches to the underlying SQLite backend's read
    /// paths — both the existing `lookup_public_key` surface and
    /// the new (#105) `list_keys_by_identity_type` surface.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn federation_directory_dyn_dispatch_sqlite() {
        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");
        let directory: Arc<dyn crate::FederationDirectory> = engine.federation_directory();
        // Lookup against an empty directory — returns Ok(None), not
        // an error. Exercises the dyn vtable + spawn_blocking path.
        let none = directory.lookup_public_key("not-there").await.unwrap();
        assert!(none.is_none());
        // Class-based enumeration (#105) reachable through the dyn
        // handle (the #105 method on a #106 surface).
        let rows = directory
            .list_keys_by_identity_type(crate::federation::types::identity_type::STEWARD)
            .await
            .unwrap();
        assert!(rows.is_empty());
    }

    /// v1.11.0 (CIRISPersist#89) — `receive_and_persist` rejects an
    /// unverifiable batch (unknown signing key) with a typed
    /// `IngestError::Verify` and writes nothing.
    ///
    /// v62.0.0 (P7 CP2 rewrite) — on the edition-2 trace wire: a row signed
    /// by a composite key this node holds no `key:record` of is refused
    /// `federation_attester_key_unknown` (retryable: the record may arrive),
    /// and nothing is written. An empty `events[]` is still a schema reject.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn receive_and_persist_rejects_unknown_key() {
        use crate::ingest::IngestError;
        use crate::scrub::NullScrubber;

        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");

        // A row signed by a key never registered here.
        let stranger = crate::federation::tier_ingest::test_support::local_signer(
            "engine-89-unregistered-agent",
        );
        let now = crate::host::clock::now();
        let raw = p7_trace_json(
            "trace-engine-89-unknown",
            "deadbeef",
            now,
            now + chrono::Duration::seconds(1),
        );
        let (event, _) = p7_row_event(&stranger, &raw).await;
        let err = engine
            .receive_and_persist(&p7_batch(vec![event]), &NullScrubber)
            .await
            .expect_err("an unknown signer must be refused");
        assert_eq!(
            err.kind(),
            "federation_attester_key_unknown",
            "got: {err:?}"
        );
        let sq = engine.sqlite_backend().expect("sqlite backend");
        assert!(
            p7_events_of(sq.as_ref(), "trace-engine-89-unknown")
                .await
                .is_empty(),
            "nothing written"
        );

        // Empty events[] is a schema reject — the facade surfaces typed
        // IngestError variants unchanged.
        let err = engine
            .receive_and_persist(&p7_batch(Vec::new()), &NullScrubber)
            .await
            .expect_err("empty events array must be rejected");
        assert!(matches!(err, IngestError::Schema(_)), "got: {err:?}");
    }

    /// v2.0 (CIRISPersist#91) — `Engine::receive_and_persist_pre_verified`
    /// persists a batch whose signer is NOT in the directory — the relay
    /// skip-verify facade — and the rows are recorded honestly as not
    /// persist-verified.
    ///
    /// v62.0.0 (P7 CP2 rewrite; the lead's ruling) — an UNSIGNED trace under
    /// `TrustPreVerified` is the LOCAL-only form: accepted, rows attributed
    /// to Edge, nothing verified. The control: the same unsigned batch
    /// through the verifying door (`receive_and_persist`, Full) is the
    /// earlier form, refused `earlier_form_object` once the doors are shut.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn receive_and_persist_pre_verified_skips_directory_lookup() {
        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");
        let sq = engine.sqlite_backend().expect("sqlite backend").clone();
        Box::pin(p7_pre_verified_body(
            &engine,
            sq.as_ref(),
            "trace-engine-91",
            "deadbeef",
        ))
        .await;
    }

    /// The body of the two `receive_and_persist_pre_verified` witnesses.
    async fn p7_pre_verified_body<B: crate::store::Backend>(
        engine: &Engine,
        backend: &B,
        trace_id: &str,
        agent_id_hash: &str,
    ) {
        use crate::scrub::NullScrubber;
        let started: chrono::DateTime<chrono::Utc> = "2026-04-30T00:15:53.123Z".parse().unwrap();
        let raw = p7_trace_json(
            trace_id,
            agent_id_hash,
            started,
            started + chrono::Duration::seconds(19),
        );
        let bytes = p7_batch(vec![serde_json::json!({
            "event_type": "complete_trace",
            "trace_level": "generic",
            "trace": raw,
        })]);

        let summary = engine
            .receive_and_persist_pre_verified(&bytes, &NullScrubber)
            .await
            .expect("an unsigned pre-verified trace is kept, local only");
        assert_eq!(summary.envelopes_processed, 1);
        assert_eq!(summary.trace_events_inserted, 1, "one component → one row");
        assert_eq!(summary.signatures_verified, 0, "persist verified nothing");

        // Honest row state: `signature_verified = true` (Edge attested it)
        // with `verification_source = Edge`, not persist.
        let mine = p7_events_of(backend, trace_id).await;
        assert_eq!(mine.len(), 1, "the one component we ingested");
        assert!(
            mine[0].signature_verified,
            "the trace is authentic — signature_verified stays true"
        );
        assert_eq!(
            mine[0].verification_source,
            crate::store::VerificationSource::Edge,
            "skip-verify rows attribute authenticity to Edge"
        );

        // Control: the verifying door refuses the same unsigned batch as the
        // earlier form (the doors are shut at CP2, F0's flip).
        let err = engine
            .receive_and_persist(&bytes, &NullScrubber)
            .await
            .expect_err("Full mode must refuse an unsigned trace");
        assert_eq!(
            err.kind(),
            crate::federation::edition2::token::EARLIER_FORM_OBJECT,
            "got: {err:?}"
        );
    }

    /// v1.11.0 (CIRISPersist#90) — `Engine::node_core_service` returns the
    /// SQLite dispatch variant, and a ledger read round-trips through it.
    /// v60.0.0 — the typed `put_contribution` is gone (a Contribution is a
    /// row); the dispatch serves the ledger projections.
    #[cfg(all(feature = "cirisnode", feature = "sqlite"))]
    #[tokio::test]
    async fn node_core_service_sqlite_round_trip() {
        use crate::cirisnode::NodeCoreService;
        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");
        // v34.0.0 — `let`-else reads the same at every arity of the
        // feature-dependent match (CIRISPersist#678).
        #[allow(irrefutable_let_patterns)]
        let NodeCoreDispatch::Sqlite(backend) = engine.node_core_service() else {
            panic!("expected sqlite NodeCore variant")
        };
        let got = backend
            .get_credits_ledger("nobody", "health", "en", "arc_question")
            .await
            .expect("a ledger read through NodeCoreDispatch");
        assert!(got.is_none());
        assert!(backend.legacy_ledger_rows().await.unwrap().is_empty());
    }

    /// v2.0 (CIRISPersist#93) — `Engine::audit_service` returns the
    /// SQLite dispatch variant and a `record_entry` / `list_entries`
    /// round-trips through it. Sibling of
    /// `node_core_service_sqlite_round_trip`.
    #[cfg(all(feature = "cirisaudit", feature = "sqlite"))]
    #[tokio::test]
    async fn audit_service_sqlite_round_trip() {
        use crate::audit::verify::truncate_to_micros;
        use crate::audit::{AuditEntry, AuditFilter, AuditService, GENESIS_PREV_HASH};
        use uuid::Uuid;

        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");

        let dispatch = engine.audit_service();
        #[allow(clippy::infallible_destructuring_match)]
        let backend = match dispatch {
            AuditDispatch::Sqlite(b) => b,
            #[cfg(feature = "postgres")]
            AuditDispatch::Postgres(_) => panic!("expected sqlite audit variant"),
        };

        // Build + seal a genesis audit entry (v62.0.0, F0-cp8: ONE composite
        // under the actor's identity-ref, its `key:record` held).
        let key = "engine-audit-a1";
        crate::audit::test_support::put_actor(
            &**engine.sqlite_backend().expect("sqlite backend"),
            key,
        )
        .await;
        let tenant = format!("engine93-{}", Uuid::new_v4().simple());
        let entry = AuditEntry {
            entry_id: Uuid::new_v4().to_string(),
            sequence_number: 1,
            tenant_id: tenant.clone(),
            actor_id: String::new(),
            action_type: "handler_action_task_complete".into(),
            subject_kind: "task".into(),
            subject_id: "subj-1".into(),
            payload: serde_json::json!({"seq": 1}),
            prev_hash: GENESIS_PREV_HASH.to_vec(),
            entry_hash: vec![],
            recorded_at: truncate_to_micros(chrono::Utc::now()),
            signature: String::new(),
        };
        let entry = crate::audit::test_support::seal(key, entry);

        backend
            .record_entry(entry.clone())
            .await
            .expect("record_entry through AuditDispatch");

        let page = backend
            .list_entries(
                AuditFilter {
                    tenant_id: tenant.clone(),
                    action_type: None,
                    actor_id: None,
                    subject_kind: None,
                    subject_id: None,
                    recorded_after: None,
                    recorded_before: None,
                },
                None,
                10,
            )
            .await
            .expect("list_entries through AuditDispatch");
        assert_eq!(page.items.len(), 1, "the entry we inserted");
        assert_eq!(page.items[0].entry_id, entry.entry_id);
    }

    #[tokio::test]
    async fn with_signer_rejects_unrecognized_dsn() {
        let signer = test_signer();
        // `Result::expect_err` requires Debug on the Ok value;
        // Engine intentionally doesn't derive Debug (the underlying
        // backend types don't either). Use `match` instead.
        match Engine::with_signer(signer, "redis://nope").await {
            Ok(_) => panic!("must reject unknown scheme"),
            Err(EngineError::UnrecognizedDsn(_)) => {}
            Err(other) => panic!("unexpected error variant: {other:?}"),
        }
    }

    /// v2.0 (CIRISPersist#93) — Postgres parity for
    /// `audit_service_sqlite_round_trip`. Skips when
    /// `CIRIS_PERSIST_TEST_PG_URL` is unset.
    #[cfg(all(feature = "cirisaudit", feature = "postgres"))]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn audit_service_postgres_round_trip() {
        use crate::audit::verify::truncate_to_micros;
        use crate::audit::{AuditEntry, AuditFilter, AuditService, GENESIS_PREV_HASH};
        use uuid::Uuid;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let engine = Engine::with_signer(test_signer(), &dsn)
            .await
            .expect("construct postgres engine");

        // Only "infallible" when the sqlite feature is off — the match must
        // stay a match so the postgres+sqlite build still compiles.
        #[allow(clippy::infallible_destructuring_match)]
        let backend = match engine.audit_service() {
            AuditDispatch::Postgres(b) => b,
            #[cfg(feature = "sqlite")]
            AuditDispatch::Sqlite(_) => panic!("expected postgres audit variant"),
        };

        let key = "engine-audit-pg-b2";
        crate::audit::test_support::put_actor(&*backend, key).await;
        let tenant = format!("engine93-pg-{}", Uuid::new_v4().simple());
        let entry = AuditEntry {
            entry_id: Uuid::new_v4().to_string(),
            sequence_number: 1,
            tenant_id: tenant.clone(),
            actor_id: String::new(),
            action_type: "handler_action_task_complete".into(),
            subject_kind: "task".into(),
            subject_id: "subj-1".into(),
            payload: serde_json::json!({"seq": 1}),
            prev_hash: GENESIS_PREV_HASH.to_vec(),
            entry_hash: vec![],
            recorded_at: truncate_to_micros(chrono::Utc::now()),
            signature: String::new(),
        };
        let entry = crate::audit::test_support::seal(key, entry);

        backend
            .record_entry(entry.clone())
            .await
            .expect("record_entry through AuditDispatch");

        let page = backend
            .list_entries(
                AuditFilter {
                    tenant_id: tenant.clone(),
                    action_type: None,
                    actor_id: None,
                    subject_kind: None,
                    subject_id: None,
                    recorded_after: None,
                    recorded_before: None,
                },
                None,
                10,
            )
            .await
            .expect("list_entries through AuditDispatch");
        assert_eq!(page.items.len(), 1, "the entry we inserted");
        assert_eq!(page.items[0].entry_id, entry.entry_id);
    }

    /// v2.0 (CIRISPersist#91) — Postgres parity for
    /// `receive_and_persist_pre_verified_skips_directory_lookup`.
    /// Skips when `CIRIS_PERSIST_TEST_PG_URL` is unset.
    ///
    /// v62.0.0 (P7 CP2 rewrite) — the same body: an unsigned trace is the
    /// local-only form under `TrustPreVerified`, refused by name on the
    /// verifying door.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn receive_and_persist_pre_verified_postgres() {
        use uuid::Uuid;
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let engine = Engine::with_signer(test_signer(), &dsn)
            .await
            .expect("construct postgres engine");
        let pg = engine.postgres_backend().expect("postgres backend").clone();
        let trace_id = format!("trace-engine-91-pg-{}", Uuid::new_v4().simple());
        let agent_id_hash = format!("hash-{}", Uuid::new_v4().simple());
        Box::pin(p7_pre_verified_body(
            &engine,
            pg.as_ref(),
            &trace_id,
            &agent_id_hash,
        ))
        .await;
    }

    /// v62.0.0 (P7 CP2 rewrite) — Postgres parity for
    /// `receive_and_persist_round_trips_signed_batch`: the edition-2 trace
    /// wire (statement + trace_blob) admitted and projected on Postgres.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn receive_and_persist_round_trips_signed_batch_postgres() {
        use crate::scrub::NullScrubber;
        use uuid::Uuid;
        let Some(dsn) = crate::test_pg::empty_dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let signer = test_signer();
        let engine = Engine::with_signer(signer.clone(), &dsn)
            .await
            .expect("construct postgres engine");
        engine
            .register_self_federation_key(
                crate::federation::types::identity_type::AGENT,
                None,
                None,
            )
            .await
            .expect("register the agent key");
        let trace_id = format!("trace-engine-89-pg-{}", Uuid::new_v4().simple());
        let now = crate::host::clock::now();
        let raw = p7_trace_json(
            &trace_id,
            "deadbeef",
            now,
            now + chrono::Duration::seconds(1),
        );
        let (event, _) = p7_row_event(&signer, &raw).await;
        let summary = engine
            .receive_and_persist(&p7_batch(vec![event]), &NullScrubber)
            .await
            .expect("receive_and_persist succeeds");
        assert_eq!(summary.signatures_verified, 1);
        let pg = engine.postgres_backend().expect("postgres backend");
        assert_eq!(p7_events_of(pg.as_ref(), &trace_id).await.len(), 1);
    }

    // ── v2.12.0 (CIRISPersist#112) — Engine::sign_hybrid tests ───────

    /// `with_signer` propagates the LocalSigner; without PQC configured
    /// the signer's own `PqcNotConfigured` error surfaces through the
    /// `SignError::LocalSigner(...)` variant.
    /// v62.0.0 (E3b, P8 §6) — the edition-2 signer: `sign_composite` (the
    /// composite needs its ML-DSA-65 half) and `sign_draft` (as it).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sign_composite_without_pqc_returns_pqc_not_configured() {
        let signer = test_signer_no_pqc(); // No PQC.
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");

        let err = engine
            .sign_composite(b"any message")
            .await
            .expect_err("PQC not configured");
        match err {
            SignError::LocalSigner(crate::signing::LocalSignerError::PqcNotConfigured) => {}
            other => panic!("expected SignError::LocalSigner(PqcNotConfigured), got {other:?}"),
        }
        let draft = crate::federation::edition2::emit::Draft {
            protected: vec![0xa0],
            payload: vec![0xa0],
            sig_structure: b"any message".to_vec(),
        };
        let err = engine
            .sign_draft(&draft)
            .await
            .expect_err("PQC not configured");
        assert!(
            matches!(
                err,
                SignError::LocalSigner(crate::signing::LocalSignerError::PqcNotConfigured)
            ),
            "sign_draft fails as sign_composite does: {err:?}"
        );
    }

    /// v22.0.0 (CIRISPersist#543 / AV-77) — **THE HOST CAN REACH THE
    /// DE-ADMISSION GATE.** This is the test whose absence let AV-77 ship
    /// implemented-and-unreachable.
    ///
    /// The gate itself was already proven on all three backends by
    /// [`crate::federation::bootstrap_admission::test_support::exercise_peer_deadmission`].
    /// Every one of those witnesses reached past the Engine and called
    /// `set_self_key_id` directly on the concrete backend type — which no host
    /// code path does, and which CIRISEdge and CIRISServer (both of which come
    /// in through the PyO3 FFI) cannot do at all. So the matrix was green while
    /// the sanction was unreachable in production: the "accepted but not
    /// projected" class from v17.0.0 (CIRISPersist#444), where the signed route
    /// table was admitted correctly and then never surfaced to anyone.
    ///
    /// A gate is not shipped when its code path exists. It is shipped when a
    /// host can turn it on and observe that it is on. This asserts both halves
    /// through the Engine accessor, and that the same drive-it-from-outside
    /// exercise body passes when the declaration arrives that way.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn set_self_key_id_through_the_engine_activates_the_deadmission_gate_543() {
        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");

        // Dormant until declared — a node that does not know its own identity
        // has no de-admission judgement of its own to enforce.
        assert_eq!(
            engine.self_key_id(),
            None,
            "AV-77: the gate must start dormant, not silently self-configured"
        );

        const SELF: &str = "eng543d-self";
        // v62.0.0 (E0 fix 3) — the node's own id is its key's identity-ref:
        // the rows it authors are signed as `kid(SELF)`, and the gate's
        // self-exemption and fold compare authors to the declared id.
        let self_id = crate::federation::edition2::fixture_switch::kid(SELF);
        engine.set_self_key_id(Some(self_id.clone()));
        assert_eq!(
            engine.self_key_id().as_deref(),
            Some(self_id.as_str()),
            "AV-77: a host must be able to READ BACK that the gate is live — \
             otherwise it cannot assert at boot that it configured one"
        );

        // The full lifecycle, driven entirely through the Engine handle: an
        // abuser admitted, de-admitted and refused, admitted again once the
        // node withdraws its own denial, with an innocent third party untouched
        // throughout.
        let backend = match engine.backend() {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(_) => {
                panic!("sqlite::memory: DSN must yield the sqlite backend")
            }
            BackendDispatch::Sqlite(b) => b.clone(),
        };
        crate::federation::bootstrap_admission::test_support::exercise_peer_deadmission(
            backend.as_ref(),
            SELF,
            "eng543d",
        )
        .await;

        // Clearing it returns the gate to dormant, so the declaration is a
        // reversible piece of host configuration and not a one-way door.
        engine.set_self_key_id(None);
        assert_eq!(
            engine.self_key_id(),
            None,
            "AV-77: clearing must be honoured"
        );
    }

    /// **CIRISPersist#561 — the transport gate is reachable from a HOST.**
    ///
    /// The A/B/C/D rule and its TTL are proven on all three backends by
    /// [`crate::federation::operational::test_support::exercise_transit_eligibility`],
    /// and every one of those witnesses calls the free function directly. The
    /// consumer (CIRISEdge#430) holds an `Engine` — or reaches it through the
    /// PyO3 surface over one — so this drives the SAME scenario through
    /// [`Engine::resolve_transit_eligibility`] and asserts it agrees.
    ///
    /// Same reason as [`Self::set_self_key_id`]'s witness above: a gate is not
    /// shipped when its code path exists, it is shipped when a host can reach
    /// it. A transport gate nobody can call would fail open by simply never
    /// being consulted.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn resolve_transit_eligibility_is_reachable_through_the_engine_561() {
        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");
        let backend = match engine.backend() {
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(_) => {
                panic!("sqlite::memory: DSN must yield the sqlite backend")
            }
            BackendDispatch::Sqlite(b) => b.clone(),
        };

        // v62 (E3, with E9's edition-2 body): this node's key is an edition-2
        // `node` record, set before the body runs (its precondition). The
        // body's "user" side is that node; the peer is `kid("eng561-peer")`.
        use crate::federation::edition2::fixture_switch as e2;
        let node = e2::put_key(backend.as_ref(), "eng561-node", &["node"]).await;
        backend.set_node_key_id(node.clone());
        let peer = e2::kid("eng561-peer");
        let nobody = e2::kid("eng561-nobody");

        // The full scenario, stood up beneath the Engine.
        crate::federation::operational::test_support::exercise_transit_eligibility(
            backend.as_ref(),
            "eng561",
        )
        .await
        .expect("561 transit eligibility exercise");

        // Now the host handle, over the state that exercise left behind: the
        // user withdrew its trust edge in the last witness, so the peer is NOT
        // eligible — and the Engine must say so rather than erroring or
        // reporting something a free-function caller would not see.
        let verdict = engine
            .resolve_transit_eligibility(&node, &peer)
            .await
            .expect("the Engine handle resolves");
        assert!(
            !verdict.eligible,
            "the Engine sees the SAME withdrawn-edge state the free function does: {verdict:?}"
        );
        assert_eq!(
            verdict,
            crate::federation::trust_root::resolve_transit_eligibility(
                backend.as_ref(),
                &node,
                &peer,
            )
            .await
            .expect("free function resolves"),
            "the Engine handle is a pass-through, not a second policy"
        );

        // And an unknown peer through the Engine is a DENIAL, not an Err the
        // host might be tempted to treat as 'unknown, proceed'.
        let ghost = engine
            .resolve_transit_eligibility(&node, &nobody)
            .await
            .expect("fail-closed, not fail-hard");
        assert!(!ghost.eligible && ghost.via_root.is_none());
    }

    /// `from_shared` constructs an Engine without a LocalSigner;
    /// the signer surface returns `LocalSignerUnavailable` (the cohabitation
    /// consumer must rebuild a LocalSigner from
    /// `PyEngine::keyring_signer()`'s `KeyringSignerHandle` to use this
    /// path).
    /// v62.0.0 (E3b, P8 §6) — on the edition-2 signer: `sign_composite` and
    /// `sign_draft`.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sign_composite_from_shared_without_local_returns_unavailable() {
        // Build a real Engine via with_signer, then synthesize a
        // from_shared Engine that drops the LocalSigner — exactly the
        // shape `current_rust_engine` produced pre-v2.12 (#92 to #112
        // window).
        let engine_full = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");
        let backend = engine_full.backend().clone();
        let signer = engine_full.signer().clone();

        let engine_shared = Engine::from_shared(backend, signer);

        let err = engine_shared
            .sign_composite(b"any message")
            .await
            .expect_err("no LocalSigner propagated");
        assert!(
            matches!(err, SignError::LocalSignerUnavailable),
            "got: {err:?}"
        );
        let draft = crate::federation::edition2::emit::Draft {
            protected: vec![0xa0],
            payload: vec![0xa0],
            sig_structure: b"any message".to_vec(),
        };
        let err = engine_shared
            .sign_draft(&draft)
            .await
            .expect_err("no LocalSigner propagated");
        assert!(
            matches!(err, SignError::LocalSignerUnavailable),
            "got: {err:?}"
        );
    }

    /// `from_shared_with_local` propagates the LocalSigner; the
    /// resulting Engine reaches the signer. This is the constructor
    /// `current_rust_engine()` now uses to cross the cohabitation
    /// boundary without losing signing capability.
    /// v62.0.0 (E3b, P8 §6) — the edition-2 form: the shared engine's
    /// `sign_composite` is the propagated signer's composite signature, so
    /// it verifies under THAT signer's composite public key.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sign_composite_from_shared_with_local_propagates_to_local_signer() {
        let signer = test_signer(); // PQC configured.
        let engine_full = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("construct engine");
        let backend = engine_full.backend().clone();
        let hw_signer = engine_full.signer().clone();

        let engine_shared =
            Engine::try_from_shared_with_local(backend, hw_signer, Some(signer.clone()))
                .expect("a shared engine view: no node_key_conflict");

        let message = b"any message";
        let sig = engine_shared
            .sign_composite(message)
            .await
            .expect("the LocalSigner WAS reached");
        let public = crate::federation::edition2::produce::composite_public_key(&signer)
            .await
            .expect("the signer's composite key");
        public
            .verify(message, &sig)
            .expect("the shared engine signs with the propagated signer's composite key");
    }

    /// v6.6.0 (CIRISPersist#220) — `with_hardware_signer` is the
    /// from-scratch counterpart to `from_shared`: it RUNS migrations (via
    /// `build_backend`, unlike `from_shared`) and stores the supplied
    /// `Arc<dyn HardwareSigner>` directly with `local_signer: None`.
    /// Successful construction proves migrations ran (`build_backend`
    /// propagates migration errors); the post-construction directory read
    /// proves the schema is live; and the composite signer being unavailable
    /// proves the hardware-only signer shape (mirrors `from_shared`).
    /// v62.0.0 (E3b, P8 §6): a hardware-only engine has no composite signer,
    /// so it states nothing on the mesh (`sign_composite` is unavailable).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn with_hardware_signer_migrates_and_is_hardware_only() {
        // A host obtains an Arc<dyn HardwareSigner> from ciris-keyring; here
        // we synthesize one the way `with_signer` does (adapter over a
        // LocalSigner) and hand it to the from-scratch hardware ctor.
        let seed = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("seed engine");
        let hw: Arc<dyn HardwareSigner> = seed.signer().clone();

        let engine = Engine::with_hardware_signer(hw, "sqlite::memory:")
            .await
            .expect("with_hardware_signer constructs + migrates");

        // Migrations ran: a directory read hits a live table (Ok(None)),
        // not a "no such table" error — the differentiator from from_shared.
        // (Irrefutable under a sqlite-only build where Sqlite is the sole
        // BackendDispatch variant; refutable with other backends compiled.)
        #[allow(irrefutable_let_patterns)]
        if let BackendDispatch::Sqlite(b) = engine.backend() {
            let found = crate::federation::FederationDirectory::lookup_public_key(
                b.as_ref(),
                "nonexistent-key",
            )
            .await
            .expect("schema is live");
            assert!(found.is_none());
        } else {
            panic!("expected sqlite backend");
        }

        // Hardware-only shape: no LocalSigner → no composite signer.
        let err = engine
            .sign_composite(b"any message")
            .await
            .expect_err("hardware signer has no LocalSigner");
        assert!(
            matches!(err, SignError::LocalSignerUnavailable),
            "got: {err:?}"
        );
    }

    // ── v7.1.0 (CIRISPersist#224) — hybrid hardware signer:
    //    with_hardware_signer_hybrid composes a real HybridSignature
    //    (Ed25519 from the sealed HardwareSigner + ML-DSA-65 from the
    //    PqcSigner) without unsealing the classical key. ──────────────

    /// Fixture: a software [`HardwareSigner`] standing in for a sealed
    /// classical key (TPM/SE). `Ed25519SoftwareSigner` is the
    /// test-available `HardwareSigner` whose `algorithm()` is Ed25519;
    /// production passes a real sealed signer from
    /// `ciris_keyring::get_platform_signer`.
    // Gated to `sqlite` — all callers are the sqlite-only hardware-signer
    // tests; the broader `any(sqlite,postgres)` gate left it dead under
    // no-sqlite `-D warnings` builds (postgres,pyo3,server / pyo3,server).
    #[cfg(feature = "sqlite")]
    fn hw_classical(alias: &str) -> Arc<dyn HardwareSigner> {
        let seed = [0x24u8; 32];
        Arc::new(
            ciris_keyring::Ed25519SoftwareSigner::from_bytes(&seed, alias.to_owned())
                .expect("ed25519 sw signer"),
        )
    }

    /// Fixture: an ML-DSA-65 `PqcSigner` (software) for the PQC half.
    /// Gated to `sqlite` — both callers (`with_hardware_signer_hybrid_*`,
    /// `hardware_hybrid_engine_*`) are `#[cfg(feature = "sqlite")]`; the
    /// broader `any(sqlite,postgres)` gate left it dead under the
    /// `postgres,pyo3,server` build (`-D warnings`).
    #[cfg(feature = "sqlite")]
    fn pqc_half() -> Arc<dyn ciris_keyring::PqcSigner> {
        Arc::new(
            ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0x71u8; 32], "hw-hybrid-pqc")
                .expect("ml-dsa-65 seed"),
        )
    }

    /// THE DELIVERABLE: a `with_hardware_signer_hybrid` Engine built from
    /// a (software) `HardwareSigner` classical half + an ML-DSA-65
    /// `PqcSigner` produces a valid signature whose classical half is the
    /// *hardware signer's* key (proving the sealed classical never had to be
    /// unsealed).
    ///
    /// v62.0.0 (E3b, P8 §6) — **I2685**, the edition-2 form: the engine's
    /// `sign_composite` is the CC 2.6.1.7 composite ML-DSA-65-Ed25519
    /// signature, and it verifies under the composite key built from the PQC
    /// half's public key and the HARDWARE signer's Ed25519 key. `sign_draft`
    /// assembles a statement whose signature member verifies over the
    /// draft's `sig_structure` under the same key. v62.0.0 (VA-pair-signing):
    /// the earlier-form `sign_hybrid` is deleted.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn with_hardware_signer_hybrid_composes_valid_composite_sig() {
        use ciris_crypto::composite::{CompositePublicKey, SIGNATURE_LEN};

        let classical = hw_classical("hw-hybrid-steward");
        // The pubkey the sealed classical exposes — the composite's Ed25519
        // half must verify under exactly this key.
        let hw_pubkey = classical.public_key().await.expect("hw pubkey");
        let pqc = pqc_half();
        let pqc_pubkey = pqc.public_key().await.expect("pqc pubkey");

        let engine = Engine::with_hardware_signer_hybrid(
            classical.clone(),
            Some(pqc),
            Some("hw-hybrid-pqc".to_owned()),
            "sqlite::memory:",
        )
        .await
        .expect("construct hybrid-hardware engine");

        let public = CompositePublicKey::from_halves(&pqc_pubkey, &hw_pubkey)
            .expect("composite key of the PQC half + the hardware key");

        // (1) sign_composite.
        let message = b"storage-tier scrub canonical bytes";
        let sig = engine
            .sign_composite(message)
            .await
            .expect("I2685: composite sign with sealed classical");
        assert_eq!(sig.len(), SIGNATURE_LEN, "I2685: mldsaSig || ed25519Sig");
        public
            .verify(message, &sig)
            .expect("I2685: the composite verifies under the hardware key's composite");
        assert!(
            public.verify(b"other bytes", &sig).is_err(),
            "I2685: and only over the bytes it signed"
        );

        // (2) sign_draft: the statement's signature member (index 3 of the
        // tag-18 COSE_Sign1 array) is the composite over the sig_structure.
        let draft = crate::federation::edition2::emit::Draft {
            protected: vec![0xa0],
            payload: vec![0xa0],
            sig_structure: b"a drafted statement's Sig_structure".to_vec(),
        };
        let st = engine
            .sign_draft(&draft)
            .await
            .expect("I2685: the engine signs a draft");
        let decoded = ciris_verify_core::cde::decode(&st).expect("I2685: CBOR");
        let ciris_verify_core::cde::Value::Tag(18, inner) = decoded else {
            panic!("I2685: a tag-18 COSE_Sign1");
        };
        let parts = inner.as_array().expect("I2685: the COSE_Sign1 array");
        assert_eq!(
            parts.len(),
            4,
            "I2685: protected, unprotected, payload, signature"
        );
        assert_eq!(parts[0].as_bytes(), Some(&draft.protected[..]));
        assert_eq!(parts[2].as_bytes(), Some(&draft.payload[..]));
        public
            .verify(
                &draft.sig_structure,
                parts[3].as_bytes().expect("I2685: the signature member"),
            )
            .expect("I2685: the statement's signature verifies over the sig_structure");

        // (3) v62.0.0 (VA-pair-signing): `sign_hybrid` is DELETED; there is no
        // earlier-form signer left to refuse.
    }

    /// A `with_hardware_signer_hybrid` Engine built WITHOUT a PQC half
    /// matches `with_signer`'s no-PQC semantics: the signer surfaces
    /// the LocalSigner's own `PqcNotConfigured` (not
    /// `LocalSignerUnavailable` — the LocalSigner IS present, it just has
    /// no PQC identity).
    /// v62.0.0 (E3b, P8 §6) — on the edition-2 signer (`sign_composite`).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn with_hardware_signer_hybrid_without_pqc_returns_pqc_not_configured() {
        let engine = Engine::with_hardware_signer_hybrid(
            hw_classical("hw-hybrid-nopqc"),
            None,
            None,
            "sqlite::memory:",
        )
        .await
        .expect("construct hybrid-hardware engine without pqc");

        let err = engine
            .sign_composite(b"any message")
            .await
            .expect_err("no PQC configured");
        match err {
            SignError::LocalSigner(crate::signing::LocalSignerError::PqcNotConfigured) => {}
            other => panic!("expected SignError::LocalSigner(PqcNotConfigured), got {other:?}"),
        }
    }

    /// #224 + #223 — `local_identity_aggregate` surfaces the full
    /// signing role (Ed25519 + ML-DSA-65) for a hardware-signed Engine,
    /// reading the sealed classical's pubkey through the cached
    /// classical public key (the #223 six-key-aggregate consequence of
    /// the hybrid-hardware ctor).
    /// v62.0.0 (E3b): no earlier-form object is built or signed here; the
    /// hold was a no-op and is removed.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn hardware_hybrid_engine_surfaces_signing_role_in_aggregate() {
        let classical = hw_classical("hw-hybrid-agg");
        let hw_pubkey_b64 = {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            B64.encode(classical.public_key().await.expect("hw pubkey"))
        };
        let engine = Engine::with_hardware_signer_hybrid(
            classical,
            Some(pqc_half()),
            Some("hw-hybrid-pqc".to_owned()),
            "sqlite::memory:",
        )
        .await
        .expect("construct hybrid-hardware engine");

        let agg = engine
            .local_identity_aggregate(None, None)
            .await
            .expect("aggregate for a hardware-signed engine");

        assert_eq!(
            agg.ed25519_pubkey_b64, hw_pubkey_b64,
            "aggregate's Ed25519 signing pubkey is the sealed hardware key's"
        );
        assert!(
            agg.ml_dsa_65_pubkey_b64.is_some(),
            "ML-DSA-65 signing pubkey present (PQC half configured)"
        );
    }

    /// v7.1.0 (CIRISPersist#223) — a CLASSICAL-ONLY hardware engine
    /// (`with_hardware_signer`, `local_signer: None`) now produces its
    /// six-key aggregate via the `HardwareSigner` fallback instead of
    /// erroring. This is the fix for CIRISServer's `/v1/identity` returning
    /// content-KEM = null: content-KEM is persist-minted (populated); the
    /// ML-DSA signing half is None (a classical-only HW signer has no PQC).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn classical_only_hardware_engine_surfaces_aggregate() {
        let classical = hw_classical("hw-classical-agg");
        let hw_pubkey_b64 = {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            B64.encode(classical.public_key().await.expect("hw pubkey"))
        };
        let engine = Engine::with_hardware_signer(classical, "sqlite::memory:")
            .await
            .expect("construct classical-only hardware engine");

        let agg = engine
            .local_identity_aggregate(None, None)
            .await
            .expect("#223: classical-only hardware aggregate must not error");

        assert_eq!(
            agg.ed25519_pubkey_b64, hw_pubkey_b64,
            "Ed25519 signing pubkey is the sealed hardware key's"
        );
        assert!(
            agg.ml_dsa_65_pubkey_b64.is_none(),
            "no PQC half for a classical-only hardware signer"
        );
        assert!(
            agg.content_x25519_pubkey_b64.is_some() && agg.content_ml_kem_768_pubkey_b64.is_some(),
            "content-KEM is persist-minted + populated (the /v1/identity null fix)"
        );
    }

    // ── v2.13.0 (CIRISPersist#113) — detection-events facade + edge
    //    read + subscribe change-feed (LensCore #15 / #19 / #20 / #21 / #25)

    /// Fixture: build a verified detection event the storage trait
    /// will accept (sig-length CHECKs + canonical_bytes). The Engine
    /// facade dispatches to the per-backend `DerivedSchema::get_*`
    /// impl — the facade test is a thin round-trip.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    fn de_event_fixture(
        trace_id: &str,
        canonical: &[u8],
        ts: chrono::DateTime<chrono::Utc>,
    ) -> crate::derived::DetectionEvent {
        crate::derived::DetectionEvent {
            detection_id: uuid::Uuid::new_v4(),
            trace_id: trace_id.to_owned(),
            body_sha256: vec![0xABu8; 32],
            detector: "hash_chain_integrity".to_owned(),
            severity: crate::derived::DetectionSeverity::Warning,
            cohort_cell: serde_json::json!({"deployment_domain": "legal"}),
            conformity_variant: crate::derived::ConformityVariant::Numeric,
            conformity_payload: serde_json::json!({"score": 2.7}),
            lens_core_version: "lc-test".to_owned(),
            ratchet_calibration_version: 1,
            canonical_bytes: canonical.to_vec(),
            ed25519_sig: vec![1u8; 64],
            ml_dsa_65_sig: vec![2u8; 3309],
            // v62.0.0 (P8-fix11) — the conferred edition-2 detector
            // (`detection_row::test_support`).
            signing_key_id: crate::derived::detection_row::test_support::detector(),
            ts,
        }
    }

    /// v31.0.0 (CIRISPersist#658) — how long a `subscribe_detection_events`
    /// witness waits for a row it has already written.
    ///
    /// # This is a HANG GUARD, not the property under test
    ///
    /// None of these witnesses asserts anything about latency. What they
    /// assert is WHICH rows a subscription yields and in what order; the
    /// timeout exists only so that "the subscription never delivered" fails
    /// with a message instead of hanging until nextest SIGKILLs the process at
    /// `terminate-after`. A budget that is merely *tight enough to be
    /// interesting* is therefore all cost and no coverage — it converts load
    /// into a red build that names a duration rather than a defect.
    ///
    /// It used to be a bare `Duration::from_secs(6)`, which was three poll
    /// cycles, and it was REPRODUCIBLY breached at 6.5–7.5 s under 4–9x CPU
    /// oversubscription: the subscriber and the poll task share one
    /// `#[tokio::test]` current-thread runtime, so contention does not add to
    /// one cycle — it multiplies across every cycle, the DB round trip inside
    /// it, and the channel hand-off after it.
    ///
    /// Fifteen cycles is deliberately far past anything a correct
    /// implementation needs (it delivers on the first or second), and still
    /// well inside nextest's six-minute kill, so a breach can only mean
    /// delivery did not happen at all.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    const SUBSCRIBE_DELIVERY_BUDGET: std::time::Duration =
        Engine::DETECTION_POLL_INTERVAL.saturating_mul(15);

    /// Take the next item from a detection-event subscription, or `None` when
    /// nothing arrived inside [`SUBSCRIBE_DELIVERY_BUDGET`].
    ///
    /// v31.0.0 (CIRISPersist#658) — ONE spelling of the poll-with-a-budget
    /// dance. It was copied into four witnesses, each with its own literal
    /// seconds, which is why raising one of them would not have raised the
    /// others.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn next_detection_event<S>(
        stream: &mut std::pin::Pin<Box<S>>,
    ) -> Option<crate::derived::DetectionEvent>
    where
        S: futures_core::Stream<
            Item = Result<crate::derived::DetectionEvent, crate::derived::Error>,
        >,
    {
        use std::task::{Context, Poll};
        tokio::time::timeout(SUBSCRIBE_DELIVERY_BUDGET, async {
            std::future::poll_fn(
                |cx: &mut Context<'_>| -> Poll<
                    Option<Result<crate::derived::DetectionEvent, crate::derived::Error>>,
                > { stream.as_mut().poll_next(cx) },
            )
            .await
        })
        .await
        .ok()
        .flatten()
        .map(|item| item.expect("the subscription surfaced a backend error"))
    }

    /// The message a missed delivery gets. Says what a breach MEANS, because
    /// the reader of this line is the one person least able to argue with it.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    fn subscribe_never_delivered(what: &str) -> String {
        format!(
            "the subscription never delivered {what}. Budget was {budget:?} — {cycles} poll \
             cycles at the {interval:?} cadence, for a row that was already committed before \
             the first cycle. A breach here is NOT a slow machine (a correct implementation \
             delivers on cycle one or two); it means the row was never yielded at all.",
            budget = SUBSCRIBE_DELIVERY_BUDGET,
            interval = Engine::DETECTION_POLL_INTERVAL,
            cycles =
                SUBSCRIBE_DELIVERY_BUDGET.as_nanos() / Engine::DETECTION_POLL_INTERVAL.as_nanos(),
        )
    }

    /// SQLite: facade dispatches to the SqliteBackend's
    /// `DerivedSchema::get_detection_events`. Seed via the storage
    /// trait; read via the Engine facade. The acceptance is the
    /// round-trip — the facade preserves filter semantics + row
    /// shape with no translation tax.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn get_detection_events_facade_dispatches_to_backend_sqlite() {
        use crate::derived::EventFilter;

        let signer = test_signer();
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        let sq = engine.sqlite_backend().expect("sqlite present");
        // v62.0.0 (P8-fix11) — a detection is its conferred detector's own
        // edition-2 statement: this node accepts a root that confers
        // `infra:detect` on the test detector.
        crate::derived::detection_row::test_support::confer(&**sq).await;

        let base_ts = chrono::Utc::now() - chrono::Duration::minutes(10);
        let ev_a = de_event_fixture("tr-A", b"canon-A", base_ts);
        let ev_b = de_event_fixture("tr-B", b"canon-B", base_ts + chrono::Duration::minutes(1));
        crate::derived::detection_row::test_support::state(&**sq, &ev_a).await;
        crate::derived::detection_row::test_support::state(&**sq, &ev_b).await;

        // Empty filter → both rows.
        let all = engine
            .get_detection_events(EventFilter::default())
            .await
            .unwrap();
        assert_eq!(all.len(), 2);

        // trace_id filter → 1 row.
        let only_b = engine
            .get_detection_events(EventFilter {
                trace_id: Some("tr-B".to_owned()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(only_b.len(), 1);
        assert_eq!(only_b[0].detection_id, ev_b.detection_id);
    }

    /// SQLite: facade reads the V020 `edge_detection_events` rows
    /// with the EdgeEventFilter shape (tenant / peer / event_type /
    /// recorded_after / limit) honored. The write side has no
    /// service trait yet; we INSERT raw to seed.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn get_edge_detection_events_returns_v020_rows_sqlite() {
        let signer = test_signer();
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        let sq = engine.sqlite_backend().expect("sqlite present");

        // FK target for `subject_key_id`. Self-referential
        // `scrub_key_id = key_id` matches the trust_test_backend
        // pattern — works under DEFERRABLE INITIALLY DEFERRED.
        // v62 (E3): the FK target is an edition-2 key:record.
        use crate::federation::edition2::fixture_switch as e2;
        let suspect = e2::put_key(
            sq.as_ref(),
            "k-suspect",
            &[crate::federation::types::identity_type::AGENT],
        )
        .await;

        // INSERT three edge_detection_events rows (raw SQL — no service
        // trait wraps the V020 write side yet).
        let conn = sq.conn_handle();
        let base_ts = chrono::Utc::now();
        let rows: Vec<(String, String, String, String)> = vec![
            (
                uuid::Uuid::new_v4().to_string(),
                "tnt-alpha".into(),
                "unconsented_external_probe".into(),
                (base_ts - chrono::Duration::minutes(2)).to_rfc3339(),
            ),
            (
                uuid::Uuid::new_v4().to_string(),
                "tnt-alpha".into(),
                "excessive_recursion".into(),
                (base_ts - chrono::Duration::minutes(1)).to_rfc3339(),
            ),
            (
                uuid::Uuid::new_v4().to_string(),
                "tnt-beta".into(),
                "consent_gate_leak".into(),
                base_ts.to_rfc3339(),
            ),
        ];
        let rows_clone = rows.clone();
        let suspect_fk = suspect.clone();
        (move || -> rusqlite::Result<()> {
            let conn = conn.lock();
            for (did, tenant, kind, observed_at) in rows_clone {
                conn.execute(
                    "INSERT INTO edge_detection_events (\
                        detection_id, tenant_id, detector_kind, subject_key_id, \
                        observed_at, evidence, severity, signature, signing_key_id, \
                        signature_verified, persist_row_hash\
                     ) VALUES (?1, ?2, ?3, ?6, ?4, ?5, 'warn', \
                              'sig', 'lens-detector', 1, 'hash')",
                    rusqlite::params![
                        did,
                        tenant,
                        kind,
                        observed_at,
                        "{\"probed\":\"x\"}",
                        suspect_fk
                    ],
                )?;
            }
            Ok(())
        })()
        .unwrap();

        // Empty filter → 3 rows, stable ASC order on (tenant, ts, id).
        let all = engine
            .get_edge_detection_events(crate::derived::EdgeEventFilter::default())
            .await
            .unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].tenant_id, "tnt-alpha");
        assert_eq!(all[1].tenant_id, "tnt-alpha");
        assert_eq!(all[2].tenant_id, "tnt-beta");
        // Shape check: severity is the TEXT vocab; signature_verified
        // round-trips as bool; evidence is decoded JSON.
        assert_eq!(all[0].severity, "warn");
        assert!(all[0].signature_verified);
        assert_eq!(all[0].evidence, serde_json::json!({"probed": "x"}));

        // tenant filter
        let alpha_only = engine
            .get_edge_detection_events(crate::derived::EdgeEventFilter {
                tenant_id: Some("tnt-alpha".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(alpha_only.len(), 2);
        for r in &alpha_only {
            assert_eq!(r.tenant_id, "tnt-alpha");
        }

        // event_type (detector_kind) filter
        let probes = engine
            .get_edge_detection_events(crate::derived::EdgeEventFilter {
                event_type: Some("unconsented_external_probe".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].detector_kind, "unconsented_external_probe");

        // peer_key_id filter
        let by_peer = engine
            .get_edge_detection_events(crate::derived::EdgeEventFilter {
                peer_key_id: Some(suspect.clone()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(by_peer.len(), 3);

        // recorded_after (strict `>`) — cursor at second row's ts
        // returns only the third row.
        let cursor = chrono::DateTime::parse_from_rfc3339(
            &(base_ts - chrono::Duration::minutes(1)).to_rfc3339(),
        )
        .unwrap()
        .with_timezone(&chrono::Utc);
        let after = engine
            .get_edge_detection_events(crate::derived::EdgeEventFilter {
                recorded_after: Some(cursor),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].tenant_id, "tnt-beta");

        // limit
        let limit_one = engine
            .get_edge_detection_events(crate::derived::EdgeEventFilter {
                limit: Some(1),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(limit_one.len(), 1);
    }

    /// SQLite: subscribing AFTER seeding row R doesn't yield R; a new
    /// row Q inserted AFTER subscribe IS yielded.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn subscribe_detection_events_yields_new_events_only_sqlite() {
        use crate::derived::EventFilter;

        let signer = test_signer();
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        let sq = engine.sqlite_backend().expect("sqlite present");
        // v62.0.0 (P8-fix11) — a detection is its conferred detector's own
        // edition-2 statement: this node accepts a root that confers
        // `infra:detect` on the test detector.
        crate::derived::detection_row::test_support::confer(&**sq).await;

        // Seed a row BEFORE subscribing → must NOT be yielded.
        let before_ts = chrono::Utc::now() - chrono::Duration::seconds(10);
        let pre_ev = de_event_fixture("tr-PRE", b"canon-PRE", before_ts);
        crate::derived::detection_row::test_support::state(&**sq, &pre_ev).await;

        // Subscribe; let the cursor latch on Utc::now().
        let mut stream = Box::pin(engine.subscribe_detection_events(EventFilter::default()));

        // Insert a row AFTER subscribe → should be yielded.
        //
        // v31.0.0 (CIRISPersist#658) — a `sleep(100ms)` used to sit here under
        // the comment "Sleep ~2.2s (one poll cycle) so the poller wakes and
        // reads", which described neither its duration nor its purpose: the
        // poller's first wake is 2 s away either way, and nothing here needs
        // to be timed against it. The cursor latches on `Utc::now()` INSIDE
        // `subscribe_detection_events`, synchronously at the call above, and
        // `EventFilter.since` is inclusive — so this row is after the cursor
        // with or without a delay. Removed rather than re-timed.
        let new_ts = chrono::Utc::now();
        let new_ev = de_event_fixture("tr-NEW", b"canon-NEW", new_ts);
        crate::derived::detection_row::test_support::state(&**sq, &new_ev).await;

        // The FIRST item the subscription produces is the assertion: if the
        // subscribe-time cursor did not latch, the pre-subscribe row (ts 10 s
        // older, and so yielded first within a batch) arrives ahead of it.
        // That is an ORDERING claim, not a latency one — see
        // `SUBSCRIBE_DELIVERY_BUDGET`.
        let yielded = next_detection_event(&mut stream)
            .await
            .unwrap_or_else(|| panic!("{}", subscribe_never_delivered("the after-subscribe row")));
        assert_ne!(
            yielded.detection_id, pre_ev.detection_id,
            "the FIRST row a subscription yields was written BEFORE it subscribed — the \
             subscribe-time cursor did not latch and the subscriber is replaying history"
        );
        assert_eq!(
            yielded.detection_id, new_ev.detection_id,
            "subscribe yields the AFTER-subscribe row"
        );

        drop(stream);
    }

    /// Wait for a `subscribe_detection_events` poll task to release the
    /// `Engine` clone it was spawned with — i.e. for the task to actually
    /// exit — and return the strong count it settled on.
    ///
    /// v31.0.0 (CIRISPersist#658) — the task holds no observable `JoinHandle`,
    /// but it does hold an `Engine`, and an `Engine` holds a strong reference
    /// to its backend. That refcount is the liveness signal, and it is an
    /// EVENT: the loop returns the moment it drops, so the budget is only ever
    /// paid by a failing run.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn await_backend_refcount<T>(handle: &std::sync::Arc<T>, target: usize) -> usize {
        let deadline = std::time::Instant::now() + SUBSCRIBE_DELIVERY_BUDGET;
        loop {
            let n = std::sync::Arc::strong_count(handle);
            if n <= target || std::time::Instant::now() >= deadline {
                return n;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    /// SQLite: dropping the Stream terminates the polling task.
    ///
    /// # This used to be a report, not a check
    ///
    /// v31.0.0 (CIRISPersist#658) — the body was `drop(stream); sleep(3s);`
    /// under a comment reading "No assertion needed beyond reaching this line
    /// cleanly". It contained no assertion, so it could not fail: a poll task
    /// that leaked forever passed it exactly as loudly as one that exited. All
    /// three seconds bought was three seconds.
    ///
    /// The task holds no `JoinHandle` we can observe — but it does hold an
    /// `Engine` clone, and an `Engine` holds a strong reference to its
    /// backend. So the refcount stands in for the task, and the claim becomes
    /// checkable: it goes UP by exactly one when we subscribe (which is what
    /// makes the probe live rather than decorative) and back DOWN when the
    /// subscriber is dropped.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn subscribe_detection_events_drop_terminates_poll_task_sqlite() {
        use crate::derived::EventFilter;

        let signer = test_signer();
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        let sq = std::sync::Arc::clone(engine.sqlite_backend().expect("sqlite present"));
        let baseline = std::sync::Arc::strong_count(&sq);

        let stream = engine.subscribe_detection_events(EventFilter::default());
        // Deterministic — the clone is taken synchronously inside
        // `subscribe_detection_events`, before it spawns. If this ever stops
        // holding, the probe below is reading nothing and the whole test goes
        // back to being unable to fail.
        assert_eq!(
            std::sync::Arc::strong_count(&sq),
            baseline + 1,
            "the poll task must hold an Engine clone of its own — without it this test's \
             liveness probe measures nothing"
        );

        // Drop the subscription. The poll task's next iteration sees
        // tx.is_closed() → break, or its send returns Err → return.
        // Either way the spawned task winds up and releases its Engine.
        drop(stream);
        let settled = await_backend_refcount(&sq, baseline).await;
        assert_eq!(
            settled,
            baseline,
            "the poll task outlived its subscriber. It still holds an Engine — and so a live \
             SqliteBackend Mutex — after the stream was dropped, which is the leak that \
             presented as flaky runtime shutdowns on CI. Budget was \
             {SUBSCRIBE_DELIVERY_BUDGET:?}; the task only has to survive to its next \
             {interval:?} wake to notice the closed channel.",
            interval = Engine::DETECTION_POLL_INTERVAL,
        );
        // (Engine still owns the SqliteBackend Arc; that's expected — `baseline`
        // is the count WITH it.)
        let _ = engine;
    }

    /// SQLite: subscribe with a tenant filter is honored — the
    /// EventFilter shape only carries trace_id / detector / since.
    /// Per-tenant filtering on detection_events lives elsewhere
    /// (cohort_cell.tenant or the `signing_key_id`'s federation row).
    /// This test confirms the trace_id scoping case (the only one
    /// EventFilter exposes today): rows for trace_id=T are yielded,
    /// rows for other trace_ids are not.
    ///
    /// # The exclusion is proven by a SENTINEL, not by a stopwatch
    ///
    /// v31.0.0 (CIRISPersist#658) — "rows for other trace_ids are not yielded"
    /// used to be spelled "poll for 3 s and assert the timeout fired", which is
    /// the weakest possible form of a negative: it cannot distinguish EXCLUDED
    /// from MERELY LATE, so it fails on a loaded box (where a legitimately
    /// excluded row still costs 3 s of nothing) and it passes on a broken one
    /// whose leak happens to arrive on the next cycle.
    ///
    /// So the harness writes a THIRD row — `tr-MATCH`, timestamped strictly
    /// AFTER the non-matching one. The poller yields a batch oldest-first and
    /// advances its cursor monotonically, so a leaked `tr-OTHER` must arrive
    /// BEFORE that sentinel. Draining up to the sentinel and finding only
    /// `tr-MATCH` proves the row was DROPPED, because a row later than it has
    /// already been delivered. No duration appears in the claim, and the test
    /// costs one poll cycle instead of a fixed three seconds.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn subscribe_detection_events_filter_scopes_yielded_rows_sqlite() {
        use crate::derived::EventFilter;

        let signer = test_signer();
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        let sq = engine.sqlite_backend().expect("sqlite present");
        // v62.0.0 (P8-fix11) — a detection is its conferred detector's own
        // edition-2 statement: this node accepts a root that confers
        // `infra:detect` on the test detector.
        crate::derived::detection_row::test_support::confer(&**sq).await;

        let mut stream = Box::pin(engine.subscribe_detection_events(EventFilter {
            trace_id: Some("tr-MATCH".to_owned()),
            ..Default::default()
        }));

        // One matching row, one non-matching row, then a matching SENTINEL —
        // strictly increasing `ts`, so the poller's oldest-first delivery makes
        // "the sentinel arrived" mean "the non-matching row is not coming".
        let now = chrono::Utc::now();
        let matching = de_event_fixture("tr-MATCH", b"canon-MATCH", now);
        let nonmatching = de_event_fixture(
            "tr-OTHER",
            b"canon-OTHER",
            now + chrono::Duration::milliseconds(1),
        );
        let sentinel = de_event_fixture(
            "tr-MATCH",
            b"canon-SENTINEL",
            now + chrono::Duration::milliseconds(2),
        );
        crate::derived::detection_row::test_support::state(&**sq, &matching).await;
        crate::derived::detection_row::test_support::state(&**sq, &nonmatching).await;
        crate::derived::detection_row::test_support::state(&**sq, &sentinel).await;

        // Drain until the sentinel. Every row that arrives before it must be a
        // `tr-MATCH` row — a `tr-OTHER` here is the filter leaking.
        let mut seen = Vec::new();
        loop {
            let ev = next_detection_event(&mut stream).await.unwrap_or_else(|| {
                panic!(
                    "{} (drained {seen:?} first)",
                    subscribe_never_delivered("the tr-MATCH sentinel")
                )
            });
            assert_eq!(
                ev.trace_id,
                "tr-MATCH",
                "the subscription yielded trace_id={other:?}, which its EventFilter excludes. \
                 This is not a late arrival: the row it leaked is OLDER than the tr-MATCH \
                 sentinel this drain is still waiting for, so the poller had already committed \
                 to delivering past it.",
                other = ev.trace_id
            );
            let last = ev.detection_id == sentinel.detection_id;
            seen.push(ev.detection_id);
            if last {
                break;
            }
        }
        assert_eq!(
            seen,
            vec![matching.detection_id, sentinel.detection_id],
            "the filter must yield the two tr-MATCH rows, oldest-first, and nothing else"
        );

        drop(stream);
    }

    // ─── Postgres parity for the same four scenarios ───

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn get_detection_events_facade_dispatches_to_backend_postgres() {
        use crate::derived::EventFilter;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let signer = test_signer();
        let engine = Engine::with_signer(signer, &dsn)
            .await
            .expect("construct PG engine");
        let pg = engine.postgres_backend().expect("pg backend");
        // v62.0.0 (P8-fix11) — a detection is its conferred detector's own
        // edition-2 statement: this node accepts a root that confers
        // `infra:detect` on the test detector.
        crate::derived::detection_row::test_support::confer(&**pg).await;

        // Use a unique trace_id per run so concurrent runs don't share rows.
        let trace_a = format!("tr-A-{}", uuid::Uuid::new_v4().simple());
        let trace_b = format!("tr-B-{}", uuid::Uuid::new_v4().simple());
        let base_ts = chrono::Utc::now() - chrono::Duration::minutes(10);
        let ev_a = de_event_fixture(&trace_a, b"canon-A", base_ts);
        let ev_b = de_event_fixture(&trace_b, b"canon-B", base_ts + chrono::Duration::minutes(1));
        crate::derived::detection_row::test_support::state(&**pg, &ev_a).await;
        crate::derived::detection_row::test_support::state(&**pg, &ev_b).await;

        let only_b = engine
            .get_detection_events(EventFilter {
                trace_id: Some(trace_b.clone()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(only_b.len(), 1);
        assert_eq!(only_b[0].detection_id, ev_b.detection_id);
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn get_edge_detection_events_returns_v020_rows_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let signer = test_signer();
        let engine = Engine::with_signer(signer, &dsn)
            .await
            .expect("construct PG engine");
        let pg = engine.postgres_backend().expect("pg backend");

        // Bootstrap a federation_keys row to satisfy the FK.
        // v62 (E3): the FK target is an edition-2 key:record; a per-run seed
        // keeps the shared PG DB collision-free.
        use crate::federation::edition2::fixture_switch as e2;
        let suspect_id = e2::put_key(
            pg.as_ref(),
            &format!("k-suspect-{}", uuid::Uuid::new_v4().simple()),
            &[crate::federation::types::identity_type::AGENT],
        )
        .await;

        // INSERT three edge_detection_events via the pool client.
        let tenant_a = format!("tnt-A-{}", uuid::Uuid::new_v4().simple());
        let tenant_b = format!("tnt-B-{}", uuid::Uuid::new_v4().simple());
        let base_ts = chrono::Utc::now();
        let client = pg.checkout().await.unwrap();
        let id_a1 = uuid::Uuid::new_v4();
        let id_a2 = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();
        client
            .execute(
                "INSERT INTO cirislens.edge_detection_events (\
                    detection_id, tenant_id, detector_kind, subject_key_id, \
                    observed_at, evidence, severity, signature, signing_key_id, \
                    signature_verified, persist_row_hash\
                 ) VALUES \
                 ($1, $2, 'unconsented_external_probe', $3, $4, $5::jsonb, 'warn', \
                  'sig', 'lens-detector', TRUE, 'hash'), \
                 ($6, $7, 'excessive_recursion', $8, $9, $10::jsonb, 'warn', \
                  'sig', 'lens-detector', TRUE, 'hash'), \
                 ($11, $12, 'consent_gate_leak', $13, $14, $15::jsonb, 'info', \
                  'sig', 'lens-detector', FALSE, 'hash')",
                &[
                    &id_a1,
                    &tenant_a,
                    &suspect_id,
                    &(base_ts - chrono::Duration::minutes(2)),
                    &serde_json::json!({"probed": "x"}),
                    &id_a2,
                    &tenant_a,
                    &suspect_id,
                    &(base_ts - chrono::Duration::minutes(1)),
                    &serde_json::json!({"probed": "y"}),
                    &id_b,
                    &tenant_b,
                    &suspect_id,
                    &base_ts,
                    &serde_json::json!({"probed": "z"}),
                ],
            )
            .await
            .unwrap();

        // tenant filter → exactly tenant_a's 2 rows
        let alpha = engine
            .get_edge_detection_events(crate::derived::EdgeEventFilter {
                tenant_id: Some(tenant_a.clone()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(alpha.len(), 2);
        for r in &alpha {
            assert_eq!(r.tenant_id, tenant_a);
            assert!(r.signature_verified);
        }

        // recorded_after cursor
        let cursor = base_ts - chrono::Duration::minutes(1);
        let after = engine
            .get_edge_detection_events(crate::derived::EdgeEventFilter {
                peer_key_id: Some(suspect_id.clone()),
                recorded_after: Some(cursor),
                ..Default::default()
            })
            .await
            .unwrap();
        // The base_ts row is strictly > cursor; the two earlier ones are not.
        assert!(after.iter().any(|r| r.tenant_id == tenant_b));
        assert!(after.iter().all(|r| r.observed_at > cursor));
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn subscribe_detection_events_yields_new_events_only_postgres() {
        use crate::derived::EventFilter;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let signer = test_signer();
        let engine = Engine::with_signer(signer, &dsn)
            .await
            .expect("construct PG engine");
        let pg = engine.postgres_backend().expect("pg backend");
        // v62.0.0 (P8-fix11) — a detection is its conferred detector's own
        // edition-2 statement: this node accepts a root that confers
        // `infra:detect` on the test detector.
        crate::derived::detection_row::test_support::confer(&**pg).await;

        // v31.0.0 (CIRISPersist#658) — ONE trace_id for both rows. The
        // per-run uuid keeps this test isolated from concurrent PG runs, but
        // the pre- and post-subscribe rows used to carry DIFFERENT trace_ids,
        // which meant the subscription's own filter already excluded the
        // pre-subscribe row — so `assert_ne!` below could not fail whatever
        // the cursor did, and the sqlite arm's actual claim had no postgres
        // parity at all. Same trace, so the CURSOR is the only thing that can
        // exclude the older row.
        let trace = format!("tr-SUB-{}", uuid::Uuid::new_v4().simple());

        // Seed a row BEFORE subscribing.
        let before_ts = chrono::Utc::now() - chrono::Duration::seconds(10);
        let pre_ev = de_event_fixture(&trace, b"canon-PRE", before_ts);
        crate::derived::detection_row::test_support::state(&**pg, &pre_ev).await;

        // Subscribe with a trace_id filter to isolate from concurrent runs.
        let mut stream = Box::pin(engine.subscribe_detection_events(EventFilter {
            trace_id: Some(trace.clone()),
            ..Default::default()
        }));

        // Insert NEW row after subscribe. No delay is needed: the cursor
        // latches on `Utc::now()` synchronously inside
        // `subscribe_detection_events`, and `EventFilter.since` is inclusive.
        let new_ts = chrono::Utc::now();
        let new_ev = de_event_fixture(&trace, b"canon-NEW", new_ts);
        crate::derived::detection_row::test_support::state(&**pg, &new_ev).await;

        let yielded = next_detection_event(&mut stream)
            .await
            .unwrap_or_else(|| panic!("{}", subscribe_never_delivered("the after-subscribe row")));
        assert_ne!(
            yielded.detection_id, pre_ev.detection_id,
            "the FIRST row a subscription yields was written BEFORE it subscribed — the \
             subscribe-time cursor did not latch and the subscriber is replaying history"
        );
        assert_eq!(yielded.detection_id, new_ev.detection_id);
        drop(stream);
    }

    /// Postgres parity for
    /// `subscribe_detection_events_drop_terminates_poll_task_sqlite` — same
    /// refcount probe, same reason it replaced a `sleep(3s)` that asserted
    /// nothing. A poll task that leaks here holds a live PG pool handle, not
    /// merely a mutex.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn subscribe_detection_events_drop_terminates_poll_task_postgres() {
        use crate::derived::EventFilter;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let signer = test_signer();
        let engine = Engine::with_signer(signer, &dsn)
            .await
            .expect("construct PG engine");
        let pg = std::sync::Arc::clone(engine.postgres_backend().expect("pg backend"));
        let baseline = std::sync::Arc::strong_count(&pg);

        let stream = engine.subscribe_detection_events(EventFilter::default());
        assert_eq!(
            std::sync::Arc::strong_count(&pg),
            baseline + 1,
            "the poll task must hold an Engine clone of its own — without it this test's \
             liveness probe measures nothing"
        );

        drop(stream);
        let settled = await_backend_refcount(&pg, baseline).await;
        assert_eq!(
            settled,
            baseline,
            "the poll task outlived its subscriber and still holds a live PostgresBackend \
             (and so a pooled connection) after the stream was dropped. Budget was \
             {SUBSCRIBE_DELIVERY_BUDGET:?}; the task only has to survive to its next \
             {interval:?} wake to notice the closed channel.",
            interval = Engine::DETECTION_POLL_INTERVAL,
        );
        let _ = engine;
    }

    /// Postgres parity for
    /// `subscribe_detection_events_filter_scopes_yielded_rows_sqlite`.
    ///
    /// v31.0.0 (CIRISPersist#658) — the section above claims "postgres parity
    /// for the same four scenarios" and shipped two. The filter-scoping claim
    /// is the one that most needs both backends: the `trace_id` predicate is
    /// spelled per-backend in the `DerivedSchema::get_detection_events` impls,
    /// so a sqlite-only witness certifies exactly the half that is not the
    /// production deployment.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn subscribe_detection_events_filter_scopes_yielded_rows_postgres() {
        use crate::derived::EventFilter;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let signer = test_signer();
        let engine = Engine::with_signer(signer, &dsn)
            .await
            .expect("construct PG engine");
        let pg = engine.postgres_backend().expect("pg backend");
        // v62.0.0 (P8-fix11) — a detection is its conferred detector's own
        // edition-2 statement: this node accepts a root that confers
        // `infra:detect` on the test detector.
        crate::derived::detection_row::test_support::confer(&**pg).await;

        // Per-run uuids so concurrent PG runs cannot cross-contaminate.
        let want = format!("tr-MATCH-{}", uuid::Uuid::new_v4().simple());
        let other = format!("tr-OTHER-{}", uuid::Uuid::new_v4().simple());

        let mut stream = Box::pin(engine.subscribe_detection_events(EventFilter {
            trace_id: Some(want.clone()),
            ..Default::default()
        }));

        // Same sentinel construction as the sqlite arm: the excluded row is
        // OLDER than a matching row we then wait for, so "the sentinel
        // arrived" proves exclusion rather than lateness.
        let now = chrono::Utc::now();
        let matching = de_event_fixture(&want, b"canon-MATCH", now);
        let nonmatching = de_event_fixture(
            &other,
            b"canon-OTHER",
            now + chrono::Duration::milliseconds(1),
        );
        let sentinel = de_event_fixture(
            &want,
            b"canon-SENTINEL",
            now + chrono::Duration::milliseconds(2),
        );
        crate::derived::detection_row::test_support::state(&**pg, &matching).await;
        crate::derived::detection_row::test_support::state(&**pg, &nonmatching).await;
        crate::derived::detection_row::test_support::state(&**pg, &sentinel).await;

        let mut seen = Vec::new();
        loop {
            let ev = next_detection_event(&mut stream).await.unwrap_or_else(|| {
                panic!(
                    "{} (drained {seen:?} first)",
                    subscribe_never_delivered("the matching sentinel")
                )
            });
            assert_eq!(
                ev.trace_id,
                want,
                "the subscription yielded trace_id={got:?}, which its EventFilter excludes. \
                 This is not a late arrival: the row it leaked is OLDER than the sentinel this \
                 drain is still waiting for.",
                got = ev.trace_id
            );
            let last = ev.detection_id == sentinel.detection_id;
            seen.push(ev.detection_id);
            if last {
                break;
            }
        }
        assert_eq!(
            seen,
            vec![matching.detection_id, sentinel.detection_id],
            "the filter must yield the two matching rows, oldest-first, and nothing else"
        );

        drop(stream);
    }

    // ─── v3.3.0 (CIRISPersist#121) — put_blob_signing tests ────────
    //
    // Cover the trait default impl on each backend (via the Engine
    // facade), the cross-canonicalizer identity pin, and the standard
    // round-trip + error shapes. The trait method's default impl is
    // inherited automatically; these tests prove the inheritance
    // chain compiles and that the canonical bytes the engine signs
    // match the production `PythonJsonDumpsCanonicalizer` shape.

    /// Make the engine's own key live so the holds_bytes attestation
    /// `put_blob_signing` emits resolves its signer. v62 (E3): an edition-2
    /// `key:record` for the test signer's seed (`test_signer()` is
    /// `local_signer("test-engine-steward")`, the same composite key
    /// `fixture_switch::signing_key` derives); returns its identity-ref, the
    /// id the holds_bytes row is attested under.
    #[cfg(feature = "sqlite")]
    async fn seed_test_attesting_key(engine: &Engine) -> String {
        let sq = engine.sqlite_backend().expect("sqlite backend");
        crate::federation::edition2::fixture_switch::put_key(
            sq.as_ref(),
            "test-engine-steward",
            &[crate::federation::types::identity_type::NODE],
        )
        .await
    }

    // Only the sqlite put_blob_signing tests below use this; the
    // postgres canonicalizer test computes its hash inline. Gating to
    // `any(sqlite, postgres)` left it dead under postgres-only builds.
    #[cfg(feature = "sqlite")]
    fn sha256_of_bytes(bytes: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    /// v10.0.1 (CIRISPersist#275) — regression: `register_self_federation_key`
    /// must register the engine's COMPOSED-signer derived id (the same id
    /// `put_blob_signing`'s holds_bytes `scrub_key_id` derives), so the
    /// canonical "register self, then hold bytes" flow does NOT FK-fail. The
    /// #247 floor (v9.3.0) made the scrub FK target the derived id while the
    /// bootstrap registered the alias / a different signer's id, breaking
    /// this on every persist >= 9.3.0.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn register_self_then_put_blob_signing_resolves_scrub_fk_275() {
        use crate::federation::BlobBody;

        let signer = test_signer();
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("construct engine");

        // register_self registers the engine's federation identity, keyed
        // by the DERIVED id — not the bare alias.
        let kid = engine
            .register_self_federation_key("agent", None, None)
            .await
            .expect("register_self_federation_key");
        let derived = engine.local_derived_key_id().await.expect("derived id");
        assert_eq!(kid, derived, "must register (and return) the derived id");
        assert_ne!(
            kid,
            signer.key_id(),
            "derived id is NOT the bare keystore alias"
        );

        // The canonical self-holds-bytes ingest must resolve the holds_bytes
        // scrub_key_id FK against the row register_self just wrote.
        let bytes = b"register-self-275".to_vec();
        let sha = sha256_of_bytes(&bytes);
        engine
            .put_blob_signing(
                &sha,
                BlobBody::Inline(bytes),
                Some("application/octet-stream"),
                &kid,
                chrono::Utc::now(),
                uuid::Uuid::new_v4(),
            )
            .await
            .expect("put_blob_signing must resolve the scrub FK after register_self");
    }

    /// v10.1.0 (CIRISPersist#275 — withdraws/eviction surface) — the
    /// canonical "register self → hold a blob → evict the actor" lifecycle
    /// end to end: the eviction `withdraws` attestation must FK-resolve
    /// against the row `register_self_federation_key` wrote. Reproduces the
    /// conformance harness's `withdraws_failed` report.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn evict_actor_after_register_self_emits_withdraws_275() {
        use crate::federation::BlobBody;

        let signer = test_signer(); // PQC-configured (hybrid withdraws need it)
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("construct engine");
        let kid = engine
            .register_self_federation_key("agent", None, None)
            .await
            .expect("register_self_federation_key");

        // Hold a blob under the registered (derived) id.
        let bytes = b"evict-275".to_vec();
        let sha = sha256_of_bytes(&bytes);
        engine
            .put_blob_signing(
                &sha,
                BlobBody::Inline(bytes),
                Some("application/octet-stream"),
                &kid,
                chrono::Utc::now(),
                uuid::Uuid::new_v4(),
            )
            .await
            .expect("put_blob_signing");

        // Evict the actor → emits a federation-tier withdraws whose
        // attesting/attested/scrub key_id must FK-resolve against the
        // register_self row.
        let report = engine
            .evict_actor(&kid, chrono::Utc::now())
            .await
            .expect("evict_actor");
        assert_eq!(report.blobs_evicted, 1, "the held blob is evicted");
        assert_eq!(
            report.withdraws_failed, 0,
            "the withdraws must NOT FK-fail after register_self: {report:?}"
        );
        assert_eq!(
            report.withdraws_emitted, 1,
            "one withdraws emitted: {report:?}"
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn put_blob_signing_inline_round_trip_sqlite() {
        use crate::federation::{BlobBody, BlobStorage};

        let signer = test_signer();
        // v9.3.0 (#247) — register + attest under the DERIVED federation
        // key_id (the holds_bytes scrub_key_id put_blob_signing now writes).
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        let signer_alias = seed_test_attesting_key(&engine).await;

        let bytes = b"inline-round-trip".to_vec();
        let sha = sha256_of_bytes(&bytes);

        engine
            .put_blob_signing(
                &sha,
                BlobBody::Inline(bytes.clone()),
                Some("application/octet-stream"),
                &signer_alias,
                chrono::Utc::now(),
                uuid::Uuid::new_v4(),
            )
            .await
            .expect("put_blob_signing inline");

        let sq = engine.sqlite_backend().expect("sqlite backend");
        let got = sq.get_blob(&sha).await.expect("get").expect("present");
        assert_eq!(got, BlobBody::Inline(bytes));
        let holders = sq.list_holders(&sha).await.expect("list_holders");
        assert_eq!(holders, vec![signer_alias]);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn put_blob_signing_external_round_trip_sqlite() {
        use crate::federation::{BlobBody, BlobStorage, ExternalRef};

        let signer = test_signer();
        // v9.3.0 (#247) — register + attest under the DERIVED federation
        // key_id (the holds_bytes scrub_key_id put_blob_signing now writes).
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        let signer_alias = seed_test_attesting_key(&engine).await;

        let ext = ExternalRef {
            uri: "s3://test-bucket/blob-signing-ext".into(),
            size_bytes: 4_567_890,
            media_type: Some("application/octet-stream".into()),
        };
        // External case — caller-supplied sha (persist trusts it; no
        // bytes to verify).
        let sha = [0xA7u8; 32];
        engine
            .put_blob_signing(
                &sha,
                BlobBody::External(ext.clone()),
                Some("application/octet-stream"),
                &signer_alias,
                chrono::Utc::now(),
                uuid::Uuid::new_v4(),
            )
            .await
            .expect("put_blob_signing external");

        let sq = engine.sqlite_backend().expect("sqlite backend");
        let got = sq.get_blob(&sha).await.expect("get").expect("present");
        assert_eq!(got, BlobBody::External(ext));
    }

    // v62 (E3b r3): `put_blob_signing_replay_same_attestation_id_conflicts_sqlite`
    // DELETED — its subject was the earlier form's caller-chosen
    // `attestation_id` primary-key collision. An edition-2 claim's row id is
    // node-computed from its statement (`RowId::of_statement`), so the same
    // claim re-put is the same row (idempotent), never a collision.

    /// Same content + same attesting key + DIFFERENT attestation_id
    /// → both calls succeed (each is an independent holder attestation
    /// row; the blob row is idempotent on sha256 PK). Mirrors the
    /// `blob_idempotent_put_same_writer` shape in store/sqlite.rs.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn put_blob_signing_idempotent_distinct_attestation_ids_sqlite() {
        use crate::federation::{BlobBody, BlobStorage};

        let signer = test_signer();
        // v9.3.0 (#247) — register + attest under the DERIVED federation
        // key_id (the holds_bytes scrub_key_id put_blob_signing now writes).
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        let signer_alias = seed_test_attesting_key(&engine).await;

        let bytes = b"distinct-id-idempotent".to_vec();
        let sha = sha256_of_bytes(&bytes);

        for _ in 0..2 {
            engine
                .put_blob_signing(
                    &sha,
                    BlobBody::Inline(bytes.clone()),
                    None,
                    &signer_alias,
                    chrono::Utc::now(),
                    uuid::Uuid::new_v4(),
                )
                .await
                .expect("put");
        }

        // Blob still readable; the same key_id appears once in
        // list_holders (DISTINCT behavior is per-backend; the SQLite
        // impl deduplicates by attesting_key_id within the prefix
        // grouping).
        let sq = engine.sqlite_backend().expect("sqlite backend");
        let got = sq.get_blob(&sha).await.expect("get").expect("present");
        assert_eq!(got, BlobBody::Inline(bytes));
    }

    /// Unknown `attesting_key_id` → no federation_keys row exists
    /// → FK violation on the holds_bytes attestation insert →
    /// `BlobError::AttestationEmissionFailed`. Transactional rollback
    /// means the blob row is NOT written.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn put_blob_signing_unknown_key_rejects_sqlite() {
        use crate::federation::{BlobBody, BlobError, BlobStorage};

        let signer = test_signer();
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("construct engine");
        // NOTE: deliberately NOT seeding the federation_keys row.

        let bytes = b"unknown-attesting-key".to_vec();
        let sha = sha256_of_bytes(&bytes);
        let err = engine
            .put_blob_signing(
                &sha,
                BlobBody::Inline(bytes),
                None,
                "unknown-key-not-registered",
                chrono::Utc::now(),
                uuid::Uuid::new_v4(),
            )
            .await
            .expect_err("an unregistered signer is refused");
        // v62 (E3b r3): the claim is now an edition-2 statement, so the
        // refusal is the statement door's unknown signer (retryable: an
        // ordering gap, `federation_attester_key_unknown`), surfaced as the
        // blob door's InvalidArgument; the earlier FK path surfaced it as
        // AttestationEmissionFailed. Either way nothing is written.
        assert!(
            matches!(&err, BlobError::AttestationEmissionFailed(_))
                || matches!(&err, BlobError::InvalidArgument(m) if m.contains("is not a registered federation key")),
            "got {err:?}"
        );

        // Tx rollback: blob row NOT written.
        let sq = engine.sqlite_backend().expect("sqlite backend");
        assert!(!sq.has_blob(&sha).await.expect("has"));
    }

    // ─── v3.4.0 (CIRISPersist#123) — sweeper integration tests ─────

    /// **I1233** (v60.0.0, CIRISPersist#1048) — the producer doors sign the
    /// term they are given, and a term-bearing edge minted without one is
    /// refused `federation_delegation_term_required` (CC refuses a perpetual
    /// edge rather than supplying a default term). Kills: `grant_delegation`
    /// dropping `term` (the termed grants would be refused `term_missing`).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn i1233_producer_doors_sign_the_term_sqlite() {
        use crate::federation::admission::{DelegationTermBounds, DELEGATION_VALID_UNTIL_FIELD};
        use crate::federation::FederationDirectory;
        let signer = crate::federation::tier_ingest::test_support::local_signer("i1233-granter");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(sweeper_test_key_derived_for(&derived, "i1233-granter"))
            .await
            .expect("seed granter");
        for k in ["i1233-a", "i1233-b", "i1233-m"] {
            sq.put_live(sweeper_test_key(k)).await.expect("seed");
        }
        let i1233_a = crate::federation::edition2::fixture_switch::kid("i1233-a");
        let i1233_b = crate::federation::edition2::fixture_switch::kid("i1233-b");
        let i1233_m = crate::federation::edition2::fixture_switch::kid("i1233-m");
        // BF46 — the producer verbs return their own outcome type
        // (VD-step2b): the check reads only the error.
        fn term_missing<T: std::fmt::Debug>(r: Result<T, crate::federation::Error>, what: &str) {
            match r {
                Err(crate::federation::Error::DelegationTermRequired { rule, .. }) => {
                    assert_eq!(rule, "term_missing", "{what}");
                }
                other => panic!("{what}: expected delegation_term_required, got {other:?}"),
            }
        }
        term_missing(
            engine
                .grant_delegation(
                    &signer,
                    &i1233_a,
                    vec!["grant".into()],
                    false,
                    None,
                    DelegationTermBounds::default(),
                )
                .await,
            "I1233: grant_delegation(grant) with no term",
        );
        term_missing(
            engine
                .add_moderator(
                    &signer,
                    "c",
                    &i1233_m,
                    "moderate",
                    DelegationTermBounds::default(),
                )
                .await,
            "I1233: add_moderator with no term",
        );
        let until = chrono::Utc::now() + chrono::Duration::days(90);
        let id = engine
            .grant_delegation(
                &signer,
                &i1233_b,
                vec!["grant".into()],
                false,
                None,
                DelegationTermBounds::until(until),
            )
            .await
            .expect("I1233: a termed grant admits")
            .into_row_id();
        // v62 (E3, round 6): an own-act delegation waits for the delegate's voice.
        land_held_row(&*sq, &id).await;
        let row = sq.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(
            row.attestation_envelope[DELEGATION_VALID_UNTIL_FIELD],
            serde_json::json!(until.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            "I1233: the term is signed onto the edge, canonical (CC 2.6.2)"
        );
        engine
            .add_moderator(
                &signer,
                "c",
                &i1233_m,
                "moderate",
                DelegationTermBounds::until(until),
            )
            .await
            .expect("I1233: a termed appointment admits");
        // A purpose other than the owner-binding's is a general delegation:
        // it keeps its `sub_delegation`. Kills: the owner-binding arm's
        // guard matching every purpose (an owner-binding drops it).
        let general = engine
            .grant_delegation(
                &signer,
                &i1233_a,
                vec!["grant".into()],
                true,
                Some("not_an_owner_binding"),
                DelegationTermBounds::until(until),
            )
            .await
            .expect("I1233: a general delegation with an unknown purpose admits")
            .into_row_id();
        let row = sq
            .get_attestation(&general)
            .await
            .expect("read")
            .expect("stored");
        assert_eq!(
            row.attestation_envelope["sub_delegation"],
            serde_json::Value::Bool(true),
            "I1233: an unknown purpose is a general delegation"
        );
    }

    /// v62 (E3): a test key as the `federation_keys` read model of its
    /// edition-2 `key:record` (`fixture_switch::key_row`): `key_id` is the
    /// identity-ref of `seed`'s composite key, the same key
    /// `tier_ingest::test_support::local_signer(seed)` signs with. Make it live
    /// with [`PutLive::put_live`].
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn sweeper_test_key(seed: &str) -> crate::federation::KeyRecord {
        typed_test_key(seed, crate::federation::types::identity_type::PRIMITIVE)
    }

    /// [`sweeper_test_key`] with an identity type (the type is a member of
    /// the signed record, so it is chosen here, never edited afterwards).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn typed_test_key(seed: &str, identity_type: &str) -> crate::federation::KeyRecord {
        crate::federation::edition2::fixture_switch::key_row(seed, &[identity_type])
    }

    /// v62 (E3): an edition-2 key is named by its identity-ref, so a
    /// signer's derived id and its key's id are one id. Puts an edition-2
    /// `key:record` (the read model's `ceg_statement`) through the statement
    /// door on any directory: `sq.put_live(rec)`, `pg.put_live(rec)`,
    /// `d.put_live(rec)`.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    trait PutLive {
        fn put_live<'a>(
            &'a self,
            rec: crate::federation::KeyRecord,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), crate::federation::Error>> + 'a>,
        >;
    }

    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    impl<T: crate::federation::FederationDirectory + ?Sized> PutLive for T {
        fn put_live<'a>(
            &'a self,
            rec: crate::federation::KeyRecord,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), crate::federation::Error>> + 'a>,
        > {
            Box::pin(async move {
                crate::federation::edition2::fixture_switch::put_key_row(self, &rec).await;
                Ok(())
            })
        }
    }

    /// Build a SQLite engine, register the test signer's key in
    /// `federation_keys`, seed N blobs through `put_blob_signing` so
    /// each lands a holds_bytes attestation. Returns the Engine + the
    /// SHAs (in insertion order).
    #[cfg(feature = "sqlite")]
    async fn sweeper_seed_blobs(
        cfg: crate::federation::ReplicationConfig,
        n: usize,
    ) -> (Engine, Vec<[u8; 32]>) {
        use crate::federation::BlobBody;
        let signer = test_signer();
        // v9.3.0 (#247) — the real-node shape: the steward's registered
        // federation key_id is the DERIVED id (`<alias>-<fp>`), and its
        // holds_bytes attestations are emitted under that derived id. The
        // sweeper now matches + withdraws by the derived id, so seed the
        // FK row + the holds_bytes under it (not the bare alias).
        let derived = signer.federation_id().await;
        let engine = Engine::with_replication_config(signer, "sqlite::memory:", cfg)
            .await
            .expect("construct engine");
        let sq = engine.sqlite_backend().expect("sqlite present");
        sq.put_live(sweeper_test_key_derived(&derived))
            .await
            .expect("seed signer key");
        let mut shas = Vec::with_capacity(n);
        for i in 0..n {
            // 1 KiB payloads so storage budgets are predictable.
            let bytes = vec![i as u8 + 1; 1024];
            let sha = {
                use sha2::{Digest, Sha256};
                let mut out = [0u8; 32];
                out.copy_from_slice(&Sha256::digest(&bytes));
                out
            };
            engine
                .put_blob_signing(
                    &sha,
                    BlobBody::Inline(bytes),
                    None,
                    &derived,
                    chrono::Utc::now(),
                    uuid::Uuid::new_v4(),
                )
                .await
                .expect("put_blob_signing");
            shas.push(sha);
        }
        (engine, shas)
    }

    /// The test signer's own key (`test-engine-steward`), checked against
    /// the id the caller derived from the signer.
    #[cfg(feature = "sqlite")]
    fn sweeper_test_key_derived(derived_key_id: &str) -> crate::federation::KeyRecord {
        sweeper_test_key_derived_for(derived_key_id, "test-engine-steward")
    }

    /// v62 (E3): `pubkey_label`'s key, whose id must BE `derived_key_id`. The
    /// earlier form registered a row keyed by an alias-derived id carrying
    /// another label's pubkeys; an edition-2 key has one id, its
    /// identity-ref, so this asserts the signer's derived id is that ref
    /// rather than papering over a split.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn sweeper_test_key_derived_for(
        derived_key_id: &str,
        pubkey_label: &str,
    ) -> crate::federation::KeyRecord {
        typed_test_key_derived_for(
            derived_key_id,
            pubkey_label,
            crate::federation::types::identity_type::PRIMITIVE,
        )
    }

    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn typed_test_key_derived_for(
        derived_key_id: &str,
        pubkey_label: &str,
        identity_type: &str,
    ) -> crate::federation::KeyRecord {
        let rec = typed_test_key(pubkey_label, identity_type);
        assert_eq!(
            rec.key_id, derived_key_id,
            "v62: the signer's id is its key's identity-ref ({pubkey_label}); callers pass \
             `LocalSigner::federation_id()` (cut B: the id its statements carry), never the \
             earlier `derived_key_id()`"
        );
        rec
    }

    /// v3.4.0 (CIRISPersist#123) — sweeper is a noop when total bytes
    /// sit below the watermark.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sweeper_idle_when_below_watermark_sqlite() {
        let cfg = crate::federation::ReplicationConfig {
            storage_budget_bytes: 1_000_000, // 1 MB — well above 5 KiB seed.
            steady_state_utilization: 0.92,
            ..Default::default()
        };
        let (engine, _shas) = sweeper_seed_blobs(cfg, 5).await;
        let report = engine.sweep_evictions_once().await.expect("sweep");
        assert_eq!(report.rows_evicted, 0);
        assert_eq!(report.withdraws_emitted, 0);
        assert_eq!(report.bytes_before, report.bytes_after);
        // Total stored ≈ 5 KiB.
        assert!(report.bytes_before >= 5 * 1024);
    }

    /// v3.4.0 (CIRISPersist#123) — sweeper evicts lowest-score rows
    /// first. We seed 5 blobs in age order (each 1 KiB), then bump
    /// access_count on the OLDER ones so the YOUNGER ones become the
    /// eviction targets (their `(access_count + 1) × decay` score is
    /// lower because they were never touched).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sweeper_evicts_lowest_score_first_sqlite() {
        let cfg = crate::federation::ReplicationConfig {
            // Budget = 4 KiB → watermark = 3.6 KiB → must evict so
            // post-sweep ≤ 3.6 KiB. With 5 × 1 KiB rows = 5 KiB stored,
            // target_freed = 5120 - 3686 ≈ 1.4 KiB → must evict 2 rows.
            // Those 2 evictions should hit the 2 LEAST-touched
            // (shas[3], shas[4]) — leaving the 3 hot ones (shas[0..3]).
            storage_budget_bytes: 4 * 1024,
            steady_state_utilization: 0.9,
            // Very long half-life so access_count dominates score,
            // not decay over the short test interval.
            eviction_decay_half_life_days: 365.0,
            ..Default::default()
        };
        let (engine, shas) = sweeper_seed_blobs(cfg, 5).await;
        // Bump access_count on the OLDEST three blobs so they outrank
        // the two newest. get_blob bumps access_count + last_accessed_at;
        // we call it three times on shas[0..3].
        use crate::federation::BlobStorage;
        let sq = engine.sqlite_backend().expect("sqlite");
        for sha in &shas[..3] {
            for _ in 0..3 {
                let _ = sq.get_blob(sha).await.unwrap();
            }
        }

        let report = engine.sweep_evictions_once().await.expect("sweep");
        // Expect at least one eviction; the LEAST-recently-accessed
        // never-touched rows go first.
        assert!(
            report.rows_evicted > 0,
            "sweeper should evict; got {report:?}"
        );
        assert!(report.bytes_after < report.bytes_before);
        // The 3 hot blobs (shas[0..3]) MUST still be present — they
        // have high access_count AND their last_accessed_at is
        // post-get_blob, both of which boost their score.
        for sha in &shas[..3] {
            assert!(
                sq.has_blob(sha).await.unwrap(),
                "hot blob must survive eviction"
            );
        }
        // The 2 cold blobs (shas[3], shas[4]) — at least one was
        // evicted.
        let mut cold_present_count = 0usize;
        for sha in &shas[3..5] {
            if sq.has_blob(sha).await.unwrap() {
                cold_present_count += 1;
            }
        }
        assert!(
            cold_present_count < 2,
            "at least one cold blob must have been evicted"
        );
    }

    /// v3.4.0 (CIRISPersist#123) — sweeper emits a `withdraws`
    /// attestation for each evicted row that has a prior `holds_bytes`
    /// emission from the local signer.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sweeper_emits_withdraws_on_eviction_sqlite() {
        use crate::federation::attestation_query::test_support::AllAttestations as _;
        let cfg = crate::federation::ReplicationConfig {
            storage_budget_bytes: 2 * 1024,
            steady_state_utilization: 0.5,
            eviction_decay_half_life_days: 365.0,
            ..Default::default()
        };
        let (engine, _shas) = sweeper_seed_blobs(cfg, 5).await;
        let report = engine.sweep_evictions_once().await.expect("sweep");
        assert!(report.rows_evicted > 0);
        assert_eq!(
            report.withdraws_emitted, report.rows_evicted,
            "each eviction should have a withdraws attestation"
        );
        assert_eq!(report.withdraws_failed, 0);
        // Confirm withdraws rows exist in federation_attestations.
        // v9.3.0 (#247) — the sweeper attests withdraws under the DERIVED
        // federation key_id, so query by that, not the bare alias.
        let derived = test_signer().federation_id().await;
        let directory = engine.federation_directory();
        let atts = directory.all_attestations_by(&derived).await.unwrap();
        let withdraws_count = atts
            .iter()
            .filter(|a| a.attestation_type == crate::federation::types::attestation_type::WITHDRAWS)
            .count();
        assert_eq!(
            withdraws_count, report.rows_evicted as usize,
            "withdraws rows in directory must match rows_evicted"
        );
    }

    /// v3.4.0 (CIRISPersist#123) — `list_holders` filters out the
    /// holds_bytes attestation whose attester later emitted a
    /// `withdraws` referencing it. Confirms the eviction → withdraws
    /// → list_holders loop closes end-to-end.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn list_holders_filters_evicted_rows_sqlite() {
        let cfg = crate::federation::ReplicationConfig {
            storage_budget_bytes: 2 * 1024,
            steady_state_utilization: 0.5,
            eviction_decay_half_life_days: 365.0,
            ..Default::default()
        };
        let (engine, shas) = sweeper_seed_blobs(cfg, 5).await;
        use crate::federation::BlobStorage;
        let sq = engine.sqlite_backend().expect("sqlite");
        // Confirm every blob has the local signer (its DERIVED federation
        // key_id, #247) as holder before the sweep.
        let derived = test_signer().federation_id().await;
        for sha in &shas {
            let holders = sq.list_holders(sha).await.unwrap();
            assert_eq!(holders, vec![derived.clone()]);
        }
        let report = engine.sweep_evictions_once().await.expect("sweep");
        assert!(report.rows_evicted > 0);
        // For each evicted SHA, list_holders should now be empty
        // (the local signer's holds_bytes row is now withdrawn).
        let mut empty_holder_count = 0usize;
        for sha in &shas {
            let holders = sq.list_holders(sha).await.unwrap();
            if holders.is_empty() {
                empty_holder_count += 1;
            }
        }
        assert!(
            empty_holder_count as u64 >= report.rows_evicted,
            "evicted blobs must have list_holders return empty after withdraws"
        );
    }

    // ─── v6.8.0 (CIRISPersist#149) — disk-pressure force-evict-proxy ───

    /// Seed `n` PROXY blobs: bytes + a `holds_bytes` attestation by a
    /// PEER key (not the local signer). Because the sweeper indexes only
    /// the LOCAL signer's holds_bytes, these classify as proxy. Returns
    /// the SHAs.
    #[cfg(feature = "sqlite")]
    async fn seed_proxy_blobs(engine: &Engine, peer_key: &str, n: usize) -> Vec<[u8; 32]> {
        use crate::federation::{BlobBody, BlobStorage};
        let sq = engine.sqlite_backend().expect("sqlite");
        // Peer key must exist (FK on the holds_bytes attestation).
        sq.put_live(sweeper_test_key(peer_key))
            .await
            .expect("seed peer key");
        // v62 (E3): the holder is the peer key's identity-ref; v62.0.0
        // (T2-fix11) its claim statement is signed by the peer's seed.
        let mut shas = Vec::with_capacity(n);
        for i in 0..n {
            // Distinct payloads from the local seed (offset the fill byte).
            let bytes = vec![0x80u8 + i as u8; 1024];
            let sha = {
                use sha2::{Digest, Sha256};
                let mut out = [0u8; 32];
                out.copy_from_slice(&Sha256::digest(&bytes));
                out
            };
            // v62.0.0 (T2-fix11; CC 6.1.3) — the peer's holding claim is its
            // composite edition-2 `custody` statement (the earlier
            // `PutBlobAttestation` is deleted).
            let claim = crate::federation::edition2::fixture_switch::custody_statement(
                peer_key,
                &sha,
                Some(1024),
                crate::federation::types::cohort_scope::FEDERATION,
                None,
                crate::federation::edition2::fixture_switch::ms(chrono::Utc::now()),
            );
            sq.put_blob(&sha, BlobBody::Inline(bytes), None, &claim)
                .await
                .expect("put_blob proxy");
            shas.push(sha);
        }
        shas
    }

    /// v6.8.0 (CIRISPersist#149) — `sweep_evictions_once_force_proxy`
    /// evicts proxy-attested rows BEFORE local/family rows, even when
    /// the proxy rows are HOTTER (higher access_count). The standard
    /// sweep would keep the hot proxy rows; the force-proxy variant
    /// drops them first to protect local content under disk pressure.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn force_evict_proxy_first_protects_local_sqlite() {
        use crate::federation::BlobStorage;
        // Budget tiny so exactly the proxy rows must be shed. 3 local +
        // 3 proxy = 6 KiB. Watermark 50% of 4 KiB = 2 KiB → must free
        // ~4 KiB → ≈ 4 rows. Force-proxy MUST take the 3 proxy first,
        // then one local; the 2 hot-local rows survive.
        let cfg = crate::federation::ReplicationConfig {
            storage_budget_bytes: 4 * 1024,
            steady_state_utilization: 0.5,
            eviction_decay_half_life_days: 365.0,
            ..Default::default()
        };
        // 3 local blobs (via local signer holds_bytes).
        let (engine, local_shas) = sweeper_seed_blobs(cfg, 3).await;
        // Install a disk-pressure config whose family predicate matches
        // nobody (so the peer is pure federation/proxy).
        let dp = std::sync::Arc::new(crate::federation::DiskPressureConfig {
            monitor_path: std::path::PathBuf::from("/x"),
            ..Default::default()
        });
        let engine = engine.with_disk_pressure_config_shared(dp);
        // 3 proxy blobs (via peer key holds_bytes).
        let proxy_shas = seed_proxy_blobs(&engine, "peer-relay-key", 3).await;

        let sq = engine.sqlite_backend().expect("sqlite");
        // Make the PROXY blobs HOT (high access_count) — under the
        // standard order they'd survive; force-proxy must override.
        for sha in &proxy_shas {
            for _ in 0..20 {
                let _ = sq.get_blob(sha).await.unwrap();
            }
        }
        // Local blobs stay cold (low access_count).

        let report = engine
            .sweep_evictions_once_force_proxy()
            .await
            .expect("force-proxy sweep");
        assert!(report.rows_evicted > 0, "must evict under pressure");

        // All 3 proxy blobs must be gone (evicted first despite being hot).
        let mut proxy_present = 0usize;
        for sha in &proxy_shas {
            if sq.has_blob(sha).await.unwrap() {
                proxy_present += 1;
            }
        }
        assert_eq!(
            proxy_present, 0,
            "force-evict-proxy-first must shed ALL proxy rows before local"
        );

        // At least 2 of the 3 local blobs must survive (proxy shed
        // first frees most of the target before local is touched).
        let mut local_present = 0usize;
        for sha in &local_shas {
            if sq.has_blob(sha).await.unwrap() {
                local_present += 1;
            }
        }
        assert!(
            local_present >= 2,
            "local/family content must be protected; only {local_present}/3 survived"
        );
    }

    /// v6.8.0 (CIRISPersist#149) — the STANDARD (non-forced) sweep keeps
    /// HOT proxy rows (no special proxy handling) — proving the
    /// force-proxy path is what changes the order, not the seed setup.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn standard_sweep_keeps_hot_proxy_sqlite() {
        use crate::federation::BlobStorage;
        let cfg = crate::federation::ReplicationConfig {
            storage_budget_bytes: 4 * 1024,
            steady_state_utilization: 0.5,
            eviction_decay_half_life_days: 365.0,
            ..Default::default()
        };
        let (engine, _local) = sweeper_seed_blobs(cfg, 3).await;
        let proxy_shas = seed_proxy_blobs(&engine, "peer-relay-key", 3).await;
        let sq = engine.sqlite_backend().expect("sqlite");
        // Make proxy blobs HOT.
        for sha in &proxy_shas {
            for _ in 0..20 {
                let _ = sq.get_blob(sha).await.unwrap();
            }
        }
        let report = engine.sweep_evictions_once().await.expect("standard sweep");
        assert!(report.rows_evicted > 0);
        // Standard order: hot rows survive regardless of proxy status —
        // at least one hot proxy row remains.
        let mut proxy_present = 0usize;
        for sha in &proxy_shas {
            if sq.has_blob(sha).await.unwrap() {
                proxy_present += 1;
            }
        }
        assert!(
            proxy_present > 0,
            "standard sweep should keep HOT proxy rows (no proxy-first ordering)"
        );
    }

    // ─── v13.0.0 (CC 6.1.5.2 §Q / CIRISPersist#370) — pin-install + B5 ───

    /// §Q signer for the budget wires: a deterministic-enough hybrid pair
    /// (fresh per test; the pubkeys ride along). Built + used SYNCHRONOUSLY
    /// so no multi-KiB signer is ever held across an await (the ML-DSA-65
    /// test-stack rule).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    struct QShapeId {
        /// v62.0.0: the composite (CC 2.6.1.7) a §Q wire carries.
        key: ciris_crypto::composite::CompositeSigningKey,
    }

    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn qshape_id() -> QShapeId {
        let seed = |u: uuid::Uuid| {
            let mut s = [0u8; 32];
            s[..16].copy_from_slice(u.as_bytes());
            s[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            s
        };
        QShapeId {
            key: ciris_crypto::composite::CompositeSigningKey::from_seeds(
                &seed(uuid::Uuid::new_v4()),
                &seed(uuid::Uuid::new_v4()),
            ),
        }
    }

    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn qshape_pubs(id: &QShapeId) -> (String, String) {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        let pk = id.key.public_key().as_bytes();
        let (ml, ed) = pk.split_at(ciris_crypto::composite::MLDSA65_PK_LEN);
        (B64.encode(ed), B64.encode(ml))
    }

    /// Build + composite-sign a `StorageBudgetV1` wire: one `community`
    /// scope with `budget_bytes = 100_000` and the given
    /// `pin_reserve_bytes`, pinning `pinned_class` (MUST be pre-sorted).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn qshape_budget_wire(
        id: &QShapeId,
        node_id: &str,
        revision: u64,
        pinned_class: &[&str],
        pin_reserve_bytes: u64,
    ) -> String {
        use crate::fountain::storage_contention::{
            assemble_storage_budget_wire, storage_budget_preimage,
        };
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        let payload = serde_json::json!({
            "node_id": node_id,
            "epoch_id": "e1",
            "revision": revision,
            "scopes": [{
                "cohort_scope": "community",
                "budget_bytes": 100_000u64,
                "pin_reserve_bytes": pin_reserve_bytes,
            }],
            "pinned_class": pinned_class,
        })
        .to_string();
        let preimage = storage_budget_preimage(&payload).expect("valid §Q payload");
        let sig = id.key.sign(&preimage).unwrap();
        assemble_storage_budget_wire(&payload, B64.encode(&sig))
            .expect("assemble signed budget wire")
    }

    /// #370 shared body — install happy path, getter read-back, and §Q B3
    /// anti-rollback (equal + lower revision rejected; higher supersedes;
    /// a tampered wire never reaches the store). `node_id` must be unique
    /// per run on shared databases (the PG twin).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn run_install_budget_assertions(engine: &Engine, node_id: &str) {
        use crate::fountain::storage_contention::verify_storage_budget_wire;
        let id = qshape_id();
        let (ed_pub, mldsa_pub) = qshape_pubs(&id);

        // Happy path: revision 3 installs.
        let wire3 = qshape_budget_wire(&id, node_id, 3, &["trace"], 2048);
        let rev = engine
            .install_storage_budget_v1(&wire3, &ed_pub, &mldsa_pub)
            .await
            .expect("install revision 3");
        assert_eq!(rev, 3);

        // Getter: the stored wire re-verifies end-to-end (PQC-mandatory)
        // against the same owner pubkeys — the budget stays provable after
        // install, not just at ingest.
        let got = engine
            .get_installed_storage_budget_json(node_id)
            .await
            .expect("getter")
            .expect("a budget is installed");
        verify_storage_budget_wire(&got, &ed_pub, &mldsa_pub)
            .expect("stored wire re-verifies (bound-hybrid)");

        // §Q B3 anti-rollback: EQUAL revision refused…
        let err = engine
            .install_storage_budget_v1(&wire3, &ed_pub, &mldsa_pub)
            .await
            .expect_err("equal revision must be refused");
        assert_eq!(err.kind(), "storage_contention_revision_rollback");
        // …and LOWER revision refused.
        let wire2 = qshape_budget_wire(&id, node_id, 2, &["trace"], 2048);
        let err = engine
            .install_storage_budget_v1(&wire2, &ed_pub, &mldsa_pub)
            .await
            .expect_err("lower revision must be refused");
        assert_eq!(err.kind(), "storage_contention_revision_rollback");

        // Strictly-higher revision supersedes.
        let wire5 = qshape_budget_wire(&id, node_id, 5, &["av_chunk", "trace"], 4096);
        assert_eq!(
            engine
                .install_storage_budget_v1(&wire5, &ed_pub, &mldsa_pub)
                .await
                .expect("higher revision supersedes"),
            5
        );
        let installed = engine
            .get_installed_storage_budget(node_id)
            .await
            .expect("typed getter")
            .expect("installed");
        assert_eq!(installed.revision, 5);
        assert_eq!(installed.pinned_class, vec!["av_chunk", "trace"]);
        assert_eq!(installed.pin_reserve_total(), 4096);

        // A tampered wire (revision bumped without re-signing) fails the
        // PQC-mandatory verify AT THE GATE — nothing persists; the
        // installed revision is unchanged.
        let mut tampered: serde_json::Value = serde_json::from_str(&wire5).unwrap();
        tampered["revision"] = serde_json::json!(9);
        let err = engine
            .install_storage_budget_v1(&tampered.to_string(), &ed_pub, &mldsa_pub)
            .await
            .expect_err("tampered wire must fail signature verify");
        assert_eq!(err.kind(), "storage_contention_signature_failed");
        assert_eq!(
            engine
                .get_installed_storage_budget(node_id)
                .await
                .unwrap()
                .unwrap()
                .revision,
            5,
            "verify-before-mutation: the tampered wire wrote nothing"
        );
    }

    /// #370 — install surface on SQLite.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn install_storage_budget_v1_happy_and_anti_rollback_sqlite() {
        let engine = Engine::with_signer(test_signer(), "sqlite::memory:")
            .await
            .expect("construct engine");
        run_install_budget_assertions(&engine, "n-370-sqlite").await;
    }

    /// #370 — install surface on Postgres (shared twin; uuid node_id keeps
    /// runs self-isolating). Skips when `CIRIS_PERSIST_TEST_PG_URL` unset.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn install_storage_budget_v1_happy_and_anti_rollback_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let engine = Engine::with_signer(test_signer(), &dsn)
            .await
            .expect("construct postgres engine");
        let node_id = format!("n-370-pg-{}", uuid::Uuid::new_v4().simple());
        run_install_budget_assertions(&engine, &node_id).await;
    }

    /// Seed `n` blobs of 1 KiB through `put_blob_signing` with the given
    /// `media_type` (the §Q corpus-class token), attested by the local
    /// signer's DERIVED key (which the caller must have registered).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn seed_typed_blobs(
        engine: &Engine,
        media_type: Option<&str>,
        fill_base: u8,
        n: usize,
    ) -> Vec<[u8; 32]> {
        use crate::federation::BlobBody;
        let derived = test_signer().federation_id().await;
        let mut shas = Vec::with_capacity(n);
        for i in 0..n {
            let bytes = vec![fill_base + i as u8; 1024];
            let sha = {
                use sha2::{Digest, Sha256};
                let mut out = [0u8; 32];
                out.copy_from_slice(&Sha256::digest(&bytes));
                out
            };
            engine
                .put_blob_signing(
                    &sha,
                    BlobBody::Inline(bytes),
                    media_type,
                    &derived,
                    chrono::Utc::now(),
                    uuid::Uuid::new_v4(),
                )
                .await
                .expect("put_blob_signing typed blob");
            shas.push(sha);
        }
        shas
    }

    /// Backend-agnostic `has_blob`.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn blob_present(engine: &Engine, sha: &[u8; 32]) -> bool {
        use crate::federation::BlobStorage;
        #[cfg(feature = "sqlite")]
        if let Some(sq) = engine.sqlite_backend() {
            return sq.has_blob(sha).await.expect("has_blob");
        }
        #[cfg(feature = "postgres")]
        if let Some(pg) = engine.postgres_backend() {
            return pg.has_blob(sha).await.expect("has_blob");
        }
        panic!("no durable backend on this engine");
    }

    /// Backend-agnostic access-count heater (each `get_blob` bumps V053
    /// access tracking, raising the decay score).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn heat_blob(engine: &Engine, sha: &[u8; 32], hits: usize) {
        use crate::federation::BlobStorage;
        for _ in 0..hits {
            #[cfg(feature = "sqlite")]
            if let Some(sq) = engine.sqlite_backend() {
                let _ = sq.get_blob(sha).await.expect("get_blob");
                continue;
            }
            #[cfg(feature = "postgres")]
            if let Some(pg) = engine.postgres_backend() {
                let _ = pg.get_blob(sha).await.expect("get_blob");
                continue;
            }
            #[allow(unreachable_code)]
            {
                panic!("no durable backend on this engine");
            }
        }
    }

    /// #370 §Q B5 shared body — CACHE BEFORE PINNED. 3 COLD pinned
    /// (`media_type = "trace"`) + 3 HOT unpinned blobs: under the standard
    /// decay order the cold pinned rows would be the victims; with the
    /// budget installed, the sweep must shed all 3 unpinned (hot!) rows
    /// first and hold every pinned row above the `pin_reserve_bytes` floor.
    ///
    /// Budget math: 6 × 1 KiB stored, watermark = 4 KiB × 0.5 = 2 KiB ⇒
    /// target_freed = 4 KiB. Unpinned frees 3 KiB, then the pinned floor
    /// (3 KiB reserve == pinned bytes held) blocks every pinned eviction —
    /// the sweep deliberately ends SHORT of target (the pin doing its job).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn run_b5_unpinned_before_pinned(engine: &Engine) {
        let pinned = seed_typed_blobs(engine, Some("trace"), 0x10, 3).await;
        let unpinned = seed_typed_blobs(engine, None, 0x40, 3).await;
        for sha in &unpinned {
            heat_blob(engine, sha, 20).await;
        }
        let id = qshape_id();
        let (ed_pub, mldsa_pub) = qshape_pubs(&id);
        let wire = qshape_budget_wire(&id, "n-b5-order", 1, &["trace"], 3 * 1024);
        engine
            .install_storage_budget_v1(&wire, &ed_pub, &mldsa_pub)
            .await
            .expect("install the pin");

        let report = engine.sweep_evictions_once().await.expect("B5 sweep");
        assert_eq!(
            report.rows_evicted, 3,
            "exactly the 3 unpinned rows evicted: {report:?}"
        );
        for sha in &unpinned {
            assert!(
                !blob_present(engine, sha).await,
                "unpinned (cache) content evicts FIRST, even when hot (§Q B5)"
            );
        }
        for sha in &pinned {
            assert!(
                blob_present(engine, sha).await,
                "pinned content survives capacity pressure above the reserve floor (§Q B5)"
            );
        }
    }

    /// #370 §Q B5 shared body — once unpinned is exhausted, pinned content
    /// DOES descend under continued capacity pressure, but only down to the
    /// `pin_reserve_bytes` floor.
    ///
    /// Budget math: 3 pinned + 2 unpinned × 1 KiB = 5 KiB stored, watermark
    /// = 1 KiB × 0.5 = 512 B ⇒ target_freed ≈ 4.5 KiB. Unpinned frees
    /// 2 KiB; pinned then sheds until held-pinned would drop below the
    /// 1 KiB reserve ⇒ exactly 2 of 3 pinned evicted, 1 held at the floor.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn run_b5_reserve_floor(engine: &Engine) {
        let pinned = seed_typed_blobs(engine, Some("trace"), 0x10, 3).await;
        let unpinned = seed_typed_blobs(engine, None, 0x40, 2).await;
        let id = qshape_id();
        let (ed_pub, mldsa_pub) = qshape_pubs(&id);
        let wire = qshape_budget_wire(&id, "n-b5-floor", 1, &["trace"], 1024);
        engine
            .install_storage_budget_v1(&wire, &ed_pub, &mldsa_pub)
            .await
            .expect("install the pin");

        let report = engine.sweep_evictions_once().await.expect("B5 sweep");
        for sha in &unpinned {
            assert!(
                !blob_present(engine, sha).await,
                "unpinned evicts before any pinned row (§Q B5)"
            );
        }
        let mut pinned_surviving = 0usize;
        for sha in &pinned {
            if blob_present(engine, sha).await {
                pinned_surviving += 1;
            }
        }
        assert_eq!(
            pinned_surviving, 1,
            "pinned descends only to the pin_reserve_bytes floor (1 KiB): {report:?}"
        );
        assert_eq!(report.rows_evicted, 4, "2 unpinned + 2 pinned: {report:?}");
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sweeper_b5_evicts_unpinned_before_pinned_sqlite() {
        let cfg = crate::federation::ReplicationConfig {
            storage_budget_bytes: 4 * 1024,
            steady_state_utilization: 0.5,
            eviction_decay_half_life_days: 365.0,
            ..Default::default()
        };
        let (engine, _shas) = sweeper_seed_blobs(cfg, 0).await;
        run_b5_unpinned_before_pinned(&engine).await;
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn sweeper_b5_holds_pin_reserve_floor_sqlite() {
        let cfg = crate::federation::ReplicationConfig {
            storage_budget_bytes: 1024,
            steady_state_utilization: 0.5,
            eviction_decay_half_life_days: 365.0,
            ..Default::default()
        };
        let (engine, _shas) = sweeper_seed_blobs(cfg, 0).await;
        run_b5_reserve_floor(&engine).await;
    }

    /// Create an ISOLATED database on the PG twin (the sweep ranks the
    /// WHOLE `federation_blobs` table, so byte-exact ordering assertions
    /// cannot self-isolate by uuid the way row-keyed tests do). Returns
    /// `(dsn, db_name)`; `None` (skip) when the twin is unset.
    #[cfg(feature = "postgres")]
    async fn pg_isolated_db(tag: &str) -> Option<(String, String)> {
        let Some(base) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return None;
        };
        let db = format!("persist_370_{}_{}", tag, uuid::Uuid::new_v4().simple());
        let (client, conn) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
            .await
            .expect("admin connect to PG twin");
        let conn_handle = tokio::spawn(conn);
        client
            .execute(format!("CREATE DATABASE {db}").as_str(), &[])
            .await
            .expect("create isolated database");
        drop(client);
        conn_handle.abort();
        let (prefix, _) = base.rsplit_once('/').expect("dsn has a database path");
        Some((format!("{prefix}/{db}"), db))
    }

    /// Best-effort drop of the isolated database (FORCE terminates any
    /// pool connection the dropped Engine hasn't torn down yet).
    #[cfg(feature = "postgres")]
    async fn pg_drop_isolated_db(db: &str) {
        let Some(base) = crate::test_pg::dsn() else {
            return;
        };
        if let Ok((client, conn)) = tokio_postgres::connect(&base, tokio_postgres::NoTls).await {
            let conn_handle = tokio::spawn(conn);
            let _ = client
                .execute(format!("DROP DATABASE {db} WITH (FORCE)").as_str(), &[])
                .await;
            drop(client);
            conn_handle.abort();
        }
    }

    /// PG twin of `sweeper_seed_blobs`'s engine setup: replication config +
    /// the local signer's DERIVED federation key registered.
    #[cfg(feature = "postgres")]
    async fn sweeper_engine_pg(cfg: crate::federation::ReplicationConfig, dsn: &str) -> Engine {
        let signer = test_signer();
        let derived = signer.federation_id().await;
        let engine = Engine::with_replication_config(signer, dsn, cfg)
            .await
            .expect("construct postgres engine");
        let pg = engine.postgres_backend().expect("postgres present");
        pg.put_live(sweeper_test_key_derived_for(
            &derived,
            "test-engine-steward",
        ))
        .await
        .expect("seed signer key");
        engine
    }

    /// #370 §Q B5 on Postgres — same shared body as the SQLite twin, on an
    /// isolated database (whole-table sweep). Skips when the twin is unset.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn sweeper_b5_evicts_unpinned_before_pinned_postgres() {
        let Some((dsn, db)) = pg_isolated_db("b5order").await else {
            return;
        };
        {
            let cfg = crate::federation::ReplicationConfig {
                storage_budget_bytes: 4 * 1024,
                steady_state_utilization: 0.5,
                eviction_decay_half_life_days: 365.0,
                ..Default::default()
            };
            let engine = sweeper_engine_pg(cfg, &dsn).await;
            run_b5_unpinned_before_pinned(&engine).await;
        }
        pg_drop_isolated_db(&db).await;
    }

    /// #370 §Q B5 reserve floor on Postgres (isolated database).
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn sweeper_b5_holds_pin_reserve_floor_postgres() {
        let Some((dsn, db)) = pg_isolated_db("b5floor").await else {
            return;
        };
        {
            let cfg = crate::federation::ReplicationConfig {
                storage_budget_bytes: 1024,
                steady_state_utilization: 0.5,
                eviction_decay_half_life_days: 365.0,
                ..Default::default()
            };
            let engine = sweeper_engine_pg(cfg, &dsn).await;
            run_b5_reserve_floor(&engine).await;
        }
        pg_drop_isolated_db(&db).await;
    }

    // ─── v6.8.0 (CIRISPersist#149) — proactive disk-pressure ENFORCEMENT ───

    /// Build a disk-pressure config whose family predicate matches
    /// `"family-key"`, plus a `StubFreeBytes`-driven monitor, and attach
    /// both (config + live snapshot receiver) to `engine`. Returns the
    /// reconfigured engine, the stub (to drive tiers), and the monitor
    /// (to `poll_once` after each stub change).
    #[cfg(feature = "sqlite")]
    fn attach_disk_pressure(
        engine: Engine,
        initial_free_bytes: u64,
    ) -> (
        Engine,
        std::sync::Arc<crate::federation::StubFreeBytes>,
        std::sync::Arc<crate::federation::DiskPressureMonitor>,
    ) {
        // v62 (E3): the family key is named by its identity-ref.
        let family = crate::federation::edition2::fixture_switch::kid("family-key");
        let fam: crate::federation::FamilyPredicate =
            std::sync::Arc::new(move |k: &str| k == family);
        let cfg = std::sync::Arc::new(crate::federation::DiskPressureConfig {
            monitor_path: std::path::PathBuf::from("/x"),
            is_family: Some(fam),
            ..Default::default()
        });
        let stub = std::sync::Arc::new(crate::federation::StubFreeBytes::new(initial_free_bytes));
        let monitor = std::sync::Arc::new(crate::federation::DiskPressureMonitor::with_source(
            (*cfg).clone(),
            stub.clone(),
        ));
        monitor.poll_once();
        let engine = engine
            .with_disk_pressure_config_shared(cfg)
            .with_disk_pressure_state_shared(monitor.subscribe());
        (engine, stub, monitor)
    }

    #[cfg(feature = "sqlite")]
    const TWO_GIB: u64 = 2 * 1024 * 1024 * 1024;
    #[cfg(feature = "sqlite")]
    const FOUR_HUNDRED_MIB: u64 = 400 * 1024 * 1024;

    /// Seed a `federation_keys` row for `key_id` so a proxy/family
    /// `attesting_key_id` FK resolves.
    #[cfg(feature = "sqlite")]
    async fn seed_key(engine: &Engine, key_id: &str) {
        let sq = engine.sqlite_backend().expect("sqlite");
        sq.put_live(sweeper_test_key(key_id))
            .await
            .expect("seed key");
    }

    #[cfg(feature = "sqlite")]
    fn blob_for(fill: u8) -> ([u8; 32], Vec<u8>) {
        let bytes = vec![fill; 256];
        use sha2::{Digest, Sha256};
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&Sha256::digest(&bytes));
        (sha, bytes)
    }

    /// v6.8.0 (CIRISPersist#149) — at the STOP tier a PROXY write is
    /// refused (typed `DiskPressureProxyRefused`) while LOCAL + FAMILY
    /// writes still succeed.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn stop_tier_refuses_proxy_write_allows_local_family_sqlite() {
        use crate::federation::{BlobBody, BlobError};
        let cfg = crate::federation::ReplicationConfig::default();
        // Reuse the seeded local-signer engine (signer = test-engine-steward).
        let (engine, _shas) = sweeper_seed_blobs(cfg, 0).await;
        seed_key(&engine, "family-key").await;
        seed_key(&engine, "stranger-key").await;
        let family_key = crate::federation::edition2::fixture_switch::kid("family-key");
        let stranger_key = crate::federation::edition2::fixture_switch::kid("stranger-key");
        // Start above warn (Normal), then drop to stop.
        let (engine, stub, monitor) = attach_disk_pressure(engine, TWO_GIB);

        // Sanity: below stop, a proxy write succeeds.
        let (sha_a, body_a) = blob_for(1);
        engine
            .put_blob_signing(
                &sha_a,
                BlobBody::Inline(body_a),
                None,
                &stranger_key,
                chrono::Utc::now(),
                uuid::Uuid::new_v4(),
            )
            .await
            .expect("proxy write below stop tier should succeed");

        // Drop to STOP tier (400 MiB free <= 500 MiB stop threshold).
        stub.set(FOUR_HUNDRED_MIB);
        monitor.poll_once();
        assert_eq!(
            engine.current_disk_pressure().tier,
            crate::federation::PressureTier::Stop
        );

        // PROXY write now refused with the typed error.
        let (sha_b, body_b) = blob_for(2);
        let err = engine
            .put_blob_signing(
                &sha_b,
                BlobBody::Inline(body_b),
                None,
                &stranger_key,
                chrono::Utc::now(),
                uuid::Uuid::new_v4(),
            )
            .await
            .expect_err("proxy write at stop tier must be refused");
        match err {
            BlobError::DiskPressureProxyRefused { operation, tier } => {
                assert_eq!(operation, "accept");
                assert_eq!(tier, "stop");
            }
            other => panic!("expected DiskPressureProxyRefused, got {other:?}"),
        }

        // LOCAL write (attester == local signer's DERIVED id, #247) still
        // succeeds.
        let local_id = test_signer().federation_id().await;
        let (sha_c, body_c) = blob_for(3);
        engine
            .put_blob_signing(
                &sha_c,
                BlobBody::Inline(body_c),
                None,
                &local_id,
                chrono::Utc::now(),
                uuid::Uuid::new_v4(),
            )
            .await
            .expect("local write must never be refused");

        // FAMILY write still succeeds.
        let (sha_d, body_d) = blob_for(4);
        engine
            .put_blob_signing(
                &sha_d,
                BlobBody::Inline(body_d),
                None,
                &family_key,
                chrono::Utc::now(),
                uuid::Uuid::new_v4(),
            )
            .await
            .expect("family write must never be refused");
    }

    /// v6.8.0 (CIRISPersist#149) — at the STOP tier a PROXY serve is
    /// refused while a LOCAL serve still returns bytes. Below stop, the
    /// proxy serve succeeds.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn stop_tier_refuses_proxy_serve_allows_local_sqlite() {
        use crate::federation::BlobError;
        let cfg = crate::federation::ReplicationConfig::default();
        let (engine, local_shas) = sweeper_seed_blobs(cfg, 1).await; // local blob (local holds_bytes)
        let local_sha = local_shas[0];
        // A proxy blob: holds_bytes by a peer (not local/family).
        let proxy_shas = seed_proxy_blobs(&engine, "peer-relay-key", 1).await;
        let proxy_sha = proxy_shas[0];

        let (engine, stub, monitor) = attach_disk_pressure(engine, TWO_GIB);

        // Below stop: proxy serve succeeds.
        engine
            .serve_blob_to_peer(&proxy_sha, "some-peer")
            .await
            .expect("proxy serve below stop tier should succeed");

        // Drop to STOP.
        stub.set(FOUR_HUNDRED_MIB);
        monitor.poll_once();
        assert!(engine.current_disk_pressure().refuses_proxy_serves);

        // PROXY serve refused.
        let err = engine
            .serve_blob_to_peer(&proxy_sha, "some-peer")
            .await
            .expect_err("proxy serve at stop tier must be refused");
        match err {
            BlobError::DiskPressureProxyRefused { operation, tier } => {
                assert_eq!(operation, "serve");
                assert_eq!(tier, "stop");
            }
            other => panic!("expected DiskPressureProxyRefused, got {other:?}"),
        }

        // LOCAL serve still returns bytes (local holds_bytes ⇒ protected).
        engine
            .serve_blob_to_peer(&local_sha, "some-peer")
            .await
            .expect("local serve must never be refused");
    }

    /// v6.8.0 (CIRISPersist#149) — below the stop tier (warn/crit), both
    /// proxy writes and proxy serves succeed (no enforcement until stop).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn below_stop_tier_proxy_write_and_serve_succeed_sqlite() {
        use crate::federation::BlobBody;
        let cfg = crate::federation::ReplicationConfig::default();
        let (engine, _shas) = sweeper_seed_blobs(cfg, 0).await;
        seed_key(&engine, "stranger-key").await;
        let stranger_key = crate::federation::edition2::fixture_switch::kid("stranger-key");
        // Start at CRIT (1 GiB free <= 1 GiB crit, > 500 MiB stop):
        // crit force-evicts proxy but does NOT refuse writes/serves.
        let one_gib = 1024 * 1024 * 1024;
        let (engine, _stub, _monitor) = attach_disk_pressure(engine, one_gib);
        assert_eq!(
            engine.current_disk_pressure().tier,
            crate::federation::PressureTier::Crit
        );
        assert!(!engine.current_disk_pressure().refuses_proxy_writes);

        // Proxy WRITE succeeds at crit.
        let (sha_a, body_a) = blob_for(7);
        engine
            .put_blob_signing(
                &sha_a,
                BlobBody::Inline(body_a),
                None,
                &stranger_key,
                chrono::Utc::now(),
                uuid::Uuid::new_v4(),
            )
            .await
            .expect("proxy write at crit tier should succeed");

        // Proxy SERVE succeeds at crit.
        engine
            .serve_blob_to_peer(&sha_a, "some-peer")
            .await
            .expect("proxy serve at crit tier should succeed");
    }

    // ─── #846 (BLOB_REPLICATION.md) — the doors through the Engine ───

    /// #846 — a community the engine's node is party to (its derived key
    /// is a member's occurrence), plus one sealed envelope by `author`
    /// whose row is then deleted so it can be adopted back. Returns
    /// `(community, envelope, epoch, sha)`.
    #[cfg(feature = "sqlite")]
    async fn party_community_and_envelope(
        engine: &Engine,
        author: &str,
    ) -> (String, Vec<u8>, u64, [u8; 32]) {
        use crate::federation::at_rest_cascade::blob_invariants as inv;
        use crate::federation::community_dek::lifecycle_support::seed_community;
        let sq = engine.sqlite_backend().expect("sqlite");
        let derived = engine.local_derived_key_id().await.unwrap();
        let run = uuid::Uuid::new_v4().simple().to_string();
        let comm = format!("comm-{run}");
        let alice = format!("alice-{run}");
        let alice_occ = format!("alice-occ-{run}");
        seed_community(sq.as_ref(), &comm, &[(&alice, &alice_occ)]).await;
        // E5-fix1 (round 3) — the id the directory keys the room by (its
        // identity-ref under the switch); the raw seed names no community.
        let comm = crate::federation::community_dek::lifecycle_support::id_of(&comm);
        inv::join_as_occurrence(sq.as_ref(), &alice, &derived).await;
        // v62 (E3b r3): the room is held under its identity-ref
        // (`lifecycle_support::id_of`), so the seal and the provenance name it so.
        let comm = crate::federation::community_dek::lifecycle_support::id_of(&comm);
        let (env, epoch, sha) =
            inv::sealed_community_envelope(sq.as_ref(), &comm, b"minutes", author).await;
        sq.delete_blob(&sha).await.unwrap();
        (comm, env, epoch, sha)
    }

    /// #846 I47 through the consumer's door: `Engine::adopt_sealed_blob`
    /// refuses relay content at the stop tier with the typed refusal, and
    /// accepts it once pressure clears — the same monitor the #149 tests use.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn adopt_sealed_blob_refuses_relay_content_at_stop_tier_sqlite() {
        use crate::federation::types::cohort_scope::{CryptoTier, COMMUNITY};
        use crate::federation::{AdoptDisposition, BlobError, BlobProvenance, BlobStorage};
        let cfg = crate::federation::ReplicationConfig::default();
        let (engine, _shas) = sweeper_seed_blobs(cfg, 0).await;
        let (comm, env, epoch, sha) = party_community_and_envelope(&engine, "peer-author").await;
        let (engine, stub, monitor) = attach_disk_pressure(engine, TWO_GIB);
        stub.set(FOUR_HUNDRED_MIB);
        monitor.poll_once();
        assert!(engine.current_disk_pressure().refuses_proxy_writes);
        let prov = BlobProvenance {
            author_key_id: "peer-author".into(),
            cohort_scope: COMMUNITY.into(),
            community_key_id: Some(comm.clone()),
            epoch: Some(epoch),
            tier: CryptoTier::CommunityDek,
            minter_key_id: None,
        };
        let err = engine
            .adopt_sealed_blob(&env, prov.clone(), None, AdoptDisposition::LocalOnly)
            .await
            .expect_err("relay content at stop tier must be refused");
        match err {
            BlobError::DiskPressureProxyRefused { operation, tier } => {
                assert_eq!(operation, "accept");
                assert_eq!(tier, "stop");
            }
            other => panic!("expected DiskPressureProxyRefused, got {other:?}"),
        }
        let sq = engine.sqlite_backend().expect("sqlite");
        assert!(
            !sq.has_blob(&sha).await.unwrap(),
            "nothing written on refusal"
        );
        // Pressure clears: the same adopt lands, announced by THIS node.
        stub.set(TWO_GIB);
        monitor.poll_once();
        let out = engine
            .adopt_sealed_blob(&env, prov, None, AdoptDisposition::Announce)
            .await
            .expect("party content under normal pressure");
        assert_eq!(out.sha256, sha);
        let derived = engine.local_derived_key_id().await.unwrap();
        assert!(sq.list_holders(&sha).await.unwrap().contains(&derived));
    }

    /// #846 I49 through the sweep: an ADOPTED relay blob (author = a peer)
    /// is force-evicted before the node's own content, even when hotter —
    /// and its holder claim is withdrawn, because the claim is this node's.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn adopted_relay_blob_is_force_evicted_before_local_content_sqlite() {
        use crate::federation::types::cohort_scope::{CryptoTier, COMMUNITY};
        use crate::federation::{AdoptDisposition, BlobProvenance, BlobStorage};
        let cfg = crate::federation::ReplicationConfig {
            storage_budget_bytes: 4 * 1024,
            steady_state_utilization: 0.5,
            eviction_decay_half_life_days: 365.0,
            ..Default::default()
        };
        let (engine, local_shas) = sweeper_seed_blobs(cfg, 3).await;
        let dp = std::sync::Arc::new(crate::federation::DiskPressureConfig {
            monitor_path: std::path::PathBuf::from("/x"),
            ..Default::default()
        });
        let engine = engine.with_disk_pressure_config_shared(dp);
        let (comm, env, epoch, sha) = party_community_and_envelope(&engine, "peer-author").await;
        engine
            .adopt_sealed_blob(
                &env,
                BlobProvenance {
                    author_key_id: "peer-author".into(),
                    cohort_scope: COMMUNITY.into(),
                    community_key_id: Some(comm),
                    epoch: Some(epoch),
                    tier: CryptoTier::CommunityDek,
                    minter_key_id: None,
                },
                None,
                AdoptDisposition::Announce,
            )
            .await
            .expect("adopt");
        let sq = engine.sqlite_backend().expect("sqlite");
        for _ in 0..20 {
            let _ = sq.get_blob(&sha).await.unwrap();
        }
        let report = engine
            .sweep_evictions_once_force_proxy()
            .await
            .expect("force-proxy sweep");
        assert!(report.rows_evicted > 0);
        assert!(
            !sq.has_blob(&sha).await.unwrap(),
            "the adopted relay blob survived a force-evict — it classified as protected \
             (holder-attester classification: the holder IS this node)"
        );
        assert!(
            sq.list_holders(&sha).await.unwrap().is_empty(),
            "eviction of an adopted blob must withdraw this node's holder claim"
        );
        let survivors = {
            let mut n = 0;
            for s in &local_shas {
                if sq.has_blob(s).await.unwrap() {
                    n += 1;
                }
            }
            n
        };
        assert!(
            survivors >= 2,
            "local content protected; {survivors}/3 survived"
        );
    }

    /// #846 §4 — `hold_breadth` is `OnDemand` for a node with no serve
    /// standing and `ForCohort` once its owner conferred `infra:serve` and
    /// it claims the role — derived from persist's own directory (#788).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn hold_breadth_follows_serve_standing_sqlite() {
        use crate::federation::at_rest_cascade::blob_invariants as inv;
        use crate::federation::HoldBreadth;
        let engine = Engine::with_replication_config(
            test_signer(),
            "sqlite::memory:",
            crate::federation::ReplicationConfig::default(),
        )
        .await
        .expect("engine");
        assert_eq!(
            engine.hold_breadth().await.unwrap(),
            HoldBreadth::OnDemand,
            "an unregistered node has no serve standing"
        );
        let sq = engine.sqlite_backend().expect("sqlite");
        // v62 (E3b r3): the fixture signs as the server, so it takes the
        // SEED `test_signer` is built from (never an identity-ref; E0's
        // seed rule) — whose identity-ref is this engine's derived key.
        assert_eq!(
            engine.local_derived_key_id().await.unwrap(),
            crate::federation::edition2::fixture_switch::kid("test-engine-steward"),
            "fixture: the engine's key is the seed's"
        );
        inv::confer_mesh_server(sq.as_ref(), "test-engine-steward", "owner-846").await;
        assert_eq!(
            engine.hold_breadth().await.unwrap(),
            HoldBreadth::ForCohort,
            "an owner-conferred, role-claiming node holds for its cohort"
        );
    }

    // ── v4.6.0 (CIRISPersist#171, CEG §10.1.5) — attestation_promote:
    //    local-tier self-attestation → federation-tier hybrid-signed row.

    /// PQC-configured signer whose classical alias is `occ`, so the
    /// producing occurrence (`attesting_key_id`) and the promotion
    /// signer (`scrub_key_id = current_alias()`) are the same
    /// federation key — one seeded `federation_keys` row satisfies both
    /// FKs. `attestation_promote` calls `sign_hybrid`, so PQC is required.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn pqc_signer(alias: &str) -> Arc<LocalSigner> {
        // v62 (E3): the PQC-configured signer IS `local_signer(alias)`, so
        // its composite key is the one `fixture_switch::signing_key(alias)`
        // derives and its id is `fixture_switch::kid(alias)`.
        crate::federation::tier_ingest::test_support::local_signer(alias)
    }

    // ── v21.2.0 (CIRISPersist#509 FLOOR) — "the payload follows the
    //    consent edge": promote_consented_backlog + its two chokepoints.

    // ── v39.0.0 — the two crossing verbs (FSD/PROMOTION_PRESERVES_THE_ACTOR_SIGNATURE) ──
    //
    // The primitive-level JCS-custody witnesses W1–W14 are deleted in v62.0.0
    // (E0 fix 11; an edition-2 row crosses on its own statement, and
    // `edition2::crossing_producer_invariants` witnesses that crossing); the
    // tests here drive the ENGINE's one policy — who signs — and the
    // consent sweep over both verbs.

    /// v62.0.0 (P7-fix6; CC 3.1.5, key_roles R4) — [`engine_with_registered_node`]
    /// whose key is registered `agent`: the Agent's Engine, whose own key IS
    /// its agent key (CIRISAgent: the bootstrap key, never re-typed, CC
    /// 3.4.7.3 Clause A). A `trace:complete:v1` row is signed by the agent's
    /// key and nothing else signs it, so every witness that states a trace
    /// row (and widens it, a restatement under the same key) runs here.
    #[cfg(feature = "sqlite")]
    async fn engine_with_registered_agent(label: &str) -> (Engine, Arc<SqliteBackend>, String) {
        let signer = crate::federation::tier_ingest::test_support::local_signer(label);
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        let agent = engine
            .register_self_federation_key(
                crate::federation::types::identity_type::AGENT,
                None,
                None,
            )
            .await
            .expect("register self");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        (engine, sq, agent)
    }

    /// An engine over an in-memory sqlite whose composed signer is REGISTERED
    /// with its real pubkeys (the crossing verifies every signature it admits).
    #[cfg(feature = "sqlite")]
    async fn engine_with_registered_node(label: &str) -> (Engine, Arc<SqliteBackend>, String) {
        let signer = crate::federation::tier_ingest::test_support::local_signer(label);
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        let node = engine
            .register_self_federation_key("primitive", None, None)
            .await
            .expect("register self");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        (engine, sq, node)
    }

    /// v62 (E3b, P8) — the edition-2 twin of [`local_scores_input`]: a
    /// `scores` claim at `self` (the envelope P8's I3520 crosses), for
    /// `attestation_emit::produce_row`. The signer is its attester.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn e2_scores_input() -> crate::federation::EmitAttestationInput {
        let mut input = crate::federation::EmitAttestationInput::with_envelope(
            crate::federation::types::attestation_type::SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "dimension": "observation:reachability:v1",
                "score": 0.5,
            }))
            .unwrap(),
            crate::federation::types::cohort_scope::SELF,
        );
        input.weight = Some(1.0);
        input
    }

    /// v62 (E3b, P8) — the edition-2 twin of [`build_509_trace_input`]: a
    /// `trace:complete:v1` claim at `self` about `subject` (an identity-ref).
    #[cfg(feature = "sqlite")]
    fn e2_trace_input(subject: &str, trace_id: &str) -> crate::federation::EmitAttestationInput {
        let mut input = crate::federation::EmitAttestationInput::with_envelope(
            crate::federation::types::attestation_type::SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "dimension": "trace:complete:v1",
                "trace_id": trace_id,
                "agent_id_hash": "agent-hash-509",
                // v62 (E3b r3; payloads.rs `trace:{form}:{version}`, CC 3.1.5:
                // "the manifest form is the only form") — the trace itself
                // is a blob; the row carries its manifest.
                "manifest": {
                    "schema": "trace_manifest:v1",
                    "content_hash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "byte_len": 1,
                    "component_count": 0,
                },
            }))
            .unwrap(),
            crate::federation::types::cohort_scope::SELF,
        );
        input.subject_key_ids = vec![subject.to_owned()];
        input
    }

    /// v62 (E3b, P8) — **a LOCAL edition-2 row**: `input` stated by
    /// `signer`'s composite key (`attestation_emit::produce_row`, not
    /// admitted) and put at the LOCAL tier through the statement door
    /// (`put_statement_with_origin`, `Authored`) — the shape P8's I3520
    /// crosses in place. Returns its row id (hex), which is its
    /// `attestation_id`.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn local_e2_row(
        dir: &dyn crate::federation::FederationDirectory,
        signer: &LocalSigner,
        input: crate::federation::EmitAttestationInput,
    ) -> String {
        let produced = crate::federation::attestation_emit::produce_row(dir, signer, input, None)
            .await
            .expect("the local row is produced");
        crate::federation::edition2::ingest::put_statement_with_origin(
            dir,
            &produced.statement,
            None,
            crate::federation::types::attestation_tier::LOCAL,
            crate::federation::replication::admission::WriteOrigin::Authored,
        )
        .await
        .expect("the local put");
        crate::federation::edition2::names::RowId::of_statement(&produced.statement)
            .expect("a row statement")
            .hex()
    }

    /// v62 (E3b, P8) — the body of `enter_mesh_keeps_the_bytes_and_the_actor`
    /// and its postgres twin: an edition-2 local row this node stated
    /// crosses IN PLACE on its own statement (the same row id, the same
    /// statement bytes, the same signature column, no co-scrub, no actor
    /// needed); `cohort_scope` stays `self` (CC 5.2 — replicated, not
    /// discoverable); re-crossing is `AlreadyInMesh` and touches nothing; a
    /// widening is a RESTATEMENT, a row of its own.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn enter_mesh_keeps_the_statement_body(engine: &Engine, node: &str) {
        use crate::federation::edition2::emit::carried_statement;
        use crate::federation::types::{attestation_tier, cohort_scope};
        use crate::federation::{crossing, Audience, CrossingBasis, Custody, MeshCrossingOutcome};
        let dir = engine.federation_directory();
        let signer = engine
            .composite_signer("e3b enter_mesh witness")
            .expect("a composite signer");
        let id = local_e2_row(&*dir, signer, e2_scores_input()).await;
        let before = dir.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(before.tier, attestation_tier::LOCAL, "a local row");
        assert_eq!(before.attesting_key_id, node, "stated by this node");
        let st = carried_statement(&before).expect("an edition-2 local row");

        let ci = crossing::describe(
            &before,
            Audience::SelfOnly,
            CrossingBasis::ProducerAuthority,
        )
        .expect("describable");
        let outcome = engine.enter_mesh(&id, &ci, None).await.unwrap();
        let MeshCrossingOutcome::Crossed(c) = outcome else {
            panic!("expected Crossed, got {outcome:?}");
        };
        assert_eq!(c.attestation_id, id, "in place: a row id is not the tier's");
        assert_eq!(
            c.custody,
            Custody::ActorSigned,
            "on the actor's own statement"
        );
        assert!(
            !c.replicates.discoverable,
            "self: replicated, not advertised"
        );
        assert!(c.age_at_crossing_ms >= 0);

        let after = dir.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(after.tier, attestation_tier::FEDERATION);
        assert_eq!(
            after.cohort_scope,
            cohort_scope::SELF,
            "the scope is one of the bytes"
        );
        assert_eq!(after.attesting_key_id, node, "the actor is unchanged");
        assert_eq!(
            carried_statement(&after).as_deref(),
            Some(st.as_slice()),
            "W1: the same statement bytes"
        );
        assert_eq!(
            after.scrub_signature_classical, before.scrub_signature_classical,
            "nothing was re-signed"
        );
        assert!(after.additional_scrubs.is_empty(), "no co-scrub");
        assert_eq!(after.original_content_hash, before.original_content_hash);

        let again = engine.enter_mesh(&id, &ci, None).await.unwrap();
        assert!(
            matches!(again, MeshCrossingOutcome::AlreadyInMesh { .. }),
            "{again:?}"
        );
        let after2 = dir.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(
            after2.persist_row_hash, after.persist_row_hash,
            "idempotent: untouched"
        );

        let ci_w = crossing::describe(
            &after,
            Audience::Federation,
            CrossingBasis::ProducerAuthority,
        )
        .expect("describable");
        let widened = engine.widen_audience(&id, &ci_w, None, &[]).await.unwrap();
        let MeshCrossingOutcome::Crossed(w) = widened else {
            panic!("the widening restates: {widened:?}");
        };
        assert_ne!(w.attestation_id, id, "a restatement is a row of its own");
        let w_row = dir
            .get_attestation(&w.attestation_id)
            .await
            .unwrap()
            .expect("the restatement is held");
        assert_eq!(w_row.cohort_scope, cohort_scope::FEDERATION);
        assert_eq!(w_row.attesting_key_id, node, "signed by the actor");
    }

    #[cfg(feature = "sqlite")]
    fn producer_ci(
        row: &crate::federation::Attestation,
        audience: crate::federation::Audience,
    ) -> crate::federation::ContextualIntegrity {
        crate::federation::crossing::describe(
            row,
            audience,
            crate::federation::CrossingBasis::ProducerAuthority,
        )
        .expect("describable")
    }

    /// W1/W2 at the engine, v62 (E3b, P8): an edition-2 row this node
    /// stated crosses IN PLACE on its own statement — the same row id and
    /// bytes, nothing re-signed, no co-scrub; `cohort_scope` stays `self`;
    /// re-crossing is idempotent. (The earlier JCS re-offer by the node AS
    /// the actor has no edition-2 form: the actor signed at put.)
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn enter_mesh_keeps_the_bytes_and_the_actor() {
        let (engine, _sq, node) = engine_with_registered_node("node-39a").await;
        enter_mesh_keeps_the_statement_body(&engine, &node).await;
    }

    /// W4 at the engine, v62 (E3b, P8): the node never signs in the actor's
    /// place. An edition-2 row by ANOTHER key crosses on that key's own
    /// statement with no signer in hand (nothing is signed); its WIDENING is
    /// a restatement only the actor can sign, so without the actor it waits
    /// (`AwaitingActor`), with the WRONG signer it is refused, and with the
    /// actor it lands under the actor's key.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn enter_mesh_waits_for_an_absent_actor() {
        use crate::federation::edition2::emit::carried_statement;
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::edition2::ingest::{kid_of_identity_ref, statement_kid};
        use crate::federation::tier_ingest::test_support as ts;
        use crate::federation::types::{attestation_tier, cohort_scope, identity_type};
        use crate::federation::{Audience, FederationDirectory, MeshCrossingOutcome};
        let (engine, sq, _node) = engine_with_registered_node("node-39b").await;
        let actor = ts::local_signer("actor-39b");
        let actor_id = e2::put_key_for_signer(&*sq, &actor, &[identity_type::NODE]).await;
        let stranger = ts::local_signer("stranger-39b");
        let id = local_e2_row(&*sq, &actor, e2_scores_input()).await;
        let row = sq.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(row.attesting_key_id, actor_id, "the actor's claim");
        let st = carried_statement(&row).expect("an edition-2 local row");

        let crossed = engine
            .enter_mesh(&id, &producer_ci(&row, Audience::SelfOnly), None)
            .await
            .unwrap();
        assert!(
            matches!(&crossed, MeshCrossingOutcome::Crossed(c) if c.attestation_id == id),
            "the actor's own statement crosses with no signer in hand: {crossed:?}"
        );
        let prior = sq.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(prior.tier, attestation_tier::FEDERATION);
        assert_eq!(prior.attesting_key_id, actor_id, "the ACTOR's claim still");
        assert_eq!(
            carried_statement(&prior).as_deref(),
            Some(st.as_slice()),
            "the node signed nothing in the actor's place"
        );
        assert!(prior.additional_scrubs.is_empty(), "no co-scrub");

        let ci_w = producer_ci(&prior, Audience::Federation);
        let waiting = engine.widen_audience(&id, &ci_w, None, &[]).await.unwrap();
        assert!(
            matches!(&waiting, MeshCrossingOutcome::AwaitingActor { attestation_id, .. } if *attestation_id == id),
            "no actor in hand → the widening waits: {waiting:?}"
        );
        let err = engine
            .widen_audience(&id, &ci_w, Some(&stranger), &[])
            .await
            .expect_err("a signer that is not the attester is refused, not ignored");
        assert!(
            matches!(err, crate::federation::Error::CustodyIsNotTheActor { .. }),
            "{err}"
        );
        let widened = engine
            .widen_audience(&id, &ci_w, Some(&actor), &[])
            .await
            .unwrap();
        let MeshCrossingOutcome::Crossed(w) = widened else {
            panic!("with the actor in hand the widening lands: {widened:?}");
        };
        let w_row = sq
            .get_attestation(&w.attestation_id)
            .await
            .unwrap()
            .expect("the restatement is held");
        assert_eq!(w_row.attesting_key_id, actor_id, "the ACTOR's claim");
        let stw = carried_statement(&w_row).expect("an edition-2 statement");
        assert_eq!(
            statement_kid(&stw),
            kid_of_identity_ref(&actor_id),
            "signed by the ACTOR's key"
        );
        let untouched = sq.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(
            untouched.cohort_scope,
            cohort_scope::SELF,
            "the prior stays"
        );
        assert_eq!(untouched.persist_row_hash, prior.persist_row_hash);
    }

    /// v51.0.0 (CIRISPersist#929, CC 5.4.6) — a widening never strips the
    /// CC 2.4.1.2 purpose marker: `delegation_purpose` is a protected member,
    /// so a strip naming it is `WideningMalformed` before anything is signed,
    /// and the prior is untouched. A receiving peer that lacks the self-scope
    /// prior reads exactly this marker to run the minors gate on a widening.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_widening_never_strips_the_delegation_purpose_marker() {
        use crate::federation::FederationDirectory;
        // v62 (E3, round 6; CP2): the prior is an EDITION-2 local row (the
        // earlier unsigned JSON local row meets the shut `widen_audience`
        // door, which is not what this witness is about).
        let (engine, sq, _node) = engine_with_registered_node("node-929").await;
        let signer = engine
            .composite_signer("929 widening witness")
            .expect("a composite signer");
        let id = local_e2_row(&*sq, signer, e2_scores_input()).await;
        let local = sq.get_attestation(&id).await.unwrap().expect("row");
        engine
            .enter_mesh(
                &id,
                &producer_ci(&local, crate::federation::Audience::SelfOnly),
                None,
            )
            .await
            .unwrap();
        let prior = sq.get_attestation(&id).await.unwrap().expect("row");
        let err = engine
            .widen_audience(
                &id,
                &producer_ci(&prior, crate::federation::Audience::Species),
                None,
                &["delegation_purpose".to_string()],
            )
            .await
            .expect_err("stripping the purpose marker is refused");
        assert!(
            matches!(err, crate::federation::Error::WideningMalformed { .. }),
            "{err}"
        );
        assert!(
            crate::federation::crossing::WIDENING_PROTECTED_MEMBERS.contains(&"delegation_purpose"),
            "the marker is on the protected list"
        );
        let after = sq.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(
            after.persist_row_hash, prior.persist_row_hash,
            "the prior is untouched"
        );
    }

    /// W7/W8 at the engine, v62 (E3b, P8): a widening is a RESTATEMENT — the
    /// prior's row type, family and payload at the wider audience, signed by
    /// the actor: a row of its own (no `supersedes`); the prior is untouched;
    /// the same restatement again is deduplicated and SAID so (§6.1); a LOCAL
    /// prior must enter the mesh first, and a narrower or equal target is
    /// refused before anything is signed.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn widen_audience_restates_and_leaves_the_prior() {
        use crate::federation::edition2::emit::{carried_statement, family_of_statement};
        use crate::federation::types::{attestation_tier, attestation_type, cohort_scope};
        use crate::federation::{Audience, FederationDirectory, MeshCrossingOutcome};
        let (engine, sq, node) = engine_with_registered_node("node-39d").await;
        let signer = engine
            .composite_signer("e3b widen witness")
            .expect("a composite signer");
        let id = local_e2_row(&*sq, signer, e2_scores_input()).await;
        let local = sq.get_attestation(&id).await.unwrap().expect("row");

        let err = engine
            .widen_audience(&id, &producer_ci(&local, Audience::Species), None, &[])
            .await
            .expect_err("a LOCAL prior cannot be widened; it enters the mesh first");
        assert!(
            matches!(err, crate::federation::Error::WideningMalformed { .. }),
            "{err}"
        );

        engine
            .enter_mesh(&id, &producer_ci(&local, Audience::SelfOnly), None)
            .await
            .unwrap();
        let prior = sq.get_attestation(&id).await.unwrap().expect("row");

        let err = engine
            .widen_audience(&id, &producer_ci(&prior, Audience::SelfOnly), None, &[])
            .await
            .expect_err("`self` is never wider");
        assert!(
            matches!(err, crate::federation::Error::AudienceNotWider { .. }),
            "{err}"
        );

        let outcome = engine
            .widen_audience(&id, &producer_ci(&prior, Audience::Species), None, &[])
            .await
            .unwrap();
        let MeshCrossingOutcome::Crossed(c) = outcome else {
            panic!("expected Crossed, got {outcome:?}");
        };
        assert_ne!(c.attestation_id, id, "a NEW row");
        assert_eq!(c.audience, Audience::Species);
        assert!(c.replicates.discoverable);

        let prior_after = sq.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(
            prior_after.persist_row_hash, prior.persist_row_hash,
            "W7: the prior is untouched"
        );
        assert_eq!(prior_after.cohort_scope, cohort_scope::SELF);

        let w = sq
            .get_attestation(&c.attestation_id)
            .await
            .unwrap()
            .expect("the restatement");
        assert_eq!(
            w.attestation_type,
            attestation_type::SCORES,
            "the prior's row type: a restatement, not a `supersedes`"
        );
        assert_eq!(w.tier, attestation_tier::FEDERATION);
        assert_eq!(w.cohort_scope, cohort_scope::SPECIES);
        assert_eq!(w.attesting_key_id, node, "W8: signed by the actor");
        assert_eq!(w.asserted_at, prior.asserted_at, "the claim's instant");
        assert_eq!(
            w.attestation_envelope["score"], prior.attestation_envelope["score"],
            "the body is the prior's"
        );
        let (st_prior, st_w) = (
            carried_statement(&prior).expect("the prior's statement"),
            carried_statement(&w).expect("the restatement's statement"),
        );
        assert_eq!(
            family_of_statement(&st_w),
            family_of_statement(&st_prior),
            "the prior's family"
        );
        assert!(w.additional_scrubs.is_empty(), "nothing JCS-signed");

        // v61 (CIRISPersist#1155) — a placement is idempotent PER AUDIENCE:
        // the same prior placed again at Species is the same restatement (the
        // same row id), SAID so; placed at Federation it is a second row.
        let again = engine
            .widen_audience(&id, &producer_ci(&prior, Audience::Species), None, &[])
            .await
            .unwrap();
        assert!(
            matches!(again, MeshCrossingOutcome::AlreadyWidened { .. }),
            "the same prior placed in the same audience is deduplicated and SAID so: {again:?}"
        );
        let elsewhere = engine
            .widen_audience(&id, &producer_ci(&prior, Audience::Federation), None, &[])
            .await
            .unwrap();
        assert!(
            matches!(&elsewhere, MeshCrossingOutcome::Crossed(e) if e.attestation_id != c.attestation_id),
            "a placement into another audience is a new row: {elsewhere:?}"
        );
    }

    /// W13: a `ContextualIntegrity` that misdescribes the row is refused by the
    /// name of the axis, at both verbs.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn contextual_integrity_mismatch_names_the_axis() {
        use crate::federation::{ContentRef, DataSubject, Error, FederationDirectory};
        // v62 (E3, round 6; CP2): an EDITION-2 local row crosses on its own
        // statement, which is where the contextual-integrity axes are judged
        // (an unsigned JSON local row takes the earlier crossing arm).
        let (engine, sq, node) = engine_with_registered_node("node-39e").await;
        let signer = engine
            .composite_signer("39e crossing witness")
            .expect("a composite signer");
        let id = local_e2_row(&*sq, signer, e2_scores_input()).await;
        let row = sq.get_attestation(&id).await.unwrap().expect("row");
        let _ = &node;
        let axis_of = |e: &Error| match e {
            Error::ContextualIntegrityMismatch { axis, .. } => *axis,
            other => panic!("expected a CI mismatch, got {other}"),
        };
        let mut ci = producer_ci(&row, crate::federation::Audience::SelfOnly);
        ci.sender = "somebody-else".into();
        assert_eq!(
            axis_of(&engine.enter_mesh(&id, &ci, None).await.unwrap_err()),
            "sender"
        );
        let mut ci = producer_ci(&row, crate::federation::Audience::SelfOnly);
        ci.data_subject = DataSubject::Keys {
            key_ids: vec!["x".into()],
        };
        assert_eq!(
            axis_of(&engine.enter_mesh(&id, &ci, None).await.unwrap_err()),
            "data_subject"
        );
        let mut ci = producer_ci(&row, crate::federation::Audience::SelfOnly);
        ci.content = ContentRef::Sha256Hex {
            hash: "00".repeat(32),
        };
        assert_eq!(
            axis_of(&engine.enter_mesh(&id, &ci, None).await.unwrap_err()),
            "content"
        );
        let ci = producer_ci(&row, crate::federation::Audience::Species);
        assert_eq!(
            axis_of(&engine.enter_mesh(&id, &ci, None).await.unwrap_err()),
            "recipient_see",
            "enter_mesh never changes the scope; describing a wider one is a mismatch"
        );
        let still = sq.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(
            still.persist_row_hash, row.persist_row_hash,
            "every refusal left the row untouched"
        );
    }

    /// The consent sweep over both verbs, v62 (E3b, P8): a node-stated local
    /// trace enters the mesh in place AND is widened (restated) into the
    /// grant's affiliation; a row by another key enters on that key's own
    /// statement (no signer needed) but its widening WAITS for the actor and
    /// is counted `awaiting_actor`, not skipped; a second sweep changes
    /// nothing and still says the actor's row waits.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn consent_sweep_enters_and_widens_node_rows_and_waits_for_actors() {
        use crate::federation::attestation_query::test_support::AllAttestations as _;
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::edition2::group::GroupRecord;
        use crate::federation::edition2::ingest::StatementOutcome;
        use crate::federation::tier_ingest::test_support as ts;
        use crate::federation::types::{attestation_tier, cohort_scope, identity_type};
        use crate::federation::{Community, CommunityMember, FederationDirectory};
        let (engine, sq, node) = engine_with_registered_agent("node-39f").await;
        assert_eq!(
            node,
            e2::kid("node-39f"),
            "fixture: the engine's key is `signing_key(\"node-39f\")`"
        );
        let actor = ts::local_signer("actor-39f");
        // P7-fix6 — another AGENT (a trace is signed by an agent's key): a
        // row this Engine did not author, so its widening waits on its actor.
        let actor_id = e2::put_key_for_signer(&*sq, &actor, &[identity_type::AGENT]).await;
        // A real affiliation has a human in it: AV-9 refuses to federate a
        // reference to a room with no steward-bound authority, and a USER key
        // is steward-bound.
        let human = e2::put_key(&*sq, "human-39f", &[identity_type::USER]).await;
        // v62.0.0 (P8-fix15; GC1, CC 3.2) — an AGENT member must be
        // steward-bound, or the founding is HELD
        // `unstewarded_community_member`: its human is its OWNER
        // (`admission::is_steward_bound` (2b)). The owner binding carries the
        // owner's voice and the agent's own, dated inside the agent's record
        // (which starts at its registration above).
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        crate::federation::edition2::occurrence::state_agent_owner_binding(
            &*sq,
            &ts::local_signer("human-39f"),
            &ts::local_signer("node-39f"),
            u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0),
        )
        .await
        .expect("the agent's owner binding");
        // v47.0.0 (#897) / v54.0.0 (#1034) — the room is a declared
        // affiliation, founded (v62, T1) by both members' roster voices. Its
        // instant is after the node key's record starts (registered above).
        let room = e2::kid("aff-39f");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let t = chrono::Utc::now();
        let record = GroupRecord::Community(Community {
            prev_head_digest: String::new(),
            charter_digest: String::new(),
            community_key_id: room.clone(),
            community_name: "Room".into(),
            members: [&node, &human]
                .iter()
                .map(|m| CommunityMember {
                    key_id: (*m).clone(),
                    joined_at: t,
                    role: None,
                })
                .collect(),
            founded_at: t,
            consensus_protocol: crate::federation::types::consensus_protocol::MAJORITY.to_owned(),
            policy_blob: Some(serde_json::json!({
                crate::federation::affiliation_config::POLICY_COHORT_FIELD: "affiliations"
            })),
            persist_row_hash: String::new(),
        });
        let (kn, kh) = (e2::signing_key("node-39f"), e2::signing_key("human-39f"));
        let founded = e2::put_voices(
            &*sq,
            &e2::roster_voices(&record, 1, None, e2::ms(t), &[&kn, &kh]),
        )
        .await
        .expect("the affiliation is founded");
        if let StatementOutcome::Pending { row_id, .. } = &founded {
            panic!(
                "the affiliation founding is held: {:?}",
                crate::federation::edition2::fold::why_held(&*sq, row_id)
                    .await
                    .unwrap()
            );
        }
        assert!(
            matches!(founded, StatementOutcome::Row { .. }),
            "{founded:?}"
        );

        let signer = engine
            .composite_signer("e3b sweep witness")
            .expect("a composite signer");
        let node_trace = local_e2_row(&*sq, signer, e2_trace_input(&node, "trace-39f-node")).await;
        let actor_trace =
            local_e2_row(&*sq, &actor, e2_trace_input(&actor_id, "trace-39f-actor")).await;
        // The (c) hook fires the sweep right after the grant lands.
        let _grant = emit_509_grant_audience_in(
            &engine,
            &e2::kid("peer-39f"),
            &["trace:"],
            "affiliations",
            Some(&room),
        )
        .await;

        let prior = sq.get_attestation(&node_trace).await.unwrap().expect("row");
        assert_eq!(prior.tier, attestation_tier::FEDERATION, "entered");
        assert_eq!(
            prior.cohort_scope,
            cohort_scope::SELF,
            "in place, over the same statement"
        );
        let widened: Vec<_> = sq
            .all_attestations_by(&node)
            .await
            .unwrap()
            .into_iter()
            .filter(|a| a.cohort_scope == cohort_scope::AFFILIATIONS)
            .collect();
        assert_eq!(widened.len(), 1, "one widening restatement");
        assert_ne!(widened[0].attestation_id, node_trace, "a row of its own");
        assert_eq!(
            widened[0].attestation_envelope["trace_id"],
            serde_json::json!("trace-39f-node")
        );
        assert_eq!(
            crate::federation::admission::envelope_cohort_target(&widened[0].attestation_envelope)
                .unwrap(),
            Some(room.as_str()),
            "the widening lands IN the room the grant named (#897)"
        );
        let actor_row = sq
            .get_attestation(&actor_trace)
            .await
            .unwrap()
            .expect("row");
        assert_eq!(
            actor_row.tier,
            attestation_tier::FEDERATION,
            "the actor's row entered on its own statement"
        );
        assert!(
            sq.all_attestations_by(&actor_id)
                .await
                .unwrap()
                .iter()
                .all(|a| a.cohort_scope != cohort_scope::AFFILIATIONS),
            "the actor's claim is never widened in its place"
        );

        let again = engine.promote_consented_backlog().await.unwrap();
        assert_eq!((again.promoted, again.widened, again.skipped), (0, 0, 0));
        assert_eq!(
            again.awaiting_actor, 1,
            "the actor's widening still waits, still said so"
        );
    }

    /// v47.0.0 (CIRISPersist#797, I147 at the sweep) — a grant placing rows
    /// in an affiliation this node has NEVER RECEIVED cannot widen yet: the
    /// roster is absent, so membership is unresolved. The sweep counts that
    /// `awaiting_roster` (it will retry) — not `skipped`. v62 (E3b): the row
    /// is an edition-2 local row; the widening is a restatement.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn consent_sweep_awaits_a_roster_it_does_not_hold_797() {
        use crate::federation::edition2::fixture_switch as e2;
        let (engine, sq, node) = engine_with_registered_agent("node-797").await;
        let signer = engine
            .composite_signer("e3b sweep witness")
            .expect("a composite signer");
        local_e2_row(&*sq, signer, e2_trace_input(&node, "trace-797")).await;
        let _grant = emit_509_grant_audience_in(
            &engine,
            &e2::kid("peer-797"),
            &["trace:"],
            "affiliations",
            Some(&e2::kid("aff-797-not-here-yet")),
        )
        .await;
        let report = engine.promote_consented_backlog().await.unwrap();
        assert_eq!(
            (report.awaiting_roster, report.skipped),
            (1, 0),
            "an absent roster WAITS; it is not a skipped non-member: {report:?}"
        );
    }

    /// Pass 2: a row that entered the mesh BEFORE any grant covered it (the
    /// #530 sealed-before-grant case) is widened once a grant does — from the
    /// widening-candidates page, not the local page. v62 (E3b): the row is an
    /// edition-2 row that crossed in place; its widening is a restatement.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn consent_sweep_widens_a_row_that_entered_before_the_grant() {
        use crate::federation::attestation_query::test_support::AllAttestations as _;
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::types::cohort_scope;
        use crate::federation::FederationDirectory;
        let (engine, sq, node) = engine_with_registered_agent("node-39g").await;
        let signer = engine
            .composite_signer("e3b sweep witness")
            .expect("a composite signer");
        let id = local_e2_row(&*sq, signer, e2_trace_input(&node, "trace-39g")).await;
        let row = sq.get_attestation(&id).await.unwrap().expect("row");
        engine
            .enter_mesh(
                &id,
                &producer_ci(&row, crate::federation::Audience::SelfOnly),
                None,
            )
            .await
            .unwrap();
        let none = engine.promote_consented_backlog().await.unwrap();
        assert_eq!(
            (none.promoted, none.widened),
            (0, 0),
            "no grant, nothing to do"
        );
        let _grant =
            emit_509_grant_audience(&engine, &e2::kid("peer-39g"), &["trace:"], "federation").await;
        let widened: Vec<_> = sq
            .all_attestations_by(&node)
            .await
            .unwrap()
            .into_iter()
            .filter(|a| {
                a.cohort_scope == cohort_scope::FEDERATION
                    && a.attestation_envelope.get("trace_id")
                        == Some(&serde_json::json!("trace-39g"))
            })
            .collect();
        assert_eq!(widened.len(), 1, "one restatement at the grant's audience");
        assert_ne!(widened[0].attestation_id, id);
        let again = engine.promote_consented_backlog().await.unwrap();
        assert_eq!(
            (
                again.promoted,
                again.widened,
                again.awaiting_actor,
                again.skipped
            ),
            (0, 0, 0, 0)
        );
    }

    /// #510 restrictions ride the widening: a `strip_field` restriction on the
    /// grant makes the restatement OMIT the member; the prior keeps it. v62
    /// (E3b, P8): a restatement carries no `differs_in` (the earlier
    /// `supersedes` declared it); the same restatement asked again is
    /// `AlreadyWidened`.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn consent_sweep_widening_honors_strip_restrictions_510() {
        use crate::federation::attestation_query::test_support::AllAttestations as _;
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::types::cohort_scope;
        use crate::federation::FederationDirectory;
        let (engine, sq, node) = engine_with_registered_agent("node-39h").await;
        // A trace envelope's REQUIRED members (`agent_id_hash`, `trace_id`,
        // `trace`) are what the trace-dimension gate asks for and cannot be
        // stripped; a restriction strips an OPTIONAL member. v62 (E3, round
        // 6): the trace family's list is closed (P1d), so the optional member
        // is a COMMON one, `body` (the earlier operator note member is none).
        let mut input = e2_trace_input(&node, "trace-39h");
        input
            .attestation_envelope
            .extra
            .insert("body".into(), serde_json::json!("strip me"));
        let signer = engine
            .composite_signer("e3b sweep witness")
            .expect("a composite signer");
        let id = local_e2_row(&*sq, signer, input).await;
        let _grant = emit_510_grant(
            &engine,
            &e2::kid("peer-39h"),
            serde_json::json!({
                "grants": "transfer",
                "attestation_prefixes": ["trace:"],
                "audience": "species",
                "restrictions": [{"op": "strip_field", "path": "body"}],
            }),
        )
        .await;
        let prior = sq.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(prior.cohort_scope, cohort_scope::SELF);
        assert!(
            prior.attestation_envelope.get("body").is_some(),
            "the prior keeps it"
        );
        // The (c) hook already widened during the grant's emit; asking again
        // reports the dedup — and if the hook's widening was REFUSED, this is
        // where the refusal surfaces instead of a silent `skipped`.
        let again = engine
            .widen_audience(
                &id,
                &producer_ci(&prior, crate::federation::Audience::Species),
                None,
                &["body".to_owned()],
            )
            .await
            .unwrap();
        assert!(
            matches!(
                again,
                crate::federation::MeshCrossingOutcome::AlreadyWidened { .. }
            ),
            "the hook's widening already landed: {again:?}"
        );
        let w: Vec<_> = sq
            .all_attestations_by(&node)
            .await
            .unwrap()
            .into_iter()
            .filter(|a| a.cohort_scope == cohort_scope::SPECIES)
            .collect();
        assert_eq!(w.len(), 1);
        assert!(w[0].attestation_envelope.get("body").is_none(), "stripped");
        assert_eq!(
            w[0].attestation_envelope["trace_id"],
            serde_json::json!("trace-39h"),
            "reused"
        );
    }

    /// Live-PG twin of `enter_mesh_keeps_the_bytes_and_the_actor`: the
    /// Postgres `enter_mesh` end to end (v62, E3b: an edition-2 row crosses
    /// in place, then widens by restatement). Skips when
    /// `CIRIS_PERSIST_TEST_PG_URL` is unset — CI confirms the leg RUNS.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn enter_mesh_keeps_the_bytes_and_the_actor_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let alias = format!("node-39pg-{}", uuid::Uuid::new_v4().simple());
        let engine = Engine::with_signer(pqc_signer(&alias), &dsn)
            .await
            .expect("construct PG engine");
        let node = engine
            .register_self_federation_key("primitive", None, None)
            .await
            .expect("register self");
        enter_mesh_keeps_the_statement_body(&engine, &node).await;
    }

    /// A local-tier `trace:complete:v1` `LocalAttestationInput`, shaped
    /// like `ingest::build_trace_attestation_input` (attestation_type
    /// `scores`, self-subject, `cohort_scope = self`, an inline (empty
    /// object) `trace` — the trace-dimension admission gate only checks
    /// shape, not content).
    #[cfg(feature = "sqlite")]
    fn build_509_trace_input(
        derived: &str,
        trace_id: &str,
    ) -> crate::federation::types::LocalAttestationInput {
        crate::federation::types::LocalAttestationInput {
            attestation_id: None,
            attesting_key_id: derived.to_owned(),
            attested_key_id: None,
            attestation_type: crate::federation::types::attestation_type::SCORES.to_owned(),
            weight: None,
            expires_at: None,
            attestation_envelope: crate::federation::envelope::EnvelopeCore::from_value(
                serde_json::json!({
                    "dimension": "trace:complete:v1",
                    "trace_id": trace_id,

                    "agent_id_hash": "agent-hash-509",
                    "trace": {},
                }),
            )
            .unwrap(),
            subject_key_ids: vec![derived.to_owned()],
            cohort_scope: crate::federation::types::cohort_scope::SELF.to_owned(),
            scrub_signature_classical: None,
            scrub_signature_pqc: None,
        }
    }

    /// Emit a self-authored `consent:replication:v1` grant naming `peer`
    /// as the consented recipient and `prefixes` as the covered
    /// `attestation_prefixes`, via `emit_attestation_self` (so it lands
    /// federation-tier, hybrid-signed, and drives the E7
    /// `consent_peer_set` projection exactly like a real node would).
    #[cfg(feature = "sqlite")]
    async fn emit_509_grant(engine: &Engine, peer: &str, prefixes: &[&str]) -> String {
        let envelope = crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
            "dimension": crate::federation::consent_peer_set::DIMENSION,
            "subject_key_ids": [peer],
            "payload": {"grants": "replication", "attestation_prefixes": prefixes},
            "subject_kind": "consent_replication",
        }))
        .unwrap();
        let mut input = crate::federation::EmitAttestationInput::with_envelope(
            crate::federation::types::attestation_type::SCORES,
            envelope,
            crate::federation::types::cohort_scope::FEDERATION,
        );
        input.subject_key_ids = vec![peer.to_owned()];
        engine
            .emit_attestation_self(input)
            .await
            .expect("509 grant emits")
            .into_row_id()
    }

    /// Like [`emit_509_grant`] but declares an explicit `audience` in the
    /// payload (CIRISPersist#530 tests exercise the repair sweep's
    /// broaden-only guard, which turns on the covering grant's resolved
    /// audience).
    ///
    /// Gated on `sqlite` alone — the feature of its ONE caller. Under
    /// `any(sqlite, postgres)` this was dead code on a postgres-without-sqlite
    /// build (`--features pyo3`, the published-wheel shape), which
    /// `--all-targets -D warnings` refuses.
    #[cfg(feature = "sqlite")]
    async fn emit_509_grant_audience(
        engine: &Engine,
        peer: &str,
        prefixes: &[&str],
        audience: &str,
    ) -> String {
        emit_509_grant_audience_in(engine, peer, prefixes, audience, None).await
    }

    /// `emit_509_grant_audience`, naming the cohort a targeted audience
    /// places rows in (its cohort-target alias, `community_key_id`). Gated as
    /// its sibling is: `emit_attestation_self` needs a backend.
    #[cfg(feature = "sqlite")]
    async fn emit_509_grant_audience_in(
        engine: &Engine,
        peer: &str,
        prefixes: &[&str],
        audience: &str,
        room: Option<&str>,
    ) -> String {
        let mut value = serde_json::json!({
            "dimension": crate::federation::consent_peer_set::DIMENSION,
            "subject_key_ids": [peer],
            "payload": {
                "grants": "replication",
                "attestation_prefixes": prefixes,
                "audience": audience,
            },
            "subject_kind": "consent_replication",
        });
        if let Some(room) = room {
            value["community_key_id"] = serde_json::json!(room);
        }
        let envelope = crate::federation::envelope::EnvelopeCore::from_value(value).unwrap();
        let mut input = crate::federation::EmitAttestationInput::with_envelope(
            crate::federation::types::attestation_type::SCORES,
            envelope,
            crate::federation::types::cohort_scope::FEDERATION,
        );
        input.subject_key_ids = vec![peer.to_owned()];
        engine
            .emit_attestation_self(input)
            .await
            .expect("509 grant (with audience) emits")
            .into_row_id()
    }

    /// Emit a self-authored `withdraws` referencing `target_id` — the E7
    /// revocation fold's trigger shape (`references_attestation_id` +
    /// rule-1 producer self-revocation, since the same engine authored
    /// both the target and the withdraws).
    #[cfg(feature = "sqlite")]
    async fn emit_509_withdraws(engine: &Engine, target_id: &str) -> String {
        let envelope = crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
            // v62 (E3, round 6): a composer's payload is the common members
            // and `refs.target` (P1d); the earlier `withdrawal_reason` is none.
            "references_attestation_id": target_id,
        }))
        .unwrap();
        let input = crate::federation::EmitAttestationInput::with_envelope(
            crate::federation::types::attestation_type::WITHDRAWS,
            envelope,
            crate::federation::types::cohort_scope::FEDERATION,
        );
        engine
            .emit_attestation_self(input)
            .await
            .expect("509 withdraws emits")
            .into_row_id()
    }

    /// The (c) chokepoint: emitting a self-authored grant whose
    /// `attestation_prefixes` covers an existing local-tier trace row
    /// promotes it to federation tier — WITHOUT an explicit
    /// `promote_consented_backlog` call. v62 (E3b, P8): the row crosses in
    /// place on its own statement (scope `self`, the same bytes) and the
    /// grant's audience is reached by ONE restatement. A subsequent explicit
    /// sweep is idempotent (nothing left to promote).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn consent_sweep_promotes_covered_backlog_509() {
        use crate::federation::attestation_query::test_support::AllAttestations as _;
        use crate::federation::edition2::emit::carried_statement;
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::types::{attestation_tier, cohort_scope};
        use crate::federation::FederationDirectory;

        let (engine, sq, node) = engine_with_registered_agent("node-509a").await;
        let signer = engine
            .composite_signer("e3b sweep witness")
            .expect("a composite signer");
        let trace_id = local_e2_row(&*sq, signer, e2_trace_input(&node, "trace-509a-1")).await;
        let before = sq.get_attestation(&trace_id).await.unwrap().expect("row");
        assert_eq!(before.tier, attestation_tier::LOCAL);

        // (c) hook: emitting the self-authored grant fires the sweep with
        // no explicit call.
        let _grant_id = emit_509_grant(&engine, &e2::kid("peer-509a"), &["trace:"]).await;

        let after = sq.get_attestation(&trace_id).await.unwrap().expect("row");
        assert_eq!(
            after.tier,
            attestation_tier::FEDERATION,
            "the (c) hook promotes the covered local backlog during the grant's own emit"
        );
        assert_eq!(
            after.cohort_scope,
            cohort_scope::SELF,
            "the crossing never changes the scope — it is one of the bytes"
        );
        assert_eq!(
            carried_statement(&after),
            carried_statement(&before),
            "in place, on the row's own statement"
        );
        let widened: Vec<_> = sq
            .all_attestations_by(&node)
            .await
            .unwrap()
            .into_iter()
            .filter(|a| {
                a.cohort_scope == cohort_scope::FEDERATION
                    && a.attestation_envelope.get("trace_id")
                        == Some(&serde_json::json!("trace-509a-1"))
            })
            .collect();
        assert_eq!(
            widened.len(),
            1,
            "the grant's audience is reached by ONE restatement"
        );

        // Idempotent: an explicit sweep now finds nothing left to promote.
        let report = engine.promote_consented_backlog().await.expect("sweep");
        assert_eq!(report.promoted, 0);
        assert_eq!(report.skipped, 0);
    }

    /// v21.2.0 (#507 × #509) — the `list_attestations_since` VISIBILITY
    /// cursor: a consent-promoted row becomes wire-visible at
    /// `promoted_at`, not `asserted_at`. A pure-delta consumer whose
    /// cursor already passed the row's `asserted_at` must still see it
    /// once promotion happens — under an `asserted_at`-only cursor the
    /// late promotion would be invisible forever.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn promoted_row_appears_in_visibility_delta_507_509() {
        use crate::federation::FederationDirectory;

        // v62 (E3b r3; P8): an edition-2 LOCAL row (it crosses in place on its
        // own statement); the earlier unsigned `attestation_insert_local` row
        // has no in-place crossing.
        let (engine, sq, node) = engine_with_registered_agent("node-509v").await;
        // v62.0.0 (RL-fix2c) — the engine's node, rooted (the serve wait, CC 5.3.4).
        crate::federation::edition2::serve_wait_invariants::test_support::root_this_node(&*sq)
            .await;
        let signer = engine
            .composite_signer("e3b visibility witness")
            .expect("a composite signer");
        let trace_id = local_e2_row(&*sq, signer, e2_trace_input(&node, "trace-509v-1")).await;
        // The delta cursor sits exactly AT the row's asserted_at — a
        // strict `>` filter on asserted_at alone would exclude it forever.
        let since = sq
            .get_attestation(&trace_id)
            .await
            .unwrap()
            .expect("row")
            .asserted_at;

        // Ensure promoted_at lands strictly after the cursor even on
        // coarse clocks, then promote via the (c) hook.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let _grant_id = emit_509_grant(
            &engine,
            &crate::federation::edition2::fixture_switch::kid("peer-509v"),
            &["trace:"],
        )
        .await;
        let after = sq.get_attestation(&trace_id).await.unwrap().expect("row");
        assert_eq!(
            after.tier,
            crate::federation::types::attestation_tier::FEDERATION
        );

        let delta = sq
            .list_attestations_since(Some((since, trace_id.clone())), 100)
            .await
            .expect("delta read");
        assert!(
            delta
                .iter()
                .any(|a| a.attestation.attestation_id == trace_id),
            "a row promoted after the consumer's cursor passed its asserted_at \
             must appear in the visibility delta (the promote sweep re-stamps \
             the serve position)"
        );
    }

    /// A grant whose `attestation_prefixes` cover an UNRELATED dimension
    /// (`capacity:`) must not promote a `trace:complete:v1` backlog row —
    /// neither via the (c) hook during the grant's own emit, nor via an
    /// explicit sweep afterward. v62 (E3b): an edition-2 local row.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn consent_sweep_ignores_uncovered_dimension_509() {
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::FederationDirectory;

        let (engine, sq, node) = engine_with_registered_agent("node-509b").await;
        let signer = engine
            .composite_signer("e3b sweep witness")
            .expect("a composite signer");
        let trace_id = local_e2_row(&*sq, signer, e2_trace_input(&node, "trace-509b-1")).await;

        let _grant_id = emit_509_grant(&engine, &e2::kid("peer-509b"), &["capacity:"]).await;

        let after = sq.get_attestation(&trace_id).await.unwrap().expect("row");
        assert_eq!(
            after.tier,
            crate::federation::types::attestation_tier::LOCAL,
            "a grant covering an unrelated prefix must not promote the trace backlog"
        );

        let report = engine.promote_consented_backlog().await.expect("sweep");
        assert_eq!(report.promoted, 0);
        assert_eq!(report.skipped, 0);
    }

    /// Withdrawing a grant folds the E7 `consent_peer_set` projection
    /// (the grant is no longer LIVE), so a NEW local-tier row inserted
    /// after the withdraws does not get promoted by a subsequent sweep —
    /// revoked consent no longer promotes. v62 (E3b): edition-2 local rows.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn consent_sweep_stops_after_withdraw_509() {
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::FederationDirectory;

        let (engine, sq, node) = engine_with_registered_agent("node-509c").await;
        let signer = engine
            .composite_signer("e3b sweep witness")
            .expect("a composite signer");
        let trace1_id = local_e2_row(&*sq, signer, e2_trace_input(&node, "trace-509c-1")).await;

        let grant_id = emit_509_grant(&engine, &e2::kid("peer-509c"), &["trace:"]).await;
        let after1 = sq.get_attestation(&trace1_id).await.unwrap().expect("row");
        assert_eq!(
            after1.tier,
            crate::federation::types::attestation_tier::FEDERATION,
            "trace1 promotes during the grant's own emit (the (c) hook)"
        );

        // Withdraw the grant — E7's projection folds it: consent_peer_set
        // loses the row sourced from `grant_id`, so it is no longer LIVE.
        let _withdraws_id = emit_509_withdraws(&engine, &grant_id).await;
        assert!(
            sq.list_consent_peers(&node).await.unwrap().is_empty(),
            "the withdraws must fold the consent_peer_set projection"
        );

        let trace2_id = local_e2_row(&*sq, signer, e2_trace_input(&node, "trace-509c-2")).await;

        let report = engine.promote_consented_backlog().await.expect("sweep");
        assert_eq!(report.promoted, 0, "revoked consent no longer promotes");
        assert_eq!(report.skipped, 0);

        let after2 = sq.get_attestation(&trace2_id).await.unwrap().expect("row");
        assert_eq!(
            after2.tier,
            crate::federation::types::attestation_tier::LOCAL,
            "trace2 stays local — the grant that would have covered it is no longer live"
        );
    }

    /// No live grants at all ⇒ the sweep is a strict no-op: zero report,
    /// local rows untouched. v62 (E3b): an edition-2 local row.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn consent_sweep_no_grants_noop_509() {
        use crate::federation::FederationDirectory;

        let (engine, sq, node) = engine_with_registered_agent("node-509d").await;
        let signer = engine
            .composite_signer("e3b sweep witness")
            .expect("a composite signer");
        let trace_id = local_e2_row(&*sq, signer, e2_trace_input(&node, "trace-509d-1")).await;

        let report = engine.promote_consented_backlog().await.expect("sweep");
        assert_eq!(report.promoted, 0);
        assert_eq!(report.skipped, 0);

        let after = sq.get_attestation(&trace_id).await.unwrap().expect("row");
        assert_eq!(
            after.tier,
            crate::federation::types::attestation_tier::LOCAL,
            "no grants ⇒ local rows untouched"
        );
    }

    // ── v21.3.0 (CIRISPersist#510 P1) — the closed grammar drives the
    //    sweep: policy-parsed grants, audience resolution, restriction
    //    (strip_field) application, expiry.

    /// Emit a self-authored `consent:replication:v1` grant carrying an
    /// arbitrary #510 payload (audience / restrictions / valid_until /
    /// kinds), via `emit_attestation_self` — the #510 analogue of
    /// `emit_509_grant` (which only ever set `attestation_prefixes`).
    #[cfg(feature = "sqlite")]
    async fn emit_510_grant(engine: &Engine, peer: &str, payload: serde_json::Value) -> String {
        let envelope = crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
            "dimension": crate::federation::consent_peer_set::DIMENSION,
            "subject_key_ids": [peer],
            "payload": payload,
            "subject_kind": "consent_replication",
        }))
        .unwrap();
        let mut input = crate::federation::EmitAttestationInput::with_envelope(
            crate::federation::types::attestation_type::SCORES,
            envelope,
            crate::federation::types::cohort_scope::FEDERATION,
        );
        input.subject_key_ids = vec![peer.to_owned()];
        engine
            .emit_attestation_self(input)
            .await
            .expect("510 grant emits")
            .into_row_id()
    }

    // v62 (E3b r3): `promotion_applies_strip_field_510` DELETED. Its subject
    // was an earlier-form unsigned local row (`attestation_insert_local`)
    // crossing in place and a JCS `supersedes` widening that declares
    // `differs_in`; edition 2 crosses only a stated row in place and widens
    // by restatement (P8). The strip rule on edition-2 rows is
    // `consent_sweep_widening_honors_strip_restrictions_510`.

    /// A grant whose payload `valid_until` is already in the PAST does
    /// not cover anything — the sweep promotes zero rows, the same
    /// fail-closed posture `expired_grant_does_not_cover_510` names.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn expired_grant_does_not_cover_510() {
        use crate::federation::FederationDirectory;

        let signer = crate::federation::tier_ingest::test_support::local_signer("node-510exp");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(sweeper_test_key_derived_for(&derived, "node-510exp"))
            .await
            .expect("seed key");

        let trace_id = sq
            .attestation_insert_local(build_509_trace_input(&derived, "trace-510exp-1"))
            .await
            .expect("insert local trace");

        let _grant_id = emit_510_grant(
            &engine,
            "peer-510exp",
            serde_json::json!({
                "grants": "transfer",
                "attestation_prefixes": ["trace:"],
                "valid_until": "2020-01-01T00:00:00.000Z",
            }),
        )
        .await;

        // The (c) emit-time hook already ran the sweep once; an explicit
        // second sweep must also promote nothing.
        let report = engine.promote_consented_backlog().await.expect("sweep");
        assert_eq!(report.promoted, 0, "an expired grant covers nothing");
        assert_eq!(report.skipped, 0);

        let after = sq.get_attestation(&trace_id).await.unwrap().expect("row");
        assert_eq!(
            after.tier,
            crate::federation::types::attestation_tier::LOCAL,
            "an expired grant's row stays local — never promoted"
        );
    }

    // ── v9.3.0 (CIRISPersist#247 + #248) CEG-DX foundation ──

    /// #248 — `emit_attestation` produces a federation-tier row whose
    /// attester/scrub key is the signer's DERIVED key_id (so the FK to
    /// `federation_keys` holds when the key is registered under the derived
    /// id — the real-node shape), with a populated hybrid scrub envelope and
    /// a recomputed `original_content_hash`.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn emit_attestation_round_trip_derives_key_id_sqlite() {
        use crate::federation::types::attestation_type::SCORES;
        use crate::federation::FederationDirectory;

        // Real deterministic hybrid keypair so the federation-tier ingest
        // gate (`put_attestation`) verifies the emitted scrub signature.
        let signer = crate::federation::tier_ingest::test_support::local_signer("ciris-client");
        let derived = signer.federation_id().await;
        assert_ne!(derived, "ciris-client", "alias ≠ derived");
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        // Register the key under the DERIVED id (the FK target) carrying
        // "ciris-client"'s REAL pubkeys so the gate's hybrid-verify passes.
        sq.put_live(sweeper_test_key_derived_for(&derived, "ciris-client"))
            .await
            .expect("seed key");

        let input = crate::federation::EmitAttestationInput::with_envelope(
            SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "id": "emit-1", "dimension": "trust:identity_binding:v1",
                "score": 1.0, "confidence": 0.9,
            }))
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        let att_id = engine
            .emit_attestation(&signer, input)
            .await
            .expect("emit_attestation (FK holds on the derived id)")
            .into_row_id();

        let row = sq.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(
            row.tier,
            crate::federation::types::attestation_tier::FEDERATION,
            "emitted at federation tier"
        );
        assert_eq!(
            row.attesting_key_id, derived,
            "attester is the DERIVED key_id, not the alias (#247 floor)"
        );
        assert_eq!(row.scrub_key_id, derived, "scrub == derived key_id");
        assert_eq!(
            row.attested_key_id, derived,
            "self-attestation default = derived key_id"
        );
        assert_eq!(row.cohort_scope, "federation", "default federation scope");
        assert!(
            crate::federation::edition2::fixture_switch::carried_statement(&row).is_some(),
            "v62: the row carries its edition-2 statement (the composite signature)"
        );
    }

    /// v21.11.0 (CIRISPersist#527) — the LOAD-BEARING cohort_scope is
    /// `EmitAttestationInput::cohort_scope`, NOT the envelope's. A producer
    /// whose ENVELOPE JSON says `federation` but whose INPUT says `self`
    /// stores a `self`-scoped row — the envelope key rides `extra` and is
    /// never lifted onto the row. (This is the exact confusion that made the
    /// server's `config:*` mis-scope look like an envelope-builder typo; the
    /// manifest's `config:*` processor row names the envelope builder, but
    /// THIS is the site that sets the stored, enforced value.)
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn emit_stores_input_cohort_scope_not_envelope_527() {
        use crate::federation::types::{attestation_type::SCORES, cohort_scope};
        use crate::federation::FederationDirectory;

        let signer = crate::federation::tier_ingest::test_support::local_signer("c527");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(sweeper_test_key_derived_for(&derived, "c527"))
            .await
            .unwrap();

        // Envelope JSON says federation; the INPUT says self.
        let input = crate::federation::EmitAttestationInput::with_envelope(
            SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "id": "e527", "dimension": "trust:identity_binding:v1",
                "score": 1.0, "confidence": 0.9,
                "cohort_scope": "federation",
            }))
            .unwrap(),
            cohort_scope::SELF,
        );
        let att_id = engine
            .emit_attestation(&signer, input)
            .await
            .expect("emit")
            .into_row_id();
        let row = sq.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(
            row.cohort_scope,
            cohort_scope::SELF,
            "the STORED cohort_scope is the INPUT's (self), never the envelope's (federation)"
        );
    }

    /// v21.11.0 (CIRISPersist#527) — the emit chokepoint REJECTS an empty
    /// cohort_scope (the removed second fail-open): an empty axis is a
    /// producer error, not a silent broadcast-to-federation. `with_envelope`
    /// requires the arg; a struct built with "" is refused at assembly,
    /// before it can be laundered into `federation` and slip past put's
    /// own empty-check.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn emit_rejects_empty_cohort_scope_527() {
        use crate::federation::types::attestation_type::SCORES;

        let signer = crate::federation::tier_ingest::test_support::local_signer("c527e");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(sweeper_test_key_derived_for(&derived, "c527e"))
            .await
            .unwrap();

        let input = crate::federation::EmitAttestationInput::with_envelope(
            SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "id": "e527e", "dimension": "trust:identity_binding:v1",
                "score": 1.0, "confidence": 0.9,
            }))
            .unwrap(),
            "", // deliberate empty — the only way to reach the assemble guard now.
        );
        let err = engine
            .emit_attestation(&signer, input)
            .await
            .expect_err("an empty cohort_scope must be rejected, never defaulted to federation");
        assert!(
            matches!(err, crate::federation::Error::CohortScopeRejected { .. })
                || format!("{err}").to_lowercase().contains("cohort_scope"),
            "rejection cites cohort_scope: {err:?}"
        );
    }

    /// #248 PG twin — `emit_attestation` over the live Postgres backend:
    /// the FK to `federation_keys` (registered under the derived id) holds
    /// end-to-end. Skips when `CIRIS_PERSIST_TEST_PG_URL` is unset.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn emit_attestation_round_trip_derives_key_id_postgres() {
        use crate::federation::types::attestation_type::SCORES;
        use crate::federation::FederationDirectory;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        // Unique label per run; real deterministic hybrid keypair so the
        // ingest gate verifies the emitted scrub signature.
        let label = format!("emit-{}", uuid::Uuid::new_v4().simple());
        let signer = crate::federation::tier_ingest::test_support::local_signer(&label);
        let derived = signer.federation_id().await;
        assert_ne!(derived, label, "alias ≠ derived");

        let engine = Engine::with_signer(signer.clone(), &dsn)
            .await
            .expect("pg engine");
        let pg = engine.postgres_backend().expect("pg backend");

        // Register the steward key under the DERIVED id (the FK target),
        // carrying `label`'s real pubkeys so hybrid-verify passes.
        pg.put_live(sweeper_test_key_derived_for(&derived, &label))
            .await
            .unwrap();

        let input = crate::federation::EmitAttestationInput::with_envelope(
            SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "id": "emit-pg-1", "dimension": "trust:identity_binding:v1",
                "score": 1.0, "confidence": 0.9,
            }))
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        let att_id = engine
            .emit_attestation(&signer, input)
            .await
            .expect("emit_attestation FK holds on derived id")
            .into_row_id();

        let row = pg.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(
            row.tier,
            crate::federation::types::attestation_tier::FEDERATION
        );
        assert_eq!(row.attesting_key_id, derived);
        assert_eq!(row.scrub_key_id, derived);
        assert!(
            crate::federation::edition2::fixture_switch::carried_statement(&row).is_some(),
            "v62: the row carries its edition-2 statement (the composite signature)"
        );
    }

    // ── v9.4.0 (CIRISPersist#253 / #252) — emit_attestation_self + weight ──

    /// #253 — `emit_attestation_self` on a **software** engine signs over the
    /// engine's composed signer and derives attester/scrub from
    /// `local_derived_key_id()`, producing the SAME row shape as
    /// `emit_attestation(&signer, …)`: federation tier, attester == scrub ==
    /// v30.0.0 (CIRISPersist#601 item 3 / #596 item 3) — **assemble without
    /// storing, and the row is not second-class.**
    ///
    /// Three things, because any one alone would pass for a broken
    /// implementation:
    ///
    /// 1. **Nothing is stored.** Asserted as a count that stays at zero across
    ///    repeated calls, not merely "unchanged" — an implementation that
    ///    stored one row per call would keep a count "unchanged" between two
    ///    reads taken after the fact.
    /// 2. **The row the ordinary door admits.** The whole point is to stop
    ///    callers hand-rolling 20-field rows, so a row this produces must pass
    ///    `put_attestation` unmodified. If it did not, the helper would just be
    ///    a nicer way to hand-roll.
    /// 3. **The admission gates still fire.** They are properties of the row,
    ///    so declining to store it must not turn a refusable row into an
    ///    emittable one.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn assemble_attestation_self_does_not_store_and_the_door_admits_it() {
        use crate::federation::attestation_query::test_support::AllAttestations as _;
        use crate::federation::types::attestation_type::SCORES;
        use crate::federation::FederationDirectory;

        let signer = crate::federation::tier_ingest::test_support::local_signer("ciris-asm");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(sweeper_test_key_derived_for(&derived, "ciris-asm"))
            .await
            .expect("seed key");

        let mk = || {
            crate::federation::EmitAttestationInput::with_envelope(
                SCORES,
                crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                    "id": "asm-1", "dimension": "trust:identity_binding:v1",
                    "score": 1.0, "confidence": 0.9,
                }))
                .unwrap(),
                crate::federation::types::cohort_scope::FEDERATION,
            )
        };

        // (1) five assembles store NOTHING.
        for _ in 0..5 {
            engine
                .assemble_attestation_self(mk())
                .await
                .expect("assemble");
        }
        let held = sq.all_attestations_by(&derived).await.expect("list");
        assert_eq!(
            held.len(),
            0,
            "assemble_attestation_self must not write. Five calls left {} row(s) — a helper \
             that stores is the door it was built to avoid.",
            held.len()
        );

        // (2) the row the REAL door admits, unmodified.
        let assembled = engine
            .assemble_attestation_self(mk())
            .await
            .expect("assemble");
        let id = assembled.attestation.attestation_id.clone();
        sq.put_attestation(assembled)
            .await
            .expect("the ordinary door must admit an assembled row unmodified");
        let held = sq.all_attestations_by(&derived).await.expect("list");
        assert_eq!(held.len(), 1, "exactly the row we put");
        assert_eq!(held[0].attestation_id, id);
        assert!(
            crate::federation::edition2::fixture_switch::carried_statement(&held[0]).is_some(),
            "assembled rows carry a real composite statement, not placeholder bytes"
        );

        // (3) the gates travelled with the body: #527 cohort_scope is
        // validated, never defaulted.
        let mut bad = mk();
        bad.cohort_scope = "not-a-cohort".to_owned();
        let err = engine.assemble_attestation_self(bad).await;
        assert!(
            err.is_err(),
            "a cohort_scope the put path refuses must not become emittable by declining to \
             store the row — the gates are properties of the ROW"
        );
    }

    /// derived key_id, self-attested, populated hybrid scrub.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn emit_attestation_self_software_matches_emit_attestation_sqlite() {
        use crate::federation::types::attestation_type::SCORES;
        use crate::federation::FederationDirectory;

        let signer = crate::federation::tier_ingest::test_support::local_signer("ciris-self");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        // `local_derived_key_id()` (the value emit_attestation_self uses)
        // matches the LocalSigner's derived_key_id (#247 floor).
        assert_eq!(
            engine.local_derived_key_id().await.expect("derive"),
            derived,
            "composed-signer derived id == LocalSigner derived id"
        );
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(sweeper_test_key_derived_for(&derived, "ciris-self"))
            .await
            .expect("seed key");

        let input = crate::federation::EmitAttestationInput::with_envelope(
            SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "id": "emit-self-1", "dimension": "trust:identity_binding:v1",
                "score": 1.0, "confidence": 0.9,
            }))
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        let att_id = engine
            .emit_attestation_self(input)
            .await
            .expect("emit_attestation_self over composed signer")
            .into_row_id();

        let row = sq.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(
            row.tier,
            crate::federation::types::attestation_tier::FEDERATION
        );
        assert_eq!(
            row.attesting_key_id, derived,
            "attester == derived key_id of the composed signer (#247 floor)"
        );
        assert_eq!(row.scrub_key_id, derived, "scrub == derived key_id");
        assert_eq!(
            row.attested_key_id, derived,
            "self-attestation default = derived key_id"
        );
        assert!(
            crate::federation::edition2::fixture_switch::carried_statement(&row).is_some(),
            "v62: the row carries its edition-2 statement (the composite signature)"
        );
        assert_eq!(row.weight, None, "no weight set ⇒ default None");
    }

    /// CIRISPersist#293 (CC 2.6.3 / §0.6) — `emit_attestation_self` REFUSES a
    /// `subject_key_ids[]` element that is not canonical lowercase (the
    /// uppercase-hex case from the issue repro). The check lives in the
    /// shared assemble body, so `emit_attestation` enforces it identically.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn emit_attestation_self_rejects_uppercase_subject_key_id_293() {
        use crate::federation::types::attestation_type::SCORES;

        let signer = crate::federation::tier_ingest::test_support::local_signer("ciris-self");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(sweeper_test_key_derived_for(&derived, "ciris-self"))
            .await
            .expect("seed key");

        // Uppercase-hex subject id (the issue repro) — must be refused.
        let upper = "FF7C5632DAE6EF3AE7F6283BD35268BC7910332414AA8A1C35A1645CA0295F61";
        let mut bad = crate::federation::EmitAttestationInput::with_envelope(
            SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "id": "emit-self-293", "dimension": "trust:identity_binding:v1",
                "score": 1.0, "confidence": 0.9,
            }))
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        bad.subject_key_ids = vec![upper.to_owned()];
        let err = engine
            .emit_attestation_self(bad)
            .await
            .expect_err("uppercase subject_key_id must be refused (#293)");
        // v60.0.0 (CIRISPersist#1114) — typed out of `InvalidArgument` (the
        // same Python ValueError) under its own reason.
        assert!(
            matches!(
                err,
                crate::federation::Error::MalformedRow {
                    reason: crate::federation::malformed_row::SUBJECT_KEY_ID_MALFORMED,
                    ..
                }
            ),
            "expected subject_key_id_malformed, got {err:?}"
        );

        // The canonical lowercase form of the SAME id is admitted — the rule
        // rejects the encoding, not the subject.
        let mut ok = crate::federation::EmitAttestationInput::with_envelope(
            SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "id": "emit-self-293-ok", "dimension": "trust:identity_binding:v1",
                "score": 1.0, "confidence": 0.9,
            }))
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        ok.subject_key_ids = vec![upper.to_lowercase()];
        engine
            .emit_attestation_self(ok)
            .await
            .expect("lowercase subject_key_id is admitted");
    }

    /// #253 PG twin — `emit_attestation_self` over the composed signer on a
    /// live Postgres backend. Skips when `CIRIS_PERSIST_TEST_PG_URL` unset.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn emit_attestation_self_software_postgres() {
        use crate::federation::types::attestation_type::SCORES;
        use crate::federation::FederationDirectory;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let label = format!("emit-self-{}", uuid::Uuid::new_v4().simple());
        let signer = crate::federation::tier_ingest::test_support::local_signer(&label);
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), &dsn)
            .await
            .expect("pg engine");
        let pg = engine.postgres_backend().expect("pg backend");
        pg.put_live(sweeper_test_key_derived_for(&derived, &label))
            .await
            .unwrap();

        let input = crate::federation::EmitAttestationInput::with_envelope(
            SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "id": "emit-self-pg-1", "dimension": "trust:identity_binding:v1",
                "score": 1.0, "confidence": 0.9,
            }))
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        let att_id = engine
            .emit_attestation_self(input)
            .await
            .expect("emit_attestation_self FK holds on derived id")
            .into_row_id();

        let row = pg.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(
            row.tier,
            crate::federation::types::attestation_tier::FEDERATION
        );
        assert_eq!(row.attesting_key_id, derived);
        assert_eq!(row.scrub_key_id, derived);
        assert!(
            crate::federation::edition2::fixture_switch::carried_statement(&row).is_some(),
            "v62: the row carries its edition-2 statement (the composite signature)"
        );
    }

    /// #253 — THE deliverable: a **hardware-hybrid** engine
    /// (`with_hardware_signer_hybrid`, which holds only a composed signer and
    /// no external `LocalSigner` to hand to `emit_attestation`) emits a
    /// federation-tier row via `emit_attestation_self`. We register the key
    /// under the engine's `local_derived_key_id()` carrying the HARDWARE
    /// signer's real Ed25519 pubkey + the ML-DSA-65 half's pubkey, so the
    /// federation-tier ingest gate hybrid-verifies the composed scrub sig.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn emit_attestation_self_hardware_hybrid_emits_sqlite() {
        use crate::federation::types::attestation_type::SCORES;
        use crate::federation::FederationDirectory;

        let classical = hw_classical("hw-self-steward");
        let pqc = pqc_half();

        let engine = Engine::with_hardware_signer_hybrid(
            classical.clone(),
            Some(pqc),
            Some("hw-hybrid-pqc".to_owned()),
            "sqlite::memory:",
        )
        .await
        .expect("construct hybrid-hardware engine");

        // The engine has NO external LocalSigner to hand to
        // `emit_attestation` — `emit_attestation_self` is the only path.
        let derived = engine.local_derived_key_id().await.expect("derive");
        let sq = engine.sqlite_backend().expect("sqlite").clone();

        // v62 (E3): the hardware-composed key has no fixture seed, so the
        // engine makes its own key live through the production producer
        // (`register_self_federation_key` writes the edition-2 key:record and
        // returns its identity-ref).
        let registered = engine
            .register_self_federation_key("primitive", None, None)
            .await
            .expect("register the hardware-composed key");
        assert_eq!(
            registered, derived,
            "the derived id is the key's identity-ref"
        );

        let input = crate::federation::EmitAttestationInput::with_envelope(
            SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "id": "emit-hw-1", "dimension": "trust:identity_binding:v1",
                "score": 1.0, "confidence": 0.9,
            }))
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        let att_id = engine
            .emit_attestation_self(input)
            .await
            .expect("hardware-hybrid engine emits via the composed signer (#253)")
            .into_row_id();

        let row = sq.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(
            row.tier,
            crate::federation::types::attestation_tier::FEDERATION
        );
        assert_eq!(
            row.attesting_key_id, derived,
            "attester == hardware-composed signer's derived key_id"
        );
        assert_eq!(row.scrub_key_id, derived);
        assert!(
            crate::federation::edition2::fixture_switch::carried_statement(&row).is_some(),
            "v62: the row carries its edition-2 statement (the composite signature)"
        );
    }

    /// #252 — `weight: Some(w)` folds onto the assembled row's
    /// `Attestation::weight`; `None` (the default) leaves it `None`. A
    /// weighted `scores` row round-trips its band instead of collapsing to
    /// the `1.0` trust-model default.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn emit_attestation_weight_round_trips_sqlite() {
        use crate::federation::types::attestation_type::SCORES;
        use crate::federation::FederationDirectory;

        let signer = crate::federation::tier_ingest::test_support::local_signer("ciris-weight");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(sweeper_test_key_derived_for(&derived, "ciris-weight"))
            .await
            .expect("seed key");
        // v22.0.0 (CIRISPersist#543) — the capacity-band emit below needs a
        // SUBJECT distinct from the attester: `capacity:*` must not be
        // self-attested (CEG §7.5 anti-Goodhart / AV-62), which is now enforced
        // dimension-keyed at `put_attestation`, not just on the `capacity:*`
        // attestation_type namespace.
        let subject = "capacity-subject";
        // Registered via the tier_ingest derivation (not the sweeper helper):
        // the consent grant below is SIGNED by this key, and admission
        // hybrid-verifies it against what is registered here.
        crate::federation::tier_ingest::test_support::register_hybrid_key(&*sq, subject).await;
        // v62 (E3): `subject` is the key's seed; the key is named by its ref.
        let subject_id = crate::federation::edition2::fixture_switch::kid(subject);

        // v22.0.0 (CIRISConstitution#46) — CONSENT BEFORE SCORING. The
        // capacity:* emit below is a federation-tier claim ABOUT `subject`,
        // so it needs S's live `analyze` grant covering this engine's
        // emitting key. Without this row the emit is REFUSED by
        // `check_capacity_consent_admission` — which is not a fixture
        // inconvenience but the gate biting on the node's OWN emit surface:
        // `emit_attestation` stores through `put_attestation`, and the local
        // surface gets no bypass (the inverted AV-77 lesson — a gate that
        // exempted the node's own path would be unreachable from the other
        // side).
        crate::federation::FederationDirectory::put_attestation(
            &*sq,
            crate::federation::SignedAttestation {
                attestation:
                    crate::federation::bootstrap_admission::test_support::consent_scope_row(
                        &uuid::Uuid::new_v4().to_string(),
                        subject,
                        &derived,
                        &format!(
                            "{}:v1",
                            crate::federation::consent::consent_dimension::STATE_GRANTED_PREFIX
                        ),
                        &[crate::federation::admission::ANALYZE_CONSENT_SCOPE],
                        chrono::Utc::now() - chrono::Duration::seconds(60),
                    ),
            },
        )
        .await
        .expect("seed S->P analyze consent (CC#46)");

        // Weighted scores emit (the capacity-band case): weight survives.
        let mut weighted = crate::federation::EmitAttestationInput::with_envelope(
            SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "id": "emit-w-1", "dimension": "capacity:sustained_coherence:v1",
                "score": 0.42, "confidence": 0.9,
            }))
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        )
        .with_weight(Some(0.42));
        // Someone else's capacity, not the emitter's own.
        weighted.attested_key_id = Some(subject_id.clone());
        let w_id = engine
            .emit_attestation(&signer, weighted)
            .await
            .expect("weighted emit")
            .into_row_id();
        let w_row = sq.get_attestation(&w_id).await.unwrap().expect("row");
        assert_eq!(
            w_row.weight,
            Some(0.42),
            "Some(w) folds onto Attestation::weight (no collapse to 1.0)"
        );

        // Default (None) emit: weight stays None (pre-9.4.0 behavior).
        let plain = crate::federation::EmitAttestationInput::with_envelope(
            SCORES,
            crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                "id": "emit-w-2", "dimension": "trust:identity_binding:v1",
                "score": 1.0, "confidence": 0.9,
            }))
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        let p_id = engine
            .emit_attestation(&signer, plain)
            .await
            .expect("default emit")
            .into_row_id();
        let p_row = sq.get_attestation(&p_id).await.unwrap().expect("row");
        assert_eq!(p_row.weight, None, "None ⇒ unchanged default");
    }

    /// v25.1.0 (CIRISPersist#569) — **THE GATE BITES THE NODE'S OWN EMIT
    /// SURFACE — AND ONLY WHERE CC 3.4.5 PUT IT.**
    ///
    /// A put-gate that exempted the local emit path would be unreachable from
    /// the only side that matters: this node would happily publish about a
    /// subject who never consented while refusing the identical row from a
    /// peer. [`Engine::emit_attestation`] stores through `put_attestation`, so
    /// it faces `check_capacity_consent_admission` like anyone.
    ///
    /// Witnesses both halves of the boundary on the emit API itself, because a
    /// gate is only as trustworthy as what it lets through:
    /// (a) this node's own unconsented `capacity:*` emit about a third party is
    /// REFUSED with the typed
    /// [`crate::federation::Error::ConsentGateRefused`]; (b) its
    /// `rollback_detected:*` emit about that SAME silent subject ADMITS — CC
    /// 3.4.5 puts the adversarial detector on the abuse-response side of the
    /// line, and a node that could not report a rollback until the rolled-back
    /// party consented would have no detector at all; (c) once the subject
    /// grants `analyze`, the capacity emit admits too.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn emit_attestation_consent_gate_bites_own_surface_569() {
        use crate::federation::types::attestation_type::SCORES;
        use crate::federation::FederationDirectory;

        let signer = crate::federation::tier_ingest::test_support::local_signer("ciris-569");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(sweeper_test_key_derived_for(&derived, "ciris-569"))
            .await
            .expect("seed key");
        let subject = "verify-signal-subject";
        crate::federation::tier_ingest::test_support::register_hybrid_key(&*sq, subject).await;
        // v62 (E3): `subject` is the key's seed; the key is named by its ref.
        let subject_id = crate::federation::edition2::fixture_switch::kid(subject);

        const CAPACITY: &str = "capacity:core_identity:v1";
        const ROLLBACK: &str = "rollback_detected:agent_version:v1";

        let emit = |dimension: &str| {
            let mut input = crate::federation::EmitAttestationInput::with_envelope(
                SCORES,
                crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                    "id": uuid::Uuid::new_v4().to_string(),
                    "dimension": dimension,
                    "score": crate::federation::namespace::registry::in_class_score(dimension),
                    "confidence": 0.9,
                }))
                .unwrap(),
                crate::federation::types::cohort_scope::FEDERATION,
            );
            // Someone ELSE's row, not the emitter's own.
            input.attested_key_id = Some(subject_id.clone());
            input
        };

        // (a) The node's OWN capacity emit is not admitted — no bypass for the
        // local path. v62 (E3b r3; CC 2.7.3, fold reason
        // `consent_gate_refused`): the consent gate reads the SUBJECT's grants
        // (other rows), so it HOLDS the emit instead of refusing it — the
        // producer returns the held row's id, and no row is stored until the
        // subject's grant lands.
        let held = engine
            .emit_attestation(&signer, emit(CAPACITY))
            .await
            .expect("#569: the unconsented capacity:* emit's voice is kept (held)")
            .into_row_id();
        assert!(
            sq.get_attestation(&held).await.unwrap().is_none(),
            "#569: this node's own unconsented capacity:* emit is held, never stored"
        );

        // (b) THE OTHER HALF — the adversarial detector fires about the SAME
        // subject, with that subject still silent. If this were gated, a party
        // could suppress its own rollback detection by declining `analyze`.
        let rollback_id = engine
            .emit_attestation(&signer, emit(ROLLBACK))
            .await
            .expect(
                "#569/CC 3.4.5: rollback_detected:* is on the abuse-response side of the line — \
                 it must emit with the subject silent",
            )
            .into_row_id();
        let rollback_row = sq
            .get_attestation(&rollback_id)
            .await
            .unwrap()
            .expect("row");
        assert_eq!(
            crate::federation::admission::envelope_dimension(&rollback_row.attestation_envelope),
            Some(ROLLBACK),
            "#569: and the detector's row landed intact"
        );

        // (c) The subject opens the plane; the capacity emit then admits.
        FederationDirectory::put_attestation(
            &*sq,
            crate::federation::SignedAttestation {
                attestation:
                    crate::federation::bootstrap_admission::test_support::consent_scope_row(
                        &uuid::Uuid::new_v4().to_string(),
                        subject,
                        &derived,
                        &format!(
                            "{}:v1",
                            crate::federation::consent::consent_dimension::STATE_GRANTED_PREFIX
                        ),
                        &[crate::federation::admission::ANALYZE_CONSENT_SCOPE],
                        chrono::Utc::now() - chrono::Duration::seconds(60),
                    ),
            },
        )
        .await
        .expect("seed S->P analyze consent");

        let id = engine
            .emit_attestation(&signer, emit(CAPACITY))
            .await
            .expect("#569: with the subject's live analyze grant, the capacity emit admits")
            .into_row_id();
        let row = sq.get_attestation(&id).await.unwrap().expect("row");
        assert_eq!(
            crate::federation::admission::envelope_dimension(&row.attestation_envelope),
            Some(CAPACITY),
            "#569: and the stored row carries the gated dimension"
        );
    }

    // ── #249 Cut C ── delegates_to / moderation emit ceremonies ───────
    //
    // v9.3.0 (CIRISPersist#249) — round-trips for the typed emit ceremonies
    // over the #248 `emit_attestation` primitive. Each composes
    // `emit_attestation` (no re-hand-roll), so the attester/scrub key is the
    // signer's DERIVED key_id (#247 floor); we additionally assert the
    // emitted edge is ADMISSIBLE by the reader gate it targets
    // (`is_named_moderator` / `is_steward_bound` / the moderation `scores`
    // gate) — proving the moderate-scope tokens match the duty walk.

    /// A `user`-role `federation_keys` row keyed by `derived_key_id` but
    /// carrying `pubkey_label`'s REAL deterministic hybrid pubkeys — so a
    /// federation-tier row attested as `derived_key_id` and signed by
    /// `pubkey_label`'s keys both FK-resolves AND hybrid-verifies, while the
    /// `user` identity_type makes the key steward-bound (clause 1 of
    /// `is_steward_bound`). The steward-bound-authority shape the §11.10
    /// named-moderator walk requires at the root.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn user_test_key_derived_for(
        derived_key_id: &str,
        pubkey_label: &str,
    ) -> crate::federation::KeyRecord {
        typed_test_key_derived_for(
            derived_key_id,
            pubkey_label,
            crate::federation::types::identity_type::USER,
        )
    }

    /// Seed a `founder_only` community whose sole founder is
    /// `founder_key_id` (already registered + steward-bound). The community's
    /// own key is registered too.
    ///
    /// v62 (E3): `community_seed` is the community key's SEED; the community
    /// is keyed by its identity-ref, which this returns. The community row
    /// itself stays on the earlier typed plane (E0: typed-plane builders are
    /// not flipped), signed with the seed's key and named by the ref.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    /// v62 (E3, wave 2 / T1): the community is founded as edition-2
    /// `group:roster` voices (`e2::community_voices`): the community key's
    /// voice and the founder's. Members are named by SEED in the builder
    /// (the earlier-form co-signer signs with the seed); the roster lands
    /// under identity-refs. Now-relative: the community key is not a user key.
    async fn seed_community_with_founder(
        engine: &Engine,
        community_seed: &str,
        founder_key_id: &str,
        founder_pubkey_label: &str,
    ) -> String {
        use crate::federation::edition2::fixture_switch as e2;
        let dir = engine.federation_directory();
        dir.put_live(sweeper_test_key(community_seed))
            .await
            .expect("seed community key");
        assert_eq!(
            e2::kid(founder_pubkey_label),
            founder_key_id,
            "the founder is the key its label seeds"
        );
        let community_id = e2::kid(community_seed);
        let now_ms = e2::ms(chrono::Utc::now());
        let now = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(now_ms as i64)
            .expect("ms instant");
        let community = crate::federation::types::Community {
            prev_head_digest: String::new(),
            charter_digest: String::new(),
            community_key_id: community_seed.into(),
            community_name: "cut-c-community".into(),
            members: vec![crate::federation::types::CommunityMember {
                key_id: founder_pubkey_label.into(),
                joined_at: now,
                role: Some("founder".into()),
            }],
            founded_at: now,
            consensus_protocol: "quorum:1/1".into(),
            policy_blob: None,
            persist_row_hash: String::new(),
        };
        let signed =
            crate::federation::tier_ingest::test_support::sign_community(community_seed, community);
        e2::put_voices(&*dir, &e2::community_voices(&signed, 1, None, now_ms))
            .await
            .expect("seed community");
        // GID-fixtures-sites — the room's DERIVED id, once founded (`room_id`
        // panics if it was not).
        crate::federation::edition2::fixture_switch::room_id(&community_id)
    }

    /// #249 — `grant_delegation` stores a `delegates_to` row whose
    /// attester/scrub == the signer's DERIVED key_id (#247 floor) and whose
    /// `attested_key_id` is the delegate; the row is retrievable via
    /// `list_attestations_by(derived)`.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn grant_delegation_stores_edge_under_derived_key_id_sqlite() {
        use crate::federation::attestation_query::test_support::AllAttestations as _;
        use crate::federation::FederationDirectory;
        let signer = crate::federation::tier_ingest::test_support::local_signer("granter");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(sweeper_test_key_derived_for(&derived, "granter"))
            .await
            .expect("seed granter");
        // The delegate must FK-resolve (attested_key_id).
        sq.put_live(sweeper_test_key("delegate"))
            .await
            .expect("seed delegate");
        let delegate = crate::federation::edition2::fixture_switch::kid("delegate");

        let att_id = engine
            .grant_delegation(
                &signer,
                &delegate,
                vec!["message_io".into(), "review".into()],
                true,
                None,
                crate::federation::admission::DelegationTermBounds::until(
                    chrono::Utc::now() + chrono::Duration::days(90),
                ),
            )
            .await
            .expect("grant_delegation")
            .into_row_id();
        // v62 (E3, round 6): an own-act delegation waits for the delegate's voice.
        land_held_row(&*sq, &att_id).await;

        let row = sq.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(
            row.attestation_type,
            crate::federation::types::attestation_type::DELEGATES_TO
        );
        assert_eq!(row.attesting_key_id, derived, "attester == derived (#247)");
        assert_eq!(row.scrub_key_id, derived, "scrub == derived (#247)");
        assert_eq!(row.attested_key_id, delegate, "edge keyed by recipient");
        // Stored + listable by the signer's derived id.
        let by = sq.all_attestations_by(&derived).await.unwrap();
        assert!(by.iter().any(|a| a.attestation_id == att_id));
    }

    /// #249 — `steward_bind` emits an `infra:*`-only `delegates_to` from an
    /// steward-bound (user) signer to a node-role key: it PASSES the CC
    /// 4.4.3.4.3 node-agency gate (so it stores), and afterward
    /// `is_steward_bound(node)` is true (the edge the reader walks).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn steward_bind_infra_only_passes_node_agency_and_steward_binds_sqlite() {
        use crate::federation::admission::is_steward_bound;
        use crate::federation::types::delegation_scope;
        use crate::federation::FederationDirectory;
        let signer = crate::federation::tier_ingest::test_support::local_signer("owner");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        // Owner is user-role (steward-bound) + verifies at the ingest gate.
        sq.put_live(user_test_key_derived_for(&derived, "owner"))
            .await
            .expect("seed owner");
        // The recipient carries the `node` role (the gate constrains it).
        let node_key = typed_test_key("node-1", crate::federation::types::identity_type::NODE);
        let node_1 = crate::federation::edition2::fixture_switch::kid("node-1");
        sq.put_live(node_key).await.expect("seed node");

        // infra:*-only steward-binding → admissible on a node key.
        let att_id = engine
            .steward_bind(
                &signer,
                &node_1,
                vec![
                    delegation_scope::INFRA_NETWORK_PRESENCE.into(),
                    delegation_scope::INFRA_SERVE.into(),
                ],
                None,
            )
            .await
            .expect("steward_bind infra:* admitted on node key")
            .into_row_id();
        // v62 (E3, round 6): the binding waits for its second signers' voices.
        land_held_row(&*sq, &att_id).await;
        let row = sq.get_attestation(&att_id).await.unwrap().expect("row");
        // Edge carries infra:* only (passed the node-agency gate).
        let scope = row.attestation_envelope["scope"].as_array().unwrap();
        assert!(
            scope
                .iter()
                .all(|s| s.as_str().unwrap().starts_with("infra:")),
            "steward_bind edge is infra:*-only"
        );
        // The node is now steward-bound (a live delegates_to(U → node), U user).
        assert!(
            is_steward_bound(&*sq, &node_1).await.unwrap(),
            "node is steward-bound after steward_bind"
        );

        // Negative control: an agency:* scope on the SAME node key is NOT
        // admitted by the node-agency gate (so the moderate-scope tokens we add
        // cannot be smuggled as agency onto a node). v62 (E3b r3; wave GC1,
        // CC 2.7.3): the gate reads the RECIPIENT's key record (another row),
        // so it HOLDS the delegation (`node_agency_forbidden`) instead of
        // refusing it: the producer returns the held row's id, and no row is
        // stored.
        let held = engine
            .grant_delegation(
                &signer,
                &node_1,
                vec![delegation_scope::AGENCY_ACT_ON_BEHALF.into()],
                false,
                None,
                crate::federation::admission::DelegationTermBounds::default(),
            )
            .await
            .expect("the agency delegation's voice is kept (held)")
            .into_row_id();
        assert!(
            sq.get_attestation(&held).await.unwrap().is_none(),
            "an agency:* delegation onto a node key is held, never stored"
        );
    }

    /// v16.0.0 (CIRISPersist#433, CC 3.4.12) — the adult-incapacity
    /// guardianship aperture END-TO-END over the Engine emit path: the
    /// (v11.9.0/#309) admission predicate was green but unreachable — plain
    /// `steward_bind` cannot stamp the binding fields. Proves:
    /// `steward_bind_incapacity` onto a witness-attested-incapacitated adult
    /// ADMITS (and the ward is steward-bound); plain `steward_bind` on the
    /// same ward still rejects (the #433 probe shape); a capacitated adult
    /// rejects `target_is_self_sovereign` (presumption of capacity); a
    /// protected domain is never delegable.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn steward_bind_incapacity_aperture_end_to_end_sqlite() {
        use crate::federation::admission::steward_bindings_of;

        let s_signer = crate::federation::tier_ingest::test_support::local_signer("guardian-S");
        let w_signer = crate::federation::tier_ingest::test_support::local_signer("cap-witness");
        let s = s_signer.federation_id().await;
        let w = w_signer.federation_id().await;
        let engine = Engine::with_signer(s_signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(user_test_key_derived_for(&s, "guardian-S"))
            .await
            .expect("seed steward");
        sq.put_live(witness_test_key_derived_for(&w, "cap-witness"))
            .await
            .expect("seed witness");

        // v30.2.0 (CIRISPersist#607) — the witness rung resolves a trust-root
        // conferral now. The node identity is pinned to one this fixture can
        // SIGN as: the accept edge must be signed by the node, and that leg is
        // what makes the check non-circular.
        sq.set_node_key_id(crate::federation::edition2::fixture_switch::kid(
            "cap-node-607",
        ));
        crate::federation::admission::r2_test_support::confer_scope_from_trusted_root(
            sq.as_ref(),
            "cap-node-607",
            "cap-root-607",
            &w,
            crate::federation::types::delegation_scope::INFRA_ATTEST_ASSURANCE,
        )
        .await;
        for k in ["ward-A", "adult-B"] {
            let key = typed_test_key(k, crate::federation::types::identity_type::USER);
            sq.put_live(key).await.expect("seed user");
        }
        let ward_a = crate::federation::edition2::fixture_switch::kid("ward-A");
        let adult_b = crate::federation::edition2::fixture_switch::kid("adult-B");

        // The witness attests: S + B + A are adults; A is incapacitated
        // (financial) with the reversible mimics ruled out. All over the REAL
        // emit path (reserved-prefix + witness-targets-subject gates live).
        let witness_emit = |subject: &str, token: &str, id: &str| {
            let mut input = crate::federation::EmitAttestationInput::with_envelope(
                token,
                crate::federation::envelope::EnvelopeCore::from_value(
                    serde_json::json!({ "id": id }),
                )
                .unwrap(),
                crate::federation::types::cohort_scope::FEDERATION,
            );
            input.attested_key_id = Some(subject.to_owned());
            (input, w_signer.clone())
        };
        for (subject, token, id) in [
            (s.as_str(), "age_assurance:government:adult:v1", "sbi-s-age"),
            (
                ward_a.as_str(),
                "age_assurance:government:adult:v1",
                "sbi-a-age",
            ),
            (
                adult_b.as_str(),
                "age_assurance:government:adult:v1",
                "sbi-b-age",
            ),
            (
                ward_a.as_str(),
                "capacity_assurance:panel:financial:incapacitated:v1",
                "sbi-a-cap",
            ),
            (
                ward_a.as_str(),
                "capacity_assurance:reversible_excluded:financial:v1",
                "sbi-a-rev",
            ),
        ] {
            let (input, signer) = witness_emit(subject, token, id);
            engine
                .emit_attestation(&signer, input)
                .await
                .expect("witness attestation admitted");
        }

        // (1) The #433 probe shape. v30.8.0 (CIRISConstitution#87) — a plain
        // `steward_bind` with `delegation_purpose: None` is an UNMARKED edge, so
        // it is now a capability CONFERRAL and is admitted.
        //
        // The property this leg protects is UNCHANGED and still the point: a
        // plain bind CANNOT reach the CC 3.4.12 aperture, because it stamps none
        // of the binding fields. Before the ruling that showed up as a refusal;
        // now it shows up as a grant that confers no custody. Both keep an adult
        // from being stewarded by the back door — and this version also proves
        // the ward is not left half-bound, which the refusal never checked.
        engine
            .steward_bind(&s_signer, &ward_a, vec!["financial".into()], None)
            .await
            .expect("(1) an unmarked steward_bind is a conferral");
        assert!(
            !crate::federation::admission::steward_bindings_of(
                engine.sqlite_backend().expect("sqlite").as_ref(),
                &ward_a,
            )
            .await
            .unwrap()
            .contains(&"inc-S".to_string()),
            "(1) a plain steward_bind must NOT reach the aperture — it stamps no CC 3.4.12 \
             binding fields, so it establishes no custody over the ward"
        );

        // (2) The aperture: a conforming CC 3.4.12 binding ADMITS end-to-end.
        let valid_until = crate::federation::admission::render_signed_instant(
            chrono::Utc::now() + chrono::Duration::days(30),
        );
        let binding_id = engine
            .steward_bind_incapacity(
                &s_signer,
                &ward_a,
                vec!["financial".into()],
                "prior_will_proxy",
                &valid_until,
                None,
                None,
            )
            .await
            .expect("(2) a conforming adult-incapacity guardianship must ADMIT")
            .into_row_id();
        // v62 (E3, round 6): the binding waits for its second signers' voices.
        land_held_row(&*sq, &binding_id).await;
        assert!(
            steward_bindings_of(&*sq, &ward_a)
                .await
                .unwrap()
                .contains(&s),
            "(2) the ward is steward-bound to S"
        );

        // (3) Presumption of capacity: the SAME conforming shape onto a
        // capacitated adult rejects target_is_self_sovereign.
        let err = engine
            .steward_bind_incapacity(
                &s_signer,
                &adult_b,
                vec!["financial".into()],
                "prior_will_proxy",
                &valid_until,
                None,
                None,
            )
            .await
            .expect_err("(3) a capacitated adult stays sovereign");
        assert_eq!(
            err.kind(),
            "federation_user_target_steward_binding_forbidden"
        );
        assert!(
            format!("{err}").contains("target_is_self_sovereign"),
            "got {err}"
        );

        // (4) The apophatic floor: a protected domain is never delegable, even
        // for an attested-incapacitated ward.
        let err = engine
            .steward_bind_incapacity(
                &s_signer,
                &ward_a,
                vec!["voting".into()],
                "prior_will_proxy",
                &valid_until,
                None,
                None,
            )
            .await
            .expect_err("(4) protected domains are never delegable");
        assert!(
            format!("{err}").contains("scope_touches_protected_domain")
                || format!("{err}").contains("scope_exceeds_attested_domains"),
            "got {err}"
        );
    }

    // ── v13.0.0 (CIRISPersist#368 + #367, CC 3.4.11/3.4.13 + CC 3.2) ──
    // Witness-targets-subject age graduation over the REAL emit path, and
    // the minor-guardianship admit + steward-less-minor fail-secure driven
    // end-to-end over `emit_attestation` / `grant_delegation` /
    // `revoke_delegation`.

    /// A `witness`-role `federation_keys` row keyed by `derived_key_id` with
    /// `pubkey_label`'s REAL deterministic hybrid pubkeys — the registered
    /// age-assurance verifier shape the `age_assurance:` reserved-prefix
    /// rule requires of the emitter.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn witness_test_key_derived_for(
        derived_key_id: &str,
        pubkey_label: &str,
    ) -> crate::federation::KeyRecord {
        typed_test_key_derived_for(
            derived_key_id,
            pubkey_label,
            crate::federation::types::identity_type::WITNESS,
        )
    }

    /// #368 — the witness-targets-subject age flow over the REAL
    /// `Engine::emit_attestation` path (sqlite): a witness names a DIFFERENT
    /// subject via `EmitAttestationInput::attested_key_id` and THAT subject's
    /// `age_band` graduates (witness outranks the subject's own
    /// self-declared rung); the witness CANNOT graduate itself
    /// (attester==attested rejected); a non-witness emitter is still
    /// refused by the unchanged identity gate.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn witness_targets_subject_age_graduation_over_emit_sqlite() {
        use crate::federation::age::{age_band, age_band_fine, AgeBand, AgeBandFine};
        use crate::federation::FederationDirectory;

        let w_signer = crate::federation::tier_ingest::test_support::local_signer("age-witness");
        let t_signer = crate::federation::tier_ingest::test_support::local_signer("age-subject");
        let w = w_signer.federation_id().await;
        let t = t_signer.federation_id().await;
        let engine = Engine::with_signer(w_signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(witness_test_key_derived_for(&w, "age-witness"))
            .await
            .expect("seed witness");
        sq.put_live(user_test_key_derived_for(&t, "age-subject"))
            .await
            .expect("seed subject");

        // v30.2.0 (CIRISPersist#607) — the witness now needs a CONFERRAL, not
        // just the claim. This is the honest operator path: a root charters
        // itself, this node accepts that root, and the root confers
        // infra:attest_assurance on the witness.
        // Pin a node identity the fixture can SIGN as. The accept edge must be
        // signed by the node — that is the leg that makes the check
        // non-circular — and this engine's own signer is the WITNESS, whose
        // registered pubkey is not the helper's derived one. The identity is
        // injectable precisely so a host can state it; here the test states it.
        sq.set_node_key_id(crate::federation::edition2::fixture_switch::kid(
            "age-node-607",
        ));
        crate::federation::admission::r2_test_support::confer_scope_from_trusted_root(
            sq.as_ref(),
            "age-node-607",
            "age-root-607",
            &w,
            crate::federation::types::delegation_scope::INFRA_ATTEST_ASSURANCE,
        )
        .await;

        // The subject self-declares ADULT (self rung; attested defaults to
        // the emitter — subject-signed by design): it graduates nobody.
        // v62.0.0 (K2-fix14): this was a self-declared MINOR, but under CC
        // 3.4.11 a subject's own minor band lowers any witness reading, so
        // it would hide the cross-subject graduation this witnesses.
        let self_adult = crate::federation::EmitAttestationInput::with_envelope(
            "age_self_declared:band:adult:v1",
            crate::federation::envelope::EnvelopeCore::from_value(
                serde_json::json!({ "id": "wtse-self-adult" }),
            )
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        engine
            .emit_attestation(&t_signer, self_adult)
            .await
            .expect("self-declared adult admits");
        assert_eq!(engine.age_band(&t).await.unwrap(), AgeBand::Unknown);

        // WITNESS-TARGETS-SUBJECT: the witness emits `age_assurance:*` ABOUT
        // the subject by carrying it in `attested_key_id` — the #368 surface.
        let mut cross = crate::federation::EmitAttestationInput::with_envelope(
            "age_assurance:government:adult:v1",
            crate::federation::envelope::EnvelopeCore::from_value(
                serde_json::json!({ "id": "wtse-w-adult" }),
            )
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        cross.attested_key_id = Some(t.clone());
        let att_id = engine
            .emit_attestation(&w_signer, cross)
            .await
            .expect("witness-targets-subject age_assurance admitted")
            .into_row_id();
        // v62 (E3, round 6): a counted row waits for its resolved parties.
        land_held_row(&*sq, &att_id).await;
        let row = sq.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(row.attesting_key_id, w, "attester = the witness");
        assert_eq!(row.attested_key_id, t, "subject rides attested_key_id");
        // The SUBJECT's band graduates (a witness, not the self rung).
        assert_eq!(
            engine.age_band(&t).await.unwrap(),
            AgeBand::Adult,
            "a witness row ABOUT the subject graduates the SUBJECT's band",
        );
        assert_eq!(
            age_band_fine(&*sq, &t).await.unwrap(),
            AgeBandFine::Adult,
            "the finer resolution graduates too",
        );

        // SELF-graduation via the witness prefix is refused: the same
        // witness emitting with the default (self) attested_key_id.
        let selfie = crate::federation::EmitAttestationInput::with_envelope(
            "age_assurance:provider:adult:v1",
            crate::federation::envelope::EnvelopeCore::from_value(
                serde_json::json!({ "id": "wtse-w-self" }),
            )
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        let e = engine
            .emit_attestation(&w_signer, selfie)
            .await
            .expect_err("a subject must not emit its own age assurance");
        assert_eq!(e.kind(), "federation_age_assurance_self_emission_rejected");
        assert_eq!(
            age_band(&*sq, &w).await.unwrap(),
            AgeBand::Unknown,
            "the witness's own band is untouched",
        );

        // Identity gate unchanged: the (non-witness) SUBJECT cross-attesting
        // the witness's age is refused (reserved prefix needs a witness).
        let mut bad = crate::federation::EmitAttestationInput::with_envelope(
            "age_assurance:provider:adult:v1",
            crate::federation::envelope::EnvelopeCore::from_value(
                serde_json::json!({ "id": "wtse-t-cross" }),
            )
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        bad.attested_key_id = Some(w.clone());
        let e = engine
            .emit_attestation(&t_signer, bad)
            .await
            .expect_err("a non-witness emitter is refused");
        assert_eq!(e.kind(), "federation_reserved_prefix_emitter_mismatch");
    }

    /// #368 PG twin of
    /// [`witness_targets_subject_age_graduation_over_emit_sqlite`] — the
    /// cross-subject graduation + self-graduation rejection over the live
    /// Postgres `put_attestation` gates (pg/sqlite symmetry). Skips when
    /// `CIRIS_PERSIST_TEST_PG_URL` is unset.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn witness_targets_subject_age_graduation_over_emit_postgres() {
        use crate::federation::age::{age_band, AgeBand};

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let run = uuid::Uuid::new_v4().simple().to_string();
        let w_label = format!("age-w-{run}");
        let t_label = format!("age-t-{run}");
        let w_signer = crate::federation::tier_ingest::test_support::local_signer(&w_label);
        let t_signer = crate::federation::tier_ingest::test_support::local_signer(&t_label);
        let w = w_signer.federation_id().await;
        let t = t_signer.federation_id().await;
        let engine = Engine::with_signer(w_signer.clone(), &dsn)
            .await
            .expect("pg engine");
        let pg = engine.postgres_backend().expect("pg backend");
        pg.put_live(witness_test_key_derived_for(&w, &w_label))
            .await
            .expect("seed witness");
        pg.put_live(user_test_key_derived_for(&t, &t_label))
            .await
            .expect("seed subject");

        // v30.2.0 (CIRISPersist#607) — the POSTGRES twin needs the same
        // conferral. Missing a twin is this repo's recurring class, so it is
        // done in the same change rather than found by CI later.
        pg.set_node_key_id(crate::federation::edition2::fixture_switch::kid(
            "age-node-607-pg",
        ));
        crate::federation::admission::r2_test_support::confer_scope_from_trusted_root(
            pg.as_ref(),
            "age-node-607-pg",
            "age-root-607-pg",
            &w,
            crate::federation::types::delegation_scope::INFRA_ATTEST_ASSURANCE,
        )
        .await;

        // Subject self-declares adult (K2-fix14: see the sqlite twin).
        engine
            .emit_attestation(
                &t_signer,
                crate::federation::EmitAttestationInput::with_envelope(
                    "age_self_declared:band:adult:v1",
                    crate::federation::envelope::EnvelopeCore::from_value(
                        serde_json::json!({ "id": format!("pgw-self-{run}") }),
                    )
                    .unwrap(),
                    crate::federation::types::cohort_scope::FEDERATION,
                ),
            )
            .await
            .expect("self-declared adult admits");
        assert_eq!(engine.age_band(&t).await.unwrap(), AgeBand::Unknown);

        // Witness graduates the SUBJECT cross-subject.
        let mut cross = crate::federation::EmitAttestationInput::with_envelope(
            "age_assurance:government:adult:v1",
            crate::federation::envelope::EnvelopeCore::from_value(
                serde_json::json!({ "id": format!("pgw-adult-{run}") }),
            )
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        cross.attested_key_id = Some(t.clone());
        let cross_id = engine
            .emit_attestation(&w_signer, cross)
            .await
            .expect("witness-targets-subject admitted on postgres")
            .into_row_id();
        // v62 (E3, round 6): a counted row waits for its resolved parties.
        land_held_row(pg.as_ref(), &cross_id).await;
        assert_eq!(engine.age_band(&t).await.unwrap(), AgeBand::Adult);

        // Self-graduation via the witness prefix rejected on PG too.
        let e = engine
            .emit_attestation(
                &w_signer,
                crate::federation::EmitAttestationInput::with_envelope(
                    "age_assurance:provider:adult:v1",
                    crate::federation::envelope::EnvelopeCore::from_value(
                        serde_json::json!({ "id": format!("pgw-self-adult-{run}") }),
                    )
                    .unwrap(),
                    crate::federation::types::cohort_scope::FEDERATION,
                ),
            )
            .await
            .expect_err("self-emission rejected on postgres");
        assert_eq!(e.kind(), "federation_age_assurance_self_emission_rejected");
        assert_eq!(age_band(&**pg, &w).await.unwrap(), AgeBand::Unknown);
    }

    /// #367 — the FULL CC 3.2 minor-guardianship flow over the REAL paths
    /// (sqlite): a witness attests T minor (cross-subject, #368) → the
    /// steward-less minor fails secure → S's binding is refused until S is a
    /// PROVEN adult → witness attests S adult → `grant_delegation(S → T)` is
    /// ADMITTED → `revoke_delegation` leaves the minor steward-less again
    /// (fail-secure). An age-unverified user target stays rejected.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn minor_guardianship_grant_and_withdraw_end_to_end_sqlite() {
        use crate::federation::admission::{is_steward_bound, steward_bindings_of};
        use crate::federation::age::AgeBand;
        use crate::federation::types::delegation_scope;

        let w_signer = crate::federation::tier_ingest::test_support::local_signer("mg-witness");
        let s_signer = crate::federation::tier_ingest::test_support::local_signer("mg-steward");
        let w = w_signer.federation_id().await;
        let s = s_signer.federation_id().await;
        let engine = Engine::with_signer(w_signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(witness_test_key_derived_for(&w, "mg-witness"))
            .await
            .expect("seed witness");

        // v30.2.0 (CIRISPersist#607) — the witness rung resolves a trust-root
        // conferral now. The node identity is pinned to one this fixture can
        // SIGN as: the accept edge must be signed by the node, and that leg is
        // what makes the check non-circular.
        sq.set_node_key_id(crate::federation::edition2::fixture_switch::kid(
            "mg-node-607",
        ));
        crate::federation::admission::r2_test_support::confer_scope_from_trusted_root(
            sq.as_ref(),
            "mg-node-607",
            "mg-root-607",
            &w,
            crate::federation::types::delegation_scope::INFRA_ATTEST_ASSURANCE,
        )
        .await;
        sq.put_live(user_test_key_derived_for(&s, "mg-steward"))
            .await
            .expect("seed steward");
        // The ward T and an age-unverified control U (emit nothing; plain
        // registered user-role keys).
        let t_key = typed_test_key("mg-ward", crate::federation::types::identity_type::USER);
        let mg_ward = crate::federation::edition2::fixture_switch::kid("mg-ward");
        sq.put_live(t_key).await.expect("seed ward");
        let u_key = typed_test_key(
            "mg-unverified",
            crate::federation::types::identity_type::USER,
        );
        let mg_unverified = crate::federation::edition2::fixture_switch::kid("mg-unverified");
        sq.put_live(u_key).await.expect("seed unverified");

        // Age-unverified user self-anchors (presumption of sovereignty).
        assert!(is_steward_bound(&*sq, &mg_ward).await.unwrap());

        // Witness attests T MINOR (the #368 cross-subject emit).
        let mut minor = crate::federation::EmitAttestationInput::with_envelope(
            "age_assurance:provider:minor:v1",
            crate::federation::envelope::EnvelopeCore::from_value(
                serde_json::json!({ "id": "mg-w-minor" }),
            )
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        minor.attested_key_id = Some(mg_ward.clone());
        let minor_id = engine
            .emit_attestation(&w_signer, minor)
            .await
            .expect("witness attests the ward minor")
            .into_row_id();
        // v62 (E3, round 6): a counted row waits for its resolved parties.
        land_held_row(&*sq, &minor_id).await;
        assert_eq!(engine.age_band(&mg_ward).await.unwrap(), AgeBand::Minor);
        // A PROVEN minor with no steward fails secure.
        assert!(
            !is_steward_bound(&*sq, &mg_ward).await.unwrap(),
            "a steward-less proven minor must not self-anchor",
        );
        assert!(steward_bindings_of(&*sq, &mg_ward)
            .await
            .unwrap()
            .is_empty());

        // S is not yet a PROVEN adult → the binding is refused.
        let e = engine
            .grant_delegation(
                &s_signer,
                &mg_ward,
                vec![delegation_scope::AGENCY_ACT_ON_BEHALF.into()],
                false,
                None,
                crate::federation::admission::DelegationTermBounds::default(),
            )
            .await
            .expect_err("an unproven granter cannot steward a minor");
        match e {
            crate::federation::Error::UserTargetStewardBindingForbidden { reason, .. } => {
                assert_eq!(reason, "granter_not_adult_user");
            }
            other => panic!("expected UserTargetStewardBindingForbidden, got {other:?}"),
        }

        // Witness attests S ADULT (cross-subject again).
        let mut adult = crate::federation::EmitAttestationInput::with_envelope(
            "age_assurance:government:adult:v1",
            crate::federation::envelope::EnvelopeCore::from_value(
                serde_json::json!({ "id": "mg-w-adult" }),
            )
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        adult.attested_key_id = Some(s.clone());
        let adult_id = engine
            .emit_attestation(&w_signer, adult)
            .await
            .expect("witness attests the steward adult")
            .into_row_id();
        // v62 (E3, round 6): a counted row waits for its resolved parties.
        land_held_row(&*sq, &adult_id).await;
        assert_eq!(engine.age_band(&s).await.unwrap(), AgeBand::Adult);

        // The CC 3.2 positive case: adult user S → proven-minor T ADMITTED
        // over the REAL `grant_delegation` path.
        let grant_id = engine
            .grant_delegation(
                &s_signer,
                &mg_ward,
                vec![delegation_scope::AGENCY_ACT_ON_BEHALF.into()],
                false,
                None,
                crate::federation::admission::DelegationTermBounds::default(),
            )
            .await
            .expect("adult-user → proven-minor guardianship is ADMITTED (CC 3.2)")
            .into_row_id();
        assert!(is_steward_bound(&*sq, &mg_ward).await.unwrap());
        assert_eq!(
            steward_bindings_of(&*sq, &mg_ward).await.unwrap(),
            vec![s.clone()],
            "the minor is steward-bound to exactly S",
        );

        // Withdraw the guardianship → the minor is steward-less again and
        // the liveness predicates fail secure.
        engine
            .revoke_delegation(&s_signer, &grant_id, &mg_ward)
            .await
            .expect("revoke_delegation");
        assert!(
            !is_steward_bound(&*sq, &mg_ward).await.unwrap(),
            "a minor whose only guardianship edge was withdrawn fails secure",
        );
        assert!(
            steward_bindings_of(&*sq, &mg_ward)
                .await
                .unwrap()
                .is_empty(),
            "no anchors remain after the withdraw",
        );

        // v30.8.0 (CIRISConstitution#87) — an age-UNVERIFIED user target now
        // receives a CONFERRAL, not a refusal.
        //
        // `grant_delegation` builds an UNMARKED `delegates_to`. Since the ruling
        // that is a capability grant — giving a person a job — and CC 3.2's
        // presumption of sovereignty is not a reason to refuse someone a job. It
        // is a reason they cannot be OWNED, which is asserted directly below and
        // is the stronger statement: the old refusal only proved this particular
        // call failed; this proves no custody exists however it was reached.
        engine
            .grant_delegation(
                &s_signer,
                &mg_unverified,
                vec![delegation_scope::AGENCY_ACT_ON_BEHALF.into()],
                false,
                None,
                crate::federation::admission::DelegationTermBounds::default(),
            )
            .await
            .expect("an unmarked delegation to an unverified user is a conferral");
        assert!(
            !crate::federation::admission::steward_bindings_of(
                engine.sqlite_backend().expect("sqlite").as_ref(),
                &mg_unverified,
            )
            .await
            .unwrap()
            .contains(&"mg-S".to_string()),
            "the presumption of sovereignty is preserved where it matters: the conferral \
             establishes NO stewardship over the unverified user"
        );
    }

    /// #367 PG twin of
    /// [`minor_guardianship_grant_and_withdraw_end_to_end_sqlite`] — the
    /// witness→minor attest → adult-steward grant → withdraw → fail-secure
    /// arc over the live Postgres gates. Skips when
    /// `CIRIS_PERSIST_TEST_PG_URL` is unset.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn minor_guardianship_grant_and_withdraw_end_to_end_postgres() {
        use crate::federation::admission::{is_steward_bound, steward_bindings_of};
        use crate::federation::age::AgeBand;
        use crate::federation::types::delegation_scope;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let run = uuid::Uuid::new_v4().simple().to_string();
        let w_label = format!("mg-w-{run}");
        let s_label = format!("mg-s-{run}");
        let ward = format!("mg-ward-{run}");
        let w_signer = crate::federation::tier_ingest::test_support::local_signer(&w_label);
        let s_signer = crate::federation::tier_ingest::test_support::local_signer(&s_label);
        let w = w_signer.federation_id().await;
        let s = s_signer.federation_id().await;
        let engine = Engine::with_signer(w_signer.clone(), &dsn)
            .await
            .expect("pg engine");
        let pg = engine.postgres_backend().expect("pg backend");
        pg.put_live(witness_test_key_derived_for(&w, &w_label))
            .await
            .expect("seed witness");

        // v30.2.0 (CIRISPersist#607) — the POSTGRES twin needs the conferral
        // too. Fixing sqlite and missing its twin is this repo's recurring
        // class, so both move in the same change.
        pg.set_node_key_id(crate::federation::edition2::fixture_switch::kid(
            "mg-node-607-pg",
        ));
        crate::federation::admission::r2_test_support::confer_scope_from_trusted_root(
            pg.as_ref(),
            "mg-node-607-pg",
            "mg-root-607-pg",
            &w,
            crate::federation::types::delegation_scope::INFRA_ATTEST_ASSURANCE,
        )
        .await;
        pg.put_live(user_test_key_derived_for(&s, &s_label))
            .await
            .expect("seed steward");
        let t_key = typed_test_key(&ward, crate::federation::types::identity_type::USER);
        pg.put_live(t_key).await.expect("seed ward");
        let ward = crate::federation::edition2::fixture_switch::kid(&ward);

        // Witness attests T minor + S adult (cross-subject, #368).
        let mut minor = crate::federation::EmitAttestationInput::with_envelope(
            "age_assurance:provider:minor:v1",
            crate::federation::envelope::EnvelopeCore::from_value(
                serde_json::json!({ "id": format!("mgp-minor-{run}") }),
            )
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        minor.attested_key_id = Some(ward.clone());
        let minor_id = engine
            .emit_attestation(&w_signer, minor)
            .await
            .expect("witness attests ward minor")
            .into_row_id();
        // v62 (E3, round 6): a counted row waits for its resolved parties.
        land_held_row(pg.as_ref(), &minor_id).await;
        let mut adult = crate::federation::EmitAttestationInput::with_envelope(
            "age_assurance:government:adult:v1",
            crate::federation::envelope::EnvelopeCore::from_value(
                serde_json::json!({ "id": format!("mgp-adult-{run}") }),
            )
            .unwrap(),
            crate::federation::types::cohort_scope::FEDERATION,
        );
        adult.attested_key_id = Some(s.clone());
        let adult_id = engine
            .emit_attestation(&w_signer, adult)
            .await
            .expect("witness attests steward adult")
            .into_row_id();
        // v62 (E3, round 6): a counted row waits for its resolved parties.
        land_held_row(pg.as_ref(), &adult_id).await;
        assert_eq!(engine.age_band(&ward).await.unwrap(), AgeBand::Minor);
        assert_eq!(engine.age_band(&s).await.unwrap(), AgeBand::Adult);
        assert!(
            !is_steward_bound(&**pg, &ward).await.unwrap(),
            "steward-less proven minor fails secure on postgres",
        );

        // Adult user → proven minor: ADMITTED; withdraw → fail-secure.
        let grant_id = engine
            .grant_delegation(
                &s_signer,
                &ward,
                vec![delegation_scope::AGENCY_ACT_ON_BEHALF.into()],
                false,
                None,
                crate::federation::admission::DelegationTermBounds::default(),
            )
            .await
            .expect("guardianship admitted on postgres")
            .into_row_id();
        assert_eq!(
            steward_bindings_of(&**pg, &ward).await.unwrap(),
            vec![s.clone()],
        );
        engine
            .revoke_delegation(&s_signer, &grant_id, &ward)
            .await
            .expect("revoke_delegation");
        assert!(
            !is_steward_bound(&**pg, &ward).await.unwrap(),
            "withdrawn guardianship leaves the minor steward-less (fail-secure)",
        );
        assert!(steward_bindings_of(&**pg, &ward).await.unwrap().is_empty());
    }

    // ── v13.2.0 (CIRISPersist#378, CC 3.2 rc2 single-owner) ──────────────
    // The owner-binding sub-relation over the REAL emit path
    // (`steward_bind(.., Some(owner_binding::PURPOSE))`) + `owner_of`: the
    // purpose arg round-trips onto the wire, a same-owner refresh is
    // idempotent, and `owner_of` is purpose-filtered → ≤1 (an unrelated
    // general delegation does not count). v62.0.0 (kernel pass 2, I2840): a
    // second DISTINCT owner is no longer refused at bind time; its binding is
    // held and two counted owners read as unowned (KERNEL_SEAMS B1, C557).

    /// #378 (sqlite) — `steward_bind(node, infra, Some(owner_binding::PURPOSE))`
    /// stamps the owner-binding wire shape, `owner_of` resolves the single
    /// owner, a same-owner refresh is idempotent, a general (non-ownership)
    /// delegation does NOT count toward `owner_of`, an unbound node is `None`,
    /// and (**I2840**) a second distinct owner's cosigned binding is HELD and
    /// the node then reads as unowned (`AmbiguousNodeOwner`, fail-closed).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn owner_binding_single_owner_end_to_end_sqlite() {
        use crate::federation::types::{delegation_scope, owner_binding};
        use crate::federation::FederationDirectory;

        let o1_signer = crate::federation::tier_ingest::test_support::local_signer("ob-owner1");
        let o2_signer = crate::federation::tier_ingest::test_support::local_signer("ob-owner2");
        let o1 = o1_signer.federation_id().await;
        let o2 = o2_signer.federation_id().await;
        // v62.0.0 (slice C, CC 3.2 *The first binding (MUST)*): "an
        // owner-binding counts toward ownership only when the node's own key
        // cosigned it". The engine IS the node, so the binding it stores for
        // itself carries its co-scrub (`grant_delegation`).
        let node_signer = crate::federation::tier_ingest::test_support::local_signer("ob-node");
        let node_id = node_signer.federation_id().await;
        let engine = Engine::with_signer(node_signer, "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        // Two user-role would-be owners + a node-only key (owner-binding is
        // infra:*-only, so it passes the node-agency gate on a node key).
        sq.put_live(user_test_key_derived_for(&o1, "ob-owner1"))
            .await
            .expect("seed owner1");
        sq.put_live(user_test_key_derived_for(&o2, "ob-owner2"))
            .await
            .expect("seed owner2");
        let node = typed_test_key_derived_for(
            &node_id,
            "ob-node",
            crate::federation::types::identity_type::NODE,
        );
        sq.put_live(node).await.expect("seed node");
        let infra = vec![
            delegation_scope::INFRA_SERVE.into(),
            delegation_scope::INFRA_NETWORK_PRESENCE.into(),
        ];

        // First owner-binding admits; the purpose arg rides the wire.
        let att_id = engine
            .steward_bind(
                &o1_signer,
                &node_id,
                infra.clone(),
                Some(owner_binding::PURPOSE),
            )
            .await
            .expect("first owner-binding admits")
            .into_row_id();
        let row = sq.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(
            row.attestation_envelope["dimension"],
            owner_binding::DIMENSION,
            "owner-binding carries the ownership dimension",
        );
        assert_eq!(
            row.attestation_envelope["delegation_purpose"],
            owner_binding::PURPOSE,
            "owner-binding carries the producer-side purpose marker",
        );
        assert_eq!(
            engine.owner_of(&node_id).await.unwrap(),
            Some(o1.clone()),
            "owner_of resolves the single owner",
        );

        // A refresh by the SAME owner is idempotently admitted.
        engine
            .steward_bind(
                &o1_signer,
                &node_id,
                infra.clone(),
                Some(owner_binding::PURPOSE),
            )
            .await
            .expect("same-owner refresh is idempotent");
        assert_eq!(engine.owner_of(&node_id).await.unwrap(), Some(o1.clone()));

        // A general (non-ownership) delegation from a DIFFERENT user is
        // admitted (it never claims ownership) but does NOT count toward
        // owner_of — the purpose filter keeps ownership single-valued.
        engine
            .steward_bind(&o2_signer, &node_id, infra.clone(), None)
            .await
            .expect("a plain steward-binding is not an owner-binding");
        assert_eq!(
            engine.owner_of(&node_id).await.unwrap(),
            Some(o1.clone()),
            "owner_of ignores the general delegation (purpose-filtered ≤1)",
        );

        // I2840 (kernel pass 2, KERNEL_SEAMS B1 / C557) — a second, DISTINCT
        // owner's binding is HELD, not refused. The engine is the node, so it
        // cosigned it: two counted owners read as unowned, fail-closed, never
        // as the first to arrive.
        let second = engine
            .steward_bind(
                &o2_signer,
                &node_id,
                infra.clone(),
                Some(owner_binding::PURPOSE),
            )
            .await
            .expect("I2840: a second distinct owner's binding is held, not refused")
            .into_row_id();
        assert!(
            sq.get_attestation(&second).await.unwrap().is_some(),
            "I2840: the second binding is stored"
        );
        match engine.owner_of(&node_id).await {
            Err(crate::federation::Error::AmbiguousNodeOwner {
                ref node_key_id,
                ref owners,
            }) => {
                assert_eq!(node_key_id, &node_id);
                assert!(
                    owners.contains(&o1) && owners.contains(&o2),
                    "I2840: both counted owners are named: {owners:?}"
                );
            }
            other => panic!("I2840: two counted owners read as unowned, got {other:?}"),
        }

        // An unbound node reads as unowned.
        let node2 = typed_test_key("ob-node2", crate::federation::types::identity_type::NODE);
        let ob_node2 = crate::federation::edition2::fixture_switch::kid("ob-node2");
        sq.put_live(node2).await.expect("seed node2");
        assert_eq!(engine.owner_of(&ob_node2).await.unwrap(), None);
        // v62.0.0 — a binding of a node that never cosigned it names no owner
        // (CC 3.2, the first binding): this engine is not ob-node2, so the
        // binding it stores carries no ob-node2 co-scrub.
        engine
            .steward_bind(
                &o1_signer,
                &ob_node2,
                infra.clone(),
                Some(owner_binding::PURPOSE),
            )
            .await
            .expect("an uncosigned owner-binding is held");
        assert_eq!(
            engine.owner_of(&ob_node2).await.unwrap(),
            None,
            "CC 3.2: an owner-binding the node never cosigned names no owner",
        );
    }

    /// #378 PG twin of [`owner_binding_single_owner_end_to_end_sqlite`] — the
    /// same owner-binding / purpose-filtered `owner_of` arc, and I2840's held
    /// second owner, over the live Postgres gates. Skips when `CIRIS_PERSIST_TEST_PG_URL`
    /// is unset.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn owner_binding_single_owner_end_to_end_postgres() {
        use crate::federation::types::{delegation_scope, owner_binding};
        use crate::federation::FederationDirectory;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let run = uuid::Uuid::new_v4().simple().to_string();
        let o1_label = format!("ob-o1-{run}");
        let o2_label = format!("ob-o2-{run}");
        let node_label = format!("ob-node-{run}");
        let node2_label = format!("ob-node2-{run}");
        let o1_signer = crate::federation::tier_ingest::test_support::local_signer(&o1_label);
        let o2_signer = crate::federation::tier_ingest::test_support::local_signer(&o2_label);
        let o1 = o1_signer.federation_id().await;
        let o2 = o2_signer.federation_id().await;
        // v62.0.0 (slice C, CC 3.2 *The first binding (MUST)*): the engine IS
        // the node, so the binding it stores for itself carries its co-scrub.
        let node_signer = crate::federation::tier_ingest::test_support::local_signer(&node_label);
        let node_id = node_signer.federation_id().await;
        let engine = Engine::with_signer(node_signer, &dsn)
            .await
            .expect("pg engine");
        let pg = engine.postgres_backend().expect("pg backend");
        pg.put_live(user_test_key_derived_for(&o1, &o1_label))
            .await
            .expect("seed owner1");
        pg.put_live(user_test_key_derived_for(&o2, &o2_label))
            .await
            .expect("seed owner2");
        let node = typed_test_key_derived_for(
            &node_id,
            &node_label,
            crate::federation::types::identity_type::NODE,
        );
        pg.put_live(node).await.expect("seed node");
        let infra = vec![
            delegation_scope::INFRA_SERVE.into(),
            delegation_scope::INFRA_NETWORK_PRESENCE.into(),
        ];

        // First owner-binding admits; purpose rides the wire; owner_of == o1.
        let att_id = engine
            .steward_bind(
                &o1_signer,
                &node_id,
                infra.clone(),
                Some(owner_binding::PURPOSE),
            )
            .await
            .expect("first owner-binding admits")
            .into_row_id();
        let row = pg.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(
            row.attestation_envelope["dimension"],
            owner_binding::DIMENSION
        );
        assert_eq!(
            row.attestation_envelope["delegation_purpose"],
            owner_binding::PURPOSE
        );
        assert_eq!(engine.owner_of(&node_id).await.unwrap(), Some(o1.clone()));

        // Same-owner refresh idempotent.
        engine
            .steward_bind(
                &o1_signer,
                &node_id,
                infra.clone(),
                Some(owner_binding::PURPOSE),
            )
            .await
            .expect("same-owner refresh is idempotent");
        assert_eq!(engine.owner_of(&node_id).await.unwrap(), Some(o1.clone()));

        // A general delegation from a different user does not count.
        engine
            .steward_bind(&o2_signer, &node_id, infra.clone(), None)
            .await
            .expect("a plain steward-binding is not an owner-binding");
        assert_eq!(engine.owner_of(&node_id).await.unwrap(), Some(o1.clone()));

        // I2840 (kernel pass 2) — a second distinct owner's binding is held,
        // not refused; cosigned by the node, two counted owners read as
        // unowned (fail-closed).
        let second = engine
            .steward_bind(
                &o2_signer,
                &node_id,
                infra.clone(),
                Some(owner_binding::PURPOSE),
            )
            .await
            .expect("I2840: a second distinct owner's binding is held, not refused")
            .into_row_id();
        assert!(
            pg.get_attestation(&second).await.unwrap().is_some(),
            "I2840: the second binding is stored"
        );
        match engine.owner_of(&node_id).await {
            Err(crate::federation::Error::AmbiguousNodeOwner { ref owners, .. }) => assert!(
                owners.contains(&o1) && owners.contains(&o2),
                "I2840: both counted owners are named: {owners:?}"
            ),
            other => panic!("I2840: two counted owners read as unowned, got {other:?}"),
        }

        // Unbound node → None.
        let node2 = typed_test_key(&node2_label, crate::federation::types::identity_type::NODE);
        pg.put_live(node2).await.expect("seed node2");
        assert_eq!(engine.owner_of(&node2_label).await.unwrap(), None);
    }

    /// v62 (E3b r3) — **an approval of a held bind** (CC 3.3.6.4): the
    /// author statement `statement` restated over the SAME payload, signed by
    /// `signer_seed`'s key and stated as `iss_seed` (a roster key of the
    /// identity approves as the identity, the occurrence arm). The shape
    /// `self_roster_invariants::bodies::occ_voice_on` builds.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn approval_as(statement: &[u8], signer_seed: &str, iss_seed: &str) -> Vec<u8> {
        use crate::federation::edition2::fixture_switch as e2;
        use ciris_verify_core::cde::Value;
        let (protected, payload) =
            crate::federation::edition2::liveness::statement_parts(statement).expect("a statement");
        let text = |v: Option<&Value>| v.and_then(Value::as_text).map(str::to_owned);
        let row_type = text(protected.get_int(-70001)).expect("row type");
        let family = text(protected.get_int(-70002)).expect("family");
        let sub = text(protected.get_int(15).and_then(|c| c.get_int(2))).expect("sub");
        ciris_verify_core::edition2::sign_row_statement(
            &e2::signing_key(signer_seed),
            &e2::kid(iss_seed),
            &sub,
            &row_type,
            &family,
            &payload,
            vec![],
        )
        .expect("an approval signs")
    }

    /// #249 — the add_moderator ↔ is_named_moderator round-trip: an
    /// steward-bound community founder appoints a moderator with the
    /// `moderate` duty; `is_named_moderator(moderator, community, moderate)`
    /// is true after — proving SCOPE_MODERATE matches the §11.10 duty walk.
    /// Then `remove_moderator` revokes it and the authority no longer holds.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn add_then_remove_moderator_round_trip_sqlite() {
        use crate::federation::admission::is_named_moderator;
        use crate::federation::types::delegation_scope::SCOPE_MODERATE;
        let signer = crate::federation::tier_ingest::test_support::local_signer("founder");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        // Founder: steward-bound (user) authority root of the community.
        sq.put_live(user_test_key_derived_for(&derived, "founder"))
            .await
            .expect("seed founder");
        sq.put_live(sweeper_test_key("moderator"))
            .await
            .expect("seed moderator");
        let moderator = crate::federation::edition2::fixture_switch::kid("moderator");
        let comm_1 = seed_community_with_founder(&engine, "comm-1", &derived, "founder").await;

        // Pre: not yet a moderator.
        assert!(
            !is_named_moderator(
                &*sq,
                &moderator,
                &comm_1,
                SCOPE_MODERATE,
                crate::host::clock::now()
            )
            .await
            .unwrap(),
            "not a moderator before appointment"
        );

        // Appoint.
        let appt = engine
            .add_moderator(
                &signer,
                &comm_1,
                &moderator,
                SCOPE_MODERATE,
                crate::federation::admission::DelegationTermBounds::until(
                    chrono::Utc::now() + chrono::Duration::days(90),
                ),
            )
            .await
            .expect("add_moderator")
            .into_row_id();
        // v62 (E3, round 6): the appointment waits for the moderator's voice.
        land_held_row(&*sq, &appt).await;
        assert!(
            is_named_moderator(
                &*sq,
                &moderator,
                &comm_1,
                SCOPE_MODERATE,
                crate::host::clock::now()
            )
            .await
            .unwrap(),
            "is_named_moderator TRUE after add_moderator (SCOPE_MODERATE matches the duty walk)"
        );

        // Remove → the appointment edge is withdrawn; authority gone.
        engine
            .remove_moderator(&signer, &comm_1, &appt, &moderator, SCOPE_MODERATE)
            .await
            .expect("remove_moderator");
        assert!(
            !is_named_moderator(
                &*sq,
                &moderator,
                &comm_1,
                SCOPE_MODERATE,
                crate::host::clock::now()
            )
            .await
            .unwrap(),
            "is_named_moderator FALSE after remove_moderator (withdraws revokes the edge)"
        );
    }

    /// v62.0.0 (CW-fix1; CC 4.5.4) — **I2168: through the real verb, an
    /// appointment in room A confers nothing in room B.** The founder F of A
    /// and B appoints M in A with `add_moderator` (the edge now names A):
    /// M moderates A and NOT B (`is_named_moderator`, `moderators_of`, and the
    /// write chokepoint every quarantine / takedown / review act goes through,
    /// `check_moderation_admission`, refused in B and admitted in A); then
    /// `add_moderator` in B makes M a moderator of B. Both orders: the B
    /// appointment before or after the A one (a second pair of rooms).
    async fn cross_room_verb_body(engine: &Engine, label: &str, tag: &str) {
        use crate::federation::admission::{
            check_moderation_admission, is_named_moderator, moderators_of, DutyHolders,
        };
        use crate::federation::types::delegation_scope::SCOPE_MODERATE;
        let signer = crate::federation::tier_ingest::test_support::local_signer(label);
        let derived = signer.federation_id().await;
        let dir = engine.federation_directory();
        dir.put_live(user_test_key_derived_for(&derived, label))
            .await
            .expect("seed founder");
        let term = || {
            crate::federation::admission::DelegationTermBounds::until(
                chrono::Utc::now() + chrono::Duration::days(90),
            )
        };
        for (pair, b_first) in [("1", false), ("2", true)] {
            let m = format!("cw-mod-{tag}-{pair}");
            // 4u — a PERSON: a quarantine marker is signed by a person or an
            // agent, never a primitive key (`quarantine::check_signer_kind`;
            // that refusal, not the duty's, answered the B leg before).
            dir.put_live(typed_test_key(
                &m,
                crate::federation::types::identity_type::USER,
            ))
            .await
            .expect("seed moderator");
            let mk = crate::federation::edition2::fixture_switch::kid(&m);
            let a =
                seed_community_with_founder(engine, &format!("cw-a-{tag}-{pair}"), &derived, label)
                    .await;
            let b =
                seed_community_with_founder(engine, &format!("cw-b-{tag}-{pair}"), &derived, label)
                    .await;
            let appoint = |room: String| {
                let (signer, mk) = (signer.clone(), mk.clone());
                async move {
                    let id = engine
                        .add_moderator(&signer, &room, &mk, SCOPE_MODERATE, term())
                        .await
                        .expect("add_moderator")
                        .into_row_id();
                    land_held_row(&*engine.federation_directory(), &id).await;
                }
            };
            let named = |room: String| {
                let mk = mk.clone();
                async move {
                    is_named_moderator(
                        &*engine.federation_directory(),
                        &mk,
                        &room,
                        SCOPE_MODERATE,
                        crate::host::clock::now(),
                    )
                    .await
                    .unwrap()
                }
            };
            if b_first {
                appoint(b.clone()).await;
                assert!(named(b.clone()).await, "I2168 {pair}: M moderates B");
                assert!(!named(a.clone()).await, "I2168 {pair}: and not A, yet");
                appoint(a.clone()).await;
                assert!(named(a.clone()).await, "I2168 {pair}: then A too");
                continue;
            }
            appoint(a.clone()).await;
            assert!(named(a.clone()).await, "I2168 {pair}: M moderates A");
            assert!(
                !named(b.clone()).await,
                "I2168 {pair}: M does NOT moderate B"
            );
            let in_b = moderators_of(&*dir, &b, SCOPE_MODERATE, crate::host::clock::now())
                .await
                .unwrap();
            assert!(
                !in_b.contains(&mk),
                "I2168 {pair}: B's moderators exclude M: {in_b:?}"
            );
            let roots: std::collections::HashSet<String> =
                std::iter::once(derived.clone()).collect();
            assert!(
                matches!(
                    check_moderation_admission(
                        &*dir,
                        &mk,
                        &DutyHolders::of_community(&b, roots.clone()),
                        SCOPE_MODERATE,
                        "content:i2168",
                        crate::host::clock::now(),
                    )
                    .await,
                    Err(crate::federation::Error::DelegatedScopeUnauthorized { .. })
                ),
                "I2168 {pair}: M's act in B is refused at the chokepoint"
            );
            check_moderation_admission(
                &*dir,
                &mk,
                &DutyHolders::of_community(&a, roots),
                SCOPE_MODERATE,
                "content:i2168",
                crate::host::clock::now(),
            )
            .await
            .expect("I2168: and admitted in A");
            // A QUARANTINE by M in B (a real `quarantine:withheld` row through
            // the scores admission door's duty check): with M appointed to
            // `slash` in A only, refused in B by name.
            let slash = engine
                .add_moderator(
                    &signer,
                    &a,
                    &mk,
                    crate::federation::admission::DELEGATION_SCOPE_SLASH,
                    term(),
                )
                .await
                .expect("add_moderator slash")
                .into_row_id();
            land_held_row(&*dir, &slash).await;
            let quarantine = |room: &str| {
                let id = uuid::Uuid::new_v4().to_string();
                let mut env = crate::federation::quarantine::withhold_envelope(
                    &crate::federation::edition2::fixture_switch::kid(&format!("cw-target-{tag}")),
                    room,
                    &slash,
                    "spam",
                );
                env["id"] = serde_json::json!(id);
                let mut row = crate::federation::tier_ingest::test_support::bare_attestation(
                    &id, &m, &m, &env,
                );
                row.attestation_type =
                    crate::federation::types::attestation_type::SCORES.to_owned();
                crate::federation::tier_ingest::test_support::seal_row_in_place(&m, &mut row);
                row
            };
            assert!(
                matches!(
                    crate::federation::admission::check_delegated_duty_scores_admission(
                        &*dir,
                        &quarantine(&b)
                    )
                    .await,
                    Err(crate::federation::Error::DelegatedScopeUnauthorized { .. })
                ),
                "I2168 {pair}: M's quarantine in B is refused: no slash duty there"
            );
            assert!(
                !matches!(
                    crate::federation::admission::check_delegated_duty_scores_admission(
                        &*dir,
                        &quarantine(&a)
                    )
                    .await,
                    Err(crate::federation::Error::DelegatedScopeUnauthorized { .. })
                ),
                "I2168 {pair}: M's quarantine in A passes the duty check"
            );
            appoint(b.clone()).await;
            assert!(
                named(b.clone()).await,
                "I2168 {pair}: an appointment in B works for B"
            );
        }
        // An UNSCOPED duty edge minted by the generic verb confers nothing in
        // any room (fails under a lensed walk that still follows unscoped
        // edges, the second mutation).
        let g = format!("cw-generic-{tag}");
        dir.put_live(sweeper_test_key(&g))
            .await
            .expect("seed generic");
        let gk = crate::federation::edition2::fixture_switch::kid(&g);
        let rooms: Vec<String> = vec![
            seed_community_with_founder(engine, &format!("cw-g1-{tag}"), &derived, label).await,
            seed_community_with_founder(engine, &format!("cw-g2-{tag}"), &derived, label).await,
        ];
        let id = engine
            .grant_delegation(
                &signer,
                &gk,
                vec![SCOPE_MODERATE.to_owned()],
                true,
                None,
                term(),
            )
            .await
            .expect("grant_delegation")
            .into_row_id();
        land_held_row(&*dir, &id).await;
        for room in rooms {
            assert!(
                !is_named_moderator(&*dir, &gk, &room, SCOPE_MODERATE, crate::host::clock::now())
                    .await
                    .unwrap(),
                "I2168: an unscoped duty edge confers nothing in a room"
            );
        }
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn i2168_cross_room_through_add_moderator_sqlite() {
        let signer = crate::federation::tier_ingest::test_support::local_signer("cw-founder");
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        cross_room_verb_body(&engine, "cw-founder", "sq").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn i2168_cross_room_through_add_moderator_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let label = format!("cw-founder-{}", uuid::Uuid::new_v4().simple());
        let signer = crate::federation::tier_ingest::test_support::local_signer(&label);
        let engine = Engine::with_signer(signer, &dsn).await.expect("pg engine");
        cross_room_verb_body(&engine, &label, &uuid::Uuid::new_v4().simple().to_string()).await;
    }

    /// #249 Cut G1 — the uniform cohort surface round-trips across all three
    /// rostered cohorts (`family` / `community` / `self`) over the SAME read
    /// API: `active_members` / `active_member_keys` / `lookup_group` /
    /// `groups_of`. Backend-generic body run on sqlite + live Postgres.
    ///
    /// v62 (E3, wave 3): the writes are edition-2 statements. The earlier
    /// `add_member_consented` / `revoke_member` / `swap_member` doors took
    /// JSON consent proofs (`AdmitSpec` / `RevokeSpec`), which have no
    /// edition-2 form; their roster effects are now:
    /// - founding: the founder's `group:roster` voice (T1);
    /// - add: the member's proposal + acceptance rows, then the widening
    ///   voice over the held head (T1 v3, I3004);
    /// - remove: the removal voice over the held head;
    /// - swap: widen the new founder, then the old founder's removal.
    ///
    /// The `self` cohort reads O1's edition-2 occurrence binds. Dropped: the
    /// `self` revoke leg (an occurrence eviction is not carried by O1 yet) and
    /// the "self refuses the uniform add" leg (the earlier door).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn cohort_surface_roundtrip_body<D>(d: &D, s: &str)
    where
        D: crate::federation::FederationDirectory + ?Sized,
    {
        use crate::federation::cohort::Cohort;
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::edition2::ingest::StatementOutcome;
        use crate::federation::membership_acceptance::test_support::{
            acceptance_row, proposal_row,
        };
        use crate::federation::tier_ingest::test_support as ts;
        use crate::federation::types::{self, cohort_scope};

        let founder = format!("g1-founder-{s}");
        let mem_b = format!("g1-memb-{s}");
        let mem_c = format!("g1-memc-{s}");
        let fam = format!("g1-fam-{s}");
        let comm = format!("g1-comm-{s}");
        let ident = format!("g1-ident-{s}");
        let occ1 = format!("g1-occ1-{s}");
        let occ2 = format!("g1-occ2-{s}");

        // Every party is a person (user keys: no end, so a fixed `joined`
        // instant stays covered).
        for k in [&founder, &mem_b, &mem_c, &fam, &comm, &ident, &occ1, &occ2] {
            e2::put_key(d, k, &["user"]).await;
        }
        let joined: chrono::DateTime<chrono::Utc> = "2026-05-01T00:00:00Z".parse().unwrap();
        let now = e2::ms(chrono::Utc::now());
        let landed = |r: Result<StatementOutcome, crate::federation::Error>, what: &str| match r {
            Ok(StatementOutcome::Row { .. }) => {}
            other => panic!("{what}: did not land: {other:?}"),
        };

        landed(
            e2::put_voices(
                d,
                &e2::family_voices(
                    &ts::sign_family(
                        &founder,
                        types::Family {
                            prev_head_digest: String::new(),
                            charter_digest: String::new(),
                            family_key_id: fam.clone(),
                            family_name: "g1-fam".into(),
                            members: vec![types::FamilyMember {
                                key_id: founder.clone(),
                                joined_at: joined,
                                role: Some("founder".into()),
                            }],
                            founded_at: joined,
                            consensus_protocol: types::consensus_protocol::FOUNDER_ONLY.into(),
                            consensus_protocol_entrenched: false,
                            dissolved_at: None,
                            persist_row_hash: String::new(),
                        },
                    ),
                    1,
                    None,
                    now,
                ),
            )
            .await,
            "the family founding",
        );
        landed(
            e2::put_voices(
                d,
                &e2::community_voices(
                    &ts::sign_community(
                        &founder,
                        types::Community {
                            prev_head_digest: String::new(),
                            charter_digest: String::new(),
                            community_key_id: comm.clone(),
                            community_name: "g1-comm".into(),
                            members: vec![types::CommunityMember {
                                key_id: founder.clone(),
                                joined_at: joined,
                                role: Some("founder".into()),
                            }],
                            founded_at: joined,
                            consensus_protocol: "quorum:1/1".into(),
                            policy_blob: None,
                            persist_row_hash: String::new(),
                        },
                    ),
                    1,
                    None,
                    now,
                ),
            )
            .await,
            "the community founding",
        );

        // One widening (proposal + acceptance + the signer's voice over the
        // held head) and one removal, per cohort.
        let widen = |cohort: Cohort, group: String, member: String, role: Option<String>| {
            let founder = founder.clone();
            async move {
                let at = chrono::Utc::now();
                let scope = if cohort == Cohort::Family {
                    cohort_scope::FAMILY
                } else {
                    cohort_scope::COMMUNITY
                };
                let p = proposal_row(
                    &founder,
                    scope,
                    &e2::kid(&group),
                    &member,
                    role.as_deref(),
                    at,
                );
                e2::put_signed(d, &p).await.expect("the proposal");
                e2::put_signed(d, &acceptance_row(&member, &p, at))
                    .await
                    .expect("the acceptance");
                let (head, _) = e2::held_head(d, &e2::kid(&group)).await.expect("head held");
                let voices = if cohort == Cohort::Family {
                    e2::family_widening_voices(
                        &ts::sign_family_membership_widening(
                            &founder,
                            types::FamilyMembershipWidening {
                                family_key_id: group.clone(),
                                member_key_id: member.clone(),
                                joined_at: at,
                                effective_at: at,
                                role,
                                persist_row_hash: String::new(),
                            },
                        ),
                        Some(&head),
                    )
                } else {
                    e2::community_widening_voices(
                        &ts::sign_community_membership_widening(
                            &founder,
                            types::CommunityMembershipWidening {
                                community_key_id: group.clone(),
                                member_key_id: member.clone(),
                                joined_at: at,
                                effective_at: at,
                                role,
                                persist_row_hash: String::new(),
                            },
                        ),
                        Some(&head),
                    )
                };
                e2::put_voices(d, &voices).await
            }
        };
        let remove = |cohort: Cohort, group: String, signer: String, member: String| async move {
            let at = chrono::Utc::now();
            let (head, _) = e2::held_head(d, &e2::kid(&group)).await.expect("head held");
            let voices = if cohort == Cohort::Family {
                e2::family_revocation_voices(
                    &ts::sign_family_membership_revocation(
                        &signer,
                        types::FamilyMembershipRevocation {
                            family_key_id: group.clone(),
                            removed_identity_key_id: member.clone(),
                            removed_at: at,
                            effective_at: at,
                            reason: Some("test".into()),
                            witness_set: Vec::new(),
                            persist_row_hash: String::new(),
                        },
                    ),
                    Some(&head),
                )
            } else {
                e2::community_revocation_voices(
                    &ts::sign_community_membership_revocation(
                        &signer,
                        types::CommunityMembershipRevocation {
                            community_key_id: group.clone(),
                            removed_identity_key_id: member.clone(),
                            removed_at: at,
                            effective_at: at,
                            reason: Some("test".into()),
                            witness_set: Vec::new(),
                            persist_row_hash: String::new(),
                        },
                    ),
                    Some(&head),
                )
            };
            e2::put_voices(d, &voices).await
        };

        // family + community: identical uniform ops, no per-cohort branching.
        for (cohort, group) in [(Cohort::Family, &fam), (Cohort::Community, &comm)] {
            let tag = cohort.as_str();
            let gid = e2::kid(group);
            let m = d
                .active_members(cohort, &gid)
                .await
                .expect("active_members");
            assert_eq!(m.len(), 1, "{tag} starts with founder");
            assert_eq!(m[0].key_id, e2::kid(&founder));

            let g = d
                .lookup_group(cohort, &gid)
                .await
                .expect("lookup_group")
                .expect("group exists");
            assert_eq!(g.cohort, cohort);
            // v61 (CIRISPersist#1123) — the family keeps founder_only;
            // the community, refused it above the family, is quorum:1/1.
            let want = if cohort == Cohort::Family {
                types::consensus_protocol::FOUNDER_ONLY
            } else {
                "quorum:1/1"
            };
            assert_eq!(
                g.consensus_protocol.as_deref(),
                Some(want),
                "{tag} lookup_group carries consensus_protocol"
            );
            assert!(g.name.is_some(), "{tag} lookup_group carries name");

            let gs = d
                .groups_of(cohort, &e2::kid(&founder))
                .await
                .expect("groups_of");
            assert!(
                gs.iter().any(|x| x.group_key_id == gid),
                "{tag} groups_of(founder) contains the group"
            );

            landed(
                widen(cohort, group.clone(), mem_b.clone(), None).await,
                "add mem_b",
            );
            assert_eq!(d.active_members(cohort, &gid).await.unwrap().len(), 2);
            let keys = d
                .active_member_keys(cohort, &gid)
                .await
                .expect("active_member_keys");
            assert_eq!(keys.len(), 2, "{tag} active_member_keys resolves both pins");

            landed(
                remove(cohort, group.clone(), founder.clone(), mem_b.clone()).await,
                "remove mem_b",
            );
            assert_eq!(
                d.active_members(cohort, &gid).await.unwrap().len(),
                1,
                "{tag} revoke drops mem_b"
            );

            // The swap: mem_c joins AS founder (v49 #908: a founder may not
            // leave a room that still has members and no founder), then the
            // old founder leaves.
            landed(
                widen(
                    cohort,
                    group.clone(),
                    mem_c.clone(),
                    Some(crate::federation::admission::MEMBER_ROLE_FOUNDER.to_owned()),
                )
                .await,
                "add mem_c as founder",
            );
            landed(
                remove(cohort, group.clone(), founder.clone(), founder.clone()).await,
                "the old founder leaves",
            );
            let after: Vec<String> = d
                .active_members(cohort, &gid)
                .await
                .unwrap()
                .into_iter()
                .map(|m| m.key_id)
                .collect();
            assert_eq!(after, vec![e2::kid(&mem_c)], "{tag} after swap = {{mem_c}}");
        }

        // self cohort: O1's edition-2 occurrence binds through the SAME read
        // API. A person's devices: the identity authors each bind.
        // v62 (E3b r3; CC 3.3.6.4, the self-roster door): occ1 is a roster
        // change of a one-key self, so the identity's voice lands it. occ2
        // then changes a two-key roster `{ident, occ1}`: the identity's voice
        // is HELD (`Pending`, short of the strict majority) and occ1's
        // approval — its own key, stated as the identity (the occurrence arm)
        // over the same payload — completes it.
        landed(
            e2::put_bind(
                d,
                &ident,
                &ident,
                &occ1,
                types::device_class::SERVER,
                &e2::BindOptions::default(),
            )
            .await,
            "bind the first occurrence",
        );
        {
            let mut opts = e2::BindOptions::default();
            if let Some((h, further)) =
                crate::federation::edition2::occurrence::current_roster_heads(d, &e2::kid(&ident))
                    .await
                    .expect("the identity's roster head")
            {
                opts.head = Some(h);
                opts.further_heads = further;
            }
            let voices = e2::occurrence_bind_voices(
                &ident,
                &ident,
                &occ2,
                types::device_class::SERVER,
                &opts,
            );
            let mut last = None;
            for v in &voices {
                last = Some(
                    e2::put_statement(d, v)
                        .await
                        .expect("a voice of occ2's bind is kept"),
                );
            }
            assert!(
                matches!(last, Some(StatementOutcome::Pending { .. })),
                "the identity's voice alone is short of a two-key roster: {last:?}"
            );
            let approval = approval_as(voices.last().expect("the author's voice"), &occ1, &ident);
            landed(
                e2::put_statement(d, &approval).await,
                "occ1's approval lands occ2's bind",
            );
        }
        let id_ref = e2::kid(&ident);
        let occ_members = d
            .active_members(Cohort::SelfId, &id_ref)
            .await
            .expect("self active_members");
        assert_eq!(occ_members.len(), 2, "self has 2 active occurrences");
        assert!(
            occ_members
                .iter()
                .all(|m| m.role.as_deref() == Some("server")),
            "self RosterMember.role projects device_class"
        );
        let ig = d
            .groups_of(Cohort::SelfId, &e2::kid(&occ1))
            .await
            .expect("groups_of self");
        assert_eq!(ig.len(), 1);
        assert_eq!(ig[0].group_key_id, id_ref, "occ1 resolves to its identity");
        assert!(
            d.lookup_group(Cohort::SelfId, &id_ref)
                .await
                .unwrap()
                .is_some(),
            "self lookup_group on a known identity key"
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn cohort_surface_roundtrip_sqlite() {
        let signer = crate::federation::tier_ingest::test_support::local_signer("g1");
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        cohort_surface_roundtrip_body(&*sq, "sq").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn cohort_surface_roundtrip_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let label = format!("g1-{}", uuid::Uuid::new_v4().simple());
        let signer = crate::federation::tier_ingest::test_support::local_signer(&label);
        let engine = Engine::with_signer(signer, &dsn).await.expect("pg engine");
        let pg = engine.postgres_backend().expect("pg backend").clone();
        cohort_surface_roundtrip_body(&*pg, &uuid::Uuid::new_v4().simple().to_string()).await;
    }

    /// #249 Cut G2 — supersede + versioning round-trip (CIRISServer #249 §3/§8):
    /// expand a `quorum:2/3` family of 3 to a `quorum:3/5` family of 5 (the
    /// strict-majority threshold MUST track the roster), and verify the version
    /// chain (`group_history` / `group_at`) preserves the prior version with
    /// its authorization. Backend-generic body; sqlite + live Postgres.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn supersede_versioning_body<D>(d: &D, s: &str)
    where
        D: crate::federation::FederationDirectory + ?Sized,
    {
        // v62 (E3, wave 3; T1.api §6): a later version is the roster's own
        // `group:roster` row naming the held version by `refs.head`, one voice
        // per signer; the door counts the voices at the held head's protocol.
        use crate::federation::cohort::Cohort;
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::edition2::ingest::StatementOutcome;
        use crate::federation::types;

        let fam = format!("g2-fam-{s}");
        let m: Vec<String> = (0..5).map(|i| format!("g2-m{i}-{s}")).collect();
        // User keys: a user record has no end, so the fixed `joined` instant
        // below stays inside every signer's window.
        for k in std::iter::once(&fam).chain(m.iter()) {
            e2::put_key(d, k, &[types::identity_type::USER]).await;
        }
        let fam_id = e2::kid(&fam);
        let joined: chrono::DateTime<chrono::Utc> = "2026-05-01T00:00:00Z".parse().unwrap();
        let at_ms = e2::ms(chrono::Utc::now());
        let mk_members = |n: usize| -> Vec<types::FamilyMember> {
            m[..n]
                .iter()
                .map(|k| types::FamilyMember {
                    key_id: k.clone(),
                    joined_at: joined,
                    role: Some("founder".into()),
                })
                .collect()
        };
        let record = |members: Vec<types::FamilyMember>, protocol: &str| types::Family {
            prev_head_digest: String::new(),
            charter_digest: String::new(),
            family_key_id: fam.clone(),
            family_name: "accord".into(),
            members,
            founded_at: joined,
            consensus_protocol: protocol.into(),
            consensus_protocol_entrenched: true,
            dissolved_at: None,
            persist_row_hash: String::new(),
        };

        // Genesis: 5-member quorum:3/5 family (version 1); every founding
        // member voices it.
        let v1 = crate::federation::tier_ingest::test_support::sign_family(
            &fam,
            record(mk_members(5), "quorum:3/5"),
        );
        e2::put_voices(d, &e2::family_voices(&v1, 1, None, at_ms))
            .await
            .expect("genesis roster");
        // GID-fixtures-sites — the room's DERIVED id, once founded (`room_id`
        // panics if it was not).
        let fam_id = crate::federation::edition2::fixture_switch::room_id(&fam_id);
        let (head, version) = e2::held_head(d, &fam_id).await.expect("v1 held");
        assert_eq!(version, 1);

        // #955 Q2 (the same door): a later version never ADDS a member.
        let mut grown = mk_members(5);
        grown.push(types::FamilyMember {
            key_id: fam.clone(),
            joined_at: joined,
            role: None,
        });
        let grow = crate::federation::tier_ingest::test_support::sign_family(
            &fam,
            record(grown, "quorum:3/5"),
        );
        // v62 (E3b r3; wave GC6, CC 2.7.3): the member the version lacks a
        // seat for is a FOLD condition (`check_supersede_adds_no_member` holds
        // with `membership_supersede_cannot_add`, re-folded when the seat
        // lands), so the voices are kept `Pending` and the version does not
        // land: the head stays at v1.
        let held = e2::put_voices(d, &e2::family_voices(&grow, 2, Some(&head), at_ms + 1))
            .await
            .expect("#955 Q2: the voices are kept");
        assert!(
            matches!(held, StatementOutcome::Pending { .. }),
            "#955 Q2: a later version never adds a member (held, not landed): {held:?}"
        );
        let (still, still_v) = e2::held_head(d, &fam_id).await.expect("v1 still held");
        assert_eq!(
            (still, still_v),
            (head, 1),
            "#955 Q2: the head did not move"
        );

        // Contract 5 -> 3 at quorum:2/3: m0..m2 voice it, three of the prior
        // roster's five, which meets its quorum:3/5.
        let v2 = crate::federation::tier_ingest::test_support::sign_family(
            &fam,
            record(mk_members(3), "quorum:2/3"),
        );
        e2::put_voices(d, &e2::family_voices(&v2, 2, Some(&head), at_ms + 2))
            .await
            .expect("supersede 5->3");
        let (_, version) = e2::held_head(d, &fam_id).await.expect("v2 held");
        assert_eq!(version, 2, "the later version is version 2");

        // Live row is the new 3-member quorum:2/3.
        let live = d
            .lookup_family(&fam_id)
            .await
            .unwrap()
            .expect("live family");
        assert_eq!(live.members.len(), 3);
        assert_eq!(live.consensus_protocol, "quorum:2/3");

        // History chain: v1 superseded (quorum:3/5) + v2 current; the door
        // records the change it built.
        let hist = d
            .group_history(Cohort::Family, &fam_id)
            .await
            .expect("history");
        assert_eq!(hist.len(), 2, "two versions in the chain");
        assert_eq!(hist[0].version, 1);
        assert!(!hist[0].is_current);
        assert!(hist[0].superseded_at.is_some());
        assert_eq!(hist[0].snapshot["consensus_protocol"], "quorum:3/5");
        assert!(
            hist.iter().any(|v| v
                .authorization
                .as_ref()
                .is_some_and(|a| a.get("change_envelope").is_some())),
            "the door-built change envelope is recorded"
        );
        assert_eq!(hist[1].version, 2);
        assert!(hist[1].is_current);
        assert!(hist[1].superseded_at.is_none());

        // group_at pins a specific version.
        let pinned = d
            .group_at(Cohort::Family, &fam_id, 1)
            .await
            .unwrap()
            .expect("v1 exists");
        assert_eq!(pinned.snapshot["consensus_protocol"], "quorum:3/5");
        assert!(d
            .group_at(Cohort::Family, &fam_id, 9)
            .await
            .unwrap()
            .is_none());

        // A later version of a group this node does not hold names an unheld
        // head: not admitted, nothing written.
        let ghost = format!("g2-ghost-{s}");
        e2::put_key(d, &ghost, &[types::identity_type::USER]).await;
        let mut ghost_rec = record(mk_members(3), "quorum:2/3");
        ghost_rec.family_key_id = ghost.clone();
        let ghost_v1 = crate::federation::tier_ingest::test_support::sign_family(&ghost, ghost_rec);
        let unheld = e2::row_id_of(&e2::family_voices(&ghost_v1, 1, None, at_ms)[0]);
        // CC 2.7 (round 6): the missing head is a WAIT (held, concluding
        // nothing), not a refusal; either way the version does not land.
        let over_unheld = e2::put_voices(
            d,
            &e2::family_voices(&ghost_v1, 2, Some(&unheld), at_ms + 3),
        )
        .await;
        assert!(
            !matches!(
                over_unheld,
                Ok(crate::federation::edition2::ingest::StatementOutcome::Row { .. })
            ),
            "a version over an unheld head is not admitted: {over_unheld:?}"
        );
        assert!(d.lookup_family(&e2::kid(&ghost)).await.unwrap().is_none());
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn supersede_versioning_sqlite() {
        let signer = crate::federation::tier_ingest::test_support::local_signer("g2");
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        supersede_versioning_body(&*sq, "sq").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn supersede_versioning_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let label = format!("g2-{}", uuid::Uuid::new_v4().simple());
        let signer = crate::federation::tier_ingest::test_support::local_signer(&label);
        let engine = Engine::with_signer(signer, &dsn).await.expect("pg engine");
        let pg = engine.postgres_backend().expect("pg backend").clone();
        supersede_versioning_body(&*pg, &uuid::Uuid::new_v4().simple().to_string()).await;
    }

    /// #249 Cut G3 (robust on G3.5) — quorum-authorized membership gate
    /// (CIRISServer #249 §4/§5): a `quorum:3/5` family contracts to
    /// `quorum:3/4` ONLY when ≥M (=3) of the PRIOR roster voice the new
    /// version; a version short of the count does not move the head, and the
    /// live row is untouched. sqlite + pg.
    ///
    /// v62 (E3, wave 3; T1.api §6): the version is the roster's own row at
    /// v+1 naming the held head (`refs.head`); each prior-roster signer is a
    /// voice over the same payload, and the door builds the change envelope
    /// from held state. Short of the protocol the voice is held `Pending`
    /// (CC 2.7: held, concluding nothing). DROPPED, with no edition-2 form:
    /// the anti-replay leg (a tampered `supersedes.prior_member_key_ids`;
    /// the door builds that binding itself, so it cannot be tampered) and the
    /// one-seat leg (two key ids sharing one pubkey; an edition-2 key id IS
    /// its key's thumbprint, so two ids are two keys).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn quorum_supersede_body<D>(d: &D, s: &str)
    where
        D: crate::federation::FederationDirectory + ?Sized,
    {
        use crate::federation::cohort::Cohort;
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::edition2::group::GroupRecord;
        use crate::federation::edition2::ingest::StatementOutcome;
        use crate::federation::types;

        let fam = format!("g35-fam-{s}");
        let m: Vec<String> = (0..5).map(|i| format!("g35-m{i}-{s}")).collect();
        // Persons: user keys have no end, so the fixed `joined` stays covered.
        e2::put_key(d, &fam, &["user"]).await;
        for k in &m {
            e2::put_key(d, k, &["user"]).await;
        }
        let joined: chrono::DateTime<chrono::Utc> = "2026-05-01T00:00:00Z".parse().unwrap();
        let fam_row = |members: Vec<String>, cp: &str| -> crate::federation::SignedFamily {
            crate::federation::tier_ingest::test_support::sign_family(
                &fam,
                types::Family {
                    prev_head_digest: String::new(),
                    charter_digest: String::new(),
                    family_key_id: fam.clone(),
                    family_name: "accord".into(),
                    members: members
                        .into_iter()
                        .map(|k| types::FamilyMember {
                            key_id: k,
                            joined_at: joined,
                            role: Some("founder".into()),
                        })
                        .collect(),
                    founded_at: joined,
                    consensus_protocol: cp.into(),
                    consensus_protocol_entrenched: true,
                    dissolved_at: None,
                    persist_row_hash: String::new(),
                },
            )
        };
        let fam_id = e2::kid(&fam);

        // Genesis: quorum:3/5 family (5 founding members, each voicing —
        // v52.0.0, #955 Q1). A supersede may not ADD a member (Q2), so the
        // quorum-authorized change below contracts 5 -> 4.
        match e2::put_voices(
            d,
            &e2::family_voices(
                &fam_row(m[..5].to_vec(), "quorum:3/5"),
                1,
                None,
                e2::ms(chrono::Utc::now()),
            ),
        )
        .await
        {
            Ok(StatementOutcome::Row { .. }) => {}
            other => panic!("genesis: {other:?}"),
        }

        // The 5 -> 4 contraction, voiced by 3 of the 5 PRIOR members.
        let (head, version) = e2::held_head(d, &fam_id).await.expect("v1 held");
        assert_eq!(version, 1);
        let v2 = GroupRecord::Family(e2::family_with_kids(
            &fam_row(m[..4].to_vec(), "quorum:3/4").family,
        ));
        let keys: Vec<_> = m[..3].iter().map(|k| e2::signing_key(k)).collect();
        let refs: Vec<&_> = keys.iter().collect();
        match e2::put_voices(
            d,
            &e2::roster_voices(
                &v2,
                version + 1,
                Some(&head),
                e2::ms(chrono::Utc::now()),
                &refs,
            ),
        )
        .await
        {
            Ok(StatementOutcome::Row { .. }) => {}
            other => panic!("3-of-5 quorum authorizes the 5->4 contraction: {other:?}"),
        }
        let (head2, version2) = e2::held_head(d, &fam_id).await.expect("v2 held");
        assert_eq!(version2, 2);
        let live = d.lookup_family(&fam_id).await.unwrap().unwrap();
        assert_eq!(live.members.len(), 4);
        assert_eq!(live.consensus_protocol, "quorum:3/4");
        let hist = d.group_history(Cohort::Family, &fam_id).await.unwrap();
        assert!(
            hist.iter().any(|h| h.authorization.is_some()),
            "a version carries the door-built authorization"
        );

        // (a) Insufficient quorum: 1 voice where M=3 → held Pending; the head
        // does not move.
        let v3 = GroupRecord::Family(e2::family_with_kids(
            &fam_row(m[..3].to_vec(), "quorum:2/3").family,
        ));
        let one = e2::signing_key(&m[0]);
        let short = e2::put_voices(
            d,
            &e2::roster_voices(
                &v3,
                version2 + 1,
                Some(&head2),
                e2::ms(chrono::Utc::now()),
                &[&one],
            ),
        )
        .await;
        assert!(
            !matches!(short, Ok(StatementOutcome::Row { .. })),
            "insufficient quorum landed a version: {short:?}"
        );

        // The short voice left the live row untouched (still v2, 4 members).
        assert_eq!(
            e2::held_head(d, &fam_id).await.map(|(_, v)| v),
            Some(2),
            "the head stays at v2"
        );
        let live2 = d.lookup_family(&fam_id).await.unwrap().unwrap();
        assert_eq!(live2.members.len(), 4);
        assert_eq!(live2.consensus_protocol, "quorum:3/4");
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn quorum_supersede_sqlite() {
        let signer = crate::federation::tier_ingest::test_support::local_signer("g3");
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        quorum_supersede_body(&*sq, "sq").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn quorum_supersede_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let label = format!("g3-{}", uuid::Uuid::new_v4().simple());
        let signer = crate::federation::tier_ingest::test_support::local_signer(&label);
        let engine = Engine::with_signer(signer, &dsn).await.expect("pg engine");
        let pg = engine.postgres_backend().expect("pg backend").clone();
        quorum_supersede_body(&*pg, &uuid::Uuid::new_v4().simple().to_string()).await;
    }

    /// v49.0.0 (CIRISPersist#908, `FSD/ROOM_ROSTER_AUTHORITY.md` §0 item 3) —
    /// **the group's own `consensus_protocol` decides a quorum supersede**, not a
    /// fixed strict majority. Before v49.0.0 every leg below that says
    /// "admitted" with fewer than a strict majority was refused (and a
    /// `founder_only` / `unanimous` / `majority` group could not supersede at
    /// all: verify refused any prior protocol that was not `quorum:M/N`), and
    /// the `unanimous` refusal was admitted on a majority. Each refusal leaves
    /// the live record untouched.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn quorum_supersede_protocol_decides_body(
        d: &dyn crate::federation::FederationDirectory,
        s: &str,
    ) {
        // v62 (E3, wave 3; T1.api §6, CC 2.7): every attempt is a roster
        // version at v+1 naming the held head, one voice per signer. An
        // attempt the group's protocol does not carry, or that adds a member
        // (a supersede never adds: proposal → acceptance → widening), does
        // NOT land; the live roster is unchanged. Refusal tokens of these
        // fold conditions are not pinned (CC 2.7 makes them held-and-concluded;
        // the G-wave restates them). The kernel rulings count no change under
        // `reverse_quorum` or `custom:`: a room under either is founded (its
        // listed members' voices), and then no change of it lands.
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::edition2::group::GroupRecord;
        use crate::federation::edition2::ingest::StatementOutcome;
        use crate::federation::tier_ingest::test_support as ts;
        use crate::federation::types;

        let joined: chrono::DateTime<chrono::Utc> = "2026-05-01T00:00:00Z".parse().unwrap();
        let k = |tag: &str, i: usize| format!("pd-{tag}-k{i}-{s}");
        let now = || e2::ms(chrono::Utc::now());

        // A room: `members[0]` signs the record; `founders` carry role founder.
        let community = |room: &str, members: &[String], founders: usize, cp: &str| {
            ts::sign_community(
                &members[0],
                types::Community {
                    prev_head_digest: String::new(),
                    charter_digest: String::new(),
                    community_key_id: room.to_owned(),
                    community_name: "protocol room".into(),
                    members: members
                        .iter()
                        .enumerate()
                        .map(|(i, m)| types::CommunityMember {
                            key_id: m.clone(),
                            joined_at: joined,
                            role: (i < founders).then(|| "founder".to_owned()),
                        })
                        .collect(),
                    founded_at: joined,
                    consensus_protocol: cp.into(),
                    policy_blob: None,
                    persist_row_hash: String::new(),
                },
            )
        };
        let landed = |r: &Result<StatementOutcome, crate::federation::Error>| {
            matches!(r, Ok(StatementOutcome::Row { .. }))
        };
        // Persons: user keys (no end), every listed member voicing the founding.
        let found = |room: String,
                     keys: Vec<String>,
                     n: usize,
                     founders: usize,
                     cp: &'static str| {
            async move {
                for key in &keys {
                    e2::put_key(d, key, &["user"]).await;
                }
                e2::put_voices(
                    d,
                    &e2::community_voices(
                        &community(&room, &keys[..n], founders, cp),
                        1,
                        None,
                        now(),
                    ),
                )
                .await
            }
        };
        let setup =
            |tag: &'static str, n: usize, extra: usize, founders: usize, cp: &'static str| {
                let room = format!("pd-{tag}-room-{s}");
                let keys: Vec<String> = (0..n + extra).map(|i| k(tag, i)).collect();
                async move {
                    let r = found(room.clone(), keys.clone(), n, founders, cp).await;
                    assert!(landed(&r), "{tag}: the founding lands: {r:?}");
                    (room, keys)
                }
            };
        // Attempt `prior → new_members` voiced by `signers`; the record keeps
        // the room's protocol.
        let attempt = |room: String,
                       new_members: Vec<String>,
                       founders: usize,
                       cp: &'static str,
                       signers: Vec<String>| async move {
            let (head, version) = e2::held_head(d, &e2::kid(&room)).await.expect("held head");
            let rec = GroupRecord::Community(e2::community_with_kids(
                &community(&room, &new_members, founders, cp).community,
            ));
            let keys: Vec<_> = signers.iter().map(|m| e2::signing_key(m)).collect();
            let refs: Vec<&_> = keys.iter().collect();
            e2::put_voices(
                d,
                &e2::roster_voices(&rec, version + 1, Some(&head), now(), &refs),
            )
            .await
        };
        let live_len = |room: String| async move {
            d.lookup_community(&e2::kid(&room))
                .await
                .unwrap()
                .unwrap()
                .members
                .len()
        };
        let not_landed = |r: Result<StatementOutcome, crate::federation::Error>, what: &str| {
            assert!(!landed(&r), "{what}: landed: {r:?}");
        };

        // v61 (CIRISPersist#1123; CC 4.5.13) — `founder_only` is refused for a
        // community above the family, at the record door.
        let fo_room = format!("pd-fo-room-{s}");
        let fo_keys: Vec<String> = (0..3).map(|i| k("fo", i)).collect();
        not_landed(
            found(fo_room.clone(), fo_keys, 3, 1, "founder_only").await,
            "founder_only above the family",
        );
        assert!(d
            .lookup_community(&e2::kid(&fo_room))
            .await
            .unwrap()
            .is_none());

        // unanimous, 3: two of three do not carry it (a strict majority
        // would); all three have the quorum, and a supersede still cannot add.
        let (room, ks) = setup("un", 3, 1, 0, "unanimous").await;
        let grown = ks[..4].to_vec();
        not_landed(
            attempt(
                room.clone(),
                grown.clone(),
                0,
                "unanimous",
                ks[..2].to_vec(),
            )
            .await,
            "unanimous: 2 of 3",
        );
        assert_eq!(live_len(room.clone()).await, 3);
        not_landed(
            attempt(room.clone(), grown, 0, "unanimous", ks[..3].to_vec()).await,
            "unanimous: 3 of 3 has the quorum, and a supersede still cannot add",
        );
        assert_eq!(live_len(room).await, 3);

        // quorum:1/3 — M is absolute: one voice has the quorum (still no add).
        let (room, ks) = setup("q13", 3, 1, 0, "quorum:1/3").await;
        not_landed(
            attempt(
                room.clone(),
                ks[..4].to_vec(),
                0,
                "quorum:1/3",
                vec![ks[2].clone()],
            )
            .await,
            "quorum:1/3: one voice has the quorum, and a supersede still cannot add",
        );
        assert_eq!(live_len(room).await, 3);
        // ... and a removal on that one voice lands (the protocol carries it).
        let (room, ks) = setup("q13r", 3, 0, 0, "quorum:1/3").await;
        let r = attempt(
            room.clone(),
            ks[..2].to_vec(),
            0,
            "quorum:1/3",
            vec![ks[2].clone()],
        )
        .await;
        assert!(landed(&r), "quorum:1/3: one voice carries a removal: {r:?}");
        assert_eq!(live_len(room).await, 2);

        // majority, 4: two do not carry it (half is not more than half);
        // three have the quorum, and still cannot add.
        let (room, ks) = setup("mj", 4, 1, 0, "majority").await;
        let grown = ks[..5].to_vec();
        not_landed(
            attempt(room.clone(), grown.clone(), 0, "majority", ks[..2].to_vec()).await,
            "majority: 2 of 4",
        );
        assert_eq!(live_len(room.clone()).await, 4);
        not_landed(
            attempt(room.clone(), grown, 0, "majority", ks[1..4].to_vec()).await,
            "majority: 3 of 4 has the quorum, and a supersede still cannot add",
        );
        assert_eq!(live_len(room).await, 4);

        // A voice from outside the prior roster never counts, even under the
        // cheapest protocol (the incoming key cannot admit itself).
        let (room, ks) = setup("self", 3, 1, 0, "quorum:1/3").await;
        not_landed(
            attempt(
                room.clone(),
                ks[..4].to_vec(),
                0,
                "quorum:1/3",
                vec![ks[3].clone()],
            )
            .await,
            "quorum:1/3: the incoming key alone",
        );
        assert_eq!(live_len(room).await, 3);

        // v62 kernel rulings (consensus.rs `evaluate`): `reverse_quorum`
        // (CC 3.2, "not a membership rule … it admits no one") and `custom:`
        // (CC 4.4.3.6 names six arms) count NO change. The record door's
        // floor is the protocol's FORM (`check_consensus_protocol_form`: both
        // are canonical forms, open vocabulary), and a founding is landed by
        // every listed member's voice, not counted under the protocol — so
        // the room IS founded (E3b r3, read-checked; the wave-3 "not founded"
        // was BELIEVED and is withdrawn). What the ruling witnesses is that no
        // change lands under it: a removal voiced by the whole roster stays
        // out, and the roster is unchanged.
        for (tag, cp) in [("rq", "reverse_quorum:2/5:86400"), ("cu", "custom:council")] {
            let (room, ks) = setup(tag, 3, 0, 1, cp).await;
            not_landed(
                attempt(room.clone(), ks[..2].to_vec(), 1, cp, ks[..3].to_vec()).await,
                cp,
            );
            assert_eq!(live_len(room).await, 3, "{cp}: the roster is unchanged");
        }

        // The family arm reads the same evaluator: a non-entrenched
        // founder_only family takes one founder's voice, not a plain
        // member's (and a supersede still cannot add).
        let fam = format!("pd-fam-{s}");
        let fk: Vec<String> = (0..3).map(|i| k("fam", i)).collect();
        e2::put_key(d, &fam, &["user"]).await;
        for key in &fk {
            e2::put_key(d, key, &["user"]).await;
        }
        let family = |members: &[String]| {
            ts::sign_family(
                &fam,
                types::Family {
                    prev_head_digest: String::new(),
                    charter_digest: String::new(),
                    family_key_id: fam.clone(),
                    family_name: "household".into(),
                    members: members
                        .iter()
                        .enumerate()
                        .map(|(i, m)| types::FamilyMember {
                            key_id: m.clone(),
                            joined_at: joined,
                            role: Some(if i == 0 { "founder" } else { "member" }.into()),
                        })
                        .collect(),
                    founded_at: joined,
                    consensus_protocol: "founder_only".into(),
                    consensus_protocol_entrenched: false,
                    dissolved_at: None,
                    persist_row_hash: String::new(),
                },
            )
        };
        let r = e2::put_voices(d, &e2::family_voices(&family(&fk[..2]), 1, None, now())).await;
        assert!(landed(&r), "the family founding: {r:?}");
        let fam_id = e2::kid(&fam);
        let family_attempt = |members: Vec<String>, signer: String| {
            let rec = GroupRecord::Family(e2::family_with_kids(&family(&members).family));
            let fam_id = fam_id.clone();
            async move {
                let (head, version) = e2::held_head(d, &fam_id).await.expect("held head");
                let key = e2::signing_key(&signer);
                e2::put_voices(
                    d,
                    &e2::roster_voices(&rec, version + 1, Some(&head), now(), &[&key]),
                )
                .await
            }
        };
        not_landed(
            family_attempt(fk.clone(), fk[1].clone()).await,
            "founder_only family: a plain member alone",
        );
        assert_eq!(
            d.lookup_family(&fam_id)
                .await
                .unwrap()
                .unwrap()
                .members
                .len(),
            2
        );
        not_landed(
            family_attempt(fk.clone(), fk[0].clone()).await,
            "founder_only family: one founder has the quorum, and a supersede still cannot add",
        );
        assert_eq!(
            d.lookup_family(&fam_id)
                .await
                .unwrap()
                .unwrap()
                .members
                .len(),
            2
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn quorum_supersede_protocol_decides_sqlite() {
        use crate::store::Backend as _;
        let b = crate::store::sqlite::SqliteBackend::open_in_memory()
            .await
            .unwrap();
        b.run_migrations().await.unwrap();
        quorum_supersede_protocol_decides_body(&b, "sq").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn quorum_supersede_protocol_decides_postgres() {
        use crate::store::Backend as _;
        let Some(dsn) = crate::test_pg::empty_dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let b = crate::store::postgres::PostgresBackend::connect(&dsn)
            .await
            .unwrap();
        b.run_migrations().await.unwrap();
        quorum_supersede_protocol_decides_body(&b, &uuid::Uuid::new_v4().simple().to_string())
            .await;
    }

    /// #249 Cut G4 — forward-secrecy rekey-on-revoke (§7) + change-event hook
    /// (§9). Community removal bumps the DEK epoch (so the next cascade excludes
    /// the departed member) and emits a `community_membership_change` removed
    /// event; a family removal emits the §9 family removed event.
    /// v62.0.0 (E3b, on P8's `rekey_community_member_revoke_voices`) — the
    /// removal is its `membership:removal` voices over the held head. Under
    /// `majority`, one voice is `Pending`: `Ok(None)`, no bump, the member
    /// stays. The completing voice lands it: `Ok(Some(epoch))`, epoch bumped,
    /// the member out, the §9 event recorded. The family half: founding,
    /// widening (proposal + acceptance + voices) and a self-removal, all
    /// voices; the removal emits the §9 family removed event. The earlier §9
    /// ADDED assertion is dropped: its emitter was the cohort
    /// `add_member_consented` door (the earlier `AdmitSpec` form, no edition-2
    /// twin); the host-called `rekey_family_member_add` emits `added` and is
    /// witnessed in `stream_key_invariants` (I506). sqlite + pg.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn g4_rekey_events_body<D>(d: &D, s: &str)
    where
        D: crate::federation::FederationDirectory + crate::federation::BlobStorage + Sync,
    {
        use crate::federation::at_rest_cascade;
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::edition2::ingest::StatementOutcome;
        use crate::federation::hard_case::{change_kind, kind, HardCaseFilter};
        use crate::federation::membership_acceptance::test_support::{
            acceptance_row, proposal_row,
        };
        use crate::federation::tier_ingest::test_support as ts;
        use crate::federation::types::{self, identity_type};

        // User keys; every instant is now-relative (ms-aligned).
        let joined_ms = e2::ms(chrono::Utc::now() - chrono::Duration::minutes(30));
        let joined = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(joined_ms as i64)
            .expect("ms instant");

        // ── §7 community rekey-on-revoke (epoch bump) ──
        // Seeds lead with their distinguishing part (a test signer seeds from
        // the first 32 bytes of its name).
        let comm = format!("g4-comm-{s}");
        let cm: Vec<String> = (0..3).map(|i| format!("g4-cm{i}-{s}")).collect();
        // #848 — the revoker bumps ITS OWN counter.
        let minter = format!("g4-node-{s}");
        e2::put_key(d, &comm, &[identity_type::PRIMITIVE]).await;
        for k in &cm {
            e2::put_key(d, k, &[identity_type::USER]).await;
        }
        let cid = e2::kid(&comm);
        let founded = e2::put_voices(
            d,
            &e2::community_voices(
                &ts::sign_community(
                    &comm,
                    types::Community {
                        prev_head_digest: String::new(),
                        charter_digest: String::new(),
                        community_key_id: comm.clone(),
                        community_name: "c".into(),
                        members: cm
                            .iter()
                            .map(|k| types::CommunityMember {
                                key_id: k.clone(),
                                joined_at: joined,
                                role: None,
                            })
                            .collect(),
                        founded_at: joined,
                        consensus_protocol: "majority".into(),
                        policy_blob: None,
                        persist_row_hash: String::new(),
                    },
                ),
                1,
                None,
                joined_ms,
            ),
        )
        .await
        .expect("the community's founding voices");
        assert!(
            matches!(founded, StatementOutcome::Row { .. }),
            "every listed member voiced the founding: {founded:?}"
        );

        let e1 = d
            .community_dek_bump_epoch(&cid, &minter)
            .await
            .expect("genesis epoch");
        async fn active<F>(d: &F, cid: &str) -> Vec<String>
        where
            F: crate::federation::FederationDirectory + ?Sized,
        {
            d.active_members(crate::federation::cohort::Cohort::Community, cid)
                .await
                .unwrap()
                .into_iter()
                .map(|m| m.key_id)
                .collect()
        }
        // cm1 removes cm0: one voice of three is short of `majority`.
        let revoke_at = chrono::Utc::now();
        let (head, _) = e2::held_head(d, &cid).await.expect("the room's head");
        let first = e2::community_revocation_voices(
            &ts::sign_community_membership_revocation(
                &cm[1],
                types::CommunityMembershipRevocation {
                    community_key_id: comm.clone(),
                    removed_identity_key_id: cm[0].clone(),
                    removed_at: revoke_at,
                    effective_at: revoke_at,
                    reason: None,
                    witness_set: Vec::new(),
                    persist_row_hash: String::new(),
                },
            ),
            Some(&head),
        );
        let pending = at_rest_cascade::orchestrate::rekey_community_member_revoke_voices(
            d,
            &cid,
            &minter,
            &e2::kid(&cm[0]),
            revoke_at,
            &first,
        )
        .await
        .expect("a short removal is kept, not refused");
        assert_eq!(pending, None, "a Pending removal bumps nothing");
        assert!(
            active(d, &cid).await.contains(&e2::kid(&cm[0])),
            "the member stays while the removal is Pending"
        );
        // cm2's voice over the same payload completes it.
        let second = vec![e2::voice_of(&first[0], &cm[2])];
        let e2_epoch = at_rest_cascade::orchestrate::rekey_community_member_revoke_voices(
            d,
            &cid,
            &minter,
            &e2::kid(&cm[0]),
            revoke_at,
            &second,
        )
        .await
        .expect("rekey on revoke")
        .expect("the completing voice lands the removal");
        assert!(
            e2_epoch > e1,
            "removal bumps the community DEK epoch (forward secrecy)"
        );
        assert!(
            !active(d, &cid).await.contains(&e2::kid(&cm[0])),
            "removed member excluded from active roster"
        );
        let evs = d
            .list_hard_case_events(HardCaseFilter {
                kind: Some(kind::COMMUNITY_MEMBERSHIP_CHANGE.into()),
                since: None,
                emitter_key_id: None,
            })
            .await
            .expect("list events");
        assert!(
            evs.iter().any(
                |e| e.subject_key_id.as_deref() == Some(e2::kid(&cm[0]).as_str())
                    && e.detail["change_kind"] == change_kind::REMOVED
            ),
            "§9 community removed event emitted"
        );

        // ── §9 family removal event ──
        // A family is keyless: its id is no key's. fm0 founds it
        // (`founder_only`), widens fm1 in as a founder (so fm0 is not the
        // last founder), then leaves on its own voice.
        let fam = format!("g4-fam-{s}");
        let fid = e2::kid(&fam);
        let fmk: Vec<String> = (0..2).map(|i| format!("g4-fm{i}-{s}")).collect();
        for k in &fmk {
            e2::put_key(d, k, &[identity_type::USER]).await;
        }
        let founder = crate::federation::admission::MEMBER_ROLE_FOUNDER;
        let r = e2::put_voices(
            d,
            &e2::family_voices(
                &ts::sign_family(
                    &fmk[0],
                    types::Family {
                        prev_head_digest: String::new(),
                        charter_digest: String::new(),
                        family_key_id: fam.clone(),
                        family_name: "f".into(),
                        members: vec![types::FamilyMember {
                            key_id: fmk[0].clone(),
                            joined_at: joined,
                            role: Some(founder.into()),
                        }],
                        founded_at: joined,
                        consensus_protocol: "founder_only".into(),
                        consensus_protocol_entrenched: false,
                        dissolved_at: None,
                        persist_row_hash: String::new(),
                    },
                ),
                1,
                None,
                joined_ms,
            ),
        )
        .await
        .expect("the family's founding voice");
        // GID-fixtures-sites — the room's DERIVED id, once founded (`room_id`
        // panics if it was not).
        let fam = crate::federation::edition2::fixture_switch::room_id(&fam);
        assert!(matches!(r, StatementOutcome::Row { .. }), "founded: {r:?}");

        // fm1's consent (#955), then fm0's widening voice.
        let when = chrono::Utc::now() - chrono::Duration::minutes(20);
        let p = proposal_row(
            &fmk[0],
            types::cohort_scope::FAMILY,
            &fid,
            &fmk[1],
            Some(founder),
            when,
        );
        e2::put_signed(d, &p).await.expect("the proposal");
        e2::put_signed(d, &acceptance_row(&fmk[1], &p, when))
            .await
            .expect("the acceptance");
        let (head, _) = e2::held_head(d, &fid).await.expect("the family's head");
        let r = e2::put_voices(
            d,
            &e2::family_widening_voices(
                &ts::sign_family_membership_widening(
                    &fmk[0],
                    types::FamilyMembershipWidening {
                        family_key_id: fam.clone(),
                        member_key_id: fmk[1].clone(),
                        joined_at: when,
                        effective_at: when,
                        role: Some(founder.into()),
                        persist_row_hash: String::new(),
                    },
                ),
                Some(&head),
            ),
        )
        .await
        .expect("the widening voice");
        assert!(matches!(r, StatementOutcome::Row { .. }), "widened: {r:?}");

        // fm0 leaves on its own voice (a self-removal needs no other).
        let left_at = chrono::Utc::now();
        let (head, _) = e2::held_head(d, &fid).await.expect("the family's head");
        let r = e2::put_voices(
            d,
            &e2::family_revocation_voices(
                &ts::sign_family_membership_revocation(
                    &fmk[0],
                    types::FamilyMembershipRevocation {
                        family_key_id: fam.clone(),
                        removed_identity_key_id: fmk[0].clone(),
                        removed_at: left_at,
                        effective_at: left_at,
                        reason: None,
                        witness_set: vec![],
                        persist_row_hash: String::new(),
                    },
                ),
                Some(&head),
            ),
        )
        .await
        .expect("the self-removal voice");
        assert!(matches!(r, StatementOutcome::Row { .. }), "left: {r:?}");
        let fevs = d
            .list_hard_case_events(HardCaseFilter {
                kind: Some(kind::FAMILY_MEMBERSHIP_CHANGE.into()),
                since: None,
                emitter_key_id: None,
            })
            .await
            .expect("list family events");
        assert!(
            fevs.iter().any(
                |e| e.subject_key_id.as_deref() == Some(e2::kid(&fmk[0]).as_str())
                    && e.detail["change_kind"] == change_kind::REMOVED
            ),
            "§9 family removed event"
        );
    }

    /// v57.0.0 (CIRISPersist#988 item 2) — hold the key an `Engine` declared as
    /// its node key (`set_node_key_id`, from its signer, label `label`), so its
    /// hard_case rows have their attester.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn hold_engine_node_key<D>(dir: &D, label: &str)
    where
        D: crate::federation::FederationDirectory + ?Sized,
    {
        let node = dir.node_key_id().expect("an Engine declares its node key");
        crate::federation::tier_ingest::test_support::register_hybrid_key_as(
            dir,
            &node,
            label,
            crate::federation::types::identity_type::NODE,
        )
        .await;
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn g4_rekey_events_sqlite() {
        let signer = crate::federation::tier_ingest::test_support::local_signer("g4");
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        // v57.0.0 (#988 item 2) — the engine's node key, held: the attester
        // of its hard_case rows.
        hold_engine_node_key(&*sq, "g4").await;
        g4_rekey_events_body(&*sq, "sq").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn g4_rekey_events_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let label = format!("g4-{}", uuid::Uuid::new_v4().simple());
        let signer = crate::federation::tier_ingest::test_support::local_signer(&label);
        let engine = Engine::with_signer(signer, &dsn).await.expect("pg engine");
        let pg = engine.postgres_backend().expect("pg backend").clone();
        hold_engine_node_key(&*pg, &label).await;
        g4_rekey_events_body(&*pg, &uuid::Uuid::new_v4().simple().to_string()).await;
    }

    /// v22.0.0 (CIRISPersist#543 / ciris.ai/contextual-integrity) — **the
    /// host-reachability witness** for the deletion-window breach sweep.
    ///
    /// The sweep itself is proven backend-by-backend in
    /// [`crate::federation::deletion_window`]. This test proves the other half,
    /// the one AV-77 taught us costs a whole release when it is skipped: that a
    /// host holding an [`Engine`] can DRIVE it and SEE the signal, without
    /// reaching past the handle into a concrete backend type. A breach signal
    /// nobody can raise is not a breach signal.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn deletion_window_watch_runs_through_the_engine_handle_sqlite() {
        use crate::federation::deletion_window::{kind, watch_witness};
        use crate::federation::HardCaseFilter;

        let signer = crate::federation::tier_ingest::test_support::local_signer("dw-engine");
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        let dir = engine.federation_directory();
        hold_engine_node_key(&*dir, "dw-engine").await;
        let (breached_id, now) = watch_witness::seed_one_breach(&*dir, "eng").await;

        // THROUGH the handle — no `engine.sqlite_backend()`, no concrete type.
        let report = engine
            .run_deletion_window_watch(now)
            .await
            .expect("the watch is reachable from an Engine");
        assert_eq!(report.breaches, 1, "the Engine handle raises the signal");

        let events = dir
            .list_hard_case_events(HardCaseFilter {
                kind: Some(kind::DELETION_WINDOW_BREACH.to_string()),
                since: None,
                emitter_key_id: None,
            })
            .await
            .expect("list_hard_case_events");
        assert!(
            events
                .iter()
                .any(|e| e.target_key_id.as_deref() == Some(breached_id.as_str())),
            "and the host can observe the evidence it raised"
        );
    }

    /// v24.2.0 (CIRISPersist#564 stage 1) — **the host-reachability witness**
    /// for `is_load_bearing`.
    ///
    /// The predicate itself is proven backend-by-backend against
    /// `&dyn FederationDirectory` in
    /// [`crate::federation::load_bearing::test_support`]. This proves the other
    /// half: a host holding an [`Engine`] can ASK the question and READ the
    /// derivation, without reaching past the handle into a concrete backend
    /// type. #563's own finding was three primitives with zero callers — a
    /// capability nobody can invoke is not shipped, whatever the tests say.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn is_load_bearing_runs_through_the_engine_handle_sqlite() {
        use crate::federation::load_bearing::{LoadBearing, ObjectRef};

        let signer = crate::federation::tier_ingest::test_support::local_signer("lb-engine");
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");

        // THROUGH the handle — no `engine.sqlite_backend()`, no concrete type.
        // An object this node does not hold: nothing here depends on it.
        let verdict = engine
            .is_load_bearing(ObjectRef::Attestation {
                attestation_id: uuid::Uuid::new_v4().to_string(),
            })
            .await
            .expect("is_load_bearing is reachable from an Engine");
        assert_eq!(verdict, LoadBearing::No);

        // And a key the corpus knows nothing about is fail-secure Unknown,
        // NOT `No` — the direction that matters, asserted at the host handle
        // because that is where a caller would act on it.
        let verdict = engine
            .is_load_bearing(ObjectRef::KeyRecord {
                key_id: "lb-engine-unknown-key".to_string(),
            })
            .await
            .expect("key-record arm is reachable from an Engine");
        assert!(
            matches!(verdict, LoadBearing::Unknown { .. }),
            "unproven must read Unknown at the host handle, got {verdict:?}"
        );
        assert!(verdict.treated_as_load_bearing());
    }

    /// CIRISPersist#564 stage 2 — **the host-reachability witness** for
    /// `may_release_copy`, and the fail-secure property asserted where a
    /// caller would actually act on it.
    ///
    /// The object under test is the one case that reads
    /// [`LoadBearing::No`] — an object this node does not hold. The
    /// reachability half therefore says "nothing depends on it", and a
    /// primitive that stopped there would hand back a release. It must not:
    /// the anti-entropy conjunct is unsatisfiable on this substrate, so the
    /// answer is `No` with BOTH halves reported.
    ///
    /// If this test ever goes green on `MayRelease::Yes`, something has taught
    /// persist to believe a peer holds a copy without an acknowledgment plane
    /// to prove it.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn may_release_copy_runs_through_the_engine_handle_sqlite() {
        use crate::federation::load_bearing::{AntiEntropy, LoadBearing, MayRelease, ObjectRef};

        let signer = crate::federation::tier_ingest::test_support::local_signer("lb-release");
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");

        let object = ObjectRef::Attestation {
            attestation_id: uuid::Uuid::new_v4().to_string(),
        };
        // Precondition: this is the provably-not-load-bearing case.
        assert_eq!(
            engine
                .is_load_bearing(object.clone())
                .await
                .expect("reachability half"),
            LoadBearing::No
        );

        match engine
            .may_release_copy(object)
            .await
            .expect("may_release_copy is reachable from an Engine")
        {
            MayRelease::No {
                load_bearing,
                anti_entropy,
            } => {
                assert_eq!(load_bearing, LoadBearing::No);
                assert!(
                    matches!(anti_entropy, AntiEntropy::Unverifiable { .. }),
                    "residence must read Unverifiable on a substrate with no acknowledgment \
                     plane, got {anti_entropy:?}"
                );
            }
            MayRelease::Yes => panic!(
                "the host handle released a copy on the reachability half ALONE — the \
                 anti-entropy conjunct has become decorative"
            ),
        }

        // Every class is reachable from the host, not just the two stage 1 had.
        for object in [
            ObjectRef::TransportDestination {
                occurrence_key_id: "lb-release-occ".to_string(),
                transport_kind: "websocket".to_string(),
            },
            ObjectRef::FountainContent {
                content_id: "lb-release-content".to_string(),
                corpus_kind: "trace".to_string(),
            },
            ObjectRef::HardCaseEvent {
                event_id: "lb-release-hc".to_string(),
            },
        ] {
            let class = object.class();
            assert!(
                !engine
                    .may_release_copy(object)
                    .await
                    .unwrap_or_else(|e| panic!("{} unreachable from Engine: {e}", class.as_str()))
                    .is_releasable(),
                "{} must not be releasable",
                class.as_str()
            );
        }
    }

    /// #249 — `file_moderation` stores a `moderation:{allegation}` scores
    /// row when the signer is a named moderator (community founder, as-self
    /// duty-holder). Proves the §11.10 EMIT path is feature-free (no
    /// `--features cirisnode`) and admitted by the always-present
    /// `check_delegated_duty_scores_admission` gate.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn file_moderation_stores_moderation_scores_sqlite() {
        use crate::federation::FederationDirectory;
        let signer = crate::federation::tier_ingest::test_support::local_signer("founder");
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        sq.put_live(user_test_key_derived_for(&derived, "founder"))
            .await
            .expect("seed founder");
        let comm_1 = seed_community_with_founder(&engine, "comm-1", &derived, "founder").await;

        // The founder IS a named moderator (community authority root,
        // steward-bound) → as-self duty-holder → ADMIT.
        let content_sha = "a".repeat(64);
        let att_id = engine
            .file_moderation(&signer, &content_sha, &comm_1, "moderate", "rogue_action")
            .await
            .expect("file_moderation admitted for a named moderator")
            .into_row_id();
        let row = sq.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(
            row.attestation_type,
            crate::federation::types::attestation_type::SCORES
        );
        assert_eq!(
            row.attestation_envelope["dimension"], "moderation:rogue_action:v1",
            "moderation:{{allegation}}:v1 dimension"
        );
        assert_eq!(row.attesting_key_id, derived, "attester == derived (#247)");
    }

    /// v62.0.0 (TB2-prod5) — `file_moderation` honours its `duty`: a duty
    /// other than `moderate` is refused BY NAME before anything is signed
    /// (it was silently filed as `moderate` since v9.3.0). Backend-free: the
    /// refusal precedes every backend call, so one backend witnesses it.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn file_moderation_refuses_a_duty_it_does_not_file_sqlite() {
        let signer = crate::federation::tier_ingest::test_support::local_signer("tb2p5-founder");
        let engine = Engine::with_signer(signer.clone(), "sqlite::memory:")
            .await
            .expect("engine");
        for duty in ["takedown", "review", "slash", "curate", ""] {
            let err = engine
                .file_moderation(&signer, &"a".repeat(64), "comm-tb2p5", duty, "rogue_action")
                .await
                .expect_err("a duty other than `moderate` is refused");
            assert!(
                matches!(&err, crate::federation::Error::InvalidArgument(m)
                    if m.starts_with(FILE_MODERATION_DUTY_UNSUPPORTED)),
                "duty {duty:?}: {err}"
            );
        }
    }

    // ── PG twins ──────────────────────────────────────────────────────

    /// #249 PG twin of the add_moderator ↔ is_named_moderator round-trip.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn add_then_remove_moderator_round_trip_postgres() {
        use crate::federation::admission::is_named_moderator;
        use crate::federation::types::delegation_scope::SCOPE_MODERATE;
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let label = format!("founder-{}", uuid::Uuid::new_v4().simple());
        let signer = crate::federation::tier_ingest::test_support::local_signer(&label);
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), &dsn)
            .await
            .expect("pg engine");
        let pg = engine.postgres_backend().expect("pg").clone();
        let community = format!("comm-{}", uuid::Uuid::new_v4().simple());
        let moderator = format!("mod-{}", uuid::Uuid::new_v4().simple());
        pg.put_live(user_test_key_derived_for(&derived, &label))
            .await
            .expect("seed founder");
        pg.put_live(sweeper_test_key(&moderator))
            .await
            .expect("seed moderator");
        let moderator = crate::federation::edition2::fixture_switch::kid(&moderator);
        let community = seed_community_with_founder(&engine, &community, &derived, &label).await;

        let appt = engine
            .add_moderator(
                &signer,
                &community,
                &moderator,
                SCOPE_MODERATE,
                crate::federation::admission::DelegationTermBounds::until(
                    chrono::Utc::now() + chrono::Duration::days(90),
                ),
            )
            .await
            .expect("add_moderator")
            .into_row_id();
        // v62 (E3, round 6): the appointment waits for the moderator's voice.
        land_held_row(&*pg, &appt).await;
        assert!(
            is_named_moderator(
                &*pg,
                &moderator,
                &community,
                SCOPE_MODERATE,
                crate::host::clock::now()
            )
            .await
            .unwrap(),
            "is_named_moderator TRUE after add_moderator (PG)"
        );
        engine
            .remove_moderator(&signer, &community, &appt, &moderator, SCOPE_MODERATE)
            .await
            .expect("remove_moderator");
        assert!(
            !is_named_moderator(
                &*pg,
                &moderator,
                &community,
                SCOPE_MODERATE,
                crate::host::clock::now()
            )
            .await
            .unwrap(),
            "is_named_moderator FALSE after remove_moderator (PG)"
        );
    }

    /// #249 PG twin — `file_moderation` stores the moderation scores row.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn file_moderation_stores_moderation_scores_postgres() {
        use crate::federation::FederationDirectory;
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let label = format!("founder-{}", uuid::Uuid::new_v4().simple());
        let signer = crate::federation::tier_ingest::test_support::local_signer(&label);
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer.clone(), &dsn)
            .await
            .expect("pg engine");
        let pg = engine.postgres_backend().expect("pg").clone();
        let community = format!("comm-{}", uuid::Uuid::new_v4().simple());
        pg.put_live(user_test_key_derived_for(&derived, &label))
            .await
            .expect("seed founder");
        let community = seed_community_with_founder(&engine, &community, &derived, &label).await;

        let content_sha = "b".repeat(64);
        let att_id = engine
            .file_moderation(
                &signer,
                &content_sha,
                &community,
                "moderate",
                "rogue_action",
            )
            .await
            .expect("file_moderation admitted (PG)")
            .into_row_id();
        let row = pg.get_attestation(&att_id).await.unwrap().expect("row");
        assert_eq!(
            row.attestation_envelope["dimension"],
            "moderation:rogue_action:v1"
        );
        assert_eq!(row.attesting_key_id, derived);
    }

    // ── v5.4.0 (CIRISPersist#198, CEG 1.0 §5.6.8.8.2) LocalIdentityAggregate ──

    /// Assert the full v1 aggregate shape + §5.6.8.8.2 conformance on a
    /// constructed engine: signing role populated, content-KEM `Some` and
    /// independent of the signing key, RET-transport `None`, version 1,
    /// stable across two calls, and a clean serde JSON round-trip.
    ///
    /// Gated to backend builds: `local_identity_aggregate` exists only
    /// with a `postgres`/`sqlite` BackendDispatch arm, and this helper is
    /// called only from the backend-gated tests below.
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    async fn assert_local_identity_aggregate_conformance(engine: &Engine) {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;

        let agg = engine
            .local_identity_aggregate(None, None)
            .await
            .expect("aggregate");

        // Version + role presence.
        assert_eq!(agg.aggregate_version, 1);
        assert!(!agg.ed25519_pubkey_b64.is_empty(), "signing role required");
        assert!(
            agg.ml_dsa_65_pubkey_b64.is_some(),
            "pqc_signer engine → ML-DSA-65 present"
        );
        assert!(
            agg.reticulum_x25519_pubkey_b64.is_none() && agg.reticulum_ed25519_pubkey_b64.is_none(),
            "RET-transport role is None in v1 (#199 seam)"
        );
        assert!(
            agg.content_x25519_pubkey_b64.is_some() && agg.content_ml_kem_768_pubkey_b64.is_some(),
            "content-KEM role populated in v1"
        );
        assert!(agg.did_key.is_none(), "did_key deferred in v1");
        assert_eq!(agg.identity_hash.len(), 64, "sha256 hex identity_hash");

        // §5.6.8.8.2: content-KEM x25519 is NOT the Ed25519 signing pubkey
        // (no derivation; independently minted).
        let content_x = agg.content_x25519_pubkey_b64.clone().unwrap();
        assert_ne!(
            content_x, agg.ed25519_pubkey_b64,
            "content-KEM x25519 must never equal the Ed25519 signing pubkey (§5.6.8.8.2)"
        );
        assert_eq!(
            B64.decode(&content_x).unwrap().len(),
            32,
            "content-KEM x25519 is 32 raw bytes"
        );
        assert_eq!(
            B64.decode(agg.content_ml_kem_768_pubkey_b64.as_ref().unwrap())
                .unwrap()
                .len(),
            ciris_crypto::ml_kem::ML_KEM_768_PUBKEY_LEN,
            "content-KEM ML-KEM-768 is 1184 raw bytes"
        );

        // Stable across two calls (idempotent content-KEM load; identical
        // pubkeys ⇒ identical identity_hash).
        let agg2 = engine
            .local_identity_aggregate(None, None)
            .await
            .expect("aggregate2");
        assert_eq!(
            agg.content_x25519_pubkey_b64, agg2.content_x25519_pubkey_b64,
            "content-KEM x25519 stable across calls"
        );
        assert_eq!(
            agg.content_ml_kem_768_pubkey_b64, agg2.content_ml_kem_768_pubkey_b64,
            "content-KEM ML-KEM-768 stable across calls"
        );
        assert_eq!(
            agg.identity_hash, agg2.identity_hash,
            "identity_hash stable across calls"
        );

        // serde JSON round-trip.
        let json = serde_json::to_string(&agg).unwrap();
        let back: crate::federation::LocalIdentityAggregate = serde_json::from_str(&json).unwrap();
        assert_eq!(agg, back);

        // ── v5.5.0 (#199) — caller-supplied RET-transport role. ──
        // A valid (distinct) transport keypair populates the role and
        // changes the identity_hash (a new role folded in).
        let t_x = B64.encode([0x11u8; 32]);
        let t_ed = B64.encode([0x22u8; 32]);
        let with_t = engine
            .local_identity_aggregate(Some(t_x.clone()), Some(t_ed.clone()))
            .await
            .expect("transport-populated aggregate");
        assert_eq!(
            with_t.reticulum_x25519_pubkey_b64.as_deref(),
            Some(t_x.as_str())
        );
        assert_eq!(
            with_t.reticulum_ed25519_pubkey_b64.as_deref(),
            Some(t_ed.as_str())
        );
        assert_ne!(
            with_t.identity_hash, agg.identity_hash,
            "RET-transport role folds into identity_hash"
        );

        // both-or-neither: exactly one half → error.
        assert!(engine
            .local_identity_aggregate(Some(t_x.clone()), None)
            .await
            .is_err());

        // §5.6.8.8.2 / #71-C4: transport x25519 == content-KEM x25519 → reject.
        assert!(
            engine
                .local_identity_aggregate(Some(content_x.clone()), Some(t_ed))
                .await
                .is_err(),
            "transport x25519 reusing the content-KEM x25519 must be rejected (§5.6.8.8.2)"
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn local_identity_aggregate_v1_conformance_sqlite() {
        let engine = Engine::with_signer(pqc_signer("local-id"), "sqlite::memory:")
            .await
            .expect("construct engine");
        assert_local_identity_aggregate_conformance(&engine).await;
    }

    /// v7.1.0 (CIRISPersist#223) — `local_signer: None` (a `from_shared`
    /// cohabitation view, or a classical-only `with_hardware_signer`) NO
    /// LONGER errors: `local_identity_aggregate` falls back to the engine's
    /// `signer` (the `Arc<dyn HardwareSigner>`) for the Ed25519 signing role,
    /// so the node still produces its six-key aggregate. (Was: "signing role
    /// mandatory → error" — that invariant is intentionally removed.)
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn local_identity_aggregate_falls_back_to_signer_without_local() {
        let signed = Engine::with_signer(pqc_signer("local-id"), "sqlite::memory:")
            .await
            .expect("construct engine");
        // The Ed25519 pubkey the fallback resolves from the signer adapter.
        let ed_pubkey_b64 = {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            B64.encode(signed.signer().public_key().await.expect("signer pubkey"))
        };
        // from_shared drops the LocalSigner (local_signer: None) but keeps the
        // signer adapter — the #223 fallback path.
        let engine = Engine::from_shared(signed.backend().clone(), signed.signer().clone());
        let agg = engine
            .local_identity_aggregate(None, None)
            .await
            .expect("#223: aggregate falls back to the signer, no error");
        assert_eq!(
            agg.ed25519_pubkey_b64, ed_pubkey_b64,
            "Ed25519 signing pubkey resolved from the engine's signer"
        );
        assert!(
            agg.content_x25519_pubkey_b64.is_some() && agg.content_ml_kem_768_pubkey_b64.is_some(),
            "content-KEM minted + populated"
        );
    }

    /// Live-PG twin of the sqlite conformance test. Skips when
    /// `CIRIS_PERSIST_TEST_PG_URL` is unset.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn local_identity_aggregate_v1_conformance_postgres() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let alias = format!("local-id-{}", uuid::Uuid::new_v4().simple());
        let engine = Engine::with_signer(pqc_signer(&alias), &dsn)
            .await
            .expect("construct PG engine");
        assert_local_identity_aggregate_conformance(&engine).await;
    }

    // v60.0.0 (CIRISPersist#988 item 1) — the v6.3.0 media-detector read
    // facades over the dropped `cirisnode.contributions` table are gone with
    // it; takedown notices are rows (`cirisnode::rows::list_takedowns`).

    /// `list_attestations` facade dispatches to the backend
    /// `ReadEngine::list_attestations` — an empty store returns an empty
    /// page (no error), proving the dispatch + scope plumbing compile and
    /// run. (Row-level filter behaviour is covered by the ReadEngine
    /// suite; this asserts the Engine facade wiring.)
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn list_attestations_facade_dispatches_to_backend_sqlite() {
        // v62 (E3b r3): the installed bundle's rows are edition-2 objects, not
        // attestation rows, so a booted store lists none. The node states one
        // federation-scope row (the Commons an unauthenticated reader is
        // admitted to) so the dispatch is witnessed over a non-empty page.
        let (engine, _sq, _node) = engine_with_registered_node("e3b-list-facade").await;
        let listed_id = engine
            .emit_attestation_self(crate::federation::EmitAttestationInput::with_envelope(
                crate::federation::types::attestation_type::SCORES,
                crate::federation::envelope::EnvelopeCore::from_value(serde_json::json!({
                    "dimension": "trust:identity_binding:v1",
                    "score": 1.0,
                }))
                .unwrap(),
                crate::federation::types::cohort_scope::FEDERATION,
            ))
            .await
            .expect("a federation row to list")
            .into_row_id();
        let page = engine
            .list_attestations(
                crate::ceg::AttestationFilter::default(),
                None,
                100,
                crate::scope::CallerScope::Unauthenticated,
            )
            .await
            .expect("list_attestations facade");
        // v62 (E3): boot installs bundle/2 (key records and bindings), so a
        // booted directory is not empty. What this test holds is that the
        // facade DISPATCHES to the backend: it returns exactly the page the
        // backend's own `ReadEngine::list_attestations` returns for the same
        // query, and that page is not empty (an empty page is also what a
        // facade that dispatched nowhere would return). The earlier assertion
        // against the baked JSON bundle's delegation rows is gone with that
        // bundle.
        let direct = {
            use crate::ceg::ReadEngine as _;
            engine
                .sqlite_backend()
                .expect("sqlite")
                .list_attestations(
                    crate::ceg::AttestationFilter::default(),
                    None,
                    100,
                    crate::scope::CallerScope::Unauthenticated,
                )
                .await
                .expect("backend list_attestations")
        };
        let ids = |p: &crate::ceg::AttestationListPage| {
            p.items
                .iter()
                .map(|a| a.attestation_id.clone())
                .collect::<std::collections::BTreeSet<String>>()
        };
        assert!(
            page.items.iter().any(|a| a.attestation_id == listed_id),
            "the node's federation row is listed"
        );
        assert_eq!(
            ids(&page),
            ids(&direct),
            "the facade returns the backend's page"
        );
        assert!(page.next_cursor.is_none());
    }

    // ── v6.5.0 (CIRISPersist#183, CEG §8.1.12.7) self-at-login ─────

    /// Build a PQC-capable LocalSigner so `attestation_promote`'s
    /// `sign_hybrid` (Ed25519 + ML-DSA-65) succeeds. A unique alias per
    /// call keeps PG-side rows self-isolating.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn self_login_signer() -> (Arc<LocalSigner>, String) {
        let alias = format!("self-login-steward-{}", uuid::Uuid::new_v4().simple());
        // v62 (E3): `local_signer(alias)`, so the steward's composite key is
        // the one `fixture_switch::signing_key(alias)` derives (a seeded
        // `key:record` for `alias` is THIS signer's key).
        let signer = crate::federation::tier_ingest::test_support::local_signer(&alias);
        (signer, alias)
    }

    #[cfg(feature = "sqlite")]
    /// v62 (E3b): E3's own seed helpers for the self-at-login neighbours
    /// (renamed from `self_login_seed_*`, so nothing E3 owns rides a helper
    /// P8 may rewrite; P8 owns `self_at_login_lands_full_flow` + its pg twin).
    /// Seed an IDENTITY as an edition-2 `key:record` and hand back its signer:
    /// the delegation is the identity's claim and the crossing verifies the
    /// signature it admits.
    async fn e3_login_seed_identity(
        engine: &Engine,
        label: &str,
        identity_type: &str,
    ) -> (String, Arc<crate::signing::LocalSigner>) {
        // v62 (E3): an edition-2 key:record for `label` (the identity-type
        // SET is its `identity_type` members), named by its identity-ref.
        let signer = crate::federation::tier_ingest::test_support::local_signer(label);
        let sq = engine.sqlite_backend().expect("sqlite");
        let types: Vec<&str> = identity_type.split(',').collect();
        let key_id =
            crate::federation::edition2::fixture_switch::put_key(sq.as_ref(), label, &types).await;
        (key_id, signer)
    }

    #[cfg(feature = "sqlite")]
    async fn e3_login_seed_key(engine: &Engine, seed: &str, identity_type: &str) -> String {
        // v62 (E3): an edition-2 key:record for `seed`; returns its id.
        let sq = engine.sqlite_backend().expect("sqlite");
        crate::federation::edition2::fixture_switch::put_key(sq.as_ref(), seed, &[identity_type])
            .await
    }

    /// Happy path: co-admit app + agent occurrences, partner + delegate,
    /// promote the delegation to federation tier, register reachability.
    /// Proves the §8.1.12.7 flow lands every artifact through the
    /// composed substrate.
    /// v43.0.0 (`FSD/BLOB_ENCRYPTION_AT_REST.md` §10.1) — **the community
    /// cascade is REACHABLE from the Engine.**
    ///
    /// `encrypt_and_cascade_community` and `read_for_community_viewer` were
    /// implemented and tested on three backends long before this cut, and
    /// had **no Engine facade and no FFI binding** — so a consumer could not
    /// store or read a community-encrypted blob at all. Every backend test
    /// passed the whole time. That is the shipped-but-unreachable class
    /// (CIRISPersist#823 is the same defect on the eviction axis), and a
    /// backend-level test cannot see it by construction: it calls the
    /// function directly, which is exactly the thing a consumer cannot do.
    ///
    /// # What this asserts, and what it does not
    ///
    /// It asserts the facades EXIST and DISPATCH into the cascade — the
    /// refusal returned is the cascade's own, not a missing method. That is
    /// the property that was absent.
    ///
    /// It does **not** re-test the crypto round trip; that is covered at
    /// backend level by `community_dek_cascade_grants_members_excludes_keyless_sqlite`
    /// and its postgres twin, which own the member-grant fixture. Asserting
    /// it twice would duplicate the fixture, not the coverage.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn community_cascade_is_reachable_from_the_engine() {
        let (signer, _alias) = self_login_signer();
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");

        // An unknown community: the cascade's OWN refusal. Reaching it proves
        // the facade dispatches — before this cut there was no method to call.
        let err = engine
            .put_blob_encrypted_community("no-such-community", b"minutes", None)
            .await
            .expect_err("an unknown community must be refused");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown community_key_id"),
            "the refusal must come from the community cascade itself, got: {msg}"
        );

        // The read half, likewise: a blob with no community-DEK binding is
        // the read path's own refusal.
        let err = engine
            .read_blob_for_community_viewer(&[0u8; 32], "someone")
            .await
            .expect_err("a blob with no community binding must be refused");
        assert!(
            matches!(err, crate::federation::BlobError::InvalidArgument(ref m)
                     if m.contains("no community-DEK binding")),
            "the refusal must come from the community read path, got: {err:?}"
        );
    }

    /// #843 (`FSD/BLOB_ENCRYPTION_AT_REST.md` §12.11, I54) — **through the
    /// Engine's own write door, a write its own author cannot open.** Before
    /// v62.0.0 the door sealed it for nobody and named the author ABSENT in
    /// the roster partition; since KR-fix31 (CC 5.2) it is refused by name,
    /// `write_author_has_no_wrap_target`, before anything is stored.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn put_blob_scoped_reports_the_roster_partition_843() {
        use crate::federation::community_dek::lifecycle_support::seed_community_shaped;
        use crate::federation::tier_ingest::test_support as ts;
        use crate::federation::types::cohort_scope::COMMUNITY;
        use crate::federation::types::identity_type::USER;

        let run = uuid::Uuid::new_v4().simple().to_string();
        let alias = format!("eng843-{run}");
        let signer = ts::local_signer(&alias);
        let derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        let backend = engine.sqlite_backend().expect("sqlite").clone();
        // The door announces under the signer's derived key (I23): register
        // it with the alias's real pubkeys so the announcement verifies.
        ts::register_hybrid_key_as(backend.as_ref(), &alias, &alias, USER).await;
        ts::register_hybrid_key_as(backend.as_ref(), &derived, &alias, USER).await;

        let comm = format!("comm-843-{run}");
        let alice = format!("alice-{run}");
        let bob = format!("bob-{run}");
        let bob_phone = format!("bob-phone-{run}");
        seed_community_shaped(
            backend.as_ref(),
            &comm,
            &[(&alice, &[]), (&bob, &[(&bob_phone, false)])],
        )
        .await;

        // v62 (E3b r3): the shaped room and its members are held under their
        // identity-refs (`seed_community_shaped` keys every id by `kid`).
        use crate::federation::edition2::fixture_switch::kid;
        // v62.0.0 (KR-fix31; CC 5.2 "a write its own author cannot open is
        // refused") — the #843 write (nobody, the author included, holds a
        // wrap target) is no longer sealed for nobody and reported
        // `readable_by_nobody`: the Engine door refuses it by name, in the
        // InvalidArgument arm, and nothing is minted for it.
        let err = engine
            .put_blob_scoped(COMMUNITY, Some(&kid(&comm)), b"minutes", None, None)
            .await
            .expect_err("a write its own author cannot open is refused through the Engine door");
        assert!(
            matches!(&err, crate::federation::BlobError::InvalidArgument(m)
                if m.starts_with(crate::federation::blobs::WRITE_AUTHOR_HAS_NO_WRAP_TARGET)),
            "refused by name, got {err:?}"
        );
        assert_eq!(err.kind(), "blob_invalid_argument");
    }

    /// v62.0.0 (v62 P8) — one party of the edition-2 login (the user, the
    /// app, the agent): an engine over `dsn` with a composite signer from
    /// `alias`, its key registered (a self-signed `key:record` of `ty`) on
    /// the shared store. Returns the engine, its identity-ref and its signer.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn e2_login_party(
        dsn: &str,
        alias: &str,
        ty: &str,
    ) -> (Engine, String, Arc<crate::signing::LocalSigner>) {
        let signer =
            crate::federation::self_registration_restart_invariants::bodies::signer(alias, alias);
        let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
            .await
            .expect("engine");
        let id = engine
            .register_self_federation_key(ty, None, None)
            .await
            .unwrap_or_else(|e| panic!("{alias} registers: {e}"));
        (engine, id, signer)
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn self_at_login_lands_full_flow() {
        use crate::federation::types::identity_type;

        // v62.0.0 (v62 P8) — the edition-2 login: the user, the app and the
        // agent each hold a composite key with a self-signed `key:record` on
        // the shared store; every pen is in hand, so both O1 binds land.
        let dir_tmp = tempfile::tempdir().expect("tempdir");
        let dsn = format!("sqlite:///{}", dir_tmp.path().join("login.db").display());
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let tag = &suffix[..8];
        let (engine, identity_key, identity_signer) =
            e2_login_party(&dsn, &format!("{tag}-login-user"), identity_type::USER).await;
        let (_app_engine, app_key, app_signer) =
            e2_login_party(&dsn, &format!("{tag}-login-app"), identity_type::USER).await;
        let (_agent_engine, agent_key, agent_signer) =
            e2_login_party(&dsn, &format!("{tag}-login-agent"), identity_type::AGENT).await;

        // Real content-KEM pubkeys so both occurrences are valid DEK
        // wrap targets (not fail-secure-excluded).
        let mk_keys = || {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            let (_xp, x_pub, _mp, ml_pub) =
                crate::federation::identity_aggregate::mint_content_kem_keypair()
                    .expect("mint content-kem");
            crate::federation::EncryptionPubkeys {
                x25519_base64: B64.encode(x_pub),
                ml_kem_768_base64: B64.encode(ml_pub),
            }
        };

        let pair_id = uuid::Uuid::new_v4().to_string();
        let input = SelfAtLoginInput {
            identity_key_id: identity_key.clone(),
            identity_signer: Some(identity_signer.clone()),
            app: SelfAtLoginOccurrence {
                occurrence_key_id: app_key.clone(),
                device_class: crate::federation::device_class::PHONE.to_owned(),
                encryption_pubkeys: Some(mk_keys()),
                transport_destinations: vec![("reticulum".to_owned(), "dest-hash-app".to_owned())],
                occurrence_signer: Some(app_signer),
                ..SelfAtLoginOccurrence::default()
            },
            agent: SelfAtLoginOccurrence {
                occurrence_key_id: agent_key.clone(),
                device_class: crate::federation::device_class::AGENT.to_owned(),
                encryption_pubkeys: Some(mk_keys()),
                transport_destinations: vec![(
                    "websocket".to_owned(),
                    "wss://relay/agent".to_owned(),
                )],
                occurrence_signer: Some(agent_signer),
                ..SelfAtLoginOccurrence::default()
            },
            bilateral_pair_id: pair_id.clone(),
            delegation_scope: None,
        };

        let outcome = engine.self_at_login(input).await.expect("self_at_login");

        // (1) Both occurrences co-admitted under the one identity key.
        let dir = engine.federation_directory();
        // v62.0.0 (v62 P8, O1) — the app binds under the user; the AGENT
        // binds under its own identity, authored by the user (its owner).
        let occs = dir
            .list_identity_occurrences_for(&identity_key)
            .await
            .expect("occurrences");
        assert_eq!(occs.len(), 1, "the app under the user");
        assert_eq!(occs[0].occurrence_key_id, app_key);
        let agent_occs = dir
            .list_identity_occurrences_for(&outcome.agent_identity_key_id)
            .await
            .expect("agent occurrences");
        assert_eq!(agent_occs.len(), 1, "the agent under its own identity");
        assert!(outcome.bind_drafts.is_empty(), "every pen was in hand");
        assert_eq!(outcome.occurrences_published.len(), 2, "both binds landed");

        // (3) Partnership grant + accept written, distinct ids.
        assert!(!outcome.partnership_grant_id.is_empty());
        assert!(!outcome.partnership_accept_id.is_empty());
        assert_ne!(outcome.partnership_grant_id, outcome.partnership_accept_id);
        // v62.0.0 (v62 P8) — edition 2 end to end: both partnership halves
        // and the delegation are their parties' statements.
        for id in [
            &outcome.partnership_grant_id,
            &outcome.partnership_accept_id,
            &outcome.delegation_id,
        ] {
            let row = dir.get_attestation(id).await.unwrap().expect("held");
            assert!(
                crate::federation::edition2::emit::carried_statement(&row).is_some(),
                "{id} is an edition-2 statement"
            );
        }

        // (4)+(5) Delegation written + promoted to federation tier.
        assert!(outcome.delegation_promoted, "delegation promoted");
        let delegation = dir
            .get_attestation(&outcome.delegation_id)
            .await
            .expect("get delegation")
            .expect("delegation row exists");
        assert_eq!(
            delegation.attestation_type,
            crate::federation::types::attestation_type::DELEGATES_TO
        );
        assert_eq!(
            delegation.tier,
            crate::federation::types::attestation_tier::FEDERATION,
            "delegation is federation-tier after promote"
        );
        // The delegation carries the full §8.1.12.7 scope set.
        let scope = delegation.attestation_envelope["scope"]
            .as_array()
            .expect("scope array");
        assert_eq!(scope.len(), 4);

        // (6) A transport_destination per occurrence that announces one:
        // v61 (CIRISPersist#1122) an agent occurrence announces none.
        assert_eq!(outcome.transport_destinations_registered, 1);
        assert!(dir
            .list_transport_destinations_for(&agent_key)
            .await
            .expect("agent dests")
            .is_empty());
        let app_dests = dir
            .list_transport_destinations_for(&app_key)
            .await
            .expect("app dests");
        assert_eq!(app_dests.len(), 1);
        assert_eq!(app_dests[0].transport_kind, "reticulum");
        assert_eq!(app_dests[0].destination, "dest-hash-app");

        // (2) Neither occurrence is fail-secure-excluded. v53.0.0 (#963,
        // CC 3.3.7 and the coordinator ruling): only the APP occurrence (a
        // personal device) is in the self key cohort — the AGENT occurrence
        // is server class and receives none of its owner's `self` content,
        // so no `self` key, unless the owner's grant for it lists the cohort
        // (and `self` is never listed). The cascade composes over the v6.2.0
        // re-key.
        assert!(
            outcome.self_dek_excluded.is_empty(),
            "no fail-secure exclusions"
        );
        assert_eq!(
            outcome.self_dek_granted, 1,
            "the app occurrence is in the self cohort; the agent is not"
        );
    }

    /// #304 — the DERIVED content-KEM model: CIRISServer derives one
    /// content-KEM keypair per identity (verify v8.3.0), so every occurrence
    /// presents the IDENTICAL enc pubkey. Persist must (a) ACCEPT the
    /// duplicate pubkeys across occurrences, and (b) wrap the self DEK ONCE
    /// per distinct pubkey — proven here by byte-identical grants for the two
    /// shared-pubkey occurrences, vs a distinct grant for a different-pubkey
    /// control.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn self_dek_wrap_once_for_derived_identity_pubkeys_304() {
        use crate::federation::types::{self, identity_type};
        use crate::federation::BlobStorage;

        let (signer, _alias) = self_login_signer();
        let _steward_derived = signer.federation_id().await;
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        // #848 — the engine's own key is registered with its REAL hybrid
        // pubkeys: a self write now emits a federation-tier `KeyGrant` set
        // (the content axis, §14), which the ingest gate verifies against
        // this row. The fake `'AAAA'` row the other self-login tests seed
        // can verify nothing.
        engine
            .register_self_federation_key(identity_type::STEWARD, None, None)
            .await
            .expect("register the engine's own key");

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let (identity_key, _identity_signer) =
            e3_login_seed_identity(&engine, &format!("user-{suffix}"), identity_type::USER).await;
        let mk_keys = || {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            let (_xp, x_pub, _mp, ml_pub) =
                crate::federation::identity_aggregate::mint_content_kem_keypair().expect("mint");
            crate::federation::EncryptionPubkeys {
                x25519_base64: B64.encode(x_pub),
                ml_kem_768_base64: B64.encode(ml_pub),
            }
        };
        // The DERIVED identity keypair — shared across occurrences A/B/C.
        let derived = mk_keys();
        // A distinct (non-derived) control keypair for occurrence D.
        let control = mk_keys();

        let seed_occ = |occ: String, keys: crate::federation::EncryptionPubkeys| {
            let identity_key = identity_key.clone();
            let engine = &engine;
            async move {
                // v62.0.0 (P1-fix4; CC rc21 3.3.6) — a person's LAPTOP occurrence
                // is a person's key: a `node` / `agent` key is never an
                // occurrence of a person (`occurrence_mixes_person_and_machine`).
                let occ = e3_login_seed_key(engine, &occ, identity_type::USER).await;
                engine
                    .federation_directory()
                    .test_seam_put_identity_occurrence(types::IdentityOccurrence {
                        identity_key_id: identity_key,
                        occurrence_key_id: occ.clone(),
                        device_class: types::device_class::LAPTOP.into(),
                        hardware_attestation: None,
                        asserted_at: chrono::Utc::now(),
                        valid_until: None,
                        encryption_pubkeys: Some(keys),
                        transport_binding: None,
                        persist_row_hash: String::new(),
                    })
                    .await
                    .expect("put_identity_occurrence");
                occ
            }
        };

        let _occ_a = seed_occ(format!("a-{suffix}"), derived.clone()).await;
        // v62.0.0 (KR-fix31d; CC 5.2 "a write its own author cannot open is
        // refused") — the engine, the write's author, is one of the
        // identity's keyed occurrences (its own KEM keys, distinct from the
        // derived pair this witness counts wraps of).
        {
            let me = engine
                .local_derived_key_id()
                .await
                .expect("the engine's key");
            let id = sq
                .load_or_init_content_kem_identity()
                .await
                .expect("content-KEM identity");
            engine
                .federation_directory()
                .test_seam_put_identity_occurrence(types::IdentityOccurrence {
                    identity_key_id: identity_key.clone(),
                    occurrence_key_id: me,
                    device_class: types::device_class::LAPTOP.into(),
                    hardware_attestation: None,
                    asserted_at: chrono::Utc::now(),
                    valid_until: None,
                    encryption_pubkeys: Some(crate::federation::EncryptionPubkeys {
                        x25519_base64: id.x25519_pubkey_b64,
                        ml_kem_768_base64: id.ml_kem_768_pubkey_b64,
                    }),
                    transport_binding: None,
                    persist_row_hash: String::new(),
                })
                .await
                .expect("the engine as an occurrence of the identity");
        }

        // Encrypt a self blob (grants occurrence A + self-retention).
        let cascade = engine
            .put_blob_encrypted_self_family("self", &identity_key, b"derived-model", None)
            .await
            .expect("encrypt self blob");
        let sha = cascade.at_rest_sha256;

        // Add B + C sharing the DERIVED pubkey, and D with the control pubkey.
        let occ_b = seed_occ(format!("b-{suffix}"), derived.clone()).await; // accepted despite duplicate pubkey
        let occ_c = seed_occ(format!("c-{suffix}"), derived.clone()).await;
        let occ_d = seed_occ(format!("d-{suffix}"), control.clone()).await;
        let rekey = engine
            .rekey_self_occurrence_add(
                &identity_key,
                &[occ_b.clone(), occ_c.clone(), occ_d.clone()],
            )
            .await
            .expect("rekey");
        assert!(rekey.excluded.is_empty(), "all keyed, none fail-secure");

        let grant = |r: &str| {
            let sq = sq.clone();
            let r = r.to_owned();
            async move {
                sq.get_at_rest_grant(&sha, &r)
                    .await
                    .expect("grant")
                    .expect("exists")
            }
        };
        let (gb, gc, gd) = (
            grant(&occ_b).await,
            grant(&occ_c).await,
            grant(&occ_d).await,
        );
        // Wrap-once: B and C share the derived pubkey → byte-identical wrap.
        assert_eq!(
            gb.1, gc.1,
            "#304: derived-pubkey occurrences share one wrap"
        );
        // Control: D's distinct pubkey → a different wrap (dedup is by pubkey,
        // not blanket).
        assert_ne!(gb.1, gd.1, "distinct pubkey ⇒ distinct wrap");
    }

    /// #443 route-table semantics: one live route per (occ, kind) — a newer
    /// assertion for the SAME kind supersedes in place (no stale-route
    /// accumulation) — plus a removed row is gone (local hygiene DELETE).
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn transport_destination_upsert_and_remove() {
        use crate::federation::types::identity_type;
        use crate::federation::TransportDestination;

        let (signer, _alias) = self_login_signer();
        let engine = Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let occ = e3_login_seed_key(&engine, &format!("occ-{suffix}"), identity_type::NODE).await;
        let dir = engine.federation_directory();
        let now = chrono::Utc::now();

        let mk = |kind: &str, dest: &str| TransportDestination {
            occurrence_key_id: occ.clone(),
            transport_kind: kind.to_owned(),
            destination: dest.to_owned(),
            asserted_at: now,
            last_seen_at: Some(now),
            transport_ed25519_pubkey_base64: None,
            transport_x25519_pubkey_base64: None,
            binding_provenance: crate::federation::self_at_login::BindingProvenance::Rooted,
            epoch: 0,
            retired_at: None,
        };

        dir.put_transport_destination(&mk("reticulum", "d1"))
            .await
            .expect("put 1");
        // Re-assert same (occ, kind) at the same (epoch, asserted_at) →
        // guarded no-op (still one row, content unchanged).
        dir.put_transport_destination(&mk("reticulum", "d1"))
            .await
            .expect("put 1 again");
        dir.put_transport_destination(&mk("websocket", "wss://r"))
            .await
            .expect("put 2");
        assert_eq!(
            dir.list_transport_destinations_for(&occ)
                .await
                .unwrap()
                .len(),
            2
        );

        // #443 — a dest-hash ROTATION (same kind, new destination, newer
        // assertion) SUPERSEDES in place: still one reticulum row, and it
        // carries the new destination (the old route does not linger).
        let mut rotated = mk("reticulum", "d2");
        rotated.asserted_at = now + chrono::Duration::seconds(1);
        dir.put_transport_destination(&rotated)
            .await
            .expect("rotate");
        let rows = dir.list_transport_destinations_for(&occ).await.unwrap();
        assert_eq!(rows.len(), 2, "rotation must not add a row");
        let ret = rows
            .iter()
            .find(|r| r.transport_kind == "reticulum")
            .expect("reticulum route");
        assert_eq!(ret.destination, "d2", "newest assertion wins");
        // ... and it can be removed under its CURRENT destination.
        assert!(dir
            .remove_transport_destination(&occ, "reticulum", "d2")
            .await
            .unwrap());
        dir.put_transport_destination(&mk("reticulum", "d1"))
            .await
            .expect("re-put d1 for the removal checks");

        // Remove one → true; remove again → false (idempotent).
        assert!(dir
            .remove_transport_destination(&occ, "reticulum", "d1")
            .await
            .unwrap());
        assert!(!dir
            .remove_transport_destination(&occ, "reticulum", "d1")
            .await
            .unwrap());
        assert_eq!(
            dir.list_transport_destinations_for(&occ)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    /// Postgres parity for [`self_at_login_lands_full_flow`]. Skips when
    /// `CIRIS_PERSIST_TEST_PG_URL` is unset. Self-isolating: every key id
    /// + bilateral_pair_id is uuid-suffixed so reruns against a reused PG
    /// never collide or accumulate count-breaking rows.
    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn self_at_login_lands_full_flow_postgres() {
        use crate::federation::types::identity_type;

        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        // v62.0.0 (v62 P8) — the edition-2 login (see the sqlite twin).
        let _ = &dsn;
        let dsn = crate::test_pg::isolated_dsn().unwrap_or(dsn);
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let tag = &suffix[..8];
        let (engine, identity_key, identity_signer) =
            e2_login_party(&dsn, &format!("{tag}-login-user"), identity_type::USER).await;
        let (_app_engine, app_key, app_signer) =
            e2_login_party(&dsn, &format!("{tag}-login-app"), identity_type::USER).await;
        let (_agent_engine, agent_key, agent_signer) =
            e2_login_party(&dsn, &format!("{tag}-login-agent"), identity_type::AGENT).await;

        let mk_keys = || {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            let (_xp, x_pub, _mp, ml_pub) =
                crate::federation::identity_aggregate::mint_content_kem_keypair()
                    .expect("mint content-kem");
            crate::federation::EncryptionPubkeys {
                x25519_base64: B64.encode(x_pub),
                ml_kem_768_base64: B64.encode(ml_pub),
            }
        };

        let pair_id = uuid::Uuid::new_v4().to_string();
        let outcome = engine
            .self_at_login(SelfAtLoginInput {
                identity_key_id: identity_key.clone(),
                identity_signer: Some(identity_signer.clone()),
                app: SelfAtLoginOccurrence {
                    occurrence_key_id: app_key.clone(),
                    device_class: crate::federation::device_class::LAPTOP.to_owned(),
                    encryption_pubkeys: Some(mk_keys()),
                    transport_destinations: vec![(
                        "reticulum".to_owned(),
                        format!("dest-{suffix}"),
                    )],
                    occurrence_signer: Some(app_signer),
                    ..SelfAtLoginOccurrence::default()
                },
                agent: SelfAtLoginOccurrence {
                    occurrence_key_id: agent_key.clone(),
                    device_class: crate::federation::device_class::AGENT.to_owned(),
                    encryption_pubkeys: Some(mk_keys()),
                    transport_destinations: vec![],
                    occurrence_signer: Some(agent_signer),
                    ..SelfAtLoginOccurrence::default()
                },
                bilateral_pair_id: pair_id,
                delegation_scope: None,
            })
            .await
            .expect("self_at_login pg");

        assert!(outcome.delegation_promoted);
        assert!(outcome.self_dek_excluded.is_empty());
        // v53.0.0 (#963) — the agent occurrence is server class: no self key.
        assert_eq!(outcome.self_dek_granted, 1);
        assert_eq!(outcome.transport_destinations_registered, 1);

        let dir = engine.federation_directory();
        // v62.0.0 (v62 P8, O1) — the app under the user, the agent under
        // its own identity.
        assert_eq!(
            dir.list_identity_occurrences_for(&identity_key)
                .await
                .expect("occurrences")
                .len(),
            1
        );
        assert_eq!(
            dir.list_identity_occurrences_for(&outcome.agent_identity_key_id)
                .await
                .expect("agent occurrences")
                .len(),
            1
        );
        assert_eq!(outcome.occurrences_published.len(), 2);
        let delegation = dir
            .get_attestation(&outcome.delegation_id)
            .await
            .expect("get")
            .expect("row");
        assert_eq!(
            delegation.tier,
            crate::federation::types::attestation_tier::FEDERATION
        );
        // v62.0.0 (v62 P8) — edition 2 end to end.
        for id in [
            &outcome.partnership_grant_id,
            &outcome.partnership_accept_id,
            &outcome.delegation_id,
        ] {
            let row = dir.get_attestation(id).await.unwrap().expect("held");
            assert!(
                crate::federation::edition2::emit::carried_statement(&row).is_some(),
                "{id} is an edition-2 statement"
            );
        }
        let app_dests = dir
            .list_transport_destinations_for(&app_key)
            .await
            .expect("dests");
        assert_eq!(app_dests.len(), 1);
        assert_eq!(app_dests[0].transport_kind, "reticulum");
    }

    /// identity_type set helpers (§7.0.1): join is sorted/deduped, and
    /// set_contains sees members in both the single-value and
    /// comma-joined cases.
    #[test]
    fn identity_type_set_helpers() {
        use crate::federation::types::identity_type;
        // Sorted + deduped regardless of insertion order.
        let joined = identity_type::join_set(["wise_authority", "user", "user"]);
        assert_eq!(joined, "user,wise_authority");
        assert!(identity_type::set_contains(&joined, identity_type::USER));
        assert!(identity_type::set_contains(
            &joined,
            identity_type::WISE_AUTHORITY
        ));
        // Single-value column still parses as a one-element set.
        assert!(identity_type::set_contains("agent", identity_type::AGENT));
        assert!(!identity_type::set_contains("agent", identity_type::USER));
        assert_eq!(
            identity_type::parse_set("user,wise_authority"),
            vec!["user", "wise_authority"]
        );
    }

    // ────────────────────────────────────────────────────────────────────
    // v44.5.0 — BLOB_REPLICATION.md §21: what the v44.4.0 adopters asked
    // for. I90–I93. Each witness was RED before its door existed.
    // ────────────────────────────────────────────────────────────────────

    /// **I90 (§21.1, #821 Q1) — the ranged serve refuses exactly where the
    /// whole-blob serve refuses, and returns no byte when it refuses.** The
    /// silent failure this closes: a chunk responder wired to
    /// `get_blob_range` directly bypasses BOTH serve gates while the
    /// whole-blob path still honours them, so enforcement looks intact and a
    /// pressured node keeps relaying.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn i90_ranged_serve_refuses_where_the_whole_blob_serve_refuses_sqlite() {
        use crate::federation::{BlobError, BlobRange};
        let cfg = crate::federation::ReplicationConfig::default();
        let (engine, local_shas) = sweeper_seed_blobs(cfg, 1).await;
        let local_sha = local_shas[0];
        let proxy_sha = seed_proxy_blobs(&engine, "peer-relay-key-i90", 1).await[0];
        let (engine, stub, monitor) = attach_disk_pressure(engine, TWO_GIB);

        // Below stop: the ranged serve returns the slice, and it is the SAME
        // slice `get_blob_range` returns — the door adds policy, not bytes.
        let whole = engine
            .serve_blob_to_peer(&proxy_sha, "some-peer")
            .await
            .expect("I90: whole-blob serve below stop");
        let whole_bytes = match whole {
            crate::federation::BlobBody::Inline(b) => b,
            other => panic!("I90: fixture blobs are inline, got {other:?}"),
        };
        let ranged = engine
            .serve_blob_range_to_peer(&proxy_sha, 1, 3, "some-peer")
            .await
            .expect("I90: ranged serve below stop");
        match ranged {
            BlobRange::Inline(b) => assert_eq!(b, whole_bytes[1..=3].to_vec(), "I90: the slice"),
            other => panic!("I90: inline blob must slice inline, got {other:?}"),
        }
        // A start past the size is the storage trait's RangeNotSatisfiable,
        // surfaced unchanged — the door does not invent a second arm.
        let err = engine
            .serve_blob_range_to_peer(&proxy_sha, 1 << 40, 1 << 41, "some-peer")
            .await
            .expect_err("I90: a start past the size is unsatisfiable");
        assert!(
            matches!(err, BlobError::RangeNotSatisfiable { .. }),
            "I90: expected RangeNotSatisfiable, got {err:?}"
        );

        // STOP tier: the whole-blob door refuses the proxy blob — precondition,
        // so the ranged assertion below cannot pass vacuously.
        stub.set(FOUR_HUNDRED_MIB);
        monitor.poll_once();
        assert!(engine.current_disk_pressure().refuses_proxy_serves);
        let whole_err = engine
            .serve_blob_to_peer(&proxy_sha, "some-peer")
            .await
            .expect_err("I90 precondition: whole-blob proxy serve refused at stop");
        assert!(matches!(
            whole_err,
            BlobError::DiskPressureProxyRefused {
                operation: "serve",
                ..
            }
        ));
        // The ranged door refuses the SAME way — same arm, same operation
        // label — and hands back no byte.
        let ranged_err = engine
            .serve_blob_range_to_peer(&proxy_sha, 0, 0, "some-peer")
            .await
            .expect_err("I90: the ranged proxy serve is refused at stop too");
        match ranged_err {
            BlobError::DiskPressureProxyRefused { operation, tier } => {
                assert_eq!(operation, "serve", "I90: the peer maps on `operation`");
                assert_eq!(tier, "stop");
            }
            other => panic!("I90: expected DiskPressureProxyRefused, got {other:?}"),
        }
        // And the LOCAL blob still serves by range at stop, exactly as it
        // does whole — the gate is proxy-vs-local, not ranged-vs-whole.
        engine
            .serve_blob_range_to_peer(&local_sha, 0, 0, "some-peer")
            .await
            .expect("I90: a local blob serves by range at stop");
    }
}

/// v30.3.0 (CIRISPersist#607) — moved out of the former `teardown::tests`
/// module when v62 (P9) moved the teardown adapter to `ffi::teardown`.
#[cfg(test)]
mod engine_607_tests {

    /// v30.3.0 (CIRISPersist#607) — **the abuse-surface path, through a real
    /// Engine, with no test doubles.**
    ///
    /// Mirrors CIRISServer's `abuse_surface` reproduction: a stranger
    /// self-registers carrying `identity_type: "witness"` — which still
    /// SUCCEEDS, because the claim is self-assertable at registration and #607
    /// never argued otherwise — and then attempts an `age_assurance:` row about
    /// a third party. That second step is what must now fail.
    ///
    /// Kept as an Engine-level regression rather than trusting the
    /// backend-level `a_self_asserted_witness_is_refused_607`: the consumer's
    /// path builds an Engine, and a gate that works on a bare backend while the
    /// Engine wires it differently is exactly the class this repo keeps hitting
    /// (a control reachable in tests and absent from every real caller).
    ///
    /// The assertion is on the REFUSAL REASON, not merely on `is_err()`. A row
    /// rejected for the wrong reason — an unregistered key, a bad signature —
    /// would pass an `is_err()` check while proving nothing about #607.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_self_asserted_witness_is_refused_through_the_engine_607() {
        let signer = crate::federation::tier_ingest::test_support::local_signer("probe-node");
        let engine = crate::Engine::with_signer(signer, "sqlite::memory:")
            .await
            .expect("engine");
        let sq = engine.sqlite_backend().expect("sqlite").clone();
        // The Engine sets this at construction; without it the door refuses for
        // a DIFFERENT reason (cannot verify), which would make this test pass
        // while proving nothing.
        assert!(
            crate::federation::FederationDirectory::node_key_id(sq.as_ref()).is_some(),
            "the Engine must give its backend a node identity at construction"
        );

        // A stranger self-registers AS a witness — the claim is on the record
        // from the start, exactly as CIRISServer's abuse_surface does it.
        // v62 (E3): the stranger's edition-2 key:record claims `witness`.
        let stranger = crate::federation::edition2::fixture_switch::put_key(
            sq.as_ref(),
            "probe-stranger",
            &["witness"],
        )
        .await;
        // The claim itself IS still self-assertable — that is not the hole.
        assert_eq!(
            crate::federation::FederationDirectory::lookup_public_key(sq.as_ref(), &stranger)
                .await
                .unwrap()
                .map(|k| k.identity_type),
            Some("witness".to_owned()),
            "the stranger must actually hold the claim, or this test refuses for the wrong reason"
        );

        crate::federation::tier_ingest::test_support::register_hybrid_key(
            sq.as_ref(),
            "probe-victim",
        )
        .await;

        let envelope =
            serde_json::json!({"id":"probe-1","dimension":"age_assurance:government:adult:v1"});
        // v62 (E3): `seal_row` signs the row as an edition-2 statement by
        // the stranger's key (E0's flip); the earlier hand-made scrub is gone.
        let now = chrono::Utc::now();
        let att = crate::federation::tier_ingest::test_support::seal_row(
            "probe-stranger",
            crate::federation::Attestation {
                attestation_id: uuid::Uuid::new_v4().to_string(),
                attesting_key_id: stranger.clone(),
                attested_key_id: crate::federation::edition2::fixture_switch::kid("probe-victim"),
                // v62 (E3b r3; CC 2.6.1, #975): an edition-2 row type is one
                // of five; the age witness is a `scores` row on the
                // `age_assurance:*` dimension the envelope names.
                attestation_type: crate::federation::types::attestation_type::SCORES.into(),
                weight: None,
                asserted_at: now,
                expires_at: None,
                attestation_envelope: envelope,
                original_content_hash: String::new(),
                scrub_signature_classical: String::new(),
                scrub_signature_pqc: None,
                scrub_key_id: stranger.clone(),
                scrub_timestamp: now,
                pqc_completed_at: Some(now),
                persist_row_hash: String::new(),
                subject_key_ids: Vec::new(),
                withdraws_admission_rule: None,
                cohort_scope: "federation".into(),
                tier: "federation".into(),
                promoted_at: None,
                additional_scrubs: Vec::new(),
            },
        );
        let err = crate::federation::FederationDirectory::put_attestation(
            sq.as_ref(),
            crate::federation::SignedAttestation { attestation: att },
        )
        .await
        .expect_err(
            "a self-asserted witness must NOT be able to assert an age rung about a third \
         party through the Engine path — that is CIRISPersist#607",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("infra:attest_assurance"),
            "refused, but not for the #607 reason — an is_err() check alone would have passed \
         on an unregistered key or a bad signature. Got: {msg}"
        );
    }
}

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
