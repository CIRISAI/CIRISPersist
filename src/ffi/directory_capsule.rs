// This module's whole point is a C-ABI vtable that crosses the
// cdylib boundary. Every safety boundary is documented at the
// call site; the crate-wide #![deny(unsafe_code)] is overridden
// here because there is no other way to implement an FFI ABI.
// Audit-visible: every use of `unsafe` in this file is paired
// with the contract that justifies it. Confined to this module
// so release-wheel reviewers see one diff that owns the surface.
#![allow(unsafe_code)]

//! ABI-stable `FederationDirectory` dispatch capsule (CIRISPersist#320).
//!
//! # Why this exists
//!
//! [`crate::federation::FederationDirectory`] is an object-safe
//! `#[async_trait]` trait, and the pre-#320 cross-module surface
//! (`PyEngine::federation_directory_capsule`) hands a consumer wheel
//! (CIRISEdge) a raw `Arc<dyn FederationDirectory>` through a
//! `PyCapsule`. The consumer then calls trait methods on it.
//!
//! The problem is the **vtable of a `dyn Trait` is not ABI-stable**.
//! Rust makes no guarantee that the *slot order* of a trait object's
//! method pointers is stable across compiler versions, across crate
//! versions, or even across builds. When CIRISEdge is compiled against
//! persist v11.2.0's trait definition and then, at runtime, receives an
//! `Arc<dyn FederationDirectory>` produced by a v11.5.0 persist wheel,
//! the consumer computes a slot index for (say) `put_transport_destination`
//! using **its own** statically-resolved vtable layout — but the fat
//! pointer it received points at the wheel's vtable, whose slot at that
//! index may be an entirely different method (e.g.
//! `lookup_shared_instance_lease`). The call dispatches to the wrong
//! method body → the #320 hang (and, in the general case, memory-unsafe
//! argument reinterpretation).
//!
//! Same structural class as the cross-tokio aliasing at CIRISPersist#156
//! (fixed by [`crate::ffi::executor_capsule`]) and the libsqlite3
//! cross-cdylib SIGSEGV at CIRISPersist#141: a Rust type whose in-memory
//! contract is not guaranteed stable is passed by-value across the
//! static-vs-wheel boundary.
//!
//! # The fix
//!
//! Cross the boundary with a **C-ABI vtable** ([`DirectoryVTable`]) and
//! a **uniform serialized bytes-in / bytes-out** op protocol. The
//! consumer serializes a [`DirectoryOp`] (persist-owned, append-only
//! enum), hands the bytes through [`DirectoryVTable::build_op`], which
//! runs **inside persist's `.so`**. Persist deserializes the op,
//! matches it to the concrete `FederationDirectory` method, and calls
//! that method **using persist's own compiled vtable** — the only
//! vtable that is guaranteed to match the trait object's layout,
//! because persist built both. The result is serialized to a
//! [`DirectoryOpResult`] and handed back through a callback.
//!
//! Because every method — regardless of its heterogeneous argument and
//! return types — flows through the one `bytes -> DirectoryOp ->
//! dispatch -> DirectoryOpResult -> bytes` path, there is exactly ONE
//! stable ABI surface to audit, not one per trait method.
//!
//! # Spawn reuse
//!
//! `build_op` does not run the future itself; a `FederationDirectory`
//! call is `async`. It returns a type-erased boxed future
//! ([`crate::ffi::executor_capsule::TaskOpaque`]) that the consumer
//! spawns through the EXISTING [`crate::ffi::executor_capsule`] — so the
//! future is polled by persist's tokio worker pool, and no new
//! runtime/spawn machinery is introduced here. The two capsules compose:
//! `directory_ops_capsule` builds the op-future; `executor_capsule`
//! spawns it.
//!
//! # The contract the consumer MUST honor
//!
//! - `result_cb` is invoked **exactly once**, from a persist worker
//!   thread, when the op completes. It receives a pointer + length to
//!   the serialized [`DirectoryOpResult`]. The bytes are valid ONLY for
//!   the duration of the callback — the consumer MUST copy them before
//!   returning.
//! - `result_ctx` is an opaque consumer pointer passed back verbatim to
//!   `result_cb`. It MUST remain valid until `result_cb` fires, and MUST
//!   be safe to move to (and use from) persist's worker thread — i.e.
//!   the consumer's `result_cb` + `result_ctx` pair must be `Send`.
//! - The spawned future obeys the same tokio-primitive constraint as
//!   [`crate::ffi::executor_capsule`]: its body runs on a persist worker
//!   thread, so it must not touch the consumer crate's tokio
//!   thread-local primitives. The only async work it performs is calling
//!   persist's own `FederationDirectory` methods, which is always
//!   correct.
//!
//! # ABI version
//!
//! Consumers MUST verify [`DirectoryVTable::abi_version`] equals
//! [`DIRECTORY_ABI_VERSION`] at capsule-receive time. Persist bumps the
//! version on any breaking change to the vtable layout (NOT on
//! append-only [`DirectoryOp`] growth — see that type's docs).
//!
//! # Error flattening
//!
//! [`crate::federation::Error`] is not guaranteed serde-round-trippable,
//! so the structured error variant does not cross the ABI. Since v62.0.0
//! (ABI 14, CC 2.7) its READING does: a method failure is
//! [`DirectoryOpResult::TypedErr`] carrying the error's stable `kind()`
//! token, its [`crate::federation::Error::is_wait`] answer and its
//! `to_string()`, and the consumer proxy rebuilds it as
//! [`crate::federation::Error::Relayed`] (a `federation_backend` as
//! [`crate::federation::Error::Backend`]). Before v62 every failure was
//! [`DirectoryOpResult::Err`]`(String)`, rebuilt as `Backend`, so a
//! retryable ordering gap reached a capsule host as a database outage.
//! `Err(String)` remains for the failures with no federation kind.

use std::ffi::c_void;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::federation::admission::ReachabilityVerdict;
use crate::federation::types::{
    Attestation, Community, CommunityMembershipRevocation, Family, FamilyMembershipRevocation,
    IdentityOccurrence, IdentityOccurrenceRevocation, KeyRecord, LocationProof, PeerMetadataRow,
    Revocation, SignedCommunityMembershipRevocation, SignedFamilyMembershipRevocation,
};
use crate::federation::{accord_quorum, self_at_login, shared_instance, types, Error};
use crate::federation::{
    FederationDirectory, SignedAttestation, SignedCommunity, SignedFamily,
    SignedIdentityOccurrence, SignedKeyRecord, SignedLocationProof, SignedRevocation,
};
use crate::ffi::executor_capsule::AsyncExecutor;
use crate::fountain::{FountainHeldMeta, FountainTier};

// Reuse the executor capsule's type-erased future pointer + the boxed
// future shape it already knows how to spawn. The op-future produced
// here is spawned by the consumer through `executor_capsule`, so the
// two must agree on the exact boxed-future type.
use crate::ffi::executor_capsule::TaskOpaque;

/// CIRISPersist#320 diagnostic — env-gated (`CIRIS_PERSIST_TRACE`) trace of the
/// directory-ops-proxy boundary, so a transport-bring-up hang localizes to an
/// exact stage/op. **Silent** unless the env var is set (checked once, cached),
/// so it is zero-cost in production. The consumer (edge) side logs
/// `SEND`/`RECV`; the persist-`.so` side logs `BUILD_OP`/`EXECUTE`/`COMPLETE`/
/// `CALLBACK`. A stall shows as the last stage printed with no follow-up:
///   * `SEND` with no `BUILD_OP`  → the op never crossed the FFI / spawned.
///   * `EXECUTE` with no `COMPLETE` → the directory method itself hung.
///   * `COMPLETE` with no `RECV`  → the result callback / consumer recv broke.
#[inline]
pub(crate) fn dtrace_enabled() -> bool {
    use std::sync::atomic::{AtomicU8, Ordering};
    static ON: AtomicU8 = AtomicU8::new(0); // 0=unknown, 1=off, 2=on
    match ON.load(Ordering::Relaxed) {
        0 => {
            let v = if std::env::var_os("CIRIS_PERSIST_TRACE").is_some() {
                2
            } else {
                1
            };
            ON.store(v, Ordering::Relaxed);
            v == 2
        }
        v => v == 2,
    }
}

#[inline]
pub(crate) fn dtrace(stage: &str, op: &str) {
    if dtrace_enabled() {
        // Truncate the op preview so a large payload doesn't flood the log.
        let op = if op.len() > 90 { &op[..90] } else { op };
        eprintln!("[ciris_persist directory_op] {stage} {op}");
    }
}

/// The boxed-future shape [`crate::ffi::executor_capsule`] spawns. The
/// pointer returned by [`DirectoryVTable::build_op`] is a
/// `Box<BoxedFut>` cast to `*mut TaskOpaque`, byte-identical to what the
/// executor capsule's `spawn` reconstructs.
type BoxedFut = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// v62.0.0 (CL-fix1) — **wire shape of a retired op; never evaluated.** The
/// `policy` member of the retired [`DirectoryOp::VerifyHybridViaDirectory`],
/// kept so the ABI-14 op stays byte-identical on the wire (append-only: a
/// retired op keeps its fields and refuses). Its serde encoding is the
/// earlier `HybridPolicy`'s: the same variant names and fields. Persist's
/// own hybrid-policy type is deleted and nothing reads this value: the op's
/// arm refuses `Unsupported` before looking at it. Re-exported at the old
/// path (`verify::hybrid::HybridPolicy`) only so the op's field text, which
/// the structural-digest pin hashes, is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetiredHybridPolicy {
    /// Wire value `"Strict"`.
    Strict,
    /// Wire value `{"SoftFreshness": {"window": …}}`.
    SoftFreshness {
        /// The earlier freshness window (never read).
        window: std::time::Duration,
    },
    /// Wire value `"Ed25519Fallback"`.
    Ed25519Fallback,
}

/// ABI version of [`DirectoryVTable`]. Bumped on any breaking change to
/// the vtable's layout or function-pointer signatures.
///
/// This is INDEPENDENT of [`DirectoryOp`]'s wire *growth*: appending a new
/// [`DirectoryOp`] variant does NOT bump this, because the vtable
/// signature (`build_op` takes opaque bytes) is unchanged — an older
/// consumer simply never emits the new variant, and a well-formed op it
/// does emit still round-trips. The version guards the *C-ABI shape*
/// (function-pointer count/order/signatures), which the serialized-op
/// design keeps stable across op growth.
///
/// **Growth is not the same as a break** (v32.0.0, CIRISPersist#682). When
/// an *existing* variant's field set or field types change, an older
/// consumer's well-formed op no longer round-trips: it emits the variant
/// by name, hits a `serde_json` type error, and gets an opaque
/// [`DirectoryOpResult::Err`] on the hot path instead of a diagnosis. The
/// `abi_version` field is the only signal a consumer can read at
/// capsule-receive time, before any op is dispatched, so a variant-shape
/// break MUST bump it — otherwise the load-time gate says "compatible"
/// about a contract the consumer was not compiled for, and the mismatch
/// surfaces later, further from its cause, as a serde error rather than
/// "pin floor too low".
///
/// v2 is that case: `ListSignedKeyRecordsSince` took a bare instant and
/// returned [`SignedKeyRecord`]s; it now takes the `(admitted_at, key_id)`
/// pair and returns [`crate::federation::ServedKeyRecord`]s. Breaking it
/// in place rather than appending a second op is deliberate — the old
/// cursor semantics are the #682 defect itself (a record replicated late
/// sorts under its producer's timestamp and is never served past it), and
/// preserving a reachable path to a known under-serving read, for
/// compatibility, would keep the vulnerability alive in exactly the
/// consumers slowest to upgrade.
///
/// v3 (v36.0.0, CIRISPersist#675) is the payload-type form of the same
/// break: [`DirectoryOpResult::AccordEvidenceAdmitted`] kept its name, but
/// its payload
/// [`AccordEvidenceAdmission`](crate::federation::accord_carriage::AccordEvidenceAdmission)
/// replaced `participations_admitted` — a differencing count that
/// mis-attributed under concurrent admissions — with the check-time-novelty
/// [`effect`](crate::federation::accord_carriage::AccordAdmissionEffect)
/// enum, which is what a consumer actually keyed the counter for
/// (Admitted-vs-Duplicate, per admission). An older consumer deserializes
/// the old struct with a non-defaulted field the new host no longer sends,
/// so its well-formed op fails on the hot path unless the load-time gate
/// says so first. The same version also carries growth that rides free:
/// [`DirectoryOpResult::AccordEvidenceCarrierRefused`] (CIRISPersist#674).
///
/// v6 (v50.0.0, CIRISPersist#928, review M3) is the payload-type form again:
/// [`crate::federation::ReachabilityVerdict`] gained `BeyondDepthCap` (CC
/// 4.1.1: a scope-bearing chain continues past the depth cap — too deep, not
/// absent), and an EXISTING op returns it inside
/// `DirectoryOpResult::Reachability`. An older consumer serde-fails on the hot
/// path (or, with a catch-all arm, misreports it as a substrate fault), so the
/// load-time gate must say so. The two enum-body digests do not move — the
/// verdict is a payload type outside their sight, exactly as v3's was.
///
/// v3 also carries the v2 break applied to the WHOLE cursor family
/// (v36.0.0, CIRISPersist#668): every remaining `List*Since` op takes the
/// `(serve position, resume id)` pair instead of a bare instant, and every
/// cursor result variant carries `Served*` wrappers (the record plus THIS
/// node's `admitted_at` beside it, never inside it). Broken in place for
/// the v2 reason verbatim: the old instant-only cursors ARE the #668/#682
/// defect (a tie larger than one page loses its remainder; a row
/// replicated late is never served past its producer's timestamp), and
/// preserving a reachable path to a known under-serving read would keep
/// the vulnerability alive in exactly the consumers slowest to upgrade.
///
/// v7 (v52.0.0, CIRISPersist#784) — a PAYLOAD break, like v6's: the
/// [`Revocation`] carried by `DirectoryOpResult::Revocations` /
/// `SignedRevocations` names its subject by `revoked_key_sha256_ed25519_raw`
/// (required) and its `revoked_key_id` became optional. An older consumer
/// serde-fails on a digest-only row. `RevocationsForSubject` is APPENDED
/// (growth). The enum-body digests move only for that growth.
///
/// v8 (v58.0.0, CIRISPersist#991) — a PAYLOAD break, like v6's and v7's:
/// [`AttestationRefusalReason`](crate::federation::attestation_apply::AttestationRefusalReason),
/// carried inside the existing `DirectoryOpResult::ReplicatedAttestationOutcome`,
/// gained `KeyPlaneRefused` (a key-plane row whose family door did not apply
/// its object). An older consumer serde-fails on it. The framed key-plane ops
/// (`ListSignedKeyRecordsSince`, `ListSignedRevocationsSince`,
/// `ListSignedIdentityOccurrencesSince`,
/// `ListSignedIdentityOccurrenceRevocationsSince`,
/// `PutIdentityOccurrenceRevocation` and their results) were removed on the
/// release branch and are restored with their v7 names and shapes (compat
/// reads, operator ruling 2026-10-18): the op set is v7's, and against the
/// branch's 8 the restoration is growth, which by the rule above does not bump.
///
/// v9 (v59.0.0, sealed-transport floor, operator ruling 2026-10-19; CC
/// 5.3.3.5 E1 option (i)) — a BREAK: the framed key-plane compat reads are
/// REMOVED (`ListSignedKeyRecordsSince`, `ListSignedRevocationsSince`,
/// `ListSignedIdentityOccurrencesSince`,
/// `ListSignedIdentityOccurrenceRevocationsSince` and their results
/// `SignedKeyRecords`, `SignedRevocations`, `SignedIdentityOccurrencesSince`,
/// `SignedIdentityOccurrenceRevocationsSince`), and
/// `PutIdentityOccurrenceRevocation`'s payload is raw JSON answered with the
/// refusal `federation_envelope_kind_retired: identity_occurrence_revocation`;
/// `ApplyReplicatedKeyRecord` answers `federation_envelope_kind_retired: key`.
/// Every RNS byte rides a per-link hybrid seal, so an unsealed pre-v58 peer
/// these ops served is unreachable; the key plane replicates as rows
/// (`ApplyReplicatedAttestation`).
///
/// v10 (v59.0.0, CIRISPersist#1064, CIRISEdge) — `AttestationRefusalReason`,
/// inside the existing `ReplicatedAttestationOutcome` result, gains
/// `SelfRosterPending` (an open self-roster proposal: retryable), split out of
/// `KeyPlaneRefused` (terminal). A consumer built against 9 fails to decode it
/// on the hot path (the v6 / v8 payload-type form).
///
/// v11 (v60.0.0, CIRISPersist#1036 item 4, CC 3.3.9) — a BREAK: the
/// operational kinds retired onto affiliation rows, so the ops
/// `ListOrgMembershipsSince` / `ListOrganizationsSince` and their results
/// `OrgMemberships` / `Organizations` are REMOVED (their tables went at
/// V205). A consumer built against 10 sends ops this host no longer decodes.
///
/// v12 (v61, CIRISPersist#991, CC 3.1.3) — a BREAK: a group's record and its
/// widening and revocation planes are rows on the attestation plane
/// (`group:roster:v1`, `membership:{widening,removal,resignation}:v1`), and
/// their six framed kinds joined `RETIRED_FRAMED`. The ops
/// `ListSignedFamiliesSince`, `ListSignedCommunitiesSince`,
/// `ListSignedFamilyMembershipRevocationsSince`,
/// `ListSignedFamilyMembershipWideningsSince`,
/// `ListSignedCommunityMembershipRevocationsSince`,
/// `ListSignedCommunityMembershipWideningsSince` and
/// `ApplyReplicatedCommunity` and their results are REMOVED: the rows ride
/// `ApplyReplicatedAttestation` and the attestation cursor. A consumer built
/// against 11 sends ops this host no longer decodes.
/// The same break retires the member listing with no successor (the
/// steward's ruling: no outward member listing): the op
/// `ListSignedCommunityMembershipListingsSince` and its result
/// `SignedCommunityMembershipListings` are REMOVED.
///
/// v13 (v61.3.0, CIRISPersist#1252, CC 3.3.4) — `ReplicatedAttestationOutcome`
/// (the payload of the existing attestation-apply result) gains
/// `HeldEquivalent` (`"held_equivalent"`): this node holds the same act under
/// another row (an assembled widening or removal with a different sufficient
/// subset of cosignatures, other randomised ML-DSA bytes, or a `cosign:*` row
/// of the same signer). A consumer built against 12 fails to decode it on the
/// hot path (the v6 / v8 / v10 payload-type form).
///
/// v14 (v62.0.0, CC 2.7) — the result wire gains
/// [`DirectoryOpResult::TypedErr`] ([`CapsuleError`]: the error's kind, its
/// [`Error::is_wait`] and its text), and every op whose method answers a
/// federation error now fails with it instead of `Err(String)`. A consumer
/// built against 13 fails to decode an existing op's failure (the v5
/// `AttestationOutcome` form).
///
/// Consumers MUST check the field at capsule-receive time:
///
/// ```ignore
/// use ciris_persist::ffi::directory_capsule::{Directory, DIRECTORY_ABI_VERSION};
///
/// let directory: Directory = unsafe { /* read from PyCapsule */ };
/// assert_eq!(
///     directory.vtable.abi_version,
///     DIRECTORY_ABI_VERSION,
///     "persist directory_capsule ABI version mismatch — pin floor too low"
/// );
/// ```
pub const DIRECTORY_ABI_VERSION: u32 = 14;

/// A `FederationDirectory` operation, serialized by the consumer and
/// dispatched inside persist's `.so`.
///
/// # APPEND-ONLY — the ABI depends on it
///
/// This enum is the wire contract between a persist wheel and every
/// consumer built against a (possibly older) persist. `serde_json`'s
/// externally-tagged representation keys each variant by NAME, not by
/// ordinal, so the immediate hazard is not reordering-by-index — but the
/// discipline is still strict, to keep the contract auditable:
///
/// - **New operations MUST be added at the END.** Never insert in the
///   middle, never reorder, never remove a variant, never rename one,
///   never change an existing variant's field set or field types.
/// - A consumer built against an older persist simply never constructs
///   the newer variants; a newer consumer talking to an older wheel that
///   lacks a variant gets a clean deserialize failure → the wheel builds
///   a [`DirectoryOpResult::Err`] rather than misdispatching.
///
/// Every argument type here derives `serde::{Serialize, Deserialize}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DirectoryOp {
    /// [`FederationDirectory::lookup_public_key`].
    LookupPublicKey {
        /// The `federation_keys.key_id` to fetch.
        key_id: String,
    },
    /// [`FederationDirectory::put_transport_destination`].
    PutTransportDestination {
        /// The reachable-address row to register/refresh.
        destination: self_at_login::TransportDestination,
    },
    /// [`FederationDirectory::list_transport_destinations_for`].
    ListTransportDestinationsFor {
        /// The occurrence whose reachable addresses to list.
        occurrence_key_id: String,
    },
    /// [`FederationDirectory::lookup_shared_instance_lease`].
    LookupSharedInstanceLease {
        /// The named singleton whose current lease owner to look up.
        instance_name: String,
    },
    /// [`FederationDirectory::try_acquire_shared_instance`].
    AcquireSharedInstanceLease {
        /// The named singleton to try to acquire.
        instance_name: String,
        /// The acquiring process's PID.
        owner_pid: i32,
        /// The acquiring process's hostname.
        owner_hostname: String,
        /// Staleness threshold; `None` ⇒ the backend default.
        stale_after: Option<std::time::Duration>,
    },
    /// [`FederationDirectory::heartbeat_shared_instance`].
    HeartbeatSharedInstance {
        /// The held lease to refresh.
        lease: shared_instance::SharedInstanceLease,
    },
    /// [`FederationDirectory::release_shared_instance_lease`].
    ReleaseSharedInstanceLease {
        /// The held lease to release (ownership-checked).
        lease: shared_instance::SharedInstanceLease,
    },
    /// [`FederationDirectory::list_keys_by_identity_type`] with
    /// [`crate::federation::types::identity_type::ACCORD_HOLDER`] — the
    /// constitutional verification set (CIRISEdge#19), counted at a strict
    /// majority of the holders of the bundle in force (2·yes > N).
    ListAccordHolders {},
    /// [`FederationDirectory::put_revocation`].
    PutRevocation {
        /// The signed revocation to admit.
        revocation: SignedRevocation,
    },
    /// [`FederationDirectory::put_public_key`].
    PutPublicKey {
        /// The signed pubkey row to admit.
        record: SignedKeyRecord,
    },
    /// [`FederationDirectory::put_location_proof`].
    PutLocationProof {
        /// The signed location proof to admit.
        proof: SignedLocationProof,
    },
    /// [`FederationDirectory::put_identity_occurrence`].
    PutIdentityOccurrence {
        /// The signed identity-occurrence binding to admit.
        occurrence: SignedIdentityOccurrence,
    },
    /// [`FederationDirectory::put_family`].
    PutFamily {
        /// The signed family row to admit.
        family: SignedFamily,
    },
    /// [`FederationDirectory::put_community`].
    PutCommunity {
        /// The signed community row to admit.
        community: SignedCommunity,
    },
    /// [`FederationDirectory::put_attestation`].
    PutAttestation {
        /// The signed attestation to admit.
        attestation: SignedAttestation,
    },
    /// [`FederationDirectory::peer_metadata_for`].
    PeerMetadataFor {
        /// The peer `key_id` whose metadata row to read.
        key_id: String,
    },
    /// [`FederationDirectory::list_held_fountain_content`].
    ListHeldFountainContent {
        /// The publisher whose fountain holdings to enumerate.
        publisher_key_id: String,
    },
    /// [`FederationDirectory::evict_fountain_content_to_tier`].
    EvictFountainContentToTier {
        /// The content unit to evict.
        content_id: String,
        /// The corpus the content lives in.
        corpus_kind: String,
        /// The target eviction tier (keep-count).
        tier: FountainTier,
    },
    /// [`FederationDirectory::evict_fountain_content_hard_delete`].
    EvictFountainContentHardDelete {
        /// The content unit to hard-delete symbols for.
        content_id: String,
        /// The corpus the content lives in.
        corpus_kind: String,
    },
    /// The free fn
    /// [`reachable_under_scope_with_reasons`](crate::federation::admission::reachable_under_scope_with_reasons)`(dir,
    /// root, signer_key, required_scope, max_depth)`.
    ReachableUnderScope {
        /// The issuer (trust root) the walk seeds from.
        root: String,
        /// The target key the walk tries to reach.
        signer_key: String,
        /// The scope every edge on the path must carry.
        required_scope: String,
        /// Depth cap for the delegation walk.
        max_depth: u32,
    },
    /// The **security-critical** composite verify (CIRISPersist#320 audit /
    /// CIRISEdge#245). The free fn
    /// `verify_hybrid_via_directory` (deleted v62.0.0)`(dir,
    /// …)` does MULTIPLE directory lookups + the Ed25519/ML-DSA-65 hybrid
    /// verification internally — a raw-`dyn` vtable misdispatch here would
    /// silently verify against the wrong method (accept a forged signature),
    /// so this MUST run inside persist's `.so`. `canonical_bytes` is the
    /// exact bytes the signatures cover.
    ///
    /// v62.0.0 (F0-cp5; RULINGS "composite signatures only") — RETIRED: the
    /// arm refuses `Unsupported { method: "verify_hybrid_via_directory" }`
    /// and reads nothing. Kept (append-only) so an old consumer's op is
    /// answered by name; use [`DirectoryOp::VerifyCompositeViaDirectory`].
    VerifyHybridViaDirectory {
        /// The canonical bytes the signatures were computed over.
        canonical_bytes: Vec<u8>,
        /// The claimed signing key id (resolved against the directory).
        signing_key_id: String,
        /// Base64 Ed25519 signature.
        ed25519_sig_b64: String,
        /// Base64 ML-DSA-65 signature (absent for classical-only rows).
        ml_dsa_65_sig_b64: Option<String>,
        /// The hybrid-verification policy. v61.1.0 (CIRISPersist#1233,
        /// CC 5.3.2.4.3.1): only [`HybridPolicy::Strict`](crate::verify::hybrid::HybridPolicy::Strict)
        /// is accepted; any other variant is refused inside `HybridVerify`
        /// with `verify_policy_violation`. The field is removed in v62.
        policy: crate::verify::hybrid::HybridPolicy,
        /// Optional row age for the replay / freshness window.
        row_age: Option<std::time::Duration>,
    },
    /// The free fn
    /// [`build_delegation_graph`](crate::federation::topology::build_delegation_graph)`(dir,
    /// from_key, max_depth)` — walks the delegation graph via multiple
    /// directory lookups (CIRISNodeCore trust-depth; CIRISPersist#320 audit).
    BuildDelegationGraph {
        /// The key the delegation walk seeds from.
        from_key: String,
        /// Depth cap for the walk.
        max_depth: u32,
    },
    /// [`FederationDirectory::add_peer_record`](crate::federation::
    /// FederationDirectory::add_peer_record) — insert a peer row
    /// (CIRISPersist#333; the 6 peer-mutation ops edge's
    /// `federation_directory_for_edge` invokes via UniFFI `peer_*` +
    /// `reseed_canonical_bootstrap_peers`).
    AddPeerRecord {
        /// The peer's key id.
        key_id: String,
        /// Base64 Ed25519 public key.
        pubkey_ed25519_base64: String,
        /// The `federation_keys.identity_type` for the row.
        identity_type: String,
        /// Optional transport identity (RNS/Reticulum address).
        transport_identity: Option<String>,
    },
    /// [`FederationDirectory::remove_peer_record`](crate::federation::
    /// FederationDirectory::remove_peer_record) — soft (`hard=false`) or
    /// hard delete of a peer row.
    RemovePeerRecord {
        /// The peer's key id.
        key_id: String,
        /// `true` = DELETE the federation_keys row (CASCADE); `false` =
        /// mark `removed_at`.
        hard: bool,
        /// v38.0.0 (CIRISPersist#721) — WHY. Required non-empty: a removal
        /// is an attributed act, announced on the hard_case plane.
        /// `#[serde(default)]` so an old consumer's payload still DECODES —
        /// and then refuses with the typed reason-required error rather
        /// than a decode error.
        #[serde(default)]
        reason: String,
        /// The `delegates_to` id the actor acts under (recorded, not
        /// resolved — the admin_field discipline).
        #[serde(default)]
        acting_under_delegation_id: Option<String>,
    },
    /// [`FederationDirectory::update_peer_alias`](crate::federation::
    /// FederationDirectory::update_peer_alias).
    UpdatePeerAlias {
        /// The peer's key id.
        key_id: String,
        /// New alias, or `None` to clear.
        alias: Option<String>,
    },
    /// [`FederationDirectory::update_peer_trust`](crate::federation::
    /// FederationDirectory::update_peer_trust).
    UpdatePeerTrust {
        /// The peer's key id.
        key_id: String,
        /// The new trust class.
        trust: types::TrustClass,
    },
    /// [`FederationDirectory::update_peer_notes`](crate::federation::
    /// FederationDirectory::update_peer_notes).
    UpdatePeerNotes {
        /// The peer's key id.
        key_id: String,
        /// New operator notes, or `None` to clear.
        notes: Option<String>,
    },
    /// [`FederationDirectory::update_peer_policy`](crate::federation::
    /// FederationDirectory::update_peer_policy).
    UpdatePeerPolicy {
        /// The peer's key id.
        key_id: String,
        /// The opaque consumer-owned policy blob (round-tripped JSON).
        policy: types::PeerPolicyBlob,
    },
    /// [`FederationDirectory::apply_replicated_key_record`] (#375) — the
    /// #371 upgrade-aware, `owner_of`-gated replicated Key-plane apply.
    /// Routed so capsule consumers (CIRISEdge's anti-entropy bridge, which
    /// holds an `Arc<dyn FederationDirectory>` = [`OpsDirectory`]) reach the
    /// real backend upgrade path instead of the trait default's insert-only
    /// `put_public_key` DO-NOTHING. APPEND-ONLY: added at the end.
    ApplyReplicatedKeyRecord {
        /// The signed pubkey row to apply (fresh insert or scrub-upgrade).
        record: SignedKeyRecord,
    },
    /// [`FederationDirectory::lookup_identity_for_occurrence`] (#397) — the
    /// reverse occurrence→identity lookup the agent's embedded edge needs to
    /// resolve a peer's kex pubkeys (`resolve_peer_kex_pubkeys`). Without this
    /// op the capsule proxy surfaced [`Error::Unsupported`], so an
    /// explicit-hash canonical (which cannot announce) was unrootable — the
    /// resolve path erred instead of resolving. APPEND-ONLY: added at the end.
    LookupIdentityForOccurrence {
        /// The occurrence `key_id` to reverse-resolve to its identity row.
        occurrence_key_id: String,
    },
    /// [`FederationDirectory::list_all_transport_destinations`] (#411) — every
    /// stored reachable address across ALL occurrences, for the boot reload
    /// (edge's embedded `dyn FederationDirectory` repopulates its rooted-peers
    /// map + KEX resolver on startup, incl. the transport-tier x25519). Result
    /// rides the existing `TransportDestinations` variant. APPEND-ONLY.
    ListAllTransportDestinations {},
    /// [`FederationDirectory::list_transport_destinations_by_destination`] (#413)
    /// — every claimant of one dest-hash, so the routing layer can prefer a
    /// `rooted` binding over an `advisory` one (competing-claims / AV-42-spoof
    /// resolution by preference). Result rides `TransportDestinations`.
    /// APPEND-ONLY.
    ListTransportDestinationsByDestination {
        /// The dest-hash (`TransportDestination::destination`) to list claimants of.
        destination: String,
    },
    /// [`FederationDirectory::list_signed_identity_occurrences_for`] (#418
    /// replication read) — the signed-put occurrences of an identity, each
    /// carrying its original `{attesting_key_id, signed_envelope, signature}`
    /// container. The embedded edge (CIRISEdge#305) re-wraps these verbatim to
    /// re-publish to a peer: it holds the transport signer, not the identity's
    /// federation key, so it CANNOT re-sign — the tuple must round-trip
    /// byte-exact. Result rides the new `SignedIdentityOccurrences` variant.
    /// APPEND-ONLY.
    ListSignedIdentityOccurrencesFor {
        /// The identity `key_id` whose signed occurrences to enumerate.
        identity_key_id: String,
    },
    /// [`FederationDirectory::list_signed_records`] (#425) — the uniform signed
    /// read: every replicated record of `kind` for `subject_key_id` as a
    /// byte-exact [`SignedReplicatedRecord`](crate::federation::namespace::SignedReplicatedRecord).
    /// The edge replication engine sweeps a subject across
    /// [`ReplicatedKind::all`](crate::federation::namespace::ReplicatedKind::all)
    /// through this ONE op instead of a bespoke selector per plane. Result rides
    /// the new `SignedReplicatedRecords` variant. APPEND-ONLY.
    ListSignedRecords {
        /// Which replicated CEG object kind to fetch.
        kind: crate::federation::namespace::ReplicatedKind,
        /// The subject `key_id` whose records to enumerate.
        subject_key_id: String,
    },
    /// [`FederationDirectory::put_identity_occurrence_revocation`] (#421) — the
    /// SIGNED revocation apply: the wire path edge's replication bridge drives
    /// (`apply_identity_occurrence_revocation` delegates to `put`, exactly like
    /// the occurrence). The gate (hybrid 1-of-1 over `JCS(signed_envelope)` +
    /// `signer_acts_for` + divergence check) runs INSIDE persist's `.so` at
    /// dispatch — a forged revocation is refused before any write. Result rides
    /// `Unit`. APPEND-ONLY.
    ///
    /// v59.0.0 (sealed-transport floor, operator ruling 2026-10-19) — RETIRED:
    /// the framed occurrence revocation is no longer admitted. The variant is
    /// kept, its payload read as raw JSON, so an old consumer's op is answered
    /// with the typed refusal `federation_envelope_kind_retired:
    /// identity_occurrence_revocation` instead of a decode error.
    PutIdentityOccurrenceRevocation {
        /// The retired framed object, unread.
        revocation: serde_json::Value,
    },
    /// [`FederationDirectory::put_signed_transport_destination`] (#443) — the
    /// AUTHENTICATED route-plane replication apply: the wire path edge's
    /// replication bridge drives instead of the trusted-local
    /// `PutTransportDestination` (which stays for the node's OWN routes). The
    /// gate (hybrid 1-of-1 over `JCS(signed_envelope)` against the pinned key
    /// of `attesting_key_id` + `signer_acts_for` + divergence check) runs
    /// INSIDE persist's `.so` at dispatch, then the `(epoch, asserted_at)`
    /// monotonic guard applies — a forged or stale route is refused before /
    /// without any write. Result rides the new
    /// `TransportDestinationApplyOutcome` variant. APPEND-ONLY.
    PutSignedTransportDestination {
        /// The signed route record to apply.
        signed: self_at_login::SignedTransportDestination,
    },
    /// [`FederationDirectory::list_signed_transport_destinations_for`] (#443)
    /// — the route-plane signed replication read: SIGNED-put rows (incl.
    /// retired tombstones) with their byte-exact signature container, so the
    /// edge re-publishes routes it cannot re-sign (the #418/#421 pattern).
    /// Result rides the new `SignedTransportDestinations` variant.
    /// APPEND-ONLY.
    ListSignedTransportDestinationsFor {
        /// The occurrence `key_id` whose signed routes to enumerate.
        occurrence_key_id: String,
    },
    /// [`FederationDirectory::resolve_encryption_keys`] (#329 field hit,
    /// CIRISServer#260) — the v14 REVOCATION-AWARE seal lookup as ONE
    /// composite op. The whole fold (occurrence lookup → validity window →
    /// the v16 `revokes()` re-establishment comparator over the identity's
    /// revocations) executes INSIDE persist's `.so` at dispatch: routing the
    /// composite — rather than only the raw revocations read — means a
    /// cohabiting consumer pinned to an older persist crate can never run a
    /// STALE comparator against newer data (the #320 skew class, on the
    /// seal-safety path). `None` ⇒ recipient excluded from v2 grants
    /// (fail-secure; never a plaintext fallback). Result rides the new
    /// `EncryptionKeys` variant. APPEND-ONLY.
    ResolveEncryptionKeys {
        /// The occurrence `key_id` whose CURRENT v2 KEX pubkeys to resolve.
        occurrence_key_id: String,
    },
    /// [`FederationDirectory::list_identity_occurrence_revocations_for`]
    /// (#329 field hit) — the raw revocation-plane read, routed so
    /// revocation-aware consumer logic (and the trait's default folds) can
    /// run against the ops proxy at all. Prefer the `ResolveEncryptionKeys`
    /// composite for SEALING decisions (comparator stays in the `.so`); this
    /// raw read is for enumeration/observability. Result rides the new
    /// `IdentityOccurrenceRevocations` variant. APPEND-ONLY.
    ListIdentityOccurrenceRevocationsFor {
        /// The identity `key_id` whose occurrence revocations to enumerate.
        identity_key_id: String,
    },
    /// [`FederationDirectory::list_scores`] (v17.4.0, FSD-005 Appendix C) —
    /// the durable `scores` LIST read routed as a composite op: the §4.3
    /// caller gate + the ordered subject+dimension seek run INSIDE persist's
    /// `.so` at dispatch. Result rides the new `Scores` variant. APPEND-ONLY.
    ListScores {
        /// The reading occurrence's `key_id` (empty ⇒ unauthenticated).
        caller_occurrence_key_id: String,
        /// The `ScoresQuery` filter (extended `AttestationFilter`).
        filter: crate::read::AttestationFilter,
        /// Opaque `(asserted_at, attestation_id)` page cursor.
        cursor: Option<crate::read::AttestationCursor>,
        /// Page size (1..=10_000).
        limit: i64,
    },
    /// [`FederationDirectory::resolve_scores`] (v17.4.0, FSD-005 Appendix C) —
    /// the composed-verdict fold routed as a composite op (the #329 pattern):
    /// the WHOLE gate + precedence latest-wins fold + polarity aggregation
    /// runs inside persist's `.so`, so a cohabiting consumer can never run a
    /// STALE composer against newer data. Result rides the new
    /// `ComposedVerdict` variant. APPEND-ONLY.
    ResolveScores {
        /// The reading occurrence's `key_id` (empty ⇒ unauthenticated).
        caller_occurrence_key_id: String,
        /// The `ScoresQuery` filter (extended `AttestationFilter`).
        filter: crate::read::AttestationFilter,
        /// The composition policy id (CC 4.4.3).
        policy: String,
        /// When true, populate the verdict's derivation trace.
        trace: bool,
    },
    /// [`FederationDirectory::list_attestation_log`] (v17.5.0, CIRISPersist#455)
    /// — the OWNER-scope replication log walk beside the caller-gated
    /// `ListScores` consumer read. NO caller gate, NO lifecycle folding,
    /// federation-tier, byte-faithful rows — the relay enumerates its own
    /// store to decide what to gossip (edge's advertise sweep). `None`
    /// subject = full-log anti-entropy walk. Result rides `Scores`.
    /// APPEND-ONLY.
    ListAttestationLog {
        /// Subject `key_id` to seek, or `None` for the full-log walk.
        subject_key_id: Option<String>,
        /// Opaque `(asserted_at, attestation_id)` page cursor.
        cursor: Option<crate::read::AttestationCursor>,
        /// Page size (1..=10_000).
        limit: i64,
    },
    /// [`FederationDirectory::record_announced_peer`] (v17.8.0,
    /// CIRISPersist#469) — the seeder bridge: record a self-consistent but
    /// UNROOTED LAN announce as a non-canonical, untrusted discovery
    /// bookmark. NOT an admission; never an authority. Edge calls this from
    /// `resolve_announce_cold_start`'s Advisory admit path, beside the
    /// transport-binding write. Result rides `Unit`. APPEND-ONLY.
    RecordAnnouncedPeer {
        /// The announced occurrence `key_id` (NOT in `federation_keys`).
        key_id: String,
        /// Ed25519 pubkey from the announce, base64 standard.
        pubkey_ed25519_base64: String,
        /// ML-DSA-65 pubkey when the announce carried it.
        pubkey_ml_dsa_65_base64: Option<String>,
        /// The identity_type the announce CLAIMED (advisory only).
        claimed_identity_type: Option<String>,
        /// Announce receipt time (RFC 3339 → DateTime).
        last_seen: chrono::DateTime<chrono::Utc>,
    },
    /// [`FederationDirectory::list_announced_peers`] (v17.8.0,
    /// CIRISPersist#469) — the live (not-yet-admitted) bookmarks, newest
    /// `last_seen_at` first. Result rides `AnnouncedPeers`. APPEND-ONLY.
    ListAnnouncedPeers,
    /// [`crate::federation::trust_root::trust_root_valid`] (v18.2.0,
    /// CIRISPersist#481) — the pluggable-trust-root graph predicate
    /// (edge + self-declaration + heartbeat + halt latch), served from
    /// persist so server/edge/agent share ONE implementation. Result rides
    /// `TrustRootVerdict`. APPEND-ONLY.
    TrustRootValid {
        /// The trusting user/node occurrence key.
        user_key_id: String,
        /// The candidate external root key.
        root_key_id: String,
    },
    /// [`crate::federation::trust_root::capability_roots_to_trusted_root`]
    /// (v18.3.0, CIRISPersist#483) — the composed capability walk: does
    /// `subject_key_id` hold `scope`, granted by a root `user_key_id`
    /// trusts? The `ConferralPlane::Delegation` half of CIRISEdge#386's
    /// trace serve gate. APPEND-ONLY.
    CapabilityRootsToTrustedRoot {
        /// The local node asking.
        user_key_id: String,
        /// The peer whose capability is in question.
        subject_key_id: String,
        /// The delegation scope token (e.g. `infra:serve`).
        scope: String,
    },
    /// [`FederationDirectory::list_consent_peers`] (v21.0.0,
    /// CIRISPersist#502 E7) — the revocation-folded `consent_peer_set`
    /// read: `node_key_id`'s live `consent:replication:v1` peers. Result
    /// rides `ConsentPeers`. APPEND-ONLY.
    ListConsentPeers {
        /// The granting node whose live peer set is asked for.
        node_key_id: String,
    },
    /// [`FederationDirectory::list_signed_location_proofs_since`] (v21.0.0,
    /// CIRISPersist#504 FLOOR). Structural mirror of
    /// the other signed cursors. Result rides `SignedLocationProofs`.
    /// APPEND-ONLY.
    ListSignedLocationProofsSince {
        /// Cursor: rows with `asserted_at > since` (None ⇒ from start).
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        /// Page cap.
        limit: u32,
    },
    /// [`FederationDirectory::list_signed_transport_destinations_since`]
    /// (v21.1.0, CIRISPersist#507c). Structural mirror of
    /// [`DirectoryOp::ListSignedKeyRecordsSince`]. Result rides
    /// `SignedTransportDestinationsSince`. APPEND-ONLY.
    ListSignedTransportDestinationsSince {
        /// Cursor: rows with `asserted_at > since` (None ⇒ from start).
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        /// Page cap.
        limit: u32,
    },
    /// [`FederationDirectory::list_attestations_since`] (v21.1.0,
    /// CIRISPersist#507c) — federation-tier-only bulk read (the E5
    /// invariant). Result rides `Attestations`. APPEND-ONLY.
    ListAttestationsSince {
        /// Cursor: rows with `asserted_at > since` (None ⇒ from start).
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        /// Page cap.
        limit: u32,
    },
    /// [`FederationDirectory::lookup_signed_record_by_content_hash`]
    /// (v21.1.0, CIRISPersist#507b) — the content-hash point-read. Result
    /// rides `OptionalBytes`. APPEND-ONLY.
    LookupSignedRecordByContentHash {
        /// The `EnvelopeKind::as_str()` token.
        kind: String,
        /// Lowercase-hex sha256 over the record's wire JSON bytes.
        content_hash: String,
    },
    /// [`FederationDirectory::rebuild_signed_wire_index`] (v21.1.0,
    /// CIRISPersist#507b) — full backfill/rebuild of `signed_wire_index`.
    /// Result rides `U64` (rows indexed). APPEND-ONLY.
    RebuildSignedWireIndex,
    /// [`crate::federation::trust_root::resolve_transit_eligibility`]
    /// (v24.1.0, CIRISPersist#561) — may `peer_key_id` carry our relay
    /// traffic, and for how long may the answer be cached? The substrate half
    /// of CIRISEdge#430's A/V hop-selection gate: edge resolves ONCE per
    /// candidate through this op, caches `(eligible, valid_until)`, and keeps
    /// the selection hot path crypto-free. Result rides
    /// `TransitEligibility`. APPEND-ONLY.
    ResolveTransitEligibility {
        /// "Us" — the selecting node.
        user_key_id: String,
        /// The candidate hop.
        peer_key_id: String,
    },
    /// [`FederationDirectory::revocations_for`] (v31.1.0, CIRISPersist#655) —
    /// the key-level revocation rows for a subject. Was the capsule's only
    /// hard-`Unsupported` on an EXCLUSION plane: a host running behind the
    /// capsule proxy could store a revocation and then not read it back, so
    /// the plane it needs in order to exclude anything was invisible to it.
    /// Result rides `Revocations`. APPEND-ONLY.
    RevocationsFor {
        /// The subject whose revocations to list.
        revoked_key_id: String,
    },
    /// [`FederationDirectory::list_signed_accord_quorum_evidence_since`]
    /// (v31.1.0, CIRISPersist#662) — the signed accord EVIDENCE cursor.
    /// Result rides `AccordQuorumEvidence`. APPEND-ONLY.
    ListSignedAccordQuorumEvidenceSince {
        /// Cursor: bundles with `evidence_at > since` (None ⇒ from start).
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        /// Page cap, counted in PROPOSALS.
        limit: u32,
    },
    /// [`FederationDirectory::apply_replicated_accord_evidence`] (v31.1.0,
    /// CIRISPersist#662) — the RECEIVE half of the evidence plane, as ONE op.
    ///
    /// It has to be one op rather than the five primitives the free function
    /// composes: those primitives are `Unsupported` on this proxy, so a
    /// capsule-backed consumer could otherwise serve evidence and never apply
    /// it. Routing the whole admission also keeps the re-tally inside
    /// persist's `.so`, where a consumer cannot reassemble it differently.
    /// Result rides `AccordEvidenceAdmitted`. APPEND-ONLY.
    ApplyReplicatedAccordEvidence {
        /// The bundle to re-tally and admit.
        evidence: crate::federation::accord_carriage::AccordQuorumEvidence,
    },
    /// [`FederationDirectory::list_wire_hashes_since`] (v38.7.0,
    /// CIRISPersist#780) — the complete HELD hash set for one wire kind,
    /// index-only. Result rides [`DirectoryOpResult::WireHashes`].
    ///
    /// Added in CIRISPersist#785, not #780: the trait method shipped in
    /// v38.7.0 with a DEFAULT body and no op, so a capsule consumer got
    /// `Unsupported` for the very read #780 exists to provide, while its two
    /// neighbours routed fine. APPEND-ONLY.
    ListWireHashesSince {
        /// The `EnvelopeKind::as_str()` token.
        kind: String,
        /// Exclusive cursor; `None` starts at the first hash.
        after_content_hash: Option<String>,
        /// Page size.
        limit: u32,
    },
    /// [`FederationDirectory::insert_known_wire_hash`] (CIRISPersist#785) —
    /// record that a hash EXISTS without holding its body. Result rides
    /// [`DirectoryOpResult::Unit`]. APPEND-ONLY.
    InsertKnownWireHash {
        /// The `EnvelopeKind::as_str()` token.
        kind: String,
        /// Canonical lowercase 64-hex sha256; refused otherwise.
        content_hash: String,
        /// LOCAL-ONLY observation of who advertised it — never replicated.
        advertised_by: Option<String>,
        /// The observation instant. Applied MONOTONICALLY: an older sighting
        /// arriving late does not move the stored value backwards.
        now: chrono::DateTime<chrono::Utc>,
    },
    /// [`FederationDirectory::known_wire_hash_contains`] (CIRISPersist#785).
    /// Result rides [`DirectoryOpResult::Bool`]. APPEND-ONLY.
    KnownWireHashContains {
        /// The `EnvelopeKind::as_str()` token.
        kind: String,
        /// The hash to look for.
        content_hash: String,
    },
    /// [`FederationDirectory::list_known_wire_hashes_since`]
    /// (CIRISPersist#785) — page the KNOWN set, cursored on the hash. Result
    /// rides [`DirectoryOpResult::KnownWireHashes`]. APPEND-ONLY.
    ListKnownWireHashesSince {
        /// The `EnvelopeKind::as_str()` token.
        kind: String,
        /// Exclusive cursor; `None` starts at the first hash.
        after_content_hash: Option<String>,
        /// Page size.
        limit: u32,
    },
    /// [`FederationDirectory::evict_known_wire_hashes`] (CIRISPersist#785) —
    /// evict on a CALLER-SUPPLIED cutoff. Result rides
    /// [`DirectoryOpResult::KnownHashEviction`]. APPEND-ONLY.
    EvictKnownWireHashes {
        /// Entries not advertised since this instant are evicted. The caller
        /// owns this number — persist never derives it, because the safe
        /// floor is one wrap period of the caller's own re-sweep.
        cutoff: chrono::DateTime<chrono::Utc>,
        /// Soft cap. The floor WINS: an overage is reported, not resolved by
        /// evicting below the cutoff.
        bound: u64,
    },
    /// v41.0.0 (CIRISPersist#804) — publish a row THIS NODE AUTHORED, as
    /// distinct from [`Self::PutAttestation`], which admits a row from
    /// elsewhere. APPEND-ONLY (Growth): a new variant at the end, so an older
    /// consumer's dispatch is unaffected and `DIRECTORY_ABI_VERSION` does not
    /// move.
    ///
    /// It is a separate OP rather than a flag on `PutAttestation` because the
    /// two are different acts with different budgets, and a bool on the wire
    /// is a thing a caller can get wrong silently. Answers with
    /// [`DirectoryOpResult::AttestationOutcome`], exactly as its sibling does.
    PutAttestationAuthored {
        /// The signed row this node just authored.
        attestation: SignedAttestation,
    },
    /// v41.0.0 (CIRISPersist#804) — the privileged SYNC door across the ABI:
    /// a row delivered over a session the transport authenticated as
    /// `authenticated_peer_key_id`. APPEND-ONLY (Growth).
    ///
    /// The identity travels because it is the whole basis of the privilege —
    /// a proxy that dropped it would silently demote every synced row to
    /// stranger metering, which is the defect this door exists to fix. The
    /// far side still decides whether that identity is a cohort-mate, from
    /// its own rosters.
    PutAttestationSynced {
        /// The signed row.
        attestation: SignedAttestation,
        /// The identity the TRANSPORT authenticated — never the row's claim.
        authenticated_peer_key_id: String,
    },
    /// v50.0.0 (CIRISPersist#917) —
    /// [`FederationDirectory::apply_replicated_attestation`], the typed
    /// unattributed door. The far side runs the whole plan-then-write body
    /// against its own backend, so the outcome is decided where the stored
    /// row is. Result rides `ReplicatedAttestationOutcome`. APPEND-ONLY
    /// (Growth).
    ApplyReplicatedAttestation {
        /// The signed row.
        attestation: SignedAttestation,
    },
    /// v50.0.0 (CIRISPersist#917) —
    /// [`FederationDirectory::put_attestation_synced`], the typed attributed
    /// door. [`DirectoryOp::PutAttestationSynced`] stays the untyped
    /// stored-write door for consumers built before v50. Result rides
    /// `ReplicatedAttestationOutcome`. APPEND-ONLY (Growth).
    ApplyReplicatedAttestationSynced {
        /// The signed row.
        attestation: SignedAttestation,
        /// The identity the TRANSPORT authenticated — never the row's claim.
        authenticated_peer_key_id: String,
    },
    /// v51.0.0 (CIRISPersist#938, CC 3.2 T6 rc6) —
    /// [`FederationDirectory::put_lineage_head_cosign`], the witness plane's
    /// door: a replication bridge forwards a `ciris.lineage_head_cosign.v1`
    /// object. Result rides `LineageCosignOutcome`. APPEND-ONLY (Growth).
    PutLineageHeadCosign {
        /// The cosign received from a peer or a witness.
        cosign: crate::federation::lineage_witness::LineageHeadCosign,
    },
    /// v50.0.0 (CIRISPersist#928, final check) —
    /// [`FederationDirectory::withdraws_admission_depth`]: the depth a stored
    /// `withdraws` was admitted under, so a capsule consumer re-deriving it at
    /// read time walks the ROW's depth instead of guessing. Result rides
    /// `WithdrawsAdmissionDepth`. APPEND-ONLY (Growth).
    WithdrawsAdmissionDepth {
        /// The `withdraws` row's id.
        attestation_id: String,
    },
    /// v52.0.0 (CIRISPersist#784) —
    /// [`FederationDirectory::revocations_for_subject`]: the revocations whose
    /// SUBJECT is this `sha256_ed25519_raw` digest, whether or not the key is
    /// held. Result rides `Revocations`. APPEND-ONLY (Growth).
    RevocationsForSubject {
        /// The subject key's `sha256_ed25519_raw` (64 lowercase hex).
        revoked_key_sha256_ed25519_raw: String,
    },
    /// CIRISPersist#973 (CC 3.2 T4a) —
    /// [`FederationDirectory::trust_direction_held_among`]: which of these
    /// unlabelled `delegates_to` rows the node held when the label became
    /// required, so a capsule consumer reads a held row the way the backend
    /// does instead of denying it. Result rides `WireHashes` (the
    /// `Vec<String>` shape). APPEND-ONLY (Growth).
    TrustDirectionHeldAmong {
        /// The candidate rows' ids.
        attestation_ids: Vec<String>,
    },
    /// [`FederationDirectory::list_key_plane_wire_hashes_since`] (v60.0.0,
    /// CIRISPersist#1105) — the HELD hash set of one key-plane family,
    /// routed so a capsule consumer (Edge) reaches the read the ask was for
    /// rather than the trait default. Result rides
    /// [`DirectoryOpResult::WireHashes`]. APPEND-ONLY (Growth): a new variant
    /// at the end, so `DIRECTORY_ABI_VERSION` does not move.
    ListKeyPlaneWireHashesSince {
        /// One of `key_plane::HOLDINGS_FAMILIES`.
        family: String,
        /// Exclusive cursor; `None` starts at the first hash.
        after_content_hash: Option<String>,
        /// Page size.
        limit: u32,
    },
    /// v59.1.2 (CIRISPersist#1162) —
    /// [`FederationDirectory::execute_attestation_query`]: the typed bounded
    /// read's storage half. Every `AttestationQuery` read a capsule consumer
    /// makes (the owner walk, `owner_of`, a chat reader) runs through this;
    /// the page cut, cursor and per-door count stay on the consumer's side
    /// (`AttestationReads::query_attestations`), so the host runs the
    /// statement only. Result rides `AttestationQueryRows`. APPEND-ONLY
    /// (Growth).
    ExecuteAttestationQuery {
        /// The query, as the consumer built it.
        query: crate::federation::attestation_query::AttestationQuery,
    },
    /// v59.1.2 (CIRISPersist#1162) —
    /// [`FederationDirectory::list_composers_referencing_any`]: the
    /// retraction fold's second read (`owner_of` reaches it through the
    /// live-delegation fold). Result rides `AttestationRows`. APPEND-ONLY
    /// (Growth).
    ListComposersReferencingAny {
        /// The targets the composers' `references_attestation_id` names.
        target_attestation_ids: Vec<String>,
        /// Only composers attested to this key, when given.
        attested_key_id: Option<String>,
        /// Only composers authored by this key, when given.
        attesting_key_id: Option<String>,
    },
    /// v59.1.2 (CIRISPersist#1162) —
    /// [`FederationDirectory::list_identity_occurrence_history_by_occurrence`]:
    /// `owner_of` names each granter as the self it signed as at its
    /// binding's instant (`self_of_at`), which reads this history. Result
    /// rides `OccurrenceHistory`. APPEND-ONLY (Growth).
    ListIdentityOccurrenceHistoryByOccurrence {
        /// The occurrence key.
        occurrence_key_id: String,
    },
    /// v59.1.2 (CIRISPersist#1162) —
    /// [`FederationDirectory::list_identity_occurrences_by_occurrence_key`]:
    /// `self_of_at` reads the occurrence's current rows beside its history.
    /// Result rides `IdentityOccurrences`. APPEND-ONLY (Growth).
    ListIdentityOccurrencesByOccurrenceKey {
        /// The occurrence key.
        occurrence_key_id: String,
    },
    /// v61.0.5 (CIRISPersist#1225) —
    /// [`FederationDirectory::list_attestations_naming_by_dimension`]: the
    /// rows naming a key under one dimension, so a relayed invitation reaches
    /// its invitee. Result rides `Scores`. APPEND-ONLY (Growth).
    ListAttestationsNamingByDimension {
        /// The key the rows name in `subject_key_ids`.
        subject_key_id: String,
        /// The one dimension.
        dimension: String,
        /// Opaque `(asserted_at, attestation_id)` page cursor.
        cursor: Option<crate::read::AttestationCursor>,
        /// Page size (1..=10_000).
        limit: i64,
    },
    /// v61.1.0 (CIRISPersist#1190) —
    /// [`FederationDirectory::list_attestations_since_by_prefixes`]: the
    /// serve stream narrowed by family prefix. Result rides
    /// `ServedAttestationPage`. APPEND-ONLY (Growth).
    ListAttestationsSinceByPrefixes {
        /// The serve position, exclusive.
        since: Option<crate::federation::types::ServePosition>,
        /// Family prefixes (`row_type::claim_token`'s family).
        family_prefixes: Vec<String>,
        /// Page size (1..=10_000).
        limit: i64,
    },
    /// v61.1.0 (CIRISPersist#1163) —
    /// [`FederationDirectory::list_owner_bindings_since`]: the announced
    /// roster's change feed. Result rides `OwnerBindingPage`. APPEND-ONLY
    /// (Growth).
    ListOwnerBindingsSince {
        /// The serve position, exclusive.
        since: Option<crate::federation::types::ServePosition>,
        /// Page size (1..=500).
        limit: i64,
    },
    /// v61.4.0 (CIRISPersist#1227) —
    /// [`FederationDirectory::list_keys_by_identity_type`] for ANY role.
    /// [`Self::ListAccordHolders`] answers only the accord set, so a capsule
    /// consumer could not list `canonical` conferrals. Result rides
    /// `KeyRecords`. APPEND-ONLY (Growth).
    ListKeysByIdentityType {
        /// The `federation_keys.identity_type` to list.
        identity_type: String,
    },
    /// v61.4.0 —
    /// [`FederationDirectory::list_all_transport_destinations_unfolded`]:
    /// every stored live route before the one-live-key fold, so a consumer
    /// that folds itself runs the read inside persist's `.so`. Result rides
    /// `TransportDestinations`. APPEND-ONLY (Growth).
    ListAllTransportDestinationsUnfolded {},
    /// v61.4.0 —
    /// [`FederationDirectory::list_transport_destinations_by_destination_unfolded`]:
    /// every stored live claimant of a destination before the fold. Result
    /// rides `TransportDestinations`. APPEND-ONLY (Growth).
    ListTransportDestinationsByDestinationUnfolded {
        /// The destination hash.
        destination: String,
    },
    /// v61.4.0 (CIRISPersist#1244) —
    /// [`crate::federation::BlackholeRules::blackhole_list`]. Result rides
    /// `BlackholeRecords`. APPEND-ONLY (Growth).
    BlackholeList {},
    /// v62.8.0 -- [`crate::federation::blobs::ManifestBlobs::manifest_blob`].
    /// Result rides `ManifestBlobBytes`. APPEND-ONLY (Growth).
    ManifestBlob {
        /// The manifest's sha-256.
        #[serde(with = "crate::federation::serde_bytes_b64")]
        sha256: Vec<u8>,
    },
    /// v61.4.0 (CIRISPersist#1244) —
    /// [`crate::federation::BlackholeRules::blackhole_upsert`]. Result rides
    /// `Unit`. APPEND-ONLY (Growth).
    BlackholeUpsert {
        /// The 16-byte Reticulum identity hash.
        #[serde(with = "crate::federation::serde_bytes_b64")]
        identity_hash: Vec<u8>,
        /// Soft expiry; `None` is a permanent rule.
        until: Option<chrono::DateTime<chrono::Utc>>,
        /// Operator-readable reason.
        reason: Option<String>,
    },
    /// v61.4.0 (CIRISPersist#1244) —
    /// [`crate::federation::BlackholeRules::blackhole_remove`]. Result rides
    /// `Unit`. APPEND-ONLY (Growth).
    BlackholeRemove {
        /// The 16-byte Reticulum identity hash.
        #[serde(with = "crate::federation::serde_bytes_b64")]
        identity_hash: Vec<u8>,
    },
    /// v61.4.0 (CIRISPersist#1244) —
    /// [`crate::federation::BlackholeRules::blackhole_record_hit`]. Result
    /// rides `Unit`. APPEND-ONLY (Growth).
    BlackholeRecordHit {
        /// The 16-byte Reticulum identity hash.
        #[serde(with = "crate::federation::serde_bytes_b64")]
        identity_hash: Vec<u8>,
    },
    /// v61.4.0 (CIRISPersist#1244) —
    /// [`crate::federation::BlackholeRules::blackhole_prune_expired`]. Result
    /// rides `U64`. APPEND-ONLY (Growth).
    BlackholePruneExpired {
        /// Rules whose `until` is before this instant are dropped.
        now: chrono::DateTime<chrono::Utc>,
    },
    /// v61.4.0 (CIRISPersist#1244) —
    /// [`crate::derived::DerivedSchema::put_edge_detection_event`]. Result
    /// rides `Unit`. APPEND-ONLY (Growth).
    PutEdgeDetectionEvent {
        /// The detection row, as the detector signed it.
        event: crate::derived::EdgeDetectionEvent,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, the rooting view) —
    /// [`FederationDirectory::list_attestations_referencing`]: the referencing rows `trust_root::live_conferrals` walks (Edge `bundle_gate::pipeline_blessing`). Result rides
    /// `AttestationRows`. APPEND-ONLY (Growth).
    ListAttestationsReferencing {
        /// `target_attestation_id`.
        target_attestation_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, the rooting view) —
    /// [`FederationDirectory::get_attestation`]: one row by id. Result rides
    /// `Attestation`. APPEND-ONLY (Growth).
    GetAttestation {
        /// `attestation_id`.
        attestation_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, the rooting view) —
    /// [`FederationDirectory::list_settled_self_roster_proposals`]: `self_roster::genesis_evicted_since` reads it. Result rides
    /// `SelfRosterReceipts`. APPEND-ONLY (Growth).
    ListSettledSelfRosterProposals {
        /// `identity_key_id`.
        identity_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, the rooting view) —
    /// [`FederationDirectory::list_identity_occurrences_for`]: the identity's occurrences (`bridge::live_announcing_rows`). Result rides
    /// `IdentityOccurrences`. APPEND-ONLY (Growth).
    ListIdentityOccurrencesFor {
        /// `identity_key_id`.
        identity_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::get_active_halt`]: an active constitutional halt; through `Unsupported` a halt never latched. Result rides
    /// `ActiveHalt`. APPEND-ONLY (Growth).
    GetActiveHalt {
        /// `family_key_id`.
        family_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::lookup_role_withdrawal`]: the trait default answered `Ok(None)`, so a withdrawn role read as live. Result rides
    /// `RoleWithdrawal`. APPEND-ONLY (Growth).
    LookupRoleWithdrawal {
        /// `role`.
        role: String,
        /// `key_id`.
        key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::lookup_family`]: `trust_root::resolve_family_root` read `Unsupported` as no family. Result rides
    /// `Family`. APPEND-ONLY (Growth).
    LookupFamily {
        /// `family_key_id`.
        family_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::lookup_community`]: the community record. Result rides
    /// `Community`. APPEND-ONLY (Growth).
    LookupCommunity {
        /// `community_key_id`.
        community_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::list_families_for_member`]: `trust_root` read `Unsupported` as no families. Result rides
    /// `Families`. APPEND-ONLY (Growth).
    ListFamiliesForMember {
        /// `member_identity_key_id`.
        member_identity_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::family_roster_signers`]: the family roster's signers. Result rides
    /// `RosterSigners`. APPEND-ONLY (Growth).
    FamilyRosterSigners {
        /// `family_key_id`.
        family_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::community_roster_signers`]: `canonical_community` read `Unsupported` as no founder resignations. Result rides
    /// `RosterSigners`. APPEND-ONLY (Growth).
    CommunityRosterSigners {
        /// `community_key_id`.
        community_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::list_family_membership_revocations_for`]: `canonical_community` skipped them on `Unsupported`. Result rides
    /// `FamilyMembershipRevocations`. APPEND-ONLY (Growth).
    ListFamilyMembershipRevocationsFor {
        /// `family_key_id`.
        family_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::list_family_membership_widenings_for`]: `canonical_community` skipped them on `Unsupported`. Result rides
    /// `FamilyMembershipWidenings`. APPEND-ONLY (Growth).
    ListFamilyMembershipWideningsFor {
        /// `family_key_id`.
        family_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::list_lineage_head_cosigns_for`]: `canonical_community` read `Unsupported` as no cosigns. Result rides
    /// `LineageHeadCosigns`. APPEND-ONLY (Growth).
    ListLineageHeadCosignsFor {
        /// `lineage_key_id`.
        lineage_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::lookup_signed_community`]: the signed community record. Result rides
    /// `SignedCommunity`. APPEND-ONLY (Growth).
    LookupSignedCommunity {
        /// `community_key_id`.
        community_key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::lookup_canonical_withdrawal`]: the trait default answered `Ok(None)`, so `is_canonical_effective` read a withdrawn canonical as live. Result rides
    /// `CanonicalWithdrawal`. APPEND-ONLY (Growth).
    LookupCanonicalWithdrawal {
        /// `key_id`.
        key_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::list_canonical_withdrawals`]: the trait default answered empty. Result rides
    /// `CanonicalWithdrawals`. APPEND-ONLY (Growth).
    ListCanonicalWithdrawals {},
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::vote_window_first_held`]: the reverse-quorum deadline fell back to the actor's own instant on `Unsupported`. Result rides
    /// `OptionalInstant`. APPEND-ONLY (Growth).
    VoteWindowFirstHeld {
        /// `action_id`.
        action_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::list_cosign_aliases`]: `cosign::act_retracted` skipped aliases on `Unsupported`. Result rides
    /// `CosignAliases`. APPEND-ONLY (Growth).
    ListCosignAliases {
        /// `quorum_key`.
        quorum_key: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::cosign_alias`]: a withdraws naming an alias resolved to nothing on `Unsupported`. Result rides
    /// `CosignAlias`. APPEND-ONLY (Growth).
    CosignAlias {
        /// `attestation_id`.
        attestation_id: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::get_accord_decision`]: `roster_head::roster_lag` read `Unsupported` as undecided. Result rides
    /// `AccordDecision`. APPEND-ONLY (Growth).
    GetAccordDecision {
        /// `proposal_digest`.
        proposal_digest: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::list_accord_proposals_by_anchor`]: `roster_head::roster_lag` read `Unsupported` as none. Result rides
    /// `AccordProposals`. APPEND-ONLY (Growth).
    ListAccordProposalsByAnchor {
        /// `action`.
        action: String,
        /// `prior_family_digest`.
        prior_family_digest: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::purge_tombstoned`]: the tombstone admission gate read `Unsupported` as not tombstoned. Result rides
    /// `OptionalString`. APPEND-ONLY (Growth).
    PurgeTombstoned {
        /// `plane`.
        plane: String,
        /// `record_ref`.
        record_ref: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::purge_tombstone_notices`]: the serve-side withheld filter read `Unsupported` as not withheld. Result rides
    /// `WireHashes`. APPEND-ONLY (Growth).
    PurgeTombstoneNotices {
        /// `plane`.
        plane: String,
        /// `record_ref`.
        record_ref: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::list_targeted_by_dimension_prefix`]: `cosign::held_rows_of_act` and `community_dissolved_at` read `Unsupported` as none. Result rides
    /// `AttestationRows`. APPEND-ONLY (Growth).
    ListTargetedByDimensionPrefix {
        /// `cohort_scopes`.
        cohort_scopes: Vec<String>,
        /// `cohort_target`.
        cohort_target: String,
        /// `dimension_prefix`.
        dimension_prefix: String,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::key_grant_held_owner`]: the trait default answered `Ok(None)`, so `check_sealer` skipped the signer-is-author leg. Result rides
    /// `OptionalString`. APPEND-ONLY (Growth).
    KeyGrantHeldOwner {
        /// `axis`.
        axis: crate::federation::key_grant::KeyGrantAxis,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::node_key_id`]: the trait default answered `None`,
    /// which `replicated_row_in_audience` reads as "no audience check". Result
    /// rides `OptionalString`. APPEND-ONLY (Growth).
    NodeKeyId {},
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::withdraws_delegation_depth`]: the host's
    /// configured depth, not the trait default. Result rides `U64`.
    /// APPEND-ONLY (Growth).
    WithdrawsDelegationDepth {},
    /// v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read) —
    /// [`FederationDirectory::hardware_attestation_policy`]: the host's
    /// installed policy, not the default. Result rides
    /// `HardwareAttestationPolicy`. APPEND-ONLY (Growth).
    HardwareAttestationPolicy {},
    /// v62.0.0 (JSON-cut slice D, CC 2.6.1, 2.6.1.12) — **the edition-2
    /// statement door**, [`crate::federation::edition2::ingest::put_statement`]
    /// at tier `federation`, run inside persist's `.so` over persist's own
    /// directory: one `COSE_Sign1` statement as received. An earlier-form
    /// object is refused `earlier_form_object` by the door itself. Result
    /// rides `Edition2StatementOutcome`. APPEND-ONLY (Growth).
    PutEdition2Statement {
        /// The statement's bytes as received.
        statement: Vec<u8>,
        /// The row id the carrier names it by, if any: it must be the one
        /// this node computes (`row_id_mismatch`).
        offered_row_id: Option<[u8; 32]>,
    },
    /// v62.0.0 (JSON-cut slice D) — **the replicated statement door**,
    /// [`crate::federation::edition2::ingest::apply_replicated_statement`]:
    /// one statement a peer delivered under the id it offered. A statement
    /// whose signer's key record is not held is the retryable
    /// `federation_attester_key_unknown` error (the cursor must not advance);
    /// a lost race is `Refused`. Result rides `ReplicatedStatementOutcome`.
    /// APPEND-ONLY (Growth).
    ApplyReplicatedStatement {
        /// The statement's bytes as the peer delivered them.
        statement: Vec<u8>,
        /// The row id the peer offered it as.
        offered_row_id: [u8; 32],
    },
    /// v62.0.0 (JSON-cut slice D) —
    /// [`FederationDirectory::edition2_statements_since`]: the held
    /// statements after `cursor`, in this node's admission order, as
    /// received. Result rides `Edition2StatementPage`. APPEND-ONLY (Growth).
    Edition2StatementsSince {
        /// Resume after this position (`None`: from the first).
        cursor: Option<Edition2Cursor>,
        /// At most this many (the store clamps to its page bound).
        limit: u32,
    },
    /// v62.0.0 (JSON-cut slice D, CC 2.6.1.11, 2.7.8) —
    /// [`crate::federation::edition2::genesis::bundles_in_force`]: the tips of
    /// the held genesis lineage as CIRISVerify places them (two are a fork).
    /// Result rides `BundlesInForce`. APPEND-ONLY (Growth).
    BundlesInForce {},
    /// v61.4.2 (the community mirror of #1244 round 2's family pair) —
    /// [`FederationDirectory::list_community_membership_revocations_for`]:
    /// a room's active roster is record + widenings − revocations, and
    /// through `Unsupported` every call join on an agent install answered
    /// 503. Result rides `CommunityMembershipRevocations`. APPEND-ONLY
    /// (Growth).
    ListCommunityMembershipRevocationsFor {
        /// `community_key_id`.
        community_key_id: String,
    },
    /// v61.4.2 (the community mirror of #1244 round 2's family pair) —
    /// [`FederationDirectory::list_community_membership_widenings_for`]: the
    /// growth half of the room's active roster. Result rides
    /// `CommunityMembershipWidenings`. APPEND-ONLY (Growth).
    ListCommunityMembershipWideningsFor {
        /// `community_key_id`.
        community_key_id: String,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::attestation_insert_local`]; the proxy answered
    /// `Unsupported`. Result rides `AttestationId`. APPEND-ONLY (Growth).
    AttestationInsertLocal {
        /// `input`.
        input: types::LocalAttestationInput,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::attestation_type_census`]; the proxy answered
    /// `Unsupported`. Result rides `AttestationTypeCounts`. APPEND-ONLY (Growth).
    AttestationTypeCensus {},
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::attestation_upsert_local`]; the proxy answered
    /// `Unsupported`. Result rides `AttestationId`. APPEND-ONLY (Growth).
    AttestationUpsertLocal {
        /// `input`.
        input: types::LocalAttestationInput,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::attestations_binding_content`]; the proxy answered
    /// `Unsupported`. Result rides `AttestationRows`. APPEND-ONLY (Growth).
    AttestationsBindingContent {
        /// `content_sha256`.
        content_sha256: String,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::attestations_binding_content_with_placements`]; the proxy answered
    /// `Unsupported`. Result rides `AttestationRows`. APPEND-ONLY (Growth).
    AttestationsBindingContentWithPlacements {
        /// `content_sha256`.
        content_sha256: String,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::clear_active_halt`]; the proxy answered
    /// `Unsupported`. Result rides `Unit`. APPEND-ONLY (Growth).
    ClearActiveHalt {
        /// `family_key_id`.
        family_key_id: String,
        /// `active_halt_id`.
        active_halt_id: String,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::communities_containing`]; the proxy answered
    /// `Unsupported`. Result rides `Communities`. APPEND-ONLY (Growth).
    CommunitiesContaining {
        /// `cell_id`.
        cell_id: String,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::dag_manifests_of_chunk`]; the proxy answered
    /// `Unsupported`. Result rides `ChunkManifests`. APPEND-ONLY (Growth).
    DagManifestsOfChunk {
        /// `chunk_sha256`.
        chunk_sha256: [u8; 32],
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::enter_mesh`]; the proxy answered
    /// `Unsupported`. Result rides `MeshCrossing`. APPEND-ONLY (Growth).
    EnterMesh {
        /// `attestation_id`.
        attestation_id: String,
        /// `ci`.
        ci: crate::federation::ContextualIntegrity,
        /// `custody`.
        custody: crate::federation::TierPromotionCustody,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::get_accord_proposal`]; the proxy answered
    /// `Unsupported`. Result rides `AccordProposal`. APPEND-ONLY (Growth).
    GetAccordProposal {
        /// `proposal_digest`.
        proposal_digest: String,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::list_accord_participations`]; the proxy answered
    /// `Unsupported`. Result rides `AccordParticipations`. APPEND-ONLY (Growth).
    ListAccordParticipations {
        /// `proposal_digest`.
        proposal_digest: String,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::list_attestations_by_dimension_citing`]; the proxy answered
    /// `Unsupported`. Result rides `AttestationRows`. APPEND-ONLY (Growth).
    ListAttestationsByDimensionCiting {
        /// `attesting_key_id`.
        attesting_key_id: String,
        /// `dimension`.
        dimension: String,
        /// `evidence_ref`.
        evidence_ref: String,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::list_communities_for_member`]; the proxy answered
    /// `Unsupported`. Result rides `Communities`. APPEND-ONLY (Growth).
    ListCommunitiesForMember {
        /// `member_identity_key_id`.
        member_identity_key_id: String,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::list_location_proofs_for`]; the proxy answered
    /// `Unsupported`. Result rides `LocationProofs`. APPEND-ONLY (Growth).
    ListLocationProofsFor {
        /// `subject_key_id`.
        subject_key_id: String,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::lookup_keys_for_identity`]; the proxy answered
    /// `Unsupported`. Result rides `KeyRecords`. APPEND-ONLY (Growth).
    LookupKeysForIdentity {
        /// `identity_ref`.
        identity_ref: String,
    },
    /// v61.4.2 (the capsule stub sweep) — the former `FederationDirectory::put_accord_decision`.
    /// v62.0.0 (CC rc20): RETIRED with the accord live-quorum records; the
    /// arm refuses `Unsupported` and reads nothing. APPEND-ONLY (Growth).
    PutAccordDecision {
        /// `decision`.
        decision: accord_quorum::AccordDecision,
    },
    /// v61.4.2 (the capsule stub sweep) — the former `FederationDirectory::put_accord_participation`.
    /// v62.0.0 (CC rc20): RETIRED with the accord live-quorum records; the
    /// arm refuses `Unsupported` and reads nothing. APPEND-ONLY (Growth).
    PutAccordParticipation {
        /// `participation`.
        participation: accord_quorum::AccordParticipation,
        /// `standing_roster`.
        standing_roster: Vec<ciris_verify_core::threshold::ThresholdMember>,
    },
    /// v61.4.2 (the capsule stub sweep) — the former `FederationDirectory::put_accord_proposal`.
    /// v62.0.0 (CC rc20): RETIRED with the accord live-quorum records; the
    /// arm refuses `Unsupported` and reads nothing. APPEND-ONLY (Growth).
    PutAccordProposal {
        /// `proposal`.
        proposal: accord_quorum::AccordProposal,
        /// `authority_signature`.
        authority_signature: Option<serde_json::Value>,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::put_community_membership_revocation`]; the proxy answered
    /// `Unsupported`. Result rides `Unit`. APPEND-ONLY (Growth).
    PutCommunityMembershipRevocation {
        /// `revocation`.
        revocation: SignedCommunityMembershipRevocation,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::put_community_membership_widening`]; the proxy answered
    /// `Unsupported`. Result rides `Unit`. APPEND-ONLY (Growth).
    PutCommunityMembershipWidening {
        /// `widening`.
        widening: crate::federation::SignedCommunityMembershipWidening,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::put_family_membership_revocation`]; the proxy answered
    /// `Unsupported`. Result rides `Unit`. APPEND-ONLY (Growth).
    PutFamilyMembershipRevocation {
        /// `revocation`.
        revocation: SignedFamilyMembershipRevocation,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::put_family_membership_widening`]; the proxy answered
    /// `Unsupported`. Result rides `Unit`. APPEND-ONLY (Growth).
    PutFamilyMembershipWidening {
        /// `widening`.
        widening: crate::federation::SignedFamilyMembershipWidening,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::set_active_halt`]; the proxy answered
    /// `Unsupported`. Result rides `Unit`. APPEND-ONLY (Growth).
    SetActiveHalt {
        /// `family_key_id`.
        family_key_id: String,
        /// `active_halt_id`.
        active_halt_id: String,
        /// v62.0.0 (HALT-235) — the halt latch as JSON. Defaulted, so a
        /// consumer that sends the earlier two fields still decodes (the op
        /// enum has no `deny_unknown_fields`, so an older persist ignores it).
        #[serde(default)]
        latch_json: Option<String>,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::set_consent_role`]; the proxy answered
    /// `Unsupported`. Result rides `Unit`. APPEND-ONLY (Growth).
    SetConsentRole {
        /// `key_id`.
        key_id: String,
        /// `consent_role`.
        consent_role: Option<String>,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::withdraw_location_proof`]; the proxy answered
    /// `Unsupported`. Result rides `Unit`. APPEND-ONLY (Growth).
    WithdrawLocationProof {
        /// `proof`.
        proof: SignedLocationProof,
    },
    /// v61.4.2 (the capsule stub sweep) — [`FederationDirectory::list_live_consent_grants_by`]; the proxy answered
    /// `Unsupported`. Result rides `AttestationRows`. APPEND-ONLY (Growth).
    ListLiveConsentGrantsBy {
        /// `node_key_id`.
        node_key_id: String,
    },
    /// v62.0.0 (round 3, L1) — [`FederationDirectory::list_settled_edition2_roster_proposals`]:
    /// the edition-2 twin of `ListSettledSelfRosterProposals` (#1244 round 2,
    /// the rooting view). A producer names the latest landed roster row as
    /// its `refs.head` from it (`current_roster_heads`), and through the
    /// inherited `Unsupported` it read "nothing landed". Result rides
    /// `SelfRosterReceipts`. APPEND-ONLY (Growth).
    ListSettledEdition2RosterProposals {
        /// `identity_key_id`.
        identity_key_id: String,
    },
    /// v62.0.0 (round 3, O1 fix 5) — [`FederationDirectory::edition2_roster_proposal`]:
    /// one receipt of the same edition-2 rooting view, by row id. The
    /// roster fold reads whether a named row LANDED from it
    /// (`self_roster::roster_at_heads`), as does `genesis_evicted_at`.
    /// Through the inherited `Unsupported` it read "not landed". Result
    /// rides `SelfRosterReceipts` (zero or one). APPEND-ONLY (Growth).
    Edition2RosterProposal {
        /// The proposal's row id, hex.
        row_id_hex: String,
    },
    /// v62.0.0 (v62 P8-fix5; CC 2.6.1.9, 2.7.3, 4.4.3.19) —
    /// [`FederationDirectory::held_rows_for`]: the held rows waiting for
    /// `key`'s voice, in any second-signer role (only `role`, when named).
    /// Result rides `HeldRows`. APPEND-ONLY (Growth).
    HeldRowsFor {
        /// The awaited key (identity-ref).
        key: String,
        /// Only this role, when named.
        role: Option<String>,
        /// The held row id to page after.
        after: Option<[u8; 32]>,
        /// At most this many.
        limit: u32,
    },
    /// v62.0.0 (v62 P8-fix5) — [`FederationDirectory::voice_status`]: the
    /// state of a row a voice concerns. Result rides `VoiceOutcome`.
    /// APPEND-ONLY (Growth).
    VoiceStatus {
        /// The row id.
        row_id: [u8; 32],
    },
    /// v62.0.0 (v62 P8-fix5) — [`FederationDirectory::submit_voice`]: a
    /// second signer's voice through the statement door, run inside
    /// persist's `.so`; the row's resulting state. Result rides
    /// `VoiceOutcome`. APPEND-ONLY (Growth).
    SubmitVoice {
        /// The voice statement's bytes.
        statement: Vec<u8>,
    },
    /// v62.0.0 (ceremony gap 4; CC 2.6.1.11, CC 5.3.4) — **the genesis
    /// bundle/2 import door**,
    /// [`crate::federation::edition2::genesis::put_genesis_bundle`], run
    /// inside persist's `.so` over persist's own directory, so every gate
    /// runs on the host's store: one statement list (bundle voices and the
    /// rows they name, each as received) read by CIRISVerify's bundle reader,
    /// and `anchor` for a first bundle not already held (`None` roots nothing
    /// new). An earlier-form object is refused `earlier_form_object` by the
    /// door itself. Result rides `GenesisAdmission`. APPEND-ONLY (Growth).
    PutGenesisBundle {
        /// The bundle voices and the rows they name, each as received.
        statements: Vec<Vec<u8>>,
        /// The anchor for a first bundle not already held.
        anchor: Option<GenesisAnchor>,
    },
    /// v62.0.0 (ceremony gap 2; CC 3.3.6.2, CC 3.4.7) —
    /// [`crate::federation::edition2::transport_rebind::rebind_held_for`]: the
    /// counted re-bind live for a seat of the genesis bundle in force (a
    /// pre-roll gate's question). Result rides `RebindHeld`. APPEND-ONLY
    /// (Growth).
    RebindHeldFor {
        /// The seat's identity-ref.
        seat_identity_ref: String,
    },
    /// v62.0.0 (F0-cp5; RULINGS "composite signatures only") — the
    /// security-critical verify, edition 2:
    /// [`verify_composite_via_directory`](crate::federation::edition2::composite_verify::verify_composite_via_directory)
    /// runs inside persist's `.so` (the reason `VerifyHybridViaDirectory`
    /// existed) over ONE composite signature under `identity_ref`'s LIVE
    /// edition-2 key at `at_ms`. Result rides `CompositeVerify`. APPEND-ONLY
    /// (Growth).
    VerifyCompositeViaDirectory {
        /// The exact bytes the composite covers.
        message: Vec<u8>,
        /// The signer's edition-2 identity-ref.
        identity_ref: String,
        /// The composite signature's raw bytes.
        composite_sig: Vec<u8>,
        /// The instant the key's liveness is read at (POSIX ms).
        at_ms: u64,
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::edition2_statements_about`],
    /// the first of the edition-2 and fold store READS appended here. Each
    /// trait default answered empty / `None` / `false` through the consumer
    /// proxy, so a free fold a consumer runs over it (`genesis_in_force`,
    /// `held_keys_for_kid`, `bytes_servable`, `is_held_back`, ...) read
    /// "nothing held"; each now crosses to the HOST's store, and the defaults
    /// refuse `Unsupported`. Result rides `Edition2Statements`. APPEND-ONLY
    /// (Growth).
    Edition2StatementsAbout {
        /// The statement family (`key:record`, ...).
        family: String,
        /// The CWT `sub`.
        sub: String,
    },
    /// v62.0.3 — [`FederationDirectory::edition2_rows_authored_in_family`].
    /// Result rides `Edition2RowIds`. APPEND-ONLY (Growth).
    Edition2RowsAuthored {
        /// The statement family.
        family: String,
        /// The payload `author`.
        author: String,
    },
    /// v62.0.3 — [`FederationDirectory::edition2_rows_of_key`]. Result rides
    /// `Edition2RowIds`. APPEND-ONLY (Growth).
    Edition2RowsOfKey {
        /// The key (identity reference).
        key: String,
        /// Strictly after this row id (`None`: from the first).
        after: Option<[u8; 32]>,
        /// At most this many.
        limit: u64,
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::edition2_voices`]. Result
    /// rides `Edition2Statements`. APPEND-ONLY (Growth).
    Edition2Voices {
        /// The row id.
        row_id: [u8; 32],
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::edition2_rows_naming`].
    /// Result rides `Edition2RowIds`. APPEND-ONLY (Growth).
    Edition2RowsNaming {
        /// The named row id.
        named: [u8; 32],
        /// The `refs` role.
        role: String,
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::edition2_objects`]. Result
    /// rides `Edition2Statements`. APPEND-ONLY (Growth).
    Edition2Objects {
        /// The object `typ` (`ceg-genesis-bundle/2`).
        typ: String,
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::edition2_statement`].
    /// Result rides `OptionalBytes`. APPEND-ONLY (Growth).
    Edition2Statement {
        /// The statement id.
        statement_id: [u8; 32],
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::edition2_statement_ids_since`].
    /// Result rides `Edition2StatementIds`. APPEND-ONLY (Growth).
    Edition2StatementIdsSince {
        /// Page after this statement id (`None`: from the first).
        after: Option<[u8; 32]>,
        /// At most this many.
        limit: u32,
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::fold_held`]. Result rides
    /// `FoldHeldReason`. APPEND-ONLY (Growth).
    FoldHeld {
        /// The row id.
        row_id: [u8; 32],
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::fold_held_page`]. Result
    /// rides `FoldHeldReasons`. APPEND-ONLY (Growth).
    FoldHeldPage {
        /// Page after this row id (`None`: from the first).
        after: Option<[u8; 32]>,
        /// At most this many.
        limit: u32,
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::fold_dependents`]. Result
    /// rides `Edition2RowIds`. APPEND-ONLY (Growth).
    FoldDependents {
        /// The read keys.
        read_keys: Vec<String>,
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::fold_state`]. Result rides
    /// `FoldStateOf`. APPEND-ONLY (Growth).
    FoldState {
        /// The row id.
        row_id: [u8; 32],
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::fold_slot_rows`]. Result
    /// rides `Edition2RowIds`. APPEND-ONLY (Growth).
    FoldSlotRows {
        /// The projection slot.
        slot: String,
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::fold_slot_held`]. Result
    /// rides `Bool`. APPEND-ONLY (Growth).
    FoldSlotHeld {
        /// The projection slot.
        slot: String,
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::fold_any_refolding`].
    /// Result rides `Bool`. APPEND-ONLY (Growth).
    FoldAnyRefolding {},
    /// v62.0.0 (PR-fix1; CC 3.2 T8, CC 5.3.4) —
    /// [`peer_rooting`](crate::federation::edition2::peer_rooting::peer_rooting):
    /// is the peer Rooted for the reader node at the signer-stamped instant
    /// `at_ms`. Result rides `PeerRooting`. APPEND-ONLY (Growth).
    PeerRooting {
        /// The reader node's identity-ref (its owner's acceptance edges are
        /// read).
        reader_node: String,
        /// The peer's identity-ref.
        peer_identity_ref: String,
        /// The key the peer speaks with.
        claimed_key: crate::federation::edition2::peer_rooting::ClaimedKeyWire,
        /// The signer-stamped instant judged at (POSIX ms), never the
        /// reader's clock for a stored outcome.
        at_ms: u64,
    },
    /// v62.0.0 (AU-fix2; CC 2.7.11) —
    /// [`FederationDirectory::admission_unit_rows`]: the LIVE
    /// `admission:unit` rows about `sub` at `at_ms` (concluded, in lease, not
    /// withdrawn, signers live persons). The trait default reads the
    /// edition-2 store, which REFUSES through the proxy, so the whole read
    /// crosses. Result rides `AdmissionUnitRows`. APPEND-ONLY (Growth).
    AdmissionUnitRows {
        /// The unit's `canonical:sha256:{hex}`.
        sub: String,
        /// The instant asked (POSIX ms).
        at_ms: u64,
        /// The host owner the standing legs read; `None`: the node's own.
        owner: Option<String>,
    },
    /// v62.0.0 (AU-fix2; CC 2.7.11) —
    /// [`admission_unit_runnable`](crate::federation::edition2::admission_unit::admission_unit_runnable):
    /// may the unit row `row_id` admits run on the HOST's store at `at_ms`
    /// (every leg: concluded, lease, end, persons, standing, receipt). A free
    /// fold persist runs over its own directory. Result rides
    /// `AdmissionUnitAnswer`. APPEND-ONLY (Growth).
    AdmissionUnitRunnable {
        /// The `admission:unit` row id.
        row_id: [u8; 32],
        /// The instant asked (POSIX ms).
        at_ms: u64,
        /// The host owner the standing legs read; `None`: the node's own.
        owner: Option<String>,
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::put_touch_claim_local`]:
    /// the node-local touch (RULINGS: a touch claim is node-local), the
    /// replacement for the retired signed `put_touch_claim` a host called.
    /// Result rides `TouchApplied`. APPEND-ONLY (Growth).
    PutTouchClaimLocal {
        /// The touched target.
        target_key_id: String,
        /// The target's kind.
        target_kind: String,
        /// The instant the target is fresh as of.
        fresh_as_of: chrono::DateTime<chrono::Utc>,
        /// The mandatory cohort scope.
        cohort_scope: String,
    },
    /// v62.0.0 (PX-fix1) — [`FederationDirectory::freshness_floor`]: the
    /// floor this node holds for a target. Result rides `FreshnessFloorOf`.
    /// APPEND-ONLY (Growth).
    FreshnessFloor {
        /// The target.
        target_key_id: String,
        /// The target's kind.
        target_kind: String,
    },
    /// v62.0.0 (RL-fix1, lead ruling (B)) —
    /// [`crate::federation::edition2::ingest::apply_replicated_statement_at_feed`]:
    /// the replicated statement door with the host's feed position, so an
    /// accord row this node cannot judge (no genesis bundle held) advances
    /// the cursor and leaves a watermark. Result rides
    /// `ReplicatedStatementOutcome`. APPEND-ONLY (Growth).
    ApplyReplicatedStatementAtFeed {
        /// The statement's bytes as the peer delivered them.
        statement: Vec<u8>,
        /// The row id the peer offered it as.
        offered_row_id: [u8; 32],
        /// Where the host's feed stands.
        feed: crate::federation::edition2::accord_rescan::FeedPosition,
    },
    /// v62.0.0 (RL-fix1, ruling (B)) —
    /// [`crate::federation::edition2::accord_rescan::rescan_needed`]: the
    /// feeds to re-pull once a genesis bundle is in force. Result rides
    /// `AccordRescans`. APPEND-ONLY (Growth).
    AccordRescanNeeded {},
    /// v62.0.0 (RL-fix1, ruling (B)) —
    /// [`crate::federation::edition2::accord_rescan::ack_rescan`]: the host
    /// re-pulled a feed past its watermark. Result rides `Bool`. APPEND-ONLY
    /// (Growth).
    AckAccordRescan {
        /// The plane the feed carries.
        plane: String,
        /// The peer (or feed) the host pulls from.
        peer: String,
        /// The watermark's first position.
        from_position: String,
    },
    /// v62.0.0 (RL-fix3) —
    /// [`crate::federation::edition2::contact::record_dial_hints`]: a
    /// contact's local, unsigned dial hint. Result rides `Unit`.
    /// APPEND-ONLY (Growth).
    RecordDialHints {
        /// The decoded record.
        hints: crate::federation::edition2::contact::DialHints,
    },
    /// v62.0.0 (RL-fix3) — the dial hint held for `node`. Result rides
    /// `DialHints`. APPEND-ONLY (Growth).
    DialHintsFor {
        /// The node's identity-ref.
        node: String,
    },
    /// v62.0.0 (RL-fix3) — every dial hint held. Result rides
    /// `DialHintsList`. APPEND-ONLY (Growth).
    ListDialHints {},
    /// v62.0.0 (RL-fix3) — remove `node`'s dial hint. Result rides `Bool`.
    /// APPEND-ONLY (Growth).
    RemoveDialHints {
        /// The node's identity-ref.
        node: String,
    },
    /// v62.0.0 (RL-fix3; CC 5.3.3.10 E1) —
    /// [`crate::federation::edition2::contact::admit_pre_seal_answer`].
    /// Result rides `PreSealAdmission`. APPEND-ONLY (Growth).
    AdmitPreSealAnswer {
        /// The dialled node's identity-ref.
        dialled: String,
        /// The node's own key record.
        key_record: Vec<u8>,
        /// The node's own bind, carrying its route and transit key.
        route: Vec<u8>,
    },
    /// v62.0.0 (RL-fix3) —
    /// [`crate::federation::edition2::contact::admit_contact_owner_rows`].
    /// Result rides `ContactOwner`. APPEND-ONLY (Growth).
    AdmitContactOwnerRows {
        /// The node's identity-ref.
        node: String,
        /// The code's identity-ref.
        identity: String,
        /// The owner's own key record.
        owner_key_record: Vec<u8>,
        /// The owner binding's voices.
        binding: Vec<Vec<u8>>,
    },
    /// v62.0.0 (K2-fix20; CC 5.4.6 as ruled for rc22, CC 3.4.13 Q5) —
    /// [`may_publish_federation_rendezvous`](crate::federation::age::may_publish_federation_rendezvous),
    /// run inside persist's `.so`: the producing node's authoring check
    /// before it publishes a federation-scope `rendezvous:route` for
    /// `key_id`. `Unit` when it may; the `scope_minor_rendezvous_at_federation`
    /// refusal rides `TypedErr`. APPEND-ONLY (Growth).
    MayPublishFederationRendezvous {
        /// The person, a key acting for them, or their node.
        key_id: String,
    },
    /// v62.0.0 (RL-fix2c) —
    /// [`crate::federation::edition2::serve::serve_standing`]: what this store
    /// will serve a third party (node key, rooted, withholds the federation
    /// tier). Result rides `ServeStanding`. APPEND-ONLY (Growth).
    ServeStanding {},
    /// v62.0.3 — [`FederationDirectory::edition2_rows_open_of_key`]. Result
    /// rides `Edition2RowIds`. APPEND-ONLY (Growth).
    Edition2RowsOpenOfKey {
        /// The key (identity reference).
        key: String,
        /// Strictly after this row id (`None`: from the first).
        after: Option<[u8; 32]>,
        /// At most this many.
        limit: u64,
    },
    /// v62.0.3 — [`FederationDirectory::edition2_rows_addressed_to`]. Result
    /// rides `Edition2RowIds`. APPEND-ONLY (Growth).
    Edition2RowsAddressedTo {
        /// The recipient key (identity reference).
        key: String,
        /// Strictly after this row id (`None`: from the first).
        after: Option<[u8; 32]>,
        /// At most this many.
        limit: u64,
    },
}

/// The mirror of each [`DirectoryOp`]'s return, plus the flattened error.
///
/// One `Ok*` variant per return SHAPE — identical shapes share a variant
/// (all `()` returns collapse to [`DirectoryOpResult::Unit`], both
/// eviction `u64` returns to [`DirectoryOpResult::U64`], and the three
/// `Option<SharedInstanceLease>`-returning ops to
/// [`DirectoryOpResult::SharedLease`]).
///
/// Same append-only discipline as [`DirectoryOp`].
//
// `large_enum_variant` allowed: this is a transient wire type — built,
// serialized to bytes, and dropped within a single op-future. It is
// never held in bulk or in a collection, so the size disparity between
// `Unit`/`U64` and the record-carrying variants is immaterial; boxing
// the payloads would only obscure the 1:1 method-return mapping.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DirectoryOpResult {
    /// Any method failure, flattened from `Error::to_string()`. The
    /// structured [`crate::federation::Error`] does not cross the ABI;
    /// the consumer maps this to a generic error on its side.
    Err(String),
    /// v38.5.0 (#771) — what a `put_attestation` DID.
    ///
    /// `Unit` cannot carry it, and collapsing `AlreadyHeld` into `Unit` here
    /// would reproduce the very defect #771 filed: a classification lost at
    /// a crate boundary, leaving the caller unable to tell idempotent
    /// success from a state change. The ABI version moves with it.
    AttestationOutcome(crate::federation::AttestationOutcome),
    /// The `()` returns: `put_transport_destination`, `put_revocation`,
    /// `put_public_key`, `put_location_proof`, `put_identity_occurrence`,
    /// `put_family`, `put_community`,
    /// `release_shared_instance_lease`.
    Unit,
    /// `lookup_public_key`.
    PublicKey(Option<KeyRecord>),
    /// `list_keys_by_identity_type` (accord holders).
    KeyRecords(Vec<KeyRecord>),
    /// `list_transport_destinations_for`.
    TransportDestinations(Vec<self_at_login::TransportDestination>),
    /// `lookup_shared_instance_lease`, `try_acquire_shared_instance`,
    /// `heartbeat_shared_instance`.
    SharedLease(Option<shared_instance::SharedInstanceLease>),
    /// `peer_metadata_for`.
    PeerMetadata(Option<PeerMetadataRow>),
    /// `list_held_fountain_content`.
    FountainHeld(Vec<FountainHeldMeta>),
    /// `evict_fountain_content_to_tier`,
    /// `evict_fountain_content_hard_delete`.
    U64(u64),
    /// `reachable_under_scope_with_reasons`.
    Reachability(ReachabilityVerdict),
    /// `verify_hybrid_via_directory` — the verify VERDICT is preserved
    /// intact (`Ok(VerifyOutcome)`); an operational `VerifyError` is
    /// flattened to `Err(String)` INSIDE this variant (NOT the top-level
    /// `Err`), so the consumer always distinguishes "verification ran and
    /// produced this outcome" from "verify could not run". A wrong-method
    /// misdispatch is impossible: the whole verify executed in persist's
    /// `.so` against persist's own vtable.
    HybridVerify(Result<crate::verify::hybrid::VerifyOutcome, String>),
    /// `build_delegation_graph`.
    DelegationGraph(crate::federation::topology::DelegationGraph),
    /// `apply_replicated_key_record` (#375) — the upgrade-aware apply
    /// OUTCOME (`Inserted` / `Upgraded` / `Unchanged` / `Superseded` /
    /// `Refused{reason}`). A `Refused` is a *policy* outcome carried HERE,
    /// NOT flattened to the top-level [`DirectoryOpResult::Err`] (which is
    /// reserved for a real backend error that means the apply could not run).
    /// v24.2.0 (CIRISPersist#565): the refusal carries a typed
    /// [`KeyRefusalReason`](crate::federation::register::KeyRefusalReason)
    /// across this boundary — same struct-variant wire shape as the sibling
    /// [`Self::TransportDestinationApplyOutcome`]. APPEND-ONLY.
    ReplicatedKeyOutcome(crate::federation::register::ReplicatedKeyOutcome),
    /// `lookup_identity_for_occurrence` (#397) — the reverse occurrence→identity
    /// row (`None` ⇒ the key is not bound as an occurrence). APPEND-ONLY.
    IdentityOccurrence(Option<IdentityOccurrence>),
    /// `list_signed_identity_occurrences_for` (#418) — the signed-put
    /// occurrences with their signature container, for transport replication.
    /// APPEND-ONLY.
    SignedIdentityOccurrences(Vec<crate::federation::SignedIdentityOccurrence>),
    /// `list_signed_records` (#425) — the uniform per-kind signed read.
    /// APPEND-ONLY.
    SignedReplicatedRecords(Vec<crate::federation::namespace::SignedReplicatedRecord>),
    /// `put_signed_transport_destination` (#443) — the monotonic route apply
    /// OUTCOME (`Inserted` / `Superseded` / `Unchanged` / `Refused{reason}`).
    /// A `Refused` is a *policy* outcome carried HERE, NOT flattened to the
    /// top-level [`DirectoryOpResult::Err`] (which is reserved for gate
    /// failures / real backend errors). APPEND-ONLY.
    TransportDestinationApplyOutcome(self_at_login::TransportDestinationApplyOutcome),
    /// `list_signed_transport_destinations_for` (#443) — the signed-put
    /// routes with their signature container, for transport replication.
    /// APPEND-ONLY.
    SignedTransportDestinations(Vec<self_at_login::SignedTransportDestination>),
    /// `resolve_encryption_keys` (#329) — the revocation-aware current KEX
    /// pubkeys (`None` ⇒ fail-secure exclusion from v2 grants). APPEND-ONLY.
    EncryptionKeys(Option<crate::federation::EncryptionPubkeys>),
    /// `list_identity_occurrence_revocations_for` (#329) — the raw
    /// revocation-plane rows for an identity. APPEND-ONLY.
    IdentityOccurrenceRevocations(Vec<IdentityOccurrenceRevocation>),
    /// `list_scores` (v17.4.0) — one page of scored rows + next cursor.
    /// APPEND-ONLY.
    Scores(crate::read::ScoresPage),
    /// `resolve_scores` (v17.4.0) — the composed verdict (band + n's + open
    /// trace). APPEND-ONLY.
    ComposedVerdict(crate::read::ComposedVerdict),
    /// `list_announced_peers` (v17.8.0, #469) — the live advisory-peer
    /// bookmarks (non-canonical, untrusted, never an authority). APPEND-ONLY.
    AnnouncedPeers(Vec<crate::federation::types::AnnouncedPeer>),
    /// `list_consent_peers` (v21.0.0, #502 E7) — the revocation-folded
    /// `consent_peer_set` peer list, sorted + deduped. APPEND-ONLY.
    ConsentPeers(Vec<String>),
    /// `list_signed_location_proofs_since` (v21.0.0, CIRISPersist#504 FLOOR).
    /// APPEND-ONLY.
    SignedLocationProofs(Vec<crate::federation::ServedLocationProof>),
    /// `list_signed_transport_destinations_since` (v21.1.0,
    /// CIRISPersist#507c). APPEND-ONLY.
    SignedTransportDestinationsSince(Vec<crate::federation::ServedTransportDestination>),
    /// `list_attestations_since` (v21.1.0, CIRISPersist#507c) — federation-
    /// tier-only rows. APPEND-ONLY.
    Attestations(Vec<crate::federation::ServedAttestation>),
    /// `lookup_signed_record_by_content_hash` (v21.1.0, CIRISPersist#507b) —
    /// the re-serialized record bytes, or `None` on a miss/index-mismatch.
    /// APPEND-ONLY.
    OptionalBytes(Option<Vec<u8>>),
    /// `revocations_for` (v31.1.0, CIRISPersist#655). APPEND-ONLY.
    Revocations(Vec<Revocation>),
    /// `list_signed_accord_quorum_evidence_since` (v31.1.0,
    /// CIRISPersist#662). APPEND-ONLY.
    AccordQuorumEvidence(Vec<crate::federation::accord_carriage::AccordQuorumEvidence>),
    /// `apply_replicated_accord_evidence` (v31.1.0, CIRISPersist#662) — what
    /// the RECEIVER's own re-tally found. APPEND-ONLY.
    AccordEvidenceAdmitted(crate::federation::accord_carriage::AccordEvidenceAdmission),
    /// v31.1.0 (CIRISPersist#662, PR #667 round-3) — a TYPED refusal of
    /// replicated accord evidence, carried across the ABI as itself.
    ///
    /// [`DirectoryOpResult::Err`] flattens every failure to a string, which the
    /// proxy rebuilds as `Error::Backend` — so a capsule-backed caller saw
    /// `kind() == "federation_backend"` for a bundle its own node refused to
    /// authorize. That erases the whole distinction
    /// [`Error::AccordEvidenceUnverified`](crate::federation::Error::AccordEvidenceUnverified)
    /// exists to draw: "a peer offered evidence that does not verify here"
    /// (a partition, a stale roster, or a forgery) reads identically to "our
    /// storage broke". One is a carrier decision, the other is an incident, and
    /// a refusal that loses its kind crossing a door is a refusal nobody can
    /// act on. APPEND-ONLY.
    AccordEvidenceRefused {
        /// The content-derived digest of the refused proposal.
        proposal_digest: String,
        /// Why the receiver's own re-derivation failed.
        reason: String,
    },
    /// v36.0.0 (CIRISPersist#674) — the CARRIER-fault refusal of replicated
    /// accord evidence, carried across the ABI as itself for the same reason
    /// as [`DirectoryOpResult::AccordEvidenceRefused`]: the whole point of
    /// [`Error::AccordEvidenceCarrierMalformed`](crate::federation::Error::AccordEvidenceCarrierMalformed)
    /// is that an operator can tell a malformed carrier from a partition,
    /// and a kind that flattens crossing the capsule cannot draw that line.
    /// APPEND-ONLY.
    AccordEvidenceCarrierRefused {
        /// The content-derived digest of the refused proposal.
        proposal_digest: String,
        /// How many participations the bundle carried.
        participations: usize,
        /// How many seats the declared accord roster has.
        roster_seats: usize,
        /// Which structural rule the bundle broke.
        reason: String,
    },
    /// [`DirectoryOp::ListWireHashesSince`] (CIRISPersist#785) — the HELD
    /// hash set page. APPEND-ONLY.
    WireHashes(Vec<String>),
    /// [`DirectoryOp::KnownWireHashContains`] (CIRISPersist#785).
    /// APPEND-ONLY.
    Bool(bool),
    /// [`DirectoryOp::ListKnownWireHashesSince`] (CIRISPersist#785) — the
    /// KNOWN-set page. A DISTINCT variant from [`Self::WireHashes`] on
    /// purpose: the two sets must never be unioned, and giving them one wire
    /// shape would make a swapped dispatch arm type-check. APPEND-ONLY.
    KnownWireHashes(Vec<crate::federation::KnownWireHash>),
    /// [`DirectoryOp::EvictKnownWireHashes`] (CIRISPersist#785) — evicted,
    /// remaining, and how far over bound the floor left it. APPEND-ONLY.
    KnownHashEviction(crate::federation::KnownHashEviction),
    /// v50.0.0 (CIRISPersist#917) — `apply_replicated_attestation` and
    /// `put_attestation_synced`: the typed Attestation-plane outcome. A
    /// `Refused` is a policy outcome carried HERE with its reason, never
    /// flattened to [`Self::Err`]. APPEND-ONLY (Growth).
    ReplicatedAttestationOutcome(
        crate::federation::attestation_apply::ReplicatedAttestationOutcome,
    ),
    /// v50.0.0 (CIRISPersist#928) — `withdraws_admission_depth`: `None` when
    /// nothing was recorded (a pre-V157 row reads as the 16-hop walk).
    /// APPEND-ONLY (Growth).
    WithdrawsAdmissionDepth(Option<u32>),
    /// v51.0.0 (CIRISPersist#938) — `PutLineageHeadCosign`'s typed outcome.
    /// APPEND-ONLY (Growth).
    LineageCosignOutcome(crate::federation::lineage_witness::LineageCosignOutcome),
    /// v59.1.2 (CIRISPersist#1162) — `execute_attestation_query`: the rows in
    /// the query's order (at most `limit + 1`), the envelope bytes decoded and
    /// the backend that ran it. APPEND-ONLY (Growth).
    AttestationQueryRows(crate::federation::attestation_query::QueryRows),
    /// v59.1.2 (CIRISPersist#1162) — a plain `Vec<Attestation>` read
    /// (`list_composers_referencing_any`). Distinct from
    /// [`Self::Attestations`], which carries `Served*` rows. APPEND-ONLY
    /// (Growth).
    AttestationRows(Vec<Attestation>),
    /// v59.1.2 (CIRISPersist#1162) —
    /// `list_identity_occurrence_history_by_occurrence`. APPEND-ONLY (Growth).
    OccurrenceHistory(Vec<crate::federation::OccurrenceAssertion>),
    /// v59.1.2 (CIRISPersist#1162) —
    /// `list_identity_occurrences_by_occurrence_key`. APPEND-ONLY (Growth).
    IdentityOccurrences(Vec<IdentityOccurrence>),
    /// v61.1.0 (CIRISPersist#1190) — `list_attestations_since_by_prefixes`.
    /// APPEND-ONLY (Growth).
    ServedAttestationPage(
        crate::federation::types::ServePage<crate::federation::types::ServedAttestation>,
    ),
    /// v61.1.0 (CIRISPersist#1163) — `list_owner_bindings_since`.
    /// APPEND-ONLY (Growth).
    OwnerBindingPage(
        crate::federation::types::ServePage<crate::federation::types::OwnerBindingChange>,
    ),
    /// v61.4.0 (CIRISPersist#1244) — `blackhole_list`. APPEND-ONLY (Growth).
    BlackholeRecords(Vec<crate::federation::BlackholeRecord>),
    /// v62.8.0 -- `manifest_blob`: whether the blob is held, and its bytes
    /// (empty where not held). APPEND-ONLY (Growth).
    ManifestBlobBytes {
        /// The blob is held.
        held: bool,
        /// Its bytes.
        #[serde(with = "crate::federation::serde_bytes_b64")]
        bytes: Vec<u8>,
    },
    /// v61.4.0 (CIRISPersist#1244 round 2) — `get_attestation`. APPEND-ONLY (Growth).
    Attestation(Option<Attestation>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `list_settled_self_roster_proposals`. APPEND-ONLY (Growth).
    SelfRosterReceipts(Vec<crate::federation::self_roster::SelfRosterReceipt>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `get_active_halt`. APPEND-ONLY (Growth).
    ActiveHalt(Option<accord_quorum::ActiveHalt>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `lookup_role_withdrawal`. APPEND-ONLY (Growth).
    RoleWithdrawal(Option<crate::federation::admission::RoleWithdrawal>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `lookup_family`. APPEND-ONLY (Growth).
    Family(Option<Family>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `lookup_community`. APPEND-ONLY (Growth).
    Community(Option<Community>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `list_families_for_member`. APPEND-ONLY (Growth).
    Families(Vec<Family>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `family_roster_signers`, `community_roster_signers`. APPEND-ONLY (Growth).
    RosterSigners(types::CommunityRosterSigners),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `list_family_membership_revocations_for`. APPEND-ONLY (Growth).
    FamilyMembershipRevocations(Vec<FamilyMembershipRevocation>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `list_family_membership_widenings_for`. APPEND-ONLY (Growth).
    FamilyMembershipWidenings(Vec<types::FamilyMembershipWidening>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `list_lineage_head_cosigns_for`. APPEND-ONLY (Growth).
    LineageHeadCosigns(Vec<crate::federation::lineage_witness::LineageHeadCosign>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `lookup_signed_community`. APPEND-ONLY (Growth).
    SignedCommunity(Option<SignedCommunity>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `lookup_canonical_withdrawal`. APPEND-ONLY (Growth).
    CanonicalWithdrawal(Option<crate::federation::admission::CanonicalWithdrawal>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `list_canonical_withdrawals`. APPEND-ONLY (Growth).
    CanonicalWithdrawals(Vec<crate::federation::admission::CanonicalWithdrawal>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `vote_window_first_held`. APPEND-ONLY (Growth).
    OptionalInstant(Option<chrono::DateTime<chrono::Utc>>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `list_cosign_aliases`. APPEND-ONLY (Growth).
    CosignAliases(Vec<(String, String)>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `cosign_alias`. APPEND-ONLY (Growth).
    CosignAlias(Option<(String, String)>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `get_accord_decision`. APPEND-ONLY (Growth).
    AccordDecision(Option<accord_quorum::StoredDecision>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `list_accord_proposals_by_anchor`. APPEND-ONLY (Growth).
    AccordProposals(Vec<accord_quorum::StoredProposal>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `purge_tombstoned`, `key_grant_held_owner`, `node_key_id`. APPEND-ONLY (Growth).
    OptionalString(Option<String>),
    /// v61.4.0 (CIRISPersist#1244 round 2) — `hardware_attestation_policy`. APPEND-ONLY (Growth).
    HardwareAttestationPolicy(crate::federation::HardwareAttestationPolicy),
    /// v62.0.0 (JSON-cut slice D) — what `PutEdition2Statement` did.
    /// APPEND-ONLY (Growth).
    Edition2StatementOutcome(Edition2StatementOutcome),
    /// v62.0.0 (JSON-cut slice D) — `ApplyReplicatedStatement`'s typed
    /// outcome: a `Refused` is a policy outcome carried HERE, never flattened
    /// to [`Self::Err`]. APPEND-ONLY (Growth).
    ReplicatedStatementOutcome(Edition2ReplicatedOutcome),
    /// v62.0.0 (JSON-cut slice D) — `edition2_statements_since`.
    /// APPEND-ONLY (Growth).
    Edition2StatementPage(Vec<Edition2ServedStatement>),
    /// v62.0.0 (JSON-cut slice D) — `bundles_in_force`. APPEND-ONLY (Growth).
    BundlesInForce(Vec<Edition2BundleInForce>),
    /// v62.0.0 (CC 2.7) — **a method failure with its reading**: the
    /// error's stable `kind()` token, its [`Error::is_wait`] answer and its
    /// text ([`CapsuleError`]). Every op whose method answers a
    /// [`crate::federation::Error`] fails with this; [`Self::Err`] stays for
    /// the failures that carry no federation kind (an op that does not parse,
    /// a host that offers no blackhole or detection surface, the derived
    /// detection door). The consumer's proxy rebuilds it as
    /// [`Error::Relayed`] (a relayed `federation_backend` as
    /// [`Error::Backend`] itself), so a retryable ordering gap no longer
    /// reaches a capsule host as a database outage. APPENDED, but an existing
    /// op can now answer it, so a consumer built against 13 fails to decode
    /// it: [`DIRECTORY_ABI_VERSION`] 13 → 14.
    TypedErr(CapsuleError),
    /// v61.4.2 — `list_community_membership_revocations_for`. APPEND-ONLY (Growth).
    CommunityMembershipRevocations(Vec<CommunityMembershipRevocation>),
    /// v61.4.2 — `list_community_membership_widenings_for`. APPEND-ONLY (Growth).
    CommunityMembershipWidenings(Vec<types::CommunityMembershipWidening>),
    /// v61.4.2 (the capsule stub sweep) — `communities_containing`, `list_communities_for_member`. APPEND-ONLY (Growth).
    Communities(Vec<Community>),
    /// v61.4.2 (the capsule stub sweep) — `attestation_insert_local`, `attestation_upsert_local`: the row id. APPEND-ONLY (Growth).
    AttestationId(String),
    /// v61.4.2 (the capsule stub sweep) — `attestation_type_census`. APPEND-ONLY (Growth).
    AttestationTypeCounts(Vec<crate::federation::row_type::AttestationTypeCount>),
    /// v61.4.2 (the capsule stub sweep) — `dag_manifests_of_chunk`. APPEND-ONLY (Growth).
    ChunkManifests(Vec<[u8; 32]>),
    /// v61.4.2 (the capsule stub sweep) — `enter_mesh`. APPEND-ONLY (Growth).
    MeshCrossing(crate::federation::MeshCrossingOutcome),
    /// v61.4.2 (the capsule stub sweep) — `get_accord_proposal`. APPEND-ONLY (Growth).
    AccordProposal(Option<accord_quorum::StoredProposal>),
    /// v61.4.2 (the capsule stub sweep) — `list_accord_participations`. APPEND-ONLY (Growth).
    AccordParticipations(Vec<accord_quorum::StoredParticipation>),
    /// v61.4.2 (the capsule stub sweep) — `list_location_proofs_for`. APPEND-ONLY (Growth).
    LocationProofs(Vec<LocationProof>),
    /// v61.4.2 (the capsule stub sweep) — `supersede_group_row`: the new version. APPEND-ONLY (Growth).
    GroupRowVersion(u32),
    /// v62.0.0 (v62 P8-fix5) — `held_rows_for`. APPEND-ONLY (Growth).
    HeldRows(Vec<crate::federation::edition2::second_signer_voice::HeldRow>),
    /// v62.0.0 (v62 P8-fix5) — `voice_status` / `submit_voice`. APPEND-ONLY
    /// (Growth).
    VoiceOutcome(crate::federation::edition2::second_signer_voice::VoiceOutcome),
    /// v62.0.0 (ceremony gap 4) — what `PutGenesisBundle` did. APPEND-ONLY
    /// (Growth).
    GenesisAdmission(Edition2GenesisAdmission),
    /// v62.0.0 (ceremony gap 2) — `edition2::transport_rebind::rebind_held_for`.
    /// APPEND-ONLY (Growth).
    RebindHeld(Option<Edition2HeldRebind>),
    /// v62.0.0 (F0-cp5) — `VerifyCompositeViaDirectory`: the verify VERDICT,
    /// intact. `Ok` is the signer's identity-ref; a refusal rides INSIDE this
    /// variant with its token and whether it is a wait. A failed directory
    /// read is the top-level `TypedErr` (verify could not run). APPEND-ONLY
    /// (Growth).
    CompositeVerify(Result<String, CompositeVerifyRefusal>),
    /// v62.0.0 (PX-fix1) — `edition2_statements_about`, `edition2_voices`,
    /// `edition2_objects`: statements as received. APPEND-ONLY (Growth).
    Edition2Statements(Vec<Vec<u8>>),
    /// v62.0.0 (PX-fix1) — `edition2_rows_naming`, `fold_dependents`,
    /// `fold_slot_rows`: node-computed row ids. APPEND-ONLY (Growth).
    Edition2RowIds(Vec<[u8; 32]>),
    /// v62.0.0 (PX-fix1) — `edition2_statement_ids_since` (lowercase hex).
    /// APPEND-ONLY (Growth).
    Edition2StatementIds(Vec<String>),
    /// v62.0.0 (PX-fix1) — `fold_held`. APPEND-ONLY (Growth).
    FoldHeldReason(Option<Edition2HeldReason>),
    /// v62.0.0 (PX-fix1) — `fold_held_page`. APPEND-ONLY (Growth).
    FoldHeldReasons(Vec<Edition2HeldReason>),
    /// v62.0.0 (PX-fix1) — `fold_state`. APPEND-ONLY (Growth).
    FoldStateOf(Option<Edition2FoldState>),
    /// v62.0.0 (PR-fix1) — `PeerRooting`: the peer verdict, intact (a
    /// `not_rooted` or `cannot_tell_yet` answer rides inside it). A failed
    /// directory read is the top-level `TypedErr`. APPEND-ONLY (Growth).
    PeerRooting(crate::federation::edition2::peer_rooting::PeerRooting),
    /// v62.0.0 (AU-fix2) — `admission_unit_rows`. APPEND-ONLY (Growth).
    AdmissionUnitRows(Vec<crate::federation::edition2::admission_unit::AdmissionUnitRow>),
    /// v62.0.0 (AU-fix2) — `AdmissionUnitRunnable`: the host's answer.
    /// APPEND-ONLY (Growth).
    AdmissionUnitAnswer(AdmissionUnitAnswerWire),
    /// v62.0.0 (PX-fix1) — `put_touch_claim_local`. APPEND-ONLY (Growth).
    TouchApplied(crate::federation::freshness::TouchApplyOutcome),
    /// v62.0.0 (PX-fix1) — `freshness_floor`. APPEND-ONLY (Growth).
    FreshnessFloorOf(Option<types::FreshnessFloor>),
    /// v62.0.0 (RL-fix1, ruling (B)) — `AccordRescanNeeded`. APPEND-ONLY
    /// (Growth).
    AccordRescans(Vec<crate::federation::edition2::accord_rescan::AccordRescan>),
    /// v62.0.0 (RL-fix3) — `DialHintsFor`. APPEND-ONLY (Growth).
    DialHints(Option<crate::federation::edition2::contact::DialHints>),
    /// v62.0.0 (RL-fix3) — `ListDialHints`. APPEND-ONLY (Growth).
    DialHintsList(Vec<crate::federation::edition2::contact::DialHints>),
    /// v62.0.0 (RL-fix3) — `AdmitPreSealAnswer`. APPEND-ONLY (Growth).
    PreSealAdmission(Edition2PreSealAdmission),
    /// v62.0.0 (RL-fix3) — `AdmitContactOwnerRows`. APPEND-ONLY (Growth).
    ContactOwner(Edition2ContactOwner),
    /// v62.0.0 (RL-fix2c) — `ServeStanding`. APPEND-ONLY (Growth).
    ServeStanding(crate::federation::edition2::serve::ServeStanding),
}

/// v62.0.0 (AU-fix2; CC 2.7.11) — the host's answer for one
/// `admission:unit` row
/// ([`AdmissionAnswer`](crate::federation::edition2::admission_unit::AdmissionAnswer))
/// as it crosses the capsule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionUnitAnswerWire {
    /// May the unit run?
    pub runnable: bool,
    /// The failing leg's token (`None` when runnable).
    pub token: Option<String>,
    /// The failing leg's detail (`None` when runnable).
    pub detail: Option<String>,
    /// The Transparency Service whose receipt verified (runnable only).
    pub service: Option<String>,
    /// The voice the receipt registered, hex (runnable only).
    pub statement_id: Option<String>,
    /// The row the answer read, if any.
    pub row: Option<crate::federation::edition2::admission_unit::AdmissionUnitRow>,
}

impl AdmissionUnitAnswerWire {
    /// The wire form of `a`.
    #[must_use]
    pub fn of(a: &crate::federation::edition2::admission_unit::AdmissionAnswer) -> Self {
        use crate::federation::edition2::admission_unit::AdmissionAnswer;
        let (service, statement_id) = match a {
            AdmissionAnswer::Runnable {
                service,
                statement_id,
                ..
            } => (Some(service.clone()), Some(hex::encode(statement_id))),
            AdmissionAnswer::NotRunnable { .. } => (None, None),
        };
        Self {
            runnable: a.is_runnable(),
            token: a.token().map(str::to_owned),
            detail: a.detail().map(str::to_owned),
            service,
            statement_id,
            row: a.row().cloned(),
        }
    }
}

/// v62.0.0 (F0-cp5) — a refusal of
/// [`verify_composite_via_directory`](crate::federation::edition2::composite_verify::verify_composite_via_directory)
/// across the capsule: its stable token
/// (`verify_component_signature`, `verify_unknown_key`, …), whether the same
/// call may succeed later (a record that waits, an instant not yet covered),
/// and the message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeVerifyRefusal {
    /// The refusal's stable token.
    pub token: String,
    /// A wait, not a final refusal.
    pub retryable: bool,
    /// The refusal's message (leads with the token).
    pub detail: String,
}

/// v62.0.0 (CC 2.7) — a failed op's error as it crosses the capsule: what
/// [`DirectoryOpResult::TypedErr`] carries. Built by [`op_err`] /
/// [`op_err_typed`] on the host side; [`CapsuleError::into_error`] on the
/// consumer side. Its own shape is pinned by [`DIRECTORY_ABI_VERSION`] (the
/// digest gate reads enum bodies only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleError {
    /// The host error's stable [`Error::kind`] token.
    pub kind: String,
    /// The host's [`Error::is_wait`]: `true` for an ordering gap a re-offer
    /// can turn into an admission.
    pub wait: bool,
    /// The host error's text, exactly as the pre-v62 `Err(String)` carried
    /// it (or [`typed_error_string`] on the ops that already used it).
    pub message: String,
}

/// The kinds a consumer interns, at most: the host's kind tokens are a
/// closed set (one per [`Error`] arm plus the refusal tokens some arms
/// carry), so this bound is never reached by a conformant host; a host that
/// sends more is answered `federation_backend` rather than growing the
/// consumer's memory.
const MAX_RELAYED_KINDS: usize = 1024;

/// The `&'static str` for a relayed kind token, interned once per distinct
/// token. A token that is not lowercase snake case of at most 96 bytes, or
/// past [`MAX_RELAYED_KINDS`], is `federation_backend`.
fn intern_relayed_kind(kind: &str) -> &'static str {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static KINDS: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    const FALLBACK: &str = "federation_backend";
    let well_formed = !kind.is_empty()
        && kind.len() <= 96
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !well_formed {
        return FALLBACK;
    }
    let set = KINDS.get_or_init(|| Mutex::new(HashSet::new()));
    let mut held = match set.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(&k) = held.get(kind) {
        return k;
    }
    if held.len() >= MAX_RELAYED_KINDS {
        return FALLBACK;
    }
    let leaked: &'static str = Box::leak(kind.to_owned().into_boxed_str());
    held.insert(leaked);
    leaked
}

impl CapsuleError {
    /// The host side: `e` with its kind, its wait and its text.
    #[must_use]
    pub fn of(e: &Error) -> Self {
        Self {
            kind: e.kind().to_owned(),
            wait: e.is_wait(),
            message: e.to_string(),
        }
    }

    /// The consumer side: the error the proxy answers. A relayed
    /// `federation_backend` is [`Error::Backend`] with the host's text,
    /// byte-identical to the pre-v62 flattening (so [`Error::is_duplicate_key`]
    /// and every other reader of that arm read it as before); every other
    /// kind is [`Error::Relayed`], whose `kind()` and `is_wait()` are the
    /// host's.
    #[must_use]
    pub fn into_error(self) -> Error {
        if self.kind == "federation_backend" {
            return Error::Backend(self.message);
        }
        Error::Relayed {
            kind: intern_relayed_kind(&self.kind),
            wait: self.wait,
            message: self.message,
        }
    }
}

impl DirectoryOpResult {
    /// v62.0.0 — the pre-v62 reading of a failure: a
    /// [`Self::TypedErr`] becomes [`Self::Err`] with the same text, anything
    /// else is unchanged. For a consumer that branches on the text only.
    #[must_use]
    pub fn into_flattened(self) -> Self {
        match self {
            Self::TypedErr(t) => Self::Err(t.message),
            other => other,
        }
    }
}

/// v62.0.0 (CC 2.7) — a failed op's answer: [`DirectoryOpResult::TypedErr`]
/// carrying `e`'s kind, its [`Error::is_wait`] and `e.to_string()` (the text
/// the pre-v62 `Err(String)` carried).
#[must_use]
pub fn op_err(e: &Error) -> DirectoryOpResult {
    DirectoryOpResult::TypedErr(CapsuleError::of(e))
}

/// [`op_err`] with [`typed_error_string`] as the text, for the ops that
/// already answered that reading (the edition-2 ops and the earlier-form
/// refusal).
#[must_use]
pub fn op_err_typed(e: &Error) -> DirectoryOpResult {
    DirectoryOpResult::TypedErr(CapsuleError {
        message: typed_error_string(e),
        ..CapsuleError::of(e)
    })
}

// ── v62.0.0 (JSON-cut slice D) — the edition-2 payload types ────────────
//
// The edition-2 store's own types (`RowId`, `StatementCursor`,
// `ServedStatement`, `BundleInForce`, `StatementOutcome`) carry no serde
// derive; these are their wire mirrors, converted at the dispatch arm. Each is
// NEW at v62, so it is growth, and its own shape is pinned by
// `DIRECTORY_ABI_VERSION` from here on (the digest gate reads enum bodies
// only).

/// The wire mirror of [`crate::federation::edition2::store::StatementCursor`]:
/// a position in this node's admission order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Edition2Cursor {
    /// The admission position, POSIX µs.
    pub admitted_us: i64,
    /// The statement id.
    pub statement_id: [u8; 32],
}

impl From<crate::federation::edition2::store::StatementCursor> for Edition2Cursor {
    fn from(c: crate::federation::edition2::store::StatementCursor) -> Self {
        Self {
            admitted_us: c.admitted_us,
            statement_id: c.statement_id,
        }
    }
}

impl From<Edition2Cursor> for crate::federation::edition2::store::StatementCursor {
    fn from(c: Edition2Cursor) -> Self {
        Self {
            admitted_us: c.admitted_us,
            statement_id: c.statement_id,
        }
    }
}

/// The wire mirror of [`crate::federation::edition2::store::ServedStatement`]:
/// one held statement as received (CC 2.6.1.2), with its position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edition2ServedStatement {
    /// Pass the last one served back as the cursor.
    pub cursor: Edition2Cursor,
    /// The statement's bytes as received.
    pub bytes: Vec<u8>,
}

impl From<crate::federation::edition2::store::ServedStatement> for Edition2ServedStatement {
    fn from(s: crate::federation::edition2::store::ServedStatement) -> Self {
        Self {
            cursor: s.cursor.into(),
            bytes: s.bytes,
        }
    }
}

/// The wire mirror of [`crate::federation::edition2::ingest::StatementOutcome`]:
/// where the edition-2 door kept a statement. `row_id` is the id THIS node
/// computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Edition2StatementOutcome {
    /// A key-plane row (`key:record`, `key:revocation`).
    KeyPlane {
        /// The row id.
        row_id: [u8; 32],
        /// Was it new.
        new: bool,
    },
    /// A further voice of a row already held.
    Voice {
        /// The row id.
        row_id: [u8; 32],
        /// Was the statement new.
        new: bool,
    },
    /// A row admitted through the attestation gates.
    Row {
        /// The row id.
        row_id: [u8; 32],
        /// Was the statement new.
        new: bool,
    },
    /// v62.0.0 (T1) — a counted row short of its count: the statement is
    /// held, the row waits for its voices. APPENDED.
    Pending {
        /// The row id.
        row_id: [u8; 32],
        /// Was the statement new.
        new: bool,
    },
    /// v62.0.3 (CC 3.1.3.4) — not kept: an erased row offered again.
    /// APPENDED.
    Dropped {
        /// The row id.
        row_id: [u8; 32],
        /// Always false.
        new: bool,
    },
}

impl From<crate::federation::edition2::ingest::StatementOutcome> for Edition2StatementOutcome {
    fn from(o: crate::federation::edition2::ingest::StatementOutcome) -> Self {
        use crate::federation::edition2::ingest::StatementOutcome as S;
        match o {
            S::KeyPlane { row_id, new } => Self::KeyPlane {
                row_id: row_id.0,
                new,
            },
            S::Voice { row_id, new } => Self::Voice {
                row_id: row_id.0,
                new,
            },
            S::Row { row_id, new } => Self::Row {
                row_id: row_id.0,
                new,
            },
            S::Pending { row_id, new } => Self::Pending {
                row_id: row_id.0,
                new,
            },
            S::Dropped { row_id, new } => Self::Dropped {
                row_id: row_id.0,
                new,
            },
        }
    }
}

/// The wire mirror of
/// [`crate::federation::edition2::ingest::ReplicatedStatementOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Edition2ReplicatedOutcome {
    /// New here and kept.
    Admitted(Edition2StatementOutcome),
    /// Already held byte for byte: nothing changed.
    Unchanged(Edition2StatementOutcome),
    /// Not kept; the store is untouched. Advances the sender's cursor.
    Refused {
        /// Which branch refused.
        reason: crate::federation::attestation_apply::AttestationRefusalReason,
    },
}

impl From<crate::federation::edition2::ingest::ReplicatedStatementOutcome>
    for Edition2ReplicatedOutcome
{
    fn from(o: crate::federation::edition2::ingest::ReplicatedStatementOutcome) -> Self {
        use crate::federation::edition2::ingest::ReplicatedStatementOutcome as R;
        match o {
            R::Admitted(s) => Self::Admitted(s.into()),
            R::Unchanged(s) => Self::Unchanged(s.into()),
            R::Refused { reason } => Self::Refused { reason },
        }
    }
}

/// v62.0.0 (RL-fix3) — the wire mirror of
/// [`crate::federation::edition2::contact::PreSealAdmission`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edition2PreSealAdmission {
    /// The node's key record at the replicated door.
    pub key_record: Edition2ReplicatedOutcome,
    /// The node's bind at the replicated door.
    pub route: Edition2ReplicatedOutcome,
    /// v62.0.3 — the bind is held as a route carrying a transit key (was
    /// `transit_ready`; which route is in force is the Kernel's).
    pub route_held: bool,
}

impl From<crate::federation::edition2::contact::PreSealAdmission> for Edition2PreSealAdmission {
    fn from(a: crate::federation::edition2::contact::PreSealAdmission) -> Self {
        Self {
            key_record: a.key_record.into(),
            route: a.route.into(),
            route_held: a.route_held,
        }
    }
}

/// v62.0.0 (RL-fix3) — the wire mirror of
/// [`crate::federation::edition2::contact::ContactOwner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edition2ContactOwner {
    /// The outcomes, the owner's key record first.
    pub outcomes: Vec<Edition2ReplicatedOutcome>,
    /// The Kernel's owner reading names the code's identity as the node's
    /// one owner (the Kernel's answer, not persist's).
    pub owner_resolved: bool,
}

impl From<crate::federation::edition2::contact::ContactOwner> for Edition2ContactOwner {
    fn from(o: crate::federation::edition2::contact::ContactOwner) -> Self {
        Self {
            outcomes: o.outcomes.into_iter().map(Into::into).collect(),
            owner_resolved: o.owner_resolved,
        }
    }
}

/// v62.0.0 (LF-fix2, T5) — the consumer side: the proxy's
/// `replicated_statement_door` reads the op's outcome back as the door's own.
impl From<Edition2StatementOutcome> for crate::federation::edition2::ingest::StatementOutcome {
    fn from(o: Edition2StatementOutcome) -> Self {
        use crate::federation::edition2::names::RowId;
        match o {
            Edition2StatementOutcome::KeyPlane { row_id, new } => Self::KeyPlane {
                row_id: RowId(row_id),
                new,
            },
            Edition2StatementOutcome::Voice { row_id, new } => Self::Voice {
                row_id: RowId(row_id),
                new,
            },
            Edition2StatementOutcome::Row { row_id, new } => Self::Row {
                row_id: RowId(row_id),
                new,
            },
            Edition2StatementOutcome::Pending { row_id, new } => Self::Pending {
                row_id: RowId(row_id),
                new,
            },
            Edition2StatementOutcome::Dropped { row_id, new } => Self::Dropped {
                row_id: RowId(row_id),
                new,
            },
        }
    }
}

/// v62.0.0 (LF-fix2, T5) — [`Edition2ReplicatedOutcome`] back to the door's
/// outcome (the proxy's `replicated_statement_door`).
impl From<Edition2ReplicatedOutcome>
    for crate::federation::edition2::ingest::ReplicatedStatementOutcome
{
    fn from(o: Edition2ReplicatedOutcome) -> Self {
        match o {
            Edition2ReplicatedOutcome::Admitted(s) => Self::Admitted(s.into()),
            Edition2ReplicatedOutcome::Unchanged(s) => Self::Unchanged(s.into()),
            Edition2ReplicatedOutcome::Refused { reason } => Self::Refused { reason },
        }
    }
}

/// The wire mirror of one tip of
/// [`crate::federation::edition2::genesis::bundles_in_force`] (Verify's
/// `GenesisPlacement`): the members PyO3's `bundles_in_force_json` serves,
/// with the identity-refs only (a consumer that needs a seat's keys reads its
/// key record).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edition2BundleInForce {
    /// The bundle's object id.
    pub object_id: [u8; 32],
    /// `version`.
    pub version: u32,
    /// `refs.prev`, on a later bundle.
    pub prev: Option<[u8; 32]>,
    /// `asserted_at`, POSIX ms.
    pub asserted_at: u64,
    /// The accord's name.
    pub family_key_id: String,
    /// The roster's identity-refs, in `holders` order.
    pub holders: Vec<String>,
    /// The seats' identity-refs, in `serve_nodes` order.
    pub serve_nodes: Vec<String>,
    /// The identity-refs whose statements counted, sorted.
    pub counted: Vec<String>,
}

impl From<&crate::federation::edition2::genesis::GenesisPlacement> for Edition2BundleInForce {
    fn from(t: &crate::federation::edition2::genesis::GenesisPlacement) -> Self {
        Self {
            object_id: t.object_id,
            version: t.version,
            prev: t.prev,
            asserted_at: t.asserted_at,
            family_key_id: t.family_key_id.clone(),
            holders: t.holders.iter().map(|h| h.identity_ref.clone()).collect(),
            serve_nodes: t.seats.iter().map(|x| x.identity_ref.clone()).collect(),
            counted: t.counted.clone(),
        }
    }
}

/// v62.0.0 (ceremony gap 4) — the wire mirror of
/// [`crate::federation::edition2::genesis::Anchor`] (CC 5.3.4): the reader's
/// anchor for a first bundle, never a member of the wire bundle itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GenesisAnchor {
    /// The first bundle's holders' composite-key thumbprints.
    Thumbprints(Vec<[u8; 32]>),
    /// The object id of one first bundle; any other first bundle is void.
    ObjectId([u8; 32]),
}

impl From<GenesisAnchor> for crate::federation::edition2::genesis::Anchor {
    fn from(a: GenesisAnchor) -> Self {
        match a {
            GenesisAnchor::Thumbprints(t) => Self::Thumbprints(t.into_iter().collect()),
            GenesisAnchor::ObjectId(o) => Self::ObjectId(o),
        }
    }
}

/// v62.0.0 (ceremony gap 4) — the wire mirror of
/// [`crate::federation::edition2::genesis::NotPlaced`]: an offered bundle the
/// door did not place (nothing of it stored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edition2NotPlaced {
    /// The object id.
    pub object_id: [u8; 32],
    /// Verify's token, or `genesis_bundle_waiting`.
    pub token: String,
    /// Verify's reason or detail; for a waiting bundle, what it waits on.
    pub detail: Option<String>,
    /// It waits on a named row or its predecessor: retryable.
    pub waiting: bool,
}

/// v62.0.0 (ceremony gap 4) — the wire mirror of
/// [`crate::federation::edition2::genesis::GenesisAdmission`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edition2GenesisAdmission {
    /// Each offered bundle placed, in lineage order.
    pub placed: Vec<Edition2BundleInForce>,
    /// Each offered bundle not placed.
    pub not_placed: Vec<Edition2NotPlaced>,
    /// Offered statements (by index) that are neither a bundle voice nor a
    /// row.
    pub unreadable: Vec<u64>,
    /// The tips in force after the store ([`crate::federation::edition2::genesis::GenesisInForce::tips`]):
    /// empty on a fork of the genesis.
    pub tips: Vec<Edition2BundleInForce>,
}

impl From<&crate::federation::edition2::genesis::GenesisAdmission> for Edition2GenesisAdmission {
    fn from(a: &crate::federation::edition2::genesis::GenesisAdmission) -> Self {
        Self {
            placed: a.placed.iter().map(Edition2BundleInForce::from).collect(),
            not_placed: a
                .not_placed
                .iter()
                .map(|n| Edition2NotPlaced {
                    object_id: n.object_id,
                    token: n.token.to_owned(),
                    detail: n.detail.clone(),
                    waiting: n.waiting,
                })
                .collect(),
            unreadable: a.unreadable.iter().map(|i| *i as u64).collect(),
            tips: a
                .in_force
                .tips()
                .into_iter()
                .map(Edition2BundleInForce::from)
                .collect(),
        }
    }
}

/// v62.0.0 (ceremony gap 2) — the wire mirror of
/// [`crate::federation::edition2::transport_rebind::HeldRebind`]: the counted
/// re-bind live for a seat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edition2HeldRebind {
    /// The re-bind row's id.
    pub row_id: [u8; 32],
    /// The X-Wing transit key it makes live (1216 bytes).
    pub transit_xwing_pubkey: Vec<u8>,
    /// The bundle it is counted over (`refs.head`).
    pub head: [u8; 32],
}

impl From<&crate::federation::edition2::transport_rebind::HeldRebind> for Edition2HeldRebind {
    fn from(r: &crate::federation::edition2::transport_rebind::HeldRebind) -> Self {
        Self {
            row_id: r.row_id.0,
            transit_xwing_pubkey: r.transit_xwing_pubkey.to_vec(),
            head: r.head.0,
        }
    }
}

/// v62.0.0 (PX-fix1) — the wire mirror of
/// [`crate::federation::edition2::fold::HeldReason`]: why a held row
/// concludes nothing. Both directions are total (the proxy rebuilds the
/// reason the host's store read).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edition2HeldReason {
    /// The row id.
    pub row_id: [u8; 32],
    /// The row's family.
    pub family: String,
    /// The tier the row concludes at.
    pub tier: String,
    /// Did the row first arrive through the replicated door?
    pub replicated: bool,
    /// Its plane.
    pub plane: String,
    /// The reason token.
    pub reason: String,
    /// The refusal the gate would have raised, as text.
    pub detail: String,
    /// The HOST's clock (POSIX µs) when the row was first held for this
    /// reason.
    pub since_us: i64,
}

impl From<&crate::federation::edition2::fold::HeldReason> for Edition2HeldReason {
    fn from(h: &crate::federation::edition2::fold::HeldReason) -> Self {
        Self {
            row_id: h.row_id.0,
            family: h.family.clone(),
            tier: h.tier.clone(),
            replicated: h.replicated,
            plane: h.plane.clone(),
            reason: h.reason.clone(),
            detail: h.detail.clone(),
            since_us: h.since_us,
        }
    }
}

impl From<Edition2HeldReason> for crate::federation::edition2::fold::HeldReason {
    fn from(h: Edition2HeldReason) -> Self {
        Self {
            row_id: crate::federation::edition2::names::RowId(h.row_id),
            family: h.family,
            tier: h.tier,
            replicated: h.replicated,
            plane: h.plane,
            reason: h.reason,
            detail: h.detail,
            since_us: h.since_us,
        }
    }
}

/// v62.0.0 (PX-fix1) — the wire mirror of
/// [`crate::federation::edition2::fold::FoldState`]: the fold's whole record
/// of one row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edition2FoldState {
    /// The row id.
    pub row_id: [u8; 32],
    /// The row's family.
    pub family: String,
    /// The tier it first arrived at.
    pub tier: String,
    /// Did it first arrive through the replicated door?
    pub replicated: bool,
    /// Its plane.
    pub plane: String,
    /// Its projection slot.
    pub slot: String,
    /// `None`: concluded. `Some`: why it concludes nothing.
    pub held: Option<Edition2HeldReason>,
}

impl From<&crate::federation::edition2::fold::FoldState> for Edition2FoldState {
    fn from(f: &crate::federation::edition2::fold::FoldState) -> Self {
        Self {
            row_id: f.row_id.0,
            family: f.family.clone(),
            tier: f.tier.clone(),
            replicated: f.replicated,
            plane: f.plane.clone(),
            slot: f.slot.clone(),
            held: f.held.as_ref().map(Edition2HeldReason::from),
        }
    }
}

impl From<Edition2FoldState> for crate::federation::edition2::fold::FoldState {
    fn from(f: Edition2FoldState) -> Self {
        Self {
            row_id: crate::federation::edition2::names::RowId(f.row_id),
            family: f.family,
            tier: f.tier,
            replicated: f.replicated,
            plane: f.plane,
            slot: f.slot,
            held: f.held.map(Into::into),
        }
    }
}

/// v62.0.0 (JSON-cut slice D) — an [`Error`] flattened for the capsule WITH
/// its stable reading: `"{kind}: {plane}: {reason}: {message}"` for a
/// [`Error::MalformedRow`] (the prefix is Python's
/// `ValueError("federation_malformed_row: {plane}: {reason}")`), and
/// `"{kind}: {message}"` for every other error, so a consumer tells the
/// retryable `federation_attester_key_unknown` from a terminal refusal
/// without parsing prose. Used by the edition-2 ops and the earlier-form
/// refusal; the older ops keep their `to_string()` flattening.
#[must_use]
pub fn typed_error_string(e: &Error) -> String {
    match e {
        Error::MalformedRow {
            plane,
            reason,
            message,
        } => format!("{}: {plane}: {reason}: {message}", e.kind()),
        other => format!("{}: {other}", other.kind()),
    }
}

/// v61.4.0 (CIRISPersist#1244) — the refusal a blackhole op gets from a
/// directory whose [`FederationDirectory::blackhole_rules_surface`] is `None`
/// (a test double, or the memory backend).
pub const NO_BLACKHOLE_SURFACE: &str =
    "directory capsule: this directory carries no BlackholeRules surface";

/// v61.4.0 (CIRISPersist#1244) — the refusal `PutEdgeDetectionEvent` gets
/// from a directory whose [`FederationDirectory::edge_detection_surface`] is
/// `None`.
pub const NO_EDGE_DETECTION_SURFACE: &str =
    "directory capsule: this directory carries no edge-detection surface";

/// v61.4.0 (CIRISPersist#1244 round 2) — what the proxy's
/// [`FederationDirectory::node_key_id`] answers when it cannot fetch the
/// host's: a key id no row names, so an audience check refuses rather than
/// being skipped (`None` means "no audience check").
pub const NODE_KEY_ID_UNAVAILABLE: &str = "ciris-persist:directory-proxy:node-key-id-unavailable";

/// v61.4.0 (CIRISPersist#1244 round 2) — what the proxy's
/// [`FederationDirectory::hardware_attestation_policy`] answers when it
/// cannot fetch the host's: a policy that accepts no evidence, so holder
/// evidence is refused rather than judged against the default.
pub fn refuse_all_hardware_attestation_policy() -> crate::federation::HardwareAttestationPolicy {
    crate::federation::HardwareAttestationPolicy {
        accepted_hardware_types: std::collections::HashSet::new(),
        max_nonce_age: std::time::Duration::ZERO,
        accepted_custody_tiers: std::collections::HashSet::new(),
        yubico_root_der: std::borrow::Cow::Borrowed(&[]),
        android_root_ders: Vec::new(),
    }
}

/// How long a sync proxy read waits for the host before answering its
/// fail-closed value.
const BLOCKING_OP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// C-ABI callback the consumer supplies to receive the serialized
/// [`DirectoryOpResult`]. Invoked exactly once, from a persist worker
/// thread. The `(ptr, len)` bytes are valid ONLY during the call.
pub type ResultCallback =
    unsafe extern "C" fn(ctx: *mut c_void, result_ptr: *const u8, result_len: usize);

/// C-ABI function-pointer table for the directory dispatcher.
///
/// `#[repr(C)]`; safe to stash in a static and hand its address across
/// the cdylib boundary. The function pointers live inside persist's
/// `.so`, so calling them transfers control into persist — where the
/// concrete `FederationDirectory` method dispatch uses persist's own
/// (matching) vtable.
#[repr(C)]
pub struct DirectoryVTable {
    /// ABI version — see [`DIRECTORY_ABI_VERSION`]. Offset 0; consumers
    /// read it via `&'static DirectoryVTable`.
    pub abi_version: u32,
    /// Reserved padding for natural 8-byte alignment. MUST be zero in v1.
    pub _reserved: u32,
    /// Deserialize the op from `op_ptr/op_len`, build the boxed op-future,
    /// and return it as a `*mut TaskOpaque` for the consumer to spawn via
    /// [`crate::ffi::executor_capsule`]. The future, when polled, runs the
    /// op against the directory and calls `result_cb(result_ctx, ...)`
    /// once with the serialized [`DirectoryOpResult`].
    ///
    /// On a parse failure the returned future still fires `result_cb`
    /// once — with a serialized [`DirectoryOpResult::Err`] — so the
    /// consumer's completion path is uniform.
    ///
    /// # Safety
    /// - `data` MUST be a value previously produced by
    ///   [`build_persist_directory`] for this same vtable (a
    ///   `Box::into_raw`'d `Box<Arc<dyn FederationDirectory>>`).
    ///   Mismatched `data` ↔ `vtable` pairings are UB.
    /// - `op_ptr` MUST point at `op_len` initialized, readable bytes for
    ///   the duration of this call. They are copied/parsed before the
    ///   call returns; the consumer may free them afterward.
    /// - `result_cb` + `result_ctx` MUST satisfy the module-level
    ///   contract: `result_cb` is called exactly once from a persist
    ///   worker thread, `result_ctx` stays valid until then, and the pair
    ///   is `Send`.
    /// - The returned `*mut TaskOpaque` MUST be spawned exactly once
    ///   through persist's `executor_capsule` (or dropped by
    ///   reconstructing `Box<Pin<Box<dyn Future<Output=()> + Send>>>`);
    ///   any other use is UB.
    pub build_op: unsafe extern "C" fn(
        data: *mut c_void,
        op_ptr: *const u8,
        op_len: usize,
        result_cb: ResultCallback,
        result_ctx: *mut c_void,
    ) -> *mut TaskOpaque,
    /// Drop the directory handle — drops the inner
    /// `Arc<dyn FederationDirectory>`. Called by the consumer when the
    /// capsule is dropped (Python GC).
    ///
    /// # Safety
    /// - `data` MUST be a value previously produced by
    ///   [`build_persist_directory`] for this same vtable.
    /// - MUST be called exactly once per capsule. Double-drop is UB.
    pub drop: unsafe extern "C" fn(data: *mut c_void),
}

/// The capsule contents — opaque data pointer + vtable.
///
/// Consumers receive this via a `PyCapsule` whose pointer (after the
/// name-tag check) IS a `*mut Directory`. Treat the fields as opaque;
/// invoke only through the vtable's function pointers.
#[repr(C)]
pub struct Directory {
    /// Opaque payload pointer: persist's vtable expects a
    /// `Box::into_raw`'d `Box<Arc<dyn FederationDirectory>>`. The extra
    /// `Box` is required because `Arc<dyn Trait>` is a *fat* pointer
    /// (data + vtable halves) and cannot be flattened into a single thin
    /// `*mut c_void`; boxing it gives a thin pointer to the fat one.
    pub data: *mut c_void,
    /// Reference to a static vtable inside `ciris_persist.abi3.so`.
    pub vtable: &'static DirectoryVTable,
}

// SAFETY: `Directory` is Send+Sync — the underlying
// `Arc<dyn FederationDirectory>` is `Send + Sync` (the trait requires
// `Send + Sync`), and the vtable is a 'static reference. Consumers stash
// the capsule pointer in structures that cross threads; marking these
// makes the expectation explicit, matching `AsyncExecutor`.
unsafe impl Send for Directory {}
unsafe impl Sync for Directory {}

/// Bundles the consumer-supplied completion callback and its opaque
/// context so the pair can be captured into the boxed op-future (which
/// persist spawns onto a worker thread). The raw `*mut c_void` context
/// is not `Send` on its own; the whole bundle is marked `Send` because
/// the `build_op` contract requires the consumer's `result_cb` +
/// `result_ctx` pair to be `Send`.
struct SendCompletion {
    cb: ResultCallback,
    ctx: *mut c_void,
}
// SAFETY: the `build_op` contract requires the consumer's
// `result_cb` + `result_ctx` pair to be `Send` (used exactly once from a
// persist worker thread). We hold the fn pointer + the raw ctx and hand
// them back verbatim; we never deref the ctx here.
unsafe impl Send for SendCompletion {}

/// Implementation of [`DirectoryVTable::drop`].
///
/// # Safety
/// See [`DirectoryVTable::drop`]. Single-drop only; double-drop is UB.
unsafe extern "C" fn persist_directory_drop(data: *mut c_void) {
    // SAFETY: per the vtable contract, `data` was produced by
    // `Box::into_raw(Box::new(arc))` in `build_persist_directory`.
    // Reconstruct the Box to drop it (and the inner Arc).
    let _boxed: Box<Arc<dyn FederationDirectory>> =
        unsafe { Box::from_raw(data as *mut Arc<dyn FederationDirectory>) };
    // Drop runs here; if this was the last Arc, the backend refcount
    // decrements on the persist side.
}

// ── #329: consumer-side FederationDirectory proxy ──────────────────

/// v62.0.0 (CC 2.7) — the proxy's reading of a host answer: a
/// [`DirectoryOpResult::TypedErr`] is the host's error, rebuilt with its kind
/// and its wait ([`CapsuleError::into_error`]); every other answer is the
/// op's result for the calling method to match. Every proxy method reaches
/// the host through [`OpsDirectory::run_op`] / `run_op_blocking`, so this is
/// the one place the typed failure is read.
fn relay_typed_err(result: DirectoryOpResult) -> Result<DirectoryOpResult, Error> {
    match result {
        DirectoryOpResult::TypedErr(t) => Err(t.into_error()),
        other => Ok(other),
    }
}

/// The consumer-side `FederationDirectory` proxy — the mirror of
/// [`build_persist_directory`] (the producer half).
///
/// A consumer (CIRISEdge#245) receives a [`Directory`] capsule (through a
/// `PyCapsule`) and an [`AsyncExecutor`] capsule from persist. Wrapping
/// them in an `OpsDirectory` yields a drop-in
/// `Arc<dyn FederationDirectory>`: every trait call is serialized to a
/// [`DirectoryOp`], routed through the capsule's `build_op` (which runs
/// the concrete method inside persist's `.so`, against persist's own
/// vtable), spawned on persist's runtime via the executor capsule, and
/// its [`DirectoryOpResult`] mapped back to the method's return — so the
/// consumer never hand-writes a single trait-method stub, and never
/// dispatches through a skewed `dyn` vtable (the #320 hazard).
///
/// Only the methods with a [`DirectoryOp`] variant are routed; every
/// other REQUIRED method returns [`Error::Unsupported`] (the remedy is to
/// add the op in persist). Methods with a trait DEFAULT body that have no
/// op are left inherited — their default bodies compose other trait
/// methods, which themselves route (or surface `Unsupported`).
///
/// v61.4.0 (CIRISPersist#1244) — public, and also a
/// [`crate::federation::BlackholeRules`] and a
/// [`crate::derived::DerivedSchema`] (its edge-detection admission routed,
/// the rest `NotImplemented`), so a consumer holding an
/// `Arc<OpsDirectory>` from [`build_ops_directory_proxy`] reaches all three
/// surfaces without the raw `outbound_queue_capsule`. Being a concrete
/// `Sized` type, it also satisfies a consumer's blanket impls bound on
/// `F: FederationDirectory`. Every call runs inside persist's `.so`: no
/// code compiled into the consumer locks persist's primitives.
pub struct OpsDirectory {
    /// The received directory capsule handle (opaque `data` + `&'static`
    /// vtable). `Directory` is already `Send + Sync`.
    directory: Directory,
    /// The executor capsule used to spawn each op's `TaskOpaque` onto
    /// persist's tokio runtime. `AsyncExecutor` is already `Send + Sync`.
    executor: Arc<AsyncExecutor>,
}

// `OpsDirectory` auto-derives `Send + Sync`: `Directory` carries explicit
// `unsafe impl Send/Sync`, and `Arc<AsyncExecutor>` is `Send + Sync`
// because `AsyncExecutor` is. No additional `unsafe impl` is required.

impl OpsDirectory {
    /// The C-ABI completion callback persist invokes exactly once, from a
    /// persist worker thread, when an op's future finishes. It delivers
    /// the serialized [`DirectoryOpResult`] back to the awaiting proxy
    /// method through the boxed [`tokio::sync::oneshot::Sender`] stashed
    /// in `ctx`.
    ///
    /// # Safety
    /// Invoked only as the `result_cb` handed to `build_op` in
    /// [`OpsDirectory::run_op`]; that pairing is the only provenance of
    /// `ctx`/`(ptr, len)`. MUST NOT be called directly.
    unsafe extern "C" fn result_trampoline(ctx: *mut c_void, ptr: *const u8, len: usize) {
        // SAFETY: `ctx` is the `Box::into_raw`'d
        // `oneshot::Sender<Vec<u8>>` created in `run_op` for THIS op. The
        // `build_op` contract fires the callback exactly once, so we
        // reclaim (and drop) the Box exactly once here — no leak, no
        // double-free.
        let tx = unsafe { Box::from_raw(ctx as *mut tokio::sync::oneshot::Sender<Vec<u8>>) };
        // SAFETY: per the `ResultCallback` contract, `(ptr, len)` name
        // `len` readable, initialized bytes valid ONLY for the duration
        // of this call. `.to_vec()` copies them out before we return;
        // nothing retains the borrow past this function.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
        // The receiver may have been dropped (the proxy method's future
        // was cancelled). Ignore the send error — the copied bytes are
        // simply discarded.
        let _ = tx.send(bytes);
    }

    /// Serialize `op`, route it through the directory capsule's
    /// `build_op`, spawn the returned task on persist's runtime via the
    /// executor capsule, and await the serialized [`DirectoryOpResult`].
    ///
    /// The `tokio::sync::oneshot` tx/rx used here live in THIS
    /// (consumer-side) proxy method — never inside the spawned future —
    /// so the cross-tokio constraint documented in
    /// [`crate::ffi::executor_capsule`] is not engaged: send/recv is
    /// waker-based with no runtime affinity. A blocking `std` channel is
    /// deliberately avoided; the proxy methods are `async` and must not
    /// park a consumer worker thread.
    async fn run_op(&self, op: &DirectoryOp) -> Result<DirectoryOpResult, Error> {
        let op_bytes = serde_json::to_vec(op).map_err(|e| {
            Error::Backend(format!("directory ops proxy: op serialize failure: {e}"))
        })?;
        // #320 trace (consumer side): op preview for SEND/RECV bracketing.
        // Allocated only when tracing is on — zero-cost in production.
        let op_preview: String = if dtrace_enabled() {
            String::from_utf8_lossy(&op_bytes).into_owned()
        } else {
            String::new()
        };
        dtrace("SEND", &op_preview);

        let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        // Hand the Sender to persist as an opaque `*mut c_void`; the
        // trampoline reclaims it exactly once when the op completes.
        let ctx: *mut c_void = Box::into_raw(Box::new(tx)) as *mut c_void;

        // SAFETY: `self.directory` was produced by
        // `build_persist_directory` and its `abi_version` was asserted to
        // match `DIRECTORY_ABI_VERSION` at `build_ops_directory` time, so
        // `data` ↔ `vtable` are a matched pair. `op_bytes` names readable,
        // initialized bytes that stay alive until after this call returns
        // (`build_op` reads them synchronously). `result_trampoline` +
        // `ctx` satisfy the callback contract: `ctx` is the Send-able
        // boxed Sender, valid until the callback fires exactly once from a
        // persist worker thread.
        let task: *mut TaskOpaque = unsafe {
            (self.directory.vtable.build_op)(
                self.directory.data,
                op_bytes.as_ptr(),
                op_bytes.len(),
                Self::result_trampoline,
                ctx,
            )
        };
        // `build_op` has read `op_bytes` synchronously; drop it now.
        drop(op_bytes);

        // SAFETY: `task` is the `*mut TaskOpaque` just returned by this
        // directory's `build_op` (the exact boxed-future shape
        // `executor_capsule::spawn` reconstructs), spawned exactly once.
        // `self.executor` is a matched persist executor capsule whose
        // `Arc<Runtime>` is alive for the duration of this call.
        unsafe { (self.executor.vtable.spawn)(self.executor.data, task) };

        // Await the result. A closed channel means the op-future was
        // dropped before firing the callback — surface a clean error
        // rather than hang or panic.
        let result_bytes = rx.await.map_err(|_| {
            Error::Backend(
                "directory ops proxy: directory op producer dropped without responding".into(),
            )
        })?;
        dtrace("RECV", &op_preview);

        let result = serde_json::from_slice::<DirectoryOpResult>(&result_bytes).map_err(|e| {
            Error::Backend(format!(
                "directory ops proxy: result deserialize failure: {e}"
            ))
        })?;
        relay_typed_err(result)
    }
}

impl OpsDirectory {
    /// The std-channel twin of [`Self::result_trampoline`], for
    /// [`Self::run_op_blocking`].
    ///
    /// # Safety
    /// Invoked only as the `result_cb` handed to `build_op` in
    /// [`OpsDirectory::run_op_blocking`]; MUST NOT be called directly.
    unsafe extern "C" fn blocking_trampoline(ctx: *mut c_void, ptr: *const u8, len: usize) {
        // SAFETY: `ctx` is the `Box::into_raw`'d `mpsc::Sender<Vec<u8>>` made
        // in `run_op_blocking` for THIS op; `build_op` fires the callback
        // exactly once, so the Box is reclaimed exactly once.
        let tx = unsafe { Box::from_raw(ctx as *mut std::sync::mpsc::Sender<Vec<u8>>) };
        // SAFETY: `(ptr, len)` name readable bytes valid for this call only;
        // copied out before returning.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
        let _ = tx.send(bytes);
    }

    /// v61.4.0 (CIRISPersist#1244 round 2) — [`Self::run_op`] for the trait's
    /// SYNC methods. The op runs on persist's runtime (the executor capsule);
    /// this thread waits on a std channel, up to [`BLOCKING_OP_TIMEOUT`]. It
    /// touches no tokio primitive of the caller's binary, so it is safe from
    /// any thread, but it parks the calling thread for one host round trip.
    fn run_op_blocking(&self, op: &DirectoryOp) -> Result<DirectoryOpResult, Error> {
        let op_bytes = serde_json::to_vec(op).map_err(|e| {
            Error::Backend(format!("directory ops proxy: op serialize failure: {e}"))
        })?;
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let ctx: *mut c_void = Box::into_raw(Box::new(tx)) as *mut c_void;
        // SAFETY: as in `run_op` — a matched data/vtable pair (ABI asserted at
        // build), readable op bytes for the call, and a Send-able single-fire
        // ctx/callback pair.
        let task: *mut TaskOpaque = unsafe {
            (self.directory.vtable.build_op)(
                self.directory.data,
                op_bytes.as_ptr(),
                op_bytes.len(),
                Self::blocking_trampoline,
                ctx,
            )
        };
        // SAFETY: `task` is this directory's `build_op` output, spawned once
        // on a matched, live executor capsule.
        unsafe { (self.executor.vtable.spawn)(self.executor.data, task) };
        let bytes = rx.recv_timeout(BLOCKING_OP_TIMEOUT).map_err(|e| {
            Error::Backend(format!(
                "directory ops proxy: sync op did not complete: {e}"
            ))
        })?;
        let result = serde_json::from_slice::<DirectoryOpResult>(&bytes).map_err(|e| {
            Error::Backend(format!(
                "directory ops proxy: result deserialize failure: {e}"
            ))
        })?;
        relay_typed_err(result)
    }

    /// Run a blackhole op and expect `Unit`.
    async fn blackhole_unit_op(&self, op: DirectoryOp) -> Result<(), Error> {
        match self.run_op(&op).await? {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
}

#[async_trait::async_trait]
impl crate::federation::blobs::ManifestBlobs for OpsDirectory {
    async fn manifest_blob(&self, sha256: &[u8; 32]) -> Result<Option<Vec<u8>>, Error> {
        match self
            .run_op(&DirectoryOp::ManifestBlob {
                sha256: sha256.to_vec(),
            })
            .await?
        {
            DirectoryOpResult::ManifestBlobBytes { held, bytes } => Ok(held.then_some(bytes)),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
}

/// v61.4.0 (CIRISPersist#1244) — the blackhole surface over the capsule. The
/// 16-byte length check runs here as well as on the far side, so a short
/// hash is still [`Error::InvalidArgument`], not a flattened backend error.
#[async_trait::async_trait]
impl crate::federation::BlackholeRules for OpsDirectory {
    async fn blackhole_list(&self) -> Result<Vec<crate::federation::BlackholeRecord>, Error> {
        match self.run_op(&DirectoryOp::BlackholeList {}).await? {
            DirectoryOpResult::BlackholeRecords(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn blackhole_upsert(
        &self,
        identity_hash: &[u8],
        until: Option<chrono::DateTime<chrono::Utc>>,
        reason: Option<&str>,
    ) -> Result<(), Error> {
        crate::federation::blackhole::validate_identity_hash_len(identity_hash)?;
        self.blackhole_unit_op(DirectoryOp::BlackholeUpsert {
            identity_hash: identity_hash.to_vec(),
            until,
            reason: reason.map(str::to_owned),
        })
        .await
    }

    async fn blackhole_remove(&self, identity_hash: &[u8]) -> Result<(), Error> {
        crate::federation::blackhole::validate_identity_hash_len(identity_hash)?;
        self.blackhole_unit_op(DirectoryOp::BlackholeRemove {
            identity_hash: identity_hash.to_vec(),
        })
        .await
    }

    async fn blackhole_record_hit(&self, identity_hash: &[u8]) -> Result<(), Error> {
        crate::federation::blackhole::validate_identity_hash_len(identity_hash)?;
        self.blackhole_unit_op(DirectoryOp::BlackholeRecordHit {
            identity_hash: identity_hash.to_vec(),
        })
        .await
    }

    async fn blackhole_prune_expired(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64, Error> {
        match self
            .run_op(&DirectoryOp::BlackholePruneExpired { now })
            .await?
        {
            DirectoryOpResult::U64(n) => Ok(n),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
}

/// v61.4.0 (CIRISPersist#1244) — the derived-schema surface over the capsule.
/// Only the edge-detection admission is routed (the one call a consumer
/// makes); every other method answers [`crate::derived::Error::NotImplemented`].
/// A far-side failure arrives as [`crate::derived::Error::Backend`] carrying
/// the far side's message (a `Conflict` keeps its text, not its variant).
impl crate::derived::DerivedSchema for OpsDirectory {
    async fn get_detection_events(
        &self,
        _filter: crate::derived::EventFilter,
    ) -> Result<Vec<crate::derived::DetectionEvent>, crate::derived::Error> {
        Err(crate::derived::Error::NotImplemented(
            "get_detection_events: not routed through the directory capsule",
        ))
    }

    async fn put_edge_detection_event(
        &self,
        event: crate::derived::EdgeDetectionEvent,
    ) -> Result<(), crate::derived::Error> {
        match self
            .run_op(&DirectoryOp::PutEdgeDetectionEvent { event })
            .await
            .map_err(|e| crate::derived::Error::Backend(e.to_string()))?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(crate::derived::Error::Backend(s)),
            _ => Err(crate::derived::Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn get_edge_detection_events(
        &self,
        _filter: crate::derived::EdgeEventFilter,
    ) -> Result<Vec<crate::derived::EdgeDetectionEvent>, crate::derived::Error> {
        Err(crate::derived::Error::NotImplemented(
            "get_edge_detection_events: not routed through the directory capsule",
        ))
    }

    async fn put_calibration_bundle(
        &self,
        _bundle: crate::derived::CalibrationBundle,
    ) -> Result<(), crate::derived::Error> {
        Err(crate::derived::Error::NotImplemented(
            "put_calibration_bundle: not routed through the directory capsule",
        ))
    }

    async fn get_current_calibration_bundle(
        &self,
    ) -> Result<Option<crate::derived::CalibrationBundle>, crate::derived::Error> {
        Err(crate::derived::Error::NotImplemented(
            "get_current_calibration_bundle: not routed through the directory capsule",
        ))
    }

    async fn get_calibration_bundle_by_version(
        &self,
        _version: i32,
    ) -> Result<Option<crate::derived::CalibrationBundle>, crate::derived::Error> {
        Err(crate::derived::Error::NotImplemented(
            "get_calibration_bundle_by_version: not routed through the directory capsule",
        ))
    }
}

/// Build a consumer-side [`FederationDirectory`] proxy over a received
/// [`Directory`] capsule + an [`AsyncExecutor`] capsule (CIRISPersist#329).
///
/// The mirror of [`build_persist_directory`]: where that wraps persist's
/// backend into a capsule for export, this wraps a *received* capsule back
/// into an `Arc<dyn FederationDirectory>` the consumer calls like any
/// other. Covered methods route through the `build_op` ABI; uncovered
/// required methods return [`Error::Unsupported`].
///
/// # Errors
/// Returns [`Error::Backend`] if `directory.vtable.abi_version` does not
/// equal [`DIRECTORY_ABI_VERSION`]. (The issue floated `-> Arc<dyn ...>`,
/// but the ABI-version assertion needs a fallible return, so this yields a
/// `Result` and refuses a skewed capsule cleanly instead of risking a
/// mismatched-layout dispatch.)
pub fn build_ops_directory(
    directory: Directory,
    executor: Arc<AsyncExecutor>,
) -> Result<Arc<dyn FederationDirectory>, Error> {
    let proxy: Arc<dyn FederationDirectory> = build_ops_directory_proxy(directory, executor)?;
    Ok(proxy)
}

/// v61.4.0 (CIRISPersist#1244) — [`build_ops_directory`], returning the
/// concrete [`OpsDirectory`] so one capsule serves as a
/// `FederationDirectory`, a [`crate::federation::BlackholeRules`] and a
/// [`crate::derived::DerivedSchema`] (`Arc<OpsDirectory>` coerces to each
/// trait object). Same ABI-version refusal.
///
/// # Errors
/// [`Error::Backend`] if `directory.vtable.abi_version` does not equal
/// [`DIRECTORY_ABI_VERSION`].
pub fn build_ops_directory_proxy(
    directory: Directory,
    executor: Arc<AsyncExecutor>,
) -> Result<Arc<OpsDirectory>, Error> {
    if directory.vtable.abi_version != DIRECTORY_ABI_VERSION {
        return Err(Error::Backend(format!(
            "directory ops proxy: directory capsule ABI version mismatch \
             (capsule={}, expected={DIRECTORY_ABI_VERSION}) — pin floor too low",
            directory.vtable.abi_version
        )));
    }
    Ok(Arc::new(OpsDirectory {
        directory,
        executor,
    }))
}

// `unused_variables` is allowed impl-wide: the ~53 uncovered REQUIRED
// methods are `Error::Unsupported` stubs that necessarily ignore their
// typed arguments. The covered methods DO consume their args, and a
// mistyped covered arg is a compile error (not a warning), so this allow
// cannot mask a routing bug.
#[allow(unused_variables)]
#[async_trait::async_trait]
impl FederationDirectory for OpsDirectory {
    fn as_dyn_directory(&self) -> &dyn crate::federation::FederationDirectory {
        self
    }

    // v61.4.0 (CIRISPersist#1244) — the proxy is itself both surfaces (each
    // routed through the capsule), so a directory capsule built over a proxy
    // forwards them too.
    fn blackhole_rules_surface(&self) -> Option<&dyn crate::federation::BlackholeRules> {
        Some(self)
    }

    // v62.8.0 -- the manifest blob, through the capsule (without it every
    // reading of an occurrence that cites its build waits for ever).
    fn manifest_blobs_surface(&self) -> Option<&dyn crate::federation::blobs::ManifestBlobs> {
        Some(self)
    }

    fn edge_detection_surface(&self) -> Option<&dyn crate::derived::EdgeDetectionSink> {
        Some(self)
    }

    // ── covered: routed through DirectoryOp ────────────────────────

    async fn put_public_key(&self, record: SignedKeyRecord) -> Result<(), Error> {
        match self.run_op(&DirectoryOp::PutPublicKey { record }).await? {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    // #375 — override so the capsule routes to the real upgrade-aware apply
    // (the trait default would run put_public_key DO-NOTHING here, silently
    // dropping an anchor-scrubbed record for an existing self-signed key_id).
    async fn apply_replicated_key_record(
        &self,
        record: SignedKeyRecord,
    ) -> Result<crate::federation::register::ReplicatedKeyOutcome, Error> {
        match self
            .run_op(&DirectoryOp::ApplyReplicatedKeyRecord { record })
            .await?
        {
            DirectoryOpResult::ReplicatedKeyOutcome(outcome) => Ok(outcome),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn lookup_public_key(&self, key_id: &str) -> Result<Option<KeyRecord>, Error> {
        match self
            .run_op(&DirectoryOp::LookupPublicKey {
                key_id: key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::PublicKey(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn list_keys_by_identity_type(
        &self,
        identity_type: &str,
    ) -> Result<Vec<KeyRecord>, Error> {
        // v61.4.0 (CIRISPersist#1227) — every role routes. The accord set
        // keeps its original op, so a host older than v61.4.0 still answers
        // the one read it always could; every other role rides
        // `ListKeysByIdentityType`.
        let op = if identity_type == crate::federation::types::identity_type::ACCORD_HOLDER {
            DirectoryOp::ListAccordHolders {}
        } else {
            DirectoryOp::ListKeysByIdentityType {
                identity_type: identity_type.to_string(),
            }
        };
        match self.run_op(&op).await? {
            DirectoryOpResult::KeyRecords(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn put_revocation(&self, revocation: SignedRevocation) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::PutRevocation { revocation })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn put_identity_occurrence(
        &self,
        occurrence: SignedIdentityOccurrence,
    ) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::PutIdentityOccurrence { occurrence })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn put_family(&self, family: SignedFamily) -> Result<(), Error> {
        match self.run_op(&DirectoryOp::PutFamily { family }).await? {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn put_community(&self, community: SignedCommunity) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::PutCommunity { community })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v50.0.0 (CIRISPersist#928, final check) — the recorded admission depth
    /// of a stored `withdraws`, proxied: the proxy never guesses 16.
    async fn withdraws_admission_depth(
        &self,
        attestation_id: &str,
    ) -> Result<Option<usize>, Error> {
        match self
            .run_op(&DirectoryOp::WithdrawsAdmissionDepth {
                attestation_id: attestation_id.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::WithdrawsAdmissionDepth(d) => {
                Ok(d.map(|d| usize::try_from(d).unwrap_or(usize::MAX)))
            }
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// CIRISPersist#973 — the held unlabelled delegations, proxied: the proxy
    /// never answers "none held" on the backend's behalf.
    async fn trust_direction_held_among(
        &self,
        attestation_ids: &[String],
    ) -> Result<Vec<String>, Error> {
        match self
            .run_op(&DirectoryOp::TrustDirectionHeldAmong {
                attestation_ids: attestation_ids.to_vec(),
            })
            .await?
        {
            DirectoryOpResult::WireHashes(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn peer_metadata_for(&self, key_id: &str) -> Result<Option<PeerMetadataRow>, Error> {
        match self
            .run_op(&DirectoryOp::PeerMetadataFor {
                key_id: key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::PeerMetadata(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    // CIRISPersist#333 — the 6 peer-mutation methods override the trait
    // defaults (which return `Backend("… not implemented")`) so the proxy
    // routes them through persist's `.so` like every other covered op.
    // Edge's `federation_directory_for_edge` calls all six via UniFFI
    // `peer_*` + `reseed_canonical_bootstrap_peers` at init.
    async fn add_peer_record(
        &self,
        key_id: &str,
        pubkey_ed25519_base64: &str,
        identity_type: &str,
        transport_identity: Option<String>,
    ) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::AddPeerRecord {
                key_id: key_id.to_string(),
                pubkey_ed25519_base64: pubkey_ed25519_base64.to_string(),
                identity_type: identity_type.to_string(),
                transport_identity,
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn remove_peer_record(
        &self,
        key_id: &str,
        hard: bool,
        reason: &str,
        acting_under_delegation_id: Option<&str>,
    ) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::RemovePeerRecord {
                key_id: key_id.to_string(),
                hard,
                reason: reason.to_owned(),
                acting_under_delegation_id: acting_under_delegation_id.map(str::to_owned),
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn update_peer_alias(&self, key_id: &str, alias: Option<String>) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::UpdatePeerAlias {
                key_id: key_id.to_string(),
                alias,
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn update_peer_trust(&self, key_id: &str, trust: types::TrustClass) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::UpdatePeerTrust {
                key_id: key_id.to_string(),
                trust,
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn update_peer_notes(&self, key_id: &str, notes: Option<String>) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::UpdatePeerNotes {
                key_id: key_id.to_string(),
                notes,
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn update_peer_policy(
        &self,
        key_id: &str,
        policy: types::PeerPolicyBlob,
    ) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::UpdatePeerPolicy {
                key_id: key_id.to_string(),
                policy,
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn try_acquire_shared_instance(
        &self,
        instance_name: &str,
        owner_pid: i32,
        owner_hostname: &str,
        stale_after: Option<std::time::Duration>,
    ) -> Result<Option<shared_instance::SharedInstanceLease>, Error> {
        match self
            .run_op(&DirectoryOp::AcquireSharedInstanceLease {
                instance_name: instance_name.to_string(),
                owner_pid,
                owner_hostname: owner_hostname.to_string(),
                stale_after,
            })
            .await?
        {
            DirectoryOpResult::SharedLease(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn heartbeat_shared_instance(
        &self,
        lease: &shared_instance::SharedInstanceLease,
    ) -> Result<Option<shared_instance::SharedInstanceLease>, Error> {
        match self
            .run_op(&DirectoryOp::HeartbeatSharedInstance {
                lease: lease.clone(),
            })
            .await?
        {
            DirectoryOpResult::SharedLease(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn lookup_shared_instance_lease(
        &self,
        instance_name: &str,
    ) -> Result<Option<shared_instance::SharedInstanceLease>, Error> {
        match self
            .run_op(&DirectoryOp::LookupSharedInstanceLease {
                instance_name: instance_name.to_string(),
            })
            .await?
        {
            DirectoryOpResult::SharedLease(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn release_shared_instance_lease(
        &self,
        lease: &shared_instance::SharedInstanceLease,
    ) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::ReleaseSharedInstanceLease {
                lease: lease.clone(),
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn put_transport_destination(
        &self,
        destination: &self_at_login::TransportDestination,
    ) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::PutTransportDestination {
                destination: destination.clone(),
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn list_transport_destinations_for(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<self_at_login::TransportDestination>, Error> {
        match self
            .run_op(&DirectoryOp::ListTransportDestinationsFor {
                occurrence_key_id: occurrence_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::TransportDestinations(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    // v61.4.0 (CIRISPersist#1244 round 2) — the three sync config reads, each
    // fetched from the host on every call (the host may change them at run
    // time). A failed fetch answers the fail-CLOSED value, never the default.
    fn node_key_id(&self) -> Option<String> {
        match self.run_op_blocking(&DirectoryOp::NodeKeyId {}) {
            Ok(DirectoryOpResult::OptionalString(v)) => v,
            _ => Some(NODE_KEY_ID_UNAVAILABLE.to_owned()),
        }
    }

    fn withdraws_delegation_depth(&self) -> usize {
        match self.run_op_blocking(&DirectoryOp::WithdrawsDelegationDepth {}) {
            Ok(DirectoryOpResult::U64(d)) => {
                crate::federation::topology::effective_delegation_depth(Some(
                    usize::try_from(d).unwrap_or(0),
                ))
            }
            _ => 0,
        }
    }

    fn hardware_attestation_policy(&self) -> Arc<crate::federation::HardwareAttestationPolicy> {
        match self.run_op_blocking(&DirectoryOp::HardwareAttestationPolicy {}) {
            Ok(DirectoryOpResult::HardwareAttestationPolicy(p)) => Arc::new(p),
            _ => Arc::new(refuse_all_hardware_attestation_policy()),
        }
    }

    async fn list_settled_self_roster_proposals(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, the rooting view).
        match self
            .run_op(&DirectoryOp::ListSettledSelfRosterProposals {
                identity_key_id: identity_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::SelfRosterReceipts(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn lookup_role_withdrawal(
        &self,
        role: &str,
        key_id: &str,
    ) -> Result<Option<crate::federation::admission::RoleWithdrawal>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::LookupRoleWithdrawal {
                role: role.to_string(),
                key_id: key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::RoleWithdrawal(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn family_roster_signers(
        &self,
        family_key_id: &str,
    ) -> Result<types::CommunityRosterSigners, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::FamilyRosterSigners {
                family_key_id: family_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::RosterSigners(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn community_roster_signers(
        &self,
        community_key_id: &str,
    ) -> Result<types::CommunityRosterSigners, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::CommunityRosterSigners {
                community_key_id: community_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::RosterSigners(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_lineage_head_cosigns_for(
        &self,
        lineage_key_id: &str,
    ) -> Result<Vec<crate::federation::lineage_witness::LineageHeadCosign>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::ListLineageHeadCosignsFor {
                lineage_key_id: lineage_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::LineageHeadCosigns(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn lookup_signed_community(
        &self,
        community_key_id: &str,
    ) -> Result<Option<SignedCommunity>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::LookupSignedCommunity {
                community_key_id: community_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::SignedCommunity(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn lookup_canonical_withdrawal(
        &self,
        key_id: &str,
    ) -> Result<Option<crate::federation::admission::CanonicalWithdrawal>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::LookupCanonicalWithdrawal {
                key_id: key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::CanonicalWithdrawal(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_canonical_withdrawals(
        &self,
    ) -> Result<Vec<crate::federation::admission::CanonicalWithdrawal>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::ListCanonicalWithdrawals {})
            .await?
        {
            DirectoryOpResult::CanonicalWithdrawals(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn vote_window_first_held(
        &self,
        action_id: &str,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::VoteWindowFirstHeld {
                action_id: action_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::OptionalInstant(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_cosign_aliases(&self, quorum_key: &str) -> Result<Vec<(String, String)>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::ListCosignAliases {
                quorum_key: quorum_key.to_string(),
            })
            .await?
        {
            DirectoryOpResult::CosignAliases(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn cosign_alias(&self, attestation_id: &str) -> Result<Option<(String, String)>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::CosignAlias {
                attestation_id: attestation_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::CosignAlias(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn purge_tombstoned(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Option<String>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::PurgeTombstoned {
                plane: plane.to_string(),
                record_ref: record_ref.to_string(),
            })
            .await?
        {
            DirectoryOpResult::OptionalString(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn purge_tombstone_notices(
        &self,
        plane: &str,
        record_ref: &str,
    ) -> Result<Vec<String>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::PurgeTombstoneNotices {
                plane: plane.to_string(),
                record_ref: record_ref.to_string(),
            })
            .await?
        {
            DirectoryOpResult::WireHashes(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_targeted_by_dimension_prefix(
        &self,
        cohort_scopes: &[&str],
        cohort_target: &str,
        dimension_prefix: &str,
    ) -> Result<Vec<Attestation>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::ListTargetedByDimensionPrefix {
                cohort_scopes: cohort_scopes.iter().map(|s| s.to_string()).collect(),
                cohort_target: cohort_target.to_string(),
                dimension_prefix: dimension_prefix.to_string(),
            })
            .await?
        {
            DirectoryOpResult::AttestationRows(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn key_grant_held_owner(
        &self,
        axis: &crate::federation::key_grant::KeyGrantAxis,
    ) -> Result<Option<String>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::KeyGrantHeldOwner { axis: axis.clone() })
            .await?
        {
            DirectoryOpResult::OptionalString(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_all_transport_destinations_unfolded(
        &self,
    ) -> Result<Vec<self_at_login::TransportDestination>, Error> {
        // v61.4.0 — the pre-fold read, run inside persist's `.so`.
        match self
            .run_op(&DirectoryOp::ListAllTransportDestinationsUnfolded {})
            .await?
        {
            DirectoryOpResult::TransportDestinations(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn list_transport_destinations_by_destination_unfolded(
        &self,
        destination: &str,
    ) -> Result<Vec<self_at_login::TransportDestination>, Error> {
        // v61.4.0 — the pre-fold claimant read, run inside persist's `.so`.
        match self
            .run_op(
                &DirectoryOp::ListTransportDestinationsByDestinationUnfolded {
                    destination: destination.to_string(),
                },
            )
            .await?
        {
            DirectoryOpResult::TransportDestinations(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn put_signed_transport_destination(
        &self,
        signed: &self_at_login::SignedTransportDestination,
    ) -> Result<self_at_login::TransportDestinationApplyOutcome, Error> {
        // #443 — the authenticated route apply across the wheel boundary;
        // gate + monotonic guard run inside persist's .so.
        match self
            .run_op(&DirectoryOp::PutSignedTransportDestination {
                signed: signed.clone(),
            })
            .await?
        {
            DirectoryOpResult::TransportDestinationApplyOutcome(outcome) => Ok(outcome),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn list_signed_transport_destinations_for(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<self_at_login::SignedTransportDestination>, Error> {
        // #443 — the route-plane signed replication read across the wheel
        // boundary (byte-exact container round-trip).
        match self
            .run_op(&DirectoryOp::ListSignedTransportDestinationsFor {
                occurrence_key_id: occurrence_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::SignedTransportDestinations(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn list_held_fountain_content(
        &self,
        publisher_key_id: &str,
    ) -> Result<Vec<crate::fountain::FountainHeldMeta>, Error> {
        match self
            .run_op(&DirectoryOp::ListHeldFountainContent {
                publisher_key_id: publisher_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::FountainHeld(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn evict_fountain_content_to_tier(
        &self,
        content_id: &str,
        corpus_kind: &str,
        tier: crate::fountain::FountainTier,
    ) -> Result<u64, Error> {
        match self
            .run_op(&DirectoryOp::EvictFountainContentToTier {
                content_id: content_id.to_string(),
                corpus_kind: corpus_kind.to_string(),
                tier,
            })
            .await?
        {
            DirectoryOpResult::U64(n) => Ok(n),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn evict_fountain_content_hard_delete(
        &self,
        content_id: &str,
        corpus_kind: &str,
    ) -> Result<u64, Error> {
        match self
            .run_op(&DirectoryOp::EvictFountainContentHardDelete {
                content_id: content_id.to_string(),
                corpus_kind: corpus_kind.to_string(),
            })
            .await?
        {
            DirectoryOpResult::U64(n) => Ok(n),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    // ── uncovered REQUIRED methods: no DirectoryOp → Unsupported ────

    // v53.0.0 (CIRISPersist#975) — the row-type census is a local report
    // door; no DirectoryOp carries it.
    async fn attestation_type_census(
        &self,
    ) -> Result<Vec<crate::federation::row_type::AttestationTypeCount>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self.run_op(&DirectoryOp::AttestationTypeCensus {}).await? {
            DirectoryOpResult::AttestationTypeCounts(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn lookup_keys_for_identity(&self, identity_ref: &str) -> Result<Vec<KeyRecord>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::LookupKeysForIdentity {
                identity_ref: identity_ref.to_string(),
            })
            .await?
        {
            DirectoryOpResult::KeyRecords(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn attestation_upsert_local(
        &self,
        input: crate::federation::types::LocalAttestationInput,
    ) -> Result<String, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::AttestationUpsertLocal { input })
            .await?
        {
            DirectoryOpResult::AttestationId(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn attestation_insert_local(
        &self,
        input: crate::federation::types::LocalAttestationInput,
    ) -> Result<String, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::AttestationInsertLocal { input })
            .await?
        {
            DirectoryOpResult::AttestationId(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    /// v59.1.2 (CIRISPersist#1162) — routed (was `Error::Unsupported`). Every
    /// `AttestationQuery` read on a capsule consumer — the owner walk,
    /// `owner_of`, edge's chat reader — reaches the host's backend here; the
    /// stub made each one a refusal on every phone and agent-embedded node.
    async fn execute_attestation_query(
        &self,
        q: &crate::federation::attestation_query::AttestationQuery,
    ) -> Result<crate::federation::attestation_query::QueryRows, Error> {
        match self
            .run_op(&DirectoryOp::ExecuteAttestationQuery { query: q.clone() })
            .await?
        {
            DirectoryOpResult::AttestationQueryRows(rows) => Ok(rows),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    // v56.0.0 (CIRISPersist#1001) — required now (its default composed over a
    // retired read): not proxied across the capsule.
    async fn list_attestations_by_dimension_citing(
        &self,
        attesting_key_id: &str,
        dimension: &str,
        evidence_ref: &str,
    ) -> Result<Vec<Attestation>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::ListAttestationsByDimensionCiting {
                attesting_key_id: attesting_key_id.to_string(),
                dimension: dimension.to_string(),
                evidence_ref: evidence_ref.to_string(),
            })
            .await?
        {
            DirectoryOpResult::AttestationRows(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_attestations_referencing(
        &self,
        target_attestation_id: &str,
    ) -> Result<Vec<Attestation>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, the rooting view).
        match self
            .run_op(&DirectoryOp::ListAttestationsReferencing {
                target_attestation_id: target_attestation_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::AttestationRows(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_composers_referencing_any(
        &self,
        target_attestation_ids: &[String],
        attested_key_id: Option<&str>,
        attesting_key_id: Option<&str>,
    ) -> Result<Vec<Attestation>, Error> {
        // v59.1.2 (CIRISPersist#1162) — routed: `owner_of` reaches it through
        // the live-delegation fold's retraction read.
        match self
            .run_op(&DirectoryOp::ListComposersReferencingAny {
                target_attestation_ids: target_attestation_ids.to_vec(),
                attested_key_id: attested_key_id.map(str::to_owned),
                attesting_key_id: attesting_key_id.map(str::to_owned),
            })
            .await?
        {
            DirectoryOpResult::AttestationRows(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn attestations_binding_content(
        &self,
        content_sha256: &str,
    ) -> Result<Vec<Attestation>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::AttestationsBindingContent {
                content_sha256: content_sha256.to_string(),
            })
            .await?
        {
            DirectoryOpResult::AttestationRows(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    /// v61.4.0 (CIRISPersist#1260) — unsupported, as the binding query
    /// beside it is.
    async fn attestations_binding_content_with_placements(
        &self,
        content_sha256: &str,
    ) -> Result<Vec<Attestation>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::AttestationsBindingContentWithPlacements {
                content_sha256: content_sha256.to_string(),
            })
            .await?
        {
            DirectoryOpResult::AttestationRows(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    /// v53.1.0 (#979) — a capsule host stores no blobs through this surface;
    /// unsupported, as the binding query beside it is.
    async fn dag_manifests_of_chunk(
        &self,
        chunk_sha256: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::DagManifestsOfChunk {
                chunk_sha256: *chunk_sha256,
            })
            .await?
        {
            DirectoryOpResult::ChunkManifests(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    /// v31.1.0 (CIRISPersist#655) — routed (was `Error::Unsupported`). An
    /// exclusion plane a capsule host could write and never read back is the
    /// same defect #655 found on the serve side, one surface over.
    async fn revocations_for(&self, revoked_key_id: &str) -> Result<Vec<Revocation>, Error> {
        match self
            .run_op(&DirectoryOp::RevocationsFor {
                revoked_key_id: revoked_key_id.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::Revocations(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    /// v52.0.0 (CIRISPersist#784) — routed, as `revocations_for` is.
    async fn revocations_for_subject(
        &self,
        revoked_key_sha256_ed25519_raw: &str,
    ) -> Result<Vec<Revocation>, Error> {
        match self
            .run_op(&DirectoryOp::RevocationsForSubject {
                revoked_key_sha256_ed25519_raw: revoked_key_sha256_ed25519_raw.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::Revocations(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<IdentityOccurrence>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, the rooting view).
        match self
            .run_op(&DirectoryOp::ListIdentityOccurrencesFor {
                identity_key_id: identity_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::IdentityOccurrences(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    // v59.1.2 (CIRISPersist#1162) — routed (was `Unsupported`, #851):
    // `owner_of`'s `self_of_at` reads it, so a capsule consumer's owner walk
    // needs it.
    async fn list_identity_occurrences_by_occurrence_key(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<IdentityOccurrence>, Error> {
        match self
            .run_op(&DirectoryOp::ListIdentityOccurrencesByOccurrenceKey {
                occurrence_key_id: occurrence_key_id.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::IdentityOccurrences(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    // v59.1.2 (CIRISPersist#1162) — routed (was `Unsupported`, v52.0.0
    // #930): `owner_of` folds every granter through `self_of_at`, which
    // reads this history, so a capsule consumer's owner walk needs it.
    async fn list_identity_occurrence_history_by_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Vec<crate::federation::OccurrenceAssertion>, Error> {
        match self
            .run_op(&DirectoryOp::ListIdentityOccurrenceHistoryByOccurrence {
                occurrence_key_id: occurrence_key_id.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::OccurrenceHistory(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn lookup_identity_for_occurrence(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<IdentityOccurrence>, Error> {
        // #397 — routed (was Error::Unsupported). This is the reverse
        // occurrence→identity lookup the agent's embedded edge drives inside
        // `resolve_peer_kex_pubkeys`; unrouted, an explicit-hash canonical
        // (which cannot announce) was unrootable.
        match self
            .run_op(&DirectoryOp::LookupIdentityForOccurrence {
                occurrence_key_id: occurrence_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::IdentityOccurrence(v) => {
                // Ask 3 — make the resolve outcome self-evident (a swallowed
                // error here previously required an in-process resolver-map
                // snapshot to diagnose).
                if v.is_some() {
                    tracing::info!(
                        occurrence_key_id,
                        "directory: identity resolved for occurrence"
                    );
                } else {
                    tracing::warn!(
                        occurrence_key_id,
                        "directory: no identity bound for occurrence — peer cannot be \
                         rooted from this key (occurrence not registered)"
                    );
                }
                Ok(v)
            }
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_signed_identity_occurrences_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::SignedIdentityOccurrence>, Error> {
        // #418 replication read — routed so the embedded edge (CIRISEdge#305)
        // can re-publish an occurrence to a peer verbatim. Edge holds only the
        // transport signer, not the identity's federation key, so it cannot
        // re-sign; the signed tuple must round-trip byte-exact through the ABI.
        match self
            .run_op(&DirectoryOp::ListSignedIdentityOccurrencesFor {
                identity_key_id: identity_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::SignedIdentityOccurrences(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_signed_records(
        &self,
        kind: crate::federation::namespace::ReplicatedKind,
        subject_key_id: &str,
    ) -> Result<Vec<crate::federation::namespace::SignedReplicatedRecord>, Error> {
        // #425 uniform signed read — routed so the embedded edge's one
        // replication engine fetches every kind byte-exact through the ABI.
        match self
            .run_op(&DirectoryOp::ListSignedRecords {
                kind,
                subject_key_id: subject_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::SignedReplicatedRecords(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn lookup_family(&self, family_key_id: &str) -> Result<Option<Family>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::LookupFamily {
                family_key_id: family_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::Family(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_families_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<Family>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::ListFamiliesForMember {
                member_identity_key_id: member_identity_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::Families(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn lookup_community(&self, community_key_id: &str) -> Result<Option<Community>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::LookupCommunity {
                community_key_id: community_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::Community(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_communities_for_member(
        &self,
        member_identity_key_id: &str,
    ) -> Result<Vec<Community>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::ListCommunitiesForMember {
                member_identity_key_id: member_identity_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::Communities(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn put_family_membership_revocation(
        &self,
        revocation: SignedFamilyMembershipRevocation,
    ) -> Result<(), Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::PutFamilyMembershipRevocation { revocation })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn put_family_membership_widening(
        &self,
        widening: crate::federation::SignedFamilyMembershipWidening,
    ) -> Result<(), Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::PutFamilyMembershipWidening { widening })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_identity_occurrence_revocations_for(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<IdentityOccurrenceRevocation>, Error> {
        // #329 — routed (was Error::Unsupported). The raw revocation-plane
        // read; SEALING decisions should go through the trait's
        // `resolve_encryption_keys` (overridden below to route the composite
        // op) so the revocation comparator runs inside persist's `.so`.
        match self
            .run_op(&DirectoryOp::ListIdentityOccurrenceRevocationsFor {
                identity_key_id: identity_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::IdentityOccurrenceRevocations(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// #329 (CIRISServer#260 field hit) — OVERRIDE of the trait's default
    /// fold. The default decomposes into `lookup_identity_for_occurrence` +
    /// `list_identity_occurrence_revocations_for` and runs the validity
    /// window + the v16 `revokes()` re-establishment comparator IN THE
    /// CONSUMER'S BINARY — the #320 cross-cdylib skew class, on the
    /// seal-safety path (a cohabiting consumer pinned to an older persist
    /// crate would run a stale comparator against newer data). Routing the
    /// ONE composite op executes the whole fold inside persist's `.so`
    /// against persist's own comparator and clock.
    async fn resolve_encryption_keys(
        &self,
        occurrence_key_id: &str,
    ) -> Result<Option<crate::federation::EncryptionPubkeys>, Error> {
        match self
            .run_op(&DirectoryOp::ResolveEncryptionKeys {
                occurrence_key_id: occurrence_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::EncryptionKeys(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v17.4.0 — route the `scores` LIST read through the composite op so the
    /// §4.3 gate + ordered seek run in persist's `.so`.
    async fn list_scores(
        &self,
        caller_occurrence_key_id: &str,
        filter: crate::read::AttestationFilter,
        cursor: Option<crate::read::AttestationCursor>,
        limit: i64,
    ) -> Result<crate::read::ScoresPage, Error> {
        match self
            .run_op(&DirectoryOp::ListScores {
                caller_occurrence_key_id: caller_occurrence_key_id.to_string(),
                filter,
                cursor,
                limit,
            })
            .await?
        {
            DirectoryOpResult::Scores(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v17.4.0 — route the `scores` RESOLVE fold through the composite op (the
    /// #329 pattern): the whole gate + precedence + aggregation runs in
    /// persist's `.so`, never a stale comparator in the consumer's binary.
    async fn resolve_scores(
        &self,
        caller_occurrence_key_id: &str,
        filter: crate::read::AttestationFilter,
        policy: String,
        trace: bool,
    ) -> Result<crate::read::ComposedVerdict, Error> {
        match self
            .run_op(&DirectoryOp::ResolveScores {
                caller_occurrence_key_id: caller_occurrence_key_id.to_string(),
                filter,
                policy,
                trace,
            })
            .await?
        {
            DirectoryOpResult::ComposedVerdict(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v17.5.0 (#455) — route the owner-scope replication LOG walk through the
    /// capsule so edge's advertise sweep reaches the real (un-gated,
    /// lifecycle-blind, byte-faithful) enumeration inside persist's `.so`.
    async fn list_attestation_log(
        &self,
        subject_key_id: Option<&str>,
        cursor: Option<crate::read::AttestationCursor>,
        limit: i64,
    ) -> Result<crate::read::ScoresPage, Error> {
        match self
            .run_op(&DirectoryOp::ListAttestationLog {
                subject_key_id: subject_key_id.map(str::to_string),
                cursor,
                limit,
            })
            .await?
        {
            DirectoryOpResult::Scores(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v61.0.5 (CIRISPersist#1225) — the subject read, proxied.
    async fn list_attestations_naming_by_dimension(
        &self,
        subject_key_id: &str,
        dimension: &str,
        cursor: Option<crate::read::AttestationCursor>,
        limit: i64,
    ) -> Result<crate::read::ScoresPage, Error> {
        match self
            .run_op(&DirectoryOp::ListAttestationsNamingByDimension {
                subject_key_id: subject_key_id.to_owned(),
                dimension: dimension.to_owned(),
                cursor,
                limit,
            })
            .await?
        {
            DirectoryOpResult::Scores(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v61.1.0 (CIRISPersist#1190) — the narrowed serve read, proxied.
    async fn list_attestations_since_by_prefixes(
        &self,
        since: Option<crate::federation::types::ServePosition>,
        family_prefixes: &[String],
        limit: i64,
    ) -> Result<
        crate::federation::types::ServePage<crate::federation::types::ServedAttestation>,
        Error,
    > {
        match self
            .run_op(&DirectoryOp::ListAttestationsSinceByPrefixes {
                since,
                family_prefixes: family_prefixes.to_vec(),
                limit,
            })
            .await?
        {
            DirectoryOpResult::ServedAttestationPage(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v62.0.0 (v62 P8-fix5) — a row's voice state, proxied (the default's
    /// fold read answers empty through the proxy: every row would read
    /// `Waiting` with no reason).
    async fn voice_status(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<crate::federation::edition2::second_signer_voice::VoiceOutcome, Error> {
        match self
            .run_op(&DirectoryOp::VoiceStatus { row_id: row_id.0 })
            .await?
        {
            DirectoryOpResult::VoiceOutcome(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v62.0.0 (JSON-cut slice D) — the edition-2 serve listing, proxied.
    /// The trait default answers EMPTY, which a serving consumer would read
    /// as "nothing held" (the #1244 fail-open class), so the read crosses.
    async fn edition2_statements_since(
        &self,
        cursor: Option<&crate::federation::edition2::store::StatementCursor>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::store::ServedStatement>, Error> {
        match self
            .run_op(&DirectoryOp::Edition2StatementsSince {
                cursor: cursor.copied().map(Edition2Cursor::from),
                limit,
            })
            .await?
        {
            DirectoryOpResult::Edition2StatementPage(v) => Ok(v
                .into_iter()
                .map(|s| crate::federation::edition2::store::ServedStatement {
                    cursor: s.cursor.into(),
                    bytes: s.bytes,
                })
                .collect()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    // ── v62.0.0 (PX-fix1) — the edition-2 and fold store reads, proxied ──
    //
    // Each trait default answered empty / `None` / `false`, so every free
    // fold a consumer composes over this proxy (`genesis_in_force`,
    // `held_keys_for_kid`, `bytes_servable`, `is_held_back`, the group serve
    // filter, ...) read "nothing held" — fail-open (the #1244 class). Each
    // read crosses to the host's store; the defaults now refuse.

    async fn edition2_statements_about(
        &self,
        family: &str,
        sub: &str,
    ) -> Result<Vec<Vec<u8>>, Error> {
        match self
            .run_op(&DirectoryOp::Edition2StatementsAbout {
                family: family.to_owned(),
                sub: sub.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::Edition2Statements(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn edition2_voices(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Vec<Vec<u8>>, Error> {
        match self
            .run_op(&DirectoryOp::Edition2Voices { row_id: row_id.0 })
            .await?
        {
            DirectoryOpResult::Edition2Statements(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn edition2_rows_authored_in_family(
        &self,
        family: &str,
        author: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, Error> {
        match self
            .run_op(&DirectoryOp::Edition2RowsAuthored {
                family: family.to_owned(),
                author: author.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::Edition2RowIds(v) => Ok(v
                .into_iter()
                .map(crate::federation::edition2::names::RowId)
                .collect()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn edition2_rows_of_key(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, Error> {
        match self
            .run_op(&DirectoryOp::Edition2RowsOfKey {
                key: key.to_owned(),
                after: after.map(|r| r.0),
                limit: u64::try_from(limit).unwrap_or(u64::MAX),
            })
            .await?
        {
            DirectoryOpResult::Edition2RowIds(v) => Ok(v
                .into_iter()
                .map(crate::federation::edition2::names::RowId)
                .collect()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn edition2_rows_open_of_key(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, Error> {
        match self
            .run_op(&DirectoryOp::Edition2RowsOpenOfKey {
                key: key.to_owned(),
                after: after.map(|r| r.0),
                limit: u64::try_from(limit).unwrap_or(u64::MAX),
            })
            .await?
        {
            DirectoryOpResult::Edition2RowIds(v) => Ok(v
                .into_iter()
                .map(crate::federation::edition2::names::RowId)
                .collect()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn edition2_rows_addressed_to(
        &self,
        key: &str,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: usize,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, Error> {
        match self
            .run_op(&DirectoryOp::Edition2RowsAddressedTo {
                key: key.to_owned(),
                after: after.map(|r| r.0),
                limit: u64::try_from(limit).unwrap_or(u64::MAX),
            })
            .await?
        {
            DirectoryOpResult::Edition2RowIds(v) => Ok(v
                .into_iter()
                .map(crate::federation::edition2::names::RowId)
                .collect()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn edition2_rows_naming(
        &self,
        named: &crate::federation::edition2::names::RowId,
        role: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, Error> {
        match self
            .run_op(&DirectoryOp::Edition2RowsNaming {
                named: named.0,
                role: role.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::Edition2RowIds(v) => Ok(v
                .into_iter()
                .map(crate::federation::edition2::names::RowId)
                .collect()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn edition2_objects(&self, typ: &str) -> Result<Vec<Vec<u8>>, Error> {
        match self
            .run_op(&DirectoryOp::Edition2Objects {
                typ: typ.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::Edition2Statements(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn edition2_statement(&self, statement_id: &[u8; 32]) -> Result<Option<Vec<u8>>, Error> {
        match self
            .run_op(&DirectoryOp::Edition2Statement {
                statement_id: *statement_id,
            })
            .await?
        {
            DirectoryOpResult::OptionalBytes(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn edition2_statement_ids_since(
        &self,
        after: Option<&[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<String>, Error> {
        match self
            .run_op(&DirectoryOp::Edition2StatementIdsSince {
                after: after.copied(),
                limit,
            })
            .await?
        {
            DirectoryOpResult::Edition2StatementIds(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn fold_held(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::HeldReason>, Error> {
        match self
            .run_op(&DirectoryOp::FoldHeld { row_id: row_id.0 })
            .await?
        {
            DirectoryOpResult::FoldHeldReason(h) => Ok(h.map(Into::into)),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn fold_held_page(
        &self,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::fold::HeldReason>, Error> {
        match self
            .run_op(&DirectoryOp::FoldHeldPage {
                after: after.map(|r| r.0),
                limit,
            })
            .await?
        {
            DirectoryOpResult::FoldHeldReasons(v) => Ok(v.into_iter().map(Into::into).collect()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn fold_dependents(
        &self,
        read_keys: &[String],
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, Error> {
        match self
            .run_op(&DirectoryOp::FoldDependents {
                read_keys: read_keys.to_vec(),
            })
            .await?
        {
            DirectoryOpResult::Edition2RowIds(v) => Ok(v
                .into_iter()
                .map(crate::federation::edition2::names::RowId)
                .collect()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn fold_state(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::FoldState>, Error> {
        match self
            .run_op(&DirectoryOp::FoldState { row_id: row_id.0 })
            .await?
        {
            DirectoryOpResult::FoldStateOf(f) => Ok(f.map(Into::into)),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn fold_slot_rows(
        &self,
        slot: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, Error> {
        match self
            .run_op(&DirectoryOp::FoldSlotRows {
                slot: slot.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::Edition2RowIds(v) => Ok(v
                .into_iter()
                .map(crate::federation::edition2::names::RowId)
                .collect()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn fold_slot_held(&self, slot: &str) -> Result<bool, Error> {
        match self
            .run_op(&DirectoryOp::FoldSlotHeld {
                slot: slot.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::Bool(b) => Ok(b),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn fold_any_refolding(&self) -> Result<bool, Error> {
        match self.run_op(&DirectoryOp::FoldAnyRefolding {}).await? {
            DirectoryOpResult::Bool(b) => Ok(b),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v62.0.0 (PX-fix1) — the node-local touch, proxied: the replacement for
    /// the retired signed `put_touch_claim` (RULINGS: a touch claim is
    /// node-local), answered by the host's own floor.
    async fn put_touch_claim_local(
        &self,
        target_key_id: &str,
        target_kind: &str,
        fresh_as_of: chrono::DateTime<chrono::Utc>,
        cohort_scope: &str,
    ) -> Result<crate::federation::freshness::TouchApplyOutcome, Error> {
        match self
            .run_op(&DirectoryOp::PutTouchClaimLocal {
                target_key_id: target_key_id.to_owned(),
                target_kind: target_kind.to_owned(),
                fresh_as_of,
                cohort_scope: cohort_scope.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::TouchApplied(o) => Ok(o),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v62.0.0 (PX-fix1) — the floor this node holds, proxied.
    async fn freshness_floor(
        &self,
        target_key_id: &str,
        target_kind: &str,
    ) -> Result<Option<types::FreshnessFloor>, Error> {
        match self
            .run_op(&DirectoryOp::FreshnessFloor {
                target_key_id: target_key_id.to_owned(),
                target_kind: target_kind.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::FreshnessFloorOf(f) => Ok(f),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v61.1.0 (CIRISPersist#1163) — the owner-binding feed, proxied.
    async fn list_owner_bindings_since(
        &self,
        since: Option<crate::federation::types::ServePosition>,
        limit: i64,
    ) -> Result<
        crate::federation::types::ServePage<crate::federation::types::OwnerBindingChange>,
        Error,
    > {
        match self
            .run_op(&DirectoryOp::ListOwnerBindingsSince { since, limit })
            .await?
        {
            DirectoryOpResult::OwnerBindingPage(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v17.8.0 (#469) — route the seeder-bridge bookmark write through the
    /// capsule so edge's `resolve_announce_cold_start` Advisory admit path can
    /// record LAN-announced peers without an admission.
    async fn record_announced_peer(
        &self,
        key_id: &str,
        pubkey_ed25519_base64: &str,
        pubkey_ml_dsa_65_base64: Option<&str>,
        claimed_identity_type: Option<&str>,
        last_seen: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::RecordAnnouncedPeer {
                key_id: key_id.to_owned(),
                pubkey_ed25519_base64: pubkey_ed25519_base64.to_owned(),
                pubkey_ml_dsa_65_base64: pubkey_ml_dsa_65_base64.map(str::to_owned),
                claimed_identity_type: claimed_identity_type.map(str::to_owned),
                last_seen,
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v17.8.0 (#469) — the live advisory-peer bookmarks via the capsule.
    async fn list_announced_peers(
        &self,
    ) -> Result<Vec<crate::federation::types::AnnouncedPeer>, Error> {
        match self.run_op(&DirectoryOp::ListAnnouncedPeers).await? {
            DirectoryOpResult::AnnouncedPeers(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v21.0.0 (#502 E7) — the revocation-folded `consent_peer_set` read
    /// via the capsule.
    async fn list_consent_peers(&self, node_key_id: &str) -> Result<Vec<String>, Error> {
        match self
            .run_op(&DirectoryOp::ListConsentPeers {
                node_key_id: node_key_id.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::ConsentPeers(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v21.0.0 (CIRISPersist#504 FLOOR) — the signed location-proof bulk
    /// read via the capsule.
    async fn list_signed_location_proofs_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedLocationProof>, Error> {
        match self
            .run_op(&DirectoryOp::ListSignedLocationProofsSince { since, limit })
            .await?
        {
            DirectoryOpResult::SignedLocationProofs(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v50.0.0 (CIRISPersist#917) — the typed unattributed door crosses whole.
    /// The trait default would plan on THIS side, where `get_attestation` is
    /// `Unsupported`, and fall back to plan-free apply over the untyped
    /// `PutAttestation` op — reporting a re-offer of a held row as `Inserted`
    /// and a conflict as an untyped backend error.
    async fn apply_replicated_attestation(
        &self,
        attestation: SignedAttestation,
    ) -> Result<crate::federation::attestation_apply::ReplicatedAttestationOutcome, Error> {
        match self
            .run_op(&DirectoryOp::ApplyReplicatedAttestation { attestation })
            .await?
        {
            DirectoryOpResult::ReplicatedAttestationOutcome(o) => Ok(o),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v31.1.0 (CIRISPersist#662) — the signed accord EVIDENCE cursor, routed.
    async fn list_signed_accord_quorum_evidence_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::accord_carriage::AccordQuorumEvidence>, Error> {
        match self
            .run_op(&DirectoryOp::ListSignedAccordQuorumEvidenceSince { since, limit })
            .await?
        {
            DirectoryOpResult::AccordQuorumEvidence(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v31.1.0 (CIRISPersist#662) — the RECEIVE half, routed as ONE op so the
    /// re-tally runs inside persist's `.so`. The five primitives the free
    /// function composes are `Unsupported` on this proxy; without this a
    /// capsule host could serve evidence and never rebuild from it.
    async fn apply_replicated_accord_evidence(
        &self,
        evidence: &crate::federation::accord_carriage::AccordQuorumEvidence,
    ) -> Result<crate::federation::accord_carriage::AccordEvidenceAdmission, Error> {
        match self
            .run_op(&DirectoryOp::ApplyReplicatedAccordEvidence {
                evidence: evidence.clone(),
            })
            .await?
        {
            DirectoryOpResult::AccordEvidenceAdmitted(v) => Ok(v),
            // Reconstructed as the SAME typed errors the far side raised, so
            // `kind()` reads `accord_evidence_unverified` /
            // `accord_evidence_carrier_malformed` on both sides of the ABI.
            // A carrier keys its retry/quarantine decision on those tokens.
            DirectoryOpResult::AccordEvidenceRefused {
                proposal_digest,
                reason,
            } => Err(Error::AccordEvidenceUnverified {
                proposal_digest,
                reason,
            }),
            DirectoryOpResult::AccordEvidenceCarrierRefused {
                proposal_digest,
                participations,
                roster_seats,
                reason,
            } => Err(Error::AccordEvidenceCarrierMalformed {
                proposal_digest,
                participations,
                roster_seats,
                reason,
            }),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v21.1.0 (CIRISPersist#507c) — structural mirror of
    /// [`Self::list_signed_key_records_since`].
    async fn list_signed_transport_destinations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedTransportDestination>, Error> {
        match self
            .run_op(&DirectoryOp::ListSignedTransportDestinationsSince { since, limit })
            .await?
        {
            DirectoryOpResult::SignedTransportDestinationsSince(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v21.1.0 (CIRISPersist#507c) — structural mirror of
    /// [`Self::list_signed_key_records_since`]; federation-tier-only rows
    /// (the E5 invariant).
    async fn list_attestations_since(
        &self,
        since: Option<(chrono::DateTime<chrono::Utc>, String)>,
        limit: u32,
    ) -> Result<Vec<crate::federation::ServedAttestation>, Error> {
        match self
            .run_op(&DirectoryOp::ListAttestationsSince { since, limit })
            .await?
        {
            DirectoryOpResult::Attestations(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v21.1.0 (CIRISPersist#507b) — the content-hash point-read via the
    /// capsule.
    async fn lookup_signed_record_by_content_hash(
        &self,
        kind: &str,
        content_hash: &str,
    ) -> Result<Option<Vec<u8>>, Error> {
        match self
            .run_op(&DirectoryOp::LookupSignedRecordByContentHash {
                kind: kind.to_owned(),
                content_hash: content_hash.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::OptionalBytes(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// v21.1.0 (CIRISPersist#507b) — the full-rebuild backfill via the
    /// capsule.
    /// CIRISPersist#785 — #780's held-hash read, routed. It shipped in
    /// v38.7.0 with a default body and no op, so a capsule consumer reached
    /// the default and got `Unsupported`.
    /// v60.0.0 (CIRISPersist#1105) — the family-scoped held-hash read,
    /// routed.
    async fn list_key_plane_wire_hashes_since(
        &self,
        family: &str,
        after_content_hash: Option<&str>,
        limit: u32,
    ) -> Result<Vec<String>, Error> {
        match self
            .run_op(&DirectoryOp::ListKeyPlaneWireHashesSince {
                family: family.to_owned(),
                after_content_hash: after_content_hash.map(str::to_owned),
                limit,
            })
            .await?
        {
            DirectoryOpResult::WireHashes(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn list_wire_hashes_since(
        &self,
        kind: &str,
        after_content_hash: Option<&str>,
        limit: u32,
    ) -> Result<Vec<String>, Error> {
        match self
            .run_op(&DirectoryOp::ListWireHashesSince {
                kind: kind.to_owned(),
                after_content_hash: after_content_hash.map(str::to_owned),
                limit,
            })
            .await?
        {
            DirectoryOpResult::WireHashes(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// CIRISPersist#785 — record that a hash exists, unheld.
    async fn insert_known_wire_hash(
        &self,
        kind: &str,
        content_hash: &str,
        advertised_by: Option<&str>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), Error> {
        match self
            .run_op(&DirectoryOp::InsertKnownWireHash {
                kind: kind.to_owned(),
                content_hash: content_hash.to_owned(),
                advertised_by: advertised_by.map(str::to_owned),
                now,
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// CIRISPersist#785 — is this hash known to exist?
    async fn known_wire_hash_contains(
        &self,
        kind: &str,
        content_hash: &str,
    ) -> Result<bool, Error> {
        match self
            .run_op(&DirectoryOp::KnownWireHashContains {
                kind: kind.to_owned(),
                content_hash: content_hash.to_owned(),
            })
            .await?
        {
            DirectoryOpResult::Bool(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// CIRISPersist#785 — page the KNOWN set, cursored on the hash.
    async fn list_known_wire_hashes_since(
        &self,
        kind: &str,
        after_content_hash: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::federation::KnownWireHash>, Error> {
        match self
            .run_op(&DirectoryOp::ListKnownWireHashesSince {
                kind: kind.to_owned(),
                after_content_hash: after_content_hash.map(str::to_owned),
                limit,
            })
            .await?
        {
            DirectoryOpResult::KnownWireHashes(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    /// CIRISPersist#785 — evict on a caller-supplied cutoff.
    async fn evict_known_wire_hashes(
        &self,
        cutoff: chrono::DateTime<chrono::Utc>,
        bound: u64,
    ) -> Result<crate::federation::KnownHashEviction, Error> {
        match self
            .run_op(&DirectoryOp::EvictKnownWireHashes { cutoff, bound })
            .await?
        {
            DirectoryOpResult::KnownHashEviction(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn rebuild_signed_wire_index(&self) -> Result<u64, Error> {
        match self.run_op(&DirectoryOp::RebuildSignedWireIndex).await? {
            DirectoryOpResult::U64(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn list_family_membership_revocations_for(
        &self,
        family_key_id: &str,
    ) -> Result<Vec<FamilyMembershipRevocation>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::ListFamilyMembershipRevocationsFor {
                family_key_id: family_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::FamilyMembershipRevocations(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_live_consent_grants_by(
        &self,
        node_key_id: &str,
    ) -> Result<Vec<Attestation>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::ListLiveConsentGrantsBy {
                node_key_id: node_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::AttestationRows(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn edition2_roster_proposal(
        &self,
        row_id_hex: &str,
    ) -> Result<Option<crate::federation::self_roster::SelfRosterReceipt>, Error> {
        // v62.0.0 (round 3, O1 fix 5) — one receipt of the edition-2 rooting
        // view (the roster fold's "did this row land here").
        match self
            .run_op(&DirectoryOp::Edition2RosterProposal {
                row_id_hex: row_id_hex.to_string(),
            })
            .await?
        {
            DirectoryOpResult::SelfRosterReceipts(v) => Ok(v.into_iter().next()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_settled_edition2_roster_proposals(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, Error> {
        // v62.0.0 (round 3, L1) — the edition-2 rooting view, as
        // `list_settled_self_roster_proposals`.
        match self
            .run_op(&DirectoryOp::ListSettledEdition2RosterProposals {
                identity_key_id: identity_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::SelfRosterReceipts(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_community_membership_revocations_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<CommunityMembershipRevocation>, Error> {
        // v61.4.2 — the removal half of a room's active roster (Edge's call
        // join reads record + widenings − revocations through the capsule).
        match self
            .run_op(&DirectoryOp::ListCommunityMembershipRevocationsFor {
                community_key_id: community_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::CommunityMembershipRevocations(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_community_membership_widenings_for(
        &self,
        community_key_id: &str,
    ) -> Result<Vec<crate::federation::CommunityMembershipWidening>, Error> {
        // v61.4.2 — the growth half of a room's active roster.
        match self
            .run_op(&DirectoryOp::ListCommunityMembershipWideningsFor {
                community_key_id: community_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::CommunityMembershipWidenings(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_family_membership_widenings_for(
        &self,
        family_key_id: &str,
    ) -> Result<Vec<types::FamilyMembershipWidening>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::ListFamilyMembershipWideningsFor {
                family_key_id: family_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::FamilyMembershipWidenings(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_location_proofs_for(
        &self,
        subject_key_id: &str,
    ) -> Result<Vec<LocationProof>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::ListLocationProofsFor {
                subject_key_id: subject_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::LocationProofs(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn withdraw_location_proof(&self, proof: SignedLocationProof) -> Result<(), Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::WithdrawLocationProof { proof })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn communities_containing(&self, cell_id: &str) -> Result<Vec<Community>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::CommunitiesContaining {
                cell_id: cell_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::Communities(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }

    async fn get_attestation(&self, attestation_id: &str) -> Result<Option<Attestation>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, the rooting view).
        match self
            .run_op(&DirectoryOp::GetAttestation {
                attestation_id: attestation_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::Attestation(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn enter_mesh(
        &self,
        attestation_id: &str,
        ci: &crate::federation::ContextualIntegrity,
        custody: &crate::federation::TierPromotionCustody,
    ) -> Result<crate::federation::MeshCrossingOutcome, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::EnterMesh {
                attestation_id: attestation_id.to_string(),
                ci: ci.clone(),
                custody: custody.clone(),
            })
            .await?
        {
            DirectoryOpResult::MeshCrossing(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn get_accord_proposal(
        &self,
        proposal_digest: &str,
    ) -> Result<Option<accord_quorum::StoredProposal>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::GetAccordProposal {
                proposal_digest: proposal_digest.to_string(),
            })
            .await?
        {
            DirectoryOpResult::AccordProposal(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_accord_proposals_by_anchor(
        &self,
        action: &str,
        prior_family_digest: &str,
    ) -> Result<Vec<accord_quorum::StoredProposal>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::ListAccordProposalsByAnchor {
                action: action.to_string(),
                prior_family_digest: prior_family_digest.to_string(),
            })
            .await?
        {
            DirectoryOpResult::AccordProposals(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn list_accord_participations(
        &self,
        proposal_digest: &str,
    ) -> Result<Vec<accord_quorum::StoredParticipation>, Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::ListAccordParticipations {
                proposal_digest: proposal_digest.to_string(),
            })
            .await?
        {
            DirectoryOpResult::AccordParticipations(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn get_accord_decision(
        &self,
        proposal_digest: &str,
    ) -> Result<Option<accord_quorum::StoredDecision>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::GetAccordDecision {
                proposal_digest: proposal_digest.to_string(),
            })
            .await?
        {
            DirectoryOpResult::AccordDecision(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn set_active_halt(
        &self,
        family_key_id: &str,
        active_halt_id: &str,
        latch_json: Option<&str>,
    ) -> Result<(), Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::SetActiveHalt {
                family_key_id: family_key_id.to_string(),
                active_halt_id: active_halt_id.to_string(),
                latch_json: latch_json.map(str::to_owned),
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn get_active_halt(
        &self,
        family_key_id: &str,
    ) -> Result<Option<accord_quorum::ActiveHalt>, Error> {
        // v61.4.0 (CIRISPersist#1244 round 2, a fail-open trust read).
        match self
            .run_op(&DirectoryOp::GetActiveHalt {
                family_key_id: family_key_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::ActiveHalt(v) => Ok(v),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
    async fn clear_active_halt(
        &self,
        family_key_id: &str,
        active_halt_id: &str,
    ) -> Result<(), Error> {
        // v61.4.2 (the capsule stub sweep).
        match self
            .run_op(&DirectoryOp::ClearActiveHalt {
                family_key_id: family_key_id.to_string(),
                active_halt_id: active_halt_id.to_string(),
            })
            .await?
        {
            DirectoryOpResult::Unit => Ok(()),
            DirectoryOpResult::Err(s) => Err(Error::Backend(s)),
            _ => Err(Error::Backend(
                "directory ops proxy: unexpected result variant".into(),
            )),
        }
    }
}

/// v60.0.0 (CIRISPersist#787) — the consumer side of every op.
#[cfg(test)]
mod proxy_gate {
    /// The ops a consumer never reaches through an [`OpsDirectory`] trait
    /// method, each with why. Every other op must be constructed by the proxy.
    ///
    /// [`OpsDirectory`]: super::OpsDirectory
    const DISPATCH_ONLY: &[(&str, &str)] = &[
        (
            "ReachableUnderScope",
            "a free fold (`reachable_under_scope_with_reasons`) persist runs over its own \
             directory; no `FederationDirectory` method exists to proxy",
        ),
        (
            "VerifyHybridViaDirectory",
            "retired at v62.0.0 (F0-cp5): kept so an old consumer's op is answered with \
             `Unsupported`, never issued by a current proxy",
        ),
        // v62.0.0 (round 6) — the accord proposal / participation / decision
        // trait doors are deleted (JSON-cut slice F; a roster change is a later
        // genesis bundle); their append-only ops stay as refusing arms.
        // v62.0.0 (PX-fix3, 4g merge) — PX-fix3's `PutLineageHeadCosign` row is
        // the one 4f-regen already carries (below); one row per op.
        (
            "PutAccordDecision",
            "retired at v62.0.0 (slice F): its trait door is deleted; the op stays so an \
             old consumer's call is refused by name, never issued by a current proxy",
        ),
        (
            "PutAccordParticipation",
            "retired at v62.0.0 (slice F): its trait door is deleted; the op stays so an \
             old consumer's call is refused by name, never issued by a current proxy",
        ),
        (
            "PutAccordProposal",
            "retired at v62.0.0 (slice F): its trait door is deleted; the op stays so an \
             old consumer's call is refused by name, never issued by a current proxy",
        ),
        (
            "VerifyCompositeViaDirectory",
            "the verify runs inside persist's .so against its own vtable, by design: a \
             consumer-side proxy would reintroduce the vtable skew the op exists to avoid",
        ),
        // v62.0.0 (AU-fix2; CC 2.7.11) — the host's whole answer is a free
        // fold over the host's store; the consumer sends the op.
        (
            "AdmissionUnitRunnable",
            "`edition2::admission_unit::admission_unit_runnable` is a free fold persist runs \
             over its own directory (every leg on the host's store); no trait method to proxy",
        ),
        (
            "BuildDelegationGraph",
            "a free walk persist runs over its own directory; no trait method to proxy",
        ),
        // v62.0.0 (4f-regen) — F0-cp9r deleted the lineage-head cosign door
        // (one verify path); the op stays as a refusing arm for the ABI.
        (
            "PutLineageHeadCosign",
            "retired at v62.0.0 (F0-cp9r): its trait door is deleted and its arm \
             refuses; the op stays for the ABI, never issued by a current proxy",
        ),
        // v62.0.0 (RL-fix1, ruling (B)) — free doors and reads persist runs
        // over its own directory.
        (
            "ApplyReplicatedStatementAtFeed",
            "`edition2::ingest::apply_replicated_statement_at_feed` is a free door persist \
             runs over its own directory; no trait method to proxy",
        ),
        (
            "AccordRescanNeeded",
            "`edition2::accord_rescan::rescan_needed` is a free read over the genesis in \
             force and the watermarks; no trait method to proxy",
        ),
        (
            "AckAccordRescan",
            "`edition2::accord_rescan::ack_rescan` is a free door over the watermark store; \
             no trait method to proxy",
        ),
        // v62.0.0 (RL-fix3) — the contact path's free doors and reads.
        (
            "RecordDialHints",
            "`edition2::contact::record_dial_hints` is a free door (bounds and the CC 2.6.8 \
             guard) persist runs over its own directory",
        ),
        (
            "DialHintsFor",
            "`edition2::contact::dial_hints_for` is a free read over the dial-hint store, not a trait method to proxy",
        ),
        (
            "ListDialHints",
            "`edition2::contact::list_dial_hints` is a free read over the dial-hint store, not a trait method to proxy",
        ),
        (
            "RemoveDialHints",
            "`edition2::contact::remove_dial_hints` is a free door over the dial-hint store, not a trait method to proxy",
        ),
        (
            "AdmitPreSealAnswer",
            "`edition2::contact::admit_pre_seal_answer` is a free door persist runs over its \
             own directory (pure checks, then the replicated door)",
        ),
        (
            "AdmitContactOwnerRows",
            "`edition2::contact::admit_contact_owner_rows` is a free door persist runs over \
             its own directory",
        ),
        (
            "ServeStanding",
            "`edition2::serve::serve_standing` is a free read over this store's node key and \
             its own standing chain, not a trait method to proxy",
        ),
        (
            "PutIdentityOccurrenceRevocation",
            "retired at v59.0.0: kept so an old consumer's op is answered with the typed \
             `federation_envelope_kind_retired` refusal, never issued by a current proxy",
        ),
        (
            "TrustRootValid",
            "`trust_root::trust_root_valid` is a free function over the directory, not a \
             trait method",
        ),
        (
            "CapabilityRootsToTrustedRoot",
            "`trust_root::capability_roots_to_trusted_root` is a free function over the \
             directory, not a trait method",
        ),
        (
            "ResolveTransitEligibility",
            "`trust_root::resolve_transit_eligibility` is a free, fail-closed function over \
             the directory, not a trait method",
        ),
        // v62.0.0 (JSON-cut slice D) — the edition-2 doors are free functions
        // over the directory; the consumer sends the op.
        (
            "PutEdition2Statement",
            "`edition2::ingest::put_statement` is a free door persist runs over its own \
             directory, so every gate runs on the host's store; no trait method to proxy",
        ),
        // v62.0.0 (LF-fix2, T5) — `ApplyReplicatedStatement` left this list:
        // the proxy's `replicated_statement_door` builds it (the whole
        // replicated door, routed).
        (
            "BundlesInForce",
            "`edition2::genesis::bundles_in_force` is a free fold over the held genesis \
             lineage, not a trait method",
        ),
        (
            "PutGenesisBundle",
            "`edition2::genesis::put_genesis_bundle` is a free door persist runs over its own \
             directory (Verify's reader, then one transaction); no trait method to proxy",
        ),
        (
            "RebindHeldFor",
            "`edition2::transport_rebind::rebind_held_for` is a free read over the held \
             genesis lineage and re-bind voices, not a trait method",
        ),
        (
            "PeerRooting",
            "`edition2::peer_rooting::peer_rooting` is a free read over the held genesis, \
             key plane and trust rows, not a trait method",
        ),
        (
            "MayPublishFederationRendezvous",
            "`age::may_publish_federation_rendezvous` is a free authoring check over the held \
             age rows, not a trait method; the host sends the op before it publishes",
        ),
    ];

    /// The body of the first `{ … }` block opening at or after `at`.
    fn block(src: &str, at: usize) -> &str {
        let open = at + src[at..].find('{').expect("a block");
        let mut depth = 0usize;
        for (k, c) in src[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &src[open..open + k];
                    }
                }
                _ => {}
            }
        }
        panic!("unterminated block");
    }
}
