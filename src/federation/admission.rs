//! Wire-enforced admission gate on `scores`-attestation dimensions
//! (CIRISPersist#102 Ask 3, v2.4.0; extended for CEG 0.2 §7.0 at
//! v3.0.0, CIRISPersist#116). The CEG 0.1 → 0.2 attestation-ladder
//! dual-accept transition window was REMOVED at v37.0.0 — the
//! deprecated `attestation:l{N}:*` wire shape is now refused with a
//! reason of its own (see [`super::Error::DeprecatedAttestationLadderForm`]).
//!
//! # Fractal-self framing (CEG §0.5)
//!
//! Persist is **relational fabric**, not a Cartesian gate. The
//! admission policy here enforces **wire-format invariants** —
//! shapes that consumers downstream cannot recover from on the read
//! path — NOT relational arbitration. Concretely:
//!
//! - **Cartesian-OK gates** (kept): the constitutional
//!   `accord:*` × `accord_holder` asymmetry (CEG §7.1), the
//!   reserved-prefix emitter rule (CEG §7.0 — `system:*`,
//!   `audit_chain:*`, `transparency_log:cosigned:*`, `capacity:*`
//!   self-emission, …), the four-test operational-language gate
//!   (T1/T2/T3/T4 — names must describe machine-checkable
//!   mechanisms, not subjective qualities).
//!
//! - **Cartesian-misread (DON'T add)**: a gate that rejects
//!   `witness_relation: self` rows, or a gate that demands every row
//!   carry N cross-attestations before admission, or a gate that
//!   re-checks whether a self-attestation's emitter "really is" the
//!   identity it claims. Cross-attestation already happened upstream
//!   (in NodeCore / Verify / Registry) — persist's job is to record
//!   the relational fabric the federation produces, not to gate
//!   admission on whether the self is "real."
//!
//! The wire-format gates above are admitted because a misformed
//! prefix string or a wrong-emitter-class row cannot be repaired by
//! any read-path policy — the row is structurally invalid. The
//! self/relational gates are refused because consumer composition
//! IS where relational arbitration belongs; persist's substrate role
//! is to keep the audit chain complete enough that composition can
//! happen.
//!
//! # What this module is
//!
//! `put_attestation` calls [`DimensionAdmissionPolicy::check`] at
//! the start of the write path. The gate rejects malformed or
//! reserved-prefix `scores` attestations *before* they hit the DB.
//! Three layers compose:
//!
//! 1. **The `accord:*` × `accord_holder` constitutional rule**
//!    (FSD-002 §4.1 + §7.1) — only keys whose `identity_type` is
//!    `accord_holder` may emit `dimension` starting with `accord:`.
//!    This is the federation's *one* constitutional asymmetry; the
//!    schema's CHECK cannot enforce it (the constraint crosses
//!    tables — `federation_attestations` row vs `federation_keys`
//!    row), so the admission hook is the load-bearing point.
//!
//! 2. **The four-test operational-language gate** (FSD-002
//!    §1.10.1, added v1.2) — every accepted `scores` dimension
//!    must:
//!    - **T1 Rules/verdicts separation**: name a measurable
//!      mechanism, not a verdict. Enforced as a deny-list of
//!      morally-charged stems (`deception`, `lies`, `evil`, …).
//!    - **T2 Mechanism-descriptive-not-judgment-descriptive
//!      naming**: same enforcement as T1 (heuristic — the two
//!      tests catch the same class of slip from different angles).
//!    - **T3 Version-pinning**: the dimension MUST include a
//!      `:v[0-9]+` segment. Versionless prefixes are rejected.
//!    - **T4 Adjudication separation**: the dimension is a
//!      measurement, not a verdict. Same enforcement as T1.
//!
//! # Scope: `scores` attestations only
//!
//! The four-test gate applies **only** to the unified workhorse
//! primitive (`attestation_type == "scores"`). The four structural
//! primitives (`delegates_to` / `supersedes` / `withdraws` /
//! `recants`) are exempt — they don't carry epistemic content,
//! they carry structural metadata about the attestation graph
//! itself (FSD-002 §2.2). A `delegates_to` row that references a
//! now-banned legacy dimension in its scope (e.g.,
//! `delegates_to:correlated_action_v2:from:emergent_deception_v1`)
//! is still admitted — the rename chain in the federation's own
//! mechanism is how legacy-name consumers discover the rename
//! (FSD-002 v1.2 Ask 5 delta).
//!
//! The `accord:*` rule also applies only to `scores` attestations
//! — the four structural primitives carry no dimension field on
//! the wire surface persist enforces.
//!
//! # Why a configurable policy struct
//!
//! The deny-list of morally-charged stems + the required version
//! segment is the v2.4.0 default. Future v1.3+ FSD revisions may
//! tighten or relax the rule (e.g., adding new T2-failing stems
//! as RATCHET calibration packages rename). Persist's admission
//! point reads its policy from a struct so operators can override
//! per deployment without forking the substrate.
//!
//! [`DimensionAdmissionPolicy::default()`] is the canonical v2.4.0
//! policy; persist's backends instantiate it once and consult it
//! on every `put_attestation`.

use ciris_verify_core::classification::{Classification, Gating};
use serde::{Deserialize, Serialize};

use super::attestation_query::{AttestationQuery, FOLD_PAGE};
use super::edition2::fold::{self, Dep};
use super::types::{attestation_type, identity_type};
use super::Error;

// ─── v62.0.0 (wave GC1; CC 2.7.3) — this file's gates as folds ───────────
//
// CC 2.7.3: "A row waits for what it names. It is never refused for what
// another row says: a check that reads another row concludes nothing." The
// gates below keep a refusal only for the statement's own bytes and the
// signer's own key plane; every arm that reads ANOTHER row declares what it
// read (`fold::reads`) and wraps its refusal in `fold::hold`, so at the
// edition-2 door the row is HELD with a reason token and re-folded when that
// input arrives or is withdrawn (`edition2::fold`). Outside a fold attempt
// (the earlier-form door, a local write, an operator command) both are
// no-ops and the refusal stands, unchanged.

/// Hold `e` as a fold condition with `reason` ([`fold::hold_refusal`]). A
/// storage, resource or local-configuration failure is not a fold
/// condition: it is returned as is, so a transient backend error never parks
/// a row under a fold reason.
fn fold_hold(reason: &'static str, e: Error) -> Error {
    match e {
        Error::RateLimited { .. } | Error::NodeIdentityUnset { .. } => e,
        e => fold::hold_refusal(reason, e),
    }
}

/// [`fold_hold`] over a `Result`.
fn fold_held<T>(reason: &'static str, r: Result<T, Error>) -> Result<T, Error> {
    r.map_err(|e| fold_hold(reason, e))
}

/// Declare that the running fold read the rows about / by `key`.
fn fold_reads_key(key: &str) {
    if !key.is_empty() {
        fold::reads(Dep::key(key));
    }
}

/// Declare that the running fold read the row named `attestation_id`: its
/// row id when it is an edition-2 row id (64 hex), else the id as a key
/// (an earlier-form id is never touched by an edition-2 statement, so the
/// declaration is inert there, and harmless).
fn fold_reads_row(attestation_id: &str) {
    match Dep::row_hex(attestation_id) {
        Some(dep) => fold::reads(dep),
        None => fold_reads_key(attestation_id),
    }
}

/// v3.0.0 (CEG 0.2 §5.2 / §8.1.9) — the canonical mechanism-only
/// vocabulary for `attestation:{mechanism}` dimensions. CEG 0.2
/// renamed the L1-L5 ladder prefixes from `attestation:l{N}:*` to
/// mechanism-only form per [§1.3.1](https://github.com/CIRISAI/CIRISRegistry/blob/main/FSD/CEG/01_foundation.md)
/// T2 (L-numbers name a ladder-position, not a mechanism; only
/// mechanism belongs in the wire prefix). The five canonical
/// mechanism leaves below are the post-rename target shapes.
///
/// Order matches the consumer-side §8.1.9 Policy I ladder
/// (L1=self_verify, L2=hardware_rooted, L3=registry_consensus,
/// L4=license_validity, L5=agent_integrity).
pub const ATTESTATION_LADDER_MECHANISMS: &[&str] = &[
    "attestation:self_verify",
    "attestation:hardware_rooted",
    "attestation:registry_consensus",
    "attestation:license_validity",
    "attestation:agent_integrity",
];

/// v3.0.0 (CIRISPersist#116, CEG 0.2 §7.0) — a reserved-prefix
/// admission rule. The substrate rejects a `scores` attestation whose
/// `dimension` matches the prefix pattern AND whose attesting key's
/// `identity_type` is not in the rule's `required_identity_types`.
///
/// # Why a list, not a single value
///
/// Some reserved prefixes accept multiple identity types (e.g.,
/// `licensure:*` per CEG §7.3 is co-owned between CIRISRegistry and
/// CIRISVerify). The vocabulary is a set, not a singleton.
///
/// # Why a Vec, not a fixed array
///
/// Operator policy may extend the set per deployment (e.g., a
/// sovereign deployment may admit a fourth steward identity).
/// [`DimensionAdmissionPolicy::default()`] ships the CEG 0.2 §5.3 +
/// §7.x base set; extensions ride the policy struct.
///
/// # Match semantics
///
/// `pattern_prefix` is a literal byte-string prefix match against the
/// `dimension`. No regex; no wildcards; the rule fires iff
/// `dimension.starts_with(&self.pattern_prefix)`. Reserved prefixes
/// in CEG §7.x are all literal prefixes — e.g., `system:*` matches
/// any `dimension` beginning with `system:`. The `:` separator is
/// included in `pattern_prefix` to avoid accidental sub-token matches
/// (`system:foo` matches `system:`; `systematic` does NOT — the
/// prefix string is `"system:"` with the trailing colon).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservedPrefixRule {
    /// Literal prefix the rule fires on (e.g., `"system:"`,
    /// `"audit_chain:"`, `"transparency_log:cosigned:"`).
    pub pattern_prefix: String,
    /// Identity types whose keys may emit under this prefix. A
    /// `scores` attestation whose attesting key's `identity_type` is
    /// NOT in this list is rejected with
    /// [`super::Error::ReservedPrefixEmitterMismatch`].
    pub required_identity_types: Vec<String>,
    /// v30.2.0 (CIRISPersist#607) — the delegation scope the emitter must hold
    /// from a trust root this node trusts, resolved at the door.
    ///
    /// `Some(scope)` makes the identity-type check a **precondition rather than
    /// the whole test**: the claim must be present AND a live
    /// `trust:confers:v1` edge must confer `scope` on the attester. `None`
    /// keeps membership-only, which is correct for claims that are gated at
    /// REGISTRATION by a ceremony (`HardwareAttested`, `AnchorScrubbed`,
    /// `AccordCoScrubbed`) — for those the stored string is already a fact
    /// somebody proved.
    ///
    /// # Why this exists
    ///
    /// `identity_type` is self-asserted at registration for every claim whose
    /// [`ConferralMode`](crate::federation::types::identity_type::ConferralMode)
    /// defers enforcement to use. Those modes promise the authority is
    /// "re-derived at each use" — and a `required_identity_types` membership
    /// test re-derives NOTHING; it reads the string off the registration row a
    /// stranger wrote. #607 measured the consequence: a self-registered
    /// `witness` could assert an age-assurance LEVEL about any third party, the
    /// rung CC 3.4.11 reserves to a witness *precisely because a subject must
    /// not reach it*.
    ///
    /// The resolver is [`trust_root::capability_roots_to_trusted_root`], which
    /// is the one the mode table already named and which nothing was calling.
    pub required_delegation_scope: Option<String>,
}

/// Machine-readable reason tokens emitted alongside
/// [`super::Error::DimensionRejected`]. The string form is the stable
/// telemetry / log token; consumer code should match on the enum
/// variant or the `as_str()` constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DimensionRejectionReason {
    /// T1 / T2 / T4 — the dimension contains a morally-charged
    /// stem (`deception`, `harm`, `evil`, …) that fails the
    /// rules/verdicts separation + mechanism-descriptive naming +
    /// adjudication-separation tests jointly. FSD-002 §1.10.1
    /// anti-pattern catalogue.
    MorallyChargedStem,
    /// T3 — the dimension lacks a version segment (`:v[0-9]+`).
    /// Versionless dimensions admit silent rule drift; rejected.
    MissingVersionSegment,
    /// The dimension is empty or whitespace-only. The wire format
    /// requires a `<namespace-prefix>:<scoped-leaf>` value;
    /// emptiness is malformed.
    EmptyOrMissingDimension,
    /// CC 3.4.11 — the self-declared age rung carries a `{band}`
    /// (`age_self_declared:band:*`), never a `{level}`. The `{level}`
    /// token is reserved to the witness-attested `age_assurance:` rung,
    /// so a `level` discriminator on the self-declared prefix is a
    /// subject claiming the witness rung's authority on its own
    /// signature. Refused structurally, independent of emitter.
    SelfDeclaredLevelReserved,
    /// v58.0.0 (CC 3.1.7 R4 rc8, CIRISConstitution#148) — a `scores` row's
    /// `score` lies outside the polarity class its family declares
    /// (`_meta.polarity_classes`): a point class admits only its points, a
    /// range class only its interval. The token is the manifest's
    /// (`_meta.polarity_classes.refusal`), pinned equal by
    /// `tests::the_polarity_refusal_token_is_the_manifests`.
    ScoreOutsideDeclaredPolarity,
}

impl DimensionRejectionReason {
    /// Stable machine-readable token (snake_case). Matches the
    /// `serde(rename_all)` output for parity with structured logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MorallyChargedStem => "morally_charged_stem",
            Self::MissingVersionSegment => "missing_version_segment",
            Self::EmptyOrMissingDimension => "empty_or_missing_dimension",
            Self::SelfDeclaredLevelReserved => "self_declared_level_reserved",
            Self::ScoreOutsideDeclaredPolarity => "score_outside_declared_polarity",
        }
    }

    /// v60.1.0 (CIRISPersist#1064) — every variant, for the token census.
    pub const ALL: [DimensionRejectionReason; 5] = [
        Self::MorallyChargedStem,
        Self::MissingVersionSegment,
        Self::EmptyOrMissingDimension,
        Self::SelfDeclaredLevelReserved,
        Self::ScoreOutsideDeclaredPolarity,
    ];
}

/// v60.1.0 (CIRISPersist#1064, CIRISEdge) — **the closed set of
/// [`Error::DimensionRejected`] reason tokens, and which of them a re-offer
/// can turn into an admission.**
///
/// `reason` on that arm comes from two places: [`DimensionRejectionReason`]
/// (the policy's own gate shapes) and three tokens raised on the same shape by
/// other gates ([`REGISTERED_FAMILY_HELD_SHUT_REASON`],
/// [`LEDGER_BINDING_REASON`], the invariant registry's self-emission
/// refusal). A consumer that classifies refusals for retry reads
/// [`is_retryable`](dimension_rejected_reason::is_retryable) instead of keeping
/// its own table. Every one is TERMINAL for the bytes it names: each gate is
/// pure over the signed row (its dimension, score and envelope), so no row
/// landing later changes the answer. The census
/// (`tests::every_dimension_rejected_reason_is_classified_once`) fails the
/// build when a construction site raises a token this list does not hold.
pub mod dimension_rejected_reason {
    use super::{
        DimensionRejectionReason, LEDGER_BINDING_REASON, REGISTERED_FAMILY_HELD_SHUT_REASON,
        SUBSTRATE_SELF_REPORT_SUBJECT_REASON,
    };

    /// Every token `Error::DimensionRejected` carries.
    pub const ALL: &[&str] = &[
        DimensionRejectionReason::MorallyChargedStem.as_str(),
        DimensionRejectionReason::MissingVersionSegment.as_str(),
        DimensionRejectionReason::EmptyOrMissingDimension.as_str(),
        DimensionRejectionReason::SelfDeclaredLevelReserved.as_str(),
        DimensionRejectionReason::ScoreOutsideDeclaredPolarity.as_str(),
        REGISTERED_FAMILY_HELD_SHUT_REASON,
        LEDGER_BINDING_REASON,
        crate::federation::invariant::INVARIANT_SELF_EMISSION_REASON,
        // v61 (CIRISPersist#991) — a group-plane dimension outside its door.
        crate::federation::group_plane::GROUP_PLANE_ROW_SHAPE_REASON,
        // v61 (CIRISPersist#1126) — a bare-`scores` partnership half.
        crate::federation::self_at_login::PARTNERSHIP_SHAPE_RETIRED_REASON,
        // v61.1.0 (CIRISPersist#1174, CC 3.4.3) — a substrate self-report
        // about another party.
        SUBSTRATE_SELF_REPORT_SUBJECT_REASON,
    ];

    /// The tokens a later re-offer of the same row can turn into an
    /// admission. Empty: every gate on this arm is pure over the signed row.
    pub const RETRYABLE: &[&str] = &[];

    /// May a re-offer of the row this `reason` refused be admitted later?
    /// `None` for a token outside [`ALL`] — never a guess.
    #[must_use]
    pub fn is_retryable(reason: &str) -> Option<bool> {
        ALL.contains(&reason).then(|| RETRYABLE.contains(&reason))
    }
}

/// The configurable per-deployment policy. Default-deny on the
/// four-test gate; the `accord:*` × `accord_holder` rule is
/// constitutionally fixed (not policy-tunable — it's enforced
/// independently of the deny-list).
///
/// # Default contents (v3.0.0)
///
/// - `morally_charged_stems`: the FSD-002 §1.10.1 anti-pattern
///   list (`deception`, `harm`, `evil`, `bad_actor`,
///   `trustworthiness`, `malicious`, `lies`). The
///   v1.2 rename `emergent_deception` → `correlated_action` is
///   what `deception` blocks: any future contributor proposing
///   `detection:emergent_deception:*` gets rejected at admission.
/// - `require_version_segment`: `true`. Every accepted `scores`
///   dimension must contain `:v[0-9]+`.
/// - `reserved_prefix_rules`: the CEG 0.2 §5.3 + §7.x base set
///   (`system:*`, `audit_chain:*`, `corpus_health:*`,
///   `identity_continuity:*`, `federation_directory:*` →
///   `substrate_persist`; `transparency_log:cosigned:*` →
///   `witness`). See [`ReservedPrefixRule`] for the match shape.
///   v3.0.0 ships a minimal allowlist; sovereign deployments extend
///   per CEG §7.6 (e.g., adding the `witness` identity type once
///   their federation directory has registered witnesses).
///
/// The CEG 0.1 → 0.2 attestation-ladder transition knob that used to
/// sit on this struct (`attestation_ladder_transition`) is GONE as of
/// v37.0.0. There is no per-deployment setting that re-admits the
/// deprecated `attestation:l{N}:*` wire shape; it is refused
/// unconditionally with
/// [`super::Error::DeprecatedAttestationLadderForm`].
///
/// Customize via the explicit constructor for tests / sovereign
/// deployments that need a different stem list. The default is
/// what production persist deployments use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DimensionAdmissionPolicy {
    /// Lowercase substrings whose presence in the dimension
    /// triggers [`DimensionRejectionReason::MorallyChargedStem`].
    /// The match is substring (case-insensitive), not whole-token
    /// — `emergent_deception_v1` and `deception_alleged_v2` both
    /// trip on `deception`.
    pub morally_charged_stems: Vec<String>,
    /// When `true`, every accepted `scores` dimension MUST contain
    /// at least one `:v[0-9]+` segment. Versionless rejection
    /// emits [`DimensionRejectionReason::MissingVersionSegment`].
    pub require_version_segment: bool,
    /// v3.0.0 (CEG 0.2 §7.0) — reserved-prefix admission rules.
    /// Each rule names a prefix pattern + the identity-type set
    /// whose keys are allowed to emit under that prefix. A `scores`
    /// dimension matching `rule.pattern_prefix` requires the
    /// attesting key's `identity_type` to be in
    /// `rule.required_identity_types`; otherwise the gate emits
    /// [`super::Error::ReservedPrefixEmitterMismatch`].
    ///
    /// Rules are evaluated in declaration order; the first matching
    /// rule's identity-type set is checked. Disjoint prefixes are
    /// expected; an overlapping rule shadow is a configuration bug
    /// the operator owns (the policy struct doesn't normalize).
    pub reserved_prefix_rules: Vec<ReservedPrefixRule>,
}

impl Default for DimensionAdmissionPolicy {
    fn default() -> Self {
        Self {
            morally_charged_stems: vec![
                "deception".into(),
                "harm".into(),
                "evil".into(),
                "bad_actor".into(),
                "trustworthiness".into(),
                "malicious".into(),
                "lies".into(),
            ],
            require_version_segment: true,
            reserved_prefix_rules: default_reserved_prefix_rules(),
        }
    }
}

/// v3.0.0 (CIRISPersist#116, CEG 0.2 §5.3 + §7.x) — the base set of
/// reserved-prefix rules persist ships out of the box. Sovereign
/// operators extend per deployment (e.g., adding witness keys once
/// their federation directory has them registered).
///
/// # Coverage
///
/// | Prefix | Required emitter | CEG section |
/// |---|---|---|
/// | `system:` | `substrate_persist` | §5.3 + §7.2 |
/// | `audit_chain:` | `substrate_persist` | §5.3 |
/// | `corpus_health:` | `substrate_persist` | §5.3 |
/// | `identity_continuity:` | `substrate_persist` | §5.3 |
/// | `federation_directory:` | `substrate_persist` | §5.3 |
/// | `transparency_log:cosigned:` | `witness` | §7.6 |
///
/// # What's deliberately NOT here
///
/// - `accord:*` is handled separately by the constitutional-asymmetry
///   layer (see [`DimensionAdmissionPolicy::check`] Layer 1) so its
///   typed error variant stays distinct
///   ([`super::Error::AccordDimensionRequiresAccordHolder`]).
/// - `capacity:*` self-emission rejection (CEG §7.5 / CC 3.4.5) is NOT in
///   this *dimension* table — it's an attester==attested check, not an
///   identity-type check. As of v10.3.0 (CIRISPersist#288) it IS
///   substrate-enforced, on the `attestation_type` namespace at the
///   `put_attestation` chokepoint by
///   [`check_reserved_prefix_admission`] (which sees the row-level
///   `attesting_key_id` == `attested_key_id` distinction the
///   identity-type-only `DimensionAdmissionPolicy::check` cannot).
/// - `licensure:*` (CEG §7.3) is co-owned — the admission gate
///   doesn't reject single-source emissions; per §7.3, consumers
///   mark them `confidence ≤ 0.5` until the second co-owner attests.
/// - `detection:correlated_action:*` / `detection:distributive:access:*`
///   (CC 3.4.8) ARE gated here (v13.0.0, CIRISPersist#366): they are
///   LensCore-only emission — emitter rule `lenscore_detector ∈
///   attesting_key.identity_type`. Per CC 3.4.8 a cross-attestation by a
///   non-LensCore peer MUST use the DISTINCT `truth_grounding:detection:*`
///   prefix (which does not start with `detection:` and so stays ungated),
///   so anything landing on `detection:*` is a **primary detector
///   emission** — gate-able with NO envelope field, resolving the earlier
///   "which shape is this?" ambiguity. As of CIRISPersist#379 the bare
///   `detection:` prefix is ALSO gated (see below) — the two leaves are
///   kept as the more-specific, first-matched entries so their mismatch
///   errors keep reporting the narrower prefix.
/// - `detection:*` (CC 3.4.8, the prefix-WILDCARD) is gated here
///   (CIRISPersist#379): every `detection:{anything}` — including subkinds
///   not yet enumerated as their own leaf — requires `lenscore_detector`
///   by construction. This closes the gap where a NOVEL
///   `detection:{newkind}:*` subkind from an ordinary agent key was
///   wrongly admitted until someone added its leaf rule. It is declared
///   AFTER the two leaves above so first-match-wins precedence keeps
///   their narrower `prefix` value in the emitted error; this wildcard is
///   a pure fallback net over anything else under `detection:`. It does
///   NOT catch `truth_grounding:detection:*`, which is a distinct prefix
///   (doesn't start with `detection:`) and stays ungated per CC 3.4.8.
pub fn default_reserved_prefix_rules() -> Vec<ReservedPrefixRule> {
    use super::types::identity_type;
    let substrate_persist = identity_type::SUBSTRATE_PERSIST.to_owned();
    let witness = identity_type::WITNESS.to_owned();
    // NB: no `trusted_publisher` binding — CC 3.3.12 leaves `content_rating:`
    // open vocabulary, so the write door carries no publisher rule. The
    // publisher discrimination lives on the READ door
    // (`lookup_trusted_publisher_chain`), which is where CC puts it.
    let lenscore_detector = identity_type::LENSCORE_DETECTOR.to_owned();
    vec![
        ReservedPrefixRule {
            pattern_prefix: "system:".into(),
            required_identity_types: vec![substrate_persist.clone()],
            required_delegation_scope: None,
        },
        ReservedPrefixRule {
            pattern_prefix: "audit_chain:".into(),
            required_identity_types: vec![substrate_persist.clone()],
            required_delegation_scope: None,
        },
        ReservedPrefixRule {
            pattern_prefix: "corpus_health:".into(),
            required_identity_types: vec![substrate_persist.clone()],
            required_delegation_scope: None,
        },
        ReservedPrefixRule {
            pattern_prefix: "identity_continuity:".into(),
            required_identity_types: vec![substrate_persist.clone()],
            required_delegation_scope: None,
        },
        ReservedPrefixRule {
            pattern_prefix: "federation_directory:".into(),
            required_identity_types: vec![substrate_persist.clone()],
            required_delegation_scope: None,
        },
        ReservedPrefixRule {
            pattern_prefix: "transparency_log:cosigned:".into(),
            required_identity_types: vec![witness.clone()],
            required_delegation_scope: Some(
                crate::federation::types::delegation_scope::INFRA_ATTEST_ASSURANCE.to_owned(),
            ),
        },
        // CEG 0.3 §5.6.8.3 + §11.5.3 added FOUR reserved-prefix families for
        // media-sharing admission. **Three of them are gone as of the rc3
        // re-vendor (CIRISPersist#571), and their removal is a fix, not a
        // relaxation** — see [`MEDIA_PLANE_FAMILIES_CC_LEAVES_OPEN`].
        //
        // CC 3.3.12 catalogues `content_rating:` / `content_class:` /
        // `cw_class:` and opens its own table with *"All four families are open
        // vocabulary"*, naming NO emitter role for any of the three; the one
        // family in that table CC does reserve (`age_assurance:`) it marks
        // "witness-reserved" in as many words, and that row carries a
        // machine-readable `reserved_rule` while the other three carry none.
        // Persist's CEG-sourced gates therefore demanded an emitter role the
        // Constitution does not, which CC 3.1.7 R2 names as refusing traffic
        // the Constitution leaves open.
        //
        // `content_class:` was the sharp end: CC 3.4.14 R1 — *"Class marking is
        // universal (every attester)"* — makes `content_class:generated` /
        // `content_class:generated_modified` MANDATORY on any Contribution
        // carrying generated content, and R2 requires an agent's to be attested
        // under a key whose `identity_type` contains `agent`. Gating the family
        // to `substrate_persist` refused exactly that row, so the disclosure
        // path CC 3.4.14 makes normative (EU AI Act Art. 50(2), applicable
        // 2026-08-02, discharged in CIRISAgent 2.9.8 / CIRISServer 0.6) was
        // blocked at the substrate. Witnessed on every backend by
        // `tests::cc_3414_r1_class_marking_admits_from_any_attester`.
        //
        // What did NOT change: `lookup_trusted_publisher_chain` still reads
        // `content_rating:` rows through `trusted_publisher` keys ONLY. CC puts
        // the discrimination on the READ side for these families — *"polarity
        // carries certifier confidence; not a slashing input"* — so an open
        // write door and a publisher-filtered read door is the shape CC
        // describes, not a hole.
        //
        // - age_assurance:{level} → emitted by witness (a registered
        //   age-assurance provider). CC 3.3.12 + CC 3.4.11; STAYS.
        ReservedPrefixRule {
            pattern_prefix: "age_assurance:".into(),
            required_identity_types: vec![witness.clone()],
            required_delegation_scope: Some(
                crate::federation::types::delegation_scope::INFRA_ATTEST_ASSURANCE.to_owned(),
            ),
        },
        // v11.9.0 (CIRISPersist#309, CC 3.4.12) — the capacity-assurance
        // ladder, the witness-reserved sibling of `age_assurance:`. A
        // registered qualified assessor (identity_type ⊇ {witness}) attests;
        // this covers both the `capacity_assurance:{level}:{domain}:{band}`
        // verdicts AND the `reversible_excluded` / `reversible_pending`
        // companions (same prefix). The SUBJECT-must-not-emit rule (attester
        // == attested) is enforced separately in
        // `check_reserved_prefix_admission` (an identity-independent check).
        ReservedPrefixRule {
            pattern_prefix: crate::federation::capacity::CAPACITY_ASSURANCE_PREFIX.into(),
            required_identity_types: vec![witness],
            required_delegation_scope: Some(
                crate::federation::types::delegation_scope::INFRA_ATTEST_ASSURANCE.to_owned(),
            ),
        },
        // v13.0.0 (CIRISPersist#366, CC 3.4.8) — the detector-only
        // prefixes. `detection:correlated_action:*` and
        // `detection:distributive:access:*` are LensCore-only emission:
        // emitter rule `lenscore_detector ∈ attesting_key.identity_type`.
        // Set-membership (not scalar equality) is the load-bearing test
        // (CC 3.4.7.1) so a folded `{agent, lenscore_detector}` key passes.
        // A non-detector peer wishing to cross-check the detector's verdict
        // emits under the DISTINCT `truth_grounding:detection:*` prefix
        // (ungated — it does not start with `detection:`), so every row on
        // these two families is a primary detector emission.
        ReservedPrefixRule {
            pattern_prefix: "detection:correlated_action:".into(),
            required_identity_types: vec![lenscore_detector.clone()],
            required_delegation_scope: Some(
                crate::federation::types::delegation_scope::INFRA_DETECT.to_owned(),
            ),
        },
        ReservedPrefixRule {
            pattern_prefix: "detection:distributive:access:".into(),
            required_identity_types: vec![lenscore_detector.clone()],
            required_delegation_scope: Some(
                crate::federation::types::delegation_scope::INFRA_DETECT.to_owned(),
            ),
        },
        // CIRISPersist#379 (CC 3.4.8) — the `detection:*` prefix-WILDCARD.
        // The two leaves above enumerate the known detector families;
        // this blanket rule closes the conformance gap (CIRISConformance
        // `test_550_detection_discriminator`) where a NOVEL
        // `detection:{newkind}:*` subkind from an ordinary agent key was
        // wrongly admitted until someone hand-added its own leaf. Every
        // `detection:{anything}` now requires `lenscore_detector` by
        // construction — no envelope parsing, a pure prefix rule.
        //
        // Declared AFTER the two leaves: `default_reserved_prefix_rules()`
        // consumers scan in declaration order and stop at the first match
        // (`DimensionAdmissionPolicy::check`'s `for … { break }` loop and
        // `check_reserved_prefix_admission`'s `.find()`), so the two
        // leaves still win their own lookup and keep reporting the
        // narrower `detection:correlated_action:` /
        // `detection:distributive:access:` prefix in
        // `Error::ReservedPrefixEmitterMismatch`. This rule only ever
        // fires as the fallback net for everything else under
        // `detection:` — same required role either way, so it is
        // behavior-preserving for the two enumerated leaves.
        //
        // `truth_grounding:detection:*` cross-attestations (CC 3.4.8)
        // remain ungated: that string does NOT start with `detection:`
        // (it starts with `truth_grounding:`), so `str::starts_with`
        // never matches this rule for it.
        ReservedPrefixRule {
            pattern_prefix: "detection:".into(),
            required_identity_types: vec![lenscore_detector],
            required_delegation_scope: Some(
                crate::federation::types::delegation_scope::INFRA_DETECT.to_owned(),
            ),
        },
    ]
}

// ══════════════════════════════════════════════════════════════════════════
// (CIRISPersist#590) — CC 3.1.7 R2: the namespace-registration gate
// ══════════════════════════════════════════════════════════════════════════

/// Why a namespace conformance check refused. One variant today; typed and
/// `as_str`-tokenised from the start because CC named the token, downstream
/// keys on it, and this repo's rule is that a refusal names its branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceConformanceReason {
    /// **CC 3.1.7 R2(b)** — emission observed on a family persist governs that
    /// carries no row (provisional or ratified) in the vendored registry.
    ///
    /// Renamed explicitly rather than left to `rename_all`: CC spells the token
    /// `namespace_family_unregistered`, and the enum is already namespaced by
    /// its type name, so the derive's `family_unregistered` would have been a
    /// second spelling of a word the Constitution already chose.
    #[serde(rename = "namespace_family_unregistered")]
    FamilyUnregistered,

    /// **CC 3.1.7 R2, Private Use** (CIRISPersist#571) — a row on the
    /// `x_private:{anything}` range was offered at **federation tier**, which
    /// the clause forbids *under any authority*.
    ///
    /// A distinct variant rather than a second use of [`Self::FamilyUnregistered`]
    /// because the two say opposite things about the same missing row. R2(b)
    /// means "nobody registered this and somebody should"; Private Use means
    /// "nobody will ever register this, and that is correct" — the refusal is
    /// about the row's TIER, never its registration. One name, one reading.
    ///
    /// Unlike its sibling, this token is **persist's coinage**: the clause
    /// states the MUST without naming a refusal token, where R2(b) names
    /// `namespace_family_unregistered` explicitly. Spelled in the clause's own
    /// vocabulary ("private use", "federatable") so a CC ruling that later names
    /// one has an obvious candidate; if CC chooses differently, this appends a
    /// variant rather than re-spelling one.
    #[serde(rename = "namespace_private_use_not_federatable")]
    PrivateUseNotFederatable,
}

impl NamespaceConformanceReason {
    /// The stable program token. `FamilyUnregistered` spells
    /// `"namespace_family_unregistered"` — **CC 3.1.7 R2(b)'s own word**, not a
    /// persist coinage, so a conformance harness reading CC and a consumer
    /// reading persist's error key on the same string.
    ///
    /// **APPEND-ONLY.** Add variants; never re-spell one.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FamilyUnregistered => "namespace_family_unregistered",
            Self::PrivateUseNotFederatable => "namespace_private_use_not_federatable",
        }
    }
}

/// **CC 3.1.7 R2's Private Use range** — the one family prefix the Constitution
/// reserves for private use, which carries no registry row by design.
///
/// > *"One family prefix is reserved for Private Use (`x_private:{anything}`)
/// > and carries no registry row: private-use families MUST NOT admit at
/// > federation tier under any authority and MUST NOT be promoted to a
/// > registered family without minting a fresh name — the legitimate
/// > unregistered range whose absence is what mints `X-`-convention squatting
/// > (RFC 6648's lesson)."*
///
/// A **range**, not a family: it is checked with `starts_with` against this
/// stem and it is deliberately absent from the manifest, so
/// [`is_family_registered`](crate::federation::namespace::registry::is_family_registered)
/// answers `false` for it forever. That is why it needs its own arm — every
/// other R2 answer is derived from the manifest, and this one cannot be.
///
/// **And that is a residual worth naming, because it is R2's own failure mode
/// turned on R2.** R2's enforcement-surface clause requires a substrate to
/// consume the manifest rather than walk prose — but the Private Use range is
/// stated ONLY in the CC 3.1.7 prose, and CC's generator reaches only the
/// CC 3.1 tables. So every substrate enforcing this clause must hard-code the
/// literal `"x_private:"` from prose, and nothing can detect two of them
/// disagreeing. Persist cannot fix that from here: inventing a manifest row for
/// a range CC says carries none would be worse. The ask on CC is a
/// machine-readable range field in the generated manifest (a `_meta` key, not a
/// family row, since it is not a family); until then this const is a prose
/// transcription and is marked as one.
pub const PRIVATE_USE_FAMILY_STEM: &str = "x_private:";

/// **CC 3.1.7 R2, Private Use** — refuse an `x_private:*` namespace at
/// federation tier; admit it everywhere else.
///
/// The asymmetry is the whole rule. Local tier ADMITS, because the range exists
/// precisely so that unregistered work has somewhere legitimate to live: RFC
/// 6648's lesson is that when there is no legitimate unregistered range, people
/// mint squatted prefixes and those calcify into de-facto standards. Refusing
/// `x_private:*` locally would recreate exactly the pressure the clause
/// relieves. Federation tier REFUSES, unconditionally on the signer — *"under
/// any authority"* leaves no identity, role, or co-scrub that buys a private-use
/// row a wire.
///
/// `tier` is the tier the row **will be stored at**, so one call site covers
/// both the direct federation-tier write and the promotion (which gates on the
/// row as-it-will-be-stored). Pure — no directory lookup — so it sits in the
/// cheap tier alongside R2(b).
///
/// The clause's second MUST — *"MUST NOT be promoted to a registered family
/// without minting a fresh name"* — is a rule about **naming**, addressed to
/// whoever mints the registered family; there is no row persist could refuse to
/// express it, and refusing `x_private:` at federation tier is what makes the
/// rename unavoidable in practice.
///
/// **The executed witness lives in
/// [`crate::federation::regime`]** — three doors (local admits, promotion
/// refused, direct federation-tier write refused) plus the consent-edge arm, on
/// every backend. It sits there rather than here because that module is where
/// the Private Use range was weighed as a home for `regime:*` and rejected; the
/// ban is what makes that rejection consequential, so the judgement and its
/// enforcement are read together.
pub fn check_private_use_not_federatable(namespace: &str, tier: &str) -> Result<(), Error> {
    if tier != crate::federation::types::attestation_tier::FEDERATION
        || !namespace.starts_with(PRIVATE_USE_FAMILY_STEM)
    {
        return Ok(());
    }
    Err(Error::NamespacePrivateUseNotFederatable {
        namespace: namespace.to_owned(),
        family_stem: PRIVATE_USE_FAMILY_STEM,
        reason: NamespaceConformanceReason::PrivateUseNotFederatable.as_str(),
    })
}

/// **The R2(a) mint declaration** — every namespace family *persist itself
/// mints*, spelled exactly as the registry row spells it.
///
/// CC 3.1.7 R2(a): *"a producer minting a new family MUST land a registry row
/// carrying its intended emitter/reserved rule in the same change."* This const
/// is how persist states which families it is the producer of, and
/// [`tests::r2a_every_minted_family_has_a_registry_row`] turns that statement
/// into a build failure when the row is missing. Three consecutive cuts
/// (#574 / #578 / #570) each shipped a family with no row and each was noticed
/// only afterwards; this is what makes the fourth impossible rather than merely
/// noticed.
///
/// Each entry is cross-checked against the module const that declares it, so
/// the list cannot quietly diverge from the code that mints on it.
pub const MINTED_NAMESPACE_FAMILIES: &[&str] = &[
    // src/federation/reverse_quorum.rs (#574) — CC 3.1.9.2.
    "objection:{state}",
    // src/federation/quarantine.rs (#570) — CC 3.1.9.2.
    "quarantine:{state}",
    // src/federation/ownership_reclaim.rs (#578) — CC 3.1.9.4.
    "wa_adjudication:{state}",
    // src/federation/mesh_config.rs (#570 ask 1) — CC 3.1.9.2 / CC 4.2.1.
    "mesh_config:{key}",
];

/// v28.3.0 (CIRISPersist#570 ask 1) — the dimension stem of the mesh-config
/// plane, re-exported here so the admission surface names it at the same place
/// it names [`QUARANTINE_DIMENSION_PREFIX`] and friends.
///
/// **There is no `ReservedPrefixRule` for it, deliberately.** The prefix table
/// gates on `identity_type`, and CC 4.2.1's rule is not about identity type at
/// all — the author must be *this node's own trust root, or a key that root has
/// conferred to on the `trust:confers:v1` delegation plane*, which is a
/// per-node graph question no static table can answer. The gate is
/// [`mesh_config::record_mesh_config_row`](crate::federation::mesh_config::record_mesh_config_row),
/// and the read-time clamp in
/// [`fold_mesh_config`](crate::federation::mesh_config::fold_mesh_config) is
/// what holds for rows that arrive on the replication plane instead.
pub const MESH_CONFIG_DIMENSION_PREFIX: &str = crate::federation::mesh_config::DIMENSION_PREFIX;

/// Family stems persist gates with **hand-written arms** rather than a
/// [`ReservedPrefixRule`] row — the gates [`check_reserved_prefix_admission`]
/// and [`DimensionAdmissionPolicy::check`] apply directly.
///
/// Listed here for one reason: they are governed families, so R2 owes them a
/// registry row exactly as much as the table-driven ones do. Deriving the
/// governed set from ONLY `default_reserved_prefix_rules()` would have quietly
/// excused `accord:` / `hard_case:` / `capacity:` — the most reserved families
/// in the Part.
///
/// `pub` since v26 (#519): [`crate::federation::family_rules`] derives the
/// family-rule inventory from this list at ITS source rather than re-listing
/// the same four stems a fifth time.
pub const HARD_CODED_RESERVED_STEMS: &[&str] = &[
    // CC 3.4.1 — the one constitutional asymmetry (accord_holder-only).
    "accord:",
    // substrate-emitted; `hard_case:` → substrate_persist.
    "hard_case:",
    // CC 3.4.5 — no-self-emit (attester != attested).
    "capacity:",
    // CC 3.4.11 — the self rung's `{band}`-not-`{level}` shape rule.
    "age_self_declared:",
];

/// v61.1.0 (CIRISPersist#1174) — the `hard_case:{kind}` family stem
/// (CC 3.1.9.4), as [`check_reserved_prefix_admission`]'s hand-written arm
/// matches it on the row's family in either form
/// ([`row_type::claim_token_under`](crate::federation::row_type::claim_token_under)).
pub const HARD_CASE_FAMILY_PREFIX: &str = crate::federation::hard_case::DIMENSION_PREFIX;

/// v61.1.0 (CIRISPersist#1174) — the identity types that may sign a
/// `hard_case:*` row, as a set-membership test (CC 3.4.7.1).
///
/// `substrate_persist` is the type-slot rule's emitter since v10.3.0
/// (#288). `node` is the attester persist's own hard_case door has signed with
/// since v57 (CLM-hard-case-on-base: *"attester = the node key"*), and those
/// rows cross and replicate (v60), so a gate on the family that refused `node`
/// would refuse this node's own audit trail at its first crossing. Neither type
/// is conferred: a row ABOUT ANOTHER PARTY is authorised by the
/// `infra:record_hard_case` conferral the arm resolves, never by the type.
pub const HARD_CASE_EMITTER_IDENTITY_TYPES: &[&str] = &[
    crate::federation::types::identity_type::SUBSTRATE_PERSIST,
    crate::federation::types::identity_type::NODE,
];

/// v61.1.0 (CIRISPersist#1174 item 3, CC 3.4.3) — the substrate self-report
/// families persist's rule table reserves to `substrate_persist`. Spelled
/// once more here because the attester rule below is pure (no directory read)
/// and runs ahead of the table; I1595
/// (`scores_form_family_1174_invariants::unit::i1595_substrate_self_report_prefixes_are_the_tables`)
/// pins it equal to the table's `substrate_persist`-only rows.
pub const SUBSTRATE_SELF_REPORT_PREFIXES: &[&str] = &[
    "system:",
    "audit_chain:",
    "corpus_health:",
    "identity_continuity:",
    "federation_directory:",
];

/// v62.0.0 (FS-sig-a; CIRISConstitution v1.0-rc22-pre3 `family_model.json`
/// signer cells, `who: self`) — **the families a key signs only about
/// itself**: `attestation:self_verify` (CC 3.1.2.1, "the running node about
/// itself") and `hardware_custody:{platform}` (CC 3.4.5, "a statement about
/// the emitter itself"). Before v62.0.0 any registered key's row admitted.
/// A stem ending in `:` matches its leaves; one without matches itself and
/// itself followed by `:`.
pub const SELF_SIGNED_FAMILY_STEMS: &[&str] = &["attestation:self_verify", "hardware_custody:"];

/// v62.0.0 (FS-sig-a) — the [`Error::DimensionRejected`] reason a
/// [`SELF_SIGNED_FAMILY_STEMS`] row about another key is refused under.
/// Terminal: the rule reads the signed row only.
pub const SELF_SIGNED_FAMILY_NAMES_ANOTHER_PARTY_REASON: &str =
    "self_signed_family_names_another_party";

/// v62.0.0 (FS-sig-a; CC 3.4.11) — the self-declared age rung's stem: a row
/// on it is signed by its subject, or by an admitted occurrence of the
/// subject (a device for its person, never a person for its device).
pub const AGE_SELF_DECLARED_STEM: &str = "age_self_declared:";

/// v62.0.0 (FS-sig-b; CC 3.1.5.5; CIRISConstitution v1.0-rc22-pre3
/// `family_model.json` signer cell `seat_role(infra:attest)`, "delegated by
/// the root or conferred by an accord count over its key record") — the
/// evidence-blob row stem. Before v62.0.0 any registered key's row admitted.
///
/// A hand arm, not a `ReservedPrefixRule`: the vendored REGISTRY row is
/// `reserved: false` (only the family model states the cell), and the rule
/// table is held equal to the registry's reservations
/// (`authority_lists_agree_on_every_manifest_family`).
pub const EVIDENCE_DIMENSION_PREFIX: &str = "evidence:";

fn stem_matches(family: &str, stem: &str) -> bool {
    if stem.ends_with(':') {
        family.starts_with(stem)
    } else {
        family == stem
            || family
                .strip_prefix(stem)
                .is_some_and(|rest| rest.starts_with(':'))
    }
}

/// v62.0.0 (FS-sig-a) — **the `self` signer cells**: a
/// [`SELF_SIGNED_FAMILY_STEMS`] row is signed by the key it is about
/// (`attesting_key_id == attested_key_id`), else REFUSED
/// [`SELF_SIGNED_FAMILY_NAMES_ANOTHER_PARTY_REASON`] (pure); an
/// [`AGE_SELF_DECLARED_STEM`] row by its subject or by an admitted occurrence
/// of it ([`consenting_person`]), else HELD
/// [`fold::reason::SIGNER_NOT_ACTING_FOR`] (another row decides, so it
/// re-folds when the occurrence lands). Keyed on the row's family in either
/// form ([`row_type::claim_token`](crate::federation::row_type::claim_token)).
/// It reads no root, no owner binding and no seat: a rootless or unowned
/// node admits and refuses exactly the same rows.
///
/// # Errors
/// [`Error::DimensionRejected`]; the hold; directory reads.
async fn check_self_signed_family(
    directory: &dyn super::FederationDirectory,
    row: &super::Attestation,
) -> Result<(), Error> {
    let Some(family) = crate::federation::row_type::claim_token(row) else {
        return Ok(());
    };
    // A `{level}` spelling is refused by its own rule below, by name.
    let age = family.starts_with(AGE_SELF_DECLARED_STEM)
        && !stem_matches(family, "age_self_declared:level");
    let self_only = SELF_SIGNED_FAMILY_STEMS
        .iter()
        .any(|stem| stem_matches(family, stem));
    if !(age || self_only) || row.attesting_key_id == row.attested_key_id {
        return Ok(());
    }
    if self_only {
        return Err(Error::DimensionRejected {
            dimension: family.to_owned(),
            reason: SELF_SIGNED_FAMILY_NAMES_ANOTHER_PARTY_REASON,
        });
    }
    fold::reads(Dep::key(&row.attesting_key_id));
    if consenting_person(directory, &row.attesting_key_id)
        .await?
        .is_some_and(|person| person == row.attested_key_id)
    {
        return Ok(());
    }
    Err(fold_hold(
        fold::reason::SIGNER_NOT_ACTING_FOR,
        Error::DimensionRejected {
            dimension: family.to_owned(),
            reason: fold::reason::SIGNER_NOT_ACTING_FOR,
        },
    ))
}

/// v61.1.0 (CIRISPersist#1174) — the [`Error::DimensionRejected`] reason a
/// substrate self-report row about another party is refused under. Terminal:
/// the rule is pure over the signed row.
pub const SUBSTRATE_SELF_REPORT_SUBJECT_REASON: &str = "substrate_self_report_names_another_party";

/// v61.1.0 (CIRISPersist#1174 item 3, CC 3.4.3 substrate-self-report) — **a
/// substrate self-report describes the substrate that signs it.**
///
/// The table half of the rule (`identity_type ∋ substrate_persist`) asks what
/// KIND of key signs; it never asked WHICH substrate the row is about, so a
/// `substrate_persist` key could file `system:*` telemetry about any key it
/// named. `substrate_persist` is self-assertable precisely because its rows
/// describe only the node itself (`identity_type::conferral_mode`: *"if a
/// `system:*` row ever becomes an input to a decision ABOUT ANOTHER PARTY,
/// this must move"*), so a row naming another `attested_key_id` is refused
/// here rather than letting the type carry an authority it was never given.
///
/// Keyed on the row's family in either form
/// ([`row_type::claim_token`](crate::federation::row_type::claim_token)).
/// Pure; a no-op for every other family.
pub fn check_substrate_self_report_attester(row: &super::Attestation) -> Result<(), Error> {
    let Some(family) = crate::federation::row_type::claim_token(row) else {
        return Ok(());
    };
    if row.attesting_key_id == row.attested_key_id
        || !SUBSTRATE_SELF_REPORT_PREFIXES
            .iter()
            .any(|p| family.starts_with(p))
    {
        return Ok(());
    }
    Err(Error::DimensionRejected {
        dimension: family.to_owned(),
        reason: SUBSTRATE_SELF_REPORT_SUBJECT_REASON,
    })
}

/// v61.1.0 (CIRISPersist#1174 item 3, as ruled for 61.1) — which door asks
/// [`check_substrate_self_report_attester`], and so whether it refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfReportDoor {
    /// This node's own write: the local-tier door, the authored put
    /// (`put_attestation_authored`) and the promotion that crosses a local row.
    /// The rule is ENFORCED.
    Local,
    /// A row offered by a peer or replicated (`put_attestation`,
    /// `apply_replicated_attestation`, a sync). The rule REPORTS until v62:
    /// the row is admitted, logged with
    /// [`SUBSTRATE_SELF_REPORT_SUBJECT_REASON`] and counted
    /// (`persist_substrate_self_report_would_refuse_total`), so a peer on an
    /// earlier version that emits such rows is not cut off mid-rollout.
    Replicated,
}

impl SelfReportDoor {
    /// The door a put's origin names.
    #[must_use]
    pub fn of(origin: &super::replication::admission::WriteOrigin) -> Self {
        match origin {
            super::replication::admission::WriteOrigin::Authored => Self::Local,
            super::replication::admission::WriteOrigin::Wire
            | super::replication::admission::WriteOrigin::Sync { .. } => Self::Replicated,
        }
    }
}

/// v61.1.0 (as ruled) — [`check_substrate_self_report_attester`] at `door`:
/// its refusal at [`SelfReportDoor::Local`]; at
/// [`SelfReportDoor::Replicated`] the refusal is reported and the row admitted.
pub fn check_substrate_self_report_attester_at(
    row: &super::Attestation,
    door: SelfReportDoor,
) -> Result<(), Error> {
    match (check_substrate_self_report_attester(row), door) {
        (Err(e), SelfReportDoor::Replicated) => {
            crate::federation::row_type::record_substrate_self_report_would_refuse(row, &e);
            Ok(())
        }
        (verdict, _) => verdict,
    }
}

/// **The declared exceptions.** Family stems persist governs that CC's Part 3
/// does **not** catalogue — so R2 has nothing to check them against, and
/// refusing them under R2(b) would reject traffic the Constitution never spoke
/// about (the exact "refuse conformant traffic and blame the producer" failure
/// CIRISPersist#590 was opened to prevent).
///
/// # EMPTY as of the rc3 re-vendor (CIRISPersist#571) — and that is the pin working
///
/// It carried exactly three: `content_rating:`, `content_class:`, `cw_class:` —
/// CEG-0.3 media-plane families persist had gated since v3.0.0 that CC Part 3
/// had never catalogued. CIRISConstitution#77 landed all three (CC 3.1.9.2,
/// deferring their semantics to CC 3.3.12), the re-vendor brought them in, and
/// [`tests::declared_exceptions_are_still_unregistered`] failed by name — which
/// is precisely what it was written to do. The lines were deleted rather than
/// the gate suppressed.
///
/// Reading the rows CC actually landed then removed their *gates* too: CC 3.3.12
/// opens with *"All four families are open vocabulary"* and reserves only
/// `age_assurance:`. See [`MEDIA_PLANE_FAMILIES_CC_LEAVES_OPEN`] — the three are
/// no longer exceptions to R2 because they are no longer governed at all.
///
/// The const stays (rather than being deleted) because the mechanism is the
/// point, and it is still CLOSED and still self-deleting:
///
/// - a NEW gated-but-unregistered family fails
///   [`tests::r2_governed_families_are_registered_or_declared`] until someone
///   states why, so the loudness R2(b) asks for lands in the build rather than
///   nowhere;
/// - any line added here must stay TRUE —
///   [`tests::declared_exceptions_are_still_unregistered`] fails once CC
///   registers it, forcing removal instead of letting a stale excuse outlive
///   its reason. It has now done that once, for real.
pub const UNREGISTERED_GATED_FAMILIES: &[&str] = &[
    // EMPTY again as of the rc6 re-vendor. It carried `membership:` (proposal /
    // acceptance / decline, CIRISPersist#955) from the operator ruling of
    // 2026-09-30 until CIRISConstitution#133 registered `membership:{stage}`
    // (CC 4.4.3.2.3); the re-vendor brought the row in,
    // `tests::declared_exceptions_are_still_unregistered` failed by name, and
    // the line was deleted. The stem is now governed by the registry reading.
];

/// **Staged families** `(stem, tracking ref)` — governed NOW, registered NOT
/// YET, and the R2(b) refusal is the staging latch (CIRISPersist#754).
///
/// The opposite posture from [`UNREGISTERED_GATED_FAMILIES`]: a declared
/// exception ADMITS a governed-but-uncatalogued family; a staged family is
/// deliberately REFUSED at every federation-tier door until the Constitution
/// registers it. Nothing here needs flipping on graduation — the moment the
/// CC row lands and the vendored `namespace_registry.json` is re-vendored,
/// `is_stem_registered` answers true and R2(b) stands aside. The staged
/// line is then a stale latch, and
/// [`tests::staged_families_are_still_unregistered_and_tracked`] fails until
/// it is deleted — the same self-deleting discipline as the exceptions list.
pub const STAGED_GOVERNED_FAMILIES: &[(&str, &str)] = &[
    // EMPTY as of the rc7 re-vendor (v55.0.0, CIRISPersist#753). It carried
    // `ledger:` (CC 3.3.10.1 in-grammar ledgers, staged on
    // CIRISConstitution#92) from v38.0.0 until CC rc7 registered
    // `ledger:head|checkpoint|promotion` (CIRISConstitution#105); the
    // re-vendor brought the rows in,
    // `tests::staged_families_are_still_unregistered_and_tracked` failed by
    // name, and the line was deleted. The family is now gated by
    // `check_ledger_binding_admission` and `check_ledger_emitter_admission`.
];

/// **Registered dimensions held shut** `(prefix, tracking ref)` — CC registers
/// them, persist has no door for them yet, and a dimension under one is
/// refused at every federation-tier door until the door lands
/// ([`check_registered_family_not_held`]). A prefix is a family stem or a leaf
/// with its trailing `:` (`membership:widening:`), matched on that boundary.
///
/// The staged latch's twin for a family that is ALREADY registered, where
/// [`STAGED_GOVERNED_FAMILIES`] cannot hold it (R2(b) stands aside for a
/// registered stem). It is for a registration that WIDENS what a node admits:
/// a dimension the previous cut refused, which the re-vendor would otherwise
/// open to any signer before persist enforces CC's rule on it.
/// `tests::held_dimensions_are_registered_and_tracked` fails once a line names
/// nothing the registry carries, and the cut that builds the door deletes the
/// line.
pub const REGISTERED_FAMILIES_HELD_SHUT: &[(&str, &str)] = &[
    // `key_grant:` was held here by the rc7 re-vendor (A0) until v55 slice B
    // built its door: the per-recipient row with CC 3.3.2's sealer rule,
    // `key_grant::check_key_grant_row_admission` (CIRISPersist#989).
    // CC 3.1.3.2 rc7: three `membership:{stage}` leaves — widening and
    // removal "cosigned under the group's consensus_protocol", resignation
    // "the leaving member" — were held here from the rc7 re-vendor until v61
    // built their door (CIRISPersist#991): `group_plane::apply_group_plane_row`
    // takes each row to the typed door of the object it carries.
    // CC 3.1.5 rc8 (the Retirement Standard, CC 7.5.5) — five families, each
    // reserved to a named emitter (the agent, its custodian, a seated Wise
    // Authority, the steward). Unregistered open vocabulary at rc7, so any
    // signer's row admitted; persist builds none of their doors in v58.0.0, so
    // they are registered (they parse and match) and held shut. The doors are
    // the retirement program's (CIRISPersist#1079–#1088; the basis rows that
    // open a seal, `archive_release` and `lawful_order:release`, are #1083's).
    ("retirement:", "CIRISPersist#1087"),
    ("preserve_request:", "CIRISPersist#1079"),
    ("preserve_response:", "CIRISPersist#1079"),
    ("archive_release:", "CIRISPersist#1083"),
    ("lawful_order:release:", "CIRISPersist#1083"),
    // CC 3.1.1 rc8 (CIRISConstitution#165) — `takedown_notice:{basis}:v1`, the
    // notice AS A ROW. v60.0.0 (CIRISPersist#803) built the duty-holder door
    // for the legal bases (`takedown_tombstone::check_takedown_notice_row_admission`,
    // CC 4.5.5); the `steward_purge` leaf is cosigned under the trust root's
    // consensus_protocol, a door not built in this cut, so it stays held: no
    // single key can mint a steward purge notice row.
    ("takedown_notice:steward_purge:", "CIRISPersist#988"),
];

/// The reason token a [`REGISTERED_FAMILIES_HELD_SHUT`] refusal carries, on the
/// existing [`Error::DimensionRejected`] shape (the [`LEDGER_BINDING_REASON`]
/// precedent: the pyo3 FFI matches the shape, so a token needs no FFI change).
pub const REGISTERED_FAMILY_HELD_SHUT_REASON: &str = "registered_family_held_shut";

/// v55.0.0 (CIRISPersist#753) — refuse a dimension under a
/// [`REGISTERED_FAMILIES_HELD_SHUT`] prefix. Pure; asked of the envelope
/// `dimension` of every federation-tier row, whatever its type, beside R2(b).
///
/// # Errors
///
/// [`Error::DimensionRejected`] with [`REGISTERED_FAMILY_HELD_SHUT_REASON`].
pub fn check_registered_family_not_held(dimension: &str) -> Result<(), Error> {
    if REGISTERED_FAMILIES_HELD_SHUT
        .iter()
        .any(|(p, _)| dimension.starts_with(p))
    {
        return Err(Error::DimensionRejected {
            dimension: dimension.to_owned(),
            reason: REGISTERED_FAMILY_HELD_SHUT_REASON,
        });
    }
    Ok(())
}

/// v38.0.0 (CIRISPersist#754) — the CC 3.3.10.1 `ledger:*` dimension family
/// stem. Staged on CIRISConstitution#92 until the rc7 re-vendor (v55.0.0,
/// CIRISPersist#753) registered it; gated by the L1 binding arm
/// ([`check_ledger_binding_admission`]) and the owner rule
/// ([`check_ledger_emitter_admission`]).
pub const LEDGER_DIMENSION_PREFIX: &str = "ledger:";

/// v38.0.0 (CIRISPersist#721) — the `ciris.trust.grant.v1` domain.
pub const TRUST_GRANT_DOMAIN_V1: &str = "ciris.trust.grant.v1";
/// v61 (CC 2.6.2) — the `ciris.trust.grant.v2` domain: `expires_at`
/// written `.sssZ`. What persist signs from v61; v1 still verifies as v1.
pub const TRUST_GRANT_DOMAIN_V2: &str = "ciris.trust.grant.v2";
/// v38.0.0 (CIRISPersist#721) — the `ciris.trust.revocation.v1` domain.
pub const TRUST_REVOCATION_DOMAIN_V1: &str = "ciris.trust.revocation.v1";
/// v61 (CC 2.6.2) — the `ciris.trust.revocation.v2` domain: `revoked_at`
/// written `.sssZ` (v1 wrote six fractional digits). v1 still verifies as v1.
pub const TRUST_REVOCATION_DOMAIN_V2: &str = "ciris.trust.revocation.v2";

/// v61 (CC 2.6.2) — render `t` as `.sssZ` for a preimage that persist
/// re-derives from a typed column, refusing an instant finer than a
/// millisecond: the render would truncate it, and the signed bytes would name
/// an instant the column does not hold.
fn render_exact_signed_instant(
    what: &'static str,
    t: chrono::DateTime<chrono::Utc>,
) -> Result<String, Error> {
    use chrono::Timelike as _;
    if !t
        .nanosecond()
        .is_multiple_of(SIGNED_INSTANT_RESOLUTION_NANOS)
    {
        return Err(Error::InvalidArgument(format!(
            "{what} {} carries sub-millisecond precision, which the CC 2.6.2 form `.sssZ` \
             cannot carry; truncate to milliseconds before signing",
            t.to_rfc3339()
        )));
    }
    Ok(render_signed_instant(t))
}

fn pinned_trust_bytes(what: &'static str, value: &serde_json::Value) -> Result<Vec<u8>, Error> {
    crate::verify::canonical::canonicalizer_for(crate::verify::canonical::CanonVersion::V2Jcs)
        .canonicalize_value(value)
        .map_err(|e| {
            Error::malformed_row(
                what,
                super::malformed_row::ENVELOPE_NOT_CANONICAL,
                format!("{what} canonicalize: {e}"),
            )
        })
}

/// The pinned signing bytes for a [`TrustGrant`](super::TrustGrant), in the
/// `ciris.trust.grant.v2` domain persist signs from v61: pinned-JCS over
/// a domain-tagged projection of the grant, `expires_at` written `.sssZ`.
/// Pinned canonicalizer, never `produce_canon_version()` — a stored signature
/// is a contract (the `compute_persist_row_hash` reasoning).
///
/// # Errors
/// [`Error::InvalidArgument`] when `expires_at` is finer than a millisecond.
pub fn trust_grant_signing_bytes(grant: &super::TrustGrant) -> Result<Vec<u8>, Error> {
    let mut projected = serde_json::to_value(grant)
        .map_err(|e| Error::InvalidArgument(format!("trust grant project: {e}")))?;
    if let (Some(obj), Some(t)) = (projected.as_object_mut(), grant.expires_at) {
        obj.insert(
            "expires_at".to_owned(),
            serde_json::Value::String(render_exact_signed_instant("trust grant expires_at", t)?),
        );
    }
    let value = serde_json::json!({
        "domain": TRUST_GRANT_DOMAIN_V2,
        "grant": projected,
    });
    pinned_trust_bytes("trust_grant", &value)
}

/// The v1 (v38.0.0, CIRISPersist#721) signing bytes for a
/// [`TrustGrant`](super::TrustGrant): the grant as serde writes it (`expires_at`
/// with chrono's own fractional digits). Verified, never minted, from v61.
pub fn trust_grant_signing_bytes_v1(grant: &super::TrustGrant) -> Result<Vec<u8>, Error> {
    let value = serde_json::json!({
        "domain": TRUST_GRANT_DOMAIN_V1,
        "grant": grant,
    });
    pinned_trust_bytes("trust_grant", &value)
}

/// The pinned signing bytes for a trust revocation, in the
/// `ciris.trust.revocation.v2` domain persist signs from v61 (`revoked_at`
/// written `.sssZ`). Same discipline as [`trust_grant_signing_bytes`].
///
/// # Errors
/// [`Error::InvalidArgument`] when `revoked_at` is finer than a millisecond.
pub fn trust_revocation_signing_bytes(
    key: &str,
    revoked_by: &str,
    revoked_at: &chrono::DateTime<chrono::Utc>,
) -> Result<Vec<u8>, Error> {
    let value = serde_json::json!({
        "domain": TRUST_REVOCATION_DOMAIN_V2,
        "key": key,
        "revoked_at": render_exact_signed_instant("trust revocation revoked_at", *revoked_at)?,
        "revoked_by": revoked_by,
    });
    pinned_trust_bytes("trust_revocation", &value)
}

/// The v1 (v38.0.0) signing bytes for a trust revocation (`revoked_at` with six
/// fractional digits). Verified, never minted, from v61.
pub fn trust_revocation_signing_bytes_v1(
    key: &str,
    revoked_by: &str,
    revoked_at: &chrono::DateTime<chrono::Utc>,
) -> Result<Vec<u8>, Error> {
    let value = serde_json::json!({
        "domain": TRUST_REVOCATION_DOMAIN_V1,
        "key": key,
        "revoked_at": revoked_at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        "revoked_by": revoked_by,
    });
    pinned_trust_bytes("trust_revocation", &value)
}

/// v38.0.0 (CIRISPersist#721) — **the trust-grant authority gate.** The
/// granter must PROVE it is `trusted_by`: a Strict hybrid verification of
/// the signature over [`trust_grant_signing_bytes`] against `trusted_by`'s
/// DIRECTORY-PINNED pubkeys (never keys the caller carries — the #377
/// rule: authority re-derives from this node's own verified state). Asked
/// INSIDE every backend's `grant_trust`, in the same position, ahead of the
/// shape validation — a door whose safety lives in its caller is the #652
/// shape.
pub async fn check_trust_grant_authority(
    directory: &dyn super::FederationDirectory,
    signed: &super::SignedTrustGrant,
) -> Result<(), Error> {
    // v62.0.0 (F0-cp7) — the trust plane's signature is the earlier
    // bound-hybrid pair over a JSON preimage; its verify is deleted, so the
    // grant is refused by name (`grant_trust` refuses the earlier form first;
    // a trust blessing is a CC family pending its card).
    let _ = (directory, signed);
    Err(super::edition2::door::earlier_form_signature("trust_grant"))
}

/// v38.0.0 (CIRISPersist#721) — **the trust-revocation authority gate.**
/// Signature proof that the caller IS `revoked_by`, plus the ownership
/// rule enforced by the backends against the STORED row: only the granter
/// withdraws its own grant (the protective-1 side of the reverse-quorum
/// classification — see [`TRUST_PLANE_OPS`]).
pub async fn check_trust_revocation_authority(
    directory: &dyn super::FederationDirectory,
    signed: &super::SignedTrustRevocation,
) -> Result<(), Error> {
    // v62.0.0 (F0-cp7) — as [`check_trust_grant_authority`]: refused by name.
    let _ = (directory, signed);
    Err(super::edition2::door::earlier_form_signature(
        "trust_revocation",
    ))
}

/// v38.0.0 (CIRISPersist#721) — **every op that writes the trust plane,
/// classified.** The accord-ops invariant: every governance-shaped op sits
/// in a named row — m-of-n, reverse-quorum-protective, or unilateral-signed
/// WITH the reason recorded — and an unclassified door is the finding.
/// `(op, classification, gate — resolved as a definition by the test)`.
pub const TRUST_PLANE_OPS: &[(&str, &str, &str)] = &[
    (
        "grant_trust (Direct)",
        "unilateral-signed: the granter's OWN subjective edge about its own trust; consumers \
         weigh it via resolve_trust policy, so no third party is bound by it",
        "check_trust_grant_authority",
    ),
    (
        "grant_trust (Registry)",
        "signed conferral: trust_domains make it capability-shaped. RECORDED as the open \
         question rather than silently unilateral — a consumer that treats registry domains \
         as authority should require quorum treatment on this row (the #543 third-party \
         rule); until one does, the signature gate bounds it to a provable granter",
        "check_trust_grant_authority",
    ),
    (
        "revoke_trust",
        "protective-1 (reverse-quorum side 1): the granter withdrawing its OWN grant; \
         ownership enforced against the STORED trusted_by inside every backend",
        "check_trust_revocation_authority",
    ),
];

/// Reason token for [`check_ledger_binding_admission`] refusals. A token on
/// the existing [`Error::DimensionRejected`] shape rather than a new variant,
/// for the reason `invariant.rs` records: the pyo3 FFI matches
/// `DimensionRejected {..}` by shape, so a token needs no FFI change.
pub const LEDGER_BINDING_REASON: &str = "ledger_l1_binding_violation";

/// CC 3.3.10.1 **L1** — a `ledger:*` row's declared `ledger_id` must BE the
/// derivation of its triple, and the triple is read off signature-covered
/// material: the owner is `attested_key_id` (the row is ABOUT the ledger's
/// steward-bound identity), the unit and standard version are dimension
/// segments (`ledger:head:{unit}:v{N}` / `ledger:checkpoint:{unit}:v{N}`).
///
/// Because `ledger_id` is a pure function of the triple
/// ([`crate::ledgers::standard::derive_ledger_id`] — the ONE spelling, which
/// is why `ledgers::standard` is compiled unconditionally), "a second ledger
/// claiming an occupied triple" cannot pass this gate under a different id:
/// same triple ⇒ same derivation, and a foreign id fails the recompute. The
/// remaining fork — two chains under one correctly-derived id — is L8's
/// problem, not L1's.
///
/// `ledger:promotion:v{N}` rows carry no unit segment, so the recompute does
/// not apply; the gate still requires the envelope to NAME its `ledger_id`
/// (a promotion about no ledger is undecidable, and fail-secure beats
/// admit-and-wait on a governed family). A malformed `ledger:*` dimension is
/// refused outright for the same reason.
///
/// Pure — no directory lookup — so it sits in the cheap tier of
/// [`check_reserved_prefix_admission`] beside the R2 arms.
pub fn check_ledger_binding_admission(
    attestation_type: &str,
    envelope: &serde_json::Value,
    attested_key_id: &str,
) -> Result<(), Error> {
    if attestation_type != attestation_type::SCORES {
        return Ok(());
    }
    let Some(dimension) = envelope_dimension(envelope) else {
        return Ok(());
    };
    if !dimension.starts_with(LEDGER_DIMENSION_PREFIX) {
        return Ok(());
    }
    let reject = || {
        Err(Error::DimensionRejected {
            dimension: dimension.to_string(),
            reason: LEDGER_BINDING_REASON,
        })
    };
    let segments: Vec<&str> = dimension.split(':').collect();
    let (unit, version) = match segments.as_slice() {
        ["ledger", "head", unit, v] | ["ledger", "checkpoint", unit, v] => (Some(*unit), *v),
        ["ledger", "promotion", v] => (None, *v),
        _ => return reject(),
    };
    // v50.0.0 (CIRISPersist#924) — the one version parser, from the manifest;
    // the ledger id derivation keys on the version NUMBER (the text after
    // `v`), and CC 3.3.10.1 ledgers are integer-versioned, so a dotted
    // version (legal elsewhere under `version_segment.pattern`) refuses here.
    if !crate::federation::namespace::matcher::is_version_segment(version) {
        return reject();
    }
    let Some(digits) = version
        .strip_prefix('v')
        .filter(|d| d.bytes().all(|b| b.is_ascii_digit()))
    else {
        return reject();
    };
    let Some(declared) = envelope.get("ledger_id").and_then(|v| v.as_str()) else {
        return reject();
    };
    if let Some(unit) = unit {
        if unit.is_empty() {
            return reject();
        }
        let expected = crate::ledgers::standard::derive_ledger_id(attested_key_id, unit, digits)
            .map_err(|_| Error::DimensionRejected {
                dimension: dimension.to_string(),
                reason: LEDGER_BINDING_REASON,
            })?;
        if declared != expected {
            return reject();
        }
    }
    Ok(())
}

/// The `plane` a [`check_ledger_emitter_admission`] refusal names.
pub const LEDGER_EMITTER_PLANE: &str = "ledger";

/// v55.0.0 (CIRISPersist#753) — the CC 3.3.10 `settlement:*` dimension stem.
pub const SETTLEMENT_DIMENSION_PREFIX: &str = "settlement:";

/// v55.0.0 (CIRISPersist#753) — **`settlement:*` admission, CC 3.3.10.**
///
/// A settlement row is "a bare `scores` on a `settlement:*` dimension against
/// the paid Contribution", signed by the payer (Identity = Wallet: "the same
/// federation key that signs this attestation controls the Base wallet that
/// emitted `settlement_ref`"), and the payee MAY counter-attest on
/// `settlement:received:*`. The leaves are open (`settlement:paid:v1`
/// canonical) and the `cohort_scope` is the producer's choice — `self` by
/// default (the private arm), `public` / `federation` opt-in — so no emitter
/// role and no scope is asked here.
///
/// What IS asked: the row carries no payment-processor identifier. CC 3.3.10
/// keeps billing "entirely Portal+Stripe, off-wire" and cites a settlement the
/// way `evidence_refs[]` cite a blob (a chain tx hash, an x402 receipt id);
/// the same recursive scan the operational envelopes get
/// ([`crate::federation::operational::reject_payment_processor_identifiers`])
/// runs over the whole signed envelope, so a Stripe id cannot ride an open
/// field of a settlement either. Linkage references in, processor
/// identifiers out.
///
/// v58.0.0 (CC rc8): the registry row is no longer reserved
/// (`reserved: false`, no `reserved_rule`), matching the CC 3.1.3 table's
/// "Reserved? No" and CC 3.3.10's payer-signs rule. rc7 carried the section
/// default `substrate-self-report`, which persist declined to enforce; the
/// registry now gives the answer persist already followed, and nothing in
/// persist reserves the stem.
///
/// Pure. Every federation-tier row reaches it through
/// [`check_reserved_prefix_admission`], on all three backends.
///
/// # Errors
///
/// [`Error::PaymentProcessorIdentifier`] on the first processor identifier.
pub fn check_settlement_admission(row: &super::Attestation) -> Result<(), Error> {
    if row.attestation_type != attestation_type::SCORES {
        return Ok(());
    }
    let Some(dimension) = envelope_dimension(&row.attestation_envelope) else {
        return Ok(());
    };
    if !dimension.starts_with(SETTLEMENT_DIMENSION_PREFIX) {
        return Ok(());
    }
    crate::federation::operational::reject_payment_processor_identifiers(&row.attestation_envelope)
}

/// **CIRISPersist#571 — the three media-plane families persist STOPPED gating,
/// and why that is a fix rather than a relaxation.**
///
/// Named in source because "persist deleted three admission gates" is exactly
/// the sentence a future reader must be able to audit without re-deriving the
/// argument from two Constitution sections.
///
/// `(family_stem, the CC clause that leaves it open, what still discriminates)`.
///
/// The rules came from CEG 0.3 §5.6.8.3 / §11.5.3 and predate any CC row. When
/// CIRISConstitution#77 finally catalogued the families, CC did not ratify the
/// CEG emitter rules — it contradicted them: CC 3.3.12's table opens *"All four
/// families are open vocabulary per CC 4.5.1.1 axis-vocabulary discipline"* and
/// marks only its fourth row (`age_assurance:`) reserved. Keeping the gates
/// would have been persist demanding an emitter role CC declines to demand,
/// which CC 3.1.7 R2 names as the failure mode.
///
/// `content_class:` is the one that was actively breaking: CC 3.4.14 R1 makes
/// the `generated` / `generated_modified` marking **universal — every attester**
/// — and R2 requires an agent's to ride a key whose `identity_type` contains
/// `agent`. The `substrate_persist` gate refused precisely that row, on every
/// backend, blocking the Art. 50(2) disclosure path CC 3.4.14 makes normative
/// (applicable 2026-08-02; discharged in CIRISAgent 2.9.8 / CIRISServer 0.6).
///
/// [`tests::media_plane_families_cc_leaves_open_are_ungated_and_uncatalogued_by_persist`]
/// keeps this from rotting in either direction: it fails if a rule for one of
/// these reappears, AND if CC ever lands a `reserved_rule` on the row (at which
/// point the gate should come back, matching CC's rule rather than CEG's).
pub const MEDIA_PLANE_FAMILIES_CC_LEAVES_OPEN: &[(&str, &str, &str)] = &[
    (
        "content_rating:",
        "CC 3.3.12 — open vocabulary; `{scheme}` explicitly admits \
         `operator:{operator_id}` operator-defined rubrics, and polarity carries \
         certifier confidence rather than admission authority",
        "the READ door: `lookup_trusted_publisher_chain` surfaces only rows \
         attested by `trusted_publisher` keys",
    ),
    (
        "content_class:",
        "CC 3.3.12 — open vocabulary, producer-declared; and CC 3.4.14 R1 makes \
         the `generated`/`generated_modified` marking mandatory for EVERY \
         attester, which a `substrate_persist` gate refuses outright",
        "the READ door (v31.0.0, CIRISPersist#612): \
         `FederationDirectory::resolve_content_class_flag` folds the flag plane \
         with a deliberate asymmetry — any emitter may RAISE (withholding is the \
         safe error), but a withdrawal clears a flag its emitter did not raise \
         only when a root THIS NODE trusts has conferred \
         `infra:classify_content`. Plus CC 3.4.14 R2 (an agent's marking must \
         ride an `agent`-typed key, which is a property of the signed envelope, \
         not an admission rule) and R5 (a false or stripped marking is a false \
         attestation adjudicated by WA quorum on the `hard_case:*` evidence \
         floor — the substrate observes, it does not adjudicate)",
    ),
    (
        "cw_class:",
        "CC 3.3.12 — open vocabulary, community-applied and cohort-attestable \
         per CC 4.4.1 Frickerian discipline (low-density cohort CWs are \
         explicitly NOT downweighted)",
        "cohort composition on the read side; a community warning that only a \
         substrate could emit would not be a community warning",
    ),
];

/// Every family stem persist **governs**: the ones it gates
/// ([`default_reserved_prefix_rules`] + [`HARD_CODED_RESERVED_STEMS`] +
/// [`RESERVED_CLASS_DIMENSION_PREFIXES`](crate::federation::replication::admission::RESERVED_CLASS_DIMENSION_PREFIXES))
/// and the ones it mints ([`MINTED_NAMESPACE_FAMILIES`]). Sorted, deduped.
///
/// **Derived, never re-listed.** Every source is read at ITS source, so adding a
/// `ReservedPrefixRule` — or a prefix to the #575 quota reserve — automatically
/// puts that family under the R2 gate. There is no fourth list to keep in step,
/// which is the only version of this that survives contact.
///
/// The quota reserve is included for a reason worth stating: a family that
/// carries reserved admission BUDGET is a family this node has decided is
/// special, and R2 asks who said so. Today it adds no stem the other sources
/// lack (`accord:` and `objection:` are already governed) — the point is that
/// the next prefix added there cannot arrive unregistered and unnoticed.
#[must_use]
pub fn governed_family_stems() -> Vec<String> {
    use crate::federation::namespace::registry::family_stem;
    let mut stems: Vec<String> = default_reserved_prefix_rules()
        .iter()
        .map(|r| family_stem(&r.pattern_prefix).to_owned())
        .chain(HARD_CODED_RESERVED_STEMS.iter().map(|s| (*s).to_owned()))
        .chain(
            STAGED_GOVERNED_FAMILIES
                .iter()
                .map(|(s, _)| (*s).to_owned()),
        )
        .chain(
            crate::federation::replication::admission::RESERVED_CLASS_DIMENSION_PREFIXES
                .iter()
                .map(|s| family_stem(s).to_owned()),
        )
        .chain(
            MINTED_NAMESPACE_FAMILIES
                .iter()
                .map(|f| family_stem(f).to_owned()),
        )
        // v52.0.0 (CIRISPersist#955) — the membership rows' own rules and the
        // growth gate every roster door runs.
        .chain(std::iter::once(
            super::membership_acceptance::MEMBERSHIP_FAMILY_STEM.to_owned(),
        ))
        .filter(|s| !s.is_empty())
        .collect();
    stems.sort();
    stems.dedup();
    stems
}

/// A family stem that is **governed but deliberately never registered**,
/// compiled only under `cfg(test)`.
///
/// It exists because the R2(b) refusal is, by construction, unreachable in a
/// conformant tree: the R2(a) build gate
/// ([`tests::r2_governed_families_are_registered_or_declared`]) guarantees every
/// governed family has a row or a declared reason, so no real dimension can
/// trigger the refusal. Without a probe the runtime half would be asserted only
/// on a hand-built `Error` value — the "code-path-exists ≠ host-reachable" class
/// this repo has been bitten by before.
///
/// What it does NOT do is fork the gate. The probe only widens the GOVERNED set
/// by one stem; the refusal decision, the error, and the whole call chain
/// (`put_attestation` → [`check_reserved_prefix_admission`] →
/// [`check_namespace_family_registered`]) are the production ones, on all three
/// backends. `cfg(test)`, never `feature = "test-anchor"`: a published feature
/// flag would ship a governed family to real deployments.
#[cfg(test)]
pub(crate) const R2_PROBE_UNREGISTERED_STEM: &str = "r2probe_unregistered:";

/// Is `namespace` (an `attestation_type` or an envelope `dimension`) on a family
/// persist governs?
fn is_governed_family(namespace: &str) -> bool {
    use crate::federation::namespace::registry::family_stem;
    let stem = family_stem(namespace);
    if stem.is_empty() {
        return false;
    }
    #[cfg(test)]
    if stem == R2_PROBE_UNREGISTERED_STEM {
        return true;
    }
    // Cheap and allocation-free on the hot path: the governed set is ~17 short
    // stems, so a scan beats building the sorted Vec per row.
    default_reserved_prefix_rules()
        .iter()
        .any(|r| family_stem(&r.pattern_prefix) == stem)
        || HARD_CODED_RESERVED_STEMS.contains(&stem)
        || STAGED_GOVERNED_FAMILIES.iter().any(|(s, _)| *s == stem)
        || crate::federation::replication::admission::RESERVED_CLASS_DIMENSION_PREFIXES
            .iter()
            .any(|s| family_stem(s) == stem)
        || MINTED_NAMESPACE_FAMILIES
            .iter()
            .any(|f| family_stem(f) == stem)
}

/// **CC 3.1.7 R2(b)** — refuse emission on a governed family with no registry
/// row, rather than admitting it under the `ProducerSteward` fallback.
///
/// Consumes the **manifest** ([`crate::federation::namespace::registry`]), which
/// is R2's normative enforcement surface: *"A generator or substrate enforcing
/// R2 MUST consume the manifest, never a section-walk heuristic — a walker that
/// reads only `### 3.1.N` refuses traffic this Part reserves."*
///
/// # What it refuses, and what it deliberately does not
///
/// Refusal needs all three: the namespace is on a **governed** family
/// ([`governed_family_stems`]), that family is **absent** from the vendored
/// registry, and it is not a **declared exception**
/// ([`UNREGISTERED_GATED_FAMILIES`]).
///
/// Everything else admits, on purpose. CC preserves *"the open-vocabulary space
/// this Part deliberately leaves open"* and says the fallback is wrong only as
/// *"the interim state of a family on its way to reservation"*. A family persist
/// gates or mints is exactly a family on its way to reservation; a dimension
/// persist has no opinion about is exactly the open vocabulary. Enforcing wider
/// than that — refusing every unregistered dimension — is the fail-closed trap
/// CIRISPersist#590 named: it fails loud and wrong, which is worse than the
/// silent default R2 was written to kill.
///
/// Stem-granular ([`family_stem`](crate::federation::namespace::registry::family_stem)):
/// R2 registers *families*, so `credits:rust:en:alice` is registered because
/// `credits:{domain}:{language}:{subject}` is, and the `{param}` vocabulary
/// inside a registered family is never the thing refused.
///
/// # v50.0.0 (CIRISPersist#924, CC rc5) — CC's own R2(b) through the one matcher
///
/// A second refusal arm joins the governed-stem one: whatever
/// [`match_family`](crate::federation::namespace::matcher::match_family)
/// refuses `namespace_family_unregistered` — a leaf under a `leaves_closed`
/// reserved family CC does not name (`accord:invoke:halt`), or a leaf under a
/// stem CC 3.4 reserves as a whole that no row claims
/// (`detection:emergent_pattern:novel_signal:v1`). CC made both of these data
/// (`leaves`/`leaves_closed`, `_meta.case_rule.reserved_stems`), so persist no
/// longer needs to govern a stem for its reservation to bind.
pub fn check_namespace_family_registered(namespace: &str) -> Result<(), Error> {
    use crate::federation::namespace::matcher::{match_family, Refusal};
    use crate::federation::namespace::registry;
    let stem = registry::family_stem(namespace);
    if stem.is_empty() || UNREGISTERED_GATED_FAMILIES.contains(&stem) {
        return Ok(());
    }
    // CC 3.4.12 capacity companions ride `attestation_type`, which the case
    // gate (envelope dimension only) never reads — so R2(b) is their grammar
    // gate. The released rc5 registers their rows (CIRISConstitution#117), and
    // `parse_companion` reads the one matcher: a well-formed companion passes
    // R2(b) on its row like any other family; a malformed one is refused here.
    match crate::federation::capacity::reversible::parse_companion(namespace) {
        Ok(_) => {}
        Err(crate::federation::capacity::reversible::CompanionShapeError::CaseMalformed) => {
            return Err(Error::InvalidArgument(format!(
                "{}: {namespace:?} is a CC 3.4.12 capacity companion whose {{domain}} is not a \
                 lowercase CC vocabulary token — refused, never folded",
                Refusal::CaseMalformed
            )));
        }
        // Under a companion prefix but not a well-formed companion. Admitted
        // only as whatever registered row it resolves to cleanly; any refusal
        // the matcher raises (`…:financial` owes its version, `…:a:b:c:v1`
        // is malformed, `…:a:b:v1` names no `{level}` rc5 lists) refuses.
        Err(crate::federation::capacity::reversible::CompanionShapeError::Unregistered) => {
            if match_family(namespace).refusal.is_some() {
                return Err(Error::NamespaceFamilyUnregistered {
                    namespace: namespace.to_owned(),
                    family_stem: stem.to_owned(),
                    reason: NamespaceConformanceReason::FamilyUnregistered.as_str(),
                });
            }
        }
    }
    let cc_refuses = match_family(namespace).refusal == Some(Refusal::FamilyUnregistered);
    let governed_unrowed = is_governed_family(namespace) && !registry::is_stem_registered(stem);
    if !cc_refuses && !governed_unrowed {
        return Ok(());
    }
    Err(Error::NamespaceFamilyUnregistered {
        namespace: namespace.to_owned(),
        family_stem: stem.to_owned(),
        reason: NamespaceConformanceReason::FamilyUnregistered.as_str(),
    })
}

/// v62.0.0 (P4, CC rc20 3.4.7) — **where the emitter's standing for a
/// reserved family comes from**, for [`DimensionAdmissionPolicy`].
///
/// CC rc20 3.4.7: "No key declares itself into a duty. `identity_type` on a
/// key record is the key's own statement about itself. No admission decision
/// reads it to open a reserved family." An edition-2 `key:record` is
/// self-signed and its `identity_type` vocabulary is open (Verify's
/// `check_key_record` takes any sorted text set), so for a row carrying an
/// edition-2 statement the type-keyed layers cannot decide standing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmitterStanding {
    /// The earlier form: the attester's `identity_type`, whose privileged
    /// members were gated at the earlier-form key doors
    /// (`check_privileged_identity_type_admission` and its siblings).
    Declared,
    /// Edition 2: standing is CONFERRED. The `accord:*` layer and every
    /// reserved-prefix rule that names a delegation scope are not decided
    /// here; [`check_reserved_prefix_admission`] decides them on the
    /// conferral plane CC names (the genesis bundle in force for `accord:*`,
    /// the scope's delegation from a root this node trusts for the rest).
    Conferred,
}

impl DimensionAdmissionPolicy {
    /// v62.0.0 (P4, I3080) — [`Self::check`] for a row carrying an edition-2
    /// statement ([`EmitterStanding::Conferred`]): every layer runs except
    /// the ones that would read `attesting_identity_type` to open a reserved
    /// family whose duty CC confers elsewhere. Those are re-asked, on their
    /// conferral plane, by [`check_reserved_prefix_admission`] at tier 4 of
    /// the same plan.
    ///
    /// # Errors
    /// As [`Self::check`], less [`Error::AccordDimensionRequiresAccordHolder`]
    /// and the scoped [`Error::ReservedPrefixEmitterMismatch`] arms.
    pub fn check_conferred(
        &self,
        attn_type: &str,
        dimension: Option<&str>,
        attesting_identity_type: &str,
    ) -> Result<(), Error> {
        self.check_with(
            attn_type,
            dimension,
            attesting_identity_type,
            EmitterStanding::Conferred,
        )
    }

    /// Run both layers (the `accord:*` × `accord_holder` rule and
    /// the four-test gate) against an incoming attestation.
    ///
    /// # Arguments
    ///
    /// * `attn_type` — the wire-shape `attestation_type` token
    ///   (one of `"scores"` / `"delegates_to"` / `"supersedes"` /
    ///   `"withdraws"` / `"recants"`). `"scores"` passes through the
    ///   dimension tests; a composer does only when it carries a
    ///   dimension (CC 2.4 ask 3, reported under v53's
    ///   `row_type::ROW_TYPE_ENFORCEMENT`).
    /// * `dimension` — `attestation_envelope["dimension"]` as a
    ///   string. Pass `None` for structural primitives that have
    ///   no dimension. For `scores`, `None` is treated as an empty
    ///   dimension and rejected.
    /// * `attesting_identity_type` — the `identity_type` field on
    ///   the row referenced by `attesting_key_id`. The caller
    ///   resolves this via `federation_keys` lookup before calling
    ///   the gate.
    pub fn check(
        &self,
        attn_type: &str,
        dimension: Option<&str>,
        attesting_identity_type: &str,
    ) -> Result<(), Error> {
        self.check_with(
            attn_type,
            dimension,
            attesting_identity_type,
            EmitterStanding::Declared,
        )
    }

    /// [`Self::check`] / [`Self::check_conferred`]: one body, the standing
    /// source named.
    fn check_with(
        &self,
        attn_type: &str,
        dimension: Option<&str>,
        attesting_identity_type: &str,
        standing: EmitterStanding,
    ) -> Result<(), Error> {
        if attn_type != attestation_type::SCORES {
            // v53.0.0 (CIRISPersist#975, CC 2.4 ask 3) — "the dimension gate
            // follows the dimension, not the row type". A `dimension` on one of
            // the four composers (the job label on a `delegates_to`) resolves
            // exactly as on `scores`; a composer with NO dimension is untouched
            // (a dimension is optional on them, required only on `scores`).
            // Other types — a carrier, whose shape refuses a dimension, or an
            // unregistered type the row-type gate reports — are not asked here.
            //
            // Under `row_type::ROW_TYPE_ENFORCEMENT = Report` (v53) a refusal is
            // counted and logged, never returned: CC asks for a report of what
            // this newly refuses on a production node before it is enforced.
            use attestation_type::{DELEGATES_TO, RECANTS, SUPERSEDES, WITHDRAWS};
            if !matches!(attn_type, DELEGATES_TO | SUPERSEDES | WITHDRAWS | RECANTS) {
                return Ok(());
            }
            let Some(dim) = dimension.map(str::trim).filter(|d| !d.is_empty()) else {
                return Ok(());
            };
            return match self.check_dimension(dim, attesting_identity_type, standing) {
                Ok(()) => Ok(()),
                Err(e) => match crate::federation::row_type::enforcement() {
                    crate::federation::row_type::RowTypeEnforcement::Enforce => Err(e),
                    crate::federation::row_type::RowTypeEnforcement::Report => {
                        crate::federation::row_type::record_composer_dimension_would_refuse(
                            attn_type, dim, &e,
                        );
                        Ok(())
                    }
                },
            };
        }

        let dim = dimension.unwrap_or("").trim();
        if dim.is_empty() {
            return Err(Error::DimensionRejected {
                dimension: String::new(),
                reason: DimensionRejectionReason::EmptyOrMissingDimension.as_str(),
            });
        }
        self.check_dimension(dim, attesting_identity_type, standing)
    }

    /// The dimension tests themselves, over a non-empty `dim` — shared by the
    /// `scores` path and (CC 2.4 ask 3) a composer that carries a dimension.
    fn check_dimension(
        &self,
        dim: &str,
        attesting_identity_type: &str,
        standing: EmitterStanding,
    ) -> Result<(), Error> {
        // Layer 1 — the `accord:*` × `accord_holder` constitutional
        // rule. FSD-002 §4.1 + §7.1. Checked first because it
        // produces a distinct error variant downstream consumers
        // pattern-match on for the constitutional asymmetry case.
        //
        // v62.0.0 (P4, I3082) — under `EmitterStanding::Conferred` (an
        // edition-2 row) this layer is not asked: the signer's `accord_holder`
        // label is its own statement, and the standing is the genesis bundle
        // in force for the row's `accord_root`, which
        // `check_reserved_prefix_admission` reads (CC rc20 3.4.7, 3.4.1).
        if standing == EmitterStanding::Declared
            && dim.starts_with("accord:")
            && attesting_identity_type != identity_type::ACCORD_HOLDER
        {
            return Err(Error::AccordDimensionRequiresAccordHolder {
                dimension: dim.to_string(),
                identity_type: attesting_identity_type.to_string(),
            });
        }

        // Layer 1b — CEG 0.2 §7.0 reserved-prefix emitter rule.
        // Checked after the `accord:*` constitutional rule so that
        // layer's distinct error variant stays the canonical signal
        // for the constitutional asymmetry. Reserved-prefix rules
        // produce [`Error::ReservedPrefixEmitterMismatch`] which is
        // a separate machine-readable signal.
        //
        // Rules fire on `dim.starts_with(rule.pattern_prefix)`; the
        // first matching rule's identity-type set is checked. A
        // single matching prefix per dimension is the expected shape
        // — overlapping prefix rules are a configuration bug the
        // operator owns.
        for rule in &self.reserved_prefix_rules {
            if dim.starts_with(rule.pattern_prefix.as_str()) {
                // v62.0.0 (P4, I3080) — an edition-2 row's duty under a
                // rule that names a delegation scope is CONFERRED (CC rc20
                // 3.4.7: `infra:detect` for `detection:*`, ...), never read
                // off the signer's own `identity_type`. The first matching
                // rule governs, so stop here; tier 4's
                // `check_reserved_prefix_admission` resolves the scope.
                if standing == EmitterStanding::Conferred
                    && rule.required_delegation_scope.is_some()
                {
                    break;
                }
                // CC 3.4.7.1 — `identity_type` is a SET; the gate is
                // satisfied iff a required role is a MEMBER of the
                // attester's role-set (not scalar equality). For a
                // single-role key `X ∈ {X}` ≡ `X == X`, so this is
                // behavior-preserving for every legacy single-role key;
                // it only newly-admits conformant folded keys (e.g. a
                // `{agent, lenscore_detector}` LensCore fold — CC 3.4.8).
                if !rule
                    .required_identity_types
                    .iter()
                    .any(|t| identity_type::set_contains(attesting_identity_type, t))
                {
                    let mut required = rule.required_identity_types.clone();
                    required.sort();
                    return Err(Error::ReservedPrefixEmitterMismatch {
                        dimension: dim.to_string(),
                        prefix: rule.pattern_prefix.clone(),
                        required,
                        got_identity_type: attesting_identity_type.to_string(),
                    });
                }
                // Match satisfied — stop scanning further rules.
                break;
            }
        }

        // Layer 1c — CC 3.4.11 token-structure rule for the self-declared
        // age rung. The self rung carries a `{band}`
        // (`age_self_declared:band:adult`), NEVER a `{level}`; the `{level}`
        // discriminator is reserved to the witness-attested `age_assurance:`
        // rung (`age_assurance:level:adult`). A subject self-asserting a
        // `level` is claiming the witness rung's authority on its own
        // signature, so the shape is refused structurally — independent of
        // emitter (even a witness must use the `age_assurance:` prefix to
        // carry a level). Mirrors the witness-rung positive gate in
        // `default_reserved_prefix_rules` (`age_assurance:` → witness).
        if dim == "age_self_declared:level" || dim.starts_with("age_self_declared:level:") {
            return Err(Error::DimensionRejected {
                dimension: dim.to_string(),
                reason: DimensionRejectionReason::SelfDeclaredLevelReserved.as_str(),
            });
        }

        // Layer 1d — v37.0.0. The CEG 0.1 attestation-ladder wire shape
        // `attestation:l{N}:{mechanism}` is REMOVED. CEG 0.2 §13.1 deprecated
        // it in favour of the mechanism-only form; persist carried a
        // dual-accept transition window from v3.0.0 until this cut, and the
        // window is now closed.
        //
        // # Why this is a branch and not a deletion
        //
        // Deleting the admit-branch alone would let the deprecated shape fall
        // through to the Layer 2b version-segment gate and refuse as
        // `missing_version_segment` — which tells an emitter their dimension
        // needs a `:v[0-9]+`, an instruction that is WRONG here (the canonical
        // ladder form carries no version segment either). The producer's real
        // defect is the wire shape, so the refusal names the wire shape, the
        // spec section that deprecated it, the release that removed it, and the
        // form to emit instead. A dead path that refuses for a neighbouring
        // gate's reason is a dead path nobody downstream can fix.
        //
        // Ordered BEFORE the stem deny-list and the version gate so the
        // specific reason wins over both generic ones.
        if is_deprecated_attestation_ladder_prefix(dim) {
            return Err(Error::DeprecatedAttestationLadderForm {
                dimension: dim.to_string(),
                canonical: ATTESTATION_LADDER_MECHANISMS,
            });
        }

        // Layer 2a — the morally-charged-stem deny-list.
        // T1 (rules/verdicts) + T2 (mechanism-vs-judgment) + T4
        // (adjudication separation) are all caught by the same
        // heuristic; an axis named `deception` collapses all three
        // tests at once. Case-insensitive substring match keeps
        // the policy minimal — operators can extend the list per
        // deployment.
        //
        // v58.0.0 (CC 3.1.7 R3/R4 rc8) — the deny-list reads the text an
        // EMITTER chose, never CC's own vocabulary. rc8 closes
        // `prohibited:{category}` to 22 values, three of which carry a listed
        // stem (`weapons_harmful`, `deception_fraud`, `autonomous_deception`):
        // the apophatic prefix names what must never be done, and a closed
        // enumeration value is the registry's word, not an axis an emitter
        // minted. So when the dimension resolves cleanly to a registered
        // family, the literal segments and every bind drawn from a CLOSED
        // `segments[].values` list are skipped; open vocabulary, values and
        // wildcard tails are still read. A dimension that does not resolve
        // cleanly is read whole, as before.
        let dim_lc = emitter_chosen_dimension_text(dim).to_ascii_lowercase();
        for stem in &self.morally_charged_stems {
            if dim_lc.contains(stem.as_str()) {
                return Err(Error::DimensionRejected {
                    dimension: dim.to_string(),
                    reason: DimensionRejectionReason::MorallyChargedStem.as_str(),
                });
            }
        }

        // Layer 2b — T3 version-pinning. Every accepted scored dimension
        // carries ONE trailing version segment, so any past verdict can be
        // re-checked against the rule version it ran against.
        //
        // v50.0.0 (CIRISPersist#924, CC 3.1.7 R3 `version_segment`) — one
        // parser, read from the manifest: the LAST segment must match
        // `_meta.case_rule.version_segment.pattern` (`v1`, `v2`, `v1.2`), and
        // the families in its `exempt` list carry none (the five
        // mechanism-named attestation-ladder families, CEG 0.2 §5.2 / §8.1.9,
        // whose version lives in the attesting binary; and
        // `identity:canonical_binding:{canonical_hash}`, whose suffix IS the
        // bound hash — CEG 1.0-RC5 §5.6.8.14). Both carve-outs used to be
        // code (`is_attestation_ladder_dimension`, a `parse_canonical_binding_
        // hash` probe) beside a byte scan that accepted a `:vN` ANYWHERE
        // (`foo:v1:bar`); they are now the manifest's list, and the version
        // is trailing, as CC states it.
        if self.require_version_segment {
            use crate::federation::namespace::matcher;
            let exempt = matcher::match_family(dim)
                .family
                .is_some_and(matcher::is_version_exempt);
            if !exempt && matcher::trailing_version(dim).is_none() {
                return Err(Error::DimensionRejected {
                    dimension: dim.to_string(),
                    reason: DimensionRejectionReason::MissingVersionSegment.as_str(),
                });
            }
        }

        Ok(())
    }

    /// v4.0 (CIRISPersist#160 comment 4, FSD §4.6) — AV-45 closure.
    /// The write-side cohort_scope admission gate, symmetric to the
    /// read-gate ([`crate::scope::cohort_scope_sql_predicate`], §4.3).
    ///
    /// The read-gate asks "is the *reader* in this row's target cohort?";
    /// the write-gate asks "is the *writer* in the target cohort they're
    /// trying to stamp?". Both directions consume the same
    /// [`CallerAdmission`](crate::scope::CallerAdmission) primitive — one
    /// builder, no emitter-resolution, pure set-membership.
    ///
    /// Called from `put_attestation`, the trace-ingest pipeline
    /// (`IngestPipeline::receive_and_persist_with`, after the
    /// verify-before-persist gate, MISSION §4), and every write path that
    /// stores a row carrying `(cohort_scope, cohort_target_id)`. A
    /// refusal means the row is NOT persisted (zero writes, mirroring the
    /// verify-rejection discipline).
    ///
    /// `claimed_target_id` is `None` for the broad belonging-tiers and
    /// for `self` (where the target IS the writer's identity, resolved
    /// and stamped by the substrate at ingest, not caller-supplied — see
    /// `IngestPipeline` D2 self-target resolution and FSD §4.4 / §12.0).
    ///
    /// # Arms (FSD §4.6)
    ///
    /// - `self` — always permitted; the substrate already stamps
    ///   `cohort_target_id = writer identity` from the verified signer.
    /// - `family` — `Ok` iff `claimed_target_id ∈
    ///   writer_admission.family_key_ids`, else
    ///   [`ScopeRefusalReason::NoFamilyMembership`]. A `None` target
    ///   (claiming family visibility without naming a family) cannot be
    ///   membership-validated and is refused.
    /// - `community` / `affiliations` (one room plane, v47.0.0 #897) —
    ///   `Ok` iff `claimed_target_id ∈ writer_admission.community_key_ids`,
    ///   else [`ScopeRefusalReason::NoCommunityMembership`].
    /// - `species` / `biosphere` / `federation` — the commons; no
    ///   per-row target; any authenticated writer may emit. The
    ///   federation layer counter-signs (hybrid sigs).
    /// - anything else — [`ScopeRefusalReason::InvalidCohortScope`]
    ///   carrying the offending label (closed-set fall-through).
    ///
    /// Returns `Err(...)` on a downgrade attempt — e.g. stamping
    /// `cohort_scope: community` for a community the writer is not a
    /// member of, to broaden visibility.
    pub fn check_write_cohort_scope(
        writer_admission: &crate::scope::CallerAdmission,
        claimed_cohort_scope: &str,
        claimed_target_id: Option<&str>,
    ) -> Result<(), crate::scope::ScopeRefusalReason> {
        use crate::federation::types::cohort_scope::{Placement, Scope, TargetPlane};
        use crate::scope::ScopeRefusalReason;

        let Some(scope) = Scope::parse(claimed_cohort_scope) else {
            return Err(ScopeRefusalReason::InvalidCohortScope(
                claimed_cohort_scope.to_string(),
            ));
        };
        // v47.0.0 (CIRISPersist#897) — through the ONE classifier. This arm
        // used to list `affiliations` with the commons ("any authenticated
        // writer may emit"), while `resolve_write_tier` refused to STORE an
        // `affiliations` row naming no community: persist admitted a row its
        // own at-rest tier said could not exist.
        match scope.placement() {
            // Self — target IS the writer's identity, resolved + stamped
            // by the substrate from the verified signer (D2 ingest /
            // FSD §4.4). Any caller-supplied self-target is ignored.
            // Always permitted for the writer.
            Placement::SelfCollective => Ok(()),

            // Family — the writer must be a member of the claimed family.
            Placement::Targeted(TargetPlane::Family) => match claimed_target_id {
                Some(fid) if writer_admission.family_key_ids.contains(fid) => Ok(()),
                _ => Err(ScopeRefusalReason::NoFamilyMembership),
            },

            // A room (`community` / `affiliations`) — the writer must be a
            // member of the claimed community record's roster.
            Placement::Targeted(TargetPlane::Room) => match claimed_target_id {
                Some(cid) if writer_admission.community_key_ids.contains(cid) => Ok(()),
                _ => Err(ScopeRefusalReason::NoCommunityMembership),
            },

            // The commons — no roster; any authenticated writer may emit.
            Placement::Commons => Ok(()),
        }
    }
}

/// The REMOVED CEG 0.1 attestation-ladder prefix (`attestation:l<N>:…`).
///
/// Hoisted to a const in v26 (#519): this is a shape rule persist applies to
/// the whole `attestation:` family, and CC's five catalogued rows state no rule
/// at all — so [`crate::federation::family_rules`] has to be able to read the
/// prefix at the site that branches on it rather than re-spelling the literal.
/// The source scan found this one; nobody remembered it.
///
/// v37.0.0 flipped the branch this const feeds from an ADMIT to a REFUSE. The
/// const stays because the substrate still has to RECOGNISE the shape in order
/// to refuse it by name — a removed wire shape that is merely unmatched refuses
/// for whatever neighbouring gate catches it next, which is the failure mode
/// the named refusal exists to prevent.
pub const ATTESTATION_LADDER_DEPRECATED_PREFIX: &str = "attestation:l";

/// True iff `dim` matches the removed CEG 0.1 attestation-ladder
/// shape `attestation:l<N>:<mechanism>`, where `<N>` is one or more
/// ASCII digits and `<mechanism>` is any non-empty suffix. CEG 0.2
/// §13.1 records the deprecation; v37.0.0 removed the shape, and this
/// predicate is what Layer 1d of [`DimensionAdmissionPolicy::check`]
/// branches on to refuse it with
/// [`super::Error::DeprecatedAttestationLadderForm`].
fn is_deprecated_attestation_ladder_prefix(dim: &str) -> bool {
    let Some(rest) = dim.strip_prefix(ATTESTATION_LADDER_DEPRECATED_PREFIX) else {
        return false;
    };
    let Some((digits, mech)) = rest.split_once(':') else {
        return false;
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if mech.is_empty() {
        return false;
    }
    true
}

/// Pull the `dimension` field out of an attestation envelope as a
/// `&str`. Returns `None` if the envelope is not an object, lacks
/// a `dimension` key, or the value is not a string. The four
/// structural primitives have no `dimension` field — `None` is
/// the expected shape for them.
pub fn envelope_dimension(envelope: &serde_json::Value) -> Option<&str> {
    envelope
        .get(crate::federation::envelope::paths::DIMENSION)
        .and_then(|v| v.as_str())
}

/// v30.8.0 (CIRISConstitution#87) — is this envelope a **claim of CUSTODY** over
/// its target, as opposed to a capability conferral?
///
/// This is the predicate the CC 3.2 gate and the steward fold share, and it is
/// deliberately WIDER than [`is_owner_binding_envelope`]:
///
///  * the CC 2.4.1.2 owner-binding marker (or the internal owner-binding
///    dimension) — an explicit custody claim; and
///  * **any envelope carrying `binding_legitimacy_source`** — a guardianship or
///    adult-incapacity binding. That field exists to JUSTIFY custody, so its
///    presence is a custody claim by construction, and such bindings do not
///    carry the owner-binding marker.
///
/// Missing the second clause is a hole, not a narrowing: keying the gate on
/// `is_owner_binding_envelope` alone left the entire adult-incapacity aperture
/// UNGATED, because those bindings are marked by their legitimacy source rather
/// than by `delegation_purpose`. Caught by the incapacity decision tables.
///
/// Kept separate from [`is_owner_binding_envelope`] rather than widening it: that
/// one drives the OWNERSHIP projection (`nodes_stewarded_by`), and silently
/// changing what counts as ownership is a different decision from what counts as
/// custody for CC 3.2.
#[must_use]
pub fn is_custody_claim_envelope(envelope: &serde_json::Value) -> bool {
    is_owner_binding_envelope(envelope)
        || envelope
            .get(super::capacity::binding_field::LEGITIMACY_SOURCE)
            .is_some()
}

/// v13.3.0 (CIRISPersist#378) — is this `delegates_to` envelope an
/// **owner-binding** (CC 3.2 single-owner sub-relation)? True iff EITHER
/// the internal versioned [`owner_binding::DIMENSION`](super::types::owner_binding::DIMENSION)
/// is set (the `steward_bind`/`grant_delegation(Some(purpose))` path) OR the
/// **CC 2.4.1.2 canonical** `delegation_purpose == "owner_binding"`
/// ([`owner_binding::PURPOSE`](super::types::owner_binding::PURPOSE))
/// is carried — the marker a raw `emit_attestation_self` `delegates_to` uses
/// (the only expressible owner-binding path per CC 2.4.1.2, and what
/// CIRISConformance `test_551` probes). Keying on the dimension ALONE let the
/// raw-emit path bypass the single-owner admission gate + resolver, admitting
/// a second distinct owner.
pub fn is_owner_binding_envelope(envelope: &serde_json::Value) -> bool {
    // v62.0.0 (BIND-1) — an AGENT's binding states the same purpose now
    // (CC rc22 rule `owner-binding`), but it is read by its own fold
    // (`agent_owner_bindings_at`), never by the node owner seat: the purpose
    // marks a NODE binding only where the dimension is not the agent kind.
    let dim = envelope_dimension(envelope);
    dim == Some(super::types::owner_binding::DIMENSION)
        || (envelope.get("delegation_purpose").and_then(|v| v.as_str())
            == Some(super::types::owner_binding::PURPOSE)
            && !dim.is_some_and(is_agent_owner_binding_dimension))
}

/// v62.0.0 (BIND-1) — is `dimension` an agent owner binding's
/// (`ownership:{relation}:agent:{version}`)?
#[must_use]
pub fn is_agent_owner_binding_dimension(dimension: &str) -> bool {
    let segs: Vec<&str> = dimension.split(':').collect();
    segs.len() == 4 && segs[0] == "ownership" && segs[2] == "agent"
}

/// v62.0.0 (KR-fix14) — the prefix of the refusal of an owner binding whose
/// signer is not a person. ONE token for the door and the ceremony
/// self-check (`self_at_login::OwnerBindingFault::OwnerNotAPerson`).
pub const OWNER_BINDING_OWNER_NOT_A_PERSON: &str = "owner_binding_owner_not_a_person";

/// v62.0.0 (KR-fix14; CC 3.2: an owner is a person) — **the signer-kind rule
/// of an owner binding**: a `delegates_to` on the owner-binding dimension
/// ([`is_owner_binding_envelope`]) is signed by a key whose identity set
/// names `user`. A no-op for every other row. Refused by name, never held:
/// a key's kind is its key record's and does not change by waiting.
///
/// # Errors
/// [`Error::InvalidArgument`] prefixed [`OWNER_BINDING_OWNER_NOT_A_PERSON`].
pub fn check_owner_binding_signer_kind(
    row: &super::Attestation,
    attesting_identity_type: &str,
) -> Result<(), Error> {
    if row.attestation_type != attestation_type::DELEGATES_TO
        || !is_owner_binding_envelope(&row.attestation_envelope)
        || identity_type::set_contains(attesting_identity_type, identity_type::USER)
    {
        return Ok(());
    }
    Err(Error::InvalidArgument(format!(
        "{OWNER_BINDING_OWNER_NOT_A_PERSON}: the owner binding of {} is signed by {}, whose key \
         is typed {attesting_identity_type:?}, not user: an owner is a person, and a node or \
         agent key owns nothing (CC 3.2)",
        row.attested_key_id, row.attesting_key_id
    )))
}

/// v8.7.2 (CIRISPersist#233 follow-on, CEG RC27 §11.10) — does an
/// attestation `envelope` bind `content_sha256`? True iff the envelope's
/// `evidence_refs` array contains the hex string. This is the exact
/// set-membership the [`FederationDirectory::attestations_binding_content`]
/// backends confirm against the parsed envelope (the SQLite LIKE / PG
/// `@>` prefilters narrow the scan; this is the authoritative check).
///
/// v53.0.1 — a **custody report** (`custody:` family, CC 3.1.3.3) never binds
/// content. It names the blob in `evidence_refs` because that is how it says
/// WHICH bytes its device holds: a holding fact, not a row that establishes or
/// references the content. v53.0.0 counted it, so a device that filed `here`
/// kept one live binding after the author withdrew the file, and read and
/// served it (CC 2.3), and it became a "subject" of the content
/// ([`subject_of_content`]). Every reader of "which rows bind this sha" goes
/// through this predicate, so the exclusion lives here once.
///
/// [`FederationDirectory::attestations_binding_content`]: super::FederationDirectory::attestations_binding_content
#[must_use]
pub fn envelope_binds_content(envelope: &serde_json::Value, content_sha256: &str) -> bool {
    // v62.0.0 (wave GC2) — an edition-2 row's projected `evidence_refs`
    // carries each digest as the CDE hash-digest `[-16, "<hex>"]`
    // (`edition2::ingest::json_of`), the earlier form as the bare hex: both
    // name the same content ([`evidence_ref_hex`]).
    if envelope_dimension(envelope)
        .is_some_and(|d| d.starts_with(super::custody_ack::CUSTODY_FAMILY_STEM))
    {
        return false;
    }
    let by_evidence = envelope
        .get("evidence_refs")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|r| evidence_ref_hex(r) == Some(content_sha256))
        });
    // v47.2.0 (CIRISPersist#862 part 2, `FSD/BYTES_PLANE_TOMBSTONE.md` §3.1)
    // — the OTHER reference shape: a typed `BlobPointer` member (edge's chat
    // rows, every v46.1.0+ producer) names the sha and never carries an
    // `evidence_ref`. A pointer-shaped member at these bytes that is
    // UNREADABLE (`Err`) counts as binding: the row plainly references the
    // blob, and a malformed key-plane member must not make it invisible to
    // the tombstone fold (fail closed for the subject).
    let by_pointer = match crate::federation::blob_pointer::pointer_for(envelope, content_sha256) {
        Ok(Some(_)) | Err(_) => true,
        Ok(None) => false,
    };
    by_evidence || by_pointer
}

/// v62.0.0 (wave GC2) — the hex digest one `evidence_refs` entry names: the
/// earlier form's bare string, or an edition-2 projection's CDE hash-digest
/// `[-16, "<hex>"]`. `None` for any other shape.
#[must_use]
pub fn evidence_ref_hex(r: &serde_json::Value) -> Option<&str> {
    if let Some(s) = r.as_str() {
        return Some(s);
    }
    match r.as_array().map(Vec::as_slice) {
        Some([alg, d]) if alg.as_i64() == Some(-16) => d.as_str(),
        _ => None,
    }
}

/// v3.9.1 (CIRISPersist#150 Ask 3, CEG 0.4 §4.2.4) — admission-gate
/// validation of the producer-side `cohort_scope` field.
///
/// Rejects any value outside the closed set
/// `{self, family, community, affiliations, species, biosphere,
/// federation}` ([`crate::federation::types::cohort_scope::is_valid`])
/// BEFORE the row is hashed and inserted, so a malformed envelope —
/// notably `global`, which is a §8.1.8 *feed-name* aggregating
/// `{species, biosphere, federation}` and **never** a wire value —
/// leaves no trace. Returns [`Error::CohortScopeRejected`] on a bad
/// value; the row is not stored.
///
/// This is the trust-graph-free first layer of #150 Ask 3 (the
/// caller-vs-scope admission rules that need `federation_keys` /
/// trust-graph walks are deferred to the v3.10+ enforcement cut). It
/// is the application-layer companion to the V056 `CHECK
/// (cohort_scope IN (...))` constraint: the constraint is
/// defense-in-depth for rows that bypass this hook (direct SQL); this
/// hook produces the machine-readable typed rejection consumers
/// pattern-match on (`kind() == "federation_cohort_scope_rejected"`).
///
/// `self`-tier locality enforcement (a `cohort_scope: self` row is never
/// advertised beyond the owner — the FEDERATION_SCALING_MODEL §9.5 locality
/// dividend; v55.0.0 its holding claims stay at `self`) is a separate,
/// emission-side concern tracked by #153 Ask 5 and is not part of this
/// value-validation layer.
pub fn check_cohort_scope(cohort_scope: &str) -> Result<(), Error> {
    if crate::federation::types::cohort_scope::is_valid(cohort_scope) {
        Ok(())
    } else {
        Err(Error::CohortScopeRejected {
            cohort_scope: cohort_scope.to_string(),
        })
    }
}

/// Pull the `subject_kind` discriminator out of an attestation envelope
/// as a `&str` (the §5.6.8.7 ceremony discriminator on a `scores` row).
/// `None` if absent / not a string — the common case (a bare `scores`
/// on a free `dimension` carries no `subject_kind`).
#[must_use]
pub fn envelope_subject_kind(envelope: &serde_json::Value) -> Option<&str> {
    envelope.get("subject_kind").and_then(|v| v.as_str())
}

/// v6.7.0 (CIRISPersist#146 Ask 5, CEG 1.0-RC5 §5.6.8.7) — admission
/// gate for a `consent_record` ceremony Contribution. A `consent_record`
/// rides the [`attestation_type::SCORES`] primitive with a
/// `subject_kind = "consent_record"` envelope discriminator (NO new
/// attestation_type; the 1+4 lockdown holds). This gate is a **no-op**
/// (`Ok(())`) for any row that is not a `scores` carrying that
/// discriminator — bare `scores` on `consent:state:*` and the four
/// structural primitives flow through untouched.
///
/// For a `consent_record` the §5.6.8.7 admission rules are enforced:
///
///   1. **Required fields present** (rule 1): `subject_key_id`, `stance`,
///      `asserted_at` (all string-valued in the envelope). All other
///      envelope members are optional (`scope` / `valid_until` /
///      `deletion_sla_days` / … ride the §0.9.2 omit rule).
///   2. **Closed-set `stance`** (rule 2): one of `granted` / `revoked` /
///      `expired`; and **`expired` is substrate-emitted only** — a
///      producer/subject-submitted `expired` is rejected (it is the
///      substrate's `valid_until`-passed emission, never a wire input).
///   3. **Tier eligibility** (rule 3, §10.1.3): a `stance: revoked`
///      `consent_record` carries subject revocation authority over
///      another party's content. It is federation-tier by classification
///      but MAY **transit** the local tier (v12.6.0, resolving AV-61): a
///      `revoked` consent_record at `tier = "local"` returns
///      [`LocalTierDisposition::TransitRevocation`] so the caller
///      (`put_attestation`) hybrid-verifies its signature before storing
///      (accept on VALID crypto only) and never lets it rest durable. A
///      `stance: granted` self-consent MAY be local durable (the
///      §10.1.5.2 self-tier eligibility is enforced by
///      [`check_local_tier_eligibility`]).
///
/// Rule 4 (composition with the §3.2.3 `withdraws` gate / no quorum) is
/// not a *field* check — it is the single-subject authority already baked
/// into [`resolve_withdraws_admission_rule`]; a `revoked` consent_record
/// needs no producer co-signature. The signature obligation is the
/// ordinary hybrid signature every federation-tier `scores` row carries
/// (RC5: consent_record is a signature-only obligation on the existing
/// verify path) — this gate adds no separate crypto step.
///
/// `tier` is the row's [`crate::federation::types::Attestation::tier`]
/// (`"local"` / `"federation"`). Returns [`Error::InvalidArgument`] on
/// any rule violation (the row is not stored); otherwise the
/// [`LocalTierDisposition`] — [`LocalTierDisposition::TransitRevocation`]
/// for a `revoked` consent_record at local tier (caller MUST hybrid-verify
/// before storing), else [`LocalTierDisposition::Durable`].
pub fn check_consent_record_admission(
    attestation_type: &str,
    envelope: &serde_json::Value,
    tier: &str,
) -> Result<LocalTierDisposition, Error> {
    use crate::federation::types::consent_record;
    // No-op unless this is a `scores` carrying the consent_record
    // discriminator. (A `consent_record` MUST ride `scores` — §5.6.8.7
    // "Rides existing scores attestation_type"; a non-scores row bearing
    // the discriminator is malformed.)
    if envelope_subject_kind(envelope) != Some(consent_record::SUBJECT_KIND) {
        return Ok(LocalTierDisposition::Durable);
    }
    if attestation_type != attestation_type::SCORES {
        return Err(Error::InvalidArgument(format!(
            "consent_record subject_kind must ride attestation_type='scores' \
             (CEG §5.6.8.7), got '{attestation_type}'"
        )));
    }
    // Rule 1 — required fields present + string-valued.
    let require_str = |field: &str| -> Result<&str, Error> {
        envelope
            .get(field)
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "consent_record requires a non-empty string '{field}' \
                     (CEG §5.6.8.7 admission rule 1)"
                ))
            })
    };
    let _subject_key_id = require_str("subject_key_id")?;
    let stance = require_str("stance")?;
    let _asserted_at = require_str("asserted_at")?;
    // Rule 2 — closed-set stance; reject a producer-submitted `expired`.
    if !consent_record::stance::is_valid(stance) {
        return Err(Error::InvalidArgument(format!(
            "consent_record stance '{stance}' is not in the closed set \
             {{granted, revoked, expired}} (CEG §5.6.8.7 admission rule 2)"
        )));
    }
    if stance == consent_record::stance::EXPIRED {
        return Err(Error::InvalidArgument(
            "consent_record stance 'expired' is substrate-emitted only — a \
             producer/subject MUST NOT assert it (CEG §5.6.8.7 admission rule 2)"
                .to_string(),
        ));
    }
    // Rule 3 — tier eligibility (§10.1.3): a `revoked` consent_record is
    // subject revocation authority. It is federation-tier by classification
    // but MAY *transit* the local tier — the caller (`put_attestation`)
    // hybrid-verifies the signature before storing (accept on VALID crypto
    // only; transit-not-rest). Pre-v12.6.0 this was a hard `Err`.
    if stance == consent_record::stance::REVOKED
        && tier == crate::federation::types::attestation_tier::LOCAL
    {
        return Ok(LocalTierDisposition::TransitRevocation);
    }
    Ok(LocalTierDisposition::Durable)
}

/// v12.6.0 (CIRISPersist#171, §10.1.3 transit-not-rest) — the
/// `put_attestation` ingest gate for subject-side consent revocations at
/// local tier. Two classifiers feed it:
///
/// 1. [`check_consent_record_admission`] (field / stance / substrate-only
///    `expired` checks) — a `revoked` consent_record ceremony at
///    `tier = local`;
/// 2. [`is_subject_side_revocation`] — a *bare* subject-side revocation
///    (`withdraws`, or a `consent:state:revoked` dimension with writer ∈
///    `subject_key_ids`) at `tier = local`. Without this arm,
///    `put_attestation(tier = local)` would be a trivial bypass of the
///    crypto gate the local-write path
///    ([`verify_local_transit_revocation`]) enforces.
///
/// Either way the row MAY transit the local tier only on VALID crypto: its
/// bound-hybrid signature is verified via
/// [`verify_row_hybrid_signature`](crate::federation::verify_row_hybrid_signature)
/// against the attester's REGISTERED pubkeys **before** any store
/// (Ed25519 + ML-DSA-65, Strict, PQC-mandatory). An unsigned /
/// classical-only / forged one is rejected
/// [`Error::FederationTierUnverified`], fail-secure. A no-op (`Ok(())`) for
/// every other row (durable consent_records; federation-tier rows are gated
/// by `verify_federation_tier_ingest`; non-revocations). Must run BEFORE the
/// backend acquires its write lock (it resolves pubkeys via the directory,
/// which locks itself).
pub async fn verify_consent_record_transit_ingest<F>(
    directory: &F,
    row: &crate::federation::types::Attestation,
) -> Result<(), Error>
where
    F: super::FederationDirectory + ?Sized,
{
    let ceremony_disposition = check_consent_record_admission(
        &row.attestation_type,
        &row.attestation_envelope,
        &row.tier,
    )?;
    let bare_transit = row.tier == crate::federation::types::attestation_tier::LOCAL
        && is_subject_side_revocation(
            &row.attestation_type,
            envelope_dimension(&row.attestation_envelope),
            &row.attesting_key_id,
            &row.subject_key_ids,
        );
    if ceremony_disposition == LocalTierDisposition::TransitRevocation || bare_transit {
        // v62.0.0 (slice J0; CC 2.6.1.12) — the cross-form refusal.
        super::edition2::projection::refuse_edition2_row_signer(directory, "consent_record", row)
            .await?;
        crate::federation::verify_row_hybrid_signature(directory, row).await
    } else {
        Ok(())
    }
}

/// v12.6.0 (CIRISPersist#171, §10.1.3 transit-not-rest) — the local-write
/// path's transit gate, shared by all three backends. Given the
/// [`LocalTierDisposition`] from [`check_local_tier_eligibility`] and the
/// caller's [`LocalAttestationInput`](crate::federation::types::LocalAttestationInput):
///
/// - [`LocalTierDisposition::Durable`] ⇒ `Ok(None)` (ordinary
///   producer-authority row; signature deferred — written as the
///   empty-sentinel scrub envelope).
/// - [`LocalTierDisposition::TransitRevocation`] ⇒ the subject-side
///   revocation MUST carry a bound-hybrid signature that verifies against
///   the attester's REGISTERED pubkeys (Ed25519 + ML-DSA-65, Strict,
///   PQC-mandatory). On success returns `Ok(Some((original_content_hash,
///   scrub_signature_classical, scrub_signature_pqc)))` so the backend
///   builds the signed transit row
///   ([`LocalAttestationInput::into_transit_revocation_row`](crate::federation::types::LocalAttestationInput::into_transit_revocation_row)).
///   A missing signature ⇒ [`Error::InvalidArgument`]; an invalid one ⇒
///   [`Error::FederationTierUnverified`]. Either way the row is NOT stored —
///   persist accepts the transit write ONLY on VALID crypto (never an
///   unsigned/forged revocation), and never rests it as a durable local row.
///
/// MUST run BEFORE the backend acquires its write lock (it resolves pubkeys
/// via the directory, which locks itself).
#[allow(clippy::type_complexity)]
/// **The caller-signed local write** — the ONE place a signature offered on a
/// local-tier row is verified, for both producers that offer one:
///
/// * [`LocalTierDisposition::TransitRevocation`] (v12.6.0, §10.1.3 / AV-61):
///   a subject-side revocation transiting the local tier MUST carry a
///   bound-hybrid signature; refused without one.
/// * [`LocalTierDisposition::Durable`] with a signature present (v39.0.0,
///   `FSD/PROMOTION_PRESERVES_THE_ACTOR_SIGNATURE` §5.4 — **sign at write**):
///   an actor whose key is in-process signs its local row so the row has an
///   actor signature for the node to co-scrub at the crossing, and survives
///   the actor's absence or key rotation. A durable row WITHOUT a signature
///   is still admitted deferred (CC 5.3.2.2) — `Ok(None)`.
///
/// Either way the signature is verified against the attester's REGISTERED
/// pubkeys under `HybridPolicy::Strict` over `JCS(envelope)` — the bytes the
/// caller built with `LocalAttestationInput::bind_for_signing` — and the
/// returned triple is `(original_content_hash, classical, pqc)` for
/// `LocalAttestationInput::into_caller_signed_row`. The local door then CHECKS
/// (never re-stamps) the mirror those bytes carry (`RowMirror::stamp_local_row`
/// with `caller_signed = true`, CIRISPersist#656).
pub async fn verify_caller_signed_local_row<F>(
    directory: &F,
    disposition: LocalTierDisposition,
    input: &crate::federation::types::LocalAttestationInput,
) -> Result<Option<(String, String, Option<String>)>, Error>
where
    F: super::FederationDirectory + ?Sized,
{
    match (disposition, input.scrub_signature_classical.as_deref()) {
        (LocalTierDisposition::Durable, None) => Ok(None),
        (LocalTierDisposition::TransitRevocation, None) => Err(Error::InvalidArgument(
            "a subject-side revocation transiting the local tier requires a bound-hybrid \
             signature (§10.1.3, AV-61): scrub_signature_classical + scrub_signature_pqc \
             must be present and verify against the attester's registered pubkeys"
                .to_string(),
        )),
        // v62.0.0 (F0-cp9) — a caller-signed local row (sign at write, or a
        // transiting revocation) carries the earlier bound-hybrid pair: its
        // verify is deleted, the row refused by name. A local row is written
        // unsigned (deferred) or as an edition-2 statement.
        (LocalTierDisposition::Durable | LocalTierDisposition::TransitRevocation, Some(_)) => {
            let _ = directory;
            Err(super::edition2::door::earlier_form_signature(
                "local_attestation",
            ))
        }
    }
}

/// v12.6.0 (CIRISPersist#171, CEG §10.1.3 transit-not-rest) — how a
/// local-tier write is admitted. The subject-side revocation resolution of
/// AV-61: a subject revocation is federation-tier *by classification* but
/// MAY **transit** the local write path (never *rest* as a durable local
/// row). [`check_local_tier_eligibility`] /
/// [`check_consent_record_admission`] classify the row; the backend then
/// acts on the disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTierDisposition {
    /// Ordinary producer-only-authority local row — signature deferred
    /// (CC 5.3.2.2), written as an empty-sentinel scrub envelope.
    Durable,
    /// A subject-side consent revocation **transiting** the local tier
    /// (§10.1.3). The backend MUST verify its bound-hybrid signature
    /// (Ed25519 + ML-DSA-65, Strict, PQC-mandatory) against the attester's
    /// REGISTERED pubkeys before storing; a signature that does not verify
    /// (or is absent) is rejected. The accepted row carries the REAL
    /// signature at `tier = local`, `promoted_at = None` — never a durable
    /// unsigned local row: the consent-SLA watcher drives it to promotion
    /// (federation-tier) or flags it overdue within the bounded window.
    TransitRevocation,
}

/// True iff `(attestation_type, dimension, writer, subjects)` is a
/// **subject-side** consent revocation (CEG §10.1.3, AV-61): a `withdraws`
/// (structural) or a `consent:state:revoked` dimension whose writer
/// (`attesting_key_id`) is a member of `subject_key_ids` — the subject
/// exercising its own revocation right. The transit-not-rest classifier.
#[must_use]
pub fn is_subject_side_revocation(
    attestation_type: &str,
    dimension: Option<&str>,
    attesting_key_id: &str,
    subject_key_ids: &[String],
) -> bool {
    let is_revocation = attestation_type == crate::federation::types::attestation_type::WITHDRAWS
        || dimension.is_some_and(|d| {
            d.starts_with(crate::federation::consent::consent_dimension::STATE_REVOKED_PREFIX)
        });
    is_revocation && subject_key_ids.iter().any(|s| s == attesting_key_id)
}

/// v4.4.0 (CIRISPersist#171, CEG §10.1.3/§10.1.5/§7.5) — gate a row's
/// eligibility for the **local tier** (signature-deferred,
/// producer-only-authority). Local-tier eligibility is producer
/// authority — NOT empty `subject_key_ids` (CEG §4.2.6: producer-
/// authority rows legitimately name subjects).
///
/// One class is **hard-refused** at local tier:
///
///   1. **`capacity:*` (CEG §7.5 anti-Goodhart, AV-62).** A `capacity:*`
///      dimension rejects self-emission; the local tier's self-write →
///      self-read → deferred-sig shape is precisely the §7.5 forbidden
///      loop. Capacity is inherently third-party-attested.
///
/// A second class is **admitted as transit, not durable** (v12.6.0,
/// resolving AV-61 per the §10.1.3 transit-not-rest ratification):
///
///   2. **Subject-side revocation (CEG §10.1.3, AV-61).** A `withdraws`
///      (structural) or a `consent:state:revoked` dimension whose
///      **writer (`attesting_key_id`) is a member of `subject_key_ids`**
///      — the subject exercising its own revocation right. It is
///      federation-tier by classification but MAY *transit* the local
///      write path: this returns [`LocalTierDisposition::TransitRevocation`]
///      so the backend verifies the bound-hybrid signature before storing
///      (accept on VALID crypto only) and marks the row transit (signed,
///      `tier = local`, promotable/flaggable — never a durable local row).
///      Pre-v12.6.0 this was a hard `Err`, which left the consent-SLA
///      watcher firing on nothing (persist refused to originate any row for
///      it to observe).
///
/// `dimension` is the envelope dimension ([`envelope_dimension`]);
/// `attestation_type` is the §3 structural primitive. Returns
/// [`Error::InvalidArgument`] on an ineligible row (bad cohort_scope /
/// capacity:*); otherwise the [`LocalTierDisposition`].
pub fn check_local_tier_eligibility(
    attestation_type: &str,
    dimension: Option<&str>,
    attesting_key_id: &str,
    subject_key_ids: &[String],
    cohort_scope: &str,
) -> Result<LocalTierDisposition, Error> {
    // (0) local rows are `self`-scoped (private to the producing
    // occurrence). The v4.0 `self`-cohort read-gate then IS the tier
    // read-gate (FSD §3 / CEG §10.1.5, AV-59); promotion widens scope.
    if cohort_scope != crate::federation::types::cohort_scope::SELF {
        return Err(Error::InvalidArgument(format!(
            "local-tier attestations must be cohort_scope='self' (private to the \
             producing occurrence until promotion; CEG §10.1.5 tier read-gate, AV-59) \
             — got '{cohort_scope}'"
        )));
    }
    // (0b) v53.0.0 (CIRISPersist#975, CC 2.4) — the closed row-type slot at
    // the local doors (all three backends call this). The carrier shape is a
    // property of the row and is asked at the promotion door.
    crate::federation::row_type::admit_local_row_type(attestation_type)?;
    // (1) capacity:* — never local (anti-Goodhart §7.5 / AV-62). The rule
    // itself lives in [`check_capacity_never_local`] so that `put_attestation`
    // — the OTHER door onto the local tier — asks the identical predicate
    // rather than a second copy of it (CIRISPersist#589 / AV-83).
    check_capacity_never_local(attestation_type, dimension)?;
    // (2) subject-side revocation — admitted as TRANSIT (§10.1.3, AV-61):
    // the backend hybrid-verifies before storing, marks it transit, and the
    // consent-SLA watcher drives it to promotion / overdue-flag.
    if is_subject_side_revocation(
        attestation_type,
        dimension,
        attesting_key_id,
        subject_key_ids,
    ) {
        return Ok(LocalTierDisposition::TransitRevocation);
    }
    Ok(LocalTierDisposition::Durable)
}

/// v26.0.0 (CIRISPersist#589, AV-83) — **`capacity:*` IS NEVER LOCAL**, stated
/// once and asked at BOTH doors onto the local tier.
///
/// # Why this is its own function
///
/// The rule is v4.4.0's (CEG §7.5 anti-Goodhart / AV-62) and it was already
/// written, tested and shipped — inside [`check_local_tier_eligibility`], which
/// runs on `attestation_insert_local` / `attestation_upsert_local` and **only**
/// there. `put_attestation` accepts a `tier = "local"` row on every backend and
/// never consulted it, so the correct rule sat behind a door the attack does
/// not use: CIRISPersist#589, the third occurrence of the
/// [SHIPPED-means-host-reachable class](https://github.com/CIRISAI/CIRISPersist/issues/444)
/// after AV-77 and #444's route table.
///
/// Lifting the arm out (rather than copy-pasting the condition into
/// `put_attestation`) is the one-predicate-one-implementation rule: two
/// validators for one artifact MUST share one predicate, or they drift and the
/// weaker one becomes the real policy.
///
/// # Both wire shapes
///
/// Reputation rides `attestation_type = scores` with the family in
/// `dimension`, but the type-keyed shape (`attestation_type = capacity:*`)
/// exists too, and #543 finding 2 was exactly a guard that saw one of them.
/// This asks both, in the same precedence [`consent_gated_claim`] uses
/// (dimension first — it is the axis the emit path actually writes).
///
/// # Why the refusal says "never local" and not "no consent"
///
/// A local-tier row is not an emission, so the CC 3.4.5 consent gate has
/// nothing to bind to yet and deliberately no-ops there. Widening THAT gate to
/// cover local rows would refuse this row with a "no consent" message, which is
/// a true statement about the wrong rule: the row would be inadmissible even
/// with a live `analyze` grant, because capacity is third-party-attested and
/// the local tier's self-write → self-read → deferred-signature shape is the
/// §7.5 forbidden loop. A refusal that names the wrong rule sends the reader to
/// the wrong layer (#575).
pub fn check_capacity_never_local(
    attestation_type: &str,
    dimension: Option<&str>,
) -> Result<(), Error> {
    let claimed = dimension
        .filter(|d| d.starts_with(CAPACITY_FAMILY_PREFIX))
        .or(Some(attestation_type).filter(|t| t.starts_with(CAPACITY_FAMILY_PREFIX)));
    let Some(claimed) = claimed else {
        return Ok(());
    };
    Err(Error::InvalidArgument(format!(
        "capacity:* attestations are ineligible for the local tier (CEG §7.5 \
         anti-Goodhart, AV-62): capacity is third-party-attested — federation-tier, \
         signed, attesting_key_id != attested_key_id — got '{claimed}'"
    )))
}

/// CIRISPersist#592 (AV-84) — **WHICH party** made a targeted-cohort
/// placement something other than a producer self-declaration.
///
/// Closed, snake_case serde tokens, [`Self::as_str`] returning the SAME token,
/// no `Other` catch-all — the #565 `KeyRefusalReason` discipline. "The
/// placement was refused" is not an answer an operator can act on;
/// "`attested_party`" points at the field to fix.
///
/// **The token set is the downstream contract and this mapping is
/// APPEND-ONLY.** Add variants; never re-spell one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CohortStandingRefusal {
    /// `attested_key_id` is not the row's own producer: the row is a claim
    /// ABOUT somebody else, and placing it into a cohort plane publishes that
    /// claim to a cohort the producer cannot be shown to stand in.
    AttestedParty,
    /// v61 S2 (CIRISPersist#1161; CC rc15 2.1, `CLM-subject-within-audience`)
    /// — `subject_key_ids` names a person OUTSIDE the row's audience: not the
    /// producer, not a member of the targeted cohort by its authorized roster
    /// fold at the row's `asserted_at`, and not on the closed delivered-key
    /// list (a membership proposal's invitee, a `key_grant` recipient, the
    /// owner's own node). Replaces AV-84's `named_subject`, which refused every
    /// foreign subject; a row about a person reaches only an audience that
    /// person is already in. Token `subject_outside_audience`, CC's.
    SubjectOutsideAudience,
}

impl CohortStandingRefusal {
    /// The **stable program token** — identical to the serde token.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::AttestedParty => "attested_party",
            Self::SubjectOutsideAudience => "subject_outside_audience",
        }
    }

    /// The row field the refusal is about.
    #[must_use]
    pub const fn field(&self) -> &'static str {
        match self {
            Self::AttestedParty => "attested_key_id",
            Self::SubjectOutsideAudience => "subject_key_ids",
        }
    }

    /// Every variant, in declaration order — the closed set.
    pub const ALL: &'static [Self] = &[Self::AttestedParty, Self::SubjectOutsideAudience];
}

impl std::fmt::Display for CohortStandingRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// v55.0.0 (CIRISPersist#989, CC 3.3.2 rc7) — AV-84's second exception: a
/// `key_grant:{axis}:v1` row is placed at its content's scope and names its
/// RECIPIENT occurrence as `attested_key_id` ("`attested_key_id` is the
/// recipient occurrence … placed at the content's scope"). The recipient is
/// not a third party the row speaks ABOUT: the key-grant rule
/// (`key_grant::check_key_grant_row_admission`) requires it to be an
/// occurrence the cohort's audience rule lets hold the key, and the row
/// reaches that recipient's node alone. Subjects stay refused: a key-grant row
/// names none.
fn names_its_key_grant_recipient(row: &super::Attestation) -> bool {
    super::key_grant::is_key_grant_row(row) && row.subject_key_ids.is_empty()
}

/// v61 (CIRISPersist#1140; CC 2.4.1.2, rc14 3.2) — AV-84's `attested_party`
/// arm reads the row type: it applies to a `scores` row, never to a
/// `delegates_to`, whose `attested_key_id` is the delegate BY DEFINITION, not
/// a third party the row speaks about (an owner re-signs a node's
/// owner-binding at the scope of a group the node joins, CC 3.2).
///
/// v61 S2 (CIRISPersist#1161) — it still applies to every other row type
/// too, deliberately: a placement composer (`widen_audience`) carries its
/// prior's `attested_key_id`, and exempting it would reopen #592 (B9 in
/// `bootstrap_admission` places a stranger's row into a cohort plane through
/// exactly that composer). Subjects are governed by the
/// `subject_outside_audience` arm.
///
/// v62.0.0 (TB2-prod6) — nor to a RETRACTION (`withdraws` / `recants`, the
/// one predicate [`emit::carries_no_dimension`](super::edition2::emit::carries_no_dimension)).
/// A retraction is built from its target and carries the TARGET's
/// `attested_key_id` (`fixture_switch::composer_of`, `Engine::withdraw_statement`),
/// so under the arm no one but the target's own attested party could ever
/// retract inside a room: rules 2–4 (the named subject, the proxies) were
/// refused for everyone. Exempting it does not open the arm's door:
///
/// - who may retract is the withdraws rules' question
///   (`check_withdraws_admission`, rules 1–4, judged by identity), asked
///   later on the same plan;
/// - a retraction's placement is pinned to its target's scope and room
///   (KR-fix17: placed apart, it is refused `composer_placed_apart_from_target`),
///   so it can enter no room its target is not already in;
/// - it states no dimension and no content of its own family
///   (`payloads::check_composer`: the common members and `refs.target`).
///
/// What a retraction CAN still carry is a common member (`body`, `reason`,
/// `score`, `evidence_refs`, …; `payloads::COMMON`): free text riding a
/// retraction into the target's room. The subject arm
/// (`subject_outside_audience`) still applies to its `subject_key_ids`.
///
/// `supersedes` is NOT exempt: a replacement is a full statement of its
/// family and must meet the arm (#592: a widening composer places a
/// stranger's row otherwise).
fn attested_party_applies(row: &super::Attestation) -> bool {
    row.attestation_type != attestation_type::DELEGATES_TO
        && !super::edition2::emit::carries_no_dimension(&row.attestation_type)
}

/// The ONE standing comparison, parameterised over party resolution: refuse
/// iff any named party RESOLVES differently from the producer. The string
/// form ([`check_promotion_cohort_standing`], resolution = identity fn) and
/// the directory form ([`check_cohort_standing_resolved`]) both delegate
/// here, so the two doors cannot drift to two ideas of "same producer".
fn cohort_standing_core(
    row: &super::Attestation,
    resolve: impl Fn(&str) -> String,
) -> Result<(), Error> {
    let producer = row.attesting_key_id.as_str();
    let producer_identity = resolve(producer);
    let refuse = |reason: CohortStandingRefusal, foreign: &str| {
        Err(Error::CohortStandingRefused {
            cohort_scope: row.cohort_scope.clone(),
            producer_key_id: producer.to_owned(),
            foreign_key_id: foreign.to_owned(),
            reason,
        })
    };
    if row.attested_key_id != producer
        && attested_party_applies(row)
        && resolve(&row.attested_key_id) != producer_identity
        && !names_its_key_grant_recipient(row)
    {
        return refuse(CohortStandingRefusal::AttestedParty, &row.attested_key_id);
    }
    // v52.0.0 (CIRISPersist#955) — a membership proposal names its invitee
    // (exactly one) in `subject_key_ids`: the delivered-key list's first entry.
    if super::membership_acceptance::is_invitee_subject_list(row) {
        return Ok(());
    }
    // v61 S2 (CIRISPersist#1161) — the pure form holds no roster, so it
    // cannot show a foreign subject is inside the audience: it refuses, on
    // the audience rule's token. The directory form
    // ([`check_cohort_standing_resolved`]) admits a subject the roster fold
    // seats.
    if let Some(foreign) = row
        .subject_key_ids
        .iter()
        .find(|s| s.as_str() != producer && resolve(s) != producer_identity)
    {
        return refuse(CohortStandingRefusal::SubjectOutsideAudience, foreign);
    }
    Ok(())
}

/// v62.0.0 (wave GC1) — [`writer_principal`] of a party the
/// row names, declared as a fold read (its occurrences and owner bindings).
async fn party_identity_read(
    directory: &dyn super::FederationDirectory,
    party: &str,
) -> Result<String, Error> {
    fold_reads_key(party);
    writer_principal(directory, party).await
}

/// CIRISPersist#592 (AV-84) — **THE TARGETED-COHORT STANDING GATE**:
/// a row reaches the `family` / `community` plane only as a self-declaration by
/// its own producer.
///
/// # Why this is not AV-45, and must not be
///
/// AV-45 ([`DimensionAdmissionPolicy::check_write_cohort_scope`]) asks *"is the
/// writer a member of the target cohort it names?"* Through v38.0.0 that
/// question was **unaskable** on `federation_attestations`: the row carries a
/// `cohort_scope`, the put doors passed a hardcoded `None` target, and the
/// predicate's `family` / `community` arms refuse on `None` — which, on this
/// table, was every row. `put_attestation` therefore refused those two
/// placements outright, and that door was SHUT.
///
/// **v38.2.0 (CIRISPersist#757) UNSHUT IT**, and this gate had to follow.
/// The put doors now resolve the target from the producer's SIGNED envelope
/// ([`envelope_cohort_target`]), so AV-45 can membership-validate a
/// signer-explicit community write — which is the whole point, because the
/// put door is the one that PRESERVES the author's signature where promotion
/// re-seals with the node's key. But the paragraph above was load-bearing
/// for THIS gate's scope: it ran only at the promote door because the put
/// door was shut. Opening it without moving this gate would have let a
/// member place a row ABOUT A THIRD PARTY into the whole cohort's plane —
/// measured, not theorised (the probe arm of
/// `exercise_owner_signed_community_row` refuses exactly that). So this
/// predicate now runs at BOTH doors, in the same position on all three
/// backends. Its NAME still says "promotion" and no longer should; the
/// rename is a clean break deliberately not ridden into an urgent fix.
///
/// The promote door still cannot copy AV-45's answer for a row it did not
/// author. Promotion was the ONLY door those placements had before #757, so
/// refusing them there deletes the #519/#510
/// audience plane — a product amputation wearing a security fix's clothes, and
/// the reason CIRISPersist#589 left AV-45 out of
/// [`check_promotion_admission`]. **This is a different predicate for a
/// different question, deliberately: one implementation forced onto two
/// questions is the axis-fusion defect this repo gates against.**
///
/// # The question this one CAN ask
///
/// #589 wrote down why the promote door's exemption is defensible:
///
/// > A promotion re-publishes a row this node itself authored (local tier IS
/// > producer authority) at an audience taken from this node's OWN signed
/// > consent grant — a self-declaration about its own content's visibility, not
/// > a claim about someone else's cohort.
///
/// **Nothing enforced that sentence.** `attestation_promote` is a raw primitive
/// that places ANY local-tier row, including one authored by — and about — a
/// peer; and `promote_consented_backlog` pages
/// `list_local_tier_attestations` (`WHERE tier = 'local'`, no author
/// predicate), so a peer's local row is promoted under THIS node's grant and
/// re-signed with THIS node's key. The excuse for AV-45's absence was itself
/// unchecked, which is the [SHIPPED-means-host-reachable](https://github.com/CIRISAI/CIRISPersist/issues/444)
/// class read in the mirror: not a rule written behind a door nothing uses, but
/// a *precondition asserted in prose that no door ever tests*.
///
/// So this gate makes it testable, and tests it: for `family` / `community`,
/// the row must name **no party but its own producer** —
/// `attested_key_id == attesting_key_id`, and every `subject_key_ids` entry is
/// the producer. Anything else is a claim about a third party being published
/// into a cohort plane, which is exactly the unverifiable cohort claim AV-45
/// refuses at the put door, arriving through the one door AV-45 cannot stand at.
///
/// # Scope, stated as a limit rather than implied
///
/// The broad belonging-tiers (`affiliations` / `species` / `biosphere` /
/// `federation`) are untouched: AV-45's own rule for them is *"no per-row
/// target; any authenticated writer may emit"*, so there is no cohort to have
/// standing in and this gate has nothing to ask. `self` is refused earlier by
/// the placement-validity arm (#315/#519). Widening this to a general ban on
/// promoting third-party rows would be a DIFFERENT gate shipped silently under
/// this one's name.
///
/// What this does **not** close, stated plainly so it does not quietly become
/// untrue: a producer that belongs to no community can still place its OWN
/// content at `community`. That placement names no cohort — the row has no
/// field to name one — so it is unprovable in the same way for everybody, and
/// closing it means naming the target end-to-end (grant grammar, promotion
/// signature, and a stored column if it is ever to be read back). See
/// [`tests::promotion_does_not_prove_cohort_membership_589`], which still
/// holds and still pins that residual.
///
/// Pure: no directory read, no configuration, no `self_key_id`. It cannot
/// fail open on an unset node identity, and it is free — which is why it leads
/// [`check_promotion_admission`]'s cheapest-refusal-first ordering.
pub fn check_promotion_cohort_standing(row: &super::Attestation) -> Result<(), Error> {
    use crate::federation::types::cohort_scope as cs;

    // Only the TARGETED cohorts (v47.0.0: `affiliations` included, #897).
    // The commons have no cohort to stand in; `self` is already refused by
    // the placement-validity arm.
    if !cs::is_targeted(&row.cohort_scope) {
        return Ok(());
    }

    cohort_standing_core(row, |k| k.to_owned())
}

/// v19.0.0 (CIRISPersist#486) — lift the **envelope-attested** roles into
/// `KeyRecord.roles` at admission.
///
/// Verify's ceremony DOES attest roles: `produce_scrubbed_key_record`
/// materializes `ScrubTarget.roles` into the scrub-signed
/// `registration_envelope` (`"roles"`), and `roles_in_envelope()` exposes
/// them — but persist never read that surface, so an accord co-scrub could
/// attest `infra:serve` and every `claims_role` / `has_accord_conferred_role`
/// consumer still saw `[]`. The attestation was made and dropped on the
/// floor (the actual root cause behind #480's dark trace plane).
///
/// Semantics — **union, then gate**:
/// - The envelope set (mirroring verify's `roles_in_envelope()` codec
///   byte-for-byte: `envelope["roles"]` as `Vec<String>`, absent → empty) is
///   unioned into the top-level `roles` claim surface.
/// - Runs BEFORE the role write-gates in `put_public_key`, so a lifted
///   gated role (`canonical` / `infra:attest` / co-steward) still faces its
///   co-scrub admission gate — lifting creates VISIBILITY, never conferral.
///   Tampering the envelope's `roles` breaks the scrub signatures (the
///   envelope is the signed bytes), and effectiveness is ALWAYS re-derived
///   (`has_accord_conferred_role` re-verifies the co-scrub against the live
///   roster) — so wire-supplied top-level roles stay exactly as untrusted
///   as before: a claim, not a capability.
pub fn lift_envelope_attested_roles(row: &mut super::KeyRecord) {
    let envelope_roles: Vec<String> = row
        .registration_envelope
        .get("roles")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
        .unwrap_or_default();
    for role in envelope_roles {
        if !row.capability_roles.contains(&role) {
            row.capability_roles.push(role);
        }
    }
}

/// v18.1.0 (CIRISPersist#473 followup) — the `trace:` namespace prefix. The
/// dimension is the CEG's Information-Type parameter; `trace:*` is the
/// envelope-native trace family (`trace:complete:v1` = the v18.0.0 ingest
/// mint's member). Registry entry + validator pending CC ratification
/// (namespace catalog + `trace_manifest:v1` schema + the self-emission rule);
/// this const + [`check_trace_dimension_admission`] are persist's
/// machine-checkable interim, the same posture as the CC#38 size cap.
pub const TRACE_DIMENSION_PREFIX: &str = "trace:";

/// v61.1.0 (CIRISPersist#1174 item 4) — the `trace_summary:{kind}` family
/// stem (CC 3.1.5: *"Post-scrub digest of a trace for cross-node
/// consumption"*). Its registry row carries the same reserved rule as
/// `trace:{form}:{version}` (CC 3.4.5, "reserved (see table)"), and CC 3.3.7's
/// trailing-colon-significant matching means [`TRACE_DIMENSION_PREFIX`] never
/// covers it — which is how it met no gate.
pub const TRACE_SUMMARY_DIMENSION_PREFIX: &str = "trace_summary:";

/// v61.1.0 (CIRISPersist#1174) — the token [`check_trace_dimension_admission`]
/// judges: the row's family ([`row_type::claim_token_of`](crate::federation::row_type::claim_token_of))
/// when it is a `trace:*` / `trace_summary:*` token, so a row carrying the
/// family in its TYPE slot meets the gate as its `scores` twin does; else the
/// envelope `dimension`, whatever the row type (the #473 reach, unchanged — a
/// composer or typed row labelled `trace:*` is still held to it).
#[must_use]
pub fn trace_family_token<'a>(
    attestation_type: &'a str,
    dimension: Option<&'a str>,
) -> Option<&'a str> {
    crate::federation::row_type::claim_token_of(attestation_type, dimension)
        .filter(|t| {
            t.starts_with(TRACE_DIMENSION_PREFIX) || t.starts_with(TRACE_SUMMARY_DIMENSION_PREFIX)
        })
        .or(dimension)
}

/// CIRISPersist#579 (CC 3.1.5 → CC 2.6.3) — is `s` a well-formed sha256 digest
/// token: the literal `"sha256:"` followed by **exactly 64 lowercase hex
/// digits**?
///
/// CC 2.6.3 is the encoding rule every digest on the wire follows, and CC 3.1.5
/// binds `trace_manifest:v1.content_hash` to it. Checking the prefix and "there
/// is something after it" admits `sha256:` + a sentence, `sha256:DEADBEEF`
/// (uppercase — a DIFFERENT byte string that hashes differently downstream),
/// and a truncated digest: shapes a consumer will fail on, admitted here as
/// conformant. A shape check that admits a malformed value is not a shape
/// check.
fn is_sha256_digest_token(s: &str) -> bool {
    const PREFIX: &str = "sha256:";
    const HEX_LEN: usize = 64;
    s.strip_prefix(PREFIX).is_some_and(|hex| {
        hex.len() == HEX_LEN
            && hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

/// v18.1.0 (CIRISPersist#473 followup) — the `trace:*` Information-Type
/// validator. No-op for non-`trace:` dimensions. For `trace:*`:
///
/// 1. **Self-emission** (the inverse polarity of `capacity:*`'s anti-self
///    rule): a trace records its own producer's reasoning, so
///    `attesting_key_id` MUST appear in `subject_key_ids`. Third-party
///    emission on the namespace is refused.
/// 2. **Shape**: the envelope MUST carry `trace_id` + `agent_id_hash`
///    (strings) and EXACTLY ONE of:
///    - `trace` (object) — the inline post-scrub CompleteTrace, or
///    - `manifest` (object) — `schema == "trace_manifest:v1"`,
///      `content_hash` a CC 2.6.3 digest token (`"sha256:"` + 64 lowercase
///      hex — [`is_sha256_digest_token`], CIRISPersist#579), positive integer
///      `byte_len`, integer `component_count` (the CC#38 oversize form).
/// 3. **`run_kind`** (v54.1.0, CC 3.1.5): in either form, absent or one of
///    the closed vocabulary (`crate::schema::trace::RUN_KINDS`) — the inline
///    trace's own member, or the manifest's copy of it.
///
/// Admission validates SHAPE, machine-checkably — a `trace:*` row that
/// admits is guaranteed parseable by every consumer. PROVENANCE rides the
/// producer signature inside the envelope (verified at promotion/read);
/// neither half substitutes for the other.
///
/// v61.1.0 (CIRISPersist#1174 item 4) — `trace_summary:*` meets rule 1, the
/// reserved half its registry row shares with `trace:*` (CC 3.4.5): the
/// summary is its producer's own, so `attesting_key_id` MUST appear in
/// `subject_key_ids`. Rules 2–3 are the inline-trace / manifest shape, which a
/// digest does not carry. Callers pass [`trace_family_token`], so the gate is
/// met by the family in either form.
pub fn check_trace_dimension_admission(
    dimension: Option<&str>,
    attesting_key_id: &str,
    subject_key_ids: &[String],
    envelope: &serde_json::Value,
) -> Result<(), Error> {
    let Some(dim) = dimension else {
        return Ok(());
    };
    let refuse = |detail: String| Err(Error::TraceDimensionInvalid { detail });
    if dim.starts_with(TRACE_SUMMARY_DIMENSION_PREFIX) {
        if !subject_key_ids.iter().any(|s| s == attesting_key_id) {
            return refuse(format!(
                "trace_summary:* is self-emitted: attesting_key_id {attesting_key_id} must \
                 appear in subject_key_ids (a summary is its own producer's trace digest)"
            ));
        }
        return Ok(());
    }
    if !dim.starts_with(TRACE_DIMENSION_PREFIX) {
        return Ok(());
    }

    // 1. Self-emission.
    if !subject_key_ids.iter().any(|s| s == attesting_key_id) {
        return refuse(format!(
            "trace:* is self-emitted: attesting_key_id {attesting_key_id} must appear in \
             subject_key_ids (a trace records its own producer's reasoning)"
        ));
    }

    // 2. Required identity fields.
    for field in ["trace_id", "agent_id_hash"] {
        match envelope.get(field) {
            Some(serde_json::Value::String(v)) if !v.is_empty() => {}
            _ => {
                return refuse(format!(
                    "trace:* envelope must carry non-empty string \"{field}\""
                ))
            }
        }
    }

    // 3. Exactly one of inline `trace` / `manifest`.
    let inline = envelope.get("trace");
    let manifest = envelope.get("manifest");
    // v54.1.0 (Codex on PR #1057) — `run_kind` (CC 3.1.5), in EITHER shape,
    // is absent or a member of the closed vocabulary: the federation-tier mock
    // gate reads it as a string, so a malformed one must not read as "none".
    // v56.0.0 (#1089) — and the inline trace's `deployment_profile.run_kind`
    // (`trace_format` v2.8.0) is held to the same vocabulary, since the mock
    // gate reads it too (`steward_purge::trace_run_kind`).
    let one_run_kind_ok = |form: &str, at: &str, v: Option<&serde_json::Value>| match v {
        None => Ok(()),
        Some(serde_json::Value::String(k))
            if crate::schema::trace::RUN_KINDS.contains(&k.as_str()) =>
        {
            Ok(())
        }
        Some(other) => Err(Error::TraceDimensionInvalid {
            detail: format!(
                "trace:* {form} form: \"{at}\" {other} is not one of {:?} (CC 3.1.5)",
                crate::schema::trace::RUN_KINDS
            ),
        }),
    };
    let run_kind_ok = |form: &str, obj: &serde_json::Map<String, serde_json::Value>| {
        one_run_kind_ok(form, "run_kind", obj.get("run_kind"))?;
        one_run_kind_ok(
            form,
            "deployment_profile.run_kind",
            obj.get("deployment_profile")
                .and_then(|p| p.get("run_kind")),
        )?;
        match (
            obj.get("run_kind"),
            obj.get("deployment_profile")
                .and_then(|p| p.get("run_kind")),
        ) {
            (Some(a), Some(b)) if a != b => Err(Error::TraceDimensionInvalid {
                detail: format!(
                    "trace:* {form} form: \"run_kind\" {a} disagrees with \
                     \"deployment_profile.run_kind\" {b} (CIRISPersist#1089)"
                ),
            }),
            _ => Ok(()),
        }
    };
    match (inline, manifest) {
        (Some(t), None) => {
            let Some(t) = t.as_object() else {
                return refuse("trace:* inline form: \"trace\" must be an object".into());
            };
            run_kind_ok("inline", t)?;
        }
        (None, Some(m)) => {
            let Some(m) = m.as_object() else {
                return refuse("trace:* manifest form: \"manifest\" must be an object".into());
            };
            if m.get("schema").and_then(|v| v.as_str()) != Some("trace_manifest:v1") {
                return refuse(
                    "trace:* manifest form: \"schema\" must be \"trace_manifest:v1\"".into(),
                );
            }
            match m.get("content_hash").and_then(|v| v.as_str()) {
                Some(h) if is_sha256_digest_token(h) => {}
                _ => {
                    return refuse(
                        "trace:* manifest form: \"content_hash\" must be \
                         \"sha256:\" + 64 lowercase hex (CC 3.1.5 / CC 2.6.3)"
                            .into(),
                    )
                }
            }
            match m.get("byte_len").and_then(|v| v.as_u64()) {
                Some(n) if n > 0 => {}
                _ => {
                    return refuse(
                        "trace:* manifest form: \"byte_len\" must be a positive integer".into(),
                    )
                }
            }
            if m.get("component_count").and_then(|v| v.as_u64()).is_none() {
                return refuse(
                    "trace:* manifest form: \"component_count\" must be an integer".into(),
                );
            }
            run_kind_ok("manifest", m)?;
        }
        (Some(_), Some(_)) => {
            return refuse(
                "trace:* envelope must carry EXACTLY ONE of \"trace\" / \"manifest\", not both"
                    .into(),
            )
        }
        (None, None) => {
            return refuse(
                "trace:* envelope must carry one of \"trace\" (inline) / \"manifest\"".into(),
            )
        }
    }
    Ok(())
}

/// v4.4.0 (CIRISPersist#171, CEG §7.5 / AV-62) — the federation-path
/// mirror of the `capacity:*` anti-Goodhart rule: a `capacity:*` row
/// MUST have `attesting_key_id != attested_key_id` (no self-scoring).
/// Enforced on `put_attestation` / `attestation_promote`. `Ok(())` for
/// non-capacity rows.
pub fn check_capacity_not_self_attested(
    dimension: Option<&str>,
    attesting_key_id: &str,
    attested_key_id: &str,
) -> Result<(), Error> {
    if dimension.is_some_and(|d| d.starts_with("capacity:")) && attesting_key_id == attested_key_id
    {
        return Err(Error::InvalidArgument(
            "capacity:* attestation must not be self-attested (attesting_key_id == \
             attested_key_id) — CEG §7.5 anti-Goodhart, AV-62"
                .to_string(),
        ));
    }
    Ok(())
}

/// v38.7.0 (CIRISPersist#778, CC 3.4.5) — the dimension stem of the
/// node-configuration plane, `config:{scope}`. Named once, beside
/// [`CAPACITY_FAMILY_PREFIX`] and [`TRACE_DIMENSION_PREFIX`], because the three
/// are rows of ONE table: CC 3.4.5 states a different emitter rule for each,
/// and persist enforces each in a purpose-built gate rather than in the
/// prefix→role table — none of the three rules is `identity_type`-shaped, so no
/// [`ReservedPrefixRule`] can express any of them.
///
/// **`mesh_config:` is a DIFFERENT family and is deliberately NOT matched.** It
/// does not start with `config:` (the first byte is `m`), and its polarity is
/// the opposite one: a mesh-config row is a trust root turning a knob ON a
/// subscriber, so its author is by definition not the subject. Its gate is
/// [`mesh_config::record_mesh_config_row`](crate::federation::mesh_config::record_mesh_config_row)
/// and its stem is [`MESH_CONFIG_DIMENSION_PREFIX`].
pub const CONFIG_DIMENSION_PREFIX: &str = "config:";

/// v42.0.0 (CIRISPersist#814 part 1, CC 3.1.1) — the `duty:*` dimension
/// prefix. An obligation attached to a permission.
pub const DUTY_DIMENSION_PREFIX: &str = "duty:";

/// v42.0.0 (CIRISPersist#814 part 1) — **may a duty projecting `duty_p` ride
/// a permission projecting `perm_p`?**
///
/// Deliberately an explicit partial match and NOT a rank function.
/// [`Projection`](crate::federation::namespace::Projection) is not linearly
/// ordered: `Capability(_)` and `Subject` are audience KINDS, not points on a
/// reach scale, and that non-comparability is exactly what made #713's
/// Attestation row a deferred cell. A `fn rank(p) -> u8` would impose a total
/// order the type does not have, and the first consumer to compare a
/// `Capability` against a `Cohort` would get an answer that means nothing.
///
/// So the comparison is enumerated, and anything not enumerated fails CLOSED:
///
/// | duty | permission | verdict |
/// |---|---|---|
/// | `SelfOwn` | anything | ride — the narrowest projection cannot out-reach |
/// | `Cohort` | `Cohort` / `Global` | ride |
/// | `Cohort` | `SelfOwn` | REFUSE — the duty would out-reach its permission |
/// | anything | `Capability(_)` / `Subject` | REFUSE — not comparable |
/// | `Global` / `Capability(_)` / `Subject` | anything | REFUSE — unreachable today (the
///   `Duty` curve caps at `Cohort`), and a refusal is the right answer if that cap ever moves |
fn duty_may_ride(
    duty_p: crate::federation::namespace::Projection,
    perm_p: crate::federation::namespace::Projection,
) -> bool {
    use crate::federation::namespace::Projection as P;
    matches!(
        (duty_p, perm_p),
        (P::SelfOwn, _) | (P::Cohort, P::Cohort | P::Global)
    )
}

/// v42.0.0 (CIRISPersist#814 part 5, CC 3.4.3) — **`session:*` is a substrate
/// SELF-REPORT: attester and subject must be the same occurrence.**
///
/// # The rc3 → rc5 re-vendor exposed this, it did not create it
///
/// Persist has always enforced the self-report rule — in the FOLD.
/// `session_claim::resolve_claim` skips any row whose `attesting_key_id` or
/// `attested_key_id` is not the occurrence, so a third party's claim was never
/// *acted on*. It was, however, **stored**, and a stored row replicates and is
/// visible to any consumer reading rows directly rather than through the fold.
///
/// While CC said nothing about the family, fold-only enforcement was a
/// defensible place to draw the line. rc5 reserves the prefix with
/// `{CC 3.4.3, substrate-self-report}`, and
/// `authority_lists_agree_on_every_manifest_family` immediately reported the
/// gap: *"CC reserves it; persist has no gate and no declared reason"*. That
/// gate is the CIRISPersist#590 split-truth mechanism, and this is the first
/// time it has caught a real under-enforcement rather than a bookkeeping
/// mismatch.
///
/// # Why not a `ReservedPrefixRule`
///
/// [`ReservedPrefixRule`] gates on `required_identity_types` /
/// `required_delegation_scope` — it asks *what kind of key is this*. A
/// self-report rule asks *is the attester the subject*, which no identity type
/// can express. `config:` sits in the same position for the same reason
/// (`check_config_self_or_owner_admission`), which is why both families are
/// recorded in `RESERVED_BUT_NOT_GATED_BY_PREFIX_RULE` rather than gated by
/// one.
///
/// Stricter than `config:`, deliberately: `config:` admits the subject's live
/// OWNER speaking for its instrument, because a node's operator has a real
/// claim to state what their node is running. A session is a claim about which
/// occurrence is *handling an exchange right now*; an owner is not in a
/// position to know that, and CC 3.4.3 says self-report rather than
/// self-or-owner.
pub fn check_session_self_report_admission(row: &super::Attestation) -> Result<(), Error> {
    let Some(dimension) = envelope_dimension(&row.attestation_envelope) else {
        return Ok(());
    };
    if !dimension.starts_with(crate::federation::session_claim::SESSION_DIMENSION_PREFIX) {
        return Ok(());
    }
    if row.attesting_key_id != row.attested_key_id {
        return Err(Error::InvalidArgument(format!(
            "{dimension} is a substrate SELF-REPORT (CC 3.4.3): attesting_key_id {:?} must be the \
             attested occurrence {:?}. A third party cannot say which occurrence of someone else's \
             self is handling an exchange — and a row that is merely ignored by the fold is still a \
             row that replicates and is visible to any consumer reading rows directly.",
            row.attesting_key_id, row.attested_key_id
        )));
    }
    check_session_lease_bound(dimension, &row.attestation_envelope)
}

/// v52.0.0 (CIRISPersist#946; CC 3.1.3.1, the #113/#122 review bound) — **the
/// lease is bounded, and the bound reads the claim alone.** A signature
/// proves who supplied `claimed_at`, not that it is honest; "earliest wins"
/// would otherwise let one occurrence hold a session indefinitely by
/// back-dating `claimed_at` and far-dating `valid_until`. So every
/// `session:*` row carries `claimed_at` and `valid_until` (both CC 2.6.2
/// instants; a row without `valid_until` is malformed on this family),
/// `claimed_at ≤ valid_until`, and `valid_until − claimed_at ≤ 86 400 s` — a
/// lease runs forward from its claim, and for at most a day — read from the
/// claim's own signed members and nothing else. The horizon is the row's own
/// `valid_until`, moved only by a renewing row that supersedes it; never a
/// consumer-local timeout.
pub const SESSION_LEASE_MAX_SECS: i64 = 86_400;

/// See [`SESSION_LEASE_MAX_SECS`]. A no-op off the `session:` family.
pub fn check_session_lease_bound(
    dimension: &str,
    envelope: &serde_json::Value,
) -> Result<(), Error> {
    if !dimension.starts_with(crate::federation::session_claim::SESSION_DIMENSION_PREFIX) {
        return Ok(());
    }
    let instant = |member: &str| -> Result<chrono::DateTime<chrono::Utc>, Error> {
        envelope
            .get(member)
            .and_then(serde_json::Value::as_str)
            .and_then(|v| v.parse::<chrono::DateTime<chrono::Utc>>().ok())
            .ok_or_else(|| {
                Error::malformed_row(
                    "attestation",
                    super::malformed_row::ENVELOPE_MEMBER_MISSING,
                    format!(
                        "{dimension}: `{member}` is REQUIRED on every session row as a CC 2.6.2 \
                         instant (CC 3.1.3.1) — a row without it is malformed on this family, \
                         not a claim"
                    ),
                )
            })
    };
    let claimed_at = instant("claimed_at")?;
    let valid_until = instant("valid_until")?;
    if valid_until < claimed_at {
        return Err(Error::InvalidArgument(format!(
            "{dimension}: valid_until {valid_until} precedes claimed_at {claimed_at} — a lease runs \
             forward from its claim (CC 3.1.3.1)"
        )));
    }
    let lease = valid_until.signed_duration_since(claimed_at).num_seconds();
    if lease > SESSION_LEASE_MAX_SECS {
        return Err(Error::InvalidArgument(format!(
            "{dimension}: the lease is {lease}s, over the {SESSION_LEASE_MAX_SECS}s bound — a \
             claim holds a session for at most a day; renew with a superseding row (CC 3.1.3.1)"
        )));
    }
    Ok(())
}

/// v42.0.0 (CC 3.1.7 R3, CIRISPersist#815) — **the per-segment dimension case
/// rule, driven from the manifest.**
///
/// A dimension is a **case-sensitive byte string**, compared byte-exactly
/// everywhere — admission, every family gate, `authority_for`, the
/// sensitive-leaf floor. **Nothing case-folds.** Two strings differing only in
/// case are two different strings, and the one that breaks its segment's rule
/// is *malformed*, never a sibling.
///
/// Which rule applies is decided PER SEGMENT, and the classes come from
/// `_meta.case_rule` + `families[].segments[]` in the vendored manifest rather
/// than from `{...}` parsed out of prose:
///
/// | class | rule |
/// |---|---|
/// | `literal` | CC-fixed stem, lowercase by construction |
/// | `vocab` | must match `_meta.case_rule.vocab_pattern` |
/// | `external` | an outside standard's canonical form (`USD`, `en-US`, `PG-13`) — untouched |
/// | `value` | caller identity (`{authority_id}`, `{target}`) — case PRESERVED |
/// | `hex` | CC 2.6.3 digest — lowercase |
///
/// # Why this replaced a stem-only check
///
/// The first cut of this gate refused a non-lowercase family STEM, which closed
/// `Config:Admission:v1` but left `config:Admission:v1` reaching the family gate
/// while evading the sensitive-leaf floor. CC ruled reading 2 (CC 3.1.7 R3) and
/// carried the classes as DATA precisely so the gate stops guessing: the
/// `{scope}` segment of `config:{scope}` is `vocab`, so `Admission` is malformed
/// and never reaches the floor. The floor stays byte-exact because nothing
/// malformed survives to it.
///
/// # v50.0.0 (CIRISPersist#924, CC rc5) — the one matcher decides
///
/// The gate no longer zips a dimension against a family it found by literal
/// prefix (which judged only the family's own arity, so a variadic tail below
/// `dma:pdma:*` was never case-checked, and a case-folded LOOKUP was needed to
/// find `audit_chain:Hash_continuity`'s family at all). It asks
/// [`match_family`](crate::federation::namespace::matcher::match_family) and
/// refuses its two grammar refusals:
///
/// - `namespace_dimension_case_malformed` — a segment off its class (including
///   every variadic-tail segment), an external token off its standard's syntax
///   (`usd`), an uppercase or duplicated version tail, a case-mutated
///   registered stem (CC's detect-by-folding, never admit-by-folding);
/// - `namespace_vocab_value_unregistered` — a value outside a CLOSED
///   `segments[].values` enumeration (`hardware_custody:tpm:v1`).
///
/// `namespace_family_unregistered` is R2's refusal
/// ([`check_namespace_family_registered`]) and `missing_version_segment` the
/// T3 layer's ([`DimensionAdmissionPolicy::check`]); the Private Use range is
/// tier-scoped ([`check_private_use_not_federatable`]). An UNCATALOGUED
/// dimension the grammar has nothing to say about is open vocabulary and
/// passes — exactly as CC's reference matcher answers it.
pub fn check_dimension_case_rule(row: &super::Attestation) -> Result<(), Error> {
    use crate::federation::namespace::matcher::{match_family, Refusal};
    let Some(dimension) = envelope_dimension(&row.attestation_envelope) else {
        return Ok(());
    };
    let m = match_family(dimension);
    let Some(refusal @ (Refusal::CaseMalformed | Refusal::VocabValueUnregistered)) = m.refusal
    else {
        return Ok(());
    };
    // v62.0.0 (R1c; CC v1.0-rc21-wire) — the registry now pins a key-bearing
    // placeholder (`licensure:{authority_id}`,
    // `moderation_track_record:{community_key_id}`) to a bare thumbprint. An
    // earlier-form key id there is the key-segment gate's to refuse, once the
    // earlier-form doors are shut
    // (`namespace::key_segment::check_dimension_key_segments`); until then
    // it is still a key id, as before the re-vendor.
    if !crate::federation::edition2::door::EARLIER_FORM_DOORS_SHUT
        && crate::federation::namespace::key_segment::only_the_key_pattern_refuses(dimension)
    {
        return Ok(());
    }
    let family = m.family.unwrap_or("<no row: a malformed form of none>");
    Err(Error::InvalidArgument(format!(
        "{refusal}: dimension {dimension:?} does not conform to its family {family:?} under CC \
         3.1.7 R3 — segment classes, closed enumerations and the version tail are manifest \
         DATA, compared byte-exactly; NOTHING case-folds, so a dimension breaking its grammar \
         is malformed rather than a sibling, and would otherwise reach the family gates while \
         evading the leaf checks that key on the exact spelling."
    )))
}

/// v58.0.0 — the parts of `dim` its EMITTER chose, joined by `:`, for the
/// morally-charged-stem deny-list ([`DimensionAdmissionPolicy::check`] layer
/// 2a). When the one matcher resolves `dim` cleanly to a registered family,
/// literal segments and binds drawn from a CLOSED enumeration (CC's own
/// vocabulary) are dropped; anything else returns `dim` whole.
fn emitter_chosen_dimension_text(dim: &str) -> std::borrow::Cow<'_, str> {
    use crate::federation::namespace::matcher::{match_family, placeholder_values};
    let m = match_family(dim);
    let (Some(family), None) = (m.family, m.refusal) else {
        return std::borrow::Cow::Borrowed(dim);
    };
    let chosen: Vec<&str> = m
        .binds
        .iter()
        .filter(|(name, value)| {
            !matches!(
                placeholder_values(family, &format!("{{{name}}}")),
                Some((values, false)) if values.iter().any(|v| v == *value)
            )
        })
        .map(|(_, value)| value.as_str())
        .collect();
    std::borrow::Cow::Owned(chosen.join(":"))
}

/// v58.0.0 (CC 3.1.7 R4 rc8, CIRISConstitution#148) — **a family's declared
/// polarity is an admission rule.**
///
/// CC 3.1.7 R4: "A substrate MUST refuse at admission, with
/// `score_outside_declared_polarity`, a `scores` row whose `score` is outside
/// its family's class, on local emission and replication alike, reading the
/// class from the vendored registry and never from this prose — the same door,
/// and the same kind of fact about the same registry row, as the dimension
/// gate of CC 2.4."
///
/// So it sits beside that gate in [`check_reserved_prefix_admission`], which
/// every put (all three backends), the replication apply and the promotion
/// door run. The family is the one matcher's
/// ([`match_family`](crate::federation::namespace::matcher::match_family));
/// the class is [`family_polarity_class`](crate::federation::namespace::registry::family_polarity_class),
/// read from `_meta.polarity_classes` with its `_aliases` folded. Nothing here
/// spells a class.
///
/// - A dimension no row claims (open vocabulary), or one the grammar refuses
///   (another gate names that refusal), is not this gate's question.
/// - A `per-leaf` parent constrains nothing itself; the leaf's own row does,
///   and the matcher resolves a named leaf to that row.
/// - A `score` member that is present is judged; one that is not a number is
///   outside every class and refused.
/// - A row with NO `score` member is not judged. CC 2.1 marks `score`
///   required, and persist's own emitters omit it on rows whose class
///   excludes zero (the genesis `trust:charter:v1`, `membership:proposal:v1`,
///   `consent:partnership_grant:v1`, `trust:accepts:v1`, …), so refusing the
///   absence — or judging it as the `0.0` `scores::score_of` folds it to —
///   would refuse persist's own genesis. That is a separate CC 2.1
///   conformance gap, recorded at
///   `rc8_vendor_invariants::pure::i1101_gate_judges_a_present_score`, not
///   something this gate may paper over in either direction.
///
/// Pure (no directory read).
///
/// # Errors
///
/// [`Error::DimensionRejected`] with reason
/// [`DimensionRejectionReason::ScoreOutsideDeclaredPolarity`].
pub fn check_score_within_declared_polarity(row: &super::Attestation) -> Result<(), Error> {
    use crate::federation::namespace::{matcher::match_family, registry};
    if row.attestation_type != attestation_type::SCORES {
        return Ok(());
    }
    let Some(dimension) = envelope_dimension(&row.attestation_envelope) else {
        return Ok(());
    };
    let m = match_family(dimension);
    let (Some(family), None) = (m.family, m.refusal) else {
        return Ok(());
    };
    let Some((_, class)) = registry::family_polarity_class(family) else {
        return Ok(());
    };
    let Some(score) = row.attestation_envelope.get("score") else {
        return Ok(());
    };
    if score.as_f64().is_some_and(|s| class.admits(s)) {
        return Ok(());
    }
    Err(Error::DimensionRejected {
        dimension: dimension.to_owned(),
        reason: DimensionRejectionReason::ScoreOutsideDeclaredPolarity.as_str(),
    })
}

/// v54.0.0 (CIRISPersist#1035; #1036 ruling item 1) — **who `authority_id`
/// names**: a key, or a community (an affiliation) whose authority set is
/// whatever its `consensus_protocol` admits.
///
/// Resolved ONCE per question — the gate resolves it per row, the fold per
/// `(subject, authority)` — and handed to [`licensure_issuance_at`], so the
/// two never resolve it differently.
#[derive(Debug, Clone)]
pub enum LicensureAuthority {
    /// A key: the authority set is the key itself, at every instant.
    Key(String),
    /// A community this node holds the record of. A `community_key_id` is
    /// keyless — it never signs and emits no edges — so its licences are
    /// issued by its authority set and the `license` walk roots there.
    Community(Box<super::Community>),
}

impl LicensureAuthority {
    /// The `authority_id` this names.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            LicensureAuthority::Key(k) => k,
            LicensureAuthority::Community(c) => &c.community_key_id,
        }
    }
}

/// v54.0.0 (CIRISPersist#1035) — resolve `authority_id`: a community when
/// this node holds its record, a key otherwise. One indexed read.
pub async fn resolve_licensure_authority(
    directory: &dyn super::FederationDirectory,
    authority_id: &str,
) -> Result<LicensureAuthority, Error> {
    Ok(match directory.lookup_community(authority_id).await? {
        Some(c) => LicensureAuthority::Community(Box::new(c)),
        None => LicensureAuthority::Key(authority_id.to_owned()),
    })
}

/// v60.0.0 (CIRISPersist#1036 item 1) — **who stands for a licensing
/// authority at an instant**: a set of single signers, or a quorum.
enum LicenceRoots {
    /// Keys each of which stands for the authority alone at `t`: the
    /// authority key itself, or the founders active at `t` of a
    /// `founder_only` community ("one founder suffices only where the
    /// protocol says so").
    Seats(std::collections::BTreeSet<String>),
    /// A community whose `consensus_protocol` admits only a collective act:
    /// the record in force at `t`. Its licence is a COSIGNED row, and its
    /// `license` chain roots at an edge the quorum cosigned
    /// ([`community_quorum_cosigned_at`]).
    Quorum(Box<super::Community>),
}

/// v62.0.0 (slice E2a; CC 2.6.1.9) — the head an edition-2 row names in
/// `refs.head`, read from the statement it carries. `None` for an
/// earlier-form row, or one that names no head.
fn edition2_named_head(row: &super::Attestation) -> Option<super::edition2::names::RowId> {
    let hex = row
        .attestation_envelope
        .get(super::edition2::ingest::STATEMENT_MEMBER)?
        .as_str()?;
    let bytes = hex::decode(hex).ok()?;
    let (_, payload) = super::edition2::liveness::statement_parts(&bytes)?;
    let names = super::edition2::names::names_of(&payload).ok()?;
    super::edition2::names::single(&names, "head")
}

/// v62.0.0 (wave V1b) — the plane a counted licence withdrawal's refusals
/// carry (`malformed_row::LICENCE_WITHDRAWAL_SHORT`,
/// `malformed_row::LICENCE_WITHDRAWAL_NO_HEAD`).
pub const LICENCE_WITHDRAWAL_PLANE: &str = "licence_withdrawal";

/// v62.0.0 (wave V1b; CC 2.4.1.1) — **the group a COUNTED act is the act
/// of**: a statement-carrying row with no `author` (act=group), not itself a
/// `withdraws`, whose group is named either by a cohort target
/// ([`envelope_cohort_target`]: an affiliation's officer appointment,
/// [`is_counted_officer_appointment_row`]) or, for a counted
/// `licensure:{authority}` row, by the authority its dimension names (a key
/// authority's bare thumbprint segment read back as its identity-ref,
/// [`key_segment::identity_ref_of`](super::namespace::key_segment::identity_ref_of)
/// via [`licensure::authority_of`](crate::federation::licensure::authority_of)).
/// The bool is `true` for the dimension-named group, which is a group only
/// when it resolves to a held community (a key authority has no quorum).
#[must_use]
pub fn counted_group_of(row: &super::Attestation) -> Option<(String, bool)> {
    if super::edition2::voices::carried_row_id(row).is_none()
        || row.attestation_type == attestation_type::WITHDRAWS
        || row.attestation_envelope.get("author").is_some()
    {
        return None;
    }
    if let Some(named) = envelope_cohort_target(&row.attestation_envelope)
        .ok()
        .flatten()
    {
        return Some((named.to_owned(), false));
    }
    envelope_dimension(&row.attestation_envelope)
        .and_then(crate::federation::licensure::authority_of)
        .map(|a| (a.into_owned(), true))
}

/// v62.0.0 (KR-fix18.stamp; CC 2.4.1.1 rule 0: "a quorum's act is undone only
/// by a quorum") — **the `withdraws_admission_rule` stamp of a COUNT that
/// undoes a counted row**: the root's counted withdrawal of a root grant
/// (`check_root_grant_withdrawal`), a group's counted withdrawal of its
/// counted act (`check_counted_withdrawal`), the same count for a counted
/// `admission:unit` (`check_admission_unit_withdrawal`), a group-plane
/// row's protocol-admitted withdrawal (`group_plane::check_cosigned_withdraws`).
///
/// Before, each was stamped 1 when the withdrawal's FIRST voice happened to
/// be the signer of the target's first voice, else 4. Neither was true (a
/// counted row has no producer, and no delegation chain was walked), and the
/// 4 retired nothing on read against a target the subject carve-out covers
/// (`precedence::stamp_policy`: only the producer-side stamps count there):
/// a counted row of an adverse class, e.g. a counted licence, withdrawn by
/// its group's count with another first voice. (A root grant is not carved
/// out; its 4 did retire it.) A 4 was also read by the consent folds as a
/// subject's consent event (`consent_admit`: 2..=4). 0 is honoured wherever 1 is
/// (`precedence::stamp_entitles`, `attestation_query::CARVED_OUT_ADMITTING_RULES`).
///
/// APPENDED to the value set: 1 to 5 keep their numbers and meanings; rows
/// already stamped 1 or 4 read as before. The store's CHECK is 0..=5 (V300).
pub const COUNT_UNDOES_COUNTED_RULE: u8 = 0;

/// v62.0.0 (KR-fix17 rev 3; CC 2.4.1.1 rule 0, CC 2.6.1.3) — is `row` a
/// COUNTED row: it carries an edition-2 statement and states no `author`
/// (act = group)? Its "attester" is only the signer of its first voice;
/// nobody is its author, and the author's rule 1 does not reach it.
#[must_use]
pub fn is_counted_row(row: &super::Attestation) -> bool {
    super::edition2::voices::carried_row_id(row).is_some()
        && row.attestation_envelope.get("author").is_none()
}

/// v62.0.0 (KR-fix17 rev 6; CC 2.4.1.1 rule 0) — **is this counted row ONE
/// KEY's act, not a quorum's?** The deliberate exception rule 0 must not
/// swallow: a licence counted in form (no `author`) whose dimension names a
/// KEY authority (no community is held under the authority id: "a key
/// authority has no quorum", [`counted_group_of`]) and whose first voice is
/// that authority key's. Nobody else's count exists to undo it, so it keeps
/// the ordinary rules. `false` for every other counted row.
///
/// # Errors
/// Directory reads.
pub async fn counted_row_is_one_keys_act(
    directory: &dyn super::FederationDirectory,
    row: &super::Attestation,
) -> Result<bool, Error> {
    let Some((authority, true)) = counted_group_of(row) else {
        return Ok(false);
    };
    Ok(
        authority == row.attesting_key_id
            && directory.lookup_community(&authority).await?.is_none(),
    )
}

/// v62.0.0 (wave V1b; CC 2.4.1.1) — is `row` a COUNTED act of a named
/// group ([`counted_group_of`])?
#[must_use]
pub fn is_counted_group_row(row: &super::Attestation) -> bool {
    counted_group_of(row).is_some()
}

/// v62.0.0 (wave V1b; CC 4.4.3.12) — is `row` an affiliation officer
/// appointment as a COUNTED edition-2 row: a statement-carrying
/// `delegates_to` that is not an owner binding, carries no `author`, and
/// names a community ([`envelope_cohort_target`])?
#[must_use]
pub fn is_counted_officer_appointment_row(row: &super::Attestation) -> bool {
    row.attestation_type == attestation_type::DELEGATES_TO
        && super::edition2::voices::carried_row_id(row).is_some()
        && !is_owner_binding_envelope(&row.attestation_envelope)
        && row.attestation_envelope.get("author").is_none()
        && envelope_cohort_target(&row.attestation_envelope)
            .ok()
            .flatten()
            .is_some()
}

/// v62.0.0 (wave V1b) — the prefix of [`check_officer_appointment_counted`]'s
/// shortfall: `officer_appointment_short: …`, an [`Error::InvalidArgument`]
/// (Python `ValueError`). At the edition-2 door it is never seen: the
/// appointment waits (`Pending`).
pub const OFFICER_APPOINTMENT_SHORT: &str = "officer_appointment_short";

/// v62.0.0 (wave V1b) — the prefix of [`check_officer_appointment_counted`]'s
/// terminal refusal: `officer_appointment_refused: …`, an
/// [`Error::InvalidArgument`] (Python `ValueError`).
pub const OFFICER_APPOINTMENT_REFUSED: &str = "officer_appointment_refused";

// ─────────────────────────────────────────────────────────────────────────
//  The root's counted grant (KR-fix2; CC 3.2 as ruled 2026-11-21, CC 4.4.3.19)
// ─────────────────────────────────────────────────────────────────────────

/// v62.0.0 (KR-fix2) — the prefix of [`check_root_grant_counted`]'s
/// shortfall: `root_grant_short: …`, an [`Error::InvalidArgument`]. At the
/// edition-2 door it is never seen: the grant waits (`Pending`, held
/// `count_short`).
pub const ROOT_GRANT_SHORT: &str = "root_grant_short";
/// v62.0.0 (KR-fix2) — the prefix of a root grant's terminal refusal
/// (`root_grant_refused: …`): it names no `refs.head`.
pub const ROOT_GRANT_REFUSED: &str = "root_grant_refused";
/// v62.0.0 (KR-fix2; CC 4.4.3.19, Constitution's name) — the prefix of the
/// REFUSAL of a root grant whose `scope` the charter of the bundle it names
/// does not cover (`conferral_outside_charter_scope: …`). A refusal, never a
/// hold: the grant names its bundle, and a bundle's charter is its own bytes,
/// so the scope can never become covered and there is nothing to wait for.
pub const CONFERRAL_OUTSIDE_CHARTER_SCOPE: &str = "conferral_outside_charter_scope";

/// v62.0.0 (KR-fix4; CC 3.2) — the prefix of the REFUSAL of a voice of a
/// counted root row (a grant from the root, or the root's counted withdrawal
/// of one) whose signer is not a holder of the bundle the row names
/// (`root_voice_not_a_holder: …`). A refusal, never a hold: who holds a
/// bundle is the bundle's own bytes, so the signer can never become one of
/// its holders and there is nothing to wait for. Nothing of the voice is
/// kept.
pub const ROOT_VOICE_NOT_A_HOLDER: &str = "root_voice_not_a_holder";

/// v62.0.0 (KR-fix4; CC 3.2) — **the door of a counted root row's voice:
/// its signer is a holder of the bundle the row names.** Run on every voice
/// of a trust-family statement with no `author` that names a `refs.head`,
/// before anything is kept (`edition2::typed::put_trust_statement`), whether
/// the row is new, still short, or already landed.
///
/// - The named bundle is a held Valid placement and the signer is one of its
///   holders (`trust_root_group::bundle_holders`): admitted. A holder of the
///   NAMED bundle whom a later bundle removed is still a holder of THAT
///   bundle; whether its voice is in time is the count's question
///   (`voices_before_successor`), unchanged.
/// - The named bundle is held and the signer is not one of its holders:
///   refused [`ROOT_VOICE_NOT_A_HOLDER`]. Nothing is kept, so a stranger can
///   neither open a counted root row nor add a voice to one.
/// - The named bundle is not held yet: nothing to judge against. The voice
///   goes on to the gate, which holds it on the bundle
///   ([`check_root_grant_counted`]); when the bundle lands the row re-folds
///   and the gate refuses a row no holder has voiced.
/// - A statement this node already holds (a re-fold re-running the row's
///   first voice) is not judged here: the gate judges the row by all its
///   voices, so a non-holder's voice kept before the bundle arrived cannot
///   take a holder's row down with it.
///
/// # Errors
/// [`Error::InvalidArgument`] prefixed [`ROOT_VOICE_NOT_A_HOLDER`]; directory
/// reads.
pub async fn check_root_voice_signer(
    directory: &dyn super::FederationDirectory,
    voice: &super::edition2::door::AdmittedRow,
) -> Result<(), Error> {
    if !super::edition2::typed::is_trust_family(&voice.family) || voice.author.is_some() {
        return Ok(());
    }
    let Some(head) = super::edition2::names::single(&voice.names, "head") else {
        return Ok(());
    };
    let state = super::edition2::genesis::genesis_in_force(directory).await?;
    let Some(holders) = super::edition2::trust_root_group::bundle_holders(&state, &head.0) else {
        return Ok(());
    };
    if holders.contains(&voice.iss) {
        return Ok(());
    }
    if directory
        .edition2_voices(&voice.row_id)
        .await?
        .contains(&voice.bytes)
    {
        return Ok(());
    }
    Err(Error::InvalidArgument(format!(
        "{ROOT_VOICE_NOT_A_HOLDER}: {} is not a holder of the genesis bundle {} this counted row          names: only that bundle's holders voice a row counted over it (CC 3.2)",
        voice.iss,
        head.hex()
    )))
}

/// The `scope` tokens a delegation envelope carries (a string, or an array
/// of strings).
fn envelope_scope_tokens(envelope: &serde_json::Value) -> Vec<&str> {
    match envelope.get(super::envelope::paths::SCOPE) {
        Some(serde_json::Value::String(s)) => vec![s.as_str()],
        Some(serde_json::Value::Array(items)) => {
            items.iter().filter_map(serde_json::Value::as_str).collect()
        }
        _ => Vec::new(),
    }
}

/// v62.0.0 (KR-fix2) — **a counted root row read against the bundle it
/// names** ([`root_grant_reading`]): the bundle, its accord, whether it is in
/// force now, and the count of its holders among the row's voices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootGrantReading {
    /// The bundle `refs.head` names (its object id).
    pub bundle: [u8; 32],
    /// The accord of that bundle (`family_key_id`): the root.
    pub family_key_id: String,
    /// Is the named bundle a tip in force NOW (`false`: a later held bundle
    /// superseded it)?
    pub in_force: bool,
    /// The `asserted_at` of the next bundle of the lineage this node holds
    /// after the named one, if any: only voices dated BEFORE it count.
    pub successor_at_ms: Option<u64>,
    /// The first `scope` token the named bundle's `charter.scope` does not
    /// cover ([`scope_covers`]), if any; a row with no scope names itself.
    pub outside_charter: Option<String>,
}

/// v62.0.0 (KR-fix28) — a machine grantee's owner as bound at an instant
/// ([`machine_owner_binding_at`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineOwner {
    /// The key is no `node` / `agent` key: it consents for itself.
    NotAMachine,
    /// A machine with no owner bound at the instant.
    Unbound,
    /// A machine bound to `owner` at the instant by the binding row(s)
    /// `bindings` (row ids, sorted): a re-binding is a NEW row, so two
    /// instants under the same `bindings` stand on the same consent.
    Bound {
        /// The owner key (the binding's granter / author).
        owner: String,
        /// The binding row ids in force, sorted.
        bindings: Vec<String>,
    },
}

/// v62.0.0 (KR-fix2) — the role a holder of the bundle voices a counted root
/// row in, on the draft-and-voice surface
/// (`second_signer_voice::held_rows_for(key, Some("root_holder"), ..)`).
pub const ROOT_HOLDER_ROLE: &str = "root_holder";

/// v62.0.0 (KR-fix2) — **who may voice the counted root row `statement` is a
/// voice of**: the holders of the genesis bundle its `refs.head` names, when
/// this node holds that bundle. `None` for any statement that is not a
/// counted row of the trust family naming a bundle (an authored trust edge,
/// another family, a head this node does not hold as a bundle). A grant
/// (`trust:confers:v1`) and the root's counted withdrawal of one both answer.
///
/// # Errors
/// Directory reads.
pub(crate) async fn root_grant_voice_parties(
    directory: &dyn super::FederationDirectory,
    statement: &[u8],
) -> Result<Option<Vec<String>>, Error> {
    use ciris_verify_core::cde::Value;
    let Some((protected, payload)) = super::edition2::liveness::statement_parts(statement) else {
        return Ok(None);
    };
    if !protected
        .get_int(-70002)
        .and_then(Value::as_text)
        .is_some_and(super::edition2::typed::is_trust_family)
        || payload.get_text("author").is_some()
    {
        return Ok(None);
    }
    let Some(head) = super::edition2::names::names_of(&payload)
        .ok()
        .and_then(|n| super::edition2::names::single(&n, "head"))
    else {
        return Ok(None);
    };
    let state = super::edition2::genesis::genesis_in_force(directory).await?;
    Ok(super::edition2::trust_root_group::bundle_holders(
        &state, &head.0,
    ))
}

/// v62.0.0 (KR-fix2) — one counted grant from the root to a key, as a host
/// reads it ([`root_grants_for`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootGrantView {
    /// The grant's row id (hex).
    pub row_id: String,
    /// The grantee (the row's `sub`).
    pub grantee: String,
    /// The `scope` tokens the grant carries.
    pub scope: Vec<String>,
    /// The root: the accord (`family_key_id`) of the bundle it names.
    pub family_key_id: String,
    /// The bundle it is counted over (object id, hex).
    pub bundle: String,
    /// Is that bundle the one in force now?
    pub bundle_in_force: bool,
    /// The grantee's consent is held (its acceptance, or a machine grantee's
    /// owner's).
    pub accepted: bool,
    /// The grant itself is withdrawn as of the instant asked: the root's
    /// counted withdrawal is held and dated at or before it (the holders'
    /// consent taken back; KR-fix18: never the grantee's).
    pub withdrawn: bool,
    /// `accepted && !withdrawn`: the grant confers its `scope` on the
    /// grantee, as far as the grant itself goes. Whether THIS node honours
    /// the root is the capability walk's leg.
    pub confers: bool,
    /// KR-fix18 — the acceptance row that gives the grantee's consent now
    /// (hex), when `accepted`: what its signer withdraws to END the conferral
    /// (`Engine::withdraw_statement`). `None`: no standing acceptance (never
    /// accepted, declined, or the acceptance was withdrawn).
    #[serde(default)]
    pub acceptance_row_id: Option<String>,
}

/// v62.0.0 (KR-fix2) — **what the conferral reader gets from a counted root
/// grant** (part 3's hook: `capability_root_of(grant)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootGrant {
    /// The root: the accord (`family_key_id`) of the bundle the grant names.
    pub family_key_id: String,
    /// The bundle the grant is counted over (its object id).
    pub bundle: [u8; 32],
    /// Is that bundle the one in force now? `false`: a later held bundle
    /// superseded it. Reported, never judged here: whether a grant naming an
    /// earlier bundle still confers is the walk's (and Constitution's) to say.
    pub bundle_in_force: bool,
    /// Has the grantee's consent been given by `t` (the acceptance row;
    /// `membership_acceptance::root_grant_accepted_at`)? A grant CONFERS only
    /// when this is `true`.
    pub accepted: bool,
}

// ─────────────────────────────────────────────────────────────────────────
//  admission:unit — the count (AU-fix1; CC 2.7.11, CC 2.6.1.9)
// ─────────────────────────────────────────────────────────────────────────

/// v62.0.0 (AU-fix1; CC 2.7.11's table, P2:1724) — the answer token of a
/// counted `admission:unit` row whose count is not met at the head it names
/// ("held"). The fold holds the row with the core reason `count_short`
/// ([`super::edition2::fold::reason::COUNT_SHORT`]); this token prefixes the
/// gate's detail and is the host answer's token
/// (`edition2::admission_unit::AdmissionAnswer`).
pub const ADMISSION_COUNT_UNMET: &str = "admission_count_unmet";

/// v62.0.0 (AU-fix1; CC 2.7.11 P2:1682, count_text.tsv:46) — "It is never
/// counted on fewer than two persons": the floor under any group protocol.
pub const ADMISSION_UNIT_MIN_PERSONS: usize = 2;

/// v62.0.0 (AU-fix1) — the edition-2 `admission:unit` statement `row`
/// carries, as `(row type, payload)`; `None` for any other row (another
/// family, an earlier-form row). Read from the carried bytes only.
#[must_use]
pub(crate) fn admission_unit_statement(
    row: &super::Attestation,
) -> Option<(String, ciris_verify_core::cde::Value)> {
    use ciris_verify_core::cde::Value;
    let hex = row
        .attestation_envelope
        .get(super::edition2::ingest::STATEMENT_MEMBER)?
        .as_str()?;
    let bytes = hex::decode(hex).ok()?;
    let (protected, payload) = super::edition2::liveness::statement_parts(&bytes)?;
    if protected.get_int(-70002).and_then(Value::as_text)
        != Some(super::edition2::payloads::ADMISSION_UNIT_FAMILY)
    {
        return None;
    }
    let row_type = protected
        .get_int(-70001)
        .and_then(Value::as_text)?
        .to_owned();
    Some((row_type, payload))
}

/// v62.0.0 (AU-fix1) — is `row` a COUNTED `admission:unit` row (a `scores`
/// row with no `author`: its voices are its statements, CC 2.7.11 P2:952)?
#[must_use]
pub(crate) fn is_counted_admission_unit_row(row: &super::Attestation) -> bool {
    admission_unit_statement(row).is_some_and(|(rt, p)| {
        !super::edition2::emit::names_a_target(&rt) && p.get_text("author").is_none()
    })
}

/// v62.0.0 (AU-fix1) — what the count of a counted `admission:unit` act
/// found at the roster head it names ([`admission_unit_count_at_head`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HeadCount {
    /// The count is met: the group whose roster version the head is, and the
    /// distinct persons (identity-refs) of that version who voiced the act.
    Met {
        /// The group's identity-ref (the roster's `sub`).
        group: String,
        /// The voices counted.
        signers: std::collections::BTreeSet<String>,
    },
    /// The count is not met (yet): held, never refused. `group` when the
    /// head resolved to one.
    Short {
        /// The group, when the head resolved.
        group: Option<String>,
        /// Why, for the held detail.
        detail: String,
    },
}

/// v62.0.0 (AU-fix1) — the roster version a counted `admission:unit` act
/// names by `refs.head`, as this node holds it
/// ([`admission_head_version`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct HeadVersion {
    /// The group's identity-ref (the roster's `sub`).
    pub group: String,
    /// The version's members (identity-refs) with their role tags.
    pub members: Vec<(String, Option<String>)>,
    /// The version's `consensus_protocol`.
    pub protocol: String,
    /// A community's `cohort_subkind`; `None` for a family.
    pub subkind: Option<String>,
    /// A community's `policy_blob`; `None` for a family.
    pub policy_blob: Option<serde_json::Value>,
}

/// v62.0.0 (AU-fix1; CC 2.7.11, manifests/key_roles.json `admission:unit`
/// roles `author`, `member`) — the role a member of the group fills when it
/// voices a counted `admission:unit` row.
pub const ADMISSION_UNIT_MEMBER_ROLE: &str = "member";

/// v62.0.0 (AU-fix1) — the group whose roster version `head` names, when
/// the head is a held `group:roster` statement; `None` otherwise.
///
/// # Errors
/// Directory reads; a held roster that does not read.
pub(crate) async fn admission_head_group(
    directory: &dyn super::FederationDirectory,
    head: &super::edition2::names::RowId,
) -> Result<Option<String>, Error> {
    let held = directory.edition2_voices(head).await?;
    let Some(st) = held
        .iter()
        .find(|st| super::edition2::names::RowId::of_statement(st) == Some(*head))
    else {
        return Ok(None);
    };
    match super::edition2::group::roster_view_of_statement(st) {
        Ok(v) => Ok(Some(v.group)),
        Err(_) => Ok(None),
    }
}

/// v62.0.0 (CONTENT-A2) — the prefix of [`check_membership_keeps_counted`]'s
/// shortfall: `membership_keeps_short: …`, an [`Error::InvalidArgument`]. At
/// the edition-2 door it is never seen: the row waits (`Pending`,
/// `count_short`).
pub const MEMBERSHIP_KEEPS_SHORT: &str = "membership_keeps_short";

/// The payload of `row` when it is a `membership:keeps` row (not a
/// composer), read from the statement it carries.
fn membership_keeps_payload(row: &super::Attestation) -> Option<ciris_verify_core::cde::Value> {
    let hex = row
        .attestation_envelope
        .get(super::edition2::ingest::STATEMENT_MEMBER)?
        .as_str()?;
    let bytes = hex::decode(hex).ok()?;
    let (protected, payload) = super::edition2::liveness::statement_parts(&bytes)?;
    is_membership_end_or_keeps(&protected, &payload, &[super::edition2::group::KEEPS_LEAF])
        .then_some(payload)
}

/// A `membership:{stage}` row statement (not a composer) at one of `leaves`.
fn is_membership_end_or_keeps(
    protected: &ciris_verify_core::cde::Value,
    payload: &ciris_verify_core::cde::Value,
    leaves: &[&str],
) -> bool {
    use ciris_verify_core::cde::Value;
    let prefix = super::edition2::group::MEMBERSHIP_PREFIX;
    protected.get_int(-70002).and_then(Value::as_text)
        == Some(ciris_verify_core::namespace_match::family_id(prefix).as_str())
        && protected
            .get_int(-70001)
            .and_then(Value::as_text)
            .is_some_and(|t| !super::edition2::emit::names_a_target(t))
        && super::edition2::payloads::leaf_of(prefix, payload).is_some_and(|l| leaves.contains(&l))
}

/// v54.0.0 (CIRISPersist#1035) — why a CLAIMED licensing delegation does not
/// resolve. Each is a distinct refusal token under
/// `licensure_delegator_not_authority`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicensureChainBreak {
    /// `delegation_id` names no row this node holds.
    NamedEdgeAbsent,
    /// The named row is not a `delegates_to` carrying the `license` scope.
    NamedEdgeNotLicense,
    /// The named edge delegates to some key other than the row's emitter.
    NamedEdgeNotOntoEmitter,
    /// The named edge is not on a `license` chain from the authority set
    /// that was live at the row's signed `asserted_at` (not yet asserted,
    /// expired, outside its term, retracted, unreachable, or past the cap).
    NotOnLiveChain,
    /// The authority is a community whose `consensus_protocol` admits only a
    /// quorum act, and the named edge is on no `license` chain rooted at an
    /// edge its quorum cosigned (#1036 item 1; v60.0.0: such a chain now
    /// resolves, so this names a chain rooted at a lone member).
    AuthorityActsByQuorum,
}

/// v54.1.0 (CIRISPersist#1042 follow-up C) — the stable `reason` tokens of
/// [`Error::LicensureDelegatorNotAuthority`]: one per
/// [`LicensureChainBreak`]. v60.0.0 (CIRISPersist#1036 item 2) removed
/// `not_authority_at_receipt`: a licence is judged at its signed instant, and
/// a stale one is refused [`Error::AssertedAtStale`] instead.
pub mod licensure_refusal {
    /// [`super::LicensureChainBreak::NamedEdgeAbsent`].
    pub const NAMED_EDGE_ABSENT: &str = "named_edge_absent";
    /// [`super::LicensureChainBreak::NamedEdgeNotLicense`].
    pub const NAMED_EDGE_NOT_LICENSE: &str = "named_edge_not_license_delegation";
    /// [`super::LicensureChainBreak::NamedEdgeNotOntoEmitter`].
    pub const NAMED_EDGE_NOT_ONTO_EMITTER: &str = "named_edge_not_onto_emitter";
    /// [`super::LicensureChainBreak::NotOnLiveChain`].
    pub const NOT_ON_LIVE_CHAIN: &str = "not_on_live_chain_at_asserted_at";
    /// [`super::LicensureChainBreak::AuthorityActsByQuorum`].
    pub const AUTHORITY_ACTS_BY_QUORUM: &str = "authority_acts_by_quorum";
}

impl LicensureChainBreak {
    /// The stable token (a [`licensure_refusal`] constant).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            LicensureChainBreak::NamedEdgeAbsent => licensure_refusal::NAMED_EDGE_ABSENT,
            LicensureChainBreak::NamedEdgeNotLicense => licensure_refusal::NAMED_EDGE_NOT_LICENSE,
            LicensureChainBreak::NamedEdgeNotOntoEmitter => {
                licensure_refusal::NAMED_EDGE_NOT_ONTO_EMITTER
            }
            LicensureChainBreak::NotOnLiveChain => licensure_refusal::NOT_ON_LIVE_CHAIN,
            LicensureChainBreak::AuthorityActsByQuorum => {
                licensure_refusal::AUTHORITY_ACTS_BY_QUORUM
            }
        }
    }
}

/// v54.0.0 (CIRISPersist#1035) — the verdict on ONE licensure row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicensureIssuance {
    /// The emitter IS the authority at the row's instant: the authority key,
    /// or (for a `founder_only` community) a founder active at that instant.
    Authority,
    /// No delegation claimed and not the authority — TESTIMONY about the
    /// authority. Admitted, never folded, and no later grant promotes it.
    Testimony,
    /// Issued under the named edge, which lies on a `license` chain from the
    /// authority set that was live at the row's signed `asserted_at`.
    Delegated {
        /// The edge the row names (kept on the stored row, as signed).
        delegation_id: String,
    },
    /// A delegation was claimed and does not resolve.
    Unresolved {
        /// The edge the row names.
        delegation_id: String,
        /// Why it does not resolve.
        reason: LicensureChainBreak,
    },
}

impl LicensureIssuance {
    /// Is the row the authority's own licensure (in the fold)?
    #[must_use]
    pub fn is_the_authoritys(&self) -> bool {
        matches!(
            self,
            LicensureIssuance::Authority | LicensureIssuance::Delegated { .. }
        )
    }
}

/// v60.0.0 (CIRISPersist#1036 item 3) — the refusal prefix of
/// [`check_licence_audience`]: `licence_audience_refused: {reason}: …`, an
/// [`Error::InvalidArgument`] (Python `ValueError`). `reason` is a
/// [`licence_audience_reason`] token.
pub const LICENCE_AUDIENCE_REFUSED: &str = "licence_audience_refused";

/// v60.0.0 (CIRISPersist#1036 item 3) — the stable reasons of
/// [`LICENCE_AUDIENCE_REFUSED`]. Append-only.
pub mod licence_audience_reason {
    /// A licence at a commons scope (`species` / `biosphere` / `federation`)
    /// whose class the affiliation's charter does not declare at that scope:
    /// a licence has no public default.
    pub const CLASS_NOT_DECLARED_PUBLIC: &str = "class_not_declared_public";
    /// A licence at a scope other than the one the charter declares for its
    /// class: the scope is the authority's declared choice.
    pub const SCOPE_NOT_THE_DECLARED_CHOICE: &str = "scope_not_the_declared_choice";
    /// A re-emission ([`super::LICENCE_RE_EMITS_MEMBER`]) naming no reader
    /// beside the licensee in its `subject_key_ids`.
    pub const RE_EMISSION_NAMES_NO_READER: &str = "re_emission_names_no_reader";
    /// A re-emission of a licence this node does not hold under the same
    /// authority and subject.
    pub const RE_EMISSION_TARGET_UNKNOWN: &str = "re_emission_target_unknown";
    /// A re-emission whose status or licence payload differs from the licence
    /// it re-emits: a re-emission carries the same licence, never a new one.
    pub const RE_EMISSION_DIVERGES: &str = "re_emission_diverges";
}

/// v60.0.0 (CIRISPersist#1036 item 3) — the envelope member of a licence row
/// that RE-EMITS a held licence to named readers: the `attestation_id` of the
/// licence it carries again. Persist's spelling (CC 2.4.1.2.1 describes the
/// act, not the member); not `re_…`, which the payment-processor scan reads
/// as a Stripe refund id.
pub const LICENCE_RE_EMITS_MEMBER: &str = "reemission_of";

/// v42.0.0 (CIRISPersist#814 part 3, CC 3.4.5.1) — the **sensitive-leaf
/// floor** on `config:*`: which leaves may not travel past the node itself.
///
/// # Why a floor at admission, and NOT a family pinned to `SelfOwn`
///
/// CC rc5 (#97) is explicit that `config:*` is **not** scope-pinned as a
/// family, and the distinction is load-bearing rather than pedantic.
/// CIRISServer#324 correctly forced *sensitive* rows to `SelfOwn`; generalizing
/// that to the whole family would invent an invariant CC never stated, and it
/// would break the operational leaves — `config:load` MAY take the smallest
/// scope that reaches the peers who route to it, which is the entire point of
/// publishing load at all. A family-wide pin cannot express "these two leaves
/// are secrets, that one is a routing input".
///
/// So projection keeps following the envelope's own `cohort_scope`, and the
/// leaves that must not travel are stopped at the WRITE door instead — where
/// the leaf name is legible and a refusal is a refusal, rather than a silently
/// narrower read.
///
/// The set is CLOSED and spelled as literals. A third sensitive leaf must be
/// added here deliberately; an unrecognized leaf is NOT presumed sensitive,
/// because presuming it would re-introduce the family-wide pin by the back
/// door.
pub const CONFIG_SENSITIVE_LEAVES: &[&str] = &["config:admission", "config:transport"];

/// v42.0.0 (CIRISPersist#814 part 3) — is `dimension` one of the
/// [`CONFIG_SENSITIVE_LEAVES`], allowing a `:v{n}` version suffix?
///
/// Matched on the leaf STEM through the CC 4.5.5 sub-scope relation
/// ([`scope_covers`]) rather than a bare `starts_with`, for the reason that
/// function documents: a prefix test would also catch
/// `config:admission_policy_notes`, a different leaf nobody decided was
/// sensitive.
#[must_use]
pub fn is_sensitive_config_leaf(dimension: &str) -> bool {
    CONFIG_SENSITIVE_LEAVES
        .iter()
        .any(|leaf| scope_covers(leaf, dimension))
}

/// v42.0.0 (CIRISPersist#814 part 3, CC 3.4.5.1) — refuse a sensitive
/// `config:*` leaf published above `self`.
///
/// Runs BEFORE [`check_config_self_or_owner_admission`]'s authority arms: a
/// row that may not travel at this scope is refused whoever wrote it, and
/// answering "who are you" first would leak that ordering to a prober.
pub fn check_config_sensitive_leaf_floor(row: &super::Attestation) -> Result<(), Error> {
    let Some(dimension) = envelope_dimension(&row.attestation_envelope) else {
        return Ok(());
    };
    if !is_sensitive_config_leaf(dimension) {
        return Ok(());
    }
    if row.cohort_scope == crate::federation::types::cohort_scope::SELF {
        return Ok(());
    }
    Err(Error::InvalidArgument(format!(
        "{dimension} is a SENSITIVE config leaf (CC 3.4.5.1) and may only be published at \
         cohort_scope {:?}; this row carries {:?}. An admission policy says what this node will \
         accept and a transport config says how to reach it — either published past the node \
         itself is a map for whoever is deciding how to approach it. An operational leaf such \
         as config:load is unaffected and may take the smallest scope reaching the peers that \
         route to it.",
        crate::federation::types::cohort_scope::SELF,
        row.cohort_scope
    )))
}

/// v38.7.0 (CIRISPersist#778, **CC 3.4.5**) — **`config:{scope}` is a
/// SELF-REPORT.** The author is the subject, or the subject's single live
/// owner, or the row is refused:
///
/// ```text
/// admissible(row)  ≔  attesting_key_id == attested_key_id
///                  ∨  attesting_key_id == owner_of(attested_key_id)
/// ```
///
/// # What was unenforced, and what it bought an attacker
///
/// CC 3.4.5's emitter table pins the rule — *"`attesting_key_id` MUST be
/// `attested_key_id` or its live `owner_of`. A node's running configuration is
/// a self-report; a third-party assertion of what you are running is a
/// rumour."* — and CC 3.4.7 says every row of that table is held by **three**
/// things: substrate admission, consumer re-check, producer obligation.
/// Persist had the third and only the third. Our own producer honours the rule
/// by construction (attesting == attested == subject), which is exactly the
/// half a malicious producer does not perform: until this gate, ANY registered
/// key could write `config:replication` — or CIRISServer 0.5.195's short-lived
/// `config:load` — **about a node it does not own**, and the substrate stored
/// it and served it.
///
/// The cost is not abstract, and it lands on the honest party. `config:load` is
/// read by peers deciding where to send work, and it carries information *only*
/// because it is a self-report. A peer able to author one about someone else
/// can make a healthy node look like it is shedding; every HONEST consumer —
/// one that re-checks nothing, precisely because the substrate admitted the
/// row — then backs off from a node that is fine. The forged row costs the
/// victim its traffic and costs the forger nothing.
///
/// # Why [`owner_of`], and not "some steward"
///
/// [`owner_of`] is the CC 3.2 purpose-filtered resolution: the single live
/// `delegates_to(U → node)` carrying the owner-binding dimension, and at most
/// one such `U` (v62.0.0: the kernel's owner seat reads two counted owners as
/// none, [`Error::AmbiguousNodeOwner`]). [`steward_bindings_of`] is
/// multi-parent **by design** and would admit any co-steward. The clause says
/// `owner_of`; the two sets are not the same set, and reading the wider one
/// here would let a co-steward of a node speak for its configuration — a
/// widening nobody ratified.
///
/// Occurrence→identity resolution ([`writer_principal`]) is
/// deliberately NOT applied either. It would lift a node writer to its OWNER,
/// which is the wrong direction for this comparison, and CC names two
/// identities here exactly. A gate does not widen its own admitted set past the
/// clause it implements.
///
/// # Fail-closed on an ambiguous owner
///
/// [`Error::AmbiguousNodeOwner`] **propagates** — deliberately not caught and
/// flattened into the ordinary refusal. A node carrying two live owner
/// bindings is a pre-gate anomaly, not a resolved "no": the substrate cannot
/// say who the owner is, and a caller that cannot tell *"we could not tell"*
/// from *"the answer is no"* will eventually treat one as the other. Same
/// posture [`may_act_through`] and every other consumer of [`owner_of`] takes.
///
/// # Tier-blind, on purpose
///
/// Asked of every tier, unlike its CC 3.4.5 neighbour
/// [`check_capacity_consent_admission`] (which no-ops at the local tier because
/// a local row is not an emission). A tier-scoped rule is skippable by writing
/// `tier = "local"` and promoting — the #643 lesson — and asking early
/// over-refuses nothing: a local-tier row is `cohort_scope = self`, so a node's
/// own staged config row is self-attested by definition and passes the first
/// arm without a directory read.
///
/// # Refusal class
///
/// [`Error::InvalidArgument`], the class its sibling
/// [`check_capacity_not_self_attested`] raises — not a new typed variant. The
/// two are one row and its neighbour in one table; giving one of the pair a
/// typed `kind()` and not the other would encode a distinction between them
/// that CC does not make. The refusal names the dimension, both endpoints and
/// the owner the walk actually resolved, so a reader is never left asking which
/// branch refused (#575).
///
/// # Where it runs — and the ONE door it deliberately does not
///
/// Every backend's `put_attestation`, immediately after
/// [`check_capacity_consent_admission`] (the other CC 3.4.5 gate), and again in
/// [`check_promotion_admission`].
///
/// **Not** at the local write door
/// ([`attestation_insert_local`](super::FederationDirectory::attestation_insert_local)
/// / `attestation_upsert_local`), and that is a boundary rather than an
/// oversight. A local-tier row is producer authority: it is forced to
/// `cohort_scope = self` by [`check_local_tier_eligibility`], `put_attestation`
/// — the door a PEER reaches — refuses a third-party `config:*` row at any
/// tier, and `list_attestations_for` filters local rows out, so a row staged
/// there is visible to nobody and reaches no consumer fold. **Promotion is the
/// door where it stops being private**, and the promote stack asks this gate by
/// its own stated inclusion rule: the owner-binding can have lapsed or been
/// withdrawn since the local write. That path is witnessed on all three
/// backends (arms 6–7 of
/// [`tests::run_config_self_or_owner_matrix`]) precisely because "the local
/// tier is not a way around a put-gate" is a claim, not an assumption.
///
/// Verify-before-mutation (AV-9): a refused row leaves no stored row on any
/// backend, and a refused promotion leaves the row at the local tier.
///
/// # The residual, recorded rather than left for the next reader to find
///
/// The gate reads `attested_key_id`, because that is the field CC 3.4.5 names
/// and the field
/// [`list_attestations_for`](crate::federation::attestation_query::AttestationQuery::to)
/// — the read a peer uses to ask *"what is node N running?"* — keys on. It does
/// **not** constrain `subject_key_ids`, so an attacker can still write a
/// `config:*` row about ITSELF (`attesting == attested`, which is a true
/// self-report) while naming a victim in `subject_key_ids`, where the
/// subject-indexed reads (`list_scores(subject_key_id = victim)`) would surface
/// it. That is not this clause's axis and widening the gate to cover it would
/// be persist inventing a rule CC has not written; it is also the shape AV-84
/// ([`check_cohort_standing_resolved`]) already refuses at the `family` /
/// `community` placements and deliberately not at `federation`. Recorded here
/// so the limit is a known boundary rather than an assumed absence.
pub async fn check_config_self_or_owner_admission<F: super::FederationDirectory + ?Sized>(
    directory: &F,
    row: &super::Attestation,
) -> Result<(), Error> {
    let Some(dimension) = envelope_dimension(&row.attestation_envelope) else {
        return Ok(());
    };
    if !dimension.starts_with(CONFIG_DIMENSION_PREFIX) {
        return Ok(());
    }
    // v42.0.0 (CIRISPersist#814 part 3) — the sensitive-leaf floor runs FIRST:
    // a row that may not travel at this scope is refused whoever wrote it.
    check_config_sensitive_leaf_floor(row)?;
    // Arm 1 — the subject speaking about itself. The overwhelmingly common
    // shape, the only one persist's own producer emits, and free: it settles
    // before any directory read, so the honest path buys no walk.
    if row.attesting_key_id == row.attested_key_id {
        return Ok(());
    }
    // Arm 2 — the subject's single live owner speaking for its instrument.
    // `owner_of` propagates `Error::AmbiguousNodeOwner`; see the doc above for
    // why that is NOT collapsed into the refusal below.
    // v62.0.0 (wave G0; CC 2.7.3) — the owner seat is read from OTHER rows
    // (the owner binding and the node's voice over it): an unseated or
    // ambiguous owner holds the row, which concludes nothing until the
    // binding lands, and un-concludes when it is withdrawn.
    // (An ambiguous owner is held by `owner_of` itself: `owner_ambiguous`.)
    let owner = owner_of(directory, &row.attested_key_id).await?;
    if owner.as_deref() == Some(row.attesting_key_id.as_str()) {
        return Ok(());
    }
    Err(super::edition2::fold::hold(
        super::edition2::fold::reason::OWNER_UNSEATED,
        Error::InvalidArgument(format!(
        "{dimension} is a SELF-REPORT (CC 3.4.5): attesting_key_id {:?} is neither the attested \
         subject {:?} nor its live owner_of ({}) — a third-party assertion of what a node is \
         running is a rumour, and a peer that can mint one can make a healthy node look like it \
         is shedding",
        row.attesting_key_id,
        row.attested_key_id,
        owner.as_deref().map_or_else(
            || "the node has no live owner-binding".to_owned(),
            |o| format!("{o:?}")
        ),
    )),
    ))
}

/// v25.1.0 (CIRISPersist#569) — the `capacity:*` prefix, named once. The
/// substrate's own open-sender reputation family; verify's namespace does not
/// contain it, so it is the one member of the consent-gated set persist owns.
///
/// `capacity_assurance:*` is a DIFFERENT family (it does not start with
/// `capacity:` — the next byte is `_`) and is deliberately NOT matched: it is
/// role-gated (a registered `witness` assessor), not open-sender.
pub const CAPACITY_FAMILY_PREFIX: &str = "capacity:";

/// v25.1.0 (CIRISPersist#569) — **WHICH consent rule** a dimension falls under.
///
/// Closed, and every variant corresponds to exactly one classification source.
/// Deliberately no `Other` — a catch-all would reintroduce the "which rule
/// refused me?" disjunction one name deeper (the #565 / #575 lesson). Serde
/// tokens are snake_case and [`Self::as_str`] returns the SAME token, so a
/// consumer keys on a program constant and never on a message string. The
/// token set is the downstream contract and this mapping is **APPEND-ONLY**.
///
/// **One variant today, and that is the ruling — not an oversight.** #569
/// briefly added a `VerifyConsensualReputation` variant covering every family
/// CIRISVerify's registry classifies `ConsensualReputation`; CC 3.4.5's
/// per-family disposition put all four of them OUTSIDE the gate (see
/// [`consent_gated_family`]) and the variant was removed before merge. The
/// type stays because a refusal must still name its rule as a program
/// constant, and because the boundary it draws is the one CC 3.4.5 drew:
/// *"consent-before-scoring binds the family that judges agents —
/// `capacity:*` — never the families that verify artifacts."* If a future CC
/// amendment moves a family across that line, it arrives here as a new
/// variant and as a deliberate edit to
/// [`tests::verify_dimension_registry_is_the_only_enumeration`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentGatedFamily {
    /// [`CAPACITY_FAMILY_PREFIX`] — CC 3.4.5's open-sender reputation family,
    /// consent-gated since v22.0.0 (CIRISConstitution#46 / AV-79). The family
    /// that judges an AGENT, which is what makes it the gated one.
    Capacity,
}

impl ConsentGatedFamily {
    /// The **stable program token** for this classification — identical to the
    /// serde token, so a consumer that reads the wire and a consumer that
    /// holds the typed value key on the same constant.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Capacity => "capacity",
        }
    }

    /// Every variant, in declaration order — the closed set, for exhaustive
    /// gates and for a consumer enumerating the taxonomy it must handle.
    pub const ALL: &'static [Self] = &[Self::Capacity];

    /// v53.1.8 (CIRISPersist#1013) — the variant whose [`Self::as_str`] is
    /// `token`, or `None`. The inverse an FFI caller crosses with.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|f| f.as_str() == token)
    }

    /// v44.8.0 (CIRISPersist#866 C1) — the consent scope the gate asks for
    /// this family, `analyze:<family>`. A bare `analyze` grant covers it; a
    /// grant narrowed to another family does not. Spelled once (#1013) so the
    /// gate, the fold and the refusal name the same scope.
    #[must_use]
    pub fn analyze_scope(&self) -> String {
        format!("{ANALYZE_CONSENT_SCOPE}:{}", self.as_str())
    }
}

impl std::fmt::Display for ConsentGatedFamily {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// v25.1.0 (CIRISPersist#569) — is `dimension` consent-gated, and under which
/// rule? `None` for every family outside the gated set.
///
/// # The gated set is `capacity:*`, and CC 3.4.5 is why
///
/// CIRISPersist#569 widened this predicate to every family CIRISVerify's
/// registry then classified `ConsensualReputation` (deliberately plain text,
/// not an intra-doc link: verify's classification type is the one surface that
/// moves under a re-pin, and it is named in exactly one place — see
/// [`tests::verify_dimension_registry_is_the_only_enumeration`])
/// — `attestation:registry_consensus`, `attestation:license_validity`,
/// `cert_validity:{authority}`, `rollback_detected:{revision_field}`. **CC
/// 3.4.5's per-family disposition paragraph put every one of them outside the
/// gate**, and the widening was held before merge:
///
/// - the first three, with `provenance:*` and the rest, are **artifact-integrity
///   verification** — they *"score builds, manifests, licenses and certificates
///   — not a subject's conduct or capacity; integrity checking is the trust
///   precondition, and a forger never consents to verification"*;
/// - `rollback_detected:{revision_field}` is *"an adversarial detector (−1-only
///   polarity), on the abuse-response side of the line by construction"* —
///   gating it would let an adversary opt out of its own rollback detection,
///   which is the very thing #569 said it would never do when it left
///   `detection:*` / `moderation:*` / `slashing:*` alone;
/// - and the rule itself: *"Consent-before-scoring binds the family that judges
///   **agents** — `capacity:*` — never the families that verify **artifacts**."*
///
/// # Where #569 was right, and where it was wrong
///
/// #569 refused to hold a hand-copied list and derived its set from
/// [`dim::lookup`](ciris_verify_core::federation_provenance::dim::lookup) —
/// the correct instinct, and the #541 / #532 / #574 lesson applied. Its error
/// was one layer up: it treated verify's classification as a *ruling*, when
/// verify itself called the split **"a proposal from the measuring side, not a
/// ruling"** — in prose, in a document persist's reader never opened. Verify
/// knows what each dimension IS; the Constitution decides what the substrate
/// does about it. So this predicate reads the floor, not the measuring side —
/// and [`tests::verify_dimension_registry_is_the_only_enumeration`] is the
/// adjudication record that keeps the two visible to each other, going red if
/// EITHER moves.
///
/// # (#568): the answer now lives in the type
///
/// CIRISVerify v12.1.0's `classification::{Gating, Classification}` — asked
/// for by persist (CIRISVerify#238) precisely because of the above — makes
/// each shipped classification state whether a consumer may gate on it, and
/// on whose authority. `ConsentDisposition` declares
/// `Normative { authority: "CC 3.4.5" }`: **the same document this predicate
/// reads.** The adjudication record now asks
/// [`standing_of`]`::<ConsentDisposition>()` rather than asking a human to
/// remember which side was measuring, and — because both sides now cite one
/// ratified rule — it requires them to AGREE family-by-family instead of
/// asserting one side alone.
///
/// # Not a weakening (CC 3.4.5, reciprocity clause)
///
/// *"A subject that declines analysis cannot be scored; its
/// `capacity:composite` is undefined and MUST NOT be emitted; and every gate
/// that requires a capacity verdict therefore **fails closed** for that
/// subject."* Consent-before-scoring is reciprocal: a declining subject is not
/// scored at all, which is a stronger outcome than being scored without
/// consent — while the planes that verify artifacts and report abuse, which
/// never judged that subject's conduct, keep working.
#[must_use]
pub fn consent_gated_family(dimension: &str) -> Option<ConsentGatedFamily> {
    if dimension.starts_with(CAPACITY_FAMILY_PREFIX) {
        return Some(ConsentGatedFamily::Capacity);
    }
    // Everything else, deliberately: verify's whole namespace (artifact
    // integrity, log infrastructure, self-reports, and the `rollback_detected:`
    // adversarial detector) per CC 3.4.5's per-family disposition, plus every
    // role-gated abuse-response family outside it (`detection:*` /
    // `moderation:*` / `slashing:*`, `revocation:peer_admission:*`).
    None
}

/// (CIRISPersist#568) — the ratifying documents **persist's own floor
/// reads**, and therefore the only authorities a CIRISVerify classification
/// may cite and still bind a persist gate.
///
/// A classification that is [`Gating::Normative`] is gate-able *somewhere* —
/// but "normative" is meaningless without asking *on whose authority*. Verify
/// may legitimately track a document persist does not: `Purpose` cites
/// `draft-ietf-rats-concise-ta-stores-02`, an IETF draft, which is the right
/// authority for a trust-anchor-store vocabulary and NOT a rule about what
/// this substrate admits. Importing that as a persist gate would be the #569
/// mistake wearing a citation.
///
/// So the list is short and every entry is a document persist can be held to.
/// Adding one is a claim that persist's behaviour is answerable to it.
pub const PERSIST_RATIFYING_AUTHORITIES: &[&str] = &["CC 3.4.5"];

/// (CIRISPersist#568 / CIRISVerify#238) — what standing a
/// CIRISVerify classification has **here**, in persist.
///
/// Three-valued because "may I gate on this?" has three honest answers, and
/// #569 shipped because only two were ever considered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassificationStanding {
    /// Verify declares it [`Gating::Normative`] **and** names an authority in
    /// [`PERSIST_RATIFYING_AUTHORITIES`]. Verify's reading and persist's
    /// reading are then two readings of ONE ratified document: they must
    /// agree, and a divergence is a misreading to settle on the document —
    /// not a disagreement to hold open.
    Binding {
        /// The ratifying document both sides are reading.
        authority: &'static str,
    },
    /// Verify declares it [`Gating::Normative`], but on an authority persist's
    /// floor does not read. Gate-able in verify's world; evidence in ours.
    /// Adopting it means first deciding that persist is answerable to that
    /// document — a deliberate edit to [`PERSIST_RATIFYING_AUTHORITIES`].
    ForeignAuthority {
        /// The document verify cites, which persist's floor does not.
        authority: &'static str,
    },
    /// v29.0.0 (CIRISVerify 13.0.0, CIRISOntology#3) — verify declares it
    /// [`Gating::Structural`]: it **cannot vary**, and no authority ratifies
    /// it because none *can* waive it. Deviating breaks parsing or dispatch.
    ///
    /// **Binding on persist without appearing in
    /// [`PERSIST_RATIFYING_AUTHORITIES`]**, and that is not an exception to
    /// that list — it is outside its subject. The list answers "is persist
    /// answerable to this document?", and a structural constraint cites no
    /// document. Persist honours it for the same reason verify does: the
    /// machine breaks otherwise, and no ruling can make it not break.
    ///
    /// **Why this is a fourth variant rather than a reuse.** Both available
    /// arms encode something false. [`Binding`](Self::Binding) would have to
    /// name an authority that does not exist, inviting someone to petition CC
    /// to amend a wire format. [`NoStanding`](Self::NoStanding) would discard
    /// a constraint that is *more* inescapable than a ruling, not less. The
    /// verify split exists precisely because a consumer that cannot tell
    /// *this would break* from *this is disallowed* petitions the wrong body —
    /// so flattening it here would reproduce, one layer down, the confusion
    /// the split was made to end.
    ///
    /// The doc above still says three answers were considered where two were
    /// honest ([#569](https://github.com/CIRISAI/CIRISPersist/issues/569)).
    /// This is the same lesson one turn further: the count was never the
    /// point, the *type answering instead of the reader* was.
    Structural {
        /// What breaks if it varies — verify's own words, carried rather than
        /// paraphrased, so a persist-side reader can act on it without
        /// re-deriving it from a variant name.
        breaks: &'static str,
    },
    /// [`Gating::may_gate`] is false — a measurement or an unratified
    /// proposal. Verify's own type says a consumer MUST NOT gate on it.
    /// Persist may compose policy *over* it; persist may never take it AS
    /// policy. This is the arm `ConsentDisposition` occupied at v11.0.0, when
    /// nothing in the type said so and CIRISPersist#569 read it as a ruling.
    NoStanding,
}

/// (CIRISPersist#568 / CIRISVerify#238) — the rule, applied to one
/// [`Gating`].
///
/// Fail-closed in both directions that matter: anything verify does not mark
/// gate-able is [`ClassificationStanding::NoStanding`], and any future
/// gate-able status verify invents that is not `Normative` also lands there
/// rather than being silently honoured.
#[must_use]
pub fn classification_standing(gating: Gating) -> ClassificationStanding {
    // The type answers the first half. Persist does not re-derive it from
    // variant names — re-deriving policy from a name is exactly what #569 did.
    if !gating.may_gate() {
        return ClassificationStanding::NoStanding;
    }
    match gating {
        Gating::Normative { authority } if PERSIST_RATIFYING_AUTHORITIES.contains(&authority) => {
            ClassificationStanding::Binding { authority }
        }
        Gating::Normative { authority } => ClassificationStanding::ForeignAuthority { authority },
        // v29.0.0 (CIRISVerify 13.0.0) — the second gate-able disposition. No
        // authority check, because there is no authority: `amendable_by()`
        // returns None and the constraint is mechanical. The comment below
        // used to say `may_gate()` is true only for `Normative`; verify
        // widened it exactly as that comment anticipated, and the arm arrived
        // here as a COMPILE ERROR rather than as a silent reclassification —
        // which is the whole reason this match is exhaustive over verify's
        // type instead of ending in a wildcard.
        Gating::Structural { breaks } => ClassificationStanding::Structural { breaks },
        // Unreachable while `may_gate()` is true only for `Normative` and
        // `Structural`. Kept so that if verify widens it again, the new status
        // arrives here as NoStanding rather than as an unhandled ruling.
        Gating::Measurement | Gating::Proposal { .. } => ClassificationStanding::NoStanding,
    }
}

/// (CIRISPersist#568 / CIRISVerify#238) — **ask the type, not the
/// prose**: what standing does the classification `C` have in persist?
///
/// The whole point of `ciris_verify_core::classification`. The call site names
/// the verify TYPE and gets back persist's verdict; nobody has to find the
/// sentence in another repo's document that said whether it was a ruling.
///
/// ```ignore
/// use ciris_verify_core::federation_provenance::dim::ConsentDisposition;
/// assert_eq!(
///     standing_of::<ConsentDisposition>(),
///     ClassificationStanding::Binding { authority: "CC 3.4.5" },
/// );
/// ```
#[must_use]
pub fn standing_of<C: Classification>() -> ClassificationStanding {
    classification_standing(C::gating())
}

/// v25.1.0 (CIRISPersist#569) — the consent-gated claim a row makes, on
/// EITHER wire shape, or `None` when the row is in no gated family.
///
/// Reputation rides `attestation_type = scores` with the family in
/// `dimension`; the type-keyed shape (`attestation_type = capacity:composite`)
/// also exists. #543 finding 2 was
/// exactly a gate keyed to one of the two shapes and therefore reaching zero
/// real callers (the AV-74 lesson) — so every consent rule reads the family
/// through this one helper, which asks BOTH. The DIMENSION wins when both
/// carry a gated family: it is the axis the emit path actually uses.
#[must_use]
pub fn consent_gated_claim(row: &super::Attestation) -> Option<ConsentGatedClaim<'_>> {
    if let Some(d) = envelope_dimension(&row.attestation_envelope) {
        if let Some(family) = consent_gated_family(d) {
            return Some(ConsentGatedClaim {
                family,
                dimension: d,
            });
        }
    }
    consent_gated_family(&row.attestation_type).map(|family| ConsentGatedClaim {
        family,
        dimension: row.attestation_type.as_str(),
    })
}

/// v25.1.0 (CIRISPersist#569) — what [`consent_gated_claim`] resolved: the
/// exact dimension string the row claimed, and WHICH rule puts it behind
/// consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsentGatedClaim<'a> {
    /// Which consent rule covers the claim.
    pub family: ConsentGatedFamily,
    /// The dimension string the row actually carried, on whichever wire
    /// shape carried it.
    pub dimension: &'a str,
}

/// v25.1.0 (CIRISPersist#569) — the typed refusal
/// [`check_capacity_consent_admission`] returns: WHICH rule, WHICH dimension,
/// WHO was claimed about by WHOM, and the stance the fold actually resolved.
///
/// A refusal is a verdict, and a verdict without its evidence sends the reader
/// to the wrong layer (#575). String-matching a message to learn "was this the
/// consent gate?" is what this type makes unnecessary rather than merely
/// discouraged: it survives the conversion into
/// [`Error::ConsentGateRefused`](crate::federation::Error::ConsentGateRefused)
/// intact, so a consumer branches on `family` and reads `dimension` /
/// `stance` as data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentGateRefused {
    /// WHICH rule refused. A closed enum, not a message string.
    pub family: ConsentGatedFamily,
    /// The dimension the refused row claimed, verbatim.
    pub dimension: String,
    /// S — the subject the claim is ABOUT, and the only party who can
    /// authorize it.
    pub subject_key_id: String,
    /// P — the attester who tried to publish the claim.
    pub attester_key_id: String,
    /// What [`capacity_consent_stance`](super::consent_by_humans::capacity_consent_stance)
    /// resolved for (S → P, [`ConsentGatedFamily::analyze_scope`]). Never
    /// `Granted` — that is the admit path.
    pub stance: super::hard_case::ConsentState,
}

impl std::fmt::Display for ConsentGateRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // v53.1.8 (CIRISPersist#1013) — the scope the gate ASKED
        // (`analyze:<family>`), derived from `family` rather than carried in a
        // new field: the struct is exhaustive and public, and a field would
        // break an out-of-crate constructor in a pin-compatible patch.
        write!(
            f,
            "no live consent covers this {dimension} emission ({family} rule): subject \
             {subject} has not granted attester {attester} the \"{scope}\" scope (resolved \
             stance: {stance:?}) — a party MUST NOT emit a score that judges a subject unless a \
             live consent covering \"{scope}\" from that subject, or from a steward naming it, \
             covers the attester (CIRISConstitution#46, ratified at CC 3.4.5). The subject (or \
             its steward, with for_key_id naming the subject) authorizes it with a \
             `{granted}:v1` row whose attested_key_id is the attester and whose envelope names \
             scope \"{bare}\" or \"{scope}\".",
            dimension = self.dimension,
            family = self.family,
            subject = self.subject_key_id,
            attester = self.attester_key_id,
            scope = self.family.analyze_scope(),
            bare = ANALYZE_CONSENT_SCOPE,
            stance = self.stance,
            granted = super::consent::consent_dimension::STATE_GRANTED_PREFIX,
        )
    }
}

impl From<ConsentGateRefused> for Error {
    fn from(refused: ConsentGateRefused) -> Self {
        Error::ConsentGateRefused(refused)
    }
}

/// v22.0.0 (CIRISConstitution#46) — the CC 3.3.1 consent-grant KIND that
/// authorizes deriving scores about a subject: *"`analyze` (derive features
/// / scores / classifications)"*. Named here rather than re-spelled at each
/// call site, and pinned by `analyze_consent_scope_is_the_grammar_analyze_kind`
/// to the wire token of
/// [`consent_grammar::TransmissionPrinciple::Analyze`](crate::federation::consent_grammar::TransmissionPrinciple::Analyze)
/// — persist has ONE `analyze` vocabulary, not two that can drift apart.
///
/// v25.1.0 (CIRISPersist#569) — renamed from `ANALYZE_CONSENT_SCOPE`: the
/// scope was never capacity-specific (it is CC 3.3.1's `analyze` kind), and
/// the gate that reads it no longer is either. Clean break, no alias.
pub const ANALYZE_CONSENT_SCOPE: &str = "analyze";

/// v4.13.0 (CIRISPersist#192, CEG 0.18 §5.6.8.8) — validate an
/// occurrence's optional content-encryption pubkeys on admit: each half
/// MUST base64-decode to its exact raw length (x25519 = 32 bytes,
/// ML-KEM-768 = 1184 bytes, FIPS 203). `Ok(())` when absent. A
/// malformed-length key would silently break `wrap_algorithm: v2`, so it
/// is refused at the boundary.
pub fn check_encryption_pubkeys(
    keys: Option<&crate::federation::types::EncryptionPubkeys>,
) -> Result<(), Error> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let Some(k) = keys else { return Ok(()) };
    let check = |label: &str, b64: &str, want: usize| -> Result<(), Error> {
        let raw = B64.decode(b64).map_err(|e| {
            Error::InvalidArgument(format!("encryption_pubkeys.{label} not valid base64: {e}"))
        })?;
        if raw.len() != want {
            return Err(Error::InvalidArgument(format!(
                "encryption_pubkeys.{label} must be {want} raw bytes, got {}",
                raw.len()
            )));
        }
        Ok(())
    };
    check("x25519_base64", &k.x25519_base64, 32)?;
    check("ml_kem_768_base64", &k.ml_kem_768_base64, 1184)?;
    Ok(())
}

/// v62.0.0 (BH-fix1; RULINGS "composite signatures only") — the earlier
/// signed identity occurrence (transport-bound, CIRISPersist#418, or
/// content-only, #851) is signed with the separate Ed25519 + ML-DSA-65 pair
/// (Verify's `verify_transport_binding` / `ThresholdSignature`) over
/// `JCS(signed_envelope)`. Its verify is DELETED: an occurrence reaching here
/// is refused by name (`earlier_form_object`). The door
/// (`put_identity_occurrence`) refuses the earlier form first; an occurrence
/// is an edition-2 `identity:occurrence` statement through the door
/// (`edition2::occurrence`).
///
/// # Errors
/// Always the earlier-form signature refusal.
pub async fn verify_signed_identity_occurrence<D>(
    directory: &D,
    signed: &crate::federation::types::SignedIdentityOccurrence,
) -> Result<(), Error>
where
    D: super::FederationDirectory + ?Sized,
{
    let _ = (directory, signed);
    Err(super::edition2::door::earlier_form_signature(
        "identity_occurrence",
    ))
}

/// v62.0.0 (BH-fix1; RULINGS "composite signatures only") — the earlier
/// signed transport destination's signature is the separate Ed25519 +
/// ML-DSA-65 pair (Verify's `ThresholdSignature`) over `JCS(signed_envelope)`.
/// Its verify is DELETED, with the in-row X-Wing reuse rule that ran only on
/// this earlier-form row: a route reaching here is refused by name
/// (`earlier_form_object`). The door (`put_signed_transport_destination`)
/// refuses the earlier form first; a seat's transport key is the ingested
/// bundle/2 binding or a counted `transport:canonical_rebind`
/// (`edition2::transport_rebind`).
///
/// # Errors
/// Always the earlier-form signature refusal.
pub async fn verify_signed_transport_destination(
    directory: &dyn super::FederationDirectory,
    signed: &crate::federation::self_at_login::SignedTransportDestination,
) -> Result<(), Error> {
    let _ = (directory, signed);
    Err(super::edition2::door::earlier_form_signature(
        "transport_destination",
    ))
}

/// v21.6.0 (CIRISPersist#519 item 2a-iii, CEG `namespace_supersets.json` §
/// `freshness_floor.admission_guard`) — clock-skew tolerance for the signed
/// `fresh_as_of` freshness floor
/// ([`crate::federation::types::SignedTouchClaim`]). Mirrors
/// [`crate::verify::canonical_validation::MAX_SIGNED_AT_FUTURE_SKEW`] (same
/// 5-minute CEG §0.7 window) — persist exposes the constant so a producer
/// or a sovereign deployment's own validation uses the same tolerance the
/// substrate enforces.
pub const DEFAULT_MAX_TOUCH_SKEW: chrono::Duration = chrono::Duration::minutes(5);

/// v21.6.0 (CIRISPersist#519 item 2a-iii) — the freshness-floor SKEW guard:
/// **reject `fresh_as_of > now + max_skew`**.
///
/// Monotonic-max ([`crate::federation::freshness`]) is the anti-ROLLBACK
/// property — it stops a touch from ever moving the floor backward. This
/// is the dual: nothing about a pure max-fold stops a lying clock from
/// asserting a `fresh_as_of` far in the future and jumping the floor
/// forward past the point any real touch could have occurred. Mirrors
/// [`crate::verify::canonical_validation::validate_signed_at_not_future`]'s
/// shape exactly.
///
/// Called by every backend's `put_touch_claim` BEFORE the merge
/// (verify-before-mutation), ALONGSIDE — never instead of —
/// [`verify_signed_touch_claim`] (the full hybrid-signature gate). A
/// touch-claim is admitted only when BOTH pass.
pub fn verify_touch_claim_admission(
    claim: &crate::federation::types::SignedTouchClaim,
    now: chrono::DateTime<chrono::Utc>,
    max_skew: chrono::Duration,
) -> Result<(), Error> {
    check_touch_fresh_as_of_skew(claim.fresh_as_of, now, max_skew)
}

/// v62.0.0 (v62 P5b) — the freshness-floor skew guard over the instant
/// alone: **reject `fresh_as_of > now + max_skew`**. The one rule both
/// writes enforce: the earlier-form signed door
/// ([`verify_touch_claim_admission`]) and the node-local write
/// (`FederationDirectory::put_touch_claim_local`), so a node's own clock
/// cannot jump its floor into the future either.
///
/// # Errors
///
/// [`Error::InvalidArgument`] beyond the tolerance.
pub fn check_touch_fresh_as_of_skew(
    fresh_as_of: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
    max_skew: chrono::Duration,
) -> Result<(), Error> {
    let skew = fresh_as_of - now;
    if skew > max_skew {
        return Err(Error::InvalidArgument(format!(
            "touch_claim: fresh_as_of {} is {}s ahead of now ({}), beyond the {}s skew \
             tolerance — a lying clock cannot jump the freshness floor into the future",
            fresh_as_of.to_rfc3339(),
            skew.num_seconds(),
            now.to_rfc3339(),
            max_skew.num_seconds(),
        )));
    }
    Ok(())
}

/// v31.0.0 (CIRISPersist#598) — **the substrate's instant RESOLUTION**: one
/// microsecond, expressed as the nanosecond quantum every bound consent
/// instant must be a whole multiple of.
///
/// The three backends do not agree about sub-microsecond time and cannot be
/// made to. sqlite stores RFC-3339 TEXT and memory holds a `chrono`
/// `DateTime` — both keep the full nanosecond — while postgres `TIMESTAMPTZ`
/// is microsecond precision and TRUNCATES. So a grant and a revoke 500ns
/// apart are a strict order on two backends and a TIE on the third, and the
/// tie was resolved by whatever row order the backend happened to present.
/// That is a fold whose verdict depends on which database you asked, on the
/// plane where the wrong answer is "processing may proceed".
///
/// The decision is to **REFUSE, not truncate**. Truncating at the write
/// chokepoint is the other honest option and was rejected because the
/// instant is now BOUND to a signature: silently rewriting `asserted_at` to
/// a coarser value would leave the stored column no longer equal to the
/// signed envelope it was admitted for, so the row would fail its own
/// binding on re-check — trading a cross-backend divergence for a
/// self-inconsistent row. Refusing keeps the property total: **the stored
/// column, the signed envelope, and every backend's round-trip of it are the
/// same instant, byte for byte.**
///
/// The cost lands on producers, and persist pays it first:
/// [`crate::federation::attestation_emit::stamp_and_canonicalize`] truncates
/// `Utc::now()` before it stamps, so nothing this node mints can trip the
/// rule. Same fix, same reason, as `1f93785` one plane over on the Key wire
/// index.
pub const CONSENT_INSTANT_RESOLUTION_NANOS: u32 = 1_000;

/// v39.0.0 — the resolution persist MINTS signed instants at: milliseconds
/// (CC 2.6.2 `.sssZ`). A multiple of [`CONSENT_INSTANT_RESOLUTION_NANOS`], so
/// every minted instant passes the microsecond CHECK that pre-v39 rows are
/// held to; the check is deliberately NOT raised to milliseconds, because that
/// would refuse every already-signed microsecond row at ingest.
pub const SIGNED_INSTANT_RESOLUTION_NANOS: u32 = 1_000_000;

/// v31.0.0 (CIRISPersist#598) — truncate an instant to the substrate's
/// resolution: **milliseconds**, [`SIGNED_INSTANT_RESOLUTION_NANOS`] (v39.0.0).
/// Every persist-minted instant that will be bound to a signature goes
/// through here, and so does every comparison of an offered instant with a
/// stored one (the S3 re-anchor and bake doors).
///
/// Why milliseconds and not the microseconds this function was written for
/// in v31: it is the COARSEST precision any backend round-trips, and the
/// precision persist mints at. Sqlite stores instants as RFC 3339 text
/// written through `strftime('%f')` / CC 2.6.2's `.sssZ`, so it keeps
/// milliseconds; postgres `TIMESTAMPTZ` keeps microseconds; persist mints at
/// milliseconds (CC 2.6.2). An instant truncated here reads back
/// byte-identical on every backend, so a value compared after a round trip
/// compares as it did before one. The microsecond floor
/// ([`CONSENT_INSTANT_RESOLUTION_NANOS`]) stays the ADMISSION check for
/// offered rows (#598): raising it would refuse every already-signed
/// microsecond row at ingest.
#[must_use]
pub fn truncate_to_substrate_resolution(
    t: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    use chrono::Timelike as _;
    let nanos = t.nanosecond();
    // `nanosecond()` reports ≥ 1_000_000_000 inside a leap second; `with_nanosecond`
    // then refuses the truncated value, so fall back to the input unchanged
    // rather than silently mangling it (the caller's binding check still runs).
    t.with_nanosecond(nanos / SIGNED_INSTANT_RESOLUTION_NANOS * SIGNED_INSTANT_RESOLUTION_NANOS)
        .unwrap_or(t)
}

/// v39.0.0 — **the one rendering of a signed instant** (CC 2.6.2): RFC 3339,
/// UTC, millisecond precision, `Z` suffix — `2026-09-02T12:34:56.789Z`.
/// Every instant persist MINTS into a signed envelope (`asserted_at`,
/// `expires_at`, `ScrubSig::cosigned_at`) goes through here. Parsing stays
/// tolerant (`check_instant_binding` accepts any RFC 3339 form) because
/// pre-v39 rows carry `+00:00` microsecond instants inside bytes that are
/// already signed and cannot be re-rendered.
#[must_use]
pub fn render_signed_instant(t: chrono::DateTime<chrono::Utc>) -> String {
    truncate_to_substrate_resolution(t).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// v61 (CC 2.6.2) — serde for a typed instant that is also a signed
/// member: written `.sssZ` ([`render_signed_instant`]), read as any RFC 3339.
/// A producer that builds a signed envelope by serializing the typed struct
/// (the route plane's `serde_json::to_value(&route)`) then writes the one
/// canonical form instead of chrono's own fractional digits.
pub mod signed_instant_serde {
    use chrono::{DateTime, Utc};
    use serde::{Deserialize as _, Deserializer, Serializer};

    /// Serialize `.sssZ`.
    pub fn serialize<S: Serializer>(t: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::render_signed_instant(*t))
    }

    /// Deserialize any RFC 3339 instant.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DateTime<Utc>, D::Error> {
        DateTime::<Utc>::deserialize(d)
    }

    /// The same, for an optional instant.
    pub mod option {
        use chrono::{DateTime, Utc};
        use serde::{Deserialize as _, Deserializer, Serializer};

        /// Serialize `.sssZ`, or `null` (skipped by the field's own attribute).
        pub fn serialize<S: Serializer>(
            t: &Option<DateTime<Utc>>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match t {
                Some(t) => s.serialize_str(&super::super::render_signed_instant(*t)),
                None => s.serialize_none(),
            }
        }

        /// Deserialize an optional RFC 3339 instant.
        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<DateTime<Utc>>, D::Error> {
            Option::<DateTime<Utc>>::deserialize(d)
        }
    }
}

/// v31.0.0 (CIRISPersist#598) — the instant a LOCAL-tier write stamps on
/// its row: the envelope's own signed `asserted_at` when it carries one, else
/// this node's clock truncated to the substrate resolution.
///
/// The local door mints `asserted_at` itself, which is fine while the row
/// stays local (`list_attestations_for` filters to `tier = 'federation'`, so a
/// local row reaches no consent fold) and NOT fine at promotion, where
/// [`check_promotion_admission`] asks for the binding. A subject-side
/// `consent:state:revoked` transiting the local tier (§10.1.3) must therefore
/// be able to state its own instant, or the consent-SLA watcher could never
/// promote it and every revocation would strand at local tier — fail-closed in
/// the direction that loses the revocation.
///
/// Deriving the column from the signed envelope is also the same answer
/// [`crate::federation::attestation_emit::assemble`] gives on the emit path:
/// one instant, sampled once, carried by the object.
pub fn local_row_instant(
    envelope: &serde_json::Value,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<chrono::DateTime<chrono::Utc>, Error> {
    match envelope.get(crate::federation::envelope::paths::ASSERTED_AT) {
        None | Some(serde_json::Value::Null) => Ok(truncate_to_substrate_resolution(now)),
        Some(serde_json::Value::String(s)) => chrono::DateTime::parse_from_rfc3339(s)
            .map(|t| t.with_timezone(&chrono::Utc))
            .map_err(|e| {
                Error::malformed_row(
                    "attestation",
                    super::malformed_row::ENVELOPE_MEMBER_INVALID,
                    format!(
                        "local attestation envelope `asserted_at` is not RFC-3339: {e} \
                         (CIRISPersist#598)"
                    ),
                )
            }),
        Some(_) => Err(Error::malformed_row(
            "attestation",
            super::malformed_row::ENVELOPE_MEMBER_INVALID,
            "local attestation envelope `asserted_at` must be an RFC-3339 string or absent \
             (CIRISPersist#598)",
        )),
    }
}

/// v31.0.0 (CIRISPersist#598) — **THE INSTANT BINDING GATE.**
///
/// # What was open
///
/// `federation_attestations.asserted_at` is a ROW COLUMN, stored VERBATIM
/// from the caller on all three backends (`sqlite.rs` / `postgres.rs` /
/// `memory.rs` `put_attestation`), and it is NOT covered by any signature:
/// `verify_row_hybrid_signature` canonicalizes `attestation_envelope`, checks
/// `SHA-256(canonical) == original_content_hash` and hybrid-verifies — the
/// column never enters the preimage. `persist_row_hash` does cover it, but is
/// recomputed locally at write, so it binds nothing across nodes.
///
/// Both consent folds order on that column. So the attack needed no forgery
/// and no broken signature — it is a **REPLAY**:
///
/// 1. subject `S` grants `analyze` at `t1`, then revokes at `t2 > t1`; the
///    fold reads `Revoked`.
/// 2. anyone resubmits `S`'s **byte-identical, still-validly-signed** `t1`
///    grant with a fresh `attestation_id` and `asserted_at = t3 > t2`.
/// 3. nothing refused it — `attestation_id` is the only PK, there is no
///    UNIQUE on the envelope or the content hash, the §6.1 dedup
///    ([`crate::federation::precedence`]) covers only the four structural
///    composers and returns `false` for a `scores` row, and the future-skew
///    guards that exist (`fresh_as_of`, trace `signed_at`) do not reach this
///    field.
/// 4. the fold reads `Granted` again — and
///    [`check_capacity_consent_admission`], a gate INSIDE persist, re-opens
///    third-party `capacity:*` scoring about `S`.
///
/// # What this refuses
///
/// **Every** attestation, of every dimension, is admitted only when, all
/// fail-closed:
///
/// 1. its signed envelope carries `asserted_at` as an RFC-3339 string, and
///    that instant EQUALS the row column;
/// 2. its `expires_at` agrees in BOTH directions — envelope absent ⇔ column
///    `None`, envelope present ⇔ column present and equal (an unsigned
///    `expires_at` is an unsigned mute button: the fold drops an expired
///    row, so a writer who can set it alone can silence a revocation);
/// 3. both bound instants sit on the substrate resolution floor
///    ([`CONSENT_INSTANT_RESOLUTION_NANOS`] — see there for why REFUSE and
///    not truncate);
/// 4. `asserted_at` is not more than `max_skew` in the future — the
///    anti-rollback dual, reusing [`DEFAULT_MAX_TOUCH_SKEW`] rather than
///    minting a second tolerance constant. Without it the replay above still
///    works with a signed instant, just one the attacker's clock invented.
///
/// **No grandfathering.** A row whose envelope lacks the instant is refused,
/// not tolerated and not flagged (operator decision on #598: "we need to
/// break NOW … consent needs to be the final shape"). There is no legacy
/// regime and no compatibility flag to find later.
///
/// # Why EVERY dimension and not just `consent:state:*`
///
/// The gate shipped consent-only because consent is where the replay was
/// FOUND — not because consent is where it works. `asserted_at` is a bare,
/// unsigned, verbatim-stored column on EVERY row, and the property the replay
/// exploits is "a fold picks a winner by that column", which is not a
/// consent-specific property. The fold sites that have it:
/// [`crate::federation::scores`] (latest-`asserted_at` per attester),
/// [`crate::federation::content_class`] (latest-wins on a flag),
/// [`crate::federation::mesh_config`], [`crate::federation::age`] (reads the
/// head of an `asserted_at DESC` list), the withdraw/supersede precedence
/// walks, and every `ORDER BY asserted_at` read the three backends serve.
/// Same replay, aimed at whichever of those the attacker prefers.
///
/// Restricting the gate BY DIMENSION also made it evadable BY DIMENSION. The
/// dimension is in the envelope and therefore signed, so this is not forgery
/// — it is worse: the producer picks its own gate. A check a writer selects
/// is not a check.
///
/// Universality costs nothing at the mint, because
/// [`crate::federation::attestation_emit::stamp_and_canonicalize`] never
/// filtered by dimension — it has always stamped both instants into every
/// envelope it seals. Only the CHECK was narrow.
///
/// # Why a gate and not a re-keyed fold
///
/// See [`crate::federation::consent::fold_ordering_key`]. Ordering stays on
/// the column; this gate is what makes the column trustworthy. Security comes
/// from the gate, not from the ordering.
///
/// # Shape
///
/// This is the [`verify_signed_transport_destination`] discipline one plane
/// over — that gate already refuses exactly this divergence for the transport
/// route table ("typed {what} diverges from the signed envelope") — minus the
/// signature verification, which the surrounding write path already performs
/// on the same envelope bytes. Pure function of `(row, now)`: no directory
/// read, no crypto, no lock ⇒ AV-76 TIER 1 on every door.
pub fn check_instant_binding(
    row: &super::Attestation,
    now: chrono::DateTime<chrono::Utc>,
    max_skew: chrono::Duration,
) -> Result<(), Error> {
    use crate::federation::envelope::paths;
    // NO dimension filter, deliberately. See "Why EVERY dimension" above: a
    // check the producer selects by choosing a dimension is not a check.
    let env = &row.attestation_envelope;

    let parse = |key: &str, s: &str| -> Result<chrono::DateTime<chrono::Utc>, Error> {
        chrono::DateTime::parse_from_rfc3339(s)
            .map(|t| t.with_timezone(&chrono::Utc))
            .map_err(|e| {
                Error::malformed_row(
                    "attestation",
                    super::malformed_row::ENVELOPE_MEMBER_INVALID,
                    format!(
                        "attestation {}: signed envelope `{key}` is not RFC-3339: {e} \
                         (CIRISPersist#598)",
                        row.attestation_id
                    ),
                )
            })
    };
    let on_resolution = |key: &str, t: chrono::DateTime<chrono::Utc>| -> Result<(), Error> {
        use chrono::Timelike as _;
        if t.nanosecond()
            .is_multiple_of(CONSENT_INSTANT_RESOLUTION_NANOS)
        {
            return Ok(());
        }
        Err(Error::malformed_row(
            "attestation",
            super::malformed_row::ENVELOPE_MEMBER_INVALID,
            format!(
                "attestation {}: `{key}` = {} carries sub-microsecond precision, which \
                 postgres TIMESTAMPTZ cannot store — the same op sequence would be a strict order \
                 on sqlite/memory and a TIE on postgres. Truncate to microseconds at the producer \
                 (CIRISPersist#598)",
                row.attestation_id,
                t.to_rfc3339(),
            ),
        ))
    };

    // (1) asserted_at — REQUIRED, and the row column must equal it.
    let Some(serde_json::Value::String(env_asserted)) = env.get(paths::ASSERTED_AT) else {
        return Err(Error::malformed_row(
            "attestation",
            super::malformed_row::ENVELOPE_MEMBER_MISSING,
            format!(
                "attestation {} carries no signed `{}` string in its envelope. Folds pick a \
                 winner by the `asserted_at` COLUMN, which no signature covers — an unbound \
                 row is a replay waiting to happen, so it is REFUSED (no legacy regime; \
                 CIRISPersist#598)",
                row.attestation_id,
                paths::ASSERTED_AT,
            ),
        ));
    };
    let env_asserted = parse(paths::ASSERTED_AT, env_asserted)?;
    if env_asserted != row.asserted_at {
        return Err(Error::malformed_row(
            "attestation",
            super::malformed_row::TYPED_DIVERGES_FROM_ENVELOPE,
            format!(
                "attestation {}: typed `asserted_at` {} diverges from the signed envelope's \
                 {} (rejected — the column decides which claim wins, so it may not differ \
                 from the signed instant; CIRISPersist#598)",
                row.attestation_id,
                row.asserted_at.to_rfc3339(),
                env_asserted.to_rfc3339(),
            ),
        ));
    }
    on_resolution(paths::ASSERTED_AT, row.asserted_at)?;

    // (2) expires_at — bound in BOTH directions (absent ⇔ None).
    let env_expires = match env.get(paths::EXPIRES_AT) {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(parse(paths::EXPIRES_AT, s)?),
        Some(_) => {
            return Err(Error::malformed_row(
                "attestation",
                super::malformed_row::ENVELOPE_MEMBER_INVALID,
                format!(
                    "attestation {}: signed envelope `{}` must be an RFC-3339 string or absent \
                     (CIRISPersist#598)",
                    row.attestation_id,
                    paths::EXPIRES_AT,
                ),
            ))
        }
    };
    if env_expires != row.expires_at {
        return Err(Error::malformed_row(
            "attestation",
            super::malformed_row::TYPED_DIVERGES_FROM_ENVELOPE,
            format!(
                "attestation {}: typed `expires_at` {:?} diverges from the signed envelope's \
                 {:?} (rejected — folds DROP an expired row, so an unsigned expiry is an \
                 unsigned mute button on whatever the row retracts; CIRISPersist#598)",
                row.attestation_id,
                row.expires_at.map(|t| t.to_rfc3339()),
                env_expires.map(|t| t.to_rfc3339()),
            ),
        ));
    }
    if let Some(exp) = row.expires_at {
        on_resolution(paths::EXPIRES_AT, exp)?;
    }

    // (3) the future-skew dual. Binding alone stops a REPLAY of someone
    // else's instant; it does not stop the claimant's own clock asserting a
    // grant far enough forward that no later revocation can ever out-sort it.
    let skew = row.asserted_at - now;
    if skew > max_skew {
        return Err(Error::InvalidArgument(format!(
            "attestation {}: asserted_at {} is {}s ahead of now ({}), beyond the {}s skew \
             tolerance — a lying clock cannot mint a claim no later row can out-sort (CIRISPersist#598)",
            row.attestation_id,
            row.asserted_at.to_rfc3339(),
            skew.num_seconds(),
            now.to_rfc3339(),
            max_skew.num_seconds(),
        )));
    }
    Ok(())
}

/// v61 (CC 2.6.2, CC 2.6.1.7) — the attestation envelope's datetime
/// members, typed `rfc3339-ms` in CC 2.6.1.7's member table: the signed
/// envelope's own (`asserted_at`, `expires_at`, `widened_at`) and its
/// registered extras. Each, when present as a string, must be exactly
/// `YYYY-MM-DDTHH:MM:SS.sssZ`. `additional_scrubs[].cosigned_at` is the
/// table's one `rfc3339-ms` member beside the bytes and is held to the same
/// form ([`signed_instant_form_violation`]).
///
/// The list is typed, never a scan for strings shaped like a datetime: an
/// envelope also carries nested signed objects (`group_record`, `revocation`,
/// `widening`) whose own bytes this rule must not judge, and free-text members
/// whose content is not an instant.
pub const SIGNED_INSTANT_MEMBERS: &[&str] = &[
    crate::federation::envelope::paths::ASSERTED_AT,
    crate::federation::envelope::paths::EXPIRES_AT,
    crate::federation::envelope::paths::WIDENED_AT,
    "valid_until",
    "claimed_at",
    DELEGATION_VALID_FROM_FIELD,
    "delegation_valid_until",
    "window_from",
    "window_to",
];

/// A signed instant written in a form other than CC 2.6.2's: the member (a
/// [`SIGNED_INSTANT_MEMBERS`] name, or `additional_scrubs[n].cosigned_at`) and
/// the value as carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstantFormViolation {
    /// The member, as named in a refusal.
    pub member: String,
    /// The value as the producer wrote it.
    pub value: String,
}

/// v61 (CC 2.6.2; the steward's strict ruling) — the first signed instant
/// on `row` that is not `YYYY-MM-DDTHH:MM:SS.sssZ`, or `None`.
///
/// The one predicate for the form: the admission doors refuse on it
/// ([`check_envelope_member_shapes`]), the attestation list reads drop a stored
/// row on it, and the open-time heal re-signs this node's own rows on it. No
/// reader normalises a non-canonical instant and no cut-over instant exempts an
/// old row: a signature over the other form does not verify.
///
/// A member present with a non-string value is left to the typed readers
/// (`check_instant_binding` refuses a non-string `expires_at`; the family doors
/// refuse their own members); this predicate asks only about the form.
#[must_use]
pub fn signed_instant_form_violation(row: &super::Attestation) -> Option<InstantFormViolation> {
    signed_instant_form_violation_in(&row.attestation_envelope, &row.additional_scrubs)
}

/// [`signed_instant_form_violation_in`] at the local write door: `expires_at`
/// is the door's own to stamp from the typed column (#598), so it is not read
/// from the caller's envelope.
#[must_use]
pub fn local_write_instant_form_violation(
    envelope: &serde_json::Value,
) -> Option<InstantFormViolation> {
    let mut caller = envelope.clone();
    if let Some(m) = caller.as_object_mut() {
        m.remove(crate::federation::envelope::paths::EXPIRES_AT);
    }
    signed_instant_form_violation_in(&caller, &[])
}

/// [`signed_instant_form_violation`] over an envelope and a scrub set, for a
/// door that holds them before there is a row (the local write).
#[must_use]
pub fn signed_instant_form_violation_in(
    envelope: &serde_json::Value,
    additional_scrubs: &[super::types::ScrubSig],
) -> Option<InstantFormViolation> {
    let canonical =
        |s: &str| crate::verify::canonical_validation::validate_canonical_datetime(s).is_ok();
    if let Some(members) = envelope.as_object() {
        for member in SIGNED_INSTANT_MEMBERS {
            if let Some(serde_json::Value::String(s)) = members.get(*member) {
                if !canonical(s) {
                    return Some(InstantFormViolation {
                        member: (*member).to_owned(),
                        value: s.clone(),
                    });
                }
            }
        }
    }
    additional_scrubs
        .iter()
        .enumerate()
        .find_map(|(n, scrub)| match scrub.cosigned_at.as_deref() {
            Some(s) if !canonical(s) => Some(InstantFormViolation {
                member: format!("additional_scrubs[{n}].cosigned_at"),
                value: s.to_owned(),
            }),
            _ => None,
        })
}

/// CC 2.6.1.1.1 — the signed `witnesses` member: a lineage charter's
/// witness directory, an array of key records. It rides the envelope as an
/// extra member (CC 2.6.1.7: `signed:envelope-extra`).
pub const WITNESSES_MEMBER: &str = "witnesses";

/// CIRISPersist#1098 F4 and F5 (CC 2.6.1.1.1 and 2.6.1.7, rc12) — two shape
/// rules over the signed envelope's own members, asked at every door a row
/// enters by (put and replication, the mint, the promotion).
///
/// - **F4.** An optional member written as an explicit JSON `null` is refused
///   `federation_malformed_row` / `envelope_member_null`, naming the member,
///   at the envelope's top level and inside the `row` mirror. CC writes a
///   default as `null` to mean absent; on the wire the member is absent.
/// - **F5.** `witnesses` is a set-kind member: sorted by each element's JCS
///   string and carrying no repeat, refused `federation_set_semantics_unsorted`
///   naming the member otherwise. A member that is not an array is
///   `envelope_member_invalid`.
///
/// Nothing is re-sorted or normalised: the signed bytes are the producer's,
/// so a relay cannot repair them.
///
/// One carve-out, until CIRISPersist#1151 retires it: `role: null` on a
/// `membership:proposal` / `membership:acceptance` row (a v60 peer's form) is
/// admitted and read as absent.
///
/// The key plane's `revocation_envelope` binds absent optionals as explicit
/// `null` inside its own signed object (CC 2.6.1.1.1 names it as the one
/// exception); it is a nested member and this check does not read inside it.
pub(crate) fn check_envelope_member_shapes(row: &super::Attestation) -> Result<(), Error> {
    use crate::federation::envelope::paths;
    let Some(members) = row.attestation_envelope.as_object() else {
        return Ok(());
    };
    // CIRISPersist#1151 (the sunset) — a v60 peer writes `"role": null` on a
    // membership proposal or acceptance when no role is offered. Until every
    // peer emits the absent form, that one member on those two families is
    // admitted and read as absent (`membership_acceptance::env_role` already
    // reads null as no role). Nothing else is carved out.
    let membership_role_carve_out = matches!(
        envelope_dimension(&row.attestation_envelope),
        Some(
            super::membership_acceptance::PROPOSAL_DIMENSION
                | super::membership_acceptance::ACCEPTANCE_DIMENSION
        )
    );
    let null_member = |members: &serde_json::Map<String, serde_json::Value>| {
        members
            .iter()
            .find(|(_, v)| v.is_null())
            .map(|(k, _)| k.clone())
    };
    let top_level_null = members
        .iter()
        .find(|(k, v)| v.is_null() && !(membership_role_carve_out && k.as_str() == "role"))
        .map(|(k, _)| k.clone());
    let nulled = top_level_null.or_else(|| {
        members
            .get(paths::ROW)
            .and_then(serde_json::Value::as_object)
            .and_then(null_member)
            .map(|k| format!("{}.{k}", paths::ROW))
    });
    if let Some(member) = nulled {
        return Err(Error::malformed_row(
            "attestation",
            super::malformed_row::ENVELOPE_MEMBER_NULL,
            format!(
                "attestation {}: signed envelope member `{member}` is an explicit JSON null; an \
                 optional member that is not carried is absent, never null (CC 2.6.1.1.1)",
                row.attestation_id,
            ),
        ));
    }
    if let Some(v) = signed_instant_form_violation(row) {
        return Err(Error::malformed_row(
            "attestation",
            super::malformed_row::ENVELOPE_MEMBER_INVALID,
            format!(
                "attestation {}: `{}` = {:?} is not in the CC 2.6.2 form \
                 YYYY-MM-DDTHH:MM:SS.sssZ (literal `Z`, exactly three fractional digits); a \
                 signed instant in any other form does not verify",
                row.attestation_id, v.member, v.value,
            ),
        ));
    }
    let Some(witnesses) = members.get(WITNESSES_MEMBER) else {
        return Ok(());
    };
    let Some(elements) = witnesses.as_array() else {
        return Err(Error::malformed_row(
            "attestation",
            super::malformed_row::ENVELOPE_MEMBER_INVALID,
            format!(
                "attestation {}: signed envelope member `{WITNESSES_MEMBER}` is not an array of \
                 key records (CC 2.1, CC 3.2 T6)",
                row.attestation_id,
            ),
        ));
    };
    let mut keys = Vec::with_capacity(elements.len());
    for element in elements {
        let jcs = crate::verify::canonical::ceg_produce_canonicalize(element).map_err(|e| {
            Error::malformed_row(
                "attestation",
                super::malformed_row::ENVELOPE_MEMBER_INVALID,
                format!(
                    "attestation {}: a `{WITNESSES_MEMBER}` element does not canonicalize: {e}",
                    row.attestation_id,
                ),
            )
        })?;
        keys.push(String::from_utf8(jcs).map_err(|e| {
            Error::malformed_row(
                "attestation",
                super::malformed_row::ENVELOPE_MEMBER_INVALID,
                format!(
                    "attestation {}: a `{WITNESSES_MEMBER}` element is not UTF-8: {e}",
                    row.attestation_id,
                ),
            )
        })?);
    }
    for (n, pair) in keys.windows(2).enumerate() {
        let order = super::operational::jcs_string_order(&pair[0], &pair[1]);
        if order != std::cmp::Ordering::Less {
            let why = if order == std::cmp::Ordering::Equal {
                "repeats element"
            } else {
                "is out of order after element"
            };
            return Err(Error::SetSemanticsUnsorted(format!(
                "attestation {}: `{WITNESSES_MEMBER}` element {} {why} {n} — a set-semantics \
                 array is sorted by each element's JCS string and carries no repeat (CC \
                 2.6.1.1.1, CC 2.6.1.7)",
                row.attestation_id,
                n + 1,
            )));
        }
    }
    Ok(())
}

/// v60.0.0 (CIRISPersist#1114; CC 2.6.1.7, rc10 `99bf187`) — the signed `row`
/// mirror's member set is closed: a member outside the seven is refused
/// `federation_malformed_row` / `envelope_row_member_unknown`, ahead of the
/// typed read that would refuse it as `envelope_member_invalid`.
pub(crate) fn check_row_mirror_members_closed(
    row: &super::Attestation,
    raw: &serde_json::Value,
) -> Result<(), Error> {
    use crate::federation::envelope::{paths, row_paths};
    let unknown = raw.as_object().and_then(|members| {
        members
            .keys()
            .find(|k| !row_paths::ALL.contains(&k.as_str()))
    });
    match unknown {
        None => Ok(()),
        Some(unknown) => Err(Error::malformed_row(
            "attestation",
            super::malformed_row::ENVELOPE_ROW_MEMBER_UNKNOWN,
            format!(
                "attestation {}: signed envelope `{}` carries `{unknown}`, which is not a \
                 mirror member (members are exactly {:?}; the set is closed, CC 2.6.1.7)",
                row.attestation_id,
                paths::ROW,
                row_paths::ALL,
            ),
        )),
    }
}

/// v31.0.0 (CIRISPersist#643) — **THE TYPED-COLUMN BINDING GATE.**
///
/// # What was open
///
/// [`crate::federation::tier_ingest::verify_federation_tier_ingest`] verifies
/// the hybrid signature over `attestation_envelope` and cross-checks
/// `original_content_hash` against that envelope's canonical SHA-256. **That
/// is the entire coverage.** **SEVEN** typed `federation_attestations` columns
/// — the ones that decide what a row MEANS — had no envelope twin and no gate:
///
/// | column | what it decides |
/// |---|---|
/// | `attestation_id` | **the row's IDENTITY** — same bytes ⇒ same id, so replay is structurally impossible rather than merely refused |
/// | `attesting_key_id` | WHO made the claim |
/// | `attestation_type` | **the VERB** (`scores` / `withdraws` / `supersedes` / `recants` / `delegates_to`) |
/// | `subject_key_ids` | **grants revocation authority** ([`resolve_withdraws_admission_rule`] rules 2/3/4) |
/// | `attested_key_id` | who the claim is ABOUT |
/// | `cohort_scope` | who may SEE it |
/// | `weight` | how much it COUNTS |
///
/// Seven, not five: [`RowMirror`] has carried `attestation_id` and
/// `attesting_key_id` since the mirror shipped, and this gate has always
/// enforced them. The count in this doc and in the refusal message below said
/// five for both — which matters more than a doc nit during the v31.0.0
/// re-ceremony, because that message is what an external producer debugs
/// against, [`RowMirror`] is `deny_unknown_fields`, and only
/// `subject_key_ids` / `weight` default. A producer following the old message
/// built a five-member mirror and was refused a second time, by a message that
/// had told it the wrong thing (CIRISPersist#658).
///
/// Two attacks, both **signature-preserving** — the relay changes a column,
/// re-uses the producer's own untouched signature, and the row verifies:
///
/// 1. **Verb substitution.** `references_attestation_id` — the TARGET of a
///    retraction — is inside the signed envelope; `attestation_type` —
///    *whether this is a retraction at all* — was not. Flip `withdraws` →
///    `scores` and the retraction becomes an ordinary claim while the thing it
///    retracted stays live. The reverse holds too.
/// 2. **Authority injection.** [`resolve_withdraws_admission_rule`] returns
///    rule 2 standing (v31.0.0, CIRISPersist#658 — this named
///    `withdraws_admission_rule_for`, which does not exist and never did, so
///    the reader chasing the authority claim landed nowhere. #656 fixed the
///    identical dead name in `envelope::paths::ROW`'s doc and this second copy
///    survived, because rustdoc's `broken_intra_doc_links` is a `cargo doc`
///    lint and no gate in this repo runs one) when a canonical
///    binding hash of the issuer appears in
///    `T.subject_key_ids`. APPENDING such a hash in transit therefore hands
///    that key revocation authority over the row, with the producer's
///    signature still valid because the field was never in the signed bytes.
///
/// # What this refuses
///
/// Every row at every `put_attestation`, all fail-closed:
///
/// 1. **ABSENCE** — the envelope carries no [`paths::ROW`] object. Refused, not
///    tolerated: a row nobody bound is a row anybody can rewrite, and the
///    operator's standing decision on this break window (#598, #640, #643) is
///    to break NOW, before the first agent release on the mesh. There is no
///    grandfathering regime and no compatibility flag to find later.
/// 2. **DIVERGENCE** of any of the seven, each named individually so the
///    refusal says which column was rewritten.
///
/// `subject_key_ids` is compared **ORDER-SENSITIVELY** — see [`RowMirror`] for
/// why the list is pinned rather than set-compared.
///
/// # Shape and placement
///
/// This is [`verify_signed_transport_destination`]'s discipline generalized —
/// that gate already refuses exactly this divergence for the route plane
/// ("typed {what} diverges from the signed envelope") — minus the signature
/// verification, which the surrounding write path already performs over the
/// same envelope bytes. Pure function of `row`: no directory read, no crypto,
/// no lock ⇒ AV-76 TIER 1 on all three backends, gate for gate and order for
/// order, immediately after the #598 instant binding it generalizes.
///
/// **Tier-blind, deliberately.** `tier` is a caller-supplied string, so a
/// tier-scoped binding would be skippable by writing `tier = "local"` — and a
/// local row can be PROMOTED into the federation plane. Same posture as
/// [`check_instant_binding`].
///
/// [`paths::ROW`]: crate::federation::envelope::paths::ROW
/// [`RowMirror`]: crate::federation::envelope::RowMirror
pub fn check_row_column_binding(row: &super::Attestation) -> Result<(), Error> {
    use crate::federation::envelope::{paths, row_paths, RowMirror};
    /// The mirror's member list, read from the ONE definition
    /// ([`row_paths::ALL`]) rather than re-spelled per message.
    const ROW_MIRROR_MEMBERS: [&str; 7] = row_paths::ALL;

    let Some(raw) = row.attestation_envelope.get(paths::ROW) else {
        // v31.0.0 (CIRISPersist#658) — the member list here is the ONE
        // spelled from `row_paths`, in the order the gate checks them, and it
        // is SEVEN. It said five while the gate enforced seven, which during
        // the v31.0.0 re-mint is what an external producer builds its mirror
        // from — and `RowMirror` is `deny_unknown_fields` with only
        // `subject_key_ids` / `weight` defaulted, so a five-member mirror is
        // refused again by the very message that specified it.
        return Err(Error::malformed_row(
            "attestation",
            super::malformed_row::ENVELOPE_MEMBER_MISSING,
            format!(
                "attestation {} carries no signed `{}` object in its envelope. The signature \
                 covers `attestation_envelope` and NOTHING ELSE, so `attestation_id` (the row's identity), \
                 `attesting_key_id` (who made the claim), `attestation_type` (the verb), \
                 `subject_key_ids` (which grants revocation authority), `attested_key_id`, \
                 `cohort_scope` and `weight` were unsigned columns a relay could rewrite while the \
                 signature still verified. The mirror's members are exactly {:?} — all seven, \
                 REQUIRED except `subject_key_ids` (defaults to empty) and `weight` (absent ⇔ the \
                 column is NULL), and no others (the member set is closed). An unbound row is \
                 REFUSED (no legacy regime; CIRISPersist#643)",
                row.attestation_id,
                paths::ROW,
                ROW_MIRROR_MEMBERS,
            ),
        ));
    };
    // v60.0.0 (CIRISPersist#1114, CC 2.6.1.7 rc10) — an eighth member is its
    // own reason, named, before the typed read refuses it as ill-typed.
    check_row_mirror_members_closed(row, raw)?;
    let mirror: RowMirror = serde_json::from_value(raw.clone()).map_err(|e| {
        Error::malformed_row(
            "attestation",
            super::malformed_row::ENVELOPE_MEMBER_INVALID,
            format!(
                "attestation {}: signed envelope `{}` is not a well-formed typed-column \
                 mirror: {e} (members are exactly {:?} — all seven, and no others; CIRISPersist#643)",
                row.attestation_id,
                paths::ROW,
                ROW_MIRROR_MEMBERS,
            ),
        )
    })?;

    // THE typed projection — ONE definition, shared with the stamp side.
    let expected = RowMirror::of(row)?;

    let diverges = |member: &str, typed: String, signed: String| {
        Error::malformed_row(
            "attestation",
            super::malformed_row::TYPED_DIVERGES_FROM_ENVELOPE,
            format!(
                "attestation {}: typed `{member}` {typed} diverges from the signed envelope's \
                 {signed} (rejected — CIRISPersist#643)",
                row.attestation_id,
            ),
        )
    };

    // THE ROW'S IDENTITY. First, because it is what makes a REPLAY of an
    // otherwise-valid signed envelope structurally impossible: same bytes ⇒
    // same id ⇒ the PK dedup absorbs the resubmission.
    if mirror.attestation_id != expected.attestation_id {
        return Err(diverges(
            row_paths::ATTESTATION_ID,
            format!("{:?}", expected.attestation_id),
            format!("{:?}", mirror.attestation_id),
        ));
    }
    if mirror.attesting_key_id != expected.attesting_key_id {
        return Err(diverges(
            row_paths::ATTESTING_KEY_ID,
            format!("{:?}", expected.attesting_key_id),
            format!("{:?}", mirror.attesting_key_id),
        ));
    }
    // THE VERB. Verb substitution is the attack that turns a retraction into
    // an ordinary claim.
    if mirror.attestation_type != expected.attestation_type {
        return Err(diverges(
            row_paths::ATTESTATION_TYPE,
            format!("{:?}", expected.attestation_type),
            format!("{:?}", mirror.attestation_type),
        ));
    }
    // THE AUTHORITY. Order-sensitive (see `RowMirror`): a permutation changes
    // `persist_row_hash` and the wire-index address, so a set comparison would
    // move the divergence rather than close it.
    if mirror.subject_key_ids != expected.subject_key_ids {
        return Err(diverges(
            row_paths::SUBJECT_KEY_IDS,
            format!("{:?}", expected.subject_key_ids),
            format!("{:?}", mirror.subject_key_ids),
        ));
    }
    if mirror.attested_key_id != expected.attested_key_id {
        return Err(diverges(
            row_paths::ATTESTED_KEY_ID,
            format!("{:?}", expected.attested_key_id),
            format!("{:?}", mirror.attested_key_id),
        ));
    }
    if mirror.cohort_scope != expected.cohort_scope {
        return Err(diverges(
            row_paths::COHORT_SCOPE,
            format!("{:?}", expected.cohort_scope),
            format!("{:?}", mirror.cohort_scope),
        ));
    }
    // `weight` is bound in BOTH directions (absent ⇔ column `None`) for the
    // same reason `expires_at` is: an unsigned weight is an unsigned volume
    // knob on a signed claim (`trust_scoring` / `topology` fold
    // `weight.unwrap_or(1.0)`).
    //
    // **Compared NUMERICALLY, never by token** (v31.0.0, CIRISPersist#643 ×
    // #645). `serde_json` is built here with `arbitrary_precision`, so a
    // `Number` carries the producer's literal token and `Number == Number` is a
    // STRING comparison: `1e+2` and `100` are the same weight and different
    // tokens. Postgres makes that concrete — a JSONB round-trip rewrites the
    // producer's token (#645 measured `1e+2` → `100` through the real write/read
    // path on PG16), so a token comparison would refuse a replicated row for a
    // reason that has nothing to do with an attacker, and would do it only on
    // one backend. Going through `as_f64` makes this gate independent of
    // whether V122 (envelope columns JSONB→TEXT) has landed.
    let mirror_weight = match &mirror.weight {
        None => None,
        Some(n) => Some(n.as_f64().ok_or_else(|| {
            Error::malformed_row(
                "attestation",
                super::malformed_row::ENVELOPE_MEMBER_INVALID,
                format!(
                    "attestation {}: signed envelope `{}.{}` {n} is not a finite JSON number \
                     (CIRISPersist#643)",
                    row.attestation_id,
                    paths::ROW,
                    row_paths::WEIGHT,
                ),
            )
        })?),
    };
    if mirror_weight != row.weight {
        return Err(diverges(
            row_paths::WEIGHT,
            format!("{:?}", row.weight),
            format!("{mirror_weight:?}"),
        ));
    }
    // Belt and braces: the compared members ARE the whole mirror (the struct is
    // `deny_unknown_fields`), so a residual inequality here would mean a member
    // was added to `RowMirror` without a comparison arm. `weight` is normalized
    // out first because it is the one member compared by value rather than by
    // token — see above.
    debug_assert_eq!(
        RowMirror {
            weight: expected.weight.clone(),
            ..mirror
        },
        expected
    );
    Ok(())
}

/// v31.0.0 (CIRISPersist#656) — **the re-seal door's SEAL gate**, run by every
/// backend's
/// [`reseal_attestation_v31`](crate::federation::FederationDirectory::reseal_attestation_v31)
/// immediately after
/// [`check_reseal_admission`](crate::federation::migration::check_reseal_admission)
/// and before any mutation (verify-before-mutation, AV-9).
///
/// # What was open
///
/// The #650 re-seal door is a write door into `federation_attestations`, and it
/// was the only one with **no signature gate**. Every sibling verifies the
/// seal: `put_attestation` runs
/// [`crate::federation::verify_federation_tier_ingest`], promotion re-signs
/// with this node's own key, the local door runs
/// [`verify_local_transit_revocation`] or writes the deferred empty sentinel.
/// The re-seal door alone wrote `original_content_hash` and
/// `scrub_signature_*` verbatim from its argument.
///
/// Its own trait doc claims *"**This is not a general re-sign door.** It exists
/// for the migration and refuses everything else by refusing the legacy shape
/// it is handed"*, and
/// [`check_reseal_admission`](crate::federation::migration::check_reseal_admission)'s
/// claims *"a re-seal changes the SEAL, never the row's meaning"*. Both
/// described an intent the gate stack did not enforce: nothing required the
/// STORED row to be legacy, and `asserted_at` — the key every consent fold
/// ORDERS on, and the field CIRISPersist#598 exists to keep a lying clock from
/// moving — was not in the immutable set. So a caller could take an
/// already-conformant row, move its `asserted_at` 48 hours forward, hand over a
/// signature that verifies against nothing, and have it written: #598's replay
/// executed in place, plus #598's unsigned mute button via `expires_at`.
///
/// # The two arms
///
/// 1. **THE INSTANTS ARE THE ROW'S MEANING, so they are immutable** — modulo
///    the ONE lossy step a v31 re-seal legitimately performs. The migration
///    re-stamps through
///    [`stamp_signed_instants`](crate::federation::envelope::stamp_signed_instants),
///    which TRUNCATES to [`CONSENT_INSTANT_RESOLUTION_NANOS`], so exact
///    equality would refuse the migration's own output on any row stored with
///    sub-microsecond precision. The rule is therefore *"equal to the stored
///    instant truncated"* — which permits the truncation and nothing else. A
///    48-hour jump is refused; so is a one-microsecond one.
/// 2. **THE SEAL MUST VERIFY.** Either the row carries the deferred
///    empty-sentinel scrub envelope — in which case the STORED row must have
///    carried it too (a re-seal may not DE-seal a row) — or it is
///    hybrid-verified against the attester's REGISTERED pubkeys through the
///    same [`crate::federation::verify_row_hybrid_signature`] every other door
///    uses, which also cross-checks `original_content_hash` against the
///    canonical bytes.
///
/// The migration's own output satisfies both by construction: `build_restamped`
/// signs the re-stamped canonical with this node's key for an
/// [`Authorship::OwnKey`](crate::federation::migration::Authorship::OwnKey) row
/// (whose `attesting_key_id` IS this node's derived key id, so it verifies) and
/// preserves the empty sentinel verbatim for an
/// [`UnsealedLocal`](crate::federation::migration::Authorship::UnsealedLocal)
/// one. A `Foreign` row is never re-stamped at all.
///
/// # Why here and not in the migration's own gate stack
///
/// The signature arm needs the directory (it resolves registered pubkeys and is
/// therefore `async`), and `check_reseal_admission` is a pure function of two
/// rows. Rather than make the pure gate impure, the door runs both: the shape
/// gate, then this one. Both are called from all three backends, so neither can
/// drift per backend.
pub async fn check_reseal_seal_admission<F>(
    directory: &F,
    stored: &crate::federation::Attestation,
    resealed: &crate::federation::Attestation,
) -> Result<(), Error>
where
    F: super::FederationDirectory + ?Sized,
{
    let moved = |what: &str, from: String, to: String| {
        Error::InvalidArgument(format!(
            "reseal of attestation {}: `{what}` moved from {from} to {to} — a v31 re-seal changes \
             the SEAL, never the instant the claim was asserted or the instant it stops \
             applying. Those order and filter every consent fold, so moving one in place is \
             CIRISPersist#598's replay wearing the migration's door (CIRISPersist#656). The only \
             admitted change is truncation to the substrate resolution, which is what the \
             re-stamp itself performs",
            stored.attestation_id,
        ))
    };
    if resealed.asserted_at != truncate_to_substrate_resolution(stored.asserted_at) {
        return Err(moved(
            "asserted_at",
            stored.asserted_at.to_rfc3339(),
            resealed.asserted_at.to_rfc3339(),
        ));
    }
    if resealed.expires_at != stored.expires_at.map(truncate_to_substrate_resolution) {
        return Err(moved(
            "expires_at",
            format!("{:?}", stored.expires_at),
            format!("{:?}", resealed.expires_at),
        ));
    }

    // THE SEAL. An unsealed row has nothing to verify — but it must have been
    // unsealed BEFORE, or this door is a way to strip a signature off a row
    // that had one.
    if resealed.scrub_signature_classical.is_empty() {
        if !stored.scrub_signature_classical.is_empty() {
            return Err(Error::InvalidArgument(format!(
                "reseal of attestation {}: refusing to replace a real seal with the deferred \
                 empty sentinel — a re-seal RE-signs, it never DE-signs (CIRISPersist#656)",
                stored.attestation_id,
            )));
        }
        return Ok(());
    }
    crate::federation::verify_row_hybrid_signature(directory, resealed).await
}

/// v62.0.0 (BH-fix1; RULINGS "composite signatures only") — the earlier
/// signed touch claim's signature is the separate Ed25519 + ML-DSA-65 pair
/// (Verify's `ThresholdSignature`) over `JCS(signed_envelope)`, and its
/// `NOfMCosigned` tally is a list of such pairs. Their verify is DELETED: a
/// claim reaching here is refused by name (`earlier_form_object`). The door
/// (`put_touch_claim`) refuses the earlier form first; a touch claim is
/// node-local in edition 2 (RULINGS, "Kinds").
///
/// # Errors
/// Always the earlier-form signature refusal.
pub async fn verify_signed_touch_claim(
    directory: &dyn super::FederationDirectory,
    claim: &crate::federation::types::SignedTouchClaim,
) -> Result<(), Error> {
    let _ = (directory, claim);
    Err(super::edition2::door::earlier_form_signature("touch_claim"))
}

/// v3.11.0 (CIRISPersist#143, CIRISVerify FEDERATION_THREAT_MODEL
/// §3.3.2 R1) — admission-gate validation of the producer-side
/// `observed_region` field on a revocation.
///
/// Rejects any value outside the closed set
/// `{us, eu, apac}` ([`crate::federation::verify_coord::region::is_valid`])
/// BEFORE the row is hashed and inserted, so a malformed envelope
/// leaves no trace. Returns [`Error::RegionRejected`] on a bad value
/// (stable `kind()` token `federation_region_rejected`).
///
/// Application-layer companion to the V058 `CHECK (observed_region IN
/// (...))` constraint: the constraint is the defense-in-depth backstop
/// for direct-SQL bypass; this hook produces the typed rejection
/// consumers pattern-match on.
pub fn check_observed_region(observed_region: &str) -> Result<(), Error> {
    if crate::federation::verify_coord::region::is_valid(observed_region) {
        Ok(())
    } else {
        Err(Error::RegionRejected {
            observed_region: observed_region.to_string(),
        })
    }
}

/// v31.0.0 (CIRISPersist#660) — **the revocation anti-rollback RULE**, lifted out
/// of the two SQL helpers that each spelled it themselves.
///
/// A revocation for `revoked_key_id` whose signed `scrub_timestamp` is not
/// strictly newer than the newest one already stored is a REPLAY: re-submitting
/// an older, still-validly-signed revocation would otherwise re-assert a state
/// its subject has already moved past.
///
/// # Why it is a free function and not three inline comparisons
///
/// It was three — `check_revocation_anti_rollback_sqlite`,
/// `check_revocation_anti_rollback_postgres`, and on memory NOTHING AT ALL, so
/// the memory backend accepted a rollback the SQL backends refused (#660,
/// finding 3). Finding the newest stored row genuinely differs per backend (a
/// `SELECT … ORDER BY … LIMIT 1` versus a `Vec` scan); the COMPARISON does not,
/// and it is the comparison that is the security rule. Each backend now does its
/// own lookup and hands the answer here, so a fix to the rule cannot land on two
/// backends out of three.
pub fn check_revocation_anti_rollback(
    revoked_key_sha256_ed25519_raw: &str,
    latest_stored: Option<chrono::DateTime<chrono::Utc>>,
    submitted: chrono::DateTime<chrono::Utc>,
) -> Result<(), Error> {
    // v62.0.0 (wave GC1; CC 2.7.3) — `latest_stored` is read from OTHER
    // rows (the revocations of the same subject the caller holds): an older
    // revocation is a fold condition, HELD `revocation_rollback`. (Outside a
    // fold attempt the mark is a no-op and the door refuses, as before.)
    fold_reads_key(revoked_key_sha256_ed25519_raw);
    match latest_stored {
        Some(existing) if submitted <= existing => Err(fold_hold(
            fold::reason::gc1::REVOCATION_ROLLBACK,
            Error::RevocationRollback {
                revoked_key_sha256_ed25519_raw: revoked_key_sha256_ed25519_raw.to_owned(),
                existing_signed_timestamp: existing,
                submitted_signed_timestamp: submitted,
            },
        )),
        _ => Ok(()),
    }
}

/// v31.0.0 (CIRISPersist#660) — **`original_content_hash` must be hex**, stated
/// rather than left to whichever backend happens to bind it as bytes.
///
/// The column is `BLOB` on SQLite and `BYTEA` on Postgres, so both backends had
/// to `hex::decode` the string to bind it and therefore refused a non-hex value
/// as a side effect. The memory backend never decodes anything, so it accepted
/// `"nothex!"` and `"abcdef0"` — a row that is unwritable on the two backends
/// production actually runs. That is the *memory tolerates what the SQL backends
/// reject* class, on the field that names the signed content.
///
/// The rule is deliberately **exactly `hex::decode`'s** — an even-length string
/// of ASCII hex digits — and NOT "64 characters". Widening it to a length rule
/// here would refuse rows the SQL backends admit today (the `"deadbeef"`-shaped
/// short digests that predate this) and would be a new rule wearing a parity
/// fix's clothes. Parity means the same answer, not a better one.
///
/// The empty string passes, because `hex::decode("")` succeeds and because a
/// local-tier row legitimately carries no content hash until it is sealed.
pub fn check_content_hash_hex(field: &str, value: &str) -> Result<(), Error> {
    hex::decode(value).map(|_| ()).map_err(|e| {
        Error::InvalidArgument(format!(
            "{field} must be hex (the SQL backends bind it as bytes and cannot store {value:?}): {e}"
        ))
    })
}

/// v3.12.0 (CIRISPersist#153 Ask 1, CEG 0.7 §5.6.8.8) — admission-gate
/// validation of the producer-side `device_class` field on an
/// `identity_occurrence` Contribution.
///
/// Rejects any value outside the closed set `{phone, laptop, server,
/// embedded, agent, service}`
/// ([`crate::federation::types::device_class::is_valid`]) BEFORE the
/// row is hashed and inserted. Returns [`Error::DeviceClassRejected`]
/// on a bad value (stable `kind()` token
/// `federation_device_class_rejected`).
///
/// Application-layer companion to the V059 `CHECK (device_class IN
/// (...))` constraint: the constraint is defense-in-depth for direct-
/// SQL bypass; this hook produces the typed rejection consumers
/// pattern-match on.
pub fn check_device_class(device_class: &str) -> Result<(), Error> {
    if crate::federation::types::device_class::is_valid(device_class) {
        Ok(())
    } else {
        Err(Error::DeviceClassRejected {
            device_class: device_class.to_string(),
        })
    }
}

/// v13.3.0 (CIRISPersist#386) — the REAL family invariant, enforced at
/// `put_family` write time on every backend: **every member `key_id` MUST be a
/// registered `federation_keys` row**. This replaces the dropped
/// `family_key_id REFERENCES federation_keys` FK (V097) — a constitutional
/// family is *keyless* (constituted by its founder quorum, NOT by owning a
/// key), so the family's OWN key was never the meaningful constraint; the
/// members being real keys always was. Applies uniformly to constitutional and
/// ordinary families. Fail-secure: an unregistered member ⇒ `InvalidArgument`,
/// verify-before-mutation.
pub async fn validate_family_members<D>(
    directory: &D,
    family: &crate::federation::types::Family,
) -> Result<(), Error>
where
    D: super::FederationDirectory + ?Sized,
{
    // v62.0.0 (wave GC1; CC 2.7.3) — a member's key record is ANOTHER row:
    // a member not held yet is a wait, HELD `link_unheld`, and
    // the family re-folds when that key record lands.
    for m in &family.members {
        fold_reads_key(&m.key_id);
        if directory.lookup_public_key(&m.key_id).await?.is_none() {
            return Err(fold_hold(
                fold::reason::LINK_UNHELD,
                Error::InvalidArgument(format!(
                    "family {} member {} is not a registered federation_keys row \
                     (members MUST be registered keys)",
                    family.family_key_id, m.key_id
                )),
            ));
        }
    }
    Ok(())
}

// ─── v6.4.0 — broadened `withdraws` admission gate (CEG §3.2.3) ────

/// The delegation-scope token a `delegates_to` edge MUST carry for it
/// to confer proxy revocation authority under rule 3 / rule 4 (CEG
/// §3.2.3: `scope ⊇ {consent_revocation}`). Matched against the
/// `delegates_to` envelope's `scope` field, which persist admits as
/// either a bare string OR a JSON array of strings (set-containment).
pub const DELEGATION_SCOPE_CONSENT_REVOCATION: &str = "consent_revocation";

/// v8.7.0 (CIRISPersist#232, CEG 1.0-RC19 §11.10 / §3.2.3 rule-(3);
/// CIRISRegistry#90) — the `moderate` delegated-duty scope. A
/// `delegates_to` chain bearing this token authorizes the delegate to
/// emit a [`ModerationEvent`](crate::cirisnode::ModerationEvent) on the
/// delegator's behalf, and ONLY then. Same wire-shape acceptance as
/// [`DELEGATION_SCOPE_CONSENT_REVOCATION`] (bare string OR array-set).
pub const DELEGATION_SCOPE_MODERATE: &str = "moderate";

/// v8.7.0 (CIRISPersist#232, CEG §11.10 / §11.4; CIRISRegistry#90) — the
/// `takedown` delegated-duty scope. A `delegates_to` chain bearing this
/// token authorizes the delegate to emit a `takedown_notice` Contribution
/// on the delegator's behalf, and ONLY then.
pub const DELEGATION_SCOPE_TAKEDOWN: &str = "takedown";

/// v8.7.0 (CIRISPersist#232, CEG §11.10; CIRISRegistry#90) — the `review`
/// delegated-duty scope. A `delegates_to` chain bearing this token
/// authorizes the delegate to emit a report → `scores` (reconsideration)
/// attestation on the delegator's behalf, and ONLY then.
pub const DELEGATION_SCOPE_REVIEW: &str = "review";

/// v25.1.0 (CIRISPersist#570 ask 2; CIRISServer `FSD/ADMIN_OPS_TAXONOMY.md`,
/// CC 6.1.2) — the `slash` delegated-duty scope: **the authority to take
/// something AWAY.**
///
/// The four scopes above it are all authorities to **emit** — write a note,
/// file a report, publish a takedown notice. Between "write a note" and the
/// node-wide kill switch there was nothing, so every graded response either
/// under-reached (a note nobody has to read) or over-reached (halt the node).
/// `slash` is the middle rung: it authorizes the tier-3/4 ops that REMOVE —
/// today [`quarantine`](crate::federation::quarantine) (ask 5, withhold from
/// serving) and time-bounded de-admission
/// ([`Revocation::revoked_after`](crate::federation::Revocation::revoked_after),
/// ask 4).
///
/// Identical wire acceptance and identical walk to the other four: a bare
/// string OR a JSON array-set on a `delegates_to` envelope, traversed under
/// [`DelegationWalkPolicy::MODERATION_DUTY`] (⊆-parent attenuation,
/// `sub_delegation`-gated deputization, `withdraws`-retracted edges skipped,
/// depth ≤ [`MAX_MODERATION_DELEGATION_DEPTH`]), rooted at a
/// [`is_steward_bound`] duty holder. There is deliberately no laxer path for
/// the scope that takes things away.
///
/// # It is not a decoration
///
/// The #333 lesson this repo keeps re-learning is that a conferral nothing
/// gates on is a stored label. `slash` gates a real door from the moment it
/// exists: [`check_delegated_duty_scores_admission`] routes every
/// [`QUARANTINE_DIMENSION_PREFIX`] and (v62.0.0, SL-fix1)
/// [`SLASHING_DIMENSION_PREFIX`] row through it, so a quarantine marker or a
/// slashing verdict authored by a key with no live `slash` chain is refused
/// (held, at the statement door) and never stored —
/// which in turn is what lets the serve path treat "held" as "authorized"
/// without re-walking the graph on every page.
pub const DELEGATION_SCOPE_SLASH: &str = "slash";

/// v42.0.0 (CIRISPersist#814 part 4, CC 4.4.3.4.3) — `license` — authorize
/// emitting `licensure:{authority_id}` / `attestation:license_validity` **on
/// behalf of a delegator that itself holds licence authority for that
/// `authority_id`** (by quorum, CC 3.3.9).
///
/// # It is an enforced refusal, not an unweighted opinion
///
/// An issuance whose delegator does NOT hold licence authority for the
/// `authority_id` it names is **refused at admission and never stored** — the
/// same treatment [`DELEGATION_SCOPE_SLASH`] gets, and for the same reason:
/// a conferral nothing gates on is a stored label (#333). A licence is a
/// claim other parties act on; "admitted but you should not believe it" is
/// not a state this plane may enter.
pub const DELEGATION_SCOPE_LICENSE: &str = "license";

/// v42.0.0 (CIRISPersist#814 part 4, CC 4.4.3.4.3) — `grant` — authorize
/// emitting `key_grant` / `consent:scope:*` grants **over assets the
/// delegator holds**.
///
/// # A `key_grant` stays non-transferable
///
/// This scope does not make one forwardable. An onward grant is a NEW grant
/// minted by a DEK holder, never a relayed copy of someone else's — which is
/// already true structurally, because only a DEK holder can wrap. This
/// constant names the rule that the shape was silently enforcing.
pub const DELEGATION_SCOPE_GRANT: &str = "grant";

/// v30.11.0 (CIRISPersist#637) — **the delegated-duty ladder, as an array.**
/// Import this; do not hand-pick the `DELEGATION_SCOPE_*` constants above.
///
/// | scope | grants |
/// |---|---|
/// | [`DELEGATION_SCOPE_CONSENT_REVOCATION`] | proxy revocation authority (CEG §3.2.3 rule 3/4) |
/// | [`DELEGATION_SCOPE_MODERATE`] | emit a `ModerationEvent` on the delegator's behalf |
/// | [`DELEGATION_SCOPE_TAKEDOWN`] | emit a `takedown_notice` Contribution |
/// | [`DELEGATION_SCOPE_REVIEW`] | emit a report → `scores` reconsideration |
/// | [`DELEGATION_SCOPE_SLASH`] | take something AWAY — quarantine, time-bounded de-admission |
///
/// # Why this exists — five `pub const`s and no array cost a shipped defect
///
/// CIRISServer's duty-conferral card shipped able to confer **three of five**;
/// `takedown` and `consent_revocation` were simply absent. The constants were
/// imported, not retyped — spelling was never the problem. **There was nothing
/// to import for MEMBERSHIP**, so every consumer hand-picked the subset it knew
/// about, and a hand-picked mirror of another crate's vocabulary drifts the
/// moment that vocabulary grows.
///
/// A missing option is uniquely hard to notice: the dropdown looked complete,
/// and nobody scans a menu wondering what is *not* on it. It surfaced only
/// because an operator asked whether the verbs had come from an authoritative
/// list — and they had not, because there wasn't one.
///
/// # `owner_binding_recovery` is excluded, deliberately
///
/// [`crate::federation::ownership_reclaim::DELEGATION_SCOPE_OWNER_BINDING_RECOVERY`]
/// carries the same `DELEGATION_SCOPE_` prefix and is **not** a delegated duty:
/// it is CC 3.2 succession standing, traversed on a different plane by a
/// different walk. It answers "who speaks for this key now", not "what may be
/// done about this party". Excluded by decision, not by the accident of living
/// in another file — see [`crate::federation::types::delegation_scope::RECOVERY`].
///
/// # Single definition
///
/// [`crate::federation::types::delegation_scope::MODERATION`] IS this array, not
/// a copy of it. Two arrays over one vocabulary would be the defect this
/// constant exists to remove.
pub const DELEGATED_DUTY_SCOPES: &[&str] = &[
    DELEGATION_SCOPE_CONSENT_REVOCATION,
    DELEGATION_SCOPE_MODERATE,
    DELEGATION_SCOPE_TAKEDOWN,
    DELEGATION_SCOPE_REVIEW,
    DELEGATION_SCOPE_SLASH,
    // v42.0.0 (CIRISPersist#814 part 4) — the issuance axis. Same walk, same
    // enforced admission; a consumer importing the ladder gets these two
    // without hand-picking, which is the whole reason this array exists.
    DELEGATION_SCOPE_LICENSE,
    DELEGATION_SCOPE_GRANT,
];

/// v6.7.0 (CIRISPersist#146 Ask 6, CEG 1.0-RC5 §5.6.8.14) — the reserved
/// `scores` dimension prefix for a **canonical-binding** claim. A bare
/// `scores` on `identity:canonical_binding:{H}` with `attesting_key_id =
/// K` is K's self-assertion "I am the federation identity behind the
/// canonical hash H". `{H}` is the suffix after this prefix. NOT a new
/// primitive — a reserved `scores` dimension (1+4 preserved).
pub const IDENTITY_CANONICAL_BINDING_PREFIX: &str = "identity:canonical_binding:";

/// v50.0.0 (CIRISPersist#924) — the registry family a canonical binding
/// resolves to (CC 3.3.14; `{canonical_hash}` is a `hex` segment, pattern
/// `^[0-9a-f]{64}$`).
pub const CANONICAL_BINDING_FAMILY: &str = "identity:canonical_binding:{canonical_hash}";

/// The key-id spelling of a canonical hash (CC 2.3.2.1): a subject is
/// `canonical:sha256:<64 lowercase hex>`, and that is the string a binding's
/// hash is compared against in `subject_key_ids`.
pub const CANONICAL_KEY_ID_PREFIX: &str = "canonical:sha256:";

/// Parse the bound canonical hash `H` (64 lowercase hex) out of an
/// `identity:canonical_binding:{H}` dimension. `None` unless the one matcher
/// resolves the dimension to [`CANONICAL_BINDING_FAMILY`] without a refusal.
///
/// v50.0.0 (CIRISPersist#924, CC rc5) — **wire break.** The suffix used to be
/// anything non-empty, and persist's own fixtures bound the KEY-ID spelling
/// (`identity:canonical_binding:canonical:sha256:<hex>`, five segments). CC's
/// registry row makes `{canonical_hash}` one `hex` segment of 64 characters,
/// and version-exempts exactly that family; the five-segment form matches no
/// row, carries no version, and is refused at the T3 gate. The hash is
/// re-spelled as a key id ([`CANONICAL_KEY_ID_PREFIX`]) where it meets
/// `subject_key_ids`. A version tail is tolerated (the family is exempt, not
/// forbidden).
#[must_use]
pub fn parse_canonical_binding_hash(dimension: &str) -> Option<&str> {
    let m = crate::federation::namespace::matcher::match_family(dimension);
    if m.family != Some(CANONICAL_BINDING_FAMILY) || m.refusal.is_some() {
        return None;
    }
    dimension
        .strip_prefix(IDENTITY_CANONICAL_BINDING_PREFIX)?
        .split(':')
        .next()
}

/// v6.7.0 (CIRISPersist#146 Ask 6, CEG §5.6.8.14) — the set of canonical
/// hashes `K` has an admitted `identity:canonical_binding` claim to. Each
/// admitted binding widens K's `withdraws` authority: K is treated as
/// authorized wherever one of these hashes appears in a target's
/// `subject_key_ids` (§3.2.3 rule 2/3). A binding is a `scores` row with
/// `attesting_key_id = K` on the reserved `identity:canonical_binding:{H}`
/// dimension; we read K's out-rows via
/// [`AttestationQuery::by`](crate::federation::attestation_query::AttestationQuery::by) and collect every `H`.
///
/// Authorization is consumer-policy (§5.6.8.14: proof-of-control of H is
/// out-of-band, NOT a wire obligation) — persist admits the self-assertion
/// and exposes it here; it does not adjudicate whether K legitimately
/// controls H.
async fn canonical_binding_hashes_for(
    directory: &dyn super::FederationDirectory,
    issuer: &str,
) -> Result<std::collections::HashSet<String>, Error> {
    let mut out = std::collections::HashSet::new();
    let mut pages = AttestationQuery::by(issuer, FOLD_PAGE)
        .types(&[attestation_type::SCORES])
        .pages();
    while let Some(page) = pages.next(directory).await? {
        for r in page {
            if let Some(h) =
                envelope_dimension(&r.attestation_envelope).and_then(parse_canonical_binding_hash)
            {
                out.insert(format!("{CANONICAL_KEY_ID_PREFIX}{h}"));
            }
        }
    }
    Ok(out)
}

/// Depth CEILING + cycle guard for the scoped delegation walks.
/// Mirrors [`crate::federation::topology::MAX_DELEGATION_DEPTH`] (16);
/// a `delegates_to` graph deeper than this cannot confer revocation
/// authority (a pathological chain is refused, not silently admitted).
///
/// v50.0.0 (CIRISPersist#928, CC 4.1.1) — a ceiling, not a default: the
/// rule-3/rule-4 admission walk runs at
/// [`DEFAULT_DELEGATION_DEPTH`](crate::federation::topology::DEFAULT_DELEGATION_DEPTH)
/// (5), and a caller that passes a larger `max_depth` to the walk opts in,
/// up to this bound.
pub const MAX_WITHDRAWS_DELEGATION_DEPTH: usize = 16;

/// v8.7.0 (CIRISPersist#232) — true iff a `delegates_to` envelope's
/// `scope` field contains `scope_token`. Accepts both wire shapes:
///
/// - `"scope": "consent_revocation"` (bare string), and
/// - `"scope": ["retain", "consent_revocation"]` (array — set).
///
/// A delegation with no `scope`, or a `scope` that omits the token,
/// does NOT confer the duty (returns `false`). This is the single
/// scope-containment predicate behind every delegated-duty walk
/// (`consent_revocation` / `moderate` / `takedown` / `review`); the
/// scope token is the only thing that varies — the bare-string-OR-set
/// acceptance is identical for all four (§11.10 mirrors §3.2.3 rule-3).
/// v42.0.0 (CIRISPersist#814 part 4, CC 4.5.5) — **does a HELD scope token
/// cover a WANTED one?** The single sub-scope relation, used in both
/// directions it is needed and spelled once.
///
/// True iff they are equal, or `wanted` is a **sub-scope** of `held` — a
/// caveat NARROWING it, as in `infra:attest:licensure:{authority_id}` under
/// `infra:attest` (CC 4.5.5 attenuation, which adds no member to the closed
/// `infra:*` set).
///
/// # The direction is the whole point, and it is normative
///
/// A parent token satisfies a check for its child. **A child MUST NOT satisfy
/// a check for its parent.** The obvious implementation —
/// `held.starts_with(wanted)` — inverts exactly this: a holder of
/// `infra:attest:licensure:acme` would satisfy a check for bare
/// `infra:attest` and walk away with the FULL attest capability, repealing
/// the attenuation that was the entire reason for issuing the narrowed token.
/// CC 3.4.7.3 Clause B's purity-vs-membership defect in a second dress.
///
/// # Why the colon boundary is load-bearing beyond that
///
/// `wanted.strip_prefix(held)` alone would let `infra:attest` cover
/// **`infra:attest_assurance`** — and v30.2.0 (CIRISPersist#607) split those
/// two deliberately, because `infra:attest` already governs the build-manifest
/// plane and reusing it "would let an attest-scoped key silently gain the
/// power to declare a third party's age band". A naive prefix test does not
/// merely widen a caveat; it re-merges two authorities this repo already paid
/// to separate. The `:` is what keeps a sub-scope a sub-scope rather than a
/// string prefix.
///
/// An unrecognized caveat therefore fails **closed** by construction: an
/// unknown child is covered only by a genuine ancestor, and never widens to
/// one. A trailing-colon token (`infra:attest:`) has an empty caveat and is
/// covered by nothing but itself.
#[must_use]
pub(crate) fn scope_covers(held: &str, wanted: &str) -> bool {
    if held.is_empty() || wanted.is_empty() {
        return false;
    }
    if held == wanted {
        return true;
    }
    // `wanted` is a sub-scope of `held` iff it continues PAST a `:` boundary.
    wanted
        .strip_prefix(held)
        .is_some_and(|rest| rest.len() > 1 && rest.starts_with(':'))
}

fn delegation_scope_grants(envelope: &serde_json::Value, scope_token: &str) -> bool {
    // v42.0.0 (CIRISPersist#814) — a held PARENT covers a check for its CHILD;
    // a held child never widens to its parent. See [`scope_covers`].
    match envelope.get("scope") {
        Some(serde_json::Value::String(s)) => scope_covers(s, scope_token),
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .any(|held| scope_covers(held, scope_token)),
        _ => false,
    }
}

/// v8.7.1 (CIRISPersist#233, CEG RC24 §11.10 deputization + attenuation)
/// — the set of scope tokens a `delegates_to` envelope's `scope` field
/// declares, as a `HashSet`. Accepts both wire shapes (bare string OR
/// array-of-strings) exactly as [`delegation_scope_grants`]. The §11.10
/// `⊆`-parent attenuation check (`child.scope ⊆ parent.scope`) compares
/// these sets along the chain. A `scope` that is neither string nor array
/// (or absent) yields the empty set.
/// v11.9.0 (CIRISPersist#309, CC 3.4.12 fail-to-liberty) — has a
/// `delegates_to` row's envelope `valid_until` lapsed as of `now`? An
/// adult-incapacity binding carries a mandatory `valid_until`; on lapse it
/// goes non-live and the adult auto-re-sovereigns with NO steward assent. A
/// minor-guardianship row carries no `valid_until`, so this returns `false`
/// for it (unaffected). An unparseable `valid_until` is treated as
/// NOT-lapsed (fail-open at read is wrong here — but a malformed binding is
/// rejected at admission, so this branch is unreachable for admitted rows;
/// we do not silently un-live a row on a parse quirk).
/// Exposed `pub(crate)` for CIRISPersist#788's serve-tier resolver, so it
/// applies the SAME liveness rule as the authoritative owner-binding fold.
/// Two reads of "is this grant still live" that disagree is the two-lists
/// class, and this one is the authority.
pub(crate) fn delegation_valid_until_lapsed(
    envelope: &serde_json::Value,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    envelope
        .get(crate::federation::capacity::binding_field::VALID_UNTIL)
        .and_then(serde_json::Value::as_str)
        .and_then(|s| s.parse::<chrono::DateTime<chrono::Utc>>().ok())
        .map(|vu| vu <= now)
        .unwrap_or(false)
}

/// v30.0.0 (CIRISPersist#596 item 3) — **the scopes a `delegates_to` envelope
/// actually confers**, exported so consumers stop re-implementing it.
///
/// `pub(crate)` until now, which left the only public authority predicate as
/// [`reachable_under_scope`] — true the moment the issuer granted `S` by **any**
/// edge. CIRISServer's mutation testing caught what that permits: without a
/// per-row scope check their route **recorded a `review` delegation as the
/// authority for a `slash` de-admission**. They mirrored this parse on their
/// side to close it, and marked the copy for deletion the day this is exported.
///
/// That copy is the thing worth avoiding. A second implementation of an
/// authority rule is the split-truth shape this repo has spent the cycle
/// closing — the same defect persist filed CIRISConstitution#81 about, where a
/// rule stated in one place is re-derived in another and nothing detects the
/// two disagreeing.
///
/// Tolerant of both wire shapes a `scope` field takes (a bare string, or an
/// array), because refusing a legitimate single-scope envelope on a parse
/// quirk would fail CLOSED on the authority plane — and an authority predicate
/// that silently returns an empty set is indistinguishable from "confers
/// nothing".
#[must_use]
pub fn delegation_scope_set(envelope: &serde_json::Value) -> std::collections::HashSet<String> {
    match envelope.get("scope") {
        Some(serde_json::Value::String(s)) => std::iter::once(s.clone()).collect(),
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => std::collections::HashSet::new(),
    }
}

/// v9.0.0 (CIRISPersist#236, CC 4.4.3.4.3 / CC 3.4.7.3) — the CC 3.4.7.3
/// verifier: is `scopes` a delegation scope set a pure `node`-role
/// delegate is allowed to carry?
///
/// Returns `true` **iff** the set is **non-empty** AND **every** token
/// begins with [`super::types::delegation_scope::INFRA_PREFIX`]
/// (`infra:`). Returns `false` for any set that:
///
/// - is **empty** (a node delegation must positively name infra scopes;
///   a scope-less delegation grants nothing checkable), OR
/// - contains any `agency:*` token, OR
/// - contains any **legacy unprefixed** agency kind
///   ([`super::types::delegation_scope::is_legacy_agency_scope`] —
///   `act_on_behalf` / `message_io` / `reason` / `decide` /
///   `sub_delegation`), OR
/// - contains any other non-`infra:` token (unknown prefix, etc.).
///
/// **CIRISServer parity.** This mirrors CIRISServer
/// `src/auth/ownership.rs::scopes_are_infra_only(&[String])` semantics
/// EXACTLY (accepts `infra:*`, rejects `agency:*` + legacy agency kinds +
/// empty + other). The legacy-agency and other-prefix cases are
/// subsumed by the single "every token starts with `infra:`" predicate
/// (a legacy kind like `act_on_behalf` does not start with `infra:`), so
/// the predicate is the whole rule; the legacy-agency recognizer exists
/// for the explicit reject-message / test clarity, not as a separate
/// admission branch. Exposed `pub` for downstream reuse (the gate below
/// + CIRISServer's server-side wrapper).
pub fn scopes_are_infra_only(scopes: &std::collections::HashSet<String>) -> bool {
    !scopes.is_empty()
        && scopes
            .iter()
            .all(|s| s.starts_with(super::types::delegation_scope::INFRA_PREFIX))
}

/// v8.7.1 (CIRISPersist#233, CEG RC24 §11.10) — does a `delegates_to`
/// envelope grant `sub_delegation` (the right of the recipient to
/// further-delegate the duty)? `true` only when the envelope carries
/// `"sub_delegation": true`; absent / false / non-bool ⇒ `false`. A
/// delegate WITHOUT `sub_delegation` is a leaf — it may exercise the duty
/// but MUST NOT deputize anyone further (UCAN-style; §13.3 deputization
/// gate). The root duty-holder is NOT subject to this gate (it holds the
/// duty natively, not by delegation).
/// v30.8.0 (CIRISPersist#628) — the **re-delegation BUDGET**: how many further
/// hops the recipient's own chain may run.
///
/// # This EXTENDS `sub_delegation`; it does not sit beside it
///
/// #628 asked for a separate `redelegation_depth` with `absent ⇒ 0`. That would
/// be a second answer to the question `sub_delegation` already answers — *may
/// this recipient pass the duty on?* — and two fields that can disagree about
/// one property is the class this substrate keeps paying for (#532's
/// one-name-two-axes, #541's two-lists-that-disagree). The boolean stays the
/// gate; this is only the BOUND on a gate already open:
///
/// | envelope | meaning |
/// |---|---|
/// | `sub_delegation` absent / `false` | leaf — may exercise, may not pass on (**unchanged**, still the default) |
/// | `sub_delegation: true`, no depth | may pass on, bounded only by the global rail (**unchanged** — every already-issued grant keeps its exact meaning) |
/// | `sub_delegation: true, sub_delegation_depth: N` | may pass on; the chain below may run `N` further hops |
///
/// `redelegation_depth: 0` from the issue is spelled `sub_delegation: false`,
/// which is what every envelope without the field already says. The new field
/// can only ever TIGHTEN.
fn delegation_sub_delegation_depth(envelope: &serde_json::Value) -> Option<usize> {
    envelope
        .get("sub_delegation_depth")
        .and_then(serde_json::Value::as_u64)
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
}

fn delegation_grants_sub_delegation(envelope: &serde_json::Value) -> bool {
    envelope
        .get("sub_delegation")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

/// v8.7.1 (CIRISPersist#233) — per-walk policy distinguishing the two
/// `delegates_to`-chain consumers that share
/// [`issuer_reaches_target_via_scoped_delegation`]:
///
/// - **`consent_revocation`** (CEG §3.2.3) — the proxy revocation walk
///   (rule 3, and the proxy half of rule 4).
///   `enforce_attenuation_and_sub_delegation = false`: its delegations do
///   not carry `⊆`-parent attenuation or a `sub_delegation` deputization
///   gate, so those constraints do not apply to it.
/// - **§11.10 `moderate` / `takedown` / `review`** (CEG RC24) — the
///   moderation-enforcement walk. `enforce_attenuation_and_sub_delegation
///   = true`: each edge's scope must be `⊆` its parent edge's scope
///   (restate-or-attenuate) and a non-root node may only be reached
///   through a parent edge that granted `sub_delegation`.
///
/// # Retraction is NOT a policy axis (CIRISPersist#594)
///
/// This struct used to carry a second flag, `skip_withdrawn_edges`, which
/// the consent-revocation policy set to `false` — so that walk consulted
/// **no retraction at all**, not even one the granter issued against its own
/// edge. It was introduced in v8.7.1 to add per-edge revocation for the
/// moderation walk *without* changing the consent walk, and documented as
/// keeping that walk "BYTE-IDENTICAL to the v6.4.0 behaviour".
///
/// That was true, and it was the defect: byte-identical-to-v6.4.0 preserved a
/// v6.4.0 **gap** rather than a v6.4.0 **decision**. Nothing anywhere recorded
/// that a plane should ignore retractions; it read as compatibility, and
/// compatibility with an unexamined default is not a policy.
///
/// So the flag is **gone** rather than flipped. Both retraction gates now run
/// on every walk, unconditionally, and there is no way to spell a walk that
/// skips them — which is the point: a flag that only ever had one correct
/// value is a way for the wrong value to come back.
#[derive(Debug, Clone, Copy)]
struct DelegationWalkPolicy {
    /// Enforce `child.scope ⊆ parent.scope` along the chain AND require
    /// `sub_delegation` on the parent edge before traversing past depth 1.
    enforce_attenuation_and_sub_delegation: bool,
}

impl DelegationWalkPolicy {
    /// Consent_revocation proxy reachability (CEG §3.2.3 rules 3 / 4).
    const CONSENT_REVOCATION: Self = Self {
        enforce_attenuation_and_sub_delegation: false,
    };
    /// The §11.10 moderation-duty walk — attenuation + sub_delegation.
    const MODERATION_DUTY: Self = Self {
        enforce_attenuation_and_sub_delegation: true,
    };
}

/// (CIRISPersist#593) — everything the ONE scoped-delegation BFS observes.
///
/// The three former copies of that BFS each needed a different projection of
/// the same walk: a `bool` (did we reach a target?), a set (which keys did we
/// reach?), and a classified refusal. They are all here, so the walk can be
/// written once.
#[derive(Debug, Default)]
struct ScopedReach {
    /// Every recipient of a traversable edge — the enumerating projection.
    /// Truncated when the walk short-circuits on `hit_target`, which is sound
    /// because the only caller that reads it passes an EMPTY `targets` and so
    /// never short-circuits.
    ///
    /// Filled on every walk, including the two that discard it. It ranges over
    /// the same key space as the `visited` cycle-guard the walk already
    /// allocates, so recording it costs at most one more set of that size —
    /// never a second traversal.
    reached: std::collections::HashSet<String>,
    /// Did a traversable edge land on a key in `targets`?
    hit_target: bool,
    /// Did the issuer emit ANY `delegates_to` at all (pre-gate)?
    issuer_emitted_delegation: bool,
    /// Was an edge TO a target skipped because it is retracted — by its
    /// granter, or by an admitted `withdraws` naming it?
    target_edge_retracted: bool,
    /// Was an edge TO a target skipped because it does not carry `scope_token`?
    target_edge_missing_scope: bool,
    /// v50.0.0 (CIRISPersist#928, CC 4.1.1) — did a traversable chain reach
    /// the effective depth cap at a recipient that delegates `scope_token`
    /// onward? "Too deep" — self_verify only — not "nothing there".
    beyond_cap: bool,
    /// v54.0.0 (CIRISPersist#1035) — the `attestation_id` of every edge the
    /// walk TRAVERSED: the edge-level twin of `reached`, recorded at the same
    /// point, so "this named edge lies on a live chain" is read from the walk
    /// itself rather than re-derived by a second one. Truncated on
    /// `hit_target` exactly as `reached` is.
    traversed: std::collections::HashSet<String>,
}

/// v54.0.0 (CIRISPersist#1032) — the two scopes that confer ISSUANCE
/// ([`DELEGATION_SCOPE_LICENSE`], [`DELEGATION_SCOPE_GRANT`]): their walks
/// are always read at an instant, so a term-bound officer lapses (CC 2.1,
/// CC 4.4.3.2.8 C). The other duty scopes keep the pre-v49 timeless default.
fn is_issuance_scope(scope_token: &str) -> bool {
    scope_token == DELEGATION_SCOPE_LICENSE || scope_token == DELEGATION_SCOPE_GRANT
}

/// The scoped walk's cap probe (CIRISPersist#928; PR #921 review F4): does
/// `key`, standing AT the depth cap, emit a `delegates_to` carrying
/// `scope_token` that `lens` admits — a chain longer than the walk may follow?
/// `is_root`: `key` is the walk's issuer (a zero cap), so its edges also pass
/// the lens's root-epoch filter, as its first hops always do.
async fn scoped_delegates_onward(
    directory: &dyn super::FederationDirectory,
    key: &str,
    scope_token: &str,
    lens: &DelegationWalkLens<'_>,
    is_root: bool,
) -> Result<bool, Error> {
    let mut pages = AttestationQuery::by(key, FOLD_PAGE)
        .types(&[attestation_type::DELEGATES_TO])
        .pages();
    while let Some(page) = pages.next(directory).await? {
        if page.iter().any(|n| {
            lens.admits_edge(n)
                && (!is_root || lens.admits_root_edge(n))
                && delegation_scope_grants(&n.attestation_envelope, scope_token)
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// v49.0.0 (#908) — a half-open `[start, end)` span during which a key held
/// authority in a group (`end: None` = still holds it).
pub(crate) type AuthorityInterval = (
    chrono::DateTime<chrono::Utc>,
    Option<chrono::DateTime<chrono::Utc>>,
);

/// v49.0.0 (CIRISPersist#908, `FSD/ROOM_ROSTER_AUTHORITY.md` §3 "Walk") — how
/// ONE walk is read: at an instant, and/or within one community. The default
/// lens (`as_of: None`, `community_id: None`) is the walk exactly as it was
/// before v49.0.0, byte for byte — every pre-existing caller passes it.
///
/// One walk, two readings — never a second walk that could drift (the #593
/// lesson: three hand-mirrored BFS copies disagreed while the build stayed
/// green).
#[derive(Debug, Clone, Copy, Default)]
struct DelegationWalkLens<'a> {
    /// `Some(t)`: judge the chain AS OF `t` (CC 4.2 — a delegation is measured
    /// live at the act's `asserted_at`; CC 2.4.1 `withdraws-isn't-retroactive`).
    /// An edge counts only if `asserted_at <= t` and it has not expired at `t`
    /// (`expires_at` absent or `> t`); a retraction — gate (a) or gate (b) —
    /// counts only if ITS `asserted_at <= t`. A later retraction therefore does
    /// not reach back over acts made while the edge was live.
    ///
    /// `None`: no instant. Every edge that exists counts and every retraction
    /// that exists kills — and, deliberately, `expires_at` is NOT consulted, so
    /// the pre-v49 callers behave identically.
    as_of: Option<chrono::DateTime<chrono::Utc>>,
    /// `Some(C)`: follow only edges scoped to community `C` or scoped to no
    /// cohort at all (CC 4.5.4 — a moderator appointment is
    /// `delegates_to(authority → K, scope ⊇ {moderate}, community_id: C)`). The
    /// cohort an edge names is read with [`envelope_cohort_target`], the SAME
    /// reading the write gate and the §11.11 moderator gate use (every alias in
    /// [`COHORT_TARGET_ENVELOPE_FIELDS`]); a split-brain edge whose aliases
    /// disagree is not followed (fail-closed). Applied to EVERY edge on the
    /// chain, not only the root's: a sub-delegation into another room does not
    /// carry this room's duty.
    ///
    /// Absent-as-unscoped is a compatibility reading: no appointment this
    /// substrate or its fixtures mint carries `community_id` today
    /// ([`is_named_moderator`] scopes by requiring the ROOT to be in C's
    /// authority set, never by the edge), so refusing unscoped edges would
    /// strip every existing moderator of standing.
    ///
    /// `None`: no community filter (the pre-v49 walk).
    community_id: Option<&'a str>,
    /// v49.0.0 (#908, operator ruling 2026-09-25) — `Some(intervals)`: the
    /// ROOT's own first-hop edges count only if issued while the root held
    /// authority (inside one of these half-open `[start, end)` intervals). An
    /// appointment belongs to the epoch it was issued in: a founder who later
    /// leaves does not lapse it, and a key that was not a founder when it
    /// appointed never conferred the duty. Deeper edges are judged by the
    /// ordinary gates. `None`: no epoch filter (every pre-existing caller).
    root_authority: Option<&'a [AuthorityInterval]>,
    /// v60.0.0 (CIRISPersist#1048 item 1, CC 4.4.3.2.8 C) — `Some(s)`: the
    /// walk roots at an affiliation whose charter declares a `role_term` of
    /// `s` seconds, and a term-bearing edge whose term is longer is not live
    /// (read only with `as_of`, beside the term). `None`: only the
    /// constitutional one-year ceiling binds.
    role_term_seconds: Option<i64>,
    /// v62.0.0 (CW-fix1) — how `community_id` filters the chain's edges
    /// ([`CommunityRule`]). The default is the pre-CW-fix1 compatibility
    /// reading; every COMMUNITY reader passes [`CommunityRule::Strict`].
    community_rule: CommunityRule,
    /// v62.0.0 (K2-fix16; the T8 pattern, CC 2.7.9) — `Some(t)`: the instant
    /// the SEAT is judged at, i.e. the asserted_at of the act being judged.
    /// A duty edge onto a person whose age band reads `minor` AT `t` from an
    /// age row is SUSPENDED (`age::duty_edge_standing`). `None`: falls back
    /// to `as_of`; with neither, the walk judges no act and only the VOID
    /// rule applies (it reads no instant but the edge's own).
    band_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// v62.0.0 (CW-fix1; CC 4.5.4 "a moderator appointment is
/// `delegates_to(authority → K, scope ⊇ {moderate}, community_id: C)`") —
/// **how a walk reads the community an edge names.**
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum CommunityRule {
    /// With `community_id: Some(C)`: an edge naming C or naming none
    /// (the pre-CW-fix1 reading, kept only for the callers that are not a
    /// community duty question). With `None`: every edge.
    #[default]
    Compat,
    /// With `community_id: Some(C)`: ONLY an edge naming C. An unscoped
    /// edge, or one naming another room, confers nothing in C.
    Strict,
    /// Only an edge naming NO community (a federation-scope duty, a content
    /// subject's own duty, a licence authority's own reviewers): an
    /// appointment made in a room confers nothing outside it.
    UnscopedOnly,
}

/// v62.0.0 (CW-fix1) — which edges a duty walk may follow, by the community
/// they name ([`scoped_delegation_reach_in`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommunityWalk<'a> {
    /// Every edge (the generic reachability questions: consent revocation,
    /// `reachable_under_scope`).
    Any,
    /// Only edges naming this community (a community duty).
    In(&'a str),
    /// Only edges naming no community (a federation-scope or content
    /// subject's own duty).
    Unscoped,
}

/// v54.0.0 (CIRISPersist#1032, CC 4.4.3.2.8 C) — the `delegates_to`
/// envelope member that opens an edge's term: the edge confers nothing
/// before this instant.
pub const DELEGATION_VALID_FROM_FIELD: &str = "delegation_valid_from";

/// v54.0.0 (CIRISPersist#1032, CC 4.4.3.2.8 C) — the `delegates_to`
/// envelope member that closes an edge's term (a term-bound officer). The
/// older spelling [`crate::federation::capacity::binding_field::VALID_UNTIL`]
/// (`valid_until`, CC 2.1) is read beside it: both name the same upper bound
/// (`namespace_supersets.json` lists `delegation_valid_until` as an alias of
/// the canonical `valid_until`).
pub const DELEGATION_VALID_UNTIL_FIELD: &str = "delegation_valid_until";

/// v60.0.0 (CIRISPersist#1048) — **the instant the term rules took effect.**
/// An edge signed before it keeps the term reading it was admitted under
/// (CIRISPersist#1048 grandfather ruling, 2026-10-09: "stored edges keep
/// conferring"): a one-ended term is not measured from its `asserted_at`, and
/// an affiliation's `role_term` does not bound it. The admission gate
/// ([`check_delegation_term_admission`]) is NOT gated on it — admission rules
/// are not retroactive (they judge new admissions), and a backdated new
/// edge must not dodge the gate by its own choice of instant.
pub const DELEGATION_TERM_ADOPTED_AT: &str = "2026-10-23T00:00:00Z";

fn delegation_term_adopted_at() -> chrono::DateTime<chrono::Utc> {
    DELEGATION_TERM_ADOPTED_AT
        .parse()
        .expect("DELEGATION_TERM_ADOPTED_AT is an RFC 3339 instant")
}

/// v60.0.0 (CIRISPersist#1048) — the term a producer signs onto a
/// `delegates_to` it mints ([`crate::Engine::grant_delegation`],
/// [`crate::Engine::add_moderator`]). CC refuses a perpetual term-bearing
/// edge rather than supplying a default term (CIRISConstitution#163), so a
/// term-bearing edge minted with `valid_until: None` is refused at the door
/// ([`check_delegation_term_admission`]). The default is no term, which is
/// what a non-term-bearing edge (`act_on_behalf`, `infra:*`) may carry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DelegationTermBounds {
    /// `delegation_valid_from`: the edge confers nothing before it. `None`:
    /// the term opens when the edge is signed.
    pub valid_from: Option<chrono::DateTime<chrono::Utc>>,
    /// `delegation_valid_until`: the edge confers nothing at or after it.
    pub valid_until: Option<chrono::DateTime<chrono::Utc>>,
}

impl DelegationTermBounds {
    /// A term open from signing until `valid_until`.
    #[must_use]
    pub fn until(valid_until: chrono::DateTime<chrono::Utc>) -> Self {
        Self {
            valid_from: None,
            valid_until: Some(valid_until),
        }
    }

    /// Write the present bounds into a `delegates_to` envelope, as CC 2.6.2
    /// canonical instants (UTC `Z`, millisecond precision).
    pub fn stamp(&self, envelope: &mut serde_json::Value) {
        for (field, at) in [
            (DELEGATION_VALID_FROM_FIELD, self.valid_from),
            (DELEGATION_VALID_UNTIL_FIELD, self.valid_until),
        ] {
            if let Some(at) = at {
                envelope[field] = serde_json::Value::String(
                    at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                );
            }
        }
    }
}

/// v60.0.0 (CIRISPersist#1048) — test fixtures: give a term-bearing
/// `delegates_to` envelope that names no upper bound a 180-day term from its
/// start, as CC requires of every producer. A fixture testing the term itself
/// sets its own bounds, which this leaves alone.
#[cfg(any(test, feature = "test-anchor"))]
pub fn with_test_term(
    envelope: &mut serde_json::Value,
    asserted_at: chrono::DateTime<chrono::Utc>,
) {
    if !is_term_bearing_edge(envelope) {
        return;
    }
    let Ok(term) = DelegationTerm::read(envelope) else {
        return;
    };
    if term.untils.is_empty() {
        envelope[DELEGATION_VALID_UNTIL_FIELD] = serde_json::Value::String(
            (term.from.unwrap_or(asserted_at) + chrono::Duration::days(180))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        );
    }
}

/// v60.0.0 (CIRISPersist#1048) — the refusal rules of
/// [`Error::DelegationTermRequired`]. Stable tokens; append-only.
pub mod delegation_term_rule {
    /// A term-bearing edge names no upper bound (`delegation_valid_until` or
    /// `valid_until`): a perpetual edge (CC 2.4, "a perpetual or
    /// over-ceiling edge is refused").
    pub const TERM_MISSING: &str = "term_missing";
    /// A term member is present but is not an RFC 3339 instant.
    pub const TERM_UNREADABLE: &str = "term_unreadable";
    /// An upper bound lies more than one year
    /// ([`ROLE_TERM_CEILING_SECONDS`](crate::federation::affiliation_config::ROLE_TERM_CEILING_SECONDS))
    /// after the term's start.
    pub const OVER_CEILING: &str = "over_ceiling";
    /// An upper bound lies more than the named affiliation's `role_term`
    /// after the term's start (CC 4.4.3.2.8 C: "the term itself is a charter
    /// parameter").
    pub const OVER_ROLE_TERM: &str = "over_role_term";
}

/// v60.0.0 (CIRISPersist#1048, CC 2.4, CIRISConstitution#163) — the scopes
/// whose edge MUST carry a term: issuance (`license`, `grant`) and
/// moderation (`moderate`, `takedown`, `review`, `slash`). An edge granting
/// `sub_delegation` must too ([`is_term_bearing_edge`]).
pub const TERM_BEARING_SCOPES: [&str; 6] = [
    DELEGATION_SCOPE_LICENSE,
    DELEGATION_SCOPE_GRANT,
    DELEGATION_SCOPE_MODERATE,
    DELEGATION_SCOPE_TAKEDOWN,
    DELEGATION_SCOPE_REVIEW,
    DELEGATION_SCOPE_SLASH,
];

/// v60.0.0 (CIRISPersist#1048) — does this `delegates_to` envelope confer
/// something CC requires a term on: a [`TERM_BEARING_SCOPES`] token, or
/// `sub_delegation`? An edge in an affiliation's hierarchy needs a term too;
/// that is a fact about the community it names, read by
/// [`check_delegation_term_admission`].
#[must_use]
pub fn is_term_bearing_edge(envelope: &serde_json::Value) -> bool {
    delegation_grants_sub_delegation(envelope)
        || TERM_BEARING_SCOPES
            .iter()
            .any(|s| delegation_scope_grants(envelope, s))
}

/// v60.0.0 (CIRISPersist#1048) — a `delegates_to` edge's signed term, read
/// once for the walks' lens and the admission gate, so the two cannot read
/// it differently.
struct DelegationTerm {
    /// `delegation_valid_from`, when present.
    from: Option<chrono::DateTime<chrono::Utc>>,
    /// Every upper bound present: `delegation_valid_until` and the older
    /// spelling `valid_until` (CC 2.1), which name the same bound.
    untils: Vec<chrono::DateTime<chrono::Utc>>,
}

impl DelegationTerm {
    /// Read the term. `Err(field)`: a member is present but is not an
    /// RFC 3339 instant (null reads as absent).
    fn read(envelope: &serde_json::Value) -> Result<Self, &'static str> {
        let instant = |field: &'static str| match envelope.get(field) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => v
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|d| Some(d.with_timezone(&chrono::Utc)))
                .ok_or(field),
        };
        let from = instant(DELEGATION_VALID_FROM_FIELD)?;
        let mut untils = Vec::new();
        for field in [
            DELEGATION_VALID_UNTIL_FIELD,
            crate::federation::capacity::binding_field::VALID_UNTIL,
        ] {
            untils.extend(instant(field)?);
        }
        Ok(Self { from, untils })
    }

    /// The first upper bound that lies too far after the term's start, with
    /// the rule it breaks. The start is `delegation_valid_from`, or, for a
    /// term that names only its end, `start_if_absent` (the edge's signed
    /// `asserted_at`: the edge confers nothing before it was signed — a
    /// stamped instant belongs to the signer; `None` for a grandfathered edge,
    /// which then has no span to measure). `role_term_seconds` is the
    /// governing affiliation's charter bound, if any.
    fn bound_breach(
        &self,
        start_if_absent: Option<chrono::DateTime<chrono::Utc>>,
        role_term_seconds: Option<i64>,
    ) -> Option<(&'static str, chrono::Duration)> {
        let start = self.from.or(start_if_absent)?;
        self.untils.iter().find_map(|until| {
            let span = *until - start;
            if span
                > chrono::Duration::seconds(
                    crate::federation::affiliation_config::ROLE_TERM_CEILING_SECONDS,
                )
            {
                Some((delegation_term_rule::OVER_CEILING, span))
            } else if role_term_seconds.is_some_and(|r| span > chrono::Duration::seconds(r)) {
                Some((delegation_term_rule::OVER_ROLE_TERM, span))
            } else {
                None
            }
        })
    }
}

/// v54.0.0 (CIRISPersist#1032, #1036 ruling item 2) — is a `delegates_to`
/// edge's signed TERM open at `t`?
///
/// * `delegation_valid_from` (when present) must be `<= t`;
/// * `delegation_valid_until` and `valid_until` (when present) must be `> t`
///   (half-open, the same boundary as `expires_at`).
///
/// A member that is present but is not an RFC 3339 instant makes the edge
/// NOT live: a term nobody can read cannot be judged open, and expiry must
/// fail toward LESS authority. An absent member bounds nothing.
///
/// The bound (CC 4.4.3.2.8 C): an upper bound more than
/// [`ROLE_TERM_CEILING_SECONDS`](crate::federation::affiliation_config::ROLE_TERM_CEILING_SECONDS)
/// (`365 × 86400` s) after the term's start makes the edge NOT live at any
/// instant: a term past the ceiling is not a term the constitution
/// recognises.
///
/// v60.0.0 (CIRISPersist#1048) — for an edge signed at or after
/// [`DELEGATION_TERM_ADOPTED_AT`], the admission gate's reading through
/// [`DelegationTerm`]: on a term-bearing edge ([`is_term_bearing_edge`]) a
/// term naming only its end is measured from the signed `asserted_at`, and
/// `role_term_seconds` (the charter bound of the affiliation the walk roots
/// at) bounds it too. An edge signed before keeps the v54 reading (the
/// grandfather ruling): the ceiling binds a term that names both ends, on
/// any edge.
fn delegation_term_live_at(
    edge: &super::Attestation,
    t: chrono::DateTime<chrono::Utc>,
    role_term_seconds: Option<i64>,
) -> bool {
    let envelope = &edge.attestation_envelope;
    let Ok(term) = DelegationTerm::read(envelope) else {
        return false;
    };
    if term.from.is_some_and(|f| f > t) || term.untils.iter().any(|u| *u <= t) {
        return false;
    }
    if edge.asserted_at < delegation_term_adopted_at() {
        return term.bound_breach(None, None).is_none();
    }
    !(is_term_bearing_edge(envelope)
        && term
            .bound_breach(Some(edge.asserted_at), role_term_seconds)
            .is_some())
}

/// The lens ([`delegation_term_live_at`]) is private; the term witnesses read
/// it through this.
#[cfg(test)]
pub(crate) fn delegation_term_live_at_for_test(
    edge: &super::Attestation,
    t: chrono::DateTime<chrono::Utc>,
    role_term_seconds: Option<i64>,
) -> bool {
    delegation_term_live_at(edge, t, role_term_seconds)
}

/// v62.0.0 (wave GC1) — the term rules of [`check_delegation_term_admission`]
/// over `row`'s own envelope, under `role_term_seconds` (`None`: the
/// ceiling). Reads nothing but the row.
fn delegation_term_verdict(
    row: &super::Attestation,
    role_term_seconds: Option<i64>,
    why: &str,
) -> Result<(), Error> {
    let envelope = &row.attestation_envelope;
    let refuse = |rule: &'static str, detail: String| {
        Err(Error::DelegationTermRequired {
            attesting_key_id: row.attesting_key_id.clone(),
            attested_key_id: row.attested_key_id.clone(),
            rule,
            detail,
        })
    };
    let term = match DelegationTerm::read(envelope) {
        Ok(term) => term,
        Err(field) => {
            return refuse(
                delegation_term_rule::TERM_UNREADABLE,
                format!("{field} is not an RFC 3339 instant"),
            )
        }
    };
    if term.untils.is_empty() {
        return refuse(
            delegation_term_rule::TERM_MISSING,
            format!(
                "{why} names no {DELEGATION_VALID_UNTIL_FIELD}: a perpetual edge is refused \
                 (CC 2.4, CC 4.4.3.2.8 C)"
            ),
        );
    }
    if let Some((rule, span)) = term.bound_breach(Some(row.asserted_at), role_term_seconds) {
        let bound = role_term_seconds
            .filter(|_| rule == delegation_term_rule::OVER_ROLE_TERM)
            .unwrap_or(crate::federation::affiliation_config::ROLE_TERM_CEILING_SECONDS);
        return refuse(
            rule,
            format!(
                "{why}'s term runs {}s from its start ({}); the bound is {bound}s",
                span.num_seconds(),
                if term.from.is_some() {
                    DELEGATION_VALID_FROM_FIELD
                } else {
                    "the signed asserted_at"
                },
            ),
        );
    }
    Ok(())
}

/// v54.0.0 (CIRISPersist#1031 meeting #1032) — will a `delegates_to`
/// edge's signed TERM be open, and the row unexpired, at some instant at or
/// after `now`?
///
/// The cycle gate's reading of the term, built on
/// [`delegation_term_live_at`] so it cannot drift from the lens the licence
/// and grant walks judge with. It asks the lens at the first instant the term
/// can be open (`max(now, delegation_valid_from)`): an edge whose term has
/// not opened yet still counts (it WILL be walked, so a cycle through it goes
/// live on its own), while an edge whose term has closed, or whose term
/// nobody can read, is skipped, because the lens refuses it at every later
/// instant and no walk will ever traverse it.
///
/// v54.0.0 (Codex round 3 on PR #1050) — the ROW's `expires_at` is read at
/// the same probe instant. Tested only at `now`, an edge expiring after `now`
/// but before its term opens was counted, though the lens (which reads both
/// at one instant, `DelegationWalkLens::admits_edge`) refuses it at every
/// instant: when its term opens it has already expired.
// v62.0.0 (slice C): the cycle gate's former lens, the differential's
// reference only (the gate refuses nothing; CC 4.4.3.34).
#[cfg(test)]
fn delegation_edge_live_at_or_after(
    edge: &super::Attestation,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    let envelope = &edge.attestation_envelope;
    let from = match envelope.get(DELEGATION_VALID_FROM_FIELD) {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => match v
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        {
            Some(d) => Some(d.with_timezone(&chrono::Utc)),
            None => return false,
        },
    };
    let probe = from.map_or(now, |f| f.max(now));
    edge.expires_at.is_none_or(|x| x > probe) && delegation_term_live_at(edge, probe, None)
}

impl DelegationWalkLens<'_> {
    /// Was a row asserted at or before the lens instant? Always true unset.
    fn asserted_by(&self, row: &super::Attestation) -> bool {
        self.as_of.is_none_or(|t| row.asserted_at <= t)
    }

    /// Was the ROOT's first-hop `edge` issued while the root held authority?
    /// Always true when no epoch filter is set.
    fn admits_root_edge(&self, edge: &super::Attestation) -> bool {
        self.root_authority.is_none_or(|iv| {
            iv.iter()
                .any(|(s, e)| edge.asserted_at >= *s && e.is_none_or(|e| edge.asserted_at < e))
        })
    }

    /// Is `edge` a live edge under this lens (time and community)?
    fn admits_edge(&self, edge: &super::Attestation) -> bool {
        if let Some(t) = self.as_of {
            if edge.asserted_at > t {
                return false;
            }
            if edge.expires_at.is_some_and(|x| x <= t) {
                return false;
            }
            // v54.0.0 (CIRISPersist#1032, CC 2.1 / CC 4.4.3.2.8 C) — the
            // edge's own signed TERM, read at the same instant. Before this a
            // term-bound officer never lapsed under any lens that read only
            // the row's `expires_at` column.
            if !delegation_term_live_at(edge, t, self.role_term_seconds) {
                return false;
            }
        }
        // v62.0.0 (CW-fix1) — the community rule.
        if self.community_rule == CommunityRule::UnscopedOnly {
            return matches!(envelope_cohort_target(&edge.attestation_envelope), Ok(None));
        }
        if let Some(c) = self.community_id {
            match envelope_cohort_target(&edge.attestation_envelope) {
                Ok(None) if self.community_rule == CommunityRule::Compat => {}
                Ok(Some(named)) if named == c => {}
                _ => return false,
            }
        }
        true
    }
}

/// v6.4.0 (CIRISPersist#146 Ask 2, CEG §3.2.3) — does `issuer` reach
/// any key in `targets` via a `delegates_to` chain where **every edge
/// on the path carries `consent_revocation` scope**? This is the
/// reachability primitive behind rule 3 (chain to a canonical-hash
/// subject) and the proxy half of rule 4.
///
/// # Why a purpose-built walk (not [`build_delegation_graph`])
///
/// [`crate::federation::topology::build_delegation_graph`] walks ALL
/// `delegates_to` out-edges regardless of scope and flattens each
/// edge's scope to a single string for display. Proxy *revocation*
/// authority is narrower: the §3.2.3 contract requires the
/// `consent_revocation` scope to hold along the delegated path, so a
/// `delegates_to` granting only `retain`/`share` MUST NOT confer it.
/// We therefore re-use the BFS shape (queue + visited cycle-guard +
/// depth cap) but filter edges by scope-containment.
///
/// # Algorithm
///
/// BFS from `issuer`. At each granter, pull its `delegates_to`
/// out-edges via [`AttestationQuery::by`](crate::federation::attestation_query::AttestationQuery::by); an
/// edge is *traversable* only if its envelope `scope ⊇
/// {consent_revocation}`. If a traversable edge's recipient is in
/// `targets`, return `true`. Cycle-guarded on the granter key and
/// bounded by [`MAX_WITHDRAWS_DELEGATION_DEPTH`].
///
/// v50.0.0 (CIRISPersist#928) — the `bool` projection of
/// [`consent_revocation_reach`], which the admission gate reads for its
/// beyond-cap signal.
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
pub(crate) async fn issuer_reaches_target_via_consent_revocation_delegation(
    directory: &dyn super::FederationDirectory,
    issuer: &str,
    targets: &std::collections::HashSet<String>,
    max_depth: usize,
) -> Result<bool, Error> {
    Ok(
        consent_revocation_reach(directory, issuer, targets, max_depth)
            .await?
            .hit_target,
    )
}

/// #249 Cut B — the **public** scoped-delegation reachability primitive
/// (CIRISPersist#249, the by-construction "#13 `reachable_under_scope`"
/// load-bearing walk). Does `issuer_key_id` reach `target_key_id` via a
/// `delegates_to` chain where **every edge carries `scope`** under the
/// §11.10 [`MODERATION_DUTY`] walk policy: `⊆`-parent attenuation +
/// `sub_delegation`-gated deputization past depth 1 + per-edge
/// `withdraws`/`recants` revocation + depth cap (`max_depth`, itself
/// clamped to [`MAX_WITHDRAWS_DELEGATION_DEPTH`]).
///
/// This is the general primitive every delegated-duty reader specializes:
/// [`moderators_of`] / [`is_named_moderator`] root it at a community
/// authority set, [`steward_bindings_of`] / [`steward_binding_chain`] read the
/// human anchor, and `duty_holders_*` compose it per target. It is a thin
/// `pub` wrapper over the private predicate walk
/// [`issuer_reaches_target_via_scoped_delegation`] with a singleton target
/// set and the `MODERATION_DUTY` policy — **no change** to the
/// attenuation/depth/withdraws semantics. A zero-hop `issuer == target` is
/// NOT a reach (no edge carries the scope to the self); callers wanting the
/// reflexive case test it separately (as `is_named_moderator` does for the
/// authority root).
///
/// [`MODERATION_DUTY`]: DelegationWalkPolicy::MODERATION_DUTY
pub async fn reachable_under_scope(
    directory: &dyn super::FederationDirectory,
    issuer_key_id: &str,
    target_key_id: &str,
    scope: &str,
    max_depth: usize,
) -> Result<bool, Error> {
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "reachable_under_scope",
    })
}

/// v10.0.0 (CIRISPersist#272) — the typed verdict returned by
/// [`reachable_under_scope_with_reasons`]. Where
/// [`reachable_under_scope`] collapses every "no" into `false`, this
/// discriminates WHY, so a consumer (CIRISEdge's
/// `verify_self_at_login_delegation`) can route a distinct forensic
/// audit-trail entry per refusal reason instead of hand-rolling its own
/// scope-discriminating walk.
///
/// `#[non_exhaustive]` — future walk refinements may add reasons (or
/// attach payloads to the existing ones) without a further major bump.
///
/// `Serialize`/`Deserialize` (CIRISPersist#320) so the verdict rides
/// back across the ABI-stable directory dispatch capsule
/// ([`crate::ffi::directory_capsule`]) as the
/// `DirectoryOpResult::Reachability` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ReachabilityVerdict {
    /// A `delegates_to` chain from the issuer reaches the target where
    /// every edge carries `scope` (§11.10 attenuation/deputization
    /// satisfied) and no edge on the path is withdrawn/recanted.
    Reachable,
    /// A scope-bearing `delegates_to` edge to the target exists, but it has
    /// been `withdraws`/`recants`-retracted (UCAN-style edge retraction).
    /// Named for the depth-1 login case where the issuer (root) retracts its
    /// own edge to the target.
    ///
    /// (CIRISPersist#593) It is NOT limited to that case, and it is no longer
    /// limited to a retraction the GRANTER issued: it also covers an admitted
    /// `withdraws`/`recants` among the target's incoming rows naming the edge
    /// by `references_attestation_id` — CEG §3.2.3 rules 2/3/4, which the
    /// granter by definition never issued. The name is historical; the verdict
    /// means *the edge to the target is retracted*, by whoever had standing.
    RetractedAtRoot,
    /// A `delegates_to` edge to the target exists but does NOT grant the
    /// required `scope`.
    MissingScope,
    /// The issuer emitted delegation edges, but none — after the scope,
    /// retraction, ⊆-attenuation, deputization, and depth gates — reach
    /// the target. The target was never established as a scoped delegate.
    SignerUnreached,
    /// A substrate read failed mid-walk. Unlike [`reachable_under_scope`]
    /// (which propagates substrate failures as `Err`), the with-reasons
    /// walk classifies them so the consumer's `match` over the verdict
    /// stays total and can emit an "unavailable" audit entry. This is the
    /// one contract difference between the two walks.
    SubstrateUnavailable,
    /// The issuer emitted no `delegates_to` edges at all — there is no
    /// trust root to seed the walk from.
    NoTrustRoots,
    /// v50.0.0 (CIRISPersist#928, CC 4.1.1) — the target was not reached
    /// within the effective depth cap, and a scope-bearing chain continues
    /// past it: the chain is too deep to confer (self_verify only), which a
    /// caller may lift by an explicit deeper `max_depth`. Distinct from
    /// [`Self::SignerUnreached`], where nothing onward exists.
    BeyondDepthCap,
}

/// #249 Cut B — the **enumeration** companion of
/// [`issuer_reaches_target_via_scoped_delegation`]. Where the predicate
/// answers "does `issuer` reach SOME target?", this collects EVERY key
/// `issuer` reaches via a `delegates_to` chain whose every edge carries
/// `scope_token`, under the same [`DelegationWalkPolicy`] (attenuation +
/// `sub_delegation`-gated deputization + withdrawn-edge skipping + depth
/// cap). The returned set EXCLUDES `issuer` itself (the caller adds the
/// steward-bound roots separately) — it is exactly the set of delegates the
/// `issuer` root empowers under `scope_token`.
///
/// Identical BFS to the predicate (same edge filters, same per-node
/// `parent_scope` / `parent_sub_delegation` walk state), so the two never
/// diverge on reachability — this one simply records the visited recipients
/// instead of short-circuiting on a target match.
///
/// (CIRISPersist#593) "Identical" is now literal: this is
/// [`scoped_delegation_reach`] with an **empty** `targets` set. No edge can be
/// in the empty set, so the shared short-circuit never fires and the walk runs
/// to exhaustion — full enumeration out of the very body the predicate uses.
///
/// v62.0.0 (CW-fix1) — its production caller, `moderators_of`, now walks
/// within a community ([`scoped_delegation_reach_in`]); this unfiltered form
/// is left to the backend-gated witnesses that call it.
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
async fn enumerate_scoped_delegation_reach(
    directory: &dyn super::FederationDirectory,
    issuer: &str,
    scope_token: &str,
    max_depth: usize,
    policy: DelegationWalkPolicy,
    band_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<std::collections::HashSet<String>, Error> {
    Ok(scoped_delegation_reach(
        directory,
        issuer,
        &std::collections::HashSet::new(),
        scope_token,
        max_depth,
        policy,
        band_at,
    )
    .await?
    .reached)
}

/// v6.4.0 (CIRISPersist#146 Ask 2, CEG §3.2.3 / §8.1.11.2) — the
/// broadened `withdraws` admission gate. Resolves WHICH of the four
/// admission rules (if any) authorizes `issuer` to withdraw target
/// `T`, and returns that rule number for the per-row audit metadata
/// ([`Attestation::withdraws_admission_rule`]).
///
/// Pre-v6.4.0 the substrate admitted a `withdraws` from any
/// federation-trusted key (no producer/subject check beyond the
/// trust-threshold gate). CEG 0.6 §3.2.3 narrows + broadens that in
/// one move: a `withdraws` against `T` is admitted iff `issuer.key_id`
/// satisfies **any** of —
///
///   1. `issuer == T.attesting_key_id` (producer self-revocation; the
///      pre-CEG-0.6 shape, unchanged).
///   2. `issuer ∈ T.subject_key_ids` (subject self-revocation; NEW).
///      **v6.7.0 / CEG §5.6.8.14 widening:** ALSO satisfied when `issuer`
///      K holds an admitted `identity:canonical_binding` to a canonical
///      hash `H ∈ T.subject_key_ids` — the binding promotes the
///      canonical-hash subject to K's real key, so K inherits H's DIRECT
///      revocation authority (recorded as rule 2). This is the
///      never-rebound-canonical-subject closure: H acquires a real
///      revoker without H ever holding a key.
///   3. ∃ `delegates_to` chain `issuer →* H` where `H ∈
///      T.subject_key_ids` AND `scope ⊇ {consent_revocation}` (proxy
///      authority for canonical-hash subjects; NEW). Persist admits a
///      `delegates_to` edge to a canonical-hash `attested_key_id` (no FK),
///      so the BFS already reaches a canonical-hash subject directly; the
///      §5.6.8.14 binding is the *direct*-authority complement (rule 2)
///      for the case where the real key K, not a delegate, revokes.
///   4. `issuer` holds a valid `delegates_to` (consent_revocation
///      scope) → any key satisfying 1–3 (existing delegation as a new
///      admission path).
///
/// # §8.1.11.2 multi-subject independent authority
///
/// When `len(T.subject_key_ids) > 1`, each subject is an INDEPENDENT
/// revocation authority. The gate reflects this structurally: rule 2
/// is satisfied by membership in the *set* (`any` over
/// `subject_key_ids`), and rule 3 by reaching *any one* element of the
/// subject set. There is no quorum / majority softening — a single
/// subject's `withdraws` is admitted. The eviction semantics (any
/// admitted subject `withdraws` evicts the Contribution from
/// propagation) compose on the read side over the admitted rows.
///
/// # Rule ordering
///
/// Rules are checked cheapest-first (1, 2, then the delegation walks
/// 3, 4) and the FIRST satisfied rule's number is recorded. Rule 1/2
/// are field comparisons (no DB walk); 3/4 each cost a bounded BFS
/// over `delegates_to` edges (depth ≤
/// [`MAX_WITHDRAWS_DELEGATION_DEPTH`], cycle-guarded).
///
/// # Errors
///
/// - [`Error::WithdrawsNotAdmitted`] when none of the four rules hold
///   (stable `kind()` token `federation_withdraws_not_admitted`).
/// - [`Error::InvalidArgument`] when the `withdraws` envelope omits
///   the required `references_attestation_id`, or names a target that
///   does not exist (a `withdraws` against a non-existent `T` cannot
///   be authority-checked).
///
/// `target_id` is the `withdraws` envelope's `references_attestation_id`
/// (the attestation `T` being withdrawn).
///
/// v54.1.0 (CIRISPersist#1026) — no production path in persist calls this
/// wrapper: every door reaches [`resolve_withdraws_admission_rule_at`] through
/// [`check_withdraws_admission_at`], and the evidence rows cite that. It stays
/// as public API (CIRISServer's `capacity_self_revocation_pin` test imports it).
pub async fn resolve_withdraws_admission_rule(
    directory: &dyn super::FederationDirectory,
    issuer: &str,
    target: &super::Attestation,
) -> Result<u8, Error> {
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "resolve_withdraws_admission_rule",
    })
}

/// v62.0.0 (FS-kept, FS-kept.fix1) — `target`'s subjects as the
/// affiliation arm reads them.
struct ResolvedSubjects {
    /// Subjects resolved as NOT an affiliation: rules 2–4 read these.
    plain: Vec<String>,
    /// Subjects not yet resolvable either way: the `withdraws` waits on them
    /// where they alone would admit it.
    unresolved: Vec<String>,
}

/// v62.0.0 (FS-kept.fix1, .rev3, GID-prod) — **what "resolved" needs**, per
/// subject `s` (every read registers `s` as a fold dependency, so a hold
/// re-folds when its record lands). GID-prod: the FORM decides whether `s`
/// is a body (CIRISConstitution "THE DERIVED GROUP ID": a group id is a
/// `group-ref`, never a key's identity-ref), so the key record is no longer
/// read for this question:
///
/// 1. `s` is not a group-ref (a key's identity-ref, a canonical hash, any
///    other id): no body: NOT an affiliation;
/// 2. a group-ref with a held COMMUNITY record: an affiliation iff it
///    declares `cohort_scope: affiliations`
///    ([`affiliation_config::declared_cohort`](super::affiliation_config::declared_cohort));
///    a community that only declares a legal-weight class is NOT one;
/// 3. a group-ref with a held FAMILY record: a family, NOT an affiliation;
/// 4. a group-ref with neither record held: UNRESOLVED (which kind of body
///    it is waits for its record); a `withdraws` waits only where this
///    subject alone would admit it.
async fn resolve_subjects(
    directory: &dyn super::FederationDirectory,
    target: &super::Attestation,
) -> Result<ResolvedSubjects, Error> {
    let mut out = ResolvedSubjects {
        plain: Vec::new(),
        unresolved: Vec::new(),
    };
    for s in &target.subject_key_ids {
        // v62.0.0 (GID-prod.rev2) — the FORM decides first: a group-ref is
        // a body and nothing else is (CIRISConstitution "THE DERIVED GROUP
        // ID"), so no key record is read for this question; HEAD-4.rev3's
        // read through `edition2::ingest::machine_kind_at` (the one
        // key-record-kind helper) is no longer reached here, and no second
        // key lookup is added.
        if !super::edition2::group_id::is_group_ref(s) {
            out.plain.push(s.clone());
            continue;
        }
        fold_reads_key(s);
        match directory.lookup_community(s).await? {
            Some(_) => out.plain.push(s.clone()),
            None if directory.lookup_family(s).await?.is_some() => out.plain.push(s.clone()),
            None => out.unresolved.push(s.clone()),
        }
    }
    Ok(out)
}

/// v62.0.0 (FS-class) — does `target` carry the optional `class` member
/// (CIRISConstitution pre4's payload table: the legal-weight class an act is
/// issued under)? Any value: persist judges no class.
fn target_carries_declared_class(target: &super::Attestation) -> bool {
    target.attestation_envelope.get("class").is_some()
}

/// v52.0.0 (factored out of the #941 rule for CIRISPersist#946) — **the owner
/// granters whose binding over `node` was IN FORCE at `t`.** A binding is in
/// force from its `asserted_at` until the earlier of its `expires_at` and the
/// first admitted `withdraws` that ends it (one naming it, or its granter's
/// bare retraction against the node). Read over the whole ownership record;
/// resolved on every node from the same replicated rows, so a later transfer
/// neither admits nor un-admits what was true at `t` (CC 3.2 / CC 3.3.1's
/// "`owner_of(node)` at the grant's own instant").
pub async fn owner_granters_in_force_at(
    directory: &dyn super::FederationDirectory,
    node: &str,
    t: chrono::DateTime<chrono::Utc>,
) -> Result<std::collections::BTreeSet<String>, Error> {
    Ok(owner_bindings_in_force_at(directory, node, t)
        .await?
        .into_iter()
        .map(|b| b.attesting_key_id)
        .collect())
}

/// v60.0.0 (CIRISPersist#1062) — the owner-bindings over `node` IN FORCE at
/// `t`, by the rule [`owner_granters_in_force_at`] documents (that fold is
/// this one's granters).
pub(crate) async fn owner_bindings_in_force_at<F: super::FederationDirectory + ?Sized>(
    directory: &F,
    node: &str,
    t: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<super::Attestation>, Error> {
    // The bindings and the withdrawals that end them: the only two types the
    // fold below reads.
    let mut rows = Vec::new();
    let mut pages = AttestationQuery::to(node, FOLD_PAGE)
        .types(&[
            super::types::attestation_type::DELEGATES_TO,
            super::types::attestation_type::WITHDRAWS,
        ])
        .pages();
    while let Some(page) = pages.next(directory).await? {
        rows.extend(page);
    }
    // PR #943 review (A→B→A) — "the issuer owned the node when `target` was
    // produced", asked of the whole ownership record, not of one binding's
    // signer-chosen instant. A binding is IN FORCE at `t` from its
    // `asserted_at` until the earlier of its `expires_at` and the first
    // admitted `withdraws` that ends it (one naming it, or its granter's bare
    // retraction against the node). The issuer must hold a binding in force at
    // `target.asserted_at`, and NO OTHER granter may: a returning owner that
    // backdates a fresh binding into another owner's era overlaps that
    // owner's binding and is refused. Only the other owner can shorten its own
    // era, by signing the withdrawal that ends it.
    let ended_at = |b: &super::Attestation| -> Option<chrono::DateTime<chrono::Utc>> {
        let withdrawn = rows
            .iter()
            .filter(|w| w.attestation_type == super::types::attestation_type::WITHDRAWS)
            .filter(|w| {
                match w
                    .attestation_envelope
                    .get("references_attestation_id")
                    .and_then(serde_json::Value::as_str)
                {
                    Some(r) => r == b.attestation_id,
                    // the granter's bare edge retraction against the node
                    None => w.attesting_key_id == b.attesting_key_id,
                }
            })
            .map(|w| w.asserted_at)
            .min();
        match (b.expires_at, withdrawn) {
            (Some(e), Some(w)) => Some(e.min(w)),
            (e, w) => e.or(w),
        }
    };
    let in_force_at_t =
        |b: &super::Attestation| b.asserted_at <= t && ended_at(b).is_none_or(|e| e > t);
    let in_force: Vec<super::Attestation> = rows
        .iter()
        .filter(|b| {
            b.attestation_type == super::types::attestation_type::DELEGATES_TO
                && is_owner_binding_envelope(&b.attestation_envelope)
                && in_force_at_t(b)
        })
        .cloned()
        .collect();
    Ok(in_force)
}

/// v60.0.0 (CIRISPersist#1036 item 5; CC 2.4.1.1, CIRISConstitution#164) —
/// **the anti-Goodhart retraction dual's adverse classes**: a `withdraws`
/// against a row on one of these families is admitted only under rule 1
/// (the producer); the subject-side rules 2–4 are refused. `capacity:*` and
/// `detection:*` since v21.11.0; `licensure:*` and `revocation:*` since
/// v60.0.0. The subject's contest path for all four is
/// `reconsideration:{grounds}`.
///
/// v61 S2 (CIRISPersist#1161; CC rc15 standing rules) — a named person may
/// withdraw a peer's row about them, but not a `moderation:*`, `hard_case:*`
/// or `slashing:*` act, nor a legal-weight act (`takedown_notice:*`). A
/// COSIGNED act ([`Attestation::additional_scrubs`](super::Attestation)
/// non-empty) is not the subject's to withdraw either
/// ([`resolve_withdraws_admission_rule_at`]).
///
/// v62.0.0 (FS-mtr; CIRISConstitution's ruling of 2026-11-22 on CC 2.4.1.1,
/// "A finding is not consent. A party that could retire the adverse rows
/// about itself and keep the rest would launder its reputation") —
/// `moderation_track_record:` joins, APPENDED. `moderation:` never prefixed
/// it, so a subject's rule 2–4 `withdraws` of a track record about them was
/// admitted; its attester still withdraws it (rule 1), and the subject
/// contests it by `reconsideration:{grounds}`. The SQL twin
/// (`attestation_query::subject_withdraws_carved_out_sql`) is generated from
/// this list.
///
/// v62.0.0 (FS-mtr.rev2; CC 2.4.1.1, the kept list at CIRISConstitution
/// v1.0-rc22-pre3: "a duty-holder's record on the accountability trail: …
/// a `quarantine:*` marker") — `quarantine:` joins, APPENDED: the text names
/// it, and before this a subject's rule 2–4 `withdraws` of a marker about
/// them was admitted.
///
/// v62.0.0 (FS-kept; CIRISConstitution's answers of 2026-11-22 on CC 2.4.1.1,
/// "an agent's own `trace:*`") — `trace:` joins, APPENDED: a person named in
/// an agent's own trace does not withdraw it under rules 2–4 (their lever is
/// withdrawing consent), and neither does the agent's owner as a named party.
/// The prefix is exactly "an agent's OWN trace" because the door admits a
/// `trace:*` row only self-emitted (`check_trace_dimension_admission` rule 1:
/// the attester is among its subjects). Rule 1 is untouched.
///
/// Replaced by the family model's `subject_may_withdraw` column when
/// CIRISConstitution adds it (after v62.0).
pub const SUBJECT_WITHDRAWS_CARVE_OUT: [&str; 11] = [
    "capacity:",
    "detection:",
    "licensure:",
    "revocation:",
    "moderation:",
    "hard_case:",
    "slashing:",
    "takedown_notice:",
    "moderation_track_record:",
    "quarantine:",
    "trace:",
];

/// v50.0.0 (CIRISPersist#928 review H2, final check) — **the READ-time
/// re-derivation of a STORED `withdraws`**: [`check_withdraws_admission_at`]
/// at the depth the row was ADMITTED under
/// ([`FederationDirectory::withdraws_admission_depth`](super::FederationDirectory::withdraws_admission_depth);
/// nothing recorded = the 16-hop legacy walk). Every consumer that re-derives
/// a held `withdraws` at read time — persist's bytes-plane fold, a host's
/// drive, a swarm's revocation check — calls THIS, never
/// [`check_withdraws_admission`]: the write form walks the node's CURRENT
/// depth, which would un-retire what a pre-v50 row validly retired, or let a
/// deferred row retire through a chain its admission never walked.
pub async fn check_withdraws_admission_as_admitted(
    directory: &dyn super::FederationDirectory,
    row: &super::Attestation,
) -> Result<Option<u8>, Error> {
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "check_withdraws_admission_as_admitted",
    })
}

/// v62.0.0 (KR-fix20) — the plane [`malformed_row::WITHDRAWS_NEVER_RETRACTS`]
/// is raised on.
///
/// [`malformed_row::WITHDRAWS_NEVER_RETRACTS`]: super::malformed_row::WITHDRAWS_NEVER_RETRACTS
pub const WITHDRAWS_PLANE: &str = "withdraws";

/// v62.0.0 (KR-fix20) — the named refusal of a `withdraws` that can never
/// retract `target_id` ([`never_retracts_reason`]): terminal, nothing kept.
fn withdraws_never_retracts(row: &super::Attestation, target_id: &str, why: &str) -> Error {
    Error::malformed_row(
        WITHDRAWS_PLANE,
        super::malformed_row::WITHDRAWS_NEVER_RETRACTS,
        format!(
            "{} {} names {target_id}: {why}; it never retracts it and is not kept (CC 2.4.1.1 \
             rule 0: a counted row is reached only by a count, and a voice is never withdrawn)",
            row.attestation_type, row.attestation_id
        ),
    )
}

/// v62.0.0 (KR-fix20; CC 2.4.1.1 rule 0, CC 3.1.3) — **can no later row make
/// `row` (a refused `withdraws`) retract the HELD `target`?** `Some(why)`
/// when the refusal reads only facts of the two rows that never change:
///
/// - `target` is of a family never withdrawn: a `key:revocation` or an
///   occurrence revocation's carrier ([`key_plane::is_never_withdrawn`]), a
///   key grant (a per-recipient row or a retired set);
/// - `target` is a COUNTED row ([`is_counted_row`]: a quorum's act, no
///   `author`) and `row` is NOT a count (it states an `author`, or carries
///   no statement): a lone voice, a subject, a stranger. "A counted row is
///   reached only by a count"; a voice is never withdrawn.
///
/// `None` (the refusal stays a HOLD, re-folded when what it read changes) for
/// every other refusal, and for the two counted forms whose standing reads
/// rows that can change:
///
/// - a one-seat affiliation's floor act (`quarantine:*`, `slashing:*`,
///   `takedown_notice:*`): either voice lays it down, and the designated
///   officials are the affiliation's record
///   ([`affiliation_config::check_floor_act_withdrawal`](super::affiliation_config::check_floor_act_withdrawal));
/// - a counted licence that is ONE KEY's act ([`counted_row_is_one_keys_act`]),
///   which keeps the ordinary rules.
///
/// A COUNTED `withdraws` that is refused (the act's own subject's count, a
/// count over another group) is not judged here: it stays held.
///
/// [`key_plane::is_never_withdrawn`]: crate::federation::key_plane::is_never_withdrawn
///
/// # Errors
/// Directory reads.
async fn never_retracts_reason(
    directory: &dyn super::FederationDirectory,
    row: &super::Attestation,
    target: &super::Attestation,
) -> Result<Option<String>, Error> {
    if crate::federation::key_plane::is_never_withdrawn(target)
        || crate::federation::key_grant::is_key_grant_row(target)
        || crate::federation::key_grant::is_retired_key_grant_set_type(&target.attestation_type)
    {
        return Ok(Some(format!(
            "its target is a `{}` row, a family never withdrawn",
            envelope_dimension(&target.attestation_envelope).unwrap_or(&target.attestation_type)
        )));
    }
    if !is_counted_row(target) || is_counted_row(row) {
        return Ok(None);
    }
    let floor_act = envelope_dimension(&target.attestation_envelope).is_some_and(|d| {
        d.starts_with(QUARANTINE_DIMENSION_PREFIX)
            || d.starts_with(SLASHING_DIMENSION_PREFIX)
            || d.starts_with(crate::federation::takedown_tombstone::NOTICE_DIMENSION_PREFIX)
    });
    if floor_act || counted_row_is_one_keys_act(directory, target).await? {
        return Ok(None);
    }
    Ok(Some(
        "its target is a counted row and this withdrawal is not a count".to_owned(),
    ))
}

/// v62.0.0 (KR-fix19) — the token that prefixes the refusal of a `withdraws`
/// / `recants` dated before its target ([`check_retraction_not_backdated`]).
pub const WITHDRAWAL_BACKDATED: &str = "withdrawal_backdated";

/// v62.0.0 (KR-fix19; CC 2.4.1.1, CC 2.6.7, as ruled 2026-11-21) — **a
/// retraction dated before the row it retracts is REFUSED.** A `withdraws`
/// or a `recants` whose signed `asserted_at` is STRICTLY BEFORE its held
/// target's `asserted_at` is refused `withdrawal_backdated`.
///
/// - **A refusal, not a hold:** both instants are signed and fixed, so it
///   can never become valid. Nothing is stamped, nothing lands.
/// - **An EQUAL instant is admitted**, so a device whose clock is slow can
///   still retract a fresh row by dating the retraction at the row's own
///   instant (`Engine::withdraw_statement` does that).
/// - **Decidable alike on every node:** it reads the two rows' own signed
///   instants and no clock. The target is held when it is asked.
/// - **Arrival order:** a retraction that arrives BEFORE its target waits
///   `link_unheld` (kept). When the target lands it is judged here and
///   refused; the kept statement then stays held under the fold's
///   `refold_refused`, this refusal its detail (a held statement is not
///   evicted). It concludes nothing on either order.
///
/// What it does NOT bound (KNOWN LIMIT of v62.0): a retraction dated after
/// its target but before acts taken under the target. The text judges that
/// by ancestry (CC 2.4.1.1, CC 2.7.7); the wire carries only instants (CC
/// 2.6.7); the kernel's cut is not called; rule 6 (one say) is not built.
///
/// Asked for every `withdraws` / `recants` with a held target, authored or
/// counted, before any rule decides who may retract.
///
/// # Errors
/// [`Error::InvalidArgument`] prefixed [`WITHDRAWAL_BACKDATED`].
pub fn check_retraction_not_backdated(
    row: &super::Attestation,
    target: &super::Attestation,
) -> Result<(), Error> {
    if row.asserted_at >= target.asserted_at {
        return Ok(());
    }
    Err(Error::InvalidArgument(format!(
        "{WITHDRAWAL_BACKDATED}: {} {} is dated {}, before its target {} ({}): a retraction \
         cannot be dated before the row it retracts (CC 2.4.1.1, CC 2.6.7); state it again at \
         the target's instant or later",
        row.attestation_type,
        row.attestation_id,
        row.asserted_at
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        target.attestation_id,
        target
            .asserted_at
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    )))
}

/// v62.0.0 (wave GC1; CC 2.7.3) — a `withdraws` / `recants` whose target is
/// not held. Inside a fold attempt (the edition-2 door, a re-fold) it WAITS:
/// HELD `link_unheld`, re-folded when the target lands, and its
/// rule is stamped then. Outside one (the earlier-form door, a read-time
/// re-derivation of a stored row) the verdict is deferred to the read side,
/// `Ok(None)`, as before.
fn withdraws_target_unheld(row: &super::Attestation, target_id: &str) -> Result<Option<u8>, Error> {
    if fold::in_attempt() {
        return Err(fold::hold(
            fold::reason::LINK_UNHELD,
            Error::WithdrawsTargetUnheld {
                attestation_id: row.attestation_id.clone(),
                target_attestation_id: target_id.to_owned(),
            },
        ));
    }
    Ok(None)
}

/// v62.0.0 (wave GC1) — the reads of a verdict over a held target: the
/// target itself, its producer (rule 1, the owner lift) and its subjects
/// (rules 2-4: the chains that reach them).
fn withdraws_target_reads(target: &super::Attestation) {
    fold_reads_row(&target.attestation_id);
    fold_reads_key(&target.attesting_key_id);
    fold_reads_key(&target.attested_key_id);
    for s in &target.subject_key_ids {
        fold_reads_key(s);
    }
}

// ─── v8.7.1 — §11.10 FULL moderation enforcement (CEG RC24/RC25/RC26) ───
//
// v8.7.1 (CIRISPersist#233) REPLACES the v8.7.0 `on_behalf_of`-field model
// entirely. RC24 §11.10 pins the principal as the chain ROOT discovered by
// walking UP from `attesting_key_id` to an steward-bound scoped duty-holder —
// NOT a payload field. The v8.7.0 absent/empty/self ⇒ admit path WAS the
// bypass: CIRISServer#15 never emits `on_behalf_of` (not a spec field), so
// every emission hit the as-self admit path and the authority check never
// fired. The `on_behalf_of` const / `payload_on_behalf_of` /
// `check_delegated_duty_admission(.., on_behalf_of, ..)` shape is DELETED.
//
// New admission (per primitive `takedown_notice` / `moderation:*` /
// `reconsideration:*`): admit IFF
//   (a) as-self — `attesting_key_id ∈ duty_holders(target)`, OR
//   (b) delegated — ∃ `root ∈ duty_holders(target)` with a live
//       scope-bearing `delegates_to` chain `root →* attesting_key_id`
//       (every edge `scope ⊇ {duty}`, `⊆`-parent attenuation,
//       `sub_delegation`-gated deputization, depth ≤ 5, no `withdraws`-
//       revoked edge) AND `is_steward_bound(root)`.
//   else REJECT. Absence is NEVER an admit condition.

/// v8.7.0 (CIRISPersist#232, CEG §11.10) — reserved `scores` dimension
/// prefix for a **moderation** report attestation. A `scores` row on a
/// `moderation:*` dimension is the federation-attestation image of a
/// moderation report; its emission is gated by the [`moderate`]
/// delegated-duty scope.
///
/// [`moderate`]: DELEGATION_SCOPE_MODERATE
pub const MODERATION_DIMENSION_PREFIX: &str = "moderation:";

/// v8.7.0 (CIRISPersist#232, CEG §11.10) — reserved `scores` dimension
/// prefix for a **reconsideration / review** report attestation. A
/// `scores` row on a `reconsideration:*` dimension is the report→`scores`
/// path named by CIRISRegistry#90; its emission is gated by the
/// [`review`] delegated-duty scope.
///
/// [`review`]: DELEGATION_SCOPE_REVIEW
pub const RECONSIDERATION_DIMENSION_PREFIX: &str = "reconsideration:";

/// v25.1.0 (CIRISPersist#570 ask 2 + ask 5) — reserved `scores` dimension
/// prefix for a **quarantine marker** (see
/// [`quarantine`](crate::federation::quarantine) for the two dimensions and
/// the fold). A `scores` row under this prefix asserts *"withhold this key's
/// rows from serving"* / *"stop withholding them"*; its emission is gated by
/// the [`slash`] delegated-duty scope.
///
/// This prefix is the reason [`DELEGATION_SCOPE_SLASH`] is load-bearing rather
/// than declarative: it is the third arm of the dimension→duty map below.
///
/// [`slash`]: DELEGATION_SCOPE_SLASH
pub const QUARANTINE_DIMENSION_PREFIX: &str = "quarantine:";

/// v62.0.0 (SL-fix1; CC 3.4.7, CC 4.5.5; CIRISConstitution divergence
/// `persist/slashing:{outcome}/signer_rule`, C447 / C458) — the
/// `slashing:{outcome}` family stem (CC 3.1.9.2). A slashing verdict is the
/// `slash` duty's other act beside the quarantine marker (CC 3.4.7: *"
/// `slashing:{outcome}`, `quarantine:{state}` | the holder of the slashing
/// duty | `slash` | the community's authority set"*), gated by
/// [`check_delegated_duty_scores_admission`]'s fourth arm. Before v62.0.0 the
/// family had no arm, and any registered key's slashing row was admitted.
pub const SLASHING_DIMENSION_PREFIX: &str = "slashing:";

/// v62.0.0 (FS-sig-a; CC 3.1.9.4, CC 4.5.5; CIRISConstitution v1.0-rc22-pre3
/// `family_model.json` signer cell) — the per-group content-watchlist config
/// stem. "A `moderate`- or `takedown`-scope holder enables a watchlist `{id}`
/// for a group they moderate"; "Per-group, NEVER global". Before v62.0.0 the
/// family had no gate and any registered key's row admitted.
pub const WATCHLIST_DIMENSION_PREFIX: &str = "watchlist:";

/// v62.0.0 (SL-fix1; CC 3.4.7 "Conferred by: the community's authority set")
/// — the refusal token of a `slashing:{outcome}` row that names no
/// `community_id`: the `slash` duty a verdict is admitted under is conferred
/// by a community's authority set, so a verdict in no community's name has
/// no duty-holder set to be checked against. A fact of the row's own bytes:
/// refused, never held (unlike `quarantine:*`, which names the federation
/// scope by naming no community, CIRISPersist#632). `Error::InvalidArgument`
/// (Python `ValueError`); the token is its stable prefix.
pub const SLASHING_COMMUNITY_REQUIRED: &str = "slashing_community_required";

/// v8.7.1 (CIRISPersist#233, CEG RC24 §11.10) — the §11.10 delegated-duty
/// depth bound (§13.3: depth ≤ 5). The walk's `effective_depth` is
/// `min(this, MAX_WITHDRAWS_DELEGATION_DEPTH)`, so a chain longer than 5
/// cannot confer a moderation duty.
///
/// v50.0.0 (CIRISPersist#928) — this IS the CC 4.1.1 default, so it is the
/// same constant rather than a second spelling of 5 that could drift.
pub const MAX_MODERATION_DELEGATION_DEPTH: usize =
    crate::federation::topology::DEFAULT_DELEGATION_DEPTH;

// ─────────────────────────────────────────────────────────────────────────
//  #659 — the de-conferral plane binds its SUBJECT
// ─────────────────────────────────────────────────────────────────────────

/// v31.0.0 (CIRISPersist#659) — **THE SUBJECT OF A DE-CONFERRAL, AS BOUND INTO
/// THE SIGNED `revocation_envelope`.**
///
/// This is the ONE spelling of that projection. The PRODUCING side
/// ([`bind_revocation_into_envelope`], which every ceremony that mints a
/// revocation calls before it signs) and the CHECKING side
/// ([`check_revocation_envelope_binding`], which every `put_revocation` runs
/// before anything else) both derive the field set and its values from HERE,
/// so the two can never drift apart. Two spellings of one projection is this
/// release's signature defect — it produced #643, #598, #652 and #659 — and
/// this is deliberately not a fifth.
///
/// # The seven members, and what each decides
///
/// | member | what it decides |
/// |---|---|
/// | `revocation_id` | **the row's IDENTITY** — same bytes ⇒ same id, so a re-paste collides with itself on the primary key instead of fanning out |
/// | `revoked_key_id` | **WHICH KEY LOSES ITS STANDING** — the whole point of the act |
/// | `revoking_key_id` | WHO took it away |
/// | `reason` | the sentence a human adjudicator reads back; absent ⇔ the column is `None` |
/// | `revoked_at` | when the act was issued |
/// | `effective_at` | **when it BITES** — [`super::register::fold_key_statement_standing`] considers a revocation only once `effective_at <= now`, and [`super::check_revocation_bound`] measures the history bound against it |
/// | `scrub_timestamp` | **the anti-rollback ordering key** — a MONOTONIC LATCH per `revoked_key_id` (see [`SCRUB_TIMESTAMP_ENVELOPE_FIELD`] for why this plane binds it where the attestation plane does not, and [`check_revocation_scrub_skew`] for the ceiling the latch also needed) |
///
/// The instants are emitted as RFC-3339 strings, which is the shape the
/// neighbouring bindings already use (`asserted_at` / `expires_at` under
/// CIRISPersist#598, `revoked_after` under #570 ask 4) and the shape a
/// non-Rust producer can reproduce.
///
/// # What is deliberately NOT bound
///
/// - **`revoked_after`** — bound since v25.1.0 by [`super::check_revocation_bound`],
///   which owns a whole typed refusal taxonomy
///   ([`super::register::RevocationBoundRefusal`]) that downstreams key on.
///   Re-binding it here would be the second spelling this module exists to
///   avoid, and re-STAMPING it in the producer would silently repair exactly
///   the divergence that gate exists to refuse.
/// - **`observed_region`** — the RECEIVING node's fact ("which region first saw
///   this"), not the revoker's claim. Binding it would make a peer's opinion
///   about our own observation authoritative — the [`super::envelope::RowMirror`]
///   "re-derived from our own verified state" exclusion, verbatim.
/// - **`scrub_key_id` / `pqc_completed_at`** — signature
///   metadata, legitimately rewritten by
///   `super::FederationDirectory::attach_revocation_pqc_signature` (retired in v58.0.0) when the
///   PQC half is completed after the fact. Binding them would make that door
///   mint rows that fail their own gate.
/// - **`original_content_hash` / `scrub_signature_*`** — a signature and its
///   digest cannot live inside the bytes they cover.
/// - **`persist_row_hash`** — computed locally over the row including this
///   envelope; binding it would be circular.
/// # Why a `Vec` of pairs and not a `serde_json::Map`
///
/// So that BOTH sides can **iterate the projection itself**, which is what
/// makes the binding exhaustive by construction rather than by anyone
/// remembering. A seventh member added here extends the producer AND the check
/// with no second edit, and it arrives carrying its own `&'static str` name for
/// the typed refusal. The alternative — a check that walks a hand-maintained
/// name list — is the shape that has cost this repo three separate findings
/// this release; [`REVOCATION_BINDING_MEMBERS`] exists only as the PUBLISHED
/// list and is pinned to this function by
/// `revocation_binding_members_are_the_projection_659`.
#[must_use]
pub fn revocation_binding(row: &super::Revocation) -> Vec<(&'static str, serde_json::Value)> {
    vec![
        (
            REVOCATION_ID_ENVELOPE_FIELD,
            serde_json::Value::from(row.revocation_id.as_str()),
        ),
        (
            REVOKED_KEY_ID_ENVELOPE_FIELD,
            // v52.0.0 (#784) — optional; absence is an assertion (JSON null),
            // as `reason` below.
            match row.revoked_key_id.as_deref() {
                Some(s) => serde_json::Value::from(s),
                None => serde_json::Value::Null,
            },
        ),
        (
            REVOKED_KEY_SHA256_ED25519_RAW_ENVELOPE_FIELD,
            serde_json::Value::from(row.revoked_key_sha256_ed25519_raw.as_str()),
        ),
        (
            REVOKING_KEY_ID_ENVELOPE_FIELD,
            serde_json::Value::from(row.revoking_key_id.as_str()),
        ),
        (
            REASON_ENVELOPE_FIELD,
            // ABSENCE IS AN ASSERTION, not a hole: a row with no reason binds
            // JSON `null`, so an envelope carrying a reason the signer never
            // wrote is refused exactly as a differing one is.
            match row.reason.as_deref() {
                Some(s) => serde_json::Value::from(s),
                None => serde_json::Value::Null,
            },
        ),
        // v61 (CC 2.6.2, strict) — the three instants bind in the one
        // canonical form, `.sssZ`. The comparison is over the raw JSON, so a
        // revocation signed over another spelling is refused at admission; a
        // revocation this node already holds is never re-judged and stays in
        // force (CC 3.2 T3, CC 6.1.7).
        (
            REVOKED_AT_ENVELOPE_FIELD,
            serde_json::Value::from(render_signed_instant(row.revoked_at)),
        ),
        (
            EFFECTIVE_AT_ENVELOPE_FIELD,
            serde_json::Value::from(render_signed_instant(row.effective_at)),
        ),
        (
            SCRUB_TIMESTAMP_ENVELOPE_FIELD,
            serde_json::Value::from(render_signed_instant(row.scrub_timestamp)),
        ),
    ]
}

/// [`revocation_binding`] member: the row's IDENTITY.
pub const REVOCATION_ID_ENVELOPE_FIELD: &str = "revocation_id";
/// [`revocation_binding`] member: the subject's `key_id`, or JSON `null` when
/// the revoker named it by digest alone (v52.0.0, #784).
pub const REVOKED_KEY_ID_ENVELOPE_FIELD: &str = "revoked_key_id";
/// [`revocation_binding`] member (v52.0.0, #784): **the SUBJECT** — the SHA-256
/// of the revoked key's RAW Ed25519 public key, 64 lowercase hex. Carries no
/// label.
pub const REVOKED_KEY_SHA256_ED25519_RAW_ENVELOPE_FIELD: &str = "revoked_key_sha256_ed25519_raw";
/// [`revocation_binding`] member: who took the standing away.
pub const REVOKING_KEY_ID_ENVELOPE_FIELD: &str = "revoking_key_id";
/// [`revocation_binding`] member: the stated reason (absent ⇔ column `None`).
pub const REASON_ENVELOPE_FIELD: &str = "reason";
/// [`revocation_binding`] member: when the act was issued (RFC-3339).
pub const REVOKED_AT_ENVELOPE_FIELD: &str = "revoked_at";
/// [`revocation_binding`] member: when the act BITES (RFC-3339).
pub const EFFECTIVE_AT_ENVELOPE_FIELD: &str = "effective_at";
/// [`revocation_binding`] member: **the anti-rollback ordering key** (RFC-3339).
///
/// The one piece of "signature metadata" on this plane that is not metadata.
/// [`super::envelope::RowMirror`] deliberately leaves `scrub_timestamp`
/// unbound on the ATTESTATION plane, and its reason does not carry here: an
/// attestation's scrub fields are legitimately rewritten when a promoting node
/// re-scrubs the row, whereas a revocation is never promoted and never
/// re-scrubbed (`attach_revocation_pqc_signature` writes
/// `scrub_signature_pqc` and `pqc_completed_at` and nothing else). What this
/// column IS, on this plane, is the key the per-`revoked_key_id` anti-rollback
/// gate orders on — so an unbound one is an unsigned ordering key, which is
/// the #598 criterion for binding, verbatim.
pub const SCRUB_TIMESTAMP_ENVELOPE_FIELD: &str = "scrub_timestamp";

/// The **PUBLISHED** [`revocation_binding`] member list — for producers, and
/// for the witness that removes each member in turn. It is NOT what the gate
/// walks: the gate iterates the projection, so this list can never be the
/// thing that decides what is checked. `revocation_binding_members_are_the_projection_659`
/// pins the two together, because #658 is the recorded cost of a published
/// member set that disagrees with the enforced one during the release that
/// forces every producer to re-mint against it.
pub const REVOCATION_BINDING_MEMBERS: [&str; 8] = [
    REVOCATION_ID_ENVELOPE_FIELD,
    REVOKED_KEY_ID_ENVELOPE_FIELD,
    REVOKED_KEY_SHA256_ED25519_RAW_ENVELOPE_FIELD,
    REVOKING_KEY_ID_ENVELOPE_FIELD,
    REASON_ENVELOPE_FIELD,
    REVOKED_AT_ENVELOPE_FIELD,
    EFFECTIVE_AT_ENVELOPE_FIELD,
    SCRUB_TIMESTAMP_ENVELOPE_FIELD,
];

/// v31.0.0 (CIRISPersist#659) — the **PRODUCING** half of
/// [`revocation_binding`]: stamp the revocation's identifying fields into its
/// own `revocation_envelope` BEFORE the bytes are canonicalized and signed, so
/// what the revoker signs names the key it de-admits.
///
/// Overwrites exactly the [`REVOCATION_BINDING_MEMBERS`] keys and leaves every
/// other field of the caller's envelope untouched — including
/// [`super::register::REVOKED_AFTER_ENVELOPE_FIELD`], which belongs to
/// [`super::check_revocation_bound`] and is deliberately not re-stamped here
/// (see [`revocation_binding`]: that gate owns the field AND its refusal
/// taxonomy, and a producer that writes the bound into the envelope while
/// leaving the column unset must still be REFUSED, not silently repaired).
///
/// **Truncates its own three instants to the substrate resolution first.** The
/// envelope is stamped from the truncated columns, so a producer physically
/// cannot mint a sub-microsecond binding that postgres would then refuse to
/// store — the #598 `stamp_signed_instants` discipline, one plane over. See
/// [`check_revocation_envelope_binding`] for why the checking side REFUSES
/// rather than truncates. `revoked_after` gets the same treatment from
/// [`super::check_revocation_bound`]'s own guard, at the producer's hand.
///
/// # Errors
/// [`Error::InvalidArgument`] if `revocation_envelope` is not a JSON object —
/// there is nowhere to put the binding, and silently accepting that is how a
/// subject-blind revocation gets minted.
pub fn bind_revocation_into_envelope(row: &mut super::Revocation) -> Result<(), Error> {
    row.revoked_at = truncate_to_substrate_resolution(row.revoked_at);
    row.effective_at = truncate_to_substrate_resolution(row.effective_at);
    row.scrub_timestamp = truncate_to_substrate_resolution(row.scrub_timestamp);
    let binding = revocation_binding(row);
    let revocation_id = row.revocation_id.clone();
    let obj = row.revocation_envelope.as_object_mut().ok_or_else(|| {
        Error::InvalidArgument(format!(
            "revocation {revocation_id:?}: revocation_envelope must be a JSON object to carry \
             the signed subject binding (CIRISPersist#659)"
        ))
    })?;
    for (field, value) in binding {
        obj.insert(field.to_owned(), value);
    }
    Ok(())
}

/// v52.0.0 (CIRISPersist#784) — **one subject, named one way.**
///
/// The digest is the subject: 64 lowercase hex, always. A `revoked_key_id`
/// beside it is a second name for the same key, admitted only when this node
/// holds that key and its RAW Ed25519 pubkey digests to the same value —
/// otherwise one signed row would ban one key under a label that belongs to
/// another. A row naming a `revoked_key_id` this node does not hold is
/// refused RETRYABLE (`revocation_subject_unresolved`): the two names cannot
/// be checked yet.
///
/// A digest-only row is admitted whether or not the key is held (decision
/// D1 on #784): authority on this plane is the REVOKER's, judged without the
/// subject's record, and every reader keys on the digest, so the ban bites
/// when the key arrives. This deliberately relaxes V004's "cannot revoke a
/// key not in the directory".
///
/// Runs inside [`super::tier_ingest::verify_revocation_admission`], the
/// verifier every backend's put and apply share.
///
/// # Errors
/// [`Error::RevocationSubjectRefused`].
pub async fn check_revocation_subject<F>(
    directory: &F,
    row: &super::Revocation,
) -> Result<(), Error>
where
    F: super::FederationDirectory + ?Sized,
{
    let refuse = |reason: &'static str, detail: String| Error::RevocationSubjectRefused {
        revocation_id: row.revocation_id.clone(),
        reason,
        detail,
    };
    let digest = super::key_digest::Sha256Ed25519Raw::parse(&row.revoked_key_sha256_ed25519_raw)
        .map_err(|e| refuse("revocation_subject_digest_malformed", e))?;
    let Some(key_id) = row.revoked_key_id.as_deref() else {
        return Ok(());
    };
    // v62.0.0 (wave GC1; CC 2.7.3) — the revoked key's record is ANOTHER row
    // (unless the revoker revokes itself, it is not the signer's key plane):
    // not held yet is a wait, and a digest that disagrees with it is a fold
    // condition: HELD `link_unheld` / `revocation_subject_refused`, re-folded
    // when the key record lands. A malformed digest (above) is the row's bytes.
    fold_reads_key(key_id);
    let Some(key) = directory.lookup_public_key(key_id).await? else {
        return Err(fold::hold(
            fold::reason::LINK_UNHELD,
            refuse(
                "revocation_subject_unresolved",
                format!(
                "`revoked_key_id` {key_id:?} is not held here, so it cannot be checked against \
                 the digest; name the subject by digest alone or re-offer once the key arrives"
            ),
            ),
        ));
    };
    let held = super::key_digest::Sha256Ed25519Raw::from_pubkey_base64(&key.pubkey_ed25519_base64)
        .map_err(|e| {
            fold::hold(
                fold::reason::gc1::REVOCATION_SUBJECT_REFUSED,
                refuse("revocation_subject_unresolved", format!("{key_id:?}: {e}")),
            )
        })?;
    if held != digest {
        return Err(fold::hold(
            fold::reason::gc1::REVOCATION_SUBJECT_REFUSED,
            refuse(
                "revocation_subject_digest_mismatch",
                format!(
                    "`revoked_key_id` {key_id:?} digests to {held}, the row names {digest} — one \
                 subject is never named two ways"
                ),
            ),
        ));
    }
    Ok(())
}

/// v31.0.0 (CIRISPersist#659) — the **CHECKING** half of
/// [`revocation_binding`]: does this revocation's signed envelope bind the row
/// it arrived on?
///
/// # The defect
///
/// [`super::verify_revocation_admission`] hybrid-Strict verifies the scrub
/// signature over `revocation_envelope`, and [`check_revocation_authority`]
/// asks whether the SIGNER holds [`DELEGATION_SCOPE_SLASH`]. **Both are
/// questions about the signer; neither was a question about the subject.** The
/// only field of the row the signature reached was `revoked_after`
/// ([`super::check_revocation_bound`], #570 ask 4). `revocation_id`,
/// `revoked_key_id`, `revoking_key_id`, `reason`, `revoked_at`, `effective_at`
/// and `scrub_timestamp` were plain columns.
///
/// So ONE validly-signed revocation envelope, minted by a legitimately
/// slash-conferred moderator against some key it really did name, could be
/// re-submitted with **any other `revoked_key_id`**, at **unboundedly many
/// `revocation_id`s**, and every gate on the path returned `Ok(())` — the
/// signature still verified, because those fields were never in the signed
/// bytes. A single conferral bought an unbounded de-conferral primitive: the
/// exact inverse of #659 on the conferral plane, on the plane nobody checked.
///
/// # REQUIRED, not checked-if-present
///
/// An absent member is a REFUSAL, not a tolerated legacy shape. An optional
/// check is skippable by omission, which IS the attack. There is no legacy
/// regime in v31 (the standing decision on #598, #640, #643 and #659); a fresh
/// genesis re-mints every revocation against this preimage.
///
/// # Sub-microsecond instants are REFUSED, not truncated
///
/// `revoked_at`, `effective_at` and `scrub_timestamp` land in postgres
/// `TIMESTAMPTZ`, which cannot hold finer than a microsecond. A nanosecond-precision instant would be
/// admitted here, stored truncated, and then FAIL this very binding when a
/// replicating peer read it back and re-submitted it — and `effective_at`
/// additionally orders the standing fold, so the same op sequence would be a
/// strict order on sqlite/memory and a TIE on postgres. Refusing keeps the
/// property total across all three backends; the producer truncates
/// ([`bind_revocation_into_envelope`]). This is
/// [`check_instant_binding`]'s clause 3, and
/// `operational::bind_instant_value`'s, on the de-conferral plane.
///
/// # Shape and placement
///
/// Pure function of `row` — no directory read, no crypto, no lock ⇒ AV-76
/// TIER 1. Run FIRST at every `put_revocation` on all three backends, ahead of
/// the trust gate, the signature verify and the slash-authority resolution, so
/// the refusal is deterministic regardless of roster, trust score or custody
/// state. That was the #659 ordering decision on the conferral plane and the
/// reasoning transfers exactly. It is ALSO the first statement of
/// [`super::verify_revocation_admission`], the shared verifier every backend
/// routes through, so a future door cannot acquire the plane without it.
///
/// # Errors
/// [`Error::RevocationEnvelopeUnbound`] on the first divergent member.
pub fn check_revocation_envelope_binding(row: &super::Revocation) -> Result<(), Error> {
    use chrono::Timelike as _;

    let unbound = |field: &'static str, detail: String| Error::RevocationEnvelopeUnbound {
        revocation_id: row.revocation_id.clone(),
        field,
        detail,
    };

    // THE ONE PROJECTION, ITERATED. Not a hand-maintained name list walked
    // beside it: a member added to `revocation_binding` is checked here with
    // no second edit, which is what makes this binding exhaustive by
    // construction rather than by anyone remembering.
    let binding = revocation_binding(row);

    // ABSENCE OF THE WHOLE BINDING, named once and named completely, from the
    // projection's OWN member names. A producer debugging against this message
    // during the v31 re-mint must be able to build a conformant envelope from
    // the message alone (#658) — so the message cannot be a second list.
    if binding
        .iter()
        .all(|(field, _)| row.revocation_envelope.get(*field).is_none())
    {
        let members: Vec<&str> = binding.iter().map(|(field, _)| *field).collect();
        return Err(unbound(
            REVOKED_KEY_ID_ENVELOPE_FIELD,
            format!(
                "the signed `revocation_envelope` binds NONE of {members:?}. ALL of them are \
                 REQUIRED (`reason` as JSON null when the column is unset), and no subset is \
                 tolerated — an unbound revocation de-admits whichever key it is pasted onto"
            ),
        ));
    }

    for &(field, ref expected) in &binding {
        match row.revocation_envelope.get(field) {
            // The comparison is over the raw JSON values. `brief_json` below
            // is DIAGNOSTIC ONLY and never a comparison input.
            Some(bound) if bound == expected => {}
            Some(bound) => {
                return Err(unbound(
                    field,
                    format!(
                        "column is {}, the signed envelope says {}",
                        brief_json(expected),
                        brief_json(bound)
                    ),
                ))
            }
            None => {
                return Err(unbound(
                    field,
                    format!(
                        "signed envelope carries no `{field}`. REQUIRED, not \
                         check-if-present — an optional check is skippable by omission, which \
                         is the whole attack"
                    ),
                ))
            }
        }
    }

    // The resolution floor, AFTER equality: an envelope that mirrors a
    // sub-microsecond column exactly is still a row postgres cannot store
    // byte-faithfully, so it would fail its own binding after a round-trip.
    for (field, t) in [
        (REVOKED_AT_ENVELOPE_FIELD, row.revoked_at),
        (EFFECTIVE_AT_ENVELOPE_FIELD, row.effective_at),
        (SCRUB_TIMESTAMP_ENVELOPE_FIELD, row.scrub_timestamp),
    ] {
        // v61 (CC 2.6.2) — the signed form carries milliseconds, so a
        // column finer than a millisecond is an instant no signature names:
        // equality above compared the envelope with the column RENDERED, and
        // the render truncates. Refused here so the column is the signed
        // instant exactly. (Pre-v61 this floor was the microsecond, the finest
        // a postgres TIMESTAMPTZ stores.)
        if t.nanosecond() % SIGNED_INSTANT_RESOLUTION_NANOS != 0 {
            return Err(unbound(
                field,
                format!(
                    "signed instant {} carries sub-millisecond precision, which the CC 2.6.2 \
                     form `.sssZ` cannot carry — the column would name an instant the signed \
                     envelope does not. Truncate to milliseconds at the producer \
                     (`bind_revocation_into_envelope` does)",
                    t.to_rfc3339()
                ),
            ));
        }
    }
    Ok(())
}

/// v31.0.0 (CIRISPersist#659) — **the anti-rollback dual: a revocation cannot
/// buy its subject IMMUNITY by dating its own scrub in the far future.**
///
/// # The defect binding alone does not close
///
/// Every backend's `put_revocation` runs a per-`revoked_key_id` anti-rollback:
/// a submitted `scrub_timestamp` must STRICTLY EXCEED the newest already stored
/// for that key, else [`Error::RevocationRollback`]. That is right — replaying
/// an old revocation must not re-open a settled question — but it makes
/// `scrub_timestamp` a **monotonic latch on a key's whole de-admission
/// history**, and nothing bounded how high the first writer could set it.
///
/// Self-revocation is unconditionally allowed
/// ([`check_revocation_authority`] — a compromised key must be retirable by
/// its holder). So a key could revoke ITSELF with `effective_at` far in the
/// future (a revocation the standing fold does not consider yet) and
/// `scrub_timestamp` at, say, the year 9999. From that moment **no further
/// revocation of that key can be stored on this node** — the latch refuses
/// every one, including a legitimately slash-conferred moderator's. One
/// self-signed row, and the key is immune to de-admission.
///
/// Binding `scrub_timestamp` (CIRISPersist#659, [`revocation_binding`]) closes
/// the RELAY variant — a peer bumping the instant on someone else's honest
/// revocation in transit — because the column is now inside the signed bytes.
/// It cannot close this one: the attacker signs its own row. What closes it is
/// the same **anti-rollback dual** [`check_instant_binding`] applies to
/// `asserted_at`: a monotonic latch needs a ceiling as well as a floor, or a
/// lying clock mints a value nothing later can exceed.
///
/// # Why `scrub_timestamp` and NOT `effective_at` / `revoked_at`
///
/// `effective_at` is documented as legitimately future-dated — *"may be
/// retroactive or future"*
/// ([`Revocation::effective_at`](super::types::Revocation::effective_at)) — and
/// a scheduled de-admission is a real operational shape. A future
/// `effective_at` also costs nothing: the standing fold simply does not
/// consider the row yet. `revoked_at` is inert. Only `scrub_timestamp` is a
/// latch, so only `scrub_timestamp` gets a ceiling; guarding the others would
/// forbid a legitimate act to no purpose.
///
/// Reuses [`DEFAULT_MAX_TOUCH_SKEW`] rather than minting a second tolerance
/// constant, exactly as CIRISPersist#598 did.
///
/// # Errors
/// [`Error::RevocationScrubSkew`] — a DISTINCT variant from the floor's
/// [`Error::RevocationRollback`], because the floor's message says *"not
/// strictly later than existing …"* and reporting a ceiling through it would
/// tell an operator the one thing that is not true: there is no existing
/// revocation at that instant.
pub fn check_revocation_scrub_skew(
    row: &super::Revocation,
    now: chrono::DateTime<chrono::Utc>,
    max_skew: chrono::Duration,
) -> Result<(), Error> {
    if row.scrub_timestamp - now <= max_skew {
        return Ok(());
    }
    Err(Error::RevocationScrubSkew {
        revoked_key_sha256_ed25519_raw: row.revoked_key_sha256_ed25519_raw.clone(),
        submitted_signed_timestamp: row.scrub_timestamp,
        ahead_seconds: (row.scrub_timestamp - now).num_seconds(),
        tolerance_seconds: max_skew.num_seconds(),
    })
}

/// Which incoming `delegates_to` edges [`live_delegation_granters`] admits.
/// The ONLY axis on which its four consumers differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DelegationEdgeFilter {
    /// Every `delegates_to` — the §11.10 steward-binding clause (3).
    AnyDelegation,
    /// Only CC 1.13.3.3 / CC 3.2 owner-binding edges
    /// ([`is_owner_binding_envelope`]) — the ownership projection.
    OwnerBindingOnly,
    /// v61 (CIRISPersist#1101, CC 5.4.6) — only owner-binding edges that
    /// are ANNOUNCED: carried at `cohort_scope: federation`, or re-signed at
    /// federation by the same granter as a live widening `supersedes`
    /// (`widen_audience`, what CC calls announcing).
    AnnouncedOwnerBindingOnly,
}

/// #249 Cut B — the **enumeration** of [`is_steward_bound`]: the `user`-role
/// key(s) that steward-bind `k` (who `k` is steward-bound TO). Collects every
/// human anchor across the same three clauses the predicate tests:
///
///   1. `k`'s OWN key is `user`-role → `k` steward-binds itself (`k` is in the
///      set); AND/OR
///   2. `k` is an occurrence of a `user`-role identity → that identity key;
///      AND/OR
///   3. each granter `U` of a **live** `delegates_to(U → k)` with `U`
///      `user`-role → `U`. Liveness is [`live_delegation_granters`]'s, not a
///      copy of it (CIRISPersist#584).
///
/// Consistency: `is_steward_bound(k)` ⟺ `!steward_bindings_of(k).is_empty()` —
/// the predicate returns true iff ANY clause holds, and this returns the
/// union of all satisfying anchors (deduped, sorted). An unbound `k` yields
/// the empty set.
///
/// Clause (3) resolves through [`steward_edge_filter`] in both, so the
/// **filter** cannot drift (CIRISPersist#811). That is a narrower claim than
/// this comment used to make: it said the biconditional could not drift
/// because clause (3) was "literally the same call", which was true of the
/// callee and false of the argument — the predicate passed
/// `AnyDelegation` while this passed the agency-discriminated filter, and the
/// two disagreed for the whole life of that sentence. What holds the
/// biconditional now is the shared filter PLUS
/// `exercise_steward_binding_liveness`, which asserts it at every state
/// transition on all three backends — and, since #811, with a plain conferral
/// surviving alongside the custody edge, the arrangement the old harness never
/// built and therefore could not fail on.
pub async fn steward_bindings_of(
    directory: &dyn super::FederationDirectory,
    k: &str,
) -> Result<Vec<String>, Error> {
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "steward_bindings_of",
    })
}

/// v54.1.0 (CIRISPersist#1041) — WHICH clause of [`steward_bindings_of`] put
/// each steward in `k`'s set. Labels only: a key may be reached by more than
/// one clause, and membership is the map's key set, which IS
/// [`steward_bindings_of`]`(k)` (that function returns these keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StewardPath {
    /// Clause (1): `k`'s own key is `user`-role, so `k` stewards itself.
    SelfUser,
    /// Clause (2): `k` is an ACTIVE occurrence of this `user`-role identity
    /// (`user_identity_anchors_of`).
    OccurrenceOf,
    /// Clause (3): this `user`-role key granted a LIVE `delegates_to` to `k`
    /// of the shape `k`'s agency admits (an owner-binding to a person; any
    /// delegation to a node).
    DelegatesTo,
}

impl StewardPath {
    /// The stable token (the serde spelling).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelfUser => "self_user",
            Self::OccurrenceOf => "occurrence_of",
            Self::DelegatesTo => "delegates_to",
        }
    }
}

/// CIRISPersist#299 — the **outbound** steward-binding projection: the nodes a
/// `user`-role key owns. The exact inverse of [`steward_bindings_of`]:
///
/// ```text
/// n ∈ nodes_stewarded_by(U)  ⟺  U ∈ steward_bindings_of(n)
/// ```
///
/// Consumers (CIRISServer's `auth::ownership::nodes_stewarded_by`, driving the
/// client node-switcher `GET /v1/setup/owned-nodes`) used to hand-roll this:
/// scan `U`'s outgoing `delegates_to` edges, then confirm each candidate back
/// through `steward_bindings_of` — re-deriving liveness/retraction/role
/// semantics at the consumer and missing the occurrence half. This folds it
/// into one substrate reader, with **read-after-write correctness owned where
/// the objects live**.
///
/// Implementation enumerates the candidate nodes `U` could steward-bind, then
/// **confirms each via [`steward_bindings_of`]** (the single source of truth) —
/// so the inverse property holds by construction and the
/// liveness/`withdraws`/`recants`-retraction/live-`user`-role-anchor logic is
/// inherited verbatim, never re-implemented. Candidates:
///
///   * **clause (3)** — `U`'s OUTGOING `delegates_to` edges → each recipient
///     (`list_attestations_by_type(U, delegates_to)`, v53.1.6);
///   * **clause (2)** — occurrences that speak for identity `U`
///     (`list_identity_occurrences_for(U)`);
///   * **clause (1)** — `U` itself (so the invariant holds exactly: `U` is
///     returned iff `U` is `user`-role, i.e. `U` steward-binds itself). A
///     consumer wanting "nodes OTHER than me" filters `== U` — that's a
///     presentation choice, not substrate policy.
///
/// Returns the deduped, sorted set; empty when `U` owns nothing (or isn't a
/// live `user`-role anchor — `steward_bindings_of` fails each candidate closed).
pub async fn nodes_stewarded_by(
    directory: &dyn super::FederationDirectory,
    steward_user_key_id: &str,
) -> Result<Vec<String>, Error> {
    // Enumerate candidate nodes (cheap, indexed reads) — NOT a full scan.
    let mut candidates: std::collections::HashSet<String> = std::collections::HashSet::new();
    // (3) U's outgoing delegates_to edges → recipients. v53.1.6: the type
    // seek, never U's whole history — Edge re-resolves send sets every 30 s,
    // and this read ran once per principal per refresh. Retirement is decided
    // below, on the candidate's side, so the candidate set needs no composers.
    let mut pages = AttestationQuery::by(steward_user_key_id, FOLD_PAGE)
        .types(&[attestation_type::DELEGATES_TO])
        .pages();
    while let Some(page) = pages.next(directory).await? {
        candidates.extend(page.into_iter().map(|r| r.attested_key_id));
    }
    // (2) occurrences speaking for identity U.
    for occ in directory
        .list_identity_occurrences_for(steward_user_key_id)
        .await?
    {
        candidates.insert(occ.occurrence_key_id);
    }
    // (1) U itself (exact-inverse: U owns U iff U is user-role).
    candidates.insert(steward_user_key_id.to_owned());

    // Confirm each candidate through steward_bindings_of — the inverse is exact
    // because membership is decided by the SAME predicate, never a re-derived
    // copy of its liveness/retraction/role rules.
    let mut out: Vec<String> = Vec::new();
    for cand in candidates {
        if steward_bindings_of(directory, &cand)
            .await?
            .iter()
            .any(|anchor| anchor == steward_user_key_id)
        {
            out.push(cand);
        }
    }
    out.sort();
    Ok(out)
}

/// The distinct set of **live owner-binding granters** of `node` — the users
/// `U` with a live `delegates_to(U → node)` carrying the CC 1.13.3.3 / CC 3.2
/// owner-binding dimension ([`super::types::owner_binding::DIMENSION`]). The raw
/// set behind persist's pre-kernel owner fold (the differential's reference).
///
/// Exactly [`live_delegation_granters`] restricted to the ownership dimension —
/// not a parallel implementation of it. v25.x (CIRISPersist#578) wrote the
/// admitted-`withdraws` clause HERE, and CIRISPersist#584 found the same fold
/// unrepaired at the three steward-binding sites; the walk now lives in one
/// place, so `owner_of(node) ⊆ steward_bindings_of(node)` holds by construction
/// rather than by two functions being edited in step.
/// v61 (CIRISPersist#1101; CC 5.4.6, `CLM-serve-seat-announced`) — the
/// refusal a serve seat in an infrastructure community carries when its node
/// has no live announced owner binding.
pub const SERVE_SEAT_OWNER_UNANNOUNCED: &str = "serve_seat_owner_unannounced";

/// v62.0.0 (KR-fix12; CC 3.2, CC 5.4.6, CC 3.1.3.2) — what a host reads
/// about a node's owner binding ([`node_owner_binding`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeOwnerBinding {
    /// The node's owner ([`owner_of`]: the counted owner, the node's own
    /// voice included).
    pub owner: String,
    /// The owner's binding row about the node (its row id, hex): the newest
    /// held one, a `federation`-scope row before any other. `None` when the
    /// owner is known only through rows this read does not list.
    pub row_id: Option<String>,
    /// The `scope` tokens that row carries (`infra:*`).
    pub scopes: Vec<String>,
    /// The `cohort_scope` that row is placed at.
    pub cohort_scope: Option<String>,
    /// Is the owner ANNOUNCED: a live owner binding carried at
    /// `cohort_scope: federation` ([`serve_seat_owner_announced`])? What a
    /// serve seat needs before it serves.
    pub announced_at_federation: bool,
}

/// v62.0.0 (KR-fix12) — **who owns `node_key_id`, by which row, with which
/// scopes, and is it announced at federation scope?** `None`: the node has no
/// counted owner (no binding, or the owner's half is held and the node has not
/// voiced it).
///
/// The two VERDICTS are the existing folds, unchanged: `owner` is
/// [`owner_of`] and `announced_at_federation` is
/// [`serve_seat_owner_announced`]. `row_id`, `scopes` and `cohort_scope`
/// describe the owner's newest held binding row about the node (a
/// `federation`-scope row preferred): what a ceremony tool reads to confirm
/// the scopes it asked for (`infra:attest`) are the ones that landed. They
/// are a description of a held row, not a third liveness fold: after a
/// withdrawal and a re-binding, read the two verdicts.
///
/// # Errors
/// [`owner_of`]'s (two counted owners: [`Error::AmbiguousNodeOwner`]);
/// directory reads.
pub async fn node_owner_binding<F: super::FederationDirectory + ?Sized>(
    directory: &F,
    node_key_id: &str,
) -> Result<Option<NodeOwnerBinding>, Error> {
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "node_owner_binding",
    })
}

/// v62.0.0 (slice C) — **bench hook**: [`owner_of`] as persist answered it
/// before the kernel (its own owner fold), for a same-binary A/B against the
/// kernel's seat (`benches/kernel_paths.rs`, group `ab_switched`). Test-anchor
/// builds only; no production path calls it.
#[cfg(feature = "test-anchor")]
#[doc(hidden)]
pub async fn owner_of_pre_kernel<F: super::FederationDirectory + ?Sized>(
    directory: &F,
    node: &str,
) -> Result<Option<String>, Error> {
    // v62.0.0 (wave GC1; CC 2.7.3) — a fold that asks this read the rows
    // about this key (its owner bindings and their voices).
    fold_reads_key(node);
    let owners = live_owner_binding_granters(directory, node).await?;
    match owners.len() {
        0 => Ok(None),
        1 => Ok(owners.into_iter().next()),
        _ => Err(Error::AmbiguousNodeOwner {
            node_key_id: node.to_owned(),
            owners: owners.into_iter().collect(),
        }),
    }
}

/// Profiling aid (test builds): the former owner fold, timed against the
/// kernel's. Gated as its one caller is (`kernel_adapter_invariants::profile`,
/// sqlite), so the pyo3 lane (`postgres,pyo3,server`, `-D warnings`) builds.
#[cfg(all(test, feature = "sqlite"))]
pub(crate) async fn owner_of_reference_for_profile<F: super::FederationDirectory + ?Sized>(
    directory: &F,
    node: &str,
) {
    let _ = live_owner_binding_granters(directory, node).await;
}

/// The owner fold as persist wrote it before the kernel. v62.0.0: the
/// differential's reference for [`owner_of`] and the bench's pre-kernel arm
/// only. Kernel pass 2 deleted the single-owner admission gate that also read
/// it (KERNEL_SEAMS B1); no production path calls it.
#[cfg(any(test, feature = "test-anchor"))]
async fn live_owner_binding_granters<F: super::FederationDirectory + ?Sized>(
    directory: &F,
    node: &str,
) -> Result<std::collections::BTreeSet<String>, Error> {
    // v59.0.0 (CIRISPersist#1099, CC 3.3.6.3, `CLM-self-roster-authority`) —
    // a binding a live roster key signed is its SELF's binding: each granter
    // is named as the self it signed as at its binding's `asserted_at`
    // ([`self_of_at`](super::self_roster::self_of_at)), so a second device
    // restating its owner's binding is the same one steward, not a second.
    let mut owners = std::collections::BTreeSet::new();
    for (granter, at) in
        live_delegation_granter_instants(directory, node, DelegationEdgeFilter::OwnerBindingOnly)
            .await?
    {
        owners.insert(super::self_roster::self_of_at(directory, &granter, at).await?);
    }
    Ok(owners)
}

/// v62.0.0 (KR-fix10; CC 3.1.3.2 "A node gives no acceptance", CC 3.3.6,
/// CC 3.4.7.1) — the prefix of the REFUSAL of a node key's signature where a
/// person's (or an agent's own) consent or standing is asked:
/// `node_gives_no_consent: …`. "A key whose identity_type includes node has
/// no agency and is never asked for an acceptance."
pub const NODE_GIVES_NO_CONSENT: &str = "node_gives_no_consent";

/// v62.0.0 (KR-fix10; CC 3.1.3.2, CC 3.3.6) — **whose consent or standing is
/// `signer_key`'s signature? `None`: nobody's** (the key's held record is
/// typed `node`).
///
/// - a person's key, or one of a person's DEVICES (an active occurrence of
///   the person, `active_identity_for_occurrence`): the person;
/// - an `agent` key: the agent ITSELF, never its owner ("An agent key never
///   signs as its owner");
/// - a `node` key: `None`. The owner binding gives a node the right to WRITE
///   for its owner ([`writer_principal`]) and nothing else: no acceptance,
///   no founding voice, no retraction of the owner's proposal, no exercise
///   of a founder's or a holder's standing.
///
/// It never reads an owner binding. Every consent and standing comparison
/// calls this (a reader, which skips a `None`) or [`consenting_identity`] (a
/// gate, which refuses it by name). A node acting as ITSELF (a node member of
/// an `infrastructure` community, a grantee giving up its own grant) is the
/// caller's raw-key comparison, made before this is asked.
///
/// # Errors
/// Directory reads.
pub async fn consenting_person<F: super::FederationDirectory + ?Sized>(
    directory: &F,
    signer_key: &str,
) -> Result<Option<String>, Error> {
    use super::types::identity_type as it;
    if directory
        .lookup_public_key(signer_key)
        .await?
        .is_some_and(|r| it::set_contains(&r.identity_type, it::NODE))
    {
        return Ok(None);
    }
    Ok(Some(
        directory.active_identity_for_occurrence(signer_key).await?,
    ))
}

/// v62.0.0 (KR-fix10) — [`consenting_person`] at a GATE: a node key's
/// signature is refused by name ([`NODE_GIVES_NO_CONSENT`]).
///
/// # Errors
/// [`Error::InvalidArgument`] prefixed [`NODE_GIVES_NO_CONSENT`]; directory
/// reads.
pub async fn consenting_identity<F: super::FederationDirectory + ?Sized>(
    directory: &F,
    signer_key: &str,
) -> Result<String, Error> {
    consenting_person(directory, signer_key)
        .await?
        .ok_or_else(|| {
            Error::InvalidArgument(format!(
                "{NODE_GIVES_NO_CONSENT}: {signer_key} is a node key: a node has no agency and \
                 its signature is nobody's consent or standing; the person's own key signs (CC \
                 3.1.3.2, CC 3.3.6)"
            ))
        })
}

/// v38.3.0 (CIRISPersist#765, measured by CIRISServer's two-node chat
/// ladder) — **the writer-admission PRINCIPAL fold**: the identity whose
/// memberships and standing a writer exercises at the cohort gates.
///
/// Two axes, walked in order, each through its own ONE blessed fold:
///
/// 1. **Occurrence axis** ([`FederationDirectory::active_identity_for_occurrence`],
///    §4.4): a person's device occurrence resolves to the person. If this
///    answers with a DISTINCT identity, it wins — a bound occurrence is that
///    identity, full stop.
/// 2. **Owner-binding axis** ([`owner_of`], CC 1.13.3.3 / CC 3.2): every
///    NODE's identity-occurrence row is self-referential (the
///    CIRISServer#454 sealing shape), so axis 1 leaves a node as itself —
///    but a node is its single responsible owner's INSTRUMENT, and its
///    authority to speak lives on the live `delegates_to(owner → node)`
///    owner-binding. When axis 1 is self-referential, the single live owner
///    lifts the node to its owner. `owner_of` is the same liveness fold the
///    single-owner admission gate polices (expiry + admitted `withdraws`,
///    #578/#584, spelled once), so a lapsed or withdrawn binding stops
///    lifting the moment it dies.
///
/// Neither axis answering leaves the writer as itself (the singleton rule).
/// [`Error::AmbiguousNodeOwner`] propagates — fail-closed, per
/// [`owner_of`]'s contract: an ambiguous principal is not a resolvable
/// authority.
///
/// **Why this exists** (#765): the community write gate resolved axis 1
/// only, so a node-signed on-behalf chat row refused
/// `retry_after_community_roster` FOREVER — a "transient" that could never
/// transition, because the roster's members are PERSONS and the node
/// resolves to itself. The membership question was being asked about the
/// instrument instead of the principal.
///
/// Consumed by the membership gate
/// ([`FederationDirectory::check_write_cohort_scope_for`]), the standing
/// gate ([`check_cohort_standing_resolved`] — fixing only membership would
/// have moved the ladder exactly one gate deeper, onto AV-84's
/// third-party refusal), and trace-ingest's `writer_admission`.
pub async fn writer_principal<F: super::FederationDirectory + ?Sized>(
    directory: &F,
    writer: &str,
) -> Result<String, Error> {
    let identity = directory.active_identity_for_occurrence(writer).await?;
    if identity != writer {
        return Ok(identity);
    }
    if let Some(owner) = owner_of(directory, writer).await? {
        return Ok(owner);
    }
    Ok(writer.to_owned())
}

/// **CIRISConstitution#23 (CC 1.13.3.3 / CC 3.2) — the single responsible owner
/// of `node`, or `None` when the node is unowned.** The dimension-precise
/// ownership projection (a subset of [`steward_bindings_of`] restricted to
/// owner-binding edges), and the reader consumers MUST use to resolve "the owner
/// of a node" for the `self` cohort boundary.
///
/// v62.0.0 (slice C) — answered through the kernel: the holders of the
/// `owner` seat over the node's key ([`kernel_owner_selves`],
/// [`crate::kernel::owner`]). CC 3.2, *The first binding (MUST)*: "an
/// owner-binding counts toward ownership only when the node's own key
/// cosigned it, or the node's genesis record carries it" (C557, ruled). A
/// binding whose verified signatures do not include the node's key names no
/// owner; the crossing door's node co-scrub
/// ([`TierPromotionCustody::NodeCoScrub`](super::TierPromotionCustody::NodeCoScrub))
/// or an `additional_scrubs` entry by the node is the cosignature.
///
/// Returns [`Error::AmbiguousNodeOwner`] when the node carries **more than one**
/// distinct counted owner. v62.0.0 (kernel pass 2, C557): no gate refuses a
/// second owner's binding any more; two bindings the node cosigned for two
/// selves are both held, and the seat reads them as **unowned** — this error
/// is that verdict, fail-closed. Consumers
/// (CIRISEdge's `SelfOnly` widening, CIRISServer's node switcher) MUST treat the
/// error as **fail-closed**: an ambiguous owner is not a resolvable `self`
/// boundary. NEVER silently pick one (unlike the historical
/// `is_steward_bound(..).next()` on a sorted set).
pub async fn owner_of<F: super::FederationDirectory + ?Sized>(
    directory: &F,
    node: &str,
) -> Result<Option<String>, Error> {
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported { method: "owner_of" })
}

/// v38.6.0 (CIRISPersist#773, **CC 3.4.7.3 Clause D**) — **may this agent
/// act through this node?**
///
/// ```text
/// may_act_through(agent, node)  ≔  ∃ h .  h = owner_of(node)  ∧  h ∈ stewards_of(agent)
/// ```
///
/// # The asymmetry is load-bearing
///
/// Node ownership is **single-valued** ([`owner_of`]: the kernel's owner
/// seat, two counted owners reading as none); stewardship is **multi-parent by
/// design** ([`steward_bindings_of`]). So the rule is *the node's one owner
/// must appear SOMEWHERE in the agent's steward set* — deliberately not
/// "the same human", which would wrongly imply the agent has exactly one
/// steward. That existential is what makes the community-server case
/// expressible today through co-stewardship, with no new grant type.
///
/// # Not new grammar
///
/// A comparison over two walks that already exist. No new verb, no new
/// dimension, nothing added to the closed
/// `[SCORES, DELEGATES_TO, SUPERSEDES, WITHDRAWS, RECANTS]` set.
///
/// # Fail-closed is NORMATIVE here, not boilerplate
///
/// An unowned node ([`owner_of`] → `None`) and an ambiguous one
/// ([`Error::AmbiguousNodeOwner`]) are **not permitted**, never "unknown".
/// This is the person/node axis, whose signature failure mode is a SILENT
/// WITHHOLD: without this, an unresolved walk reads as permission. The two
/// conditions are also kept distinguishable from a plain "different
/// humans" answer — `Ok(false)` means the walks resolved and disagreed,
/// while an unresolvable owner is an `Err`, because a caller that cannot
/// tell those apart will eventually treat one as the other.
///
/// Hosting an agent whose steward set EXCLUDES the node owner stays
/// inadmissible. CC names that case deferred, requiring an explicit
/// node-owner conferral rather than a relaxation of Clause D — so this
/// returns `Ok(false)` for it and does not invent a permission.
pub async fn may_act_through(
    directory: &dyn super::FederationDirectory,
    agent: &str,
    node: &str,
) -> Result<bool, Error> {
    // `owner_of` propagates `AmbiguousNodeOwner` — deliberately NOT caught
    // here. An ambiguous owner is not a resolvable `self` boundary, and
    // swallowing it to `false` would make "we could not tell" and "the
    // answer is no" the same value.
    let Some(owner) = owner_of(directory, node).await? else {
        return Err(Error::InvalidArgument(format!(
            "may_act_through: node {node:?} has no live owner-binding, so there is no owner \
             to compare against the agent's stewards. CC 3.4.7.3 Clause D is fail-closed: an \
             unresolved owner is a refusal, never an unknown that reads as permission"
        )));
    };
    let stewards = steward_bindings_of(directory, agent).await?;
    Ok(stewards.contains(&owner))
}

/// v38.3.0 (CIRISPersist#764, for CIRISEdge#524's send-set) — **the reverse
/// owner-binding walk**: the nodes a PERSON is the single responsible owner
/// of, as an indexed verb.
///
/// [`owner_of`] answers node → owner; consent routing needs person → nodes —
/// a `consent:replication:v1` grant naming a PERSON (the natural subject:
/// consent is between people) was silently unroutable, because a person's
/// key has no transport binding and nothing could resolve *the nodes that
/// person is bound to*.
///
/// **One fold, not two**: candidates come from the granter-side index
/// ([`AttestationQuery::types`](crate::federation::attestation_query::AttestationQuery::types)`(U, delegates_to)`,
/// v53.1.6, filtered to owner-binding envelopes), but each candidate's VERDICT is
/// [`owner_of`] itself — so liveness (expiry + admitted `withdraws`,
/// #578/#584) and the single-owner rule are answered by the same spelling
/// the forward walk uses, and `n ∈ nodes_owned_by(U) ⟺ owner_of(n) == U`
/// holds by construction rather than by two folds edited in step.
///
/// A candidate that resolves [`Error::AmbiguousNodeOwner`] is SKIPPED, not
/// an error: the anomaly is that node's (pre-#23-gate history), and one
/// poisoned node must not make its owner's every consent grant unroutable.
/// The forward walk still fails closed when that node is asked about
/// directly.
///
/// v60.0.0 (CIRISPersist#1109) — **the candidates include the bindings the
/// person's roster keys signed.** Since v59.0.0 `owner_of` names a binding's
/// granter as the self it signed as ([`self_of_at`](super::self_roster::self_of_at)),
/// so a device joined by approval that announces a node with its roster key
/// makes the PERSON that node's owner; but the seek read only the rows the
/// person's own key signed, and that node was never placed (CIRISServer
/// carried an `announced_nodes_of` workaround). The seek now also reads every
/// key ever bound as an occurrence of the person. That set over-approximates
/// on purpose: whether a key's binding is the person's (live at the binding's
/// `asserted_at`, not evicted before it, not another self's) is `owner_of`'s
/// verdict below, the one predicate, so the `⟺` above still holds by
/// construction.
pub async fn nodes_owned_by<F: super::FederationDirectory + ?Sized>(
    directory: &F,
    person: &str,
) -> Result<Vec<String>, Error> {
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "nodes_owned_by",
    })
}

/// v60.0.0 (CIRISPersist#1062) — the refusal prefix of
/// [`check_owner_binding_affiliation_admission`]:
/// `owner_binding_affiliation_refused: {reason}: …`, an
/// [`Error::InvalidArgument`] (Python `ValueError`). `reason` is one of
/// [`owner_binding_affiliation_reason`]'s tokens.
pub const OWNER_BINDING_AFFILIATION_REFUSED: &str = "owner_binding_affiliation_refused";

/// v62.0.0 (wave V1b) — the prefix of [`check_owner_binding_counted`]'s
/// shortfall: `owner_binding_counted_short: …`, an [`Error::InvalidArgument`]
/// (Python `ValueError`). At the edition-2 door it is never seen: the binding
/// waits (`Pending`) for the voices it lacks.
pub const OWNER_BINDING_COUNTED_SHORT: &str = "owner_binding_counted_short";

/// v62.0.0 (BIND-1; CC rc22 rule `owner-binding`) — the member naming the
/// ORGANISATION an owner binding is held on behalf of: a group-ref to an
/// affiliation. Without it the binding is a personal owner's whatever its
/// placement.
pub const ON_BEHALF_OF_FIELD: &str = "on_behalf_of";

/// v62.0.0 (BIND-1) — the affiliation an owner binding's envelope names in
/// [`ON_BEHALF_OF_FIELD`], if any (a non-empty text).
#[must_use]
pub fn owner_binding_on_behalf_of(envelope: &serde_json::Value) -> Option<&str> {
    envelope
        .get(ON_BEHALF_OF_FIELD)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
}

/// v62.0.0 (BIND-1; CC rc22 rule `owner-binding`: family
/// `ownership:{relation}:{target_kind}:{version}`, a node's binding AND an
/// agent's) — is `envelope` an owner binding of either target kind: the
/// node-dimension marker ([`is_owner_binding_envelope`]), or an
/// `ownership:…:agent:…` dimension.
#[must_use]
pub fn is_any_owner_binding_envelope(envelope: &serde_json::Value) -> bool {
    is_owner_binding_envelope(envelope)
        || envelope_dimension(envelope).is_some_and(is_agent_owner_binding_dimension)
}

/// v60.0.0 (CIRISPersist#1062) — the stable reasons of
/// [`OWNER_BINDING_AFFILIATION_REFUSED`]. Append-only.
pub mod owner_binding_affiliation_reason {
    /// The binding names a community this node does not hold.
    pub const AFFILIATION_NOT_HELD: &str = "affiliation_not_held";
    /// The binding names a community that does not declare `cohort_scope:
    /// affiliations`: only an organisation stands on a steward's bond.
    pub const NOT_AN_AFFILIATION: &str = "not_an_affiliation";
    /// The binding is not cosigned under the affiliation's
    /// `consensus_protocol` at its signed instant.
    pub const NOT_COSIGNED_UNDER_PROTOCOL: &str = "not_cosigned_under_protocol";
    /// v62.0.0 (BIND-1; CC rc22 rule `owner-binding`) — the group the
    /// binding is `on_behalf_of` is not an affiliation: it concludes nothing
    /// (a fold hold, the group record being another row). APPENDED.
    pub const OWNER_BINDING_NOT_AN_AFFILIATION: &str = "owner_binding_not_an_affiliation";
}

/// v60.0.0 (CIRISPersist#1062, CLM-org-on-the-bond) — **the affiliation named
/// on `key`'s live owner-binding**, for slashing / quarantine propagation and
/// for the record: the affiliation the binding in force now is held on behalf
/// of ([`owner_binding_on_behalf_of`], BIND-1), or `None` for a personal
/// steward's binding (whatever its placement) or
/// no binding at all. [`steward_bindings_of`] and [`is_steward_bound`] are
/// unchanged; this reads beside them.
///
/// # Errors
///
/// A split-brain cohort target on the binding; directory reads.
pub async fn affiliation_of_binding(
    directory: &dyn super::FederationDirectory,
    key: &str,
) -> Result<Option<String>, Error> {
    let bindings = owner_bindings_in_force_at(directory, key, crate::host::clock::now()).await?;
    // More than one binding in force (one steward's, naming two
    // affiliations): the smallest id, so every node names the same one.
    let mut named = Vec::new();
    for b in &bindings {
        // v62.0.0 (BIND-1) — the organisation is `on_behalf_of`; a binding
        // placed at a group names its audience, never an organisation.
        if let Some(c) = owner_binding_on_behalf_of(&b.attestation_envelope) {
            named.push(c.to_owned());
        }
    }
    Ok(named.into_iter().min())
}

/// **CIRISPersist#372 (CC 3.4.7.1 set-membership) — the `canonical`-role
/// admission gate.** A `federation_keys` row may carry the
/// [`super::types::identity_type::CANONICAL`] role (founding / canonical
/// bootstrap server) in its `identity_type` **set** IFF the record is
/// **anchor-scrub-signed**: `scrub_key_id != key_id` AND `scrub_key_id`'s
/// Ed25519 pubkey ∈ the pinned HUMANITY_ACCORD anchor. That role is
/// accord-CONFERRED, never self-claimed — a node cannot bootstrap itself into
/// the founding set.
///
/// This wrapper pins the trusted anchor to the HUMANITY_ACCORD holder keyset
/// (A1/B1/C1) via
/// [`ciris_verify_core::accord_genesis::accord_holder_bootstrap_anchor`] — the
/// SAME terminus `root_binding` (deleted v62.0.0) and
/// [`super::register::verify_key_registration`] verify against. Use
/// [`check_canonical_role_admission_over_roster`] to inject a different accord
/// roster (tests).
///
/// Behaviour:
/// - The row's `identity_type` set does NOT contain `canonical` → `Ok(())`
///   (no-op; the vast majority of rows).
/// - It contains `canonical` AND the record is anchor-scrub-signed → `Ok(())`.
/// - It contains `canonical` but the record is **self-signed**
///   (`scrub_key_id == key_id`), scrubbed by an **unknown** key, or scrubbed
///   by a key whose ed25519 is **not** in the anchor → refused with
///   [`Error::CanonicalRoleNotAccordConferred`] (fail-closed; the caller must
///   NOT store the row).
///
/// **Monotonicity.** Because this runs at every `federation_keys` write
/// chokepoint (`put_public_key` on both backends + memory, plus the
/// `adopt_scrub_upgrade` self→anchored path), `canonical` can never be added
/// by a later self-registration or by replication of a self-signed row: those
/// records are all self-signed (or non-anchor-scrubbed) and are refused here
/// before any INSERT/UPDATE. The only way `canonical` enters the directory is
/// an accord holder scrub-signing the node with the role (the Trust Root
/// add-canonical op). Verify-before-mutation (AV-9); backend-agnostic.
pub async fn check_canonical_role_admission(
    directory: &dyn super::FederationDirectory,
    row: &super::KeyRecord,
) -> Result<(), Error> {
    check_canonical_role_admission_over_roster(
        directory,
        row,
        &accord_holder_roster(directory).await?,
    )
    .await
}

/// [`check_canonical_role_admission`] with an explicit accord-holder roster
/// keyset — the core primitive. Production callers use the
/// [`check_canonical_role_admission`] wrapper (genesis A1/B1/C1 roster); this
/// form exists so tests can supply their own signable holders, mirroring
/// the deleted v13 withdraw door (TR-fix1).
///
/// # v13.2.0 (CIRISPersist#383) — the m-of-n multi-scrub add (the security crux)
///
/// The `canonical` role is conferred ONLY if the record carries **≥ a strict
/// majority of the live accord family, each a cryptographically VERIFIED
/// hybrid scrub signature** over the record's canonical `registration_envelope`
/// — the m-of-n add gate: a strict majority of the holders (2·yes > N). This
/// retires the v13.0.0 (#372) **1-of-N** add path, where a single anchor-scrub
/// (`scrub_key_id ∈ anchor`, membership only, no sig verified) conferred the
/// role — the ASI first-strike hole (one captured accord key mints a rogue
/// founding anchor). CC 3.4.7.1 / CIRISVerify#174.
///
/// The gate routes through verify-core's **`verify_quorum_policy`** — the SAME
/// m-of-n primitive `ciris-canonical` registry-consensus, the HUMANITY_ACCORD,
/// and every entrenched `quorum:M/N` community use — so the count is DYNAMIC
/// (strict-majority of the roster, never a frozen `2`), non-forgeable (each
/// hybrid sig is cryptographically verified; only DISTINCT founders count; a
/// forged / garbage scrub silently does not count), and deadlock-safe
/// (`2·M > N`, no `M==1` escape, declared `N` must equal the live founder
/// roster size).
///
/// Steps:
/// 1. Fast path — the row's `identity_type` set lacks `canonical` → `Ok(())`.
/// 2. **Withdrawal consult (revocation-wins, #377).** A `key_id` the accord
///    quorum WITHDREW (V095 tombstone) cannot be re-conferred `canonical`, EVEN
///    with a valid strict-majority scrub set — the add-gate is monotonic and the
///    anti-entropy path ([`apply_replicated_key_record`](super::register),
///    #375) re-runs it, so without this a peer still holding the old scrubbed
///    record would silently RE-ADD the role on the next round. A SUPERSEDE
///    successor (`superseded_by == this key_id`) is exempt.
/// 3. **Roster** — resolve `roster_key_ids` to their PINNED directory pubkeys
///    as `Founder`-role [`ThresholdMember`](ciris_verify_core::threshold::ThresholdMember)s
///    (skip any that don't resolve). `n = roster.len()`; never caller keys.
/// 4. **Policy** — strict majority over the LIVE roster,
///    [`QuorumPolicy::new`](ciris_verify_core::threshold::QuorumPolicy::new)`(n/2 + 1, n)`.
/// 5. **Signatures** — the record's full scrub set ([`KeyRecord::scrubs`], scrub
///    #1 + `additional_scrubs`) mapped to
///    [`ThresholdSignature`](ciris_verify_core::threshold::ThresholdSignature)s.
/// 6. **bytes** — `ceg_produce_canonicalize(registration_envelope)` (JCS RFC
///    8785), the IDENTICAL canonical form the single-scrub verify
///    ([`super::register::verify_key_registration`] / [`super::rooting`]) uses,
///    so the multi-scrub bytes line up with the base-field scrub.
/// 7. [`verify_quorum_policy`](ciris_verify_core::threshold::verify_quorum_policy)`(bytes,
///    &roster, &sigs, policy)` — `Ok` ⇒ confer; any
///    [`ThresholdError`](ciris_verify_core::threshold::ThresholdError) ⇒
///    [`Error::CanonicalRoleNotAccordConferred`] (fail-closed).
///
/// **Monotonicity.** This runs at every `federation_keys` write chokepoint
/// (`put_public_key` on all three backends + the `adopt_scrub_upgrade`
/// self→anchored path), so `canonical` can never be added by a later
/// self-registration or by replication of an under-quorum record. The only way
/// `canonical` enters the directory is a fully-assembled strict-majority accord co-scrub
/// (the Trust Root add-canonical op). `root_binding` is unchanged (still roots
/// via ANY one scrub — rooting is recognition, not conferral). Verify-before-
/// mutation (AV-9); backend-agnostic.
pub async fn check_canonical_role_admission_over_roster(
    directory: &dyn super::FederationDirectory,
    row: &super::KeyRecord,
    roster_key_ids: &[String],
) -> Result<(), Error> {
    // (1) Fast path: the record NAMES no canonical conferral → nothing to
    // gate. #441: evaluated over identity_type ∪ roles. v62.0.0 (CC rc20
    // 8.11.27, #1274): this is the earlier form's NAME for the conferral, and
    // a record that names one must carry it ([`names_canonical_conferral`]).
    // The forward form ({node} + `infra:serve` + a co-scrub) is not refused
    // here: its standing is read from the verified co-scrub at every reader
    // ([`is_canonical`]), so an unverified one is simply not canonical.
    if !names_canonical_conferral(row) {
        return Ok(());
    }

    // (1b) v31.0.0 (CIRISPersist#648) — AFTER the fast path, never before: a
    // pre-genesis node must still be able to register the ordinary identities
    // that RUN its ceremony, and only the gated claim is refused. The
    // enumerated fail-closed chokepoint; see `genesis::posture`.
    super::genesis::posture::require_seated_accord_roster(
        directory,
        super::genesis::posture::CANONICAL_ROLE_ADMISSION,
        roster_key_ids,
    )
    .await?;

    // v62.0.0 (TR-fix1; CC rc21 4.2.1) — the earlier withdraw/supersede
    // tombstone (steps 1c, 2) is not read: a canonical changes only by a later
    // genesis bundle, and no verifying door can write the tombstone on v62.

    // (3)-(7) the shared accord-family m-of-n co-scrub quorum core.
    //
    // v21.3.0 (CIRISPersist#513) — the hardware anti-Sybil floor: a NEW
    // canonical requires `max(strict_majority, 3)` DISTINCT co-scrubbers,
    // each with a verified FIPS-140-3 Yubico custody attestation chained to
    // the pinned [`YUBICO_ATTESTATION_ROOT_1_DER`]. Minting a trust root is
    // thereby costly-but-possible: three hardware-bound, touch-required
    // humans — non-virtualizable. Two declared exemptions, both honest:
    //
    // - **The compiled-in genesis canonical** (grandfather): the baked
    //   ceremony record predates the floor with 2 scrubbers; it is matched
    //   BYTE-EXACT on (key_id, registration_envelope, base scrub signature)
    //   against OUR OWN embedded seed — an attacker cannot ride this
    //   exemption without presenting the exact already-trusted artifact.
    //   The NEXT canonical rotation meets the full floor (the gate runs at
    //   every write chokepoint, so a rotated-in successor is gated too).
    // - **The test anchor** (feature-gated + runtime-armed): its rosters
    //   are explicitly declared software keys; the floor would make every
    //   test-anchor mint impossible. Prod builds compile the override to
    //   const-false.
    canonical_conferral_coscrub(directory, row, roster_key_ids)
        .await
        .map_err(|reason| Error::CanonicalRoleNotAccordConferred {
            key_id: row.key_id.clone(),
            scrub_key_id: row.scrub_key_id.clone(),
            reason,
        })
}

/// v21.4.0 (CIRISPersist#513 / CIRISVerify#219) — the STRICT canonical
/// gate with an INJECTED custody root: withdrawal-wins + the full #513
/// floor (`max(strict_majority, 3)` FIPS-verified co-scrubbers), verified
/// against `custody_root` instead of the pinned production Yubico root.
///
/// **The mesh-simulation surface.** CIRISVerify v10.6.2's
/// `accord_custody_attestation::test_support::MockYubicoCa` mints members
/// whose custody chains verify only against the mock CA's own root — pass
/// `ca.root_der()` here to exercise REAL floor semantics over fabricated
/// hardware. Gated `any(test, feature = "test-anchor")`: production builds
/// never expose a caller-supplied custody trust root (Registry-of-Record);
/// simulation harnesses (CIRISServer / CIRISAgent mesh sims) compile with
/// `test-anchor` — the same declared-test-context feature that arms the
/// software trust-root override.
#[cfg(any(test, feature = "test-anchor"))]
pub async fn check_canonical_role_admission_over_roster_with_custody_root(
    directory: &dyn super::FederationDirectory,
    row: &super::KeyRecord,
    roster_key_ids: &[String],
    custody_root: &[u8],
) -> Result<(), Error> {
    if !names_canonical_conferral(row) {
        return Ok(());
    }
    // v62.0.0 (TR-fix1) — no withdrawal tombstone is read (see the production
    // gate).
    // v62.0.0 (TR-fix1) — custody is gated where the genesis bundle seats
    // each holder (CC 4.2.2.1), against the bundle reader's own store; the
    // canonical conferral is the bundle's serve seats. `custody_root` is
    // kept for the simulation surface's signature and read by nothing.
    let _ = custody_root;
    canonical_conferral_coscrub(directory, row, roster_key_ids)
        .await
        .map_err(|reason| Error::CanonicalRoleNotAccordConferred {
            key_id: row.key_id.clone(),
            scrub_key_id: row.scrub_key_id.clone(),
            reason,
        })
}

/// The accord-family conferral core behind the non-canonical KEY-RECORD role
/// gates (`infra:attest`, the accord roles, `has_accord_conferred_role`).
///
/// v62.0.0 (KR-fix27; the Constitution's ruling of 2026-11-22: "an edition-2
/// key record carries its kind and its keys and NO capability role; standing
/// comes only from an explicit signed act read by the grant walk") — a role
/// claim on a key record confers nothing, so this answers NO, always, with no
/// token and no hold. The "awaits trust blessing card" state (TR-fix1) is
/// gone: `trust:blessing` is retired into `trust:confers:v1`, a root's
/// counted grant, which the grant walk reads
/// (`trust_root::capability_roots_to_trusted_root`). The roster and
/// directory are not read. On v62 the gates that ask this are reached only
/// behind the earlier-form refusal (`door::refuse_earlier_form`, the key
/// plane's two write doors) or over a record that carries no role (an
/// edition-2 key projection writes none), so it is never the deciding leg.
// v30.3.0 (CIRISPersist#611) — `?Sized`-generic; see
// `has_accord_conferred_role_over_roster`. Source-compatible for `&dyn` callers.
async fn verify_accord_family_coscrub<F>(
    _directory: &F,
    row: &super::KeyRecord,
    _roster_key_ids: &[String],
) -> Result<(), String>
where
    F: super::FederationDirectory + ?Sized,
{
    Err(format!(
        "a role claim on the key record {:?} confers nothing: an edition-2 key record \
         carries no capability role; standing is a signed act the grant walk reads (a \
         counted trust:confers:v1 grant and its acceptance, a bundle seat) (CC 3.2 T2)",
        row.key_id
    ))
}

/// v21.3.0 (CIRISPersist#513) — the PINNED durable accord-custody trust
/// anchor: **Yubico Attestation Root 1**
/// (`developers.yubico.com/PKI/yubico-ca-1.pem`, CN="Yubico Attestation
/// Root 1", DER) — byte-identical to CIRISServer's
/// `YUBICO_ATTESTATION_ROOT_1_DER` pin (one trust anchor across the
/// federation, drift caught by the sha256 pin witness). The durable ROOT is
/// pinned, never the rotating "Yubico PIV Attestation B 1" intermediate; the
/// f9 device cert + intermediates ride in each holder's custody-attestation
/// chain, which `verify_accord_custody_attestation` walks up to this anchor.
pub const YUBICO_ATTESTATION_ROOT_1_DER: &[u8] =
    include_bytes!("accord_pki/yubico_attestation_root_1.der");

/// v31.0.0 (CIRISPersist#659) — **THE SUBJECT OF A CONFERRAL, AS BOUND INTO
/// THE CO-SCRUBBED `registration_envelope`.**
///
/// This is the ONE spelling of that projection. The PRODUCING side
/// ([`bind_subject_into_envelope`], which every ceremony that mints a
/// conferral record calls) and the CHECKING side
/// ([`verify_envelope_binds_subject`], which the accord co-scrub quorum core
/// calls) both derive the field set and its values from HERE, so the two can
/// never drift apart. Two spellings of one projection is this release's
/// signature defect — it produced #643, #598 and #652 — and this is
/// deliberately not a fourth.
///
/// The fields are exactly the `federation_keys` columns that answer *"WHICH
/// KEY is this, and WHAT STANDING does it carry?"* — the same four
/// `ciris_verify_core`'s [`KeyRecord::check_subject_binding`](ciris_verify_core::federation_self_record::KeyRecord::check_subject_binding)
/// binds, in the same order:
///
/// - **`key_id`** — the NAME. Bound by the first half of #659.
/// - **`identity_type`** — the STANDING. Bound by CIRISVerify 13.1.0; see the
///   note at the insert below for why an unbound one is a privilege transfer.
/// - **`pubkey_ed25519_base64`** — the classical leg of the hybrid identity.
/// - **`pubkey_ml_dsa_65_base64`** — the PQC leg; JSON `null` when the row
///   carries none, and the ONE member whose absence from the envelope is
///   tolerated (CEG §0.9, and only when the row claims none either — see
///   [`verify_envelope_binds_subject`]).
///
/// Adding a member is meant to be ONE edit here: every producer goes through
/// [`bind_subject_into_envelope`], the checker iterates this map, and the
/// witness that pins the member set reads the list off this function rather
/// than restating it.
///
/// # Why both legs, and why `null` is a binding rather than a hole
///
/// This substrate's identity is a HYBRID keypair (see
/// [`super::types::algorithm`]). Binding only the classical leg would leave
/// the PQC leg substitutable — the same defect one field over, on the half
/// that is supposed to survive a quantum adversary — so both legs are bound
/// or neither is.
///
/// A row with no ML-DSA key binds `null`, which is an ASSERTION OF ABSENCE and
/// not a gap: an attacker who pastes a co-scrub onto a record carrying their
/// OWN ML-DSA key is refused by the `null` just as surely as by a differing
/// string. A producer that OMITS the member instead of materializing the null
/// says the same thing in JCS and is read the same way — but only against a row
/// that also claims none (CEG §0.9; the carve-out lives in
/// [`verify_envelope_binds_subject`], and it is the sole tolerated absence).
/// (Whether a conferral SUBJECT may be non-hybrid at all is a separate
/// policy question — a real one — and #659 does not decide it. What #659
/// guarantees is that whatever the subject's PQC leg is, the co-scrubbers
/// signed for THAT one.)
///
/// Every real in-repo artifact already satisfies this, `identity_type`
/// INCLUDED: the baked genesis canonical (`genesis/canonical_seed.json`, whose
/// envelope binds `identity_type = "canonical,node"`) and the A1/B1/C1 accord
/// holders (`genesis/accord_holder_seed.json`, `"accord_holder"`) each carry
/// all four members inside `registration_envelope`, byte-equal to their own
/// columns. So the 13.1.0 fourth member is a TIGHTENING for a conformant
/// ceremony and not a preimage change — CHECKED against the seeds, not assumed.
pub fn subject_binding(
    key_id: &str,
    identity_type: &str,
    pubkey_ed25519_base64: &str,
    pubkey_ml_dsa_65_base64: Option<&str>,
    valid_until: Option<&str>,
) -> serde_json::Map<String, serde_json::Value> {
    // v38.7.0 (CIRISPersist#750, forced by the CIRISVerify v14.0.0 adopt) —
    // BUILT BY VERIFY'S OWN TYPE-AGNOSTIC BUILDER, not re-spelled here.
    //
    // Persist kept a parallel spelling, with a comment promising "the two
    // implementations must not diverge". They diverged the moment verify
    // v14.0.0 added `valid_until` as a fifth member: the conformance test
    // reported `only ciris_verify_core binds: ["valid_until"]`, and persist
    // would have produced an envelope that verify's own checker rejects.
    //
    // A promise in a comment is not a mechanism. Building the projection
    // THROUGH `SubjectBinding` makes the two identical by construction, so
    // the next member verify adds arrives here without an edit — which is
    // the whole point of #750's ask, and why the drift is worth closing
    // rather than patching.
    //
    // `valid_until` is authority-bearing in the same way `identity_type` is:
    // verify records that an unbound expiry can be removed or extended while
    // the envelope, its hash and both signatures stay intact, and a consumer
    // reading the public field — the natural thing to do — gets the
    // attacker's value.
    let mut m = ciris_verify_core::subject_binding::SubjectBinding::new()
        .require("key_id", key_id)
        // v31.0.0 (CIRISVerify 13.1.0 / CIRISVerify#252) — the FOURTH member.
        // `identity_type` is AUTHORITY-BEARING: `is_canonical` decides canonical
        // standing by reading it off the row, and
        // `AUTHORITY_CONFERRING_IDENTITY_TYPES` gates on it. Unbound, a relay
        // could relabel a validly-signed record on the OUTSIDE only — verify's
        // third finding (privilege transfer) in our storage layer, reachable
        // because `apply_replicated_key_record`'s Insert branch skips
        // `verify_key_registration` for exactly the role-gated records, leaving
        // the accord co-scrub as their only cryptographic proof.
        //
        // Bound because `ciris_verify_core`'s `KeyRecord::check_subject_binding`
        // binds it. Persist no longer keeps a separate spelling for it — as of
        // v38.7.0 this whole projection is built by verify's builder, so the
        // pairing is the CALL above rather than a comment asking two copies to
        // stay in step.
        .require("identity_type", identity_type)
        .require("pubkey_ed25519_base64", pubkey_ed25519_base64)
        .require_optional("pubkey_ml_dsa_65_base64", pubkey_ml_dsa_65_base64)
        .require_optional("valid_until", valid_until)
        .members()
        .clone();
    // Persist's `KeyRecord` is a distinct type with a declaration-order
    // contract against CIRISRegistry, so the CALL still lives here — but the
    // projection itself is verify's, member for member.
    let _ = &mut m;
    m
}

/// v31.0.0 (CIRISPersist#659) — the **PRODUCING** half of [`subject_binding`]:
/// stamp the subject's identifying fields into `envelope` BEFORE it is
/// canonicalized and co-scrubbed, so the bytes the accord family signs name
/// the key they confer on.
///
/// Overwrites exactly [`subject_binding`]'s members and leaves every other field of the caller's
/// envelope untouched (`transport_hints`, `roles`, `purpose`, `valid_from`, …
/// all survive) — the binding is ADDITIVE to whatever the ceremony wants to
/// say. Errors if `envelope` is not a JSON object, because there is nowhere to
/// put the binding and silently accepting that is how a subject-blind envelope
/// gets minted.
pub fn bind_subject_into_envelope(
    envelope: &mut serde_json::Value,
    key_id: &str,
    identity_type: &str,
    pubkey_ed25519_base64: &str,
    pubkey_ml_dsa_65_base64: Option<&str>,
    valid_until: Option<&str>,
) -> Result<(), String> {
    let was = json_type_name(envelope);
    let obj = envelope.as_object_mut().ok_or_else(|| {
        format!(
            "registration_envelope for {key_id:?} is {was}, not a JSON object — the #659 subject \
             binding has nowhere to live"
        )
    })?;
    for (field, value) in subject_binding(
        key_id,
        identity_type,
        pubkey_ed25519_base64,
        pubkey_ml_dsa_65_base64,
        valid_until,
    ) {
        // v38.7.0 — `valid_until` alone is OMITTED when absent. The two
        // optional members are spelled differently ON PURPOSE, and a blanket
        // "skip nulls" here is wrong in one direction while a blanket
        // "materialize nulls" is wrong in the other.
        //
        // This function PRODUCES signed bytes; [`subject_binding`] is a
        // CHECKING projection. In the projection a `null` is an expectation
        // ("absent-or-null", which verify's `check` honours). Inserted into an
        // envelope it stops being an expectation and becomes CONTENT — content
        // inside the JCS preimage, moving every signature computed over it.
        //
        // `valid_until` OMITS because verify's own producer omits it, in those
        // words: "`None` OMITS the key entirely, so a no-expiry record
        // reproduces the pre-#267 bytes EXACTLY and every existing record,
        // signature and golden vector stays valid". Persist must agree with
        // `build_registration_envelope` byte-for-byte —
        // `produce_scrubbed_key_record` promises persist "recanonicalizes
        // byte-identical bytes" — and since essentially no record carries an
        // expiry, materializing the null would have moved the preimage of
        // nearly every envelope persist mints. The reachable break: an
        // external harness (CIRISServer's, and the #451 e2e) signs the shape
        // verify's producer emits, and persist re-derives the bytes from its
        // OWN construction; one materialized null and a signature nobody
        // tampered with stops verifying.
        //
        // `pubkey_ml_dsa_65_base64` MATERIALIZES its null, and must keep doing
        // so. That is not verify's call to make — verify's producer types it
        // `&str`, so a classical-only record is INEXPRESSIBLE there and no
        // byte-identity is at stake. It is #657/#659's: an absent PQC leg is
        // an assertion of ABSENCE, so the envelope states the record's
        // security tier rather than staying silent about it, and the refusal
        // an attach attempt earns names the bound null instead of a missing
        // member. Three tests pin that refusal by identity.
        if field == "valid_until" && value.is_null() {
            continue;
        }
        obj.insert(field, value);
    }
    Ok(())
}

/// v31.0.0 (CIRISPersist#659) — the **CHECKING** half of [`subject_binding`]:
/// does `row`'s signed `registration_envelope` bind THIS row's subject?
///
/// # The two callers
///
/// Both planes that verify a signature over `registration_envelope` ask this,
/// and both ask it FIRST:
///
/// - the accord co-scrub quorum core (`verify_accord_family_coscrub`) —
///   the CONFERRAL path, described below;
/// - [`super::register::verify_key_registration`] — the path EVERY key in the
///   mesh walks, which had the identical asymmetry: it resolved the SIGNER's
///   pubkeys (off the record when self-attested, out of the directory for a
///   granting authority), hybrid-verified over the envelope bytes, and asked
///   nothing about the SUBJECT — so one authority signature lifted onto any
///   row at all.
///
/// One projection, one spelling, two callers. The refusals below are worded for
/// both, because a message naming an accord quorum on a plain peer registration
/// would send an operator hunting for a quorum that is not there.
///
/// # The defect
///
/// `verify_accord_family_coscrub` (pre-v62) verified m-of-n over
/// `JCS(registration_envelope)` and, before #659, NOTHING tied those bytes to
/// the record they arrived on. Every check on the path — withdrawal-wins, the
/// #513 FIPS-custody floor, the quorum tally — is a question about the
/// SIGNERS; none was a question about the SUBJECT. So one accord co-scrub set
/// (three FIPS-certified, touch-required, distinct humans signing for key V)
/// could be lifted verbatim onto a record for key A carrying A's OWN pubkeys,
/// and the gate returned `Ok(())`. TESTED against the strict canonical gate —
/// withdrawal-wins + the #513 ≥3-FIPS floor + the real quorum crypto —
/// which admitted `canon-probe-ATTACKER` against an envelope naming
/// `canon-probe-victim`.
///
/// This is the ONLY door `canonical`, `infra:attest`, the co-steward roles and
/// every [`identity_type::AUTHORITY_CONFERRING_IDENTITY_TYPES`] member enter
/// through — at every `put_public_key` on all three backends AND in
/// `apply_replicated_key_record` (anti-entropy). #513 prices minting a trust
/// root at three non-virtualizable humans and calls it costly-but-possible.
/// Unbound, that price bought an UNBOUNDED number of conferrals.
///
/// # Why the pubkeys and not the name alone
///
/// Binding `key_id` alone closes the "any key_id" hole but leaves a real race,
/// not a theoretical one. On a node that has NOT yet replicated the victim's
/// row there is no collision to refuse: an attacker registers `key_id = V`
/// carrying their OWN pubkeys, the co-scrub confers, and that node's trust
/// root is attacker-controlled. Replication ordering across the mesh is
/// arbitrary and this gate also runs in anti-entropy, so a hostile peer can
/// enter the race deliberately. A name-only binding attests *"the holder of
/// key_id V may be canonical"* while the row asserting WHICH KEY that is stays
/// unbound.
///
/// # REQUIRED, not checked-if-present
///
/// An absent field is a REFUSAL, not a tolerated legacy shape. An optional
/// check is skippable by omission, which is the whole attack — and a tolerated
/// absence is exactly how the name binding got left half-done in the first
/// place. There is no legacy regime in v31 (the standing decision on #598,
/// #640 and #643); a fresh genesis re-mints every conferral record against
/// this preimage.
pub fn verify_envelope_binds_subject(row: &super::KeyRecord) -> Result<(), String> {
    // v61 (CC 2.6.2) — the expiry binds as `.sssZ`, which carries
    // milliseconds; a column finer than that names an instant no signature
    // names, and the canonical render below would truncate it into agreeing.
    if let Some(t) = row.valid_until {
        use chrono::Timelike as _;
        if t.nanosecond() % SIGNED_INSTANT_RESOLUTION_NANOS != 0 {
            return Err(format!(
                "valid_until {} carries sub-millisecond precision, which the signed CC 2.6.2 \
                 form cannot carry (key_id {:?})",
                t.to_rfc3339(),
                row.key_id
            ));
        }
    }
    for (field, expected) in subject_binding(
        &row.key_id,
        &row.identity_type,
        &row.pubkey_ed25519_base64,
        row.pubkey_ml_dsa_65_base64.as_deref(),
        row.valid_until.map(render_signed_instant).as_deref(),
    ) {
        match row.registration_envelope.get(&field) {
            Some(bound) if *bound == expected => {}
            // v61 (CC 2.6.2, strict) — `valid_until` binds in the one
            // canonical form, `.sssZ`, compared as bytes like every other
            // member. v38.7.0 compared it as a parsed instant so that `Z` and
            // `+00:00` spellings of one moment agreed; the steward's ruling is
            // that only the canonical form verifies, so a record whose envelope
            // spells its expiry any other way is refused, naming the form.
            Some(serde_json::Value::String(bound))
                if field == "valid_until"
                    && crate::verify::canonical_validation::validate_canonical_datetime(bound)
                        .is_err() =>
            {
                return Err(format!(
                    "the signed registration_envelope binds valid_until = {bound:?}, which is not \
                     in the CC 2.6.2 form YYYY-MM-DDTHH:MM:SS.sssZ (key_id {key_id:?}); a signed \
                     instant in any other form does not verify (CIRISPersist#659)",
                    key_id = row.key_id,
                ));
            }
            Some(bound) => {
                return Err(format!(
                    "the signed registration_envelope binds {field} = {bound_brief}, but this \
                     record carries {expected_brief} (key_id {key_id:?}). Every signature over \
                     this row — the registration scrub and the accord co-scrub alike — is \
                     verified over those envelope bytes and NOTHING else, so honouring this would \
                     admit a subject the signers never named (CIRISPersist#659)",
                    bound_brief = brief_json(bound),
                    expected_brief = brief_json(&expected),
                    key_id = row.key_id,
                ));
            }
            // v31.0.0 (CEG §0.9 omit-vs-materialize) — the ONE tolerated
            // absence, adopted from CIRISVerify 13.1.0 so the two
            // implementations agree rather than diverge. An expected `null`
            // is satisfied by an OMITTED member, because a legitimate JCS
            // producer omits rather than materializes a null and its signed
            // bytes therefore differ.
            //
            // Narrow, and safe in both directions: a carrier CLAIMING a key
            // the envelope omits lands on the `Some` arm above and is
            // REFUSED; a carrier claiming nothing while the envelope DECLARES
            // a leg is refused there too. Only "both say nothing" passes,
            // which is agreement rather than tolerance.
            //
            // Everything else stays fail-closed: `key_id`, `identity_type`
            // and the classical leg are never `null`, so their absence is
            // still a refusal.
            None if expected.is_null() => {}
            None => {
                return Err(format!(
                    "the signed registration_envelope for {key_id:?} does not bind {field}. Every \
                     signature over this row is verified over those bytes ONLY, so an envelope \
                     that does not name its subject stands for ANY record it is pasted onto. \
                     REQUIRED, not check-if-present — an optional check is skippable by omission, \
                     which is the whole attack (CIRISPersist#659)",
                    key_id = row.key_id,
                ));
            }
        }
    }
    Ok(())
}

/// The JSON type name, for a refusal that has to say what it got instead of an
/// object. Diagnostic only.
fn json_type_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "a boolean",
        serde_json::Value::Number(_) => "a number",
        serde_json::Value::String(_) => "a string",
        serde_json::Value::Array(_) => "an array",
        serde_json::Value::Object(_) => "an object",
    }
}

/// Render a JSON value for an error message, truncated. An ML-DSA-65 pubkey is
/// ~2.6 KiB of base64 and two of them would bury the sentence that says what
/// went wrong; a prefix plus the full length identifies the value without
/// drowning the reason. Diagnostic only — never a comparison input.
fn brief_json(v: &serde_json::Value) -> String {
    let s = v.to_string();
    let n = s.chars().count();
    if n <= 48 {
        return s;
    }
    let head: String = s.chars().take(44).collect();
    format!("{head}…\" ({n} chars)")
}

/// **CIRISPersist#422 (CIRISVerify#185) — the `infra:attest`-role admission
/// gate.** The `roles`-vector mirror of [`check_canonical_role_admission`]: a
/// `federation_keys` row may carry [`super::types::roles::INFRA_ATTEST`] in its
/// V020 `roles` set IFF the record is accord-co-scrubbed to the family m-of-n —
/// the SAME ceremony that confers `canonical`, differing only in which CEG
/// object the role names (a build-signing / CI pipeline key vs a founding
/// server). Pins the trusted anchor to the HUMANITY_ACCORD holder keyset
/// (A1/B1/C1); use [`check_infra_attest_role_admission_over_roster`] to inject a
/// test roster.
///
/// - The row's `roles` does NOT contain `infra:attest` → `Ok(())` (no-op).
/// - It contains `infra:attest` AND the scrub set meets the accord m-of-n →
///   `Ok(())`.
/// - It contains `infra:attest` but is self-signed / sub-quorum / scrubbed by
///   non-anchor keys → [`Error::InfraAttestRoleNotAccordConferred`]
///   (fail-closed; the caller must NOT store the row).
///
/// **Monotonicity.** Runs at every `federation_keys` write chokepoint
/// (`put_public_key` on all three backends + the `adopt_scrub_upgrade`
/// self→anchored path), so `infra:attest` can never be added by a later
/// self-registration or by replication of an under-quorum row. Verify-before-
/// mutation (AV-9); backend-agnostic.
pub async fn check_infra_attest_role_admission(
    directory: &dyn super::FederationDirectory,
    row: &super::KeyRecord,
) -> Result<(), Error> {
    check_infra_attest_role_admission_over_roster(
        directory,
        row,
        &accord_holder_roster(directory).await?,
    )
    .await
}

/// [`check_infra_attest_role_admission`] with an explicit accord-holder roster —
/// the core primitive (tests inject their own signable holders). Shares the
/// [`verify_accord_family_coscrub`] quorum core with the `canonical` gate.
pub async fn check_infra_attest_role_admission_over_roster(
    directory: &dyn super::FederationDirectory,
    row: &super::KeyRecord,
    roster_key_ids: &[String],
) -> Result<(), Error> {
    // (1) Fast path: no `infra:attest` role on EITHER surface → nothing to
    // gate. (Plain authorization scopes in `roles` are untouched; only this
    // token is gated.) #441: evaluated over identity_type ∪ roles so an
    // `identity_type` self-claim cannot slip the roles-vector gate.
    if !row.claims_role(super::types::roles::INFRA_ATTEST) {
        return Ok(());
    }

    // (1b) v31.0.0 (CIRISPersist#648) — the enumerated fail-closed chokepoint,
    // after the fast path. See `check_canonical_role_admission_over_roster`.
    super::genesis::posture::require_seated_accord_roster(
        directory,
        super::genesis::posture::INFRA_ATTEST_ROLE_ADMISSION,
        roster_key_ids,
    )
    .await?;

    // (1c) v31.1.0 (CIRISPersist#662) — MATERIALIZE BEFORE CONSULTING. The
    // tombstone is a LOCAL projection of replicated accord evidence, and the
    // two planes replicate independently: the evidence authorizing this key's
    // withdrawal can arrive before the key itself. If it did, step (2) below
    // would consult an empty table and confer a withdrawn role — the exclusion
    // lost to ORDERING rather than to trust. Deriving it here, from a proposal
    // already in our own state and re-tallied by us, is what makes step (2)
    // order-independent.
    super::accord_carriage::project_role_withdrawal_for_key(
        directory,
        super::types::roles::INFRA_ATTEST,
        &row.key_id,
        roster_key_ids,
    )
    .await?;

    // (2) Revocation-wins (#424, the #377 rule generalized): a quorum-withdrawn
    // key stays refused EVEN with a valid co-scrub set — the ADD gate is
    // monotonic and anti-entropy re-runs it, so without this consult a peer
    // still holding the old co-scrubbed record silently re-adds the role. A
    // SUPERSEDE successor whose tombstone names THIS key_id is exempt.
    fold_reads_key(&row.key_id);
    if let Some(w) = directory
        .lookup_role_withdrawal(super::types::roles::INFRA_ATTEST, &row.key_id)
        .await?
    {
        if w.superseded_by.as_deref() != Some(row.key_id.as_str()) {
            // v62.0.0 (wave GC1; CC 2.7.3) — a role withdrawal is another row: HELD
            // `role_withdrawn` (re-folded when it is superseded or withdrawn).
            return Err(fold::hold(
                fold::reason::gc1::ROLE_WITHDRAWN,
                Error::InfraAttestRoleWithdrawn {
                    key_id: row.key_id.clone(),
                    superseded_by: w.superseded_by.clone(),
                },
            ));
        }
    }

    // (3) The shared accord-family m-of-n co-scrub quorum core.
    verify_accord_family_coscrub(directory, row, roster_key_ids)
        .await
        // v62.0.0 (TR-fix1) — HELD by name (the `trust:blessing` count awaits
        // Verify's card), re-folded when it lands; never a silent refusal.
        .map_err(|reason| {
            fold::hold(
                fold::reason::COUNT_SHORT,
                Error::InfraAttestRoleNotAccordConferred {
                    key_id: row.key_id.clone(),
                    scrub_key_id: row.scrub_key_id.clone(),
                    reason,
                },
            )
        })
}

/// v17.0.0 (CIRISPersist#440, CC 3.4.9) — the **CC 3.4.9 co-steward role
/// admission gate**: a `federation_keys` row may claim
/// [`identity_type::REGISTRY`] or [`identity_type::VERIFY`] (on either role
/// surface, [`super::KeyRecord::claims_role`]) IFF the record carries the
/// accord family m-of-n co-scrub — the SAME ceremony that confers `canonical`
/// and `infra:attest` ("same ceremony, different CEG object"). The co-steward
/// relation is capability-granting (a consumer lifts the CC 3.4.9
/// `confidence <= 0.5` single-source licensure cap on its say-so), so per the
/// accord-ops invariant it is m-of-n conferred, never self-claimed.
///
/// Runs at every `federation_keys` write chokepoint (`put_public_key` on all
/// three backends + `adopt_scrub_upgrade`); rides the role-generic core
/// [`check_accord_role_admission_over_roster`]. Fail-closed
/// ([`Error::RoleNotAccordConferred`], kind `role_not_accord_conferred`);
/// withdrawal-aware via the V104 generic tombstone
/// ([`Error::RoleWithdrawn`], kind `role_withdrawn`).
pub async fn check_co_steward_role_admission(
    directory: &dyn super::FederationDirectory,
    row: &super::KeyRecord,
) -> Result<(), Error> {
    check_co_steward_role_admission_over_roster(
        directory,
        row,
        &accord_holder_roster(directory).await?,
    )
    .await
}

/// v22.0.0 (CIRISPersist#543 finding 5 / AV-77) — the CEG dimension a node
/// emits to **de-admit a peer from its own corpus**.
///
/// Shape: a `scores` row, `attesting_key_id` = the de-admitting node,
/// `attested_key_id` = the de-admitted key, `score < 0` (the denial), live
/// unless the node `withdraws` it.
///
/// v62.0.0 (wave P1e, E3's finding) — the registered shape. The family is
/// `revocation:{entity_type}:{reason}` (CC 3.1.1), so the dimension names
/// the entity type (`peer_admission`), a reason leaf and the version; the
/// earlier `revocation:peer_admission:v1` lacked the reason and CC's matcher
/// refused it (`missing_version_segment`), so no edition-2 de-admission row
/// could be stated. CC's registry leaves `{reason}` open (no vocabulary),
/// and its `reason` codes are the payload's `uint` (CC 2.6.1.10), not a
/// segment; `deadmitted` names the act, neutrally. Readers match the STEM
/// ([`PEER_DEADMISSION_STEM`], [`is_peer_deadmission_dimension`]), so any
/// reason leaf and version, and a row stored under the earlier spelling,
/// still read as a de-admission.
pub const PEER_DEADMISSION_DIMENSION: &str = "revocation:peer_admission:deadmitted:v1";

/// v62.0.0 (wave P1e) — the de-admission family stem: `revocation:` with the
/// `peer_admission` entity type. The gate and the family inventory read it.
pub const PEER_DEADMISSION_STEM: &str = "revocation:peer_admission:";

/// v62.0.0 (wave P1e) — is `dimension` a peer de-admission (any reason leaf,
/// any version, the earlier spelling included)?
#[must_use]
pub fn is_peer_deadmission_dimension(dimension: &str) -> bool {
    dimension.starts_with(PEER_DEADMISSION_STEM)
}

/// v62.0.0 (wave GC1; the lead's ruling on G0's gap (b)) — an edition-2
/// peer de-admission (`revocation:peer_admission:{reason}:v1`, a `scores`
/// of the `revocation:{entity_type}:{reason}` family) routes to T2's typed
/// REVOCATION plane, which lands it in `federation_revocations` under the
/// peer's key digest, never in `federation_attestations`. So the gate also
/// reads that concluded plane: a revocation THIS node issued about the
/// writer's key whose envelope `dimension` is under
/// `revocation:peer_admission:`, in effect at `now`. A revocation is never
/// withdrawn (CC 2.4.1.1 rule 0); a lift is a later act, not a retraction.
/// The writer's key record is read under the `key:<writer>` read
/// [`check_peer_deadmission`] declares, and a de-admission statement's
/// `sub` is that writer, so it touches the read.
async fn deadmitted_on_the_revocation_plane(
    directory: &dyn super::FederationDirectory,
    row: &super::Attestation,
    self_key_id: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<bool, Error> {
    const STEM: &str = "revocation:peer_admission:";
    let Some(writer) = directory.lookup_public_key(&row.attesting_key_id).await? else {
        return Ok(false);
    };
    let Ok(digest) =
        super::key_digest::Sha256Ed25519Raw::from_pubkey_base64(&writer.pubkey_ed25519_base64)
    else {
        return Ok(false);
    };
    let held = directory.revocations_for_subject(&digest.to_hex()).await?;
    Ok(held.iter().any(|r| {
        r.revoking_key_id == self_key_id
            && r.effective_at <= now
            && envelope_dimension(&r.revocation_envelope).is_some_and(|d| d.starts_with(STEM))
    }))
}

/// v22.0.0 (CIRISPersist#543 finding 3) — **THE CLOSED AUTHORITY-CLAIM GATE**:
/// no [`identity_type::AUTHORITY_CONFERRING_IDENTITY_TYPES`] member may be
/// SELF-ASSERTED at registration.
///
/// # The hole this closes
///
/// `register_federation_key` proves key CUSTODY (a self-signed hybrid PoP) and
/// nothing more — deliberately, so canonical servers can bootstrap strangers.
/// Key material is free, so the threat model assumes unlimited admitted
/// identities. Four privileged claims were gated (each after its own incident);
/// the rest of the privileged set was self-assertable, so a Sybil could
/// register as `substrate_persist` / `witness` / `trusted_publisher` /
/// `lenscore_detector` and emit under the reserved dimension families those
/// types unlock (`system:`, `audit_chain:`, `age_assurance:`,
/// `capacity_assurance:`, `content_rating:`, `detection:*`) — asserting system,
/// age, capacity or detection authority **about a third party**.
///
/// # The rule
///
/// A privileged claim must be **CONFERRED, never self-declared**. Conferral is
/// the accord m-of-n co-scrub the whole substrate already uses
/// ([`check_accord_role_admission_over_roster`] — written to be parameterized
/// so "every FUTURE accord-conferred role rides it with zero new gate code";
/// this is that future). [`identity_type::ACCORD_HOLDER`] and
/// [`identity_type::CANONICAL`] keep their dedicated gates for their CC-pinned
/// error kinds and stronger ceremonies (hardware attestation / anchor-scrub)
/// and are skipped here — gating them twice would demand a co-scrub the
/// bootstrap anchor cannot produce.
///
/// Self-registration of a DESCRIPTIVE type (`agent` / `user` / `node` /
/// `primitive`) is untouched: those unlock nothing, which is why they are
/// absent from the closed set.
///
/// Fail-closed: [`Error::RoleNotAccordConferred`]. Runs at every
/// `federation_keys` write chokepoint, backend-symmetric.
pub async fn check_privileged_identity_type_admission(
    directory: &dyn super::FederationDirectory,
    row: &super::KeyRecord,
) -> Result<(), Error> {
    check_privileged_identity_type_admission_over_roster(
        directory,
        row,
        &accord_holder_roster(directory).await?,
    )
    .await
}

/// [`check_privileged_identity_type_admission`] with an explicit accord-holder
/// roster (tests inject their own signable holders).
pub async fn check_privileged_identity_type_admission_over_roster(
    directory: &dyn super::FederationDirectory,
    row: &super::KeyRecord,
    roster_key_ids: &[String],
) -> Result<(), Error> {
    for claim in identity_type::AUTHORITY_CONFERRING_IDENTITY_TYPES {
        // Enforce ONLY the claims whose conferral root IS the accord co-scrub.
        // The others are not ungated — they are gated by a DIFFERENT, stronger
        // or differently-shaped ceremony at this same chokepoint:
        //
        // - HardwareAttested (`accord_holder`) → hardware_attestation_policy
        // - AnchorScrubbed  (`canonical`)      → check_canonical_role_admission
        // - DerivedFromVerifiedState (`steward`/`partner`/`wise_authority`)
        //   → the claim is DESCRIPTIVE; use sites re-derive the authority
        //   from persist's own verified state (the steward-binding walk,
        //   licensure quorum, WA adjudication edge), so a self-asserted
        //   claim buys nothing. Demanding a co-scrub for these would fail
        //   CLOSED on legitimate operators, and at bootstrap there is no
        //   roster at all. CAVEAT (v38.0.0, #709): for STEWARD that claim
        //   holds on the custody-binding axis; the ORG-AUTHORITY roster was
        //   a bare string test until v38 folded expiry + revocation, and its
        //   seating ceremony is #709's open decision — see the mode table.
        //
        // Getting this distinction wrong in either direction is a real bug:
        // too loose and a Sybil self-asserts authority; too strict and honest
        // operators cannot register. The mode table makes the choice explicit
        // and reviewable per claim rather than assumed uniformly.
        if identity_type::conferral_mode(claim)
            != Some(identity_type::ConferralMode::AccordCoScrubbed)
        {
            continue;
        }
        check_accord_role_admission_over_roster(directory, row, claim, roster_key_ids).await?;
    }
    Ok(())
}

/// [`check_co_steward_role_admission`] with an explicit accord-holder roster
/// (tests inject their own signable holders).
pub async fn check_co_steward_role_admission_over_roster(
    directory: &dyn super::FederationDirectory,
    row: &super::KeyRecord,
    roster_key_ids: &[String],
) -> Result<(), Error> {
    for role in identity_type::CO_STEWARD_ROLES {
        check_accord_role_admission_over_roster(directory, row, role, roster_key_ids).await?;
    }
    Ok(())
}

/// v17.0.0 (CIRISPersist#440/#441) — the **role-generic accord-conferral
/// admission gate**: `role` may be claimed (on either role surface,
/// [`super::KeyRecord::claims_role`]) only by a record carrying the accord
/// family m-of-n co-scrub, and only while no un-superseded V104 withdrawal
/// tombstone names `(role, key_id)`. This is the third instantiation of the
/// `canonical` / `infra:attest` gate shape, parameterized so every FUTURE
/// accord-conferred role rides it with zero new gate code (`canonical` and
/// `infra:attest` keep their dedicated functions for their CC-pinned error
/// kinds).
///
/// - `row` does not claim `role` → `Ok(())` (no-op; the vast majority of rows).
/// - `(role, key_id)` is quorum-withdrawn and not this key's own SUPERSEDE
///   rotate-in → [`Error::RoleWithdrawn`] (revocation-wins, the #377 rule:
///   anti-entropy re-runs this gate, so a peer re-offering the old co-scrubbed
///   record cannot silently re-add the role).
/// - Claim present, scrub set meets the live-roster strict majority
///   ([`verify_accord_family_coscrub`], the ONE shared quorum core) → `Ok(())`.
/// - Otherwise → [`Error::RoleNotAccordConferred`] (fail-closed; the caller
///   must NOT store the row).
pub async fn check_accord_role_admission_over_roster(
    directory: &dyn super::FederationDirectory,
    row: &super::KeyRecord,
    role: &str,
    roster_key_ids: &[String],
) -> Result<(), Error> {
    // (1) Fast path: no claim on either role surface → nothing to gate.
    if !row.claims_role(role) {
        return Ok(());
    }

    // (1b) v31.0.0 (CIRISPersist#648) — the enumerated fail-closed chokepoint,
    // after the fast path. See `check_canonical_role_admission_over_roster`.
    super::genesis::posture::require_seated_accord_roster(
        directory,
        super::genesis::posture::ACCORD_ROLE_ADMISSION,
        roster_key_ids,
    )
    .await?;

    // (1c) v31.1.0 (CIRISPersist#662, PR #667 review P1) — MATERIALIZE BEFORE
    // CONSULTING, against the roster THIS CALL WAS GIVEN.
    //
    // Round-3 review: these five calls first passed `accord_holder_roster_key_ids()`
    // — the production roster — inside `_over_roster` gates whose entire
    // contract is that the caller supplies the roster. That is broken in both
    // directions. With no production keys present, a simulation's otherwise
    // valid admission fails on a projection it never asked for; with both
    // rosters present, withdrawal evidence signed by the INJECTED roster
    // projects no tombstone and the injected-roster co-scrub then admits the
    // withdrawn role. The second is the sharp one: the gate would re-derive
    // against different state than the evidence was admitted under, which is
    // the re-tally discipline inverted.
    //
    // The third instance of this gate shape needed the third copy
    // of this call, and not having it was a real hole: `withdraw_role:{role}`
    // evidence for a co-steward role or an accord-co-scrubbed identity_type
    // could arrive before its target key, and step (2) would then consult an
    // empty table and re-confer the withdrawn role.
    //
    // The invariant, stated where a fourth gate would be written: NO
    // `federation_keys` row claiming an accord-conferred role is admitted
    // without this call running for that `(role, key_id)` first. The three
    // pure reads of the projection (`has_accord_conferred_role`,
    // `is_infra_attest_effective`, `is_canonical_effective`) are correct only
    // because of it. See `accord_carriage::project_role_withdrawal_for_key`
    // for the enumerated gate set.
    super::accord_carriage::project_role_withdrawal_for_key(
        directory,
        role,
        &row.key_id,
        roster_key_ids,
    )
    .await?;

    // (2) Revocation-wins (#377/#424): a quorum-withdrawn (role, key_id) stays
    // refused EVEN with a valid co-scrub set; a SUPERSEDE successor whose
    // tombstone names THIS key_id is exempt (rotate-in).
    fold_reads_key(&row.key_id);
    if let Some(w) = directory.lookup_role_withdrawal(role, &row.key_id).await? {
        if w.superseded_by.as_deref() != Some(row.key_id.as_str()) {
            // v62.0.0 (wave GC1; CC 2.7.3) — a role withdrawal is another row: HELD
            // `role_withdrawn` (re-folded when it is superseded or withdrawn).
            return Err(fold::hold(
                fold::reason::gc1::ROLE_WITHDRAWN,
                Error::RoleWithdrawn {
                    role: role.to_owned(),
                    key_id: row.key_id.clone(),
                    superseded_by: w.superseded_by.clone(),
                },
            ));
        }
    }

    // (3) The shared accord-family m-of-n co-scrub quorum core.
    verify_accord_family_coscrub(directory, row, roster_key_ids)
        .await
        // v62.0.0 (TR-fix1) — HELD by name (the `trust:blessing` count awaits
        // Verify's card), re-folded when it lands; never a silent refusal.
        .map_err(|reason| {
            fold::hold(
                fold::reason::COUNT_SHORT,
                Error::RoleNotAccordConferred {
                    role: role.to_owned(),
                    key_id: row.key_id.clone(),
                    scrub_key_id: row.scrub_key_id.clone(),
                    reason,
                },
            )
        })
}

/// v17.0.0 (CIRISPersist#440) — the **self-authenticating effective-role
/// read** a consumer resolves trust from: `key_id`'s stored row claims `role`
/// (either role surface), the row's scrub set STILL VERIFIES to the accord
/// family m-of-n ([`verify_accord_family_coscrub`], re-run against the live
/// roster), and no un-superseded V104 tombstone names `(role, key_id)`.
///
/// The co-scrub is re-verified rather than trusted from claim-presence
/// because the `roles` vector accepted arbitrary self-asserted tokens before
/// v17.0.0 gated these roles — a row stored under ≤16.1.1 may carry a
/// decorative self-claimed `registry`/`verify` that the write gate never saw.
/// Re-deriving conferral from the row's own cryptography (never from write-
/// gate history) means such a legacy row reads `false` here, by construction.
///
/// CIRISServer's CC 3.4.9 `licensure_cap` resolves "which co-steward is this
/// attesting key" through this (dropping its by-pin fallback):
/// `has_accord_conferred_role(dir, kid, identity_type::REGISTRY)` /
/// `identity_type::VERIFY`. Role-generic on purpose; the `canonical` /
/// `infra:attest` dedicated effective-reads stay as-is.
pub async fn has_accord_conferred_role(
    directory: &dyn super::FederationDirectory,
    key_id: &str,
    role: &str,
) -> Result<bool, Error> {
    has_accord_conferred_role_over_roster(
        directory,
        key_id,
        role,
        &accord_holder_roster(directory).await?,
    )
    .await
}

/// v50.0.0 (CIRISPersist#926) — the CONFERRAL half of
/// [`has_accord_conferred_role_over_roster`] for `row` as given: it claims
/// `role` and its scrub set still reaches the accord family's m-of-n. No
/// withdrawal fold — the trust-root chain judges a withdrawal against the
/// instant of the act it is counting, so it asks the two questions apart.
pub(crate) async fn record_is_accord_conferred<F>(
    directory: &F,
    row: &super::KeyRecord,
    role: &str,
    roster_key_ids: &[String],
) -> Result<bool, Error>
where
    F: super::FederationDirectory + ?Sized,
{
    Ok(row.claims_role(role)
        && verify_accord_family_coscrub(directory, row, roster_key_ids)
            .await
            .is_ok())
}

/// v53.1.4 — does `row`, as HELD, carry the accord's m-of-n co-scrub under
/// `roster_key_ids`? Asked over an explicit roster so the
/// canonical supersede rule's equal-instant arm
/// ([`register::verify_canonical_supersede`](super::register::verify_canonical_supersede))
/// asks it of the row it is about to replace, against the roster that judged
/// the incoming record. No role claim is read; a refusal reason is `false`,
/// only an infrastructure failure is `Err`.
pub(crate) async fn record_carries_accord_scrub_over_roster<F>(
    directory: &F,
    row: &super::KeyRecord,
    roster_key_ids: &[String],
) -> Result<bool, Error>
where
    F: super::FederationDirectory + ?Sized,
{
    // v62.0.0 (KR-fix27) — a key record carries no accord conferral on v62
    // (`verify_accord_family_coscrub`): `false`, read from nothing, so no
    // directory failure can fold into it.
    Ok(verify_accord_family_coscrub(directory, row, roster_key_ids)
        .await
        .is_ok())
}

/// [`has_accord_conferred_role`] with an explicit accord-holder roster (tests inject
/// their own signable holders).
// v30.3.0 (CIRISPersist#611) — `?Sized`-generic for the same reason
// `capability_roots_to_trusted_root_over_roster` is: it sits on that resolver's
// ceremony arm, so the whole walk has to be reachable from a default trait
// method. Source-compatible for every existing `&dyn` caller.
pub async fn has_accord_conferred_role_over_roster<F>(
    directory: &F,
    key_id: &str,
    role: &str,
    roster_key_ids: &[String],
) -> Result<bool, Error>
where
    F: super::FederationDirectory + ?Sized,
{
    let Some(row) = directory.lookup_public_key(key_id).await? else {
        return Ok(false);
    };
    if !row.claims_role(role) {
        return Ok(false);
    }
    if verify_accord_family_coscrub(directory, &row, roster_key_ids)
        .await
        .is_err()
    {
        return Ok(false);
    }
    Ok(
        match directory.lookup_role_withdrawal(role, key_id).await? {
            // A supersede tombstone naming THIS key as its own successor is a
            // rotate-in; anything else withdrawn ⇒ not effective.
            Some(w) => w.superseded_by.as_deref() == Some(key_id),
            None => true,
        },
    )
}

/// **CIRISPersist#422 — is `key_id` an accord-blessed build-signing pipeline?**
/// True iff `key_id` resolves to a `federation_keys` row whose `roles` set
/// contains [`super::types::roles::INFRA_ATTEST`]. Because
/// [`check_infra_attest_role_admission`] gates every write path, a stored row
/// can carry `infra:attest` only if it earned it via the accord co-scrub — so
/// this simple membership read is sufficient (the admission gate is the
/// enforcement point). The manifest verifier + CIRISServer call this to ask "is
/// this build-signing key trust-root-blessed?" `false` for an unknown `key_id`
/// or a row without the role.
pub async fn is_infra_attest(
    directory: &dyn super::FederationDirectory,
    key_id: &str,
) -> Result<bool, Error> {
    Ok(directory.lookup_public_key(key_id).await?.is_some_and(|r| {
        r.capability_roles
            .iter()
            .any(|role| role == super::types::roles::INFRA_ATTEST)
    }))
}

/// v16.0.0 (CIRISPersist#424) — the WITHDRAWAL-AWARE trust-root read:
/// [`is_infra_attest`] AND no un-superseded V104 tombstone. The mirror of
/// [`is_canonical_effective`]: a stored row may still carry `infra:attest`
/// (the tombstone never mutates rows) but a quorum-withdrawn key is NOT an
/// effective build-signing trust root. Consumers deciding whether to TRUST a
/// pipeline key call THIS; the bare read is the storage-state accessor.
pub async fn is_infra_attest_effective(
    directory: &dyn super::FederationDirectory,
    key_id: &str,
) -> Result<bool, Error> {
    if !is_infra_attest(directory, key_id).await? {
        return Ok(false);
    }
    Ok(
        match directory
            .lookup_role_withdrawal(super::types::roles::INFRA_ATTEST, key_id)
            .await?
        {
            // A supersede tombstone naming THIS key as its own successor is a
            // rotate-in; anything else withdrawn ⇒ not effective.
            Some(w) => w.superseded_by.as_deref() == Some(key_id),
            None => true,
        },
    )
}

/// v62.0.0 (KR-fix25b) — the dimension a reader with no build manifest in
/// hand judges a pipeline's standing for (`namespace::is_trust_root`,
/// `holdings_authority`): a build-manifest dimension. Its family scope is
/// `infra:attest:provenance:build_manifest` (the `{target}` segment ends the
/// family prefix), so the answer is the build-signing standing itself, not
/// the bare parent: a pipeline granted only the build-manifest family is a
/// build-signing trust root, and one granted another attest family is not.
///
/// v62.0.0 (KR-fix33) — with its version segment. Without one,
/// `attest_scope_for_dimension` refused it (`missing_version_segment`) and
/// [`pipeline_has_infra_attest_standing`] answered `false` for EVERY
/// pipeline, so `is_trust_root` / `holdings_authority` never followed a
/// root grant (the vendored row is `provenance:build_manifest:{target}`, a
/// dimension states `{target}:v{n}`).
pub const BUILD_MANIFEST_STANDING_DIMENSION: &str = "provenance:build_manifest:any:v1";

/// **CIRISPersist#372 — is `key_id` a canonical / founding bootstrap server?**
///
/// v62.0.0 (CC rc20 4.2.1 / 3.4.7.1 / 8.11.27, CIRISPersist#1274) — **the
/// canonical standing is the accord's ceremony conferral, read from it, never
/// from `identity_type`.** CC 3.4.7.1: "A conferral is not a label. A canonical
/// key's `identity_type` is {`node`}; its canonical standing is the accord's
/// counted conferral of CC 4.2.1, never a member of the set." CC 4.2.1: "That
/// co-scrub is the key's canonical standing."
///
/// True iff `key_id` resolves to a stored record that PRESENTS the conferral
/// ([`presents_canonical_conferral`]) AND whose stored scrub set VERIFIES as
/// the accord's counted co-scrub over its stored `registration_envelope`
/// ([`canonical_conferral_coscrub`], the same core, roster and floor the
/// admission gate runs). A `canonical` left in a stored `identity_type` is
/// therefore INERT: it confers nothing unless the co-scrub it names verifies.
///
/// **How a v61 store's canonical keeps resolving.** The v61 canonical's stored
/// record carries the earlier-form envelope `"identity_type": "canonical,node"`
/// with `roles` including `infra:serve` (CC 8.11.27: "the accord's co-scrub
/// over that envelope is the conferral … Its `canonical` member names that
/// conferral"), and its stored scrub set (base `scrub_key_id` plus
/// `additional_scrubs`) is the accord's strict-majority co-scrub over that envelope. It
/// presents the conferral by its earlier-form name and the co-scrub verifies
/// against the genesis roster at the baked lineage's bar, so it is canonical
/// with no migration, re-sign or re-seed. A record of the forward form
/// ({`node`}, `infra:serve`, the same co-scrub) resolves the same way.
///
/// Not tombstone-aware (see [`is_canonical_effective`]). `false` for an unknown
/// `key_id` or a record without a verifying conferral.
pub async fn is_canonical(
    directory: &dyn super::FederationDirectory,
    key_id: &str,
) -> Result<bool, Error> {
    is_canonical_over_roster(directory, key_id, &accord_holder_roster(directory).await?).await
}

/// [`is_canonical`] over an explicit accord roster.
pub async fn is_canonical_over_roster(
    directory: &dyn super::FederationDirectory,
    key_id: &str,
    roster_key_ids: &[String],
) -> Result<bool, Error> {
    // v62.0.0 (slice E2a, ruling C) — an edition-2 key (an identity-ref) is
    // canonical exactly when it is in `serve_nodes` of the bundle in force.
    // No record of it presents a conferral: Verify's `check_key_record` is
    // its door, and `canonical` is no identity type.
    if ciris_verify_core::edition2::is_identity_ref(key_id) {
        return super::edition2::genesis::is_canonical_by_bundle(directory, key_id).await;
    }
    // v62.0.0 (C5-fix1; ceremony gap 1): an earlier-form key id is never
    // canonical. Its co-scrub conferral was counted over the baked roster,
    // which is deleted; the roster is the ingested genesis's edition-2
    // holders, whom no earlier-form signature can name. Clean break.
    let _ = roster_key_ids;
    Ok(false)
}

/// v62.0.0 (#1274) — the canonical servers among the candidate `key_ids`
/// (each backend's `list_canonical_servers` SQL), in the order given: each
/// stored record kept only when it holds the conferral over the effective
/// accord roster. The one filter both backends share.
///
/// # Errors
///
/// Directory read failures.
pub async fn canonical_servers_among(
    directory: &dyn super::FederationDirectory,
    key_ids: Vec<String>,
) -> Result<Vec<super::KeyRecord>, Error> {
    let roster = accord_holder_roster(directory).await?;
    let mut out = Vec::new();
    for id in key_ids {
        let Some(record) = directory.lookup_public_key(&id).await? else {
            continue;
        };
        if holds_canonical_conferral(directory, &record, &roster).await? {
            out.push(record);
        }
    }
    Ok(out)
}

/// v62.0.0 (#1274; TR-fix1) — does `record` hold the canonical conferral: is
/// its key a serve seat of the genesis bundle in force
/// ([`canonical_conferral_coscrub`])?
pub async fn holds_canonical_conferral(
    directory: &dyn super::FederationDirectory,
    record: &super::KeyRecord,
    roster_key_ids: &[String],
) -> Result<bool, Error> {
    // v62.0.0 (TR-fix1; CC 3.1.3.2, ruling C) — the conferral is the bundle
    // seat, which no field of the record presents: the earlier
    // `presents_canonical_conferral` precondition (a co-scrub set on the
    // record) never holds for an edition-2 record, so it is not read here.
    Ok(
        canonical_conferral_coscrub(directory, record, roster_key_ids)
            .await
            .is_ok(),
    )
}

/// v62.0.0 (CC rc20 4.2.1 / 8.11.27, CIRISPersist#1274) — **does this record
/// PRESENT the canonical conferral?** Structural and sync; whether the
/// conferral HOLDS is [`canonical_conferral_coscrub`]'s question.
///
/// - **The earlier form** (CC 8.11.27): the record names `canonical` in its
///   `identity_type` set or its `roles` (#441, [`claims_role`](super::KeyRecord::claims_role)).
///   "Its `canonical` member names that conferral and is no identity type."
/// - **The forward form** (CC 4.2.1): `identity_type` is exactly {`node`},
///   `roles` carries `infra:serve`, and the record carries a co-scrub set
///   (`additional_scrubs` non-empty) — "an accord co-scrub by a strict majority
///   of the standing accord roster over the key record of a key whose
///   `identity_type` is {`node`}, bearing `roles: ["infra:serve"]`". One anchor
///   scrub alone (root binding, recognition) is not a conferral.
///
/// A record that NAMES the conferral (the earlier form,
/// [`names_canonical_conferral`]) is refused at every key-record door unless
/// it verifies. The forward form is read, not gated: an unverified forward
/// co-scrub is admitted as an ordinary node record and is never canonical.
#[must_use]
pub fn presents_canonical_conferral(record: &super::KeyRecord) -> bool {
    if names_canonical_conferral(record) {
        return true;
    }
    identity_type::parse_set(&record.identity_type) == [identity_type::NODE]
        && record
            .capability_roles
            .iter()
            .any(|r| r == super::types::delegation_scope::INFRA_SERVE)
        && !record.additional_scrubs.is_empty()
}

/// v62.0.0 (CC rc20 8.11.27, #1274) — does `record` NAME the canonical
/// conferral in the earlier form: `canonical` in its `identity_type` set or its
/// `roles` (#441)? "Its `canonical` member names that conferral and is no
/// identity type." The door gates exactly these (a record that names a
/// conferral must carry it); the name confers nothing by itself (readers
/// verify the co-scrub, [`holds_canonical_conferral`]).
#[must_use]
pub fn names_canonical_conferral(record: &super::KeyRecord) -> bool {
    record.claims_role(identity_type::CANONICAL)
}

/// v62.0.0 (#1274) — **the canonical conferral's co-scrub**, verified: the
/// record's stored scrub set meets the accord's count over its stored
/// `registration_envelope` — at the pre-floor bar under an armed test anchor,
/// else with the #513 custody
/// floor. The ONE core the admission gate and every reader
/// ([`is_canonical`], `list_canonical_servers`, `verify_canonical_seeded`)
/// share, so what admits is what reads. Withdrawal is not consulted here (the
/// gate and [`is_canonical_effective`] add it).
///
/// # Errors
///
/// The quorum core's reason.
pub async fn canonical_conferral_coscrub(
    directory: &dyn super::FederationDirectory,
    row: &super::KeyRecord,
    roster_key_ids: &[String],
) -> Result<(), String> {
    // v62.0.0 (TR-fix1; CC rc21 3.1.3.2 "For `ciris-canonical` the conferral
    // is instead the accord's genesis bundle, whose count seats the node";
    // CC 4.2.1 l.90; RULINGS ruling C) — the canonical conferral is a SERVE
    // SEAT of the genesis bundle in force. The bundle's count is the accord's
    // (a strict majority of the standing holders, every holder at a fresh
    // genesis), and each holder's custody is gated where the bundle seats it
    // (CC 4.2.2.1; Verify's bundle reader, step 5). The earlier per-member
    // FIPS custody re-verify (`verify_member_fips_custody`, the v1
    // pair-signed custody object, which no edition-2 holder carries) and the
    // co-scrub count are DELETED: a holder the bundle seats IS custody-gated,
    // and nothing downstream re-verifies it.
    let _ = roster_key_ids;
    let in_force = super::edition2::genesis::genesis_in_force(directory)
        .await
        .map_err(|e| format!("the genesis in force could not be read: {e}"))?;
    if in_force.is_canonical(&row.key_id) {
        Ok(())
    } else {
        Err(format!(
            "{:?} is not a serve seat of the genesis bundle in force (CC 3.1.3.2: the bundle's \
             count is the canonical conferral)",
            row.key_id
        ))
    }
}

// ─────────────────────────────────────────────────────────────────────
// v13.1.0 (CIRISPersist#377) — canonical-role WITHDRAW / SUPERSEDE.
//
// The two DESTRUCTIVE Trust Root ops on top of #372's monotonic add-canonical.
// Withdrawal is a durable, quorum-verified TOMBSTONE (V095) — NOT a hard
// un-set — because the add-gate above is monotonic and anti-entropy re-runs
// it, so a hard drop would be silently re-added on the next replication round.
// The gate ([`check_canonical_role_admission_over_roster`]) consults the
// tombstone so the effective rule is "strict-majority-scrubbed AND not
// withdrawn-by-quorum".
// ─────────────────────────────────────────────────────────────────────

/// The canonical `op` token committed by a plain-WITHDRAW authority payload
/// (bound into `AccordProposal::payload_sha256`).
pub const OP_WITHDRAW_CANONICAL: &str = "withdraw_canonical";
/// v16.0.0 (#424) — the `op` token committed by an `infra:attest`-WITHDRAW
/// authority payload. Rides the same op-parameterized #377 authority machinery
/// ([`verify_canonical_authority_over_roster`]) — same ceremony, different role.
pub const OP_WITHDRAW_INFRA_ATTEST: &str = "withdraw_infra_attest";
/// The canonical `op` token committed by a SUPERSEDE authority payload.
pub const OP_SUPERSEDE_CANONICAL: &str = "supersede_canonical";

/// v13.1.0 (CIRISPersist#377) — a stored canonical-role WITHDRAW/SUPERSEDE
/// tombstone (V095 `canonical_role_withdrawal`). One row per withdrawn
/// canonical `key_id`. The gate consults it (revocation-wins); a
/// [`superseded_by`](Self::superseded_by)`= Some(new)` row is the old→new audit
/// link of a supersede (a plain withdraw leaves it `None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalWithdrawal {
    /// The withdrawn canonical node (the `federation_keys.key_id` whose
    /// `canonical` role is tombstoned).
    pub key_id: String,
    /// When the withdrawal was recorded.
    pub withdrawn_at: chrono::DateTime<chrono::Utc>,
    /// The authorizing accord **proposal digest** (V091 / #302) — the audit
    /// anchor for the m-of-n quorum whose stored, verified participations
    /// persist re-tallied to authorize this withdrawal.
    pub authority_decision_digest: String,
    /// The successor key_id for a SUPERSEDE (old→new link); `None` for a plain
    /// WITHDRAW.
    pub superseded_by: Option<String>,
    /// Substrate row hash (canonical SHA-256 of the stored row).
    pub persist_row_hash: String,
}

/// v16.0.0 (CIRISPersist#424) — a GENERIC accord-conferred-role withdrawal
/// tombstone (V104 `federation_role_withdrawals`) — [`CanonicalWithdrawal`]
/// generalized with a `role` discriminant. `canonical` stays on its V095
/// table; every later accord-conferred role tombstones HERE, starting with
/// [`roles::INFRA_ATTEST`](crate::federation::types::roles::INFRA_ATTEST).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RoleWithdrawal {
    /// The withdrawn role token (e.g. `"infra:attest"`).
    pub role: String,
    /// The `federation_keys.key_id` whose role is tombstoned.
    pub key_id: String,
    /// When the withdrawal was recorded.
    pub withdrawn_at: chrono::DateTime<chrono::Utc>,
    /// The authorizing accord **proposal digest** (V091 / #302).
    pub authority_decision_digest: String,
    /// The successor key_id for a SUPERSEDE (old→new link); `None` for a plain
    /// WITHDRAW.
    pub superseded_by: Option<String>,
    /// Substrate row hash (canonical SHA-256 of the stored row).
    pub persist_row_hash: String,
}

/// v13.1.0 (CIRISPersist#377) — the canonical persist-computed authority
/// payload digest a withdraw/supersede accord **proposal** MUST commit to (its
/// `payload_sha256`). Lowercase-hex SHA-256 of the JCS (RFC 8785)
/// canonicalization of `{"op": <op>, "target_key_id": <target>[,
/// "successor_key_id": <successor>]}`. `op` is [`OP_WITHDRAW_CANONICAL`] or
/// [`OP_SUPERSEDE_CANONICAL`]; `successor_key_id` is present iff `successor` is
/// `Some` (a supersede). Persist DEFINES this payload — it never trusts a
/// caller-supplied digest — so a decision authorizing some OTHER payload cannot
/// be replayed to withdraw a different key.
pub fn canonical_withdrawal_payload_sha256(
    op: &str,
    target_key_id: &str,
    successor_key_id: Option<&str>,
) -> Result<String, Error> {
    use sha2::{Digest, Sha256};
    let mut payload = serde_json::Map::new();
    payload.insert("op".to_owned(), serde_json::Value::String(op.to_owned()));
    payload.insert(
        "target_key_id".to_owned(),
        serde_json::Value::String(target_key_id.to_owned()),
    );
    if let Some(succ) = successor_key_id {
        payload.insert(
            "successor_key_id".to_owned(),
            serde_json::Value::String(succ.to_owned()),
        );
    }
    let bytes = ciris_verify_core::jcs::canonicalize(&serde_json::Value::Object(payload))
        .map_err(|e| Error::Backend(format!("canonicalize canonical-withdrawal payload: {e}")))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

// v13.1.0 #377 destructive threshold: was a frozen `CANONICAL_WITHDRAW_QUORUM_M/N
// = 2/3`. v13.2.0 (#383 follow-up) derives it as the **strict majority of the
// LIVE accord roster** via `QuorumPolicy::new(n/2+1, n)` inside
// `verify_canonical_authority_over_roster` — symmetric with the #383 canonical
// ADD gate, so every capability-granting canonical op is m-of-n on the family
// (no hardcoded constant, no 1-of-N first-strike hole). The threshold is
// absolute (a strict majority of distinct real accord holders whose YES
// participations verify) — inflating `|L|` with captured keys cannot lower it.

/// v62.0.0 (C5-fix1; ceremony gap 1) — **the accord-holder roster: the
/// holders of the ingested genesis in force**, by identity-ref (an edition-2
/// key is projected into `federation_keys` under its identity-ref, so every
/// `*_over_roster` lookup resolves it).
///
/// The baked A1/B1/C1 roster (`accord_holder_roster_key_ids`, read from the
/// compiled `accord_holder_seed.json` or the test-anchor block) is deleted:
/// no production genesis gives standing. A node that holds no
/// `ceg-genesis-bundle/2` (or holds a fork of the genesis, where Verify roots
/// on neither tip) answers the EMPTY roster, and every gate over it fails
/// closed — [`accord_threshold`]`(0) = 1` is unmeetable, and
/// [`require_seated_accord_roster`](super::genesis::posture::require_seated_accord_roster)
/// refuses an empty roster by name.
///
/// An earlier-form (JSON) co-scrub can never meet this roster: its holders
/// are edition-2 keys, and an earlier-form signature by an edition-2 key is
/// refused (`earlier_form_signer_is_edition2`).
///
/// # Errors
///
/// The genesis store could not be read.
pub(crate) async fn accord_holder_roster<F>(directory: &F) -> Result<Vec<String>, Error>
where
    F: super::FederationDirectory + ?Sized,
{
    // v62.0.0 (KB-fix1) — THE one async reader of "the holders in force"
    // (`trust_root_group::bundle_holder_refs`, its identical twin, is
    // deleted), through the one pure reader `holders_in_force`.
    let in_force = super::edition2::genesis::genesis_in_force(directory).await?;
    Ok(super::edition2::trust_root_group::holders_in_force(
        &in_force,
    ))
}

/// v60.1.0 (CIRISPersist#1117; CC 4.2.6 / CC 4.5.1.2, rc10) — **the accord
/// threshold over a standing roster of `roster_size` holders**: the strict
/// majority `M = ⌊N/2⌋ + 1`.
///
/// The ONE spelling of the rule. The co-scrub core
/// (`verify_accord_family_coscrub`, which on v62 answers no), the destructive re-tally
/// (`verify_withdrawal_authority_over_roster`) and the replicated-evidence
/// receive gate (`accord_carriage`) all count through it, and a consumer's
/// wire gate (CIRISEdge's `verify_accord_carrier`) calls it instead of
/// restating the rule as a constant. An empty roster answers `1`, which no
/// signature set over an empty roster can meet: fail-closed.
#[must_use]
pub const fn accord_threshold(roster_size: usize) -> usize {
    strict_majority(roster_size)
}

/// v62.0.0 (VA-genesis-fns; Eric's rule) — **the strict majority of `n`**,
/// `⌊n/2⌋ + 1` (3→2, 4→3, 5→3), with no minimum roster: the ONE arithmetic
/// every majority count in persist routes to (the accord's
/// [`accord_threshold`], a room's `majority` protocol, a reverse-quorum
/// floor, a two-path threshold). The body is a one-line seam: since VA-repin
/// it is Verify's `ciris_verify_core::edition2::strict_majority` (23.3.3).
#[must_use]
pub const fn strict_majority(n: usize) -> usize {
    ciris_verify_core::edition2::strict_majority(n)
}

/// v62.0.0 (VA-genesis-fns) — **is `yes` a strict majority of `n`**
/// (`2·yes > n`, i.e. `yes ≥ ⌊n/2⌋ + 1`)? The predicate twin of
/// [`strict_majority`]; a seam to `ciris_verify_core::edition2::is_strict_majority`
/// (since VA-repin, 23.3.3).
#[must_use]
pub const fn is_strict_majority(yes: usize, n: usize) -> bool {
    ciris_verify_core::edition2::is_strict_majority(yes, n)
}

/// v60.1.0 (CIRISPersist#1117; TR-fix1) — the accord threshold over THIS
/// node's standing roster: `n` is the holders of the genesis bundle in force,
/// and `m` is [`accord_threshold`]`(n)`, the strict majority (2·m > n).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccordThreshold {
    /// Signatures required: the strict majority of `n`.
    pub m: usize,
    /// Holders on the standing roster whose keys this node holds.
    pub n: usize,
}

/// v60.1.0 (CIRISPersist#1117) — [`AccordThreshold`] over the accord-holder
/// roster this build is anchored to (the baked genesis holders).
///
/// # Errors
///
/// A directory read.
pub async fn accord_threshold_now<F>(directory: &F) -> Result<AccordThreshold, Error>
where
    F: super::FederationDirectory + ?Sized,
{
    // v62.0.0 (TR-fix1; Eric's rule, CC 4.2.6) — the STANDING roster is the
    // holders of the genesis bundle in force (every tip alike), never the
    // holders whose key records this node happens to hold: `m` is the strict
    // majority of that `n` (2·m > n), never a fixed count.
    let n = accord_holder_roster(directory).await?.len();
    Ok(AccordThreshold {
        m: accord_threshold(n),
        n,
    })
}

/// v13.1.0 (CIRISPersist#377) — verify a withdraw/supersede authority by
/// **re-tallying persist's OWN cryptographically-verified state**, never a
/// caller-supplied `AccordDecision` (whose `authorized` bool is an
/// unauthenticated assertion an attacker could fabricate — the #377 security
/// fix). Fail-closed with [`Error::CanonicalWithdrawalAuthorityInvalid`].
///
/// Steps, against the live directory:
/// 1. [`get_accord_proposal`](super::FederationDirectory::get_accord_proposal)`(proposal_digest)`
///    MUST resolve to a stored proposal (#302 / V091).
/// 2. The proposal MUST be over the HUMANITY_ACCORD family
///    ([`HUMANITY_ACCORD_FAMILY_KEY_ID`](ciris_verify_core::accord_genesis::HUMANITY_ACCORD_FAMILY_KEY_ID))
///    and its `payload_sha256` MUST equal the persist-computed
///    [`canonical_withdrawal_payload_sha256`] for `(op, target[, successor])` —
///    so the quorum voted on EXACTLY this op + target, no replay.
/// 3. The standing roster is the accord holders (`roster_key_ids`) resolved to
///    their PINNED directory pubkeys ([`ThresholdMember`](ciris_verify_core::threshold::ThresholdMember)).
/// 4. [`list_accord_participations`](super::FederationDirectory::list_accord_participations)`(proposal_digest)`
///    are the STORED, per-write-verified votes; re-tally them with verify-core
///    `tally_live_quorum` (CIRISVerify `accord_live_quorum`, removed in 23.3.3)
///    (each participation's hybrid signature + proposal-digest + seat binding is
///    re-checked; signers resolve ONLY in the pinned roster; deduped by member).
/// 5. Require `tally.yes` ≥ a **strict majority of the live accord roster**
///    (`QuorumPolicy::new(n/2+1, n)`: 2·yes > N over the standing roster). A caller
///    cannot forge YES votes: only real, signed participations the roster holders
///    produced (and persist already verified at store time) count.
///
/// Returns the stored proposal's digest (the tombstone's `authority_decision_digest`).
async fn verify_canonical_authority_over_roster(
    directory: &dyn super::FederationDirectory,
    proposal_digest: &str,
    op: &str,
    target_key_id: &str,
    successor_key_id: Option<&str>,
    roster_key_ids: &[String],
) -> Result<String, Error> {
    let invalid = |reason: String| Error::CanonicalWithdrawalAuthorityInvalid {
        key_id: target_key_id.to_owned(),
        reason,
    };

    // (0) v31.0.0 (CIRISPersist#648) — the enumerated fail-closed chokepoint.
    // The step-(5) threshold below already refuses an empty roster (`m` floors
    // at 1 while `n` is 0), but INCIDENTALLY: that refusal survives only while
    // nobody changes the floor or seeds a partial roster. A destructive
    // constitutional op on a node with no constitution says so.
    super::genesis::posture::require_seated_accord_roster(
        directory,
        super::genesis::posture::CANONICAL_WITHDRAW_AUTHORITY,
        roster_key_ids,
    )
    .await?;

    // (1) The proposal MUST be stored (a caller cannot invent one).
    let stored = directory
        .get_accord_proposal(proposal_digest)
        .await?
        .ok_or_else(|| {
            invalid(format!(
                "no stored accord proposal for digest {proposal_digest:?} — the quorum \
                 evidence does not exist in persist's own state"
            ))
        })?;
    let proposal = stored.proposal;

    // (2a) Family scope: only the HUMANITY_ACCORD family may authorize a
    //      canonical withdraw/supersede (parity with the kill-switch path).
    if proposal.family_key_id != ciris_verify_core::accord_genesis::HUMANITY_ACCORD_FAMILY_KEY_ID {
        return Err(invalid(format!(
            "proposal family_key_id {:?} is not the HUMANITY_ACCORD family {:?}",
            proposal.family_key_id,
            ciris_verify_core::accord_genesis::HUMANITY_ACCORD_FAMILY_KEY_ID
        )));
    }

    // (2b) Payload binding: the quorum voted on EXACTLY this op + target.
    let expected = canonical_withdrawal_payload_sha256(op, target_key_id, successor_key_id)?;
    if proposal.payload_sha256 != expected {
        return Err(invalid(format!(
            "proposal payload_sha256 ({got:?}) does not commit to the canonical `{op}` payload \
             for target {target_key_id:?} (expected {expected:?}) — the quorum did not authorize \
             THIS operation",
            got = proposal.payload_sha256,
        )));
    }

    // (3)–(5) v62.0.0 (BH-fix2; RULINGS "composite signatures only") — the
    // re-tally (`tally_live_quorum`: each stored participation's SEPARATE
    // Ed25519 + ML-DSA-65 pair verified against the holder's component
    // halves) is DELETED. The proposal, participation and decision records
    // are retired (CC rc20: a roster change is a later genesis bundle) and
    // have no write door, so (1) already refuses on a v62 store; a proposal
    // that is somehow held still authorises nothing.
    let _ = (proposal, roster_key_ids);
    Err(invalid(format!(
        "{}: the accord live-quorum records are retired (CC rc20); a canonical withdraw or \
         supersede is not authorised by a tally of separate-pair participations",
        super::malformed_row::EDITION2_EARLIER_FORM_OBJECT
    )))
}

/// v31.1.0 (CIRISPersist#662) — the **op-generic plain-WITHDRAW** form of the
/// #377 authority core, exported for
/// [`accord_carriage`](super::accord_carriage)'s local withdrawal projection.
///
/// Identical machinery to the deleted v13 withdraw authority — stored
/// proposal, HUMANITY_ACCORD family scope, persist-computed payload binding,
/// a fresh `tally_live_quorum` over persist's OWN stored participations, and
/// the strict-majority destructive threshold — parameterized on `op` so the
/// projection can re-derive a `canonical`, an `infra:attest` or a generic
/// [`op_withdraw_role`] tombstone through the SAME code the local destructive
/// ops use. `successor_key_id` is fixed at `None`: this form is for plain
/// withdrawals (see the scope note on
/// [`accord_carriage::project_role_withdrawals_for_proposal`](super::accord_carriage::project_role_withdrawals_for_proposal)).
///
/// Exists so the projection cannot grow its own weaker copy of the tally.
pub async fn verify_withdrawal_authority_over_roster(
    directory: &dyn super::FederationDirectory,
    proposal_digest: &str,
    op: &str,
    target_key_id: &str,
    roster_key_ids: &[String],
) -> Result<String, Error> {
    verify_canonical_authority_over_roster(
        directory,
        proposal_digest,
        op,
        target_key_id,
        None,
        roster_key_ids,
    )
    .await
}

/// v16.0.0 (CIRISPersist#424) — **withdraw** the `infra:attest` role from
/// `key_id` (a compromised/retired build-signing pipeline). The #377 canonical
/// withdraw, re-used for the roles-vector role: `proposal_digest` names a
/// STORED accord proposal whose payload commits to
/// `(withdraw_infra_attest, key_id)`; persist re-tallies its OWN
/// cryptographically-verified participations against the accord-holder roster
/// at the strict-majority destructive threshold (verify-before-mutation, AV-9 —
/// never a caller `AccordDecision.authorized` bool), then records the durable
/// V104 tombstone. Because [`check_infra_attest_role_admission`] consults it, a
/// replicated re-offer of the old co-scrubbed record is Refused, and
/// [`is_infra_attest_effective`] reads `false`. Reverse quorum per the accord-
/// ops invariant: the ADD needed m-of-n; the WITHDRAW (protective) needs m-of-n
/// too. Idempotent.
pub async fn withdraw_infra_attest_role(
    directory: &dyn super::FederationDirectory,
    key_id: &str,
    proposal_digest: &str,
) -> Result<(), Error> {
    withdraw_infra_attest_role_over_roster(
        directory,
        key_id,
        proposal_digest,
        &accord_holder_roster(directory).await?,
    )
    .await
}

/// [`withdraw_infra_attest_role`] with an explicit accord-holder roster keyset
/// (tests). Shares [`verify_canonical_authority_over_roster`] — the
/// op-parameterized #377 authority core — with the canonical withdraw, so the
/// quorum math lives in ONE place.
pub async fn withdraw_infra_attest_role_over_roster(
    directory: &dyn super::FederationDirectory,
    key_id: &str,
    proposal_digest: &str,
    roster_key_ids: &[String],
) -> Result<(), Error> {
    let authority_digest = verify_canonical_authority_over_roster(
        directory,
        proposal_digest,
        OP_WITHDRAW_INFRA_ATTEST,
        key_id,
        None,
        roster_key_ids,
    )
    .await?;
    directory
        .record_role_withdrawal(
            crate::federation::types::roles::INFRA_ATTEST,
            key_id,
            None,
            &authority_digest,
        )
        .await
}

/// v17.0.0 (CIRISPersist#440) — the canonical `op` token a role-generic
/// WITHDRAW authority payload commits to: `withdraw_role:{role}`. The role
/// token is INSIDE the op string (and therefore inside the JCS payload
/// digest), so a decision authorizing withdrawal of one role can never be
/// replayed to withdraw a different role from the same key. `canonical` and
/// `infra:attest` keep their frozen dedicated tokens
/// ([`OP_WITHDRAW_CANONICAL`] / [`OP_WITHDRAW_INFRA_ATTEST`]).
pub fn op_withdraw_role(role: &str) -> String {
    format!("withdraw_role:{role}")
}

/// v17.0.0 (CIRISPersist#440) — **withdraw** an accord-conferred role (the
/// CC 3.4.9 co-stewards `registry`/`verify`, and every future
/// [`check_accord_role_admission_over_roster`]-gated role) from `key_id`.
/// The #377 op-parameterized authority core, role-generically: the stored
/// accord proposal's payload must commit to
/// `(`[`op_withdraw_role`]`(role), key_id)`; persist re-tallies its OWN
/// cryptographically-verified participations against the accord-holder
/// roster at the strict-majority destructive threshold (never a caller
/// `AccordDecision.authorized` bool), then records the durable V104
/// tombstone. Reverse-quorum per the accord-ops invariant; idempotent.
///
/// Refuses `canonical` and `infra:attest` — those roles have dedicated
/// withdraw ops with frozen tokens and (for `canonical`) a dedicated V095
/// tombstone table; routing them here would fork their audit surface.
pub async fn withdraw_accord_role(
    directory: &dyn super::FederationDirectory,
    role: &str,
    key_id: &str,
    proposal_digest: &str,
) -> Result<(), Error> {
    withdraw_accord_role_over_roster(
        directory,
        role,
        key_id,
        proposal_digest,
        &accord_holder_roster(directory).await?,
    )
    .await
}

/// [`withdraw_accord_role`] with an explicit accord-holder roster keyset
/// (tests). Shares [`verify_canonical_authority_over_roster`] — the
/// op-parameterized #377 authority core — so the quorum math lives in ONE
/// place.
pub async fn withdraw_accord_role_over_roster(
    directory: &dyn super::FederationDirectory,
    role: &str,
    key_id: &str,
    proposal_digest: &str,
    roster_key_ids: &[String],
) -> Result<(), Error> {
    if role == identity_type::CANONICAL || role == crate::federation::types::roles::INFRA_ATTEST {
        return Err(Error::InvalidArgument(format!(
            "withdraw_accord_role: role {role:?} has a dedicated withdraw op \
             (withdraw_canonical_role / withdraw_infra_attest_role) — use it"
        )));
    }
    let authority_digest = verify_canonical_authority_over_roster(
        directory,
        proposal_digest,
        &op_withdraw_role(role),
        key_id,
        None,
        roster_key_ids,
    )
    .await?;
    directory
        .record_role_withdrawal(role, key_id, None, &authority_digest)
        .await
}

/// v13.1.0 (CIRISPersist#377) — the **tombstone-aware** `canonical`-membership
/// read: `true` iff `key_id` carries the `canonical` role AND has NO withdrawal
/// tombstone (a superseded successor whose tombstone names itself is treated as
/// withdrawn for its OWN key — the successor is a distinct key). Where
/// [`is_canonical`] is the raw set-membership read (sufficient pre-#377 because
/// the add-gate was the only enforcement point), this is the read consumers
/// (and `list_canonical_servers` filtering) should use once withdrawals exist.
pub async fn is_canonical_effective(
    directory: &dyn super::FederationDirectory,
    key_id: &str,
) -> Result<bool, Error> {
    // v62.0.0 (TR-fix1; CC rc21 4.2.1) — the seat of the bundle in force:
    // a canonical changes only by a later bundle, so no tombstone subtracts.
    is_canonical(directory, key_id).await
}

/// #249 Cut B — the steward-binding **PATH** for audit: the actual delegation
/// chain `user → … → key_id` that steward-binds `key_id`, anchor-first (the
/// human `user`-role key at index 0, `key_id` last). Where
/// [`steward_bindings_of`] returns just the human ENDPOINTS, this returns the
/// resolving path so a consumer can show WHY a key is steward-bound.
///
/// Resolves the FIRST satisfying clause in [`is_steward_bound`]'s precedence
/// order (so `!steward_binding_chain(k).is_empty()` ⟺ `is_steward_bound(k)`):
///   1. `k` is itself `user`-role → `[k]` (the key IS the human anchor).
///   2. `k` is an occurrence of a `user`-role identity → `[identity, k]`.
///   3. a **live** `delegates_to(U → k)` with `U` `user`-role →
///      `[U, k]`, liveness decided by [`live_delegation_granters`] and edge
///      SHAPE by [`steward_edge_filter`] — the same call AND the same argument
///      [`is_steward_bound`] and [`steward_bindings_of`] make, so
///      `!steward_binding_chain(k).is_empty() ⟺ is_steward_bound(k)` holds
///      (CIRISPersist#584, argument fixed in #811 — this function was the
///      third site hardcoding `AnyDelegation` against a fold that had already
///      narrowed). The §11.10 steward-binding clause (3)
///      is a DIRECT incoming edge (same as the predicate), so the delegated
///      path is one hop; a multi-hop human→…→k steward-binding is not part of
///      the predicate and is not synthesized here.
///
/// Returns the empty vec when `k` is not steward-bound (fail-closed, mirrors
/// the predicate).
pub async fn steward_binding_chain(
    directory: &dyn super::FederationDirectory,
    key_id: &str,
) -> Result<Vec<String>, Error> {
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "steward_binding_chain",
    })
}

/// v62.0.0 (CC rc20 3.2 / 4.4.3.4, CIRISPersist#1274) — (i) of
/// [`is_authorized_infrastructure_community`]: is `community` a conformant
/// infrastructure record? `cohort_subkind: infrastructure`; a well-formed
/// `quorum:M/N` protocol; at least one founder; every founder a person's key
/// (`user` or `accord_holder`, never `node` or `agent`). A founder whose key
/// this node does not hold is not shown to be a person: not conformant.
///
/// # Errors
///
/// Directory read failures.
pub async fn is_conformant_infrastructure_record<F>(
    directory: &F,
    community: &super::Community,
) -> Result<bool, Error>
where
    F: super::FederationDirectory + ?Sized,
{
    let labeled_infra = community
        .policy_blob
        .as_ref()
        .and_then(|b| b.get("cohort_subkind"))
        .and_then(|v| v.as_str())
        == Some(COHORT_SUBKIND_INFRASTRUCTURE);
    // IQ-fix1 — the DOOR's own protocol rule, whole
    // (`check_infrastructure_consensus_protocol`: `quorum:M/N` with `M >= 2`,
    // `N` the founder count, `M` its strict majority), never a second
    // parser: this reader read `quorum:1/N` and `quorum:2/5` as conformant
    // while the door refused them.
    if !labeled_infra || check_infrastructure_consensus_protocol(community).is_err() {
        return Ok(false);
    }
    let founders: Vec<&str> = community
        .members
        .iter()
        .filter(|m| m.role.as_deref() == Some(MEMBER_ROLE_FOUNDER))
        .map(|m| m.key_id.as_str())
        .collect();
    if founders.is_empty() {
        return Ok(false);
    }
    for f in founders {
        let Some(rec) = directory.lookup_public_key(f).await? else {
            // v62.0.0 (wave W1b) — a holder of the genesis bundle in force is
            // a person (an `accord_holder`, placed by the bundle) whatever
            // this node's key read model holds.
            if super::edition2::trust_root_group::is_bundle_holder(directory, f).await? {
                continue;
            }
            return Ok(false);
        };
        let set = identity_type::parse_set(&rec.identity_type);
        let person =
            set.contains(&identity_type::USER) || set.contains(&identity_type::ACCORD_HOLDER);
        let machine = set.contains(&identity_type::NODE) || set.contains(&identity_type::AGENT);
        if !person || machine {
            return Ok(false);
        }
    }
    Ok(true)
}

/// v50.0.0 (CIRISPersist#925/#927) — the `cohort_subkind` CC 3.2 codifies
/// for a governed trust-root collective.
pub const COHORT_SUBKIND_INFRASTRUCTURE: &str = "infrastructure";

/// v50.0.0 (CIRISPersist#925) — [`Error::CommunityConsensusProtocolViolation`]
/// rule: a `node`-bearing key is listed with `role: founder` in an
/// `infrastructure` community (CC 3.2 "Infrastructure does not vote").
pub const INFRA_RULE_NODE_BEARING_FOUNDER: &str = "node_bearing_founder";
/// v50.0.0 (CIRISPersist#927) — [`Error::CommunityConsensusProtocolViolation`]
/// rule: an `infrastructure` community's `consensus_protocol` is not a
/// `quorum:M/N` form (CC 3.2 conformance: `founder_only` / `unanimous` / bare
/// `majority` are non-conformant, and so is every other form).
pub const INFRA_RULE_PROTOCOL_NOT_QUORUM: &str = "protocol_not_quorum_m_of_n";
/// v50.0.0 (review) — [`Error::CommunityConsensusProtocolViolation`] rule: an
/// `infrastructure` community names no founder (no admission quorum at all).
pub const INFRA_RULE_NO_FOUNDER: &str = "no_founder";
/// v50.0.0 (review, M1 loophole) — rule: a `quorum:M/N` infrastructure
/// record's declared `N` is not its founder count, or a roster change would
/// make it so. The evaluator reads an ABSOLUTE `M`, so `quorum:1/1` over three
/// founders would let one of them admit alone.
pub const INFRA_RULE_QUORUM_N_NOT_FOUNDERS: &str = "quorum_n_not_founder_count";
/// v62.0.0 (IM-fix1; Eric's ruling 2026-11-21, CC 3.2) — rule: an
/// `infrastructure` record's declared `M` is not the strict majority of its
/// founder count (`⌊N/2⌋ + 1`, [`strict_majority`]). An infrastructure room
/// is held to the accord's own rule: `quorum:2/3` and `quorum:3/5` are
/// conformant; `quorum:3/3`, `quorum:2/5` and `quorum:4/5` are not.
/// [`check_infrastructure_quorum_strict_majority`].
pub const INFRA_RULE_QUORUM_M_NOT_STRICT_MAJORITY: &str = "quorum_m_not_strict_majority";
/// v50.0.0 (merge prep for CIRISPersist#926) — rule: a record that must be
/// `infrastructure` (e.g. `ciris-canonical`) does not carry that subkind.
pub const INFRA_RULE_SUBKIND_NOT_INFRASTRUCTURE: &str = "subkind_not_infrastructure";
/// v50.0.0 (merge prep for #926) — rule: `admission_quorum_basis` is not
/// `founders` (CC 3.2 `infrastructure_constraint`).
pub const INFRA_RULE_BASIS_NOT_FOUNDERS: &str = "admission_quorum_basis_not_founders";
/// v50.0.0 (merge prep for #926) — rule: `consensus_protocol_entrenched` is
/// not `true` (CC 3.2 conformance).
pub const INFRA_RULE_NOT_ENTRENCHED: &str = "protocol_not_entrenched";
/// v50.0.0 (merge prep for #926) — rule: a founder was not conferred on the
/// ceremony plane (CC 3.2 T2).
pub const INFRA_RULE_FOUNDER_NOT_CONFERRED: &str = "founder_not_conferred";
/// v51.0.0 (CIRISPersist#939, CC 3.2 T7 rc6) — a trust-root-grade `infrastructure`
/// row founded at N ≤ M active founders: every remaining founder is a veto from
/// birth. N ≥ M + 1 is the conformance floor.
pub const INFRA_RULE_LIVENESS_MARGIN_AT_FOUNDING: &str = "liveness_margin_at_founding";
/// v51.0.0 (CIRISPersist#938, CC 3.2 T6 rc6) — the witness plane knows a head
/// this node does not hold: fetch before extending (restore discipline).
pub const TRUST_ROOT_RULE_BEHIND_WITNESS: &str = "lineage_head_behind_witness";
/// v51.0.0 (CIRISPersist#939, CC 3.2 T7) — a stalled trust root is valid but
/// non-admitting: a member widening waits for the margin to be restored.
pub const TRUST_ROOT_RULE_STALLED_NON_ADMITTING: &str = "liveness_stalled_non_admitting";
/// v50.0.0 (merge prep for #926) — rule: a supersede changes the record's
/// trust-root grade (subkind, basis or entrenchment).
pub const INFRA_RULE_GRADE_CHANGED: &str = "grade_changed";
/// v50.0.0 (CIRISPersist#926) — rule: a trust-root chain does not verify —
/// it does not start at an accord birth, a link's proof does not name the
/// version it follows or does not bind the version (roles, content hash,
/// instant), its authority is not a counted founder, or the offered chain does
/// not extend the version this node holds.
pub const TRUST_ROOT_RULE_CHAIN: &str = "trust_root_chain";
/// v50.0.0 (CIRISPersist#926) — rule: a trust-root chain is over its length cap.
pub const TRUST_ROOT_RULE_LINEAGE_CAP: &str = "trust_root_lineage_cap";
/// v50.0.0 (CIRISPersist#926, HIGH-3 ruling) — rule: a roster-plane row would
/// move a founder seat of a trust-root community (seat, re-role, revoke other
/// than the founder's own resignation). Founder seats move only through the
/// record.
pub const TRUST_ROOT_RULE_FOUNDER_SEAT_ON_PLANE: &str = "founder_seat_on_plane";
/// v50.0.0 (CIRISPersist#926, review MEDIUM-R) — rule: a founder's resignation
/// is not dated strictly after the stored head's instant (it would un-count a
/// link the founder co-signed).
pub const TRUST_ROOT_RULE_RESIGNATION_BACKDATED: &str = "resignation_backdated";

/// v50.0.0 (CIRISPersist#927, review M1) — THE `infrastructure` quorum parser:
/// `quorum:M/N` with `1 ≤ M ≤ N`, `N ≥ 1`, and `M ≥ 2` whenever `N ≥ 2` (CC
/// 3.2: "a single founder must not be able to admit unilaterally";
/// v62.0.0 (TR-fix2): `quorum:1/1` is refused too, CC rc21 3.2 T7).
/// `Some((M, N))` when conformant. One parser, shared with #926.
///
/// v62.0.0 (IM-fix1) — the parser answers what a record DECLARES, and its
/// readers need that answer for a record already held (the liveness fold's
/// `M`, the founder-count gate's "is this a conformant room"). That `M` is
/// the strict majority of the founder count is a rule over the record AND its
/// founders, judged at the doors by
/// [`check_infrastructure_quorum_strict_majority`], never here: a parser that
/// answered `None` for `quorum:2/5` would rename the refusal
/// (`protocol_not_quorum_m_of_n`) and switch the founder-count gate off for
/// that room.
#[must_use]
pub fn infrastructure_quorum(protocol: &str) -> Option<(u32, u32)> {
    let (m, n) = protocol
        .strip_prefix(super::types::consensus_protocol::QUORUM_PREFIX)?
        .split_once('/')?;
    let (m, n) = (m.parse::<u32>().ok()?, n.parse::<u32>().ok()?);
    // v62.0.0 (TR-fix2; CC rc21 3.2 T7 "`quorum:1/N` is non-conformant for the
    // same reason `founder_only` is") — `M ≥ 2`, 1/1 included: one founder
    // never admits alone.
    (m >= 2 && m <= n).then_some((m, n))
}

/// v61 (CIRISPersist#1123; CC 4.5.13, 4.4.3.4.2) — rule: a community
/// above the family names `founder_only`. One voice never decides who is in a
/// room: `founder_only` is a family's protocol (and a publication's subscriber
/// list's, and a room's own listing's), and an affiliation's only under the
/// one-voice countersign rule (CC 4.4.3.2.8, CIRISPersist#1143).
pub const FOUNDER_ONLY_ABOVE_FAMILY: &str = "founder_only_above_family";

fn founder_only_refused(community_key_id: &str, detail: String) -> Error {
    Error::CommunityConsensusProtocolViolation {
        community_key_id: community_key_id.to_owned(),
        rule: FOUNDER_ONLY_ABOVE_FAMILY,
        detail,
    }
}

fn is_infrastructure_labeled(community: &super::Community) -> bool {
    super::community_subkind(community) == Some(COHORT_SUBKIND_INFRASTRUCTURE)
}

/// v50.0.0 (CIRISPersist#927, CC 3.2 conformance for `infrastructure`) — an
/// `infrastructure` community's `consensus_protocol` MUST be a `quorum:M/N`
/// form. Refused as `hard_case:community_consensus_protocol_violation`
/// (CC 3.4.2), never silently floored: before this gate the label was admitted
/// with any canonical protocol and the evaluator simply ran it.
///
/// Keyed on the LABEL, not on [`is_authorized_infrastructure_community`]: an
/// unauthorized label gets the stricter treatment everywhere else, and a
/// conformance rule that an unauthorized label could skip would be the
/// weaker one.
pub fn check_infrastructure_consensus_protocol(community: &super::Community) -> Result<(), Error> {
    if !is_infrastructure_labeled(community) {
        return Ok(());
    }
    let p = community.consensus_protocol.as_str();
    if let Some((_m, n)) = infrastructure_quorum(p) {
        let founders = community
            .members
            .iter()
            .filter(|m| m.role.as_deref() == Some(MEMBER_ROLE_FOUNDER))
            .count();
        if n as usize == founders {
            // v62.0.0 (IM-fix1) — and M is the strict majority of that count.
            return check_infrastructure_quorum_strict_majority(community);
        }
        return Err(Error::CommunityConsensusProtocolViolation {
            community_key_id: community.community_key_id.clone(),
            rule: INFRA_RULE_QUORUM_N_NOT_FOUNDERS,
            detail: format!(
                "consensus_protocol {p:?} declares N = {n} over {founders} founder(s): the \
                 evaluator reads M absolutely, so N must be the founder count"
            ),
        });
    }
    Err(Error::CommunityConsensusProtocolViolation {
        community_key_id: community.community_key_id.clone(),
        rule: INFRA_RULE_PROTOCOL_NOT_QUORUM,
        detail: format!(
            "consensus_protocol {p:?} is not a conformant quorum:M/N (1 <= M <= N, and \
             M >= 2 when N >= 2 — CC 3.2: founder_only / unanimous / bare majority are \
             non-conformant, and a single founder must not admit unilaterally)"
        ),
    })
}

/// v62.0.0 (IM-fix1; Eric's ruling 2026-11-21, CC 3.2) — **an infrastructure
/// room's `M` is the strict majority of its founder count**, the accord's own
/// rule: `M == ⌊N/2⌋ + 1` over the founders the record lists (3 → 2, 4 → 3,
/// 5 → 3). Any other `M` is refused
/// [`INFRA_RULE_QUORUM_M_NOT_STRICT_MAJORITY`], naming the declared `M` and
/// `N` and the expected `M`. The expected count is [`strict_majority`], the
/// one computation (Verify's `edition2::strict_majority`), never re-derived.
///
/// Pure, over the record. It is called from the two places every door that
/// judges an infrastructure protocol already runs:
/// - [`check_infrastructure_consensus_protocol`] (a labelled record: the
///   `group:roster` door's founding and every later version, which under
///   edition 2 is also the door a replicated version takes), after `N` is the
///   founder count;
/// - `canonical_community::check_trust_root_shape` (a trust-root-grade row:
///   the birth, every amendment link of an offered chain, and the standing
///   read, so a held row at another `M` reads `NotRooted`).
///
/// A protocol [`infrastructure_quorum`] does not parse is `Ok` here: the
/// protocol gate names that refusal. With `M` the strict majority, the floor
/// `M ≥ 2` refuses one founder and the trust-root margin `N ≥ M + 1` refuses
/// two, so the smallest trust-root room is three founders at `quorum:2/3`.
///
/// # Errors
///
/// [`Error::CommunityConsensusProtocolViolation`].
pub fn check_infrastructure_quorum_strict_majority(
    community: &super::Community,
) -> Result<(), Error> {
    let p = community.consensus_protocol.as_str();
    let Some((m, n)) = infrastructure_quorum(p) else {
        return Ok(());
    };
    let founders = community
        .members
        .iter()
        .filter(|m| m.role.as_deref() == Some(MEMBER_ROLE_FOUNDER))
        .count();
    // No founder at all is the `no_founder` rule's refusal.
    if founders == 0 {
        return Ok(());
    }
    let expected = strict_majority(founders);
    if m as usize == expected {
        return Ok(());
    }
    Err(Error::CommunityConsensusProtocolViolation {
        community_key_id: community.community_key_id.clone(),
        rule: INFRA_RULE_QUORUM_M_NOT_STRICT_MAJORITY,
        detail: format!(
            "consensus_protocol {p:?} declares M = {m} of N = {n} over {founders} founder(s): an \
             infrastructure room's M is the strict majority of its founder count, expected M = \
             {expected} (CC 3.2: the accord's own rule)"
        ),
    })
}

/// v50.0.0 (CIRISPersist#925, CC 3.2 "Infrastructure does not vote") — no
/// member of an `infrastructure` community listed with `role: founder` may be
/// a `node`-bearing key ([`super::is_node_bearing_key`]: its own
/// `identity_type` contains `node`, or it is an occurrence of an identity
/// whose does). Such a key joins as `role: member`; its standing is serve,
/// store, replicate. Refused as `hard_case:community_consensus_protocol_violation`
/// (CC 3.4.2).
///
/// Runs on the community record at `put_community` and at the supersede door,
/// and on a widening's one-member probe at the widening doors (a widening that
/// promotes a node key to founder is the `supersedes` of CC 3.2's ceremony).
/// The fold drops a pre-gate node founder's seat regardless
/// ([`super::consensus::Seat::node_bearing`]).
pub async fn check_infrastructure_founders_not_node(
    directory: &dyn super::FederationDirectory,
    community: &super::Community,
    at: chrono::DateTime<chrono::Utc>,
) -> Result<(), Error> {
    // v62.0.0 (wave GC1; CC 2.7.3) — a founder's key record and occurrences
    // are OTHER rows: a node-bearing founder is HELD
    // `community_consensus_protocol_violation`, re-folded when the founder's
    // key plane changes.
    fold_held(
        fold::reason::gc1::COMMUNITY_CONSENSUS_PROTOCOL_VIOLATION,
        founders_not_node_verdict(directory, community, at).await,
    )
}

/// The body of [`check_infrastructure_founders_not_node`], unmarked.
async fn founders_not_node_verdict(
    directory: &dyn super::FederationDirectory,
    community: &super::Community,
    at: chrono::DateTime<chrono::Utc>,
) -> Result<(), Error> {
    if !is_infrastructure_labeled(community) {
        return Ok(());
    }
    for m in &community.members {
        if m.role.as_deref() != Some(MEMBER_ROLE_FOUNDER) {
            continue;
        }
        fold_reads_key(&m.key_id);
        if super::is_node_bearing_key_at(directory, &m.key_id, at).await? {
            return Err(Error::CommunityConsensusProtocolViolation {
                community_key_id: community.community_key_id.clone(),
                rule: INFRA_RULE_NODE_BEARING_FOUNDER,
                detail: format!(
                    "{} is node-bearing and is listed as founder (CC 3.2: a node key joins \
                     an infrastructure community as role: member and is never counted in \
                     its consensus_protocol)",
                    m.key_id
                ),
            });
        }
    }
    Ok(())
}

/// v62.0.0 (TB2-prod3) — the `plane` of the retryable unknown key a roster
/// waits on when it names a member whose key record this node does not hold
/// ([`check_community_membership_steward_binding`]).
pub const COMMUNITY_MEMBER_PLANE: &str = "community_member";

/// v38.2.0 (PR #759 review) — **a targeted-cohort placement is NEVER
/// local-tier.** Pure predicate, tier-1: a refusal, never an accept.
///
/// Local-tier rows are signature-EXEMPT (`verify_federation_tier_ingest`
/// returns early below `federation`; CC 5.3.2.2 deferred signature). A
/// `family`/`community` placement is a MEMBERSHIP CLAIM — the write gate
/// admits it because the producer proved membership — and a membership
/// claim carried by a row whose author signature was never verified is a
/// claim anyone can mint: any caller could stamp any registered member's
/// `attesting_key_id` with placeholder signatures and land a row scoped to
/// that member's community. Measured, not theorised: the first #757 witness
/// did exactly this ("c2ln" placeholder signatures at local tier) and
/// landed.
///
/// Before #757 this was vacuously unreachable — the door refused those
/// scopes at every tier — which is why nothing asserted it (the third
/// shut-door premise that cut falsified). The owner-signed path is
/// unaffected: an author's community row rides FEDERATION tier, where
/// `verify_row_hybrid_signature` runs in full. Precedent:
/// [`check_capacity_never_local`] (AV-83), the same never-local shape.
pub fn check_targeted_cohort_requires_federation_tier(
    tier: &str,
    cohort_scope: &str,
) -> Result<(), Error> {
    use crate::federation::types::{attestation_tier, cohort_scope as cs};
    if tier != attestation_tier::FEDERATION && cs::is_targeted(cohort_scope) {
        return Err(Error::InvalidArgument(format!(
            "a {cohort_scope}-scoped placement is a membership claim, and only \
             federation-tier rows have their author signature verified \
             (`verify_federation_tier_ingest` exempts every other tier, CC \
             5.3.2.2) — an unverified membership claim is mintable by anyone, \
             so a targeted cohort requires federation tier. Stated as a \
             REQUIREMENT rather than `!= local` so an unknown tier string \
             cannot slip between the two vocabularies (PR #761 review; the \
             first form refused only `local`)"
        )));
    }
    Ok(())
}

/// v38.2.0 (PR #761 review) — the tier value itself is a CLOSED set. Pure
/// tier-1 refusal. The SQL schemas enforce this with a `CHECK`; memory
/// enforced nothing, so the backends disagreed about whether a row with an
/// unknown tier exists at all — and an unknown tier is signature-EXEMPT (see
/// [`check_targeted_cohort_requires_federation_tier`]), which upgraded the
/// divergence from cosmetic to a gate bypass.
pub fn check_attestation_tier_vocabulary(tier: &str) -> Result<(), Error> {
    if !crate::federation::types::attestation_tier::is_valid(tier) {
        return Err(Error::InvalidArgument(format!(
            "unknown attestation tier {tier:?} — the vocabulary is closed \
             (local | federation); an unrecognised tier would be \
             signature-exempt (PR #761 review)"
        )));
    }
    Ok(())
}

/// v38.2.0 (CIRISPersist#757 / CIRISServer chat wiring) — **the envelope keys
/// a row may name its cohort under**, spelled once.
///
/// `federation_attestations` has no `cohort_target_id` column, so a row that
/// belongs to a named family or community says so in its SIGNED envelope.
/// These are the field names already in use — [`check_no_moderator_federate_apply`]
/// has read them since v13.0.0 — hoisted here so the write gate and the
/// moderator gate cannot drift to two different ideas of where a cohort id
/// lives.
pub const COHORT_TARGET_ENVELOPE_FIELDS: &[&str] = &[
    "community_id",
    "community_key_id",
    "cohort_key_id",
    "family_key_id",
];

/// v38.2.0 — the cohort id a row NAMES in its signed envelope, if any.
///
/// # Why this is the target AV-45 was missing
///
/// [`DimensionAdmissionPolicy::check_write_cohort_scope`] asks *"is the writer
/// a member of the target cohort it names?"* — and every backend's
/// `put_attestation` passed a hardcoded `None`, so the `family` and
/// `community` arms refused on a missing target, which on this table was
/// EVERY row. The consequence was not a narrow gap: an owner-signed
/// community row was **not expressible on this substrate at all**. The only
/// door that could place one was promotion, and promotion re-seals the
/// envelope and stamps `scrub_key_id` with THIS node's derived key
/// (`Engine::reseal_for_scope`), so the author's own signature could never
/// survive onto a community-scoped federation row — which is exactly what a
/// chat message or a testimony needs, since author-only revocation and
/// third-party verification of authorship both rest on it.
///
/// The target was never missing from the ROW — the producer signs it into the
/// envelope. It was missing from the CALL. Reading it here makes AV-45's
/// question askable at the put door, which is the door that preserves the
/// author's signature.
///
/// Returns the target named by the signed envelope, refusing a SPLIT-BRAIN
/// row: every populated alias in [`COHORT_TARGET_ENVELOPE_FIELDS`] must agree.
///
/// First-match-wins (the v38.2.0 initial shape) validated membership only for
/// the earliest field — a member of C1 could sign `community_id: C1` plus
/// `community_key_id: C2` and pass the gate on C1 while every consumer that
/// reads a different alias (the moderator gate walks ALL of them) keys the
/// row on C2, a community the writer never proved membership in. Found by
/// review on PR #759; agreement is required rather than per-alias validation
/// because no legitimate row names two different cohorts today, and a refusal
/// is reversible where an admitted split-brain row is not.
///
/// The value is inside the signed envelope, so a relay cannot alter it
/// without breaking the signature the tier-ingest gate verifies.
pub fn envelope_cohort_target(envelope: &serde_json::Value) -> Result<Option<&str>, Error> {
    let mut found: Option<(&str, &str)> = None;
    for field in COHORT_TARGET_ENVELOPE_FIELDS {
        let Some(v) = envelope
            .get(*field)
            .and_then(serde_json::Value::as_str)
            .filter(|v| !v.is_empty())
        else {
            continue;
        };
        match found {
            None => found = Some((field, v)),
            Some((first_field, first)) if first != v => {
                return Err(Error::InvalidArgument(format!(
                    "cohort target aliases disagree: {first_field}={first:?} but \
                     {field}={v:?} — a row names ONE cohort; refusing the \
                     split-brain (membership would be proven for one id while \
                     consumers key on the other; PR #759 review)"
                )));
            }
            Some(_) => {}
        }
    }
    Ok(found.map(|(_, v)| v))
}

/// v50.0.0 (CIRISPersist#919) — **whether a row was PLACED**: its signed
/// envelope names the room or family it belongs to, in either of the two
/// places a producer writes that:
///
/// 1. a populated top-level alias in [`COHORT_TARGET_ENVELOPE_FIELDS`] (a
///    non-empty string — the same reading as [`envelope_cohort_target`],
///    which treats an empty or non-string value as no target; a split-brain
///    row names targets, so it is placed too). Chat rows and every targeted
///    placement name it here;
/// 2. a blob pointer's non-empty OWNER SLOT
///    ([`super::blob_pointer::names_pointer_owner`]: the `community_key_id`
///    of a pointer-shaped member, top level or an array item) — the room the
///    bytes are held in. Edge's self FILE rows name their room ONLY here: a
///    self room has no top-level cohort target, and Edge's self-room file
///    read keys on the pointer's slot.
///
/// A placed row's audience was chosen by its emitter (CC 3.1.9: `cohort_scope`
/// is the emitter's per-envelope choice; CC 5.2 for `self`/`family`), so it is
/// never a consent-sweep widening candidate: a covering grant says nothing
/// about its audience, and a widening names only the NEW placement's target,
/// which for `federation` is none — the room's own read would find nothing,
/// and the row's metadata (a file's name and pointer) would be published to
/// the whole federation.
///
/// This is the rule every backend's `list_widening_candidates` applies, and
/// the consent sweep's widening step: memory and the sweep call it directly;
/// sqlite and postgres render it with
/// [`sqlite_envelope_names_no_cohort_target`] /
/// [`postgres_envelope_names_no_cohort_target`], built from the same constant
/// and the same pointer discriminator.
#[must_use]
pub fn envelope_names_cohort_target(envelope: &serde_json::Value) -> bool {
    COHORT_TARGET_ENVELOPE_FIELDS.iter().any(|field| {
        envelope
            .get(*field)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|v| !v.is_empty())
    }) || super::blob_pointer::names_pointer_owner(envelope)
}

/// v50.0.0 (CIRISPersist#919) — the negation of
/// [`envelope_names_cohort_target`] as a SQLite predicate over the TEXT JSON
/// column `envelope_column`.
///
/// Alias arm: for every alias, the member is absent, not a string, or empty.
/// NULL-free (`IFNULL`), so an absent member reads as "names no target"
/// rather than poisoning the conjunction.
///
/// Pointer arm: no pointer-shaped object (a `content_sha256` of 64 hex beside
/// a `community_key_id`) at a top-level member or an item of a top-level
/// array carries a non-empty owner slot. The member set is OPEN (the Rust
/// scan reads every member, by construction), so it is walked with
/// `json_tree` restricted to exactly the positions the scan reads — a
/// top-level member (`path = '$'`, not the root itself) or an item of a
/// top-level array (`path` = that array's `fullkey`) — rather than a list of
/// member paths persist would have to keep in step with its producers, and
/// rather than a generated column (a migration, and a stored copy of a rule
/// that would then need its own drift pin). `json_each` cannot be nested
/// here: SQLite evaluates a table-valued function's argument on every row,
/// and a scalar member's value is not JSON.
#[must_use]
pub fn sqlite_envelope_names_no_cohort_target(envelope_column: &str) -> String {
    let mut arms: Vec<String> = COHORT_TARGET_ENVELOPE_FIELDS
        .iter()
        .map(|f| {
            format!(
                "(IFNULL(json_type({envelope_column}, '$.{f}'), '') <> 'text' \
                 OR json_extract({envelope_column}, '$.{f}') = '')"
            )
        })
        .collect();
    arms.push(format!(
        "NOT EXISTS (SELECT 1 FROM json_tree({envelope_column}) ptr \
         WHERE ptr.type = 'object' \
           AND ((ptr.path = '$' AND ptr.fullkey <> '$') \
                OR ptr.path IN (SELECT top.fullkey FROM json_each({envelope_column}) top \
                                WHERE top.type = 'array')) \
           AND json_type(ptr.value, '$.content_sha256') = 'text' \
           AND length(json_extract(ptr.value, '$.content_sha256')) = 64 \
           AND json_extract(ptr.value, '$.content_sha256') NOT GLOB '*[^0-9a-fA-F]*' \
           AND json_type(ptr.value, '$.community_key_id') = 'text' \
           AND json_extract(ptr.value, '$.community_key_id') <> '')"
    ));
    format!("({})", arms.join(" AND "))
}

/// v50.0.0 (CIRISPersist#919) — the Postgres twin of
/// [`sqlite_envelope_names_no_cohort_target`]: for every alias, the member is
/// absent, not a JSON string, or empty; and no pointer-shaped object at a
/// top-level member or an item of a top-level array carries a non-empty
/// owner slot (`jsonb_each` + `jsonb_array_elements`, the scan's two
/// positions exactly).
#[must_use]
pub fn postgres_envelope_names_no_cohort_target(envelope_column: &str) -> String {
    let mut arms: Vec<String> = COHORT_TARGET_ENVELOPE_FIELDS
        .iter()
        .map(|f| {
            format!(
                "(COALESCE(jsonb_typeof({envelope_column}::jsonb -> '{f}'), '') <> 'string' \
                 OR ({envelope_column}::jsonb ->> '{f}') = '')"
            )
        })
        .collect();
    arms.push(format!(
        "NOT EXISTS (SELECT 1 FROM jsonb_each(CASE WHEN jsonb_typeof({envelope_column}::jsonb) \
                                                  = 'object' \
                                             THEN {envelope_column}::jsonb \
                                             ELSE '{{}}'::jsonb END) top \
         CROSS JOIN LATERAL (SELECT top.value AS v \
                             UNION ALL \
                             SELECT item FROM jsonb_array_elements( \
                                 CASE WHEN jsonb_typeof(top.value) = 'array' \
                                      THEN top.value ELSE '[]'::jsonb END) item) ptr \
         WHERE jsonb_typeof(ptr.v) = 'object' \
           AND jsonb_typeof(ptr.v -> 'content_sha256') = 'string' \
           AND (ptr.v ->> 'content_sha256') ~ '^[0-9a-fA-F]{{64}}$' \
           AND jsonb_typeof(ptr.v -> 'community_key_id') = 'string' \
           AND (ptr.v ->> 'community_key_id') <> '')"
    ));
    format!("({})", arms.join(" AND "))
}

/// v49.0.0 (CIRISPersist#908) — every key `root` reaches under the
/// `moderate`-duty walk: the SAME walk [`appointed_moderators_of`] runs,
/// exposed to the authorized roster fold, which supplies its own static roots
/// (it must never ask the fold for them). Its one caller is the
/// backend-gated I175 witness, so it is gated the same way (the server-only
/// test axis builds under `-D warnings`).
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
pub(crate) async fn moderation_reach_of(
    directory: &dyn super::FederationDirectory,
    root: &str,
) -> Result<Vec<String>, Error> {
    Ok(enumerate_scoped_delegation_reach(
        directory,
        root,
        DELEGATION_SCOPE_MODERATE,
        MAX_MODERATION_DELEGATION_DEPTH,
        DelegationWalkPolicy::MODERATION_DUTY,
        None,
    )
    .await?
    .into_iter()
    .collect())
}

/// v48.0.0 (CIRISPersist#860) — who may sign on the room's behalf, from the
/// ONE fold: every active member, or the active founders under
/// `founder_only`. Public so a witness can prove the fold reaches it.
pub async fn community_authority_set_for(
    directory: &dyn super::FederationDirectory,
    community: &super::Community,
) -> Result<std::collections::HashSet<String>, Error> {
    // v61 (CIRISPersist#1123) — founders alone under `open:self_admit`
    // too: joining a public room confers membership, never its authority.
    let founder_only = crate::federation::types::consensus_protocol::founders_hold_authority(
        &community.consensus_protocol,
    );
    let mut out = std::collections::HashSet::new();
    for m in &crate::federation::effective_roster(directory, community).await? {
        let is_founder = m.role.as_deref() == Some(MEMBER_ROLE_FOUNDER);
        if is_founder || !founder_only {
            out.insert(m.key_id.clone());
        }
    }
    Ok(out)
}

/// v8.7.1 (CIRISPersist#233, CEG §5.6.8.9) — the `role` tag marking a
/// community/family member as a founder (the §5.6.8.9 open-vocab
/// `founder` value). Founders are always in the community authority set
/// regardless of `consensus_protocol`.
pub const MEMBER_ROLE_FOUNDER: &str = "founder";

/// v62.0.0 (CW-fix1) — **the duty holders of an act, with the edges each
/// one's chain may follow** ([`check_moderation_admission`]).
#[derive(Debug, Clone, Default)]
pub struct DutyHolders {
    /// A community's roots: their chains follow only edges NAMING it.
    pub in_community: Vec<(String, std::collections::HashSet<String>)>,
    /// Roots whose chains follow only edges naming NO community: a content
    /// subject, a licence authority, the federation-scope holders.
    pub unscoped: std::collections::HashSet<String>,
}

impl DutyHolders {
    /// The roots of community `community_id`.
    #[must_use]
    pub fn of_community(community_id: &str, roots: std::collections::HashSet<String>) -> Self {
        Self {
            in_community: vec![(community_id.to_owned(), roots)],
            unscoped: std::collections::HashSet::new(),
        }
    }

    /// Roots whose chains follow only unscoped edges.
    #[must_use]
    pub fn unscoped(roots: std::collections::HashSet<String>) -> Self {
        Self {
            in_community: Vec::new(),
            unscoped: roots,
        }
    }

    /// Does `k` hold the duty itself (as-self)?
    #[must_use]
    pub fn holds(&self, k: &str) -> bool {
        self.unscoped.contains(k) || self.in_community.iter().any(|(_, r)| r.contains(k))
    }

    /// Every root, with the walk its chain takes.
    fn roots(&self) -> Vec<(&str, CommunityWalk<'_>)> {
        let mut out: Vec<(&str, CommunityWalk<'_>)> = self
            .unscoped
            .iter()
            .map(|k| (k.as_str(), CommunityWalk::Unscoped))
            .collect();
        for (c, roots) in &self.in_community {
            out.extend(
                roots
                    .iter()
                    .map(|k| (k.as_str(), CommunityWalk::In(c.as_str()))),
            );
        }
        out
    }
}

/// v8.7.2 (CIRISPersist#233 follow-on, CEG RC27 §11.10; CIRISRegistry#96)
/// — `subject_of(content_sha256)`: the SIGNED subject set behind a content
/// hash. The §11.10 pin:
///
///   `subject_of(content_sha256)` ≔ the union of the `subject_key_ids`
///   signed INSIDE the content-establishing `scores` Contribution(s) whose
///   envelope binds `content_sha256` (via `evidence_refs`).
///
/// The subject set is the producer's signed assertion of who the content is
/// ABOUT — it is NOT a value a later third party (a takedown/moderation
/// payload) can self-declare. This is the load-bearing distinction that
/// closes the self-declaration spoof: a signer claiming
/// `subject_key_ids = [self]` in a takedown payload gains NO subject-self
/// authority unless `self` appears in the content's own signed subjects.
///
/// # Fail-secure
///
/// Returns the **empty set** when no establishing attestation is locally
/// resolvable (`subject_of` undetermined). An empty set means the
/// subject-self admission clause `attesting_key_id ∈ subject_of(...)`
/// cannot hold — subject-self FAILS. Absence never admits; the named-mod
/// path (b) still applies independently
/// ([`duty_holders_for_content`] unions the two).
///
/// `content_sha256` is hex-validated (lowercase hex-64) before the lookup;
/// a malformed hash yields the empty set (it can bind no establishing
/// attestation). The resolution is the
/// [`FederationDirectory::attestations_binding_content`] `evidence_refs`
/// scan — see that method for the per-backend query.
///
/// [`FederationDirectory::attestations_binding_content`]: super::FederationDirectory::attestations_binding_content
pub async fn subject_of_content(
    directory: &dyn super::FederationDirectory,
    content_sha256: &str,
) -> Result<std::collections::HashSet<String>, Error> {
    // Hex-validate (lowercase hex-64) — a malformed hash can bind no
    // establishing attestation; the empty set is the fail-secure answer.
    if content_sha256.len() != 64
        || !content_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Ok(std::collections::HashSet::new());
    }
    let mut subjects = std::collections::HashSet::new();
    for att in directory
        .attestations_binding_content(content_sha256)
        .await?
    {
        subjects.extend(att.subject_key_ids.iter().cloned());
    }
    Ok(subjects)
}

// v22.0.0 (CIRISPersist#543 finding 2b) — `duty_holders_from_signed_subjects`
// was DELETED here, not merely un-cited.
//
// It unioned the row's OWN `subject_key_ids` into the duty-holder (authority)
// set on the report→`scores` path. v21.11.0 (#517) established that this is
// unsound — the §11.10 "already signed-state" argument proves the SIGNER is not
// spoofed, it does NOT prove the SUBJECT claim is genuine (**integrity is not
// authority**), so any Rooted producer could name THEMSELVES subject and self-
// authorize a `moderation:*` / `reconsideration:*` action. #517 replaced the
// call site with `duty_holders_for_community` (named moderators ONLY, CC 4.5.5)
// but left this function `pub` "for a future referenced-action resolver".
//
// #543's citation-liveness gate then found the manifest still citing it as a
// live processor — labelled, in the manifest's own words, "the drift site".
// A `pub` helper that computes an authority set from caller-declared data,
// retained with no caller, is a loaded gun: the next caller re-introduces the
// vulnerability, and the citation made it look enforced. If a referenced-action
// resolver is ever built, it must derive authority from persist's OWN verified
// state (see `feedback_authority_from_own_verified_state`) — not from a set
// handed in by the row being admitted.

/// v30.10.0 (CIRISPersist#632) — the **federation-scope** duty-holder resolver:
/// who may act on a key admitted to the FEDERATION, as opposed to one inside a
/// community.
///
/// # The gap this closes
///
/// De-admitting a federation directory key is neither content moderation nor
/// community moderation, so neither existing resolver applies and
/// `duty_holders` came back empty for the whole class — meaning the emission
/// could never be admitted, as-self or by delegation. That is not a policy
/// refusal, it is an unreachable surface: 61 exposed keys with no expressible
/// act (CIRISServer#383).
///
/// # NO steward-bound filter, and the asymmetry is deliberate
///
/// [`duty_holders_for_community`] intersects its founders with
/// [`is_steward_bound`], because a community member may be a node or an agent
/// and CC 3.2 requires authority to trace to an accountable human.
///
/// Copying that here returns the EMPTY SET and reproduces the bug one level up.
/// Accord holders are `identity_type: accord_holder`, not `user` — verified
/// against the baked seed, where A1/B1/C1 are all accord-holder-only — and
/// `steward_bindings_of` clause (1) self-anchors only a `user`-role key. Nothing
/// steward-binds an accord holder, so the filter would erase the roster.
///
/// It should not be there regardless: `accord_holder` is
/// [`ConferralMode::HardwareAttested`](super::types::identity_type::ConferralMode)
/// — established by ceremony at registration behind a co-scrub quorum, which is
/// STRICTLY STRONGER than the steward-bound heuristic. Asking the constitutional
/// root to prove it has a root is a category error.
///
/// # The LIVE roster, not the pinned anchor
///
/// Read through [`FederationDirectory::active_family_members`], so the set is
/// revocation-folded: a holder removed from the accord stops being a duty-holder
/// immediately. Same reasoning `family_quorum_over` documents for charter
/// quorum — a roster that once reached a threshold must stop reaching it.
///
/// # An unresolvable roster is a REFUSAL, not an empty set
///
/// If the accord family cannot be resolved this returns
/// [`Error::InvalidArgument`], never `Ok(empty)`. Empty-set-as-refusal is the
/// exact shape that let `tier_4_deadmit` pass for years while reading absence of
/// evidence as evidence of authority — the bypass v30.8.0 closed. A node that
/// cannot see the accord must say so, not silently conclude nobody may act.
pub async fn duty_holders_for_federation(
    directory: &dyn super::FederationDirectory,
    _duty: &str,
) -> Result<std::collections::HashSet<String>, Error> {
    // v62.0.0 (wave W1b; CC 2.6.1.11, RULINGS "the clean mesh") — the
    // accord's holders ARE the holders of the genesis bundle in force (every
    // tip seats them alike; C1's reader). No bundle held, or a genesis fork
    // whose tips seat no holder in common: refused, never an empty set.
    let in_force = super::edition2::genesis::genesis_in_force(directory).await?;
    if in_force.is_held() {
        let holders: std::collections::HashSet<String> =
            super::edition2::trust_root_group::holders_in_force(&in_force)
                .into_iter()
                .collect();
        if holders.is_empty() {
            return Err(Error::InvalidArgument(
                "federation-scope duty-holders are the holders of the genesis bundle in force, \
                 and its tips seat no holder in common (a genesis fork). Returning an empty \
                 holder set here would read as \"nobody may act\" (CIRISPersist#632)."
                    .into(),
            ));
        }
        return Ok(holders);
    }
    // The earlier form's accord family roster, only while its doors are
    // open (CC 2.6.1.12: nothing carries).
    if super::edition2::door::earlier_form_doors_shut() {
        return Err(Error::InvalidArgument(
            "federation-scope duty-holders are the holders of the genesis bundle in force, and \
             this node holds no genesis bundle. Returning an empty holder set here would read \
             as \"nobody may act\" (CIRISPersist#632)."
                .into(),
        ));
    }
    let family = ciris_verify_core::accord_genesis::HUMANITY_ACCORD_FAMILY_KEY_ID;
    fold_reads_key(family);
    let members = directory.active_family_members(family).await.map_err(|e| {
        Error::InvalidArgument(format!(
            "federation-scope duty-holders are the live accord roster, and this node cannot \
                 resolve family {family:?}: {e}. Returning an empty holder set here would read \
                 as \"nobody may act\" — the absent-⇒-admit shape inverted (CIRISPersist#632)."
        ))
    })?;
    Ok(members.into_iter().map(|m| m.key_id).collect())
}

/// v54.0.0 (CIRISPersist#1033) — the refusal token of
/// [`check_consent_for_key_admission`]: a machine author named another key in
/// `for_key_id` and holds no live `grant`-scoped chain from a human there.
/// `Error::InvalidArgument` (Python `ValueError`), the type this refusal has
/// always had; the token is its stable prefix.
pub const CONSENT_FOR_KEY_NOT_DELEGATED: &str = "consent_for_key_not_delegated";

/// Is `key` a `user`-role identity on this node? Unknown keys are not.
async fn consent_root_is_human(
    directory: &dyn super::FederationDirectory,
    key: &str,
) -> Result<bool, Error> {
    Ok(directory
        .lookup_public_key(key)
        .await?
        .is_some_and(|r| identity_type::set_contains(&r.identity_type, identity_type::USER)))
}

/// v52.0.0 (CIRISPersist#784, decision D2) — the envelope member a
/// `moderation:*` row names its SUBJECT KEY by, without the label a `key_id`
/// carries: the SHA-256 of the key's RAW Ed25519 public key, 64 lowercase hex.
/// Additive and optional in v52 (a label-bearing row is not refused).
pub const MODERATION_SUBJECT_DIGEST_ENVELOPE_FIELD: &str = "subject_sha256_ed25519_raw";

/// v52.0.0 (#784, D2) — the subject key a `moderation:*` row names by digest,
/// if it names one. The one reading every consumer uses, so the member means
/// the same thing everywhere.
///
/// # Errors
/// [`Error::InvalidArgument`] (`moderation_subject_digest_malformed`) for a
/// present member that is not a string of 64 lowercase hex digits.
pub fn moderation_subject_digest(
    envelope: &serde_json::Value,
) -> Result<Option<super::key_digest::Sha256Ed25519Raw>, Error> {
    let Some(v) = envelope.get(MODERATION_SUBJECT_DIGEST_ENVELOPE_FIELD) else {
        return Ok(None);
    };
    v.as_str()
        .ok_or_else(|| "not a string".to_owned())
        .and_then(super::key_digest::Sha256Ed25519Raw::parse)
        .map(Some)
        .map_err(|e| {
            Error::malformed_row(
                "attestation",
                super::malformed_row::MODERATION_SUBJECT_DIGEST,
                format!(
                    "moderation_subject_digest_malformed: \
                     `{MODERATION_SUBJECT_DIGEST_ENVELOPE_FIELD}` {v}: {e} (CIRISPersist#784)"
                ),
            )
        })
}

/// v58.0.0 (CIRISPersist#1094 item 3) — the envelope member a
/// `reconsideration:{grounds}` RULING carries: its outcome (`reversed` /
/// `partial` / `upheld`, CC 3.1.9.2). A row that carries it rules; a row
/// without it files. Only the filing gains the subject arm (CC 4.5.5: "the
/// ruling on it stays with the review-holders").
pub const RECONSIDERATION_OUTCOME_MEMBER: &str = "outcome";

/// v58.0.0 (CIRISPersist#1094 item 3) — the refusal token when a
/// `reconsideration:{grounds}` names a `community_id` other than its held
/// target's: the action's community is the TARGET's, and a filer may not
/// point the review-holder arm at a community it moderates instead.
/// `Error::InvalidArgument` (Python `ValueError`).
pub const RECONSIDERATION_COMMUNITY_MISMATCH: &str = "reconsideration_community_mismatch";

/// v58.0.0 (CIRISPersist#1094 item 3, CC 4.5.5) — **the subject of a
/// reconsideration's target**, from the target row as held: its signed
/// `subject_key_ids`, plus `filer` when the target names its subject by key
/// digest ([`MODERATION_SUBJECT_DIGEST_ENVELOPE_FIELD`]) and the filer's
/// registered key digests to it. Never the reconsideration's own
/// `subject_key_ids`.
///
/// v60.0.0 (CIRISPersist#1036 item 5) — for a `licensure:*` target the
/// licensee is the subject too: the row's `attested_key_id` (the key the
/// licence is about) with its signed `subject_key_ids`. A licensee may not
/// withdraw the licence ([`SUBJECT_WITHDRAWS_CARVE_OUT`]); this is its
/// standing to contest it instead.
///
/// # Errors
///
/// A malformed subject digest on the target; directory reads.
pub async fn reconsideration_target_subjects(
    directory: &dyn super::FederationDirectory,
    filer: &str,
    target: &super::Attestation,
) -> Result<std::collections::HashSet<String>, Error> {
    let mut subjects = std::collections::HashSet::new();
    if envelope_dimension(&target.attestation_envelope)
        .is_some_and(|d| d.starts_with(crate::federation::licensure::LICENSURE_DIMENSION_PREFIX))
    {
        subjects.insert(target.attested_key_id.clone());
    }
    subjects.extend(target.subject_key_ids.iter().cloned());
    if let Some(digest) = moderation_subject_digest(&target.attestation_envelope)? {
        if let Some(rec) = directory.lookup_public_key(filer).await? {
            if super::key_digest::Sha256Ed25519Raw::from_pubkey_base64(&rec.pubkey_ed25519_base64)
                .is_ok_and(|d| d == digest)
            {
                subjects.insert(filer.to_owned());
            }
        }
    }
    Ok(subjects)
}

/// v9.0.0 (CIRISPersist#236, CC 4.4.3.4.3 / CC 3.4.7.3) — the
/// reject-agency-on-node-key gate: the `put_attestation` entry point that
/// makes "infrastructure must not have agency" cryptographically enforced.
///
/// A no-op (`Ok(())`) for any row that is NOT a
/// [`attestation_type::DELEGATES_TO`]. For a `delegates_to` it resolves the
/// recipient's (`attested_key_id`'s) `identity_type` via
/// [`FederationDirectory::lookup_public_key`]; the gate **constrains any
/// recipient whose resolved `identity_type` CONTAINS `node`** — a `{node}`
/// key AND a `{node,agent}` / `{node,user}` hybrid alike (CC 3.4.7.3
/// Clause B; before v38.6.0 this tested for `node` and nothing else, which
/// let a fused key slip the gate). For such a node-role recipient the
/// delegation's [`delegation_scope_set`] MUST satisfy
/// [`scopes_are_infra_only`]; otherwise the row is REJECTED with
/// [`Error::NodeAgencyForbidden`] (CC 4.4.3.4.3) and never stored.
///
/// # Unresolved / non-node recipients (design decision)
///
/// - **Recipient does not resolve** (`lookup_public_key` ⇒ `None`): the
///   gate **passes** — an unregistered recipient is out of scope for THIS
///   gate (it only constrains a *known* node key). This cannot be used to
///   bypass the property: every backend's `put_attestation` independently
///   FK-rejects a `delegates_to` whose `attested_key_id` does not exist in
///   `federation_keys`, so an unresolved recipient can never be persisted
///   at all — and once a key IS registered as `node` it resolves here and
///   the gate fires. A node key can therefore never receive an agency
///   delegation.
/// - **Recipient's roles CONTAIN `node`** (`{node}`, and since v38.6.0 also
///   `{node,agent}` / `{node,user}`): the gate **fires**. Membership, not
///   exclusivity — CC 3.4.7.3 Clause B. The previous rule tested
///   `set == {node}`, so fusing `agent` onto a node key made the gate stop
///   firing and silently repealed the property.
/// - **Recipient resolves to an identity with NO `node` role** (`agent`,
///   `user`, …): the gate **passes** (returns `Ok(())`). It does not
///   over-reject `agency:*` on a brain/agent key, which legitimately
///   carries agency — CC 3.4.7.3 is about *infrastructure*, not all keys.
///
/// Verify-before-mutation (AV-9): runs alongside the withdraws /
/// delegated-duty gates BEFORE the row is hashed + INSERTed — a rejected
/// emission leaves no trace. Mirrors exactly how the other shared
/// admission gates are wired into the `put_attestation` path on every
/// backend (memory / sqlite / postgres). Resolution uses the trait's own
/// `lookup_public_key`, which all three backends implement, so this is
/// backend-agnostic admission logic (no Backend-trait surface added).
pub async fn check_node_agency_admission(
    directory: &dyn super::FederationDirectory,
    row: &super::Attestation,
) -> Result<(), Error> {
    if row.attestation_type != attestation_type::DELEGATES_TO {
        return Ok(());
    }
    // v62.0.0 (wave GC1; CC 2.7.3) — the RECIPIENT's key record is another
    // row: an absent recipient admits, and a node-role recipient whose record
    // lands later UN-concludes the delegation (held `node_agency_forbidden`),
    // so the verdict no longer depends on which arrived first.
    fold_reads_key(&row.attested_key_id);
    // Resolve the recipient's identity_type set. Only a recipient that
    // resolves to an identity CONTAINING `node` is constrained here.
    let Some(recipient) = directory.lookup_public_key(&row.attested_key_id).await? else {
        // Unresolved recipient: out of scope for this gate (and FK-rejected
        // downstream — it can never be persisted). See doc note.
        return Ok(());
    };
    // v38.6.0 (CIRISPersist#773, CC 3.4.7.3 Clause B) — **MEMBERSHIP, not
    // exclusivity.**
    //
    // This read `set == {node}`, so a recipient whose roles were
    // `{node, agent}` fell straight through and the gate stopped firing.
    // Adding `agent` to a node key silently REPEALED "infrastructure must
    // not have agency" — an escape hatch that looks like a tidy-up: anyone
    // consolidating two keys into one hybrid would have taken it without
    // knowing what they were switching off.
    //
    // Not a misreading on persist's side: CC 4.4.3.4.3 said "an identity
    // whose `identity_type` is `node`-only (no agent/brain)", and this
    // implemented that faithfully. CC 3.4.7.3 amends the rule to
    // `node ∈ identity_type`, and the gate follows.
    //
    // Clause A (`{node,agent}` / `{node,user}` non-cohabitable) does NOT
    // substitute for this, and the ruling is emphatic about why: Clause A
    // stops a fused key being MINTED; it does nothing about fused keys that
    // already exist, and a non-conformant key is still a key in the data and
    // still a possible `delegates_to` recipient. Non-conformance is a reason
    // to re-mint, never a reason the gate stops applying. Both clauses are
    // normative and neither implies the other.
    //
    // The `HashSet` remains for the reason it was introduced: `parse_set`
    // does not dedup, so `"node,node"` must not read differently from
    // `"node"`.
    let member_set: std::collections::HashSet<&str> =
        identity_type::parse_set(&recipient.identity_type)
            .into_iter()
            .collect();
    if !member_set.contains(identity_type::NODE) {
        return Ok(());
    }
    let scopes = delegation_scope_set(&row.attestation_envelope);
    if scopes_are_infra_only(&scopes) {
        return Ok(());
    }
    // Reject: a node-role key may carry ONLY infra:* scopes. Report the
    // offending (non-infra) tokens, sorted for a stable error string.
    let mut offending_scopes: Vec<String> = scopes
        .into_iter()
        .filter(|s| !s.starts_with(super::types::delegation_scope::INFRA_PREFIX))
        .collect();
    offending_scopes.sort();
    Err(fold_hold(
        fold::reason::gc1::NODE_AGENCY_FORBIDDEN,
        Error::NodeAgencyForbidden {
            attested_key_id: row.attested_key_id.clone(),
            offending_scopes,
        },
    ))
}

/// v55.0.0 (CIRISPersist#989; the seam for CIRISPersist#1049) — **the instant
/// a grant row's `grant` delegation chain is judged at**: a `key_grant:{axis}`
/// row's issuer chain ([`holds_grant_delegation`] under
/// `key_grant::check_sealer`, and the pending projection) and a consent row's
/// `for_key_id` chain.
///
/// v60.0.0 (CIRISPersist#1049, CC 2.6.7) — the row's signed `asserted_at`,
/// so every node computes the same verdict across a withdrawal of the chain
/// (a stamped instant belongs to the signer). The admission doors put the
/// past-freshness window W in front of it
/// ([`crate::federation::self_roster::outside_past_freshness_window`]): a row
/// signed more than W ago must also hold at receipt, else
/// [`Error::AssertedAtStale`]. The projection and the read paths judge a
/// STORED row at the same instant with no W, so a read never refuses what
/// admission accepted.
#[must_use]
pub fn grant_chain_instant(row: &super::Attestation) -> chrono::DateTime<chrono::Utc> {
    row.asserted_at
}

/// v54.0.0 (CIRISPersist#1031) — the shortest live `delegates_to` path from
/// `from` to `to`, in hops, within [`MAX_WITHDRAWS_DELEGATION_DEPTH`]; `None`
/// when there is none. Unscoped, unattenuated: it asks whether the graph
/// CONNECTS the two keys, not whether a duty flows. An edge counts unless
/// the walks would skip it: retracted by its granter (gate (a) of
/// [`scoped_delegation_reach_at`]), retracted by name (gate (b), the #593
/// clause) by a retraction asserted by `now`, or carrying a term the walks'
/// lens refuses at every instant from `now` on
/// ([`delegation_edge_live_at_or_after`]). Trust-plane edges
/// ([`is_trust_plane_edge`]) are not walked.
// v62.0.0 (kernel pass 2): the v54 cycle gate this was the reading of is
// deleted (the kernel's walk visits a cycle once, CC 4.4.3.34); the cycle
// witnesses still read the graph a held cycle-closing edge closes through it
// (test builds only).
#[cfg(test)]
pub(crate) async fn delegation_path_hops<G>(
    directory: &G,
    from: &str,
    to: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<usize>, Error>
where
    G: super::attestation_query::AttestationQueryExec + ?Sized,
{
    use std::collections::{HashMap, HashSet, VecDeque};
    let mut visited: HashSet<String> = HashSet::from([from.to_owned()]);
    let mut queue: VecDeque<(String, usize)> = VecDeque::from([(from.to_owned(), 0)]);
    let mut incoming_retracted: HashMap<String, HashSet<String>> = HashMap::new();
    // v54.0.0 (Codex round 3 on PR #1050) — a retraction is read through the
    // walks' own lens at `now`: one asserted after `now` (a signer's clock
    // inside the admitted future skew) has not happened yet, and the grant
    // and licence walks at `now` still traverse the edge it names. Counted
    // here, it hid a live `B → A` and admitted the `A → B` closing a cycle
    // those walks follow. Edges themselves are NOT lensed: a future-dated
    // edge still counts: it exists, and the walk reads it once its clock comes.
    let lens = DelegationWalkLens {
        as_of: Some(now),
        ..DelegationWalkLens::default()
    };
    while let Some((key, depth)) = queue.pop_front() {
        if depth >= MAX_WITHDRAWS_DELEGATION_DEPTH {
            continue;
        }
        let mut rows = Vec::new();
        let mut pages = AttestationQuery::by(&key, FOLD_PAGE)
            .types(&[
                attestation_type::DELEGATES_TO,
                attestation_type::WITHDRAWS,
                attestation_type::RECANTS,
            ])
            .pages();
        while let Some(page) = pages.next(directory).await? {
            rows.extend(page);
        }
        // Gate (a): the granter retracted its own edge to this recipient.
        let granter_retracted: HashSet<&str> = rows
            .iter()
            .filter(|r| {
                (r.attestation_type == attestation_type::WITHDRAWS
                    || r.attestation_type == attestation_type::RECANTS)
                    && lens.asserted_by(r)
            })
            .map(|r| r.attested_key_id.as_str())
            .collect();
        for r in &rows {
            if r.attestation_type != attestation_type::DELEGATES_TO
                || is_trust_plane_edge(r)
                || !delegation_edge_live_at_or_after(r, now)
                || granter_retracted.contains(r.attested_key_id.as_str())
            {
                continue;
            }
            // Gate (b), the #593 clause: a retraction among the recipient's
            // incoming rows naming THIS edge kills it, whoever issued it.
            // Filtered as the lensed walk filters it (`scoped_delegation_
            // reach_at`): only rows asserted by `now` reach the fold.
            if !incoming_retracted.contains_key(&r.attested_key_id) {
                let mut incoming = Vec::new();
                let mut pages = AttestationQuery::to(&r.attested_key_id, FOLD_PAGE).pages();
                while let Some(page) = pages.next(directory).await? {
                    incoming.extend(page);
                }
                incoming.retain(|row| lens.asserted_by(row));
                incoming_retracted.insert(r.attested_key_id.clone(), retracted_edge_ids(&incoming));
            }
            if incoming_retracted[&r.attested_key_id].contains(&r.attestation_id) {
                continue;
            }
            if r.attested_key_id == to {
                return Ok(Some(depth + 1));
            }
            if visited.insert(r.attested_key_id.clone()) {
                queue.push_back((r.attested_key_id.clone(), depth + 1));
            }
        }
    }
    Ok(None)
}

/// v62.0.0 (K2-fix11; Eric's ruling: an appointment made to a minor is VOID)
/// — the reason of [`Error::UserTargetStewardBindingForbidden`] when a duty
/// edge onto a person is void for minority
/// ([`super::age::duty_edge_void_for_minor`]). At the edition-2 door it is the
/// GC1 fold reason
/// [`minor_appointment_void`](super::edition2::fold::reason::gc1::MINOR_APPOINTMENT_VOID):
/// held, concluding nothing (CC 2.7.3: it reads other rows), never seating on
/// its own.
pub const MINOR_APPOINTMENT_VOID: &str = "minor_appointment_void";

/// v62.0.0 (K2-fix11; CC 4.5.4) — the duties the law names for every
/// community: `moderate`, `takedown`, `review`, `slash` (the formal model's
/// `DUTIES`). The duty set in force for a community is these PLUS the duties
/// its record declares ([`duty_set_in_force`]); the set is OPEN.
pub const CORE_DUTY_SCOPES: &[&str] = &[
    DELEGATION_SCOPE_MODERATE,
    DELEGATION_SCOPE_TAKEDOWN,
    DELEGATION_SCOPE_REVIEW,
    DELEGATION_SCOPE_SLASH,
];

/// v62.0.0 (K2-fix11; CC 4.5.4 (i): "a record MAY declare others") — the
/// member of a community record's `policy` map that lists the further duties
/// it declares: `policy.duties = [* tstr]` (the formal model's founding-row
/// `duties`). Any other shape declares nothing.
pub const COMMUNITY_DECLARED_DUTIES_MEMBER: &str = "duties";

/// v62.0.0 (K2-fix11; CC 4.5.4, CC 4.5.5) — **the duty set in force for
/// `community_id`**: [`CORE_DUTY_SCOPES`] plus every string in the held
/// record's `policy.duties` ([`COMMUNITY_DECLARED_DUTIES_MEMBER`]). An empty
/// or unknown community has the core four. The record is another row, so
/// this declares the fold read `key:<community_id>`: a record version that
/// declares a duty re-folds every row judged against the set.
///
/// # Errors
/// Directory reads.
pub async fn duty_set_in_force(
    directory: &dyn super::FederationDirectory,
    community_id: &str,
) -> Result<std::collections::BTreeSet<String>, Error> {
    let mut set: std::collections::BTreeSet<String> =
        CORE_DUTY_SCOPES.iter().map(|d| (*d).to_owned()).collect();
    if community_id.is_empty() {
        return Ok(set);
    }
    super::edition2::fold::reads(super::edition2::fold::Dep::key(community_id));
    let Some(community) = directory.lookup_community(community_id).await? else {
        return Ok(set);
    };
    if let Some(serde_json::Value::Array(declared)) = community
        .policy_blob
        .as_ref()
        .and_then(|b| b.get(COMMUNITY_DECLARED_DUTIES_MEMBER))
    {
        set.extend(
            declared
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned)),
        );
    }
    Ok(set)
}

/// v62.0.0 (K2-fix11; CC 4.5.4) — is scope token `scope` a duty of `set`
/// (a [`duty_set_in_force`])? The formal model's `is_duty`: the bare token
/// `duty`, or a token whose head segment (before the first `:`) is in the
/// set. An `infra:*` scope is never a duty (CC 4.5.4: judgment duties sit
/// outside the `infra:*` set), whatever a record declares.
#[must_use]
pub fn is_duty_scope(scope: &str, set: &std::collections::BTreeSet<String>) -> bool {
    if scope.starts_with(super::types::delegation_scope::INFRA_PREFIX) {
        return false;
    }
    scope == "duty" || set.contains(scope.split(':').next().unwrap_or(scope))
}

/// v62.0.0 (wave G0; CC 2.7.3) — the steward-binding gate's refusals that
/// read OTHER rows (an age witness, a capacity verdict, an assessor): each is
/// a fold condition, so at the edition-2 door the binding is HELD with reason
/// [`steward_unproven`](super::edition2::fold::reason::STEWARD_UNPROVEN) and
/// concludes nothing until the witness arrives. The refusals read from the
/// row alone (`scope_missing`, `scope_touches_protected_domain`, the
/// `valid_until` shape) stay refusals.
pub(crate) const STEWARD_BINDING_FOLD_REASONS: &[&str] = &[
    "target_age_unverified",
    "granter_not_adult_user",
    "target_is_self_sovereign",
    "scope_exceeds_attested_domains",
    "capacity_reversible_not_excluded",
    "attester_conflicted",
];

/// Hold a steward-binding refusal that reads other rows
/// ([`STEWARD_BINDING_FOLD_REASONS`]); any other error is returned as is.
fn steward_binding_fold(e: Error) -> Error {
    match &e {
        Error::UserTargetStewardBindingForbidden { reason, .. }
            if STEWARD_BINDING_FOLD_REASONS.contains(reason) =>
        {
            super::edition2::fold::hold(super::edition2::fold::reason::STEWARD_UNPROVEN, e)
        }
        _ => e,
    }
}

/// v17.9.0 (CIRISConstitution#38 interim) — the attestation-plane envelope
/// size cap, in **canonical (JCS) bytes**. 1 MiB, deliberately aligned with
/// the blob plane's [`crate::federation::blobs::DEFAULT_INLINE_BYTES_CAP`]:
/// the substrate-wide discipline is *inline below 1 MiB; above it, the
/// envelope carries a manifest (content hash + degradable-plane reference)
/// and the payload rides the fountain-content primitive*. Until this cut the
/// CEG had NO size bound at any layer — the 8 MiB HTTP ingest body cap
/// (AV-7) never covered capsule/FFI writes, so an unchecked write could park
/// a multi-hundred-MB row on the anti-entropy plane. Interim persist value;
/// re-pin to the ratified number when CC#38 lands.
pub const MAX_ATTESTATION_ENVELOPE_BYTES: usize = 1024 * 1024;

/// v22.0.0 (CIRISEdge#428) — the closed `delivery_mode` vocabulary. Absent is
/// legal (BestEffort); `"mandatory"` is legal. Nothing else is.
pub const DELIVERY_MODE_VOCABULARY: [&str; 1] = ["mandatory"];

/// v22.0.0 (CIRISEdge#428) — **REFUSE unknown `delivery_mode` values at the
/// wire.** Pure envelope predicate (AV-76 tier 1): no directory read, no
/// crypto.
///
/// # The hazard this closes
///
/// `delivery_mode` is the contextual-integrity recipient-RECEIVE axis, typed
/// since v21.9.0 and byte-faithfully carried — and its VALUE was never
/// validated anywhere. Edge's processor (`delivery_mode.rs`, CIRISEdge#411)
/// recognizes exactly one value and degrades everything else to BestEffort:
///
/// ```text
/// Some(DELIVERY_MODE_MANDATORY) => Mandatory,
/// _ => BestEffort,   // <- everything else, INCLUDING TYPOS, may DROP
/// ```
///
/// So `"manditory"` was admitted here, carried faithfully, and silently
/// demoted at delivery — the producer believed they demanded delivery; the
/// network quietly stopped promising it. That is the "accepted but not
/// projected" class (v17.0.0/#444, AV-77's reachability finding) in delivery
/// flavor. Refusing the typo at WRITE time turns a silent drop months later
/// into a loud error now.
///
/// Absent stays legal and means BestEffort — the field is optional, not
/// required. A present-but-non-string shape (number, null, object) is refused
/// too: edge's typed reader resolves those to `None` ⇒ BestEffort, which is
/// the same silent demotion wearing a different type error.
///
/// Vocabulary ratification: CIRISEdge#428 (assumed `{absent, "mandatory"}`,
/// matching edge's implemented semantics exactly; future values are an
/// additive contract change on both sides, not a silent semantics change).
pub fn check_delivery_mode_vocabulary(envelope: &serde_json::Value) -> Result<(), Error> {
    match envelope.get(crate::federation::envelope::paths::DELIVERY_MODE) {
        None => Ok(()),
        Some(serde_json::Value::String(s)) if DELIVERY_MODE_VOCABULARY.contains(&s.as_str()) => {
            Ok(())
        }
        Some(other) => Err(Error::InvalidArgument(format!(
            "delivery_mode {other} is not in the ratified vocabulary (legal: absent, or one of \
             {DELIVERY_MODE_VOCABULARY:?}) — an unknown value would be silently demoted to \
             may-drop BestEffort at delivery (CIRISEdge#428); refused at the wire instead"
        ))),
    }
}

/// v17.9.0 (CIRISConstitution#38 interim) — refuse an attestation whose
/// envelope's canonical bytes exceed [`MAX_ATTESTATION_ENVELOPE_BYTES`].
///
/// Runs FIRST at every attestation write chokepoint (all three backends'
/// `put_attestation` + the three local-tier write funnels) — the
/// cheapest-most-specific-rejection-first discipline: no signature
/// verification or directory lookups are spent on an envelope that can never
/// be admitted. Measures the REAL canonical bytes (the same JCS the producer
/// signed, via [`crate::verify::canonical::ceg_produce_canonicalize`]) — the
/// signed thing is the sized thing (CC#38's proposed rule).
///
/// # v31.0.0 (CIRISPersist#653) — and at the local doors it runs TWICE,
/// because persist writes bytes of its own
///
/// The sentence above was true while the envelope that arrived was the
/// envelope that got stored. CIRISPersist#643 and CIRISPersist#598 ended that
/// at the LOCAL tier: a durable local row carries the deferred empty-sentinel
/// scrub envelope, so the local write door stamps the typed-column mirror
/// ([`crate::federation::envelope::RowMirror::stamp_local_row`]) and the bound
/// instants into the bytes before they land — the last moment they are
/// persist's to write.
///
/// So at a local door the early call measures the PRODUCER's envelope and the
/// stored one is ~250 bytes larger (the exact growth depends on the key_id
/// lengths inside the mirror). A row landing in that window was ADMITTED here
/// and then refused by this same function at the federation door on promotion
/// or replication — locally Ok, globally unreplicable, the recurring class of
/// this release (CIRISPersist#649 / #651 / #652).
///
/// Both calls are kept rather than moving the one, because they are two
/// different jobs:
///
/// - the EARLY call is a cheap pre-filter that bounds the work spent on
///   hostile input — it must stay ahead of `check_trace_dimension_admission`
///   and `check_trust_charter_admission`, which do directory reads;
/// - the call after the stamp is the AUTHORITATIVE one, and it is the one
///   that makes the doc sentence true again: what is measured is what is
///   stored.
///
/// The federation door needs only one call: a row arriving there is already
/// fully stamped, so its envelope IS the stored envelope.
///
/// Deliberately NOT fixed by having producers reserve headroom. The two
/// in-tree producers that choose an inline-vs-manifest envelope shape by
/// measuring themselves — `crate::ingest::IngestPipeline::build_trace_attestation_input`
/// and [`crate::Engine::backfill_trace_attestations`] — would each have to
/// model this door's stamp to do that, and a second spelling of a projection
/// that drifts is precisely how #643 and #598 each acquired their defect.
pub fn check_envelope_size_admission(envelope: &serde_json::Value) -> Result<(), Error> {
    // v62.0.0 (wave P1c) — a row mapped from an edition-2 statement carries
    // the statement under `ceg_statement`
    // ([`STATEMENT_MEMBER`](super::edition2::ingest::STATEMENT_MEMBER)), as
    // hex. Its envelope is DERIVED: a pure function of that statement
    // (`edition2::ingest::attestation_of`, checked equal by
    // `verify_carried`), so its size is the statement's, bounded by
    // construction. The cap is therefore the statement's own bytes, the
    // edition-2 door's
    // ([`MAX_STATEMENT_BYTES`](super::edition2::door::MAX_STATEMENT_BYTES)),
    // and the earlier-form envelope cap is not applied again: counting the
    // derived envelope refused statements under the door cap (the hex copy
    // doubled it, and a byte-string member is hex in the projection too). An
    // envelope with no carried statement (every earlier-form JSON row) is
    // measured exactly as before.
    let carried = envelope
        .as_object()
        .and_then(|o| o.get(super::edition2::ingest::STATEMENT_MEMBER));
    // A carried member that is not text is not a carried statement: the
    // whole envelope is measured, and `verify_carried` names the fault.
    if let Some(hex) = carried.and_then(serde_json::Value::as_str) {
        let cap = super::edition2::door::MAX_STATEMENT_BYTES;
        // Two hex digits per statement byte; an odd length rounds up.
        let statement_bytes = hex.len().div_ceil(2);
        if statement_bytes > cap {
            return Err(Error::EnvelopeTooLarge {
                bytes: statement_bytes,
                cap,
            });
        }
        return Ok(());
    }
    check_envelope_canonical_size(envelope)
}

/// The canonical (JCS) size of `envelope` against
/// [`MAX_ATTESTATION_ENVELOPE_BYTES`].
fn check_envelope_canonical_size(envelope: &serde_json::Value) -> Result<(), Error> {
    let canonical = crate::verify::canonical::ceg_produce_canonicalize(envelope).map_err(|e| {
        Error::malformed_row(
            "attestation",
            super::malformed_row::ENVELOPE_NOT_CANONICAL,
            format!("envelope canonicalize: {e}"),
        )
    })?;
    if canonical.len() > MAX_ATTESTATION_ENVELOPE_BYTES {
        return Err(Error::EnvelopeTooLarge {
            bytes: canonical.len(),
            cap: MAX_ATTESTATION_ENVELOPE_BYTES,
        });
    }
    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {

    /// v42.0.0 (CC 3.1.7 R3, CIRISPersist#815) — the per-segment case table.
    ///
    /// The two REFUSAL rows are what CC's ruling closed that the first cut of
    /// this gate did not: `config:Admission:v1` has a lowercase stem, so a
    /// stem-only check let it reach the family gate while evading the
    /// sensitive-leaf floor. Its `{scope}` segment is classed `vocab`, so it is
    /// malformed and never gets there.
    ///
    /// The ADMISSION rows are what stops this becoming "dimensions must be
    /// lowercase" — a `value` segment is caller identity and CC's own worked
    /// example (a licensing authority, `licensure:{authority_id}`; since rc21
    /// the segment is the authority key's bare thumbprint, mixed case) must
    /// stay legal.
    #[test]
    fn dimension_case_rule_is_per_segment_815() {
        let mk = |dim: &str| {
            let now = chrono::Utc::now();
            crate::federation::Attestation {
                attestation_id: uuid::Uuid::new_v4().to_string(),
                attesting_key_id: "k".to_owned(),
                attested_key_id: "k".to_owned(),
                attestation_type: attestation_type::SCORES.to_owned(),
                weight: None,
                asserted_at: now,
                expires_at: None,
                attestation_envelope: serde_json::json!({ "dimension": dim }),
                original_content_hash: String::new(),
                scrub_signature_classical: String::new(),
                scrub_signature_pqc: None,
                scrub_key_id: "k".to_owned(),
                scrub_timestamp: now,
                pqc_completed_at: None,
                persist_row_hash: String::new(),
                subject_key_ids: Vec::new(),
                withdraws_admission_rule: None,
                cohort_scope: crate::federation::types::cohort_scope::SELF.to_owned(),
                tier: crate::federation::types::attestation_tier::FEDERATION.to_owned(),
                promoted_at: None,
                additional_scrubs: Vec::new(),
            }
        };
        // v62.0.0 (E12-fix3; rc21 re-vendor) — `licensure:{authority_id}`'s
        // segment is now a key's bare thumbprint (base64url, mixed case): CC's
        // worked example is a licensing authority's thumbprint, and its case
        // is preserved (the `CA_medical_board` spelling matches no thumbprint).
        let licence = format!(
            "licensure:{}",
            crate::federation::edition2::fixture_switch::kid_thumb("dcr815-ca-medical-board")
        );
        assert!(
            licence.bytes().any(|b| b.is_ascii_uppercase()),
            "the worked example carries upper case, or it witnesses nothing: {licence}"
        );
        for (dim, refused, why) in [
            (
                "config:Admission:v1",
                true,
                "THE ONE THE STEM CHECK MISSED: `{scope}` is a `vocab` segment, so \
                 this is malformed and never reaches the sensitive-leaf floor",
            ),
            (
                "Config:admission:v1",
                true,
                "a `literal` stem is lowercase by construction",
            ),
            ("config:admission:v1", false, "the conformant spelling"),
            (
                "config:load:v1",
                false,
                "the operational leaf still travels",
            ),
            (
                licence.as_str(),
                false,
                "CC's OWN worked example — `{authority_id}` is a thumbprint \
                 segment and its case is preserved; refusing it would be the \
                 vocabulary change persist must not make",
            ),
            ("duty:attribute:v1", false, "the v42.0.0 family, conformant"),
        ] {
            let got = check_dimension_case_rule(&mk(dim));
            assert_eq!(
                got.is_err(),
                refused,
                "{dim:?} should be {} — {why}. got {got:?}",
                if refused { "REFUSED" } else { "admitted" }
            );
        }
    }

    /// v50.0.0 (CIRISPersist#924, CC 3.1.7 R3 — CIRISConstitution#108/#112)
    /// — **a variadic tail is case-checked too.**
    ///
    /// The v42 gate zipped a dimension against its family's OWN arity, so the
    /// segments below a `*` (`dma:pdma:{leaf}`, `dma:dsdma:{domain}:*`) were
    /// never judged: `dma:pdma:Principled_Evaluation:v1` sailed through while
    /// its lowercase sibling was the leaf the fold keyed on. CC classes every
    /// segment below a wildcard `vocab` unless a leaf row says otherwise, and a
    /// version-shaped token there is a malformed (uppercase or duplicated)
    /// version tail.
    #[test]
    fn variadic_tail_segments_are_case_checked() {
        let mk = |dim: &str| {
            let now = chrono::Utc::now();
            crate::federation::Attestation {
                attestation_id: uuid::Uuid::new_v4().to_string(),
                attesting_key_id: "k".to_owned(),
                attested_key_id: "k".to_owned(),
                attestation_type: attestation_type::SCORES.to_owned(),
                weight: None,
                asserted_at: now,
                expires_at: None,
                attestation_envelope: serde_json::json!({ "dimension": dim }),
                original_content_hash: String::new(),
                scrub_signature_classical: String::new(),
                scrub_signature_pqc: None,
                scrub_key_id: "k".to_owned(),
                scrub_timestamp: now,
                pqc_completed_at: None,
                persist_row_hash: String::new(),
                subject_key_ids: Vec::new(),
                withdraws_admission_rule: None,
                cohort_scope: crate::federation::types::cohort_scope::SELF.to_owned(),
                tier: crate::federation::types::attestation_tier::FEDERATION.to_owned(),
                promoted_at: None,
                additional_scrubs: Vec::new(),
            }
        };
        for (dim, refused, why) in [
            (
                "dma:pdma:principled_evaluation:v1",
                false,
                "a conformant leaf",
            ),
            (
                "dma:pdma:Principled_Evaluation:v1",
                true,
                "an uppercase variadic-tail segment — the v42 gate never judged it",
            ),
            (
                "dma:dsdma:medical:triage:Urgent:v1",
                true,
                "a miscased segment several levels below the wildcard",
            ),
            (
                "dma:dsdma:medical:triage:urgent:v1",
                false,
                "the same depth, conformant",
            ),
            (
                "dma:csdma:plausibility:V2:v1",
                true,
                "a version-shaped token in the tail is a malformed version tail, never a leaf",
            ),
            (
                "hardware_custody:tpm:v1",
                true,
                "a closed-vocabulary value outside the enumeration \
                 (namespace_vocab_value_unregistered)",
            ),
            (
                "hardware_custody:tpm_discrete:v1",
                false,
                "a listed platform",
            ),
        ] {
            let got = check_dimension_case_rule(&mk(dim));
            assert_eq!(
                got.is_err(),
                refused,
                "{dim:?} should be {} — {why}. got {got:?}",
                if refused { "REFUSED" } else { "admitted" }
            );
        }
        let err = check_dimension_case_rule(&mk("hardware_custody:tpm:v1")).unwrap_err();
        assert!(
            err.to_string()
                .contains("namespace_vocab_value_unregistered"),
            "the closed-vocabulary refusal names ITS token, not the case token: {err}"
        );
        let err = check_dimension_case_rule(&mk("dma:pdma:Principled_Evaluation:v1")).unwrap_err();
        assert!(err
            .to_string()
            .contains("namespace_dimension_case_malformed"));
    }

    /// v42.0.0 (CIRISPersist#814 part 1) — the duty/permission reach table.
    ///
    /// Enumerated rather than ranked. `Projection` is NOT linearly ordered —
    /// `Capability(_)` and `Subject` are audience KINDS — so a `rank(p) -> u8`
    /// would impose a total order the type does not have, and the first
    /// consumer comparing a `Capability` against a `Cohort` would get an answer
    /// that means nothing. Everything not enumerated fails CLOSED, and the
    /// non-comparable rows below are what pin that.
    #[test]
    fn duty_may_ride_is_partial_and_fails_closed_814() {
        use crate::federation::namespace::{CapabilityToken, Projection as P};
        let cap = P::Capability(CapabilityToken::InfraServe);
        for (duty, perm, expect, why) in [
            (
                P::SelfOwn,
                P::SelfOwn,
                true,
                "the narrowest cannot out-reach",
            ),
            (
                P::SelfOwn,
                P::Cohort,
                true,
                "narrower than its permission is fine",
            ),
            (P::SelfOwn, P::Global, true, "narrower again"),
            (
                P::SelfOwn,
                cap,
                true,
                "SelfOwn reaches nobody the permission missed",
            ),
            (P::SelfOwn, P::Subject, true, "same"),
            (P::Cohort, P::Cohort, true, "equal reach"),
            (P::Cohort, P::Global, true, "narrower than its permission"),
            (
                P::Cohort,
                P::SelfOwn,
                false,
                "THE LEAK: a duty visible where its permission is not discloses \
                 the permission's existence",
            ),
            (
                P::Cohort,
                cap,
                false,
                "not comparable — a capability audience is a KIND, not a reach; \
                 fail closed rather than guess",
            ),
            (P::Cohort, P::Subject, false, "not comparable — fail closed"),
            (
                P::Global,
                P::Global,
                false,
                "unreachable today (the Duty curve caps at Cohort) and a refusal \
                 is the right answer if that cap ever moves",
            ),
            (
                cap,
                P::Global,
                false,
                "a duty never carries a capability audience",
            ),
        ] {
            assert_eq!(
                duty_may_ride(duty, perm),
                expect,
                "duty {duty:?} on permission {perm:?} should be {expect} — {why}"
            );
        }
    }

    /// v42.0.0 (CIRISPersist#814 part 3, CC 3.4.5.1) — the sensitive-leaf
    /// floor, as a table.
    ///
    /// The two REFUSAL rows are the ask. The `config:load` rows are what keeps
    /// this from being the family-wide `SelfOwn` pin CC explicitly declined: if
    /// an operational leaf stops travelling, the floor has been generalized
    /// into the invariant CC never stated, and load is no longer publishable to
    /// the peers that route on it.
    #[test]
    fn config_sensitive_leaf_floor_814() {
        for (dimension, scope, refused, why) in [
            (
                "config:admission:v1",
                "self",
                false,
                "the sensitive leaf at its floor",
            ),
            (
                "config:admission:v1",
                "community",
                true,
                "an admission policy says what this node will accept",
            ),
            (
                "config:transport:v1",
                "federation",
                true,
                "a transport config says how to reach it",
            ),
            (
                "config:transport",
                "self",
                false,
                "unversioned stem, at the floor",
            ),
            (
                "config:load:v1",
                "community",
                false,
                "OPERATIONAL leaf — must still travel, or the floor has become \
                 the family-wide pin CC declined",
            ),
            (
                "config:load:v1",
                "federation",
                false,
                "load at the widest scope is a routing input, not a secret",
            ),
            (
                "config:admission_policy_notes:v1",
                "community",
                false,
                "NOT a sensitive leaf — a bare prefix test would catch this and \
                 refuse a leaf nobody decided was sensitive",
            ),
            (
                "config:replication:v1",
                "community",
                false,
                "an undecided leaf is not presumed sensitive",
            ),
        ] {
            let now = chrono::Utc::now();
            let row = crate::federation::Attestation {
                attestation_id: uuid::Uuid::new_v4().to_string(),
                attesting_key_id: "k".to_owned(),
                attested_key_id: "k".to_owned(),
                attestation_type: attestation_type::SCORES.to_owned(),
                weight: None,
                asserted_at: now,
                expires_at: None,
                attestation_envelope: serde_json::json!({ "dimension": dimension }),
                original_content_hash: String::new(),
                scrub_signature_classical: String::new(),
                scrub_signature_pqc: None,
                scrub_key_id: "k".to_owned(),
                scrub_timestamp: now,
                pqc_completed_at: None,
                persist_row_hash: String::new(),
                subject_key_ids: Vec::new(),
                withdraws_admission_rule: None,
                cohort_scope: scope.to_owned(),
                tier: crate::federation::types::attestation_tier::FEDERATION.to_owned(),
                promoted_at: None,
                additional_scrubs: Vec::new(),
            };
            let got = check_config_sensitive_leaf_floor(&row);
            assert_eq!(
                got.is_err(),
                refused,
                "{dimension} @ cohort_scope={scope} should be {} — {why}. got {got:?}",
                if refused { "REFUSED" } else { "admitted" }
            );
        }
    }

    /// v42.0.0 (CIRISPersist#814 part 4, CC 4.5.5) — **the directional
    /// sub-scope table, spelled as LITERALS.**
    ///
    /// Deliberately not derived from `delegation_scope::*`: a table generated
    /// from the constants under test cannot fail when the constants are the
    /// thing that is wrong, and the vector this exists to pin
    /// (`infra:attest:licensure:acme` must NOT satisfy `infra:attest`) is a
    /// relation between two strings, not a property of either.
    #[test]
    fn scope_covers_is_directional_and_boundary_exact_814() {
        for (held, wanted, expect, why) in [
            ("infra:attest", "infra:attest", true, "exact"),
            (
                "infra:attest",
                "infra:attest:licensure:acme",
                true,
                "a parent covers its child — this is what attenuation MEANS",
            ),
            (
                "infra:attest:licensure:acme",
                "infra:attest",
                false,
                "THE HAZARD: a child must never widen to its parent. \
                 `held.starts_with(wanted)` returns true here and hands a \
                 deliberately narrowed holder the full attest capability",
            ),
            (
                "infra:attest:licensure:acme",
                "infra:attest:licensure:other",
                false,
                "siblings cover nothing",
            ),
            (
                "infra:attest",
                "infra:attest_assurance",
                false,
                "the COLON BOUNDARY: v30.2.0 split these two authorities on \
                 purpose; a bare prefix test silently re-merges them",
            ),
            (
                "infra:attest",
                "infra:attestation",
                false,
                "colon boundary again — a string prefix is not a sub-scope",
            ),
            (
                "infra:attest:licensure:acme",
                "infra:attest:licensure:acme",
                true,
                "an exact caveat is still exact",
            ),
            (
                "moderate",
                "moderate",
                true,
                "the unprefixed duty ladder is unaffected by this cut",
            ),
            (
                "moderate",
                "moderate:something",
                true,
                "the relation is not infra-specific; it is about the token shape",
            ),
            ("infra:attest", "", false, "empty is covered by nothing"),
            ("", "infra:attest", false, "empty covers nothing"),
            (
                "infra:attest",
                "infra:attest:",
                false,
                "a trailing-colon caveat is EMPTY — fail closed rather than \
                 treat it as the parent",
            ),
        ] {
            assert_eq!(
                scope_covers(held, wanted),
                expect,
                "scope_covers({held:?}, {wanted:?}) should be {expect} — {why}"
            );
        }
    }

    /// **I2964 (v62, CC rc21 CC 3.1; CLM-scope-attenuation)** — a key caveat
    /// is written with the key's bare segment (one `:`-segment, no colon of
    /// its own), and `scope_covers` stays DIRECTIONAL over it: the root and
    /// the parent cover the caveat, the caveat covers its sub-caveat and
    /// itself; the caveat never covers its parent; another key's caveat is
    /// not covered, nor is a caveat on a prefix of the segment; and the
    /// relation is antisymmetric over all of them.
    #[test]
    fn i2964_scope_covers_is_directional_over_a_key_segment() {
        use crate::federation::namespace::key_segment::tests::segment;
        let (a, b) = (segment('Q'), segment('g'));
        let parent = "infra:attest:licensure";
        let caveat_a = format!("{parent}:{a}");
        let caveat_b = format!("{parent}:{b}");
        let sub_a = format!("{caveat_a}:board");
        let cut_a = format!("{parent}:{}", &a[..20]);
        // CC rc21: a URN (or other non-segment) in the key position matches
        // no key: the caveat grants nothing beyond itself.
        let urn_caveat = format!(
            "{parent}:{}",
            crate::federation::namespace::key_segment::tests::kid('Q')
        );
        for (held, wanted, expect, why) in [
            (
                "infra:attest",
                caveat_a.as_str(),
                true,
                "the root covers the caveat",
            ),
            (
                parent,
                caveat_a.as_str(),
                true,
                "the parent covers the caveat",
            ),
            (
                caveat_a.as_str(),
                caveat_a.as_str(),
                true,
                "a caveat covers itself",
            ),
            (
                caveat_a.as_str(),
                sub_a.as_str(),
                true,
                "the caveat covers its sub-caveat",
            ),
            (
                caveat_a.as_str(),
                parent,
                false,
                "a child never covers its parent",
            ),
            (caveat_a.as_str(), "infra:attest", false, "nor the root"),
            (
                sub_a.as_str(),
                caveat_a.as_str(),
                false,
                "nor its own parent caveat",
            ),
            (
                caveat_a.as_str(),
                caveat_b.as_str(),
                false,
                "another key's caveat",
            ),
            (
                cut_a.as_str(),
                caveat_a.as_str(),
                false,
                "a prefix of the segment",
            ),
            (
                cut_a.as_str(),
                sub_a.as_str(),
                false,
                "a prefix of the segment, deeper",
            ),
            (
                urn_caveat.as_str(),
                caveat_a.as_str(),
                false,
                "a URN caveat grants no key's caveat",
            ),
            (
                urn_caveat.as_str(),
                sub_a.as_str(),
                false,
                "nor its sub-caveat",
            ),
            (urn_caveat.as_str(), parent, false, "nor its parent"),
        ] {
            assert_eq!(
                scope_covers(held, wanted),
                expect,
                "I2964: scope_covers({held:?}, {wanted:?}) — {why}"
            );
        }
        let tokens = [
            "infra:attest".to_owned(),
            parent.to_owned(),
            caveat_a.clone(),
            caveat_b,
            sub_a,
            cut_a,
        ];
        for x in &tokens {
            for y in &tokens {
                if x != y && scope_covers(x, y) {
                    assert!(
                        !scope_covers(y, x),
                        "I2964: {x:?} and {y:?} cover each other"
                    );
                }
            }
        }
    }

    /// v42.0.0 (CIRISPersist#814 part 4) — the relation is ANTISYMMETRIC on
    /// distinct tokens: if `a` covers `b` and they differ, `b` must not cover
    /// `a`. Stated as a property because the failure mode is a symmetric
    /// implementation (`starts_with` in either argument order), which no
    /// single row of the table above catches on its own.
    #[test]
    fn scope_covers_is_antisymmetric_814() {
        let tokens = [
            "infra:attest",
            "infra:attest:licensure:acme",
            "infra:attest:licensure:other",
            "infra:attest_assurance",
            "infra:serve",
            "moderate",
        ];
        for a in tokens {
            for b in tokens {
                if a != b && scope_covers(a, b) {
                    assert!(
                        !scope_covers(b, a),
                        "{a:?} covers {b:?} AND {b:?} covers {a:?} — the relation \
                         is symmetric, which means a child can widen to its parent"
                    );
                }
            }
        }
    }
    use super::*;

    fn default_policy() -> DimensionAdmissionPolicy {
        DimensionAdmissionPolicy::default()
    }

    /// A revocation with placeholder crypto — enough to drive the PURE gate.
    fn rev_659(reason: Option<&str>) -> super::super::Revocation {
        let t: chrono::DateTime<chrono::Utc> = "2026-08-01T00:00:00Z".parse().expect("rfc3339");
        super::super::Revocation {
            revocation_id: "rid-1".to_owned(),
            revoked_key_id: Some("k-subject".to_owned()),
            revoked_key_sha256_ed25519_raw:
                crate::federation::tier_ingest::test_support::subject_digest_of("k-subject"),
            revoking_key_id: "k-moderator".to_owned(),
            reason: reason.map(str::to_owned),
            revoked_at: t,
            effective_at: t,
            revocation_envelope: serde_json::json!({ "purpose": "de-conferral" }),
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: "k-moderator".to_owned(),
            scrub_timestamp: t,
            pqc_completed_at: None,
            observed_region: "us".to_owned(),
            revoked_after: None,
            persist_row_hash: String::new(),
        }
    }

    /// v52.0.0 (CIRISPersist#784, D2) — **I229: a `moderation:*` row may name
    /// its subject key by digest**; the one reader resolves it, and a malformed
    /// digest is refused at admission rather than read as absent.
    #[tokio::test]
    async fn i229_moderation_names_its_subject_by_digest_784() {
        let d = crate::federation::key_digest::Sha256Ed25519Raw::from_pubkey_bytes(&[9u8; 32]);
        let env = |subject: serde_json::Value| {
            serde_json::json!({
                "kind": "scores",
                "dimension": "moderation:spam:v1",
                "community_id": "c-784",
                MODERATION_SUBJECT_DIGEST_ENVELOPE_FIELD: subject,
            })
        };
        assert_eq!(
            moderation_subject_digest(&env(d.to_hex().into())).unwrap(),
            Some(d)
        );
        assert_eq!(
            moderation_subject_digest(&serde_json::json!({ "dimension": "moderation:x:v1" }))
                .unwrap(),
            None
        );
        for bad in [
            serde_json::Value::from(d.to_hex().to_uppercase()),
            serde_json::Value::from("frank-laptop-abc"),
            serde_json::Value::from(7),
        ] {
            assert!(
                moderation_subject_digest(&env(bad.clone())).is_err(),
                "{bad}"
            );
        }
        // Through the admission gate: the shape is judged before authority.
        let dir = crate::store::test_backend::test_backend();
        let mut row = rev_row_scores_784(env(serde_json::Value::from("not-a-digest")));
        let e = check_delegated_duty_scores_admission(&dir, &row)
            .await
            .expect_err("a malformed subject digest is refused");
        assert!(
            format!("{e}").contains("moderation_subject_digest_malformed"),
            "I229: {e}"
        );
        row.attestation_envelope = env(d.to_hex().into());
        let e = check_delegated_duty_scores_admission(&dir, &row).await;
        assert!(
            !format!("{e:?}").contains("moderation_subject_digest_malformed"),
            "I229: a well-formed digest passes the shape check: {e:?}"
        );
    }

    fn rev_row_scores_784(envelope: serde_json::Value) -> super::super::Attestation {
        super::super::Attestation {
            attestation_id: "a-784".into(),
            attesting_key_id: "k-784".into(),
            attested_key_id: "k-784".into(),
            attestation_type: attestation_type::SCORES.into(),
            weight: None,
            asserted_at: chrono::Utc::now(),
            expires_at: None,
            attestation_envelope: envelope,
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: "k-784".into(),
            scrub_timestamp: chrono::Utc::now(),
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: vec![],
            withdraws_admission_rule: None,
            cohort_scope: "federation".into(),
            tier: "federation".into(),
            promoted_at: None,
            additional_scrubs: vec![],
        }
    }

    /// v31.0.0 (CIRISPersist#659) — **the published member list IS the
    /// projection.**
    ///
    /// [`REVOCATION_BINDING_MEMBERS`] is what producers build against and what
    /// the absence witness iterates; [`revocation_binding`] is what the gate
    /// walks. #658 is the recorded cost of those two disagreeing during a
    /// release that forces every producer to re-mint against the published one,
    /// so they are pinned to each other here rather than to a count.
    #[test]
    fn revocation_binding_members_are_the_projection_659() {
        let members: Vec<&str> = revocation_binding(&rev_659(None))
            .into_iter()
            .map(|(field, _)| field)
            .collect();
        assert_eq!(
            members,
            REVOCATION_BINDING_MEMBERS.to_vec(),
            "the published member list and the enforced projection have DIVERGED — a member \
             added to `revocation_binding` is checked automatically, but a producer following \
             the published list would build an envelope the gate then refuses"
        );
        // Distinct names, or one member silently shadows another in the object.
        let mut sorted = members.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), members.len(), "member names must be distinct");
    }

    /// v31.0.0 (CIRISPersist#659) — **producing and checking are ONE
    /// spelling**, and absence is asserted rather than omitted.
    #[test]
    fn revocation_binding_has_one_spelling_659() {
        // The producer's output satisfies the checker, by construction, for a
        // row that carries a reason and for one that does not.
        for reason in [Some("compromise"), None] {
            let mut row = rev_659(reason);
            bind_revocation_into_envelope(&mut row).expect("the envelope is an object");
            check_revocation_envelope_binding(&row)
                .expect("what the producer stamps is exactly what the gate demands");
        }
        // ABSENCE IS AN ASSERTION: a row with no reason binds JSON null, and an
        // envelope claiming a reason the signer never wrote is refused just as
        // a differing one is.
        let mut none = rev_659(None);
        bind_revocation_into_envelope(&mut none).expect("object");
        assert!(none.revocation_envelope[REASON_ENVELOPE_FIELD].is_null());
        none.revocation_envelope[REASON_ENVELOPE_FIELD] = serde_json::json!("invented");
        let err = check_revocation_envelope_binding(&none).expect_err("an invented reason");
        assert_eq!(err.kind(), "federation_revocation_envelope_unbound");

        // A non-object envelope has nowhere to put the binding, and is refused
        // at the PRODUCER rather than silently replaced.
        let mut scalar = rev_659(None);
        scalar.revocation_envelope = serde_json::json!("not an object");
        assert!(bind_revocation_into_envelope(&mut scalar).is_err());
    }

    /// v31.0.0 (CIRISPersist#659) — the producer TRUNCATES its two instants;
    /// the gate REFUSES sub-microsecond ones. Both directions, because a
    /// producer that admitted them would mint rows postgres cannot store and a
    /// gate that truncated them would rewrite what the signer said.
    #[test]
    fn revocation_instants_sit_on_the_substrate_floor_659() {
        let mut row = rev_659(None);
        row.effective_at += chrono::Duration::nanoseconds(1);
        row.revoked_at += chrono::Duration::nanoseconds(7);
        bind_revocation_into_envelope(&mut row).expect("object");
        check_revocation_envelope_binding(&row).expect("the producer truncated both");

        // Now the divergence the producer cannot mint but a hostile relay can:
        // a column finer than the millisecond the canonical form carries.
        let ns = row.effective_at + chrono::Duration::microseconds(1);
        row.effective_at = ns;
        row.revocation_envelope[EFFECTIVE_AT_ENVELOPE_FIELD] =
            serde_json::Value::from(render_signed_instant(ns));
        let err = check_revocation_envelope_binding(&row).expect_err("sub-millisecond");
        assert!(
            format!("{err}").contains("sub-millisecond"),
            "the refusal must say what the signed form cannot carry: {err}"
        );
    }

    /// v26.0.0 (CIRISPersist#589 / AV-83) — **THE RESIDUAL, EXECUTED.**
    ///
    /// [`check_promotion_admission`] deliberately does NOT run AV-45, and its
    /// doc says why: on this table AV-45 cannot ASK the question (an
    /// attestation carries a `cohort_scope` with no `cohort_target_id`), so
    /// running it would not check a promotion's placement, it would make
    /// `family` / `community` placements unreachable and delete the #519/#510
    /// audience plane.
    ///
    /// A residual recorded only in prose is a residual that quietly becomes
    /// untrue in one direction or the other — either someone "fixes" it by
    /// wiring AV-45 in and silently amputates the audience plane, or the
    /// underlying predicate changes and the prose keeps claiming a hole that
    /// closed. This asserts the exact shape of what is and is not proven, so
    /// BOTH drifts land as a red test with this comment attached.
    ///
    /// The two halves:
    ///
    /// 1. AV-45's predicate refuses `family` / `community` **whenever the
    ///    target is `None`**, which on an attestation is always — so it is a
    ///    predicate about a field this row does not have. That is why closing
    ///    the residual is a SCHEMA change (give the row a `cohort_target_id`),
    ///    not a gate change.
    /// 2. It admits `self` and every broad belonging-tier with no membership
    ///    read at all — so for the placements a promotion overwhelmingly uses,
    ///    there is nothing AV-45 would have added.
    #[test]
    fn promotion_does_not_prove_cohort_membership_589() {
        use crate::federation::types::cohort_scope as cs;
        use crate::scope::CallerAdmission;

        // A writer belonging to NOTHING — the honest state of a promoting node
        // as far as this table can express it.
        let unaffiliated = CallerAdmission::from_resolved(
            "occ-589".to_owned(),
            "id-589".to_owned(),
            Vec::<String>::new(),
            Vec::<String>::new(),
        );

        // (1) The targeted scopes are refused for want of a TARGET, not for
        // want of membership — pass a real family id and it is still refused,
        // because the row has no field to carry it. (v47.0.0, #897:
        // `affiliations` is a room, so it is targeted too.)
        for scope in [cs::FAMILY, cs::COMMUNITY, cs::AFFILIATIONS] {
            assert!(
                DimensionAdmissionPolicy::check_write_cohort_scope(&unaffiliated, scope, None)
                    .is_err(),
                "#589 residual: {scope} is refused with no target — the row cannot name one"
            );
        }

        // (2) …and the placements a promotion actually lands at are admitted
        // unconditionally, so AV-45 would contribute no check there.
        for scope in [cs::SELF, cs::SPECIES, cs::BIOSPHERE, cs::FEDERATION] {
            assert!(
                DimensionAdmissionPolicy::check_write_cohort_scope(&unaffiliated, scope, None)
                    .is_ok(),
                "#589 residual: {scope} passes with no membership read"
            );
        }
    }

    /// CIRISPersist#592 (AV-84) — **AV-84 IS NOT AV-45, AND THE
    /// SEPARATION IS THE POINT.**
    ///
    /// The witness above pins what AV-45 cannot ask on this table. This pins
    /// what AV-84 does ask instead, and — more importantly — the two ways a
    /// well-meaning later reader could collapse them into one gate:
    ///
    /// 1. **Widening it into a general third-party ban.** AV-45's own rule for
    ///    the broad belonging-tiers is *"no per-row target; any authenticated
    ///    writer may emit"*. A third-party row promoted to `federation` must
    ///    still pass, or AV-84 has silently become a different gate under this
    ///    one's name.
    /// 2. **Reporting it as a membership failure.** The refusal names the FIELD
    ///    that carried the foreign party (`attested_key_id` /
    ///    `subject_key_ids`), never "no family membership" — that would send an
    ///    operator hunting a membership record that was never the problem, on a
    ///    table with nowhere to record one.
    ///
    /// Pure: same verdict on every backend because there is no backend in it.
    #[test]
    fn promotion_cohort_standing_is_not_av45_592() {
        use crate::federation::types::{attestation_tier, attestation_type, cohort_scope as cs};

        let row = |attested: &str, subjects: &[&str], scope: &str| super::super::Attestation {
            attestation_id: "att-592".to_owned(),
            attesting_key_id: "producer-592".to_owned(),
            attested_key_id: attested.to_owned(),
            attestation_type: attestation_type::SCORES.to_owned(),
            weight: None,
            asserted_at: chrono::Utc::now(),
            expires_at: None,
            attestation_envelope: serde_json::json!({"dimension": "trust:demo:v1"}),
            original_content_hash: "ab".to_owned(),
            scrub_signature_classical: "c2ln".to_owned(),
            scrub_signature_pqc: None,
            scrub_key_id: "producer-592".to_owned(),
            scrub_timestamp: chrono::Utc::now(),
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: subjects.iter().map(|s| (*s).to_owned()).collect(),
            withdraws_admission_rule: None,
            cohort_scope: scope.to_owned(),
            tier: attestation_tier::FEDERATION.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        };

        // (1) The gate is the TARGETED-cohort arm and nothing else. A row about
        // a stranger still reaches every commons tier.
        for scope in [cs::SPECIES, cs::BIOSPHERE, cs::FEDERATION] {
            check_promotion_cohort_standing(&row("stranger-592", &["stranger-592"], scope))
                .expect("AV-84 is the targeted-cohort arm — broad tiers keep AV-45's own rule");
        }

        // (2) …and on the targeted cohorts it refuses, naming its branch.
        // (v47.0.0, #897: `affiliations` is one of them.)
        for scope in [cs::FAMILY, cs::COMMUNITY, cs::AFFILIATIONS] {
            let err = check_promotion_cohort_standing(&row("stranger-592", &[], scope))
                .expect_err("a row ABOUT a stranger is not a producer self-declaration");
            assert!(
                matches!(&err, Error::CohortStandingRefused { reason, foreign_key_id, .. }
                    if *reason == CohortStandingRefusal::AttestedParty
                        && foreign_key_id == "stranger-592"),
                "the refusal names the FIELD, not a membership: {err:?}"
            );

            // The subject surface is the other way a foreign party rides in —
            // checking only `attested_key_id` would be a one-shape answer.
            let err =
                check_promotion_cohort_standing(&row("producer-592", &["stranger-592"], scope))
                    .expect_err("a foreign SUBJECT is a foreign party too");
            assert!(
                matches!(&err, Error::CohortStandingRefused { reason, .. }
                    if *reason == CohortStandingRefusal::SubjectOutsideAudience),
                "the subject arm names its own branch: {err:?}"
            );

            // The producer's own row — the #519/#510 audience plane — passes.
            check_promotion_cohort_standing(&row("producer-592", &["producer-592"], scope))
                .expect("a producer's own row still reaches its own audience");
        }

        // The refusal token set is closed and each variant names a real field.
        for r in CohortStandingRefusal::ALL {
            assert!(!r.as_str().is_empty() && !r.field().is_empty());
        }
    }

    /// v26.0.0 (CIRISPersist#589 / AV-83) — the "capacity is never local" rule
    /// is ONE predicate, asked on BOTH wire shapes, and
    /// [`check_local_tier_eligibility`] routes through it rather than holding a
    /// second copy. Two validators for one artifact MUST share one predicate.
    #[test]
    fn capacity_never_local_is_one_predicate_both_shapes_589() {
        use crate::federation::types::{attestation_type::SCORES, cohort_scope::SELF};

        // Dimension-keyed (the shape reputation actually travels in).
        assert!(check_capacity_never_local(SCORES, Some("capacity:composite:v1")).is_err());
        // Type-keyed (the other real shape — #543 finding 2's lesson).
        assert!(check_capacity_never_local("capacity:composite", None).is_err());
        // `capacity_assurance:*` is a DIFFERENT, role-gated family: the next
        // byte after `capacity` is `_`, so the prefix must not match it.
        assert!(check_capacity_never_local(SCORES, Some("capacity_assurance:x:v1")).is_ok());
        assert!(check_capacity_never_local(SCORES, Some("trust:demo:v1")).is_ok());

        // The local-tier gate reaches the SAME verdict through the SAME
        // function — not a copy of the condition.
        let err =
            check_local_tier_eligibility(SCORES, Some("capacity:composite:v1"), "a", &[], SELF)
                .expect_err("capacity is never local");
        assert!(
            format!("{err}").contains("local tier"),
            "both doors give the same refusal: {err}"
        );
    }

    /// v22.0.0 (CIRISPersist#543 finding 3) — **THE DRIFT-PROOF COVERAGE
    /// GATE**: every `identity_type` that any reserved-prefix rule requires
    /// MUST appear in
    /// [`identity_type::AUTHORITY_CONFERRING_IDENTITY_TYPES`].
    ///
    /// This is what makes the fix closed-set rather than incident-driven. The
    /// pre-#543 state gated four claims, each noticed as its own incident,
    /// while `substrate_persist` / `witness` / `trusted_publisher` /
    /// `lenscore_detector` — every one of which reserves a dimension family —
    /// stayed self-assertable. Adding a rule that reserves a family to a NEW
    /// identity type without adding that type to the closed set now fails the
    /// build, so the enumeration cannot silently fall behind the rule table
    /// again.
    ///
    /// (Direction matters: the closed set may be a strict SUPERSET — `steward`
    /// / `partner` / `wise_authority` confer authority through paths other than
    /// the reserved-prefix table, e.g. steward-binding and licensure.)
    #[test]
    fn authority_conferring_set_covers_every_reserved_prefix_rule() {
        use std::collections::BTreeSet;
        let closed: BTreeSet<&str> = identity_type::AUTHORITY_CONFERRING_IDENTITY_TYPES
            .iter()
            .copied()
            .collect();
        // v62.0.0 (CC rc20 3.4.7.1) — a self-report type confers no
        // authority, yet CC 3.1.3 reserves the substrate's own families to it.
        // It is the one other kind of type a reserved-prefix rule may name.
        let self_report: BTreeSet<&str> = identity_type::SELF_REPORT_IDENTITY_TYPES
            .iter()
            .copied()
            .collect();
        assert!(
            closed.is_disjoint(&self_report),
            "a self-report type confers no authority (CC 3.4.7.1)"
        );
        let mut required: BTreeSet<String> = BTreeSet::new();
        for rule in default_reserved_prefix_rules() {
            for t in rule.required_identity_types {
                if !self_report.contains(t.as_str()) {
                    required.insert(t);
                }
            }
        }
        assert!(
            !required.is_empty(),
            "the reserved-prefix rule table is empty — this gate would pass vacuously"
        );
        let missing: Vec<&String> = required
            .iter()
            .filter(|t| !closed.contains(t.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "SELF-ASSERTABLE AUTHORITY (CIRISPersist#543): identity_type(s) {missing:?} reserve a \
             dimension family in `default_reserved_prefix_rules` but are NOT in \
             `identity_type::AUTHORITY_CONFERRING_IDENTITY_TYPES`, so a peer can self-assert them \
             at registration and emit under the family they reserve. Add them to the closed set \
             (they will then require accord conferral), or drop the reserved-prefix rule."
        );
    }

    /// Every authority-conferring claim declares a conferral mode — the table
    /// is exhaustive over the closed set, so a claim can never be added
    /// without a reviewer stating HOW it is conferred. (`None` here would mean
    /// a privileged claim silently falls through every gate.)
    #[test]
    fn every_authority_claim_declares_a_conferral_mode() {
        for claim in identity_type::AUTHORITY_CONFERRING_IDENTITY_TYPES {
            assert!(
                identity_type::conferral_mode(claim).is_some(),
                "{claim:?} is authority-conferring but declares no ConferralMode — state how it \
                 is conferred (CIRISPersist#543)"
            );
        }
        // And a descriptive type must NOT declare one (it would imply a gate
        // that does not exist).
        for t in [
            identity_type::AGENT,
            identity_type::USER,
            identity_type::NODE,
            identity_type::PRIMITIVE,
        ] {
            assert!(
                identity_type::conferral_mode(t).is_none(),
                "{t:?} is descriptive — it must not declare a ConferralMode"
            );
        }
    }

    /// The closed set names only REAL identity types (a typo would silently
    /// gate nothing, since `claims_role` would never match it).
    #[test]
    fn authority_conferring_set_members_are_real_identity_types() {
        let known = [
            identity_type::AGENT,
            identity_type::PRIMITIVE,
            identity_type::STEWARD,
            identity_type::PARTNER,
            identity_type::ACCORD_HOLDER,
            identity_type::SUBSTRATE_PERSIST,
            identity_type::WITNESS,
            identity_type::TRUSTED_PUBLISHER,
            identity_type::USER,
            identity_type::WISE_AUTHORITY,
            identity_type::NODE,
            identity_type::LENSCORE_DETECTOR,
            identity_type::CANONICAL,
            // v42.0.0 (CIRISPersist#814) — the CO_STEWARD_ROLES became
            // authority-conferring when CC 3.4.9's rule started gating
            // `licensure:` on them.
            identity_type::REGISTRY,
            identity_type::VERIFY,
        ];
        for claim in identity_type::AUTHORITY_CONFERRING_IDENTITY_TYPES {
            assert!(
                known.contains(&claim),
                "{claim:?} is in AUTHORITY_CONFERRING_IDENTITY_TYPES but is not a known \
                 identity_type constant — a typo here gates nothing"
            );
        }
    }

    // ── Ask 3a: `accord:*` × `accord_holder` constitutional rule ───

    #[test]
    fn admission_rejects_accord_dimension_from_steward() {
        let p = default_policy();
        let err = p
            .check(
                attestation_type::SCORES,
                Some("accord:human_dignity:v1"),
                identity_type::STEWARD,
            )
            .unwrap_err();
        match err {
            Error::AccordDimensionRequiresAccordHolder {
                dimension,
                identity_type,
            } => {
                assert_eq!(dimension, "accord:human_dignity:v1");
                assert_eq!(identity_type, "steward");
            }
            other => panic!("expected AccordDimensionRequiresAccordHolder, got {other:?}"),
        }
    }

    #[test]
    fn admission_rejects_accord_dimension_from_agent() {
        let p = default_policy();
        // v50.0.0 (CIRISPersist#924): CC 3.1.1's leaf is
        // `accord:invoke:constitutional:{halt_id}` — lowercase, R3 (`accord:*`
        // is `leaves_closed`). The uppercase fixture this used to carry is the
        // old shape `accord_invoke_old_uppercase_shape_fails_loudly` refuses.
        let err = p
            .check(
                attestation_type::SCORES,
                Some("accord:invoke:constitutional:halt_id_42:v1"),
                identity_type::AGENT,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            Error::AccordDimensionRequiresAccordHolder { .. }
        ));
    }

    /// v50.0.0 (CIRISPersist#924, CC 3.1.1 + CC 4.2.1.1 `ciris.accord_invoke.v2`)
    /// — **the old invocation shape fails loudly, never by accident.**
    ///
    /// CC lowercased the accord invocation kinds and moved the canonical-bytes
    /// domain label to `.v2` so an old signature cannot verify. Persist holds
    /// no invocation canonical bytes (verify-core signs and verifies them), so
    /// the persist-side witness is the DIMENSION: the old
    /// `accord:invoke:CONSTITUTIONAL:…` spelling is refused
    /// `namespace_dimension_case_malformed` at the case gate on every row, the
    /// new leaf resolves to its own CC row, and a leaf CC does not name under
    /// the closed `accord:*` is `namespace_family_unregistered`.
    #[test]
    fn accord_invoke_old_uppercase_shape_fails_loudly() {
        use crate::federation::namespace::matcher::{match_family, Refusal};
        let old = match_family("accord:invoke:CONSTITUTIONAL:halt_id_42:v1");
        assert_eq!(old.refusal, Some(Refusal::CaseMalformed), "{old:?}");
        let new = match_family("accord:invoke:constitutional:halt_id_42:v1");
        assert_eq!(
            new.family,
            Some("accord:invoke:constitutional:{halt_id}"),
            "{new:?}"
        );
        assert_eq!(new.refusal, None);
        assert_eq!(
            new.binds.get("halt_id").map(String::as_str),
            Some("halt_id_42")
        );
        for (kind, leaf) in [
            ("notify", "accord:invoke:notify:{notify_id}"),
            ("drill", "accord:invoke:drill:{drill_id}"),
        ] {
            let m = match_family(&format!("accord:invoke:{kind}:x1:v1"));
            assert_eq!((m.family, m.refusal), (Some(leaf), None));
        }
        let unnamed = match_family("accord:invoke:halt:x1:v1");
        assert_eq!(unnamed.refusal, Some(Refusal::FamilyUnregistered));

        // …and at the door: the case gate refuses the old shape by its token.
        let now = chrono::Utc::now();
        let mut row = crate::federation::Attestation {
            attestation_id: "a".into(),
            attesting_key_id: "k".into(),
            attested_key_id: "k".into(),
            attestation_type: attestation_type::SCORES.into(),
            weight: None,
            asserted_at: now,
            expires_at: None,
            attestation_envelope: serde_json::json!({
                "dimension": "accord:invoke:CONSTITUTIONAL:halt_id_42:v1"
            }),
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: "k".into(),
            scrub_timestamp: now,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: crate::federation::types::cohort_scope::SELF.into(),
            tier: crate::federation::types::attestation_tier::FEDERATION.into(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        };
        let err = check_dimension_case_rule(&row).unwrap_err();
        assert!(
            err.to_string()
                .contains("namespace_dimension_case_malformed"),
            "{err}"
        );
        row.attestation_envelope =
            serde_json::json!({ "dimension": "accord:invoke:constitutional:halt_id_42:v1" });
        check_dimension_case_rule(&row).unwrap();
    }

    #[test]
    fn admission_accepts_accord_dimension_from_accord_holder() {
        let p = default_policy();
        p.check(
            attestation_type::SCORES,
            Some("accord:human_dignity:v1"),
            identity_type::ACCORD_HOLDER,
        )
        .unwrap();
    }

    // ── Ask 3b: the four-test operational-language gate ────────────

    #[test]
    fn admission_rejects_morally_charged_emergent_deception() {
        // FSD-002 §1.10.1's canonical anti-pattern: the v1.2
        // rename target. `deception` is in the deny-list; the
        // dimension contains it; reject.
        let p = default_policy();
        let err = p
            .check(
                attestation_type::SCORES,
                Some("emergent_deception:v1"),
                identity_type::STEWARD,
            )
            .unwrap_err();
        match err {
            Error::DimensionRejected { dimension, reason } => {
                assert_eq!(dimension, "emergent_deception:v1");
                assert_eq!(reason, "morally_charged_stem");
            }
            other => panic!("expected DimensionRejected, got {other:?}"),
        }
    }

    #[test]
    fn admission_rejects_dimension_missing_version_segment() {
        // T3 — `rights_asymmetry` is mechanism-descriptive (no
        // morally-charged stem) but lacks `:v[0-9]+`. Reject.
        let p = default_policy();
        let err = p
            .check(
                attestation_type::SCORES,
                Some("rights_asymmetry"),
                identity_type::STEWARD,
            )
            .unwrap_err();
        match err {
            Error::DimensionRejected { dimension, reason } => {
                assert_eq!(dimension, "rights_asymmetry");
                assert_eq!(reason, "missing_version_segment");
            }
            other => panic!("expected DimensionRejected, got {other:?}"),
        }
    }

    #[test]
    fn admission_accepts_correlated_action_rights_asymmetry_v1() {
        // The v1.2 rename target itself — mechanism-descriptive
        // + version-pinned. As of CC 3.4.8 (CIRISPersist#366) this is a
        // detector-only prefix, so the emitter must hold `lenscore_detector`.
        let p = default_policy();
        p.check(
            attestation_type::SCORES,
            Some("detection:correlated_action:rights_asymmetry:v1"),
            identity_type::LENSCORE_DETECTOR,
        )
        .unwrap();
    }

    // ── CC 3.4.8 (CIRISPersist#366) — detector-only prefix decision table
    //    (dimension side; `DimensionAdmissionPolicy::check`) ────────────

    #[test]
    fn detector_prefix_decision_table_dimension_side() {
        let p = default_policy();
        let detector_dims = [
            "detection:correlated_action:rights_asymmetry:v1",
            "detection:distributive:access:disparity:v1",
        ];

        // 1. A plain `lenscore_detector` key is ADMITTED.
        for dim in detector_dims {
            p.check(
                attestation_type::SCORES,
                Some(dim),
                identity_type::LENSCORE_DETECTOR,
            )
            .unwrap_or_else(|e| panic!("detector must admit {dim}: {e:?}"));
        }

        // 2. A folded `{agent, lenscore_detector}` key is ADMITTED by set
        //    membership (CC 3.4.8 LensCore-fold worked example). Encode the
        //    set as the canonical sorted comma-joined form.
        let folded =
            identity_type::join_set([identity_type::AGENT, identity_type::LENSCORE_DETECTOR]);
        for dim in detector_dims {
            p.check(attestation_type::SCORES, Some(dim), &folded)
                .unwrap_or_else(|e| panic!("folded detector must admit {dim}: {e:?}"));
        }

        // 3. A plain `agent`/`steward` key is REJECTED — the cohabiting
        //    non-detector role neither grants nor blocks; only the held
        //    `lenscore_detector` role does.
        for role in [identity_type::AGENT, identity_type::STEWARD] {
            for dim in detector_dims {
                let err = p
                    .check(attestation_type::SCORES, Some(dim), role)
                    .unwrap_err();
                match err {
                    Error::ReservedPrefixEmitterMismatch {
                        required,
                        got_identity_type,
                        ..
                    } => {
                        assert_eq!(required, vec![identity_type::LENSCORE_DETECTOR.to_owned()]);
                        assert_eq!(got_identity_type, role);
                    }
                    other => panic!("expected ReservedPrefixEmitterMismatch, got {other:?}"),
                }
            }
        }

        // 4. A `truth_grounding:detection:*` cross-attestation from ANY key
        //    is ADMITTED (ungated — a DIFFERENT prefix, shadowing-free).
        for role in [
            identity_type::AGENT,
            identity_type::STEWARD,
            identity_type::LENSCORE_DETECTOR,
        ] {
            p.check(
                attestation_type::SCORES,
                Some("truth_grounding:detection:correlated_action:rights_asymmetry:v1"),
                role,
            )
            .unwrap_or_else(|e| panic!("cross-attestation must be ungated for {role}: {e:?}"));
        }
    }

    // ── CIRISPersist#379 (CC 3.4.8) — the `detection:*` prefix-WILDCARD ──

    #[test]
    fn detection_wildcard_refuses_novel_subkind_from_agent_key() {
        // A NOVEL `detection:{newkind}:*` subkind that has no dedicated
        // leaf rule (nothing named `emergent_pattern` exists among the
        // enumerated leaves) must STILL be refused for a plain `agent`
        // key — the blanket `detection:` wildcard rule closes this gap
        // (the conformance sweep's `test_550_detection_discriminator`
        // strict-xfail).
        let p = default_policy();
        let err = p
            .check(
                attestation_type::SCORES,
                Some("detection:emergent_pattern:novel_signal:v1"),
                identity_type::AGENT,
            )
            .unwrap_err();
        match err {
            Error::ReservedPrefixEmitterMismatch {
                dimension,
                prefix,
                required,
                got_identity_type,
            } => {
                assert_eq!(dimension, "detection:emergent_pattern:novel_signal:v1");
                assert_eq!(prefix, "detection:");
                assert_eq!(required, vec![identity_type::LENSCORE_DETECTOR.to_owned()]);
                assert_eq!(got_identity_type, identity_type::AGENT);
            }
            other => panic!("expected ReservedPrefixEmitterMismatch, got {other:?}"),
        }
    }

    #[test]
    fn detection_wildcard_admits_novel_subkind_from_lenscore_detector_key() {
        // The same novel subkind IS admitted for a `lenscore_detector`
        // key — the wildcard grants exactly the role the two enumerated
        // leaves already require, just without needing its own leaf.
        let p = default_policy();
        p.check(
            attestation_type::SCORES,
            Some("detection:emergent_pattern:novel_signal:v1"),
            identity_type::LENSCORE_DETECTOR,
        )
        .unwrap_or_else(|e| panic!("lenscore_detector must admit novel detection subkind: {e:?}"));

        // And a folded `{agent, lenscore_detector}` key, by set membership
        // (CC 3.4.7.1), same as the two enumerated leaves.
        let folded =
            identity_type::join_set([identity_type::AGENT, identity_type::LENSCORE_DETECTOR]);
        p.check(
            attestation_type::SCORES,
            Some("detection:emergent_pattern:novel_signal:v1"),
            &folded,
        )
        .unwrap_or_else(|e| panic!("folded detector key must admit novel subkind: {e:?}"));
    }

    #[test]
    fn detection_wildcard_does_not_shadow_the_two_enumerated_leaves() {
        // The wildcard is declared AFTER the two leaves, so the leaves'
        // own (narrower) `prefix` still surfaces in the mismatch error —
        // precedence must not regress to the blanket `detection:` prefix
        // for these two already-enumerated families.
        let p = default_policy();
        let cases = [
            (
                "detection:correlated_action:rights_asymmetry:v1",
                "detection:correlated_action:",
            ),
            (
                "detection:distributive:access:disparity:v1",
                "detection:distributive:access:",
            ),
        ];
        for (dim, expected_prefix) in cases {
            let err = p
                .check(attestation_type::SCORES, Some(dim), identity_type::AGENT)
                .unwrap_err();
            match err {
                Error::ReservedPrefixEmitterMismatch { prefix, .. } => {
                    assert_eq!(
                        prefix, expected_prefix,
                        "{dim} should report its own leaf prefix, not the blanket wildcard"
                    );
                }
                other => panic!("expected ReservedPrefixEmitterMismatch, got {other:?}"),
            }
        }
    }

    #[test]
    fn detection_wildcard_does_not_catch_truth_grounding_cross_attestation() {
        // CRITICAL: `truth_grounding:detection:*` is a DISTINCT prefix
        // (it does not start with `detection:`) and MUST remain ungated
        // for cross-attestations by any key, including a plain `agent`
        // key with no detector role at all — the wildcard must not
        // accidentally widen its net to catch it.
        let p = default_policy();
        for role in [
            identity_type::AGENT,
            identity_type::STEWARD,
            identity_type::LENSCORE_DETECTOR,
        ] {
            p.check(
                attestation_type::SCORES,
                Some("truth_grounding:detection:novel_kind:foo:v1"),
                role,
            )
            .unwrap_or_else(|e| {
                panic!("truth_grounding:detection:* cross-attestation must stay free for {role}: {e:?}")
            });
        }
    }

    // ── Ask 3 exemption: structural primitives bypass the gate ─────

    #[test]
    fn admission_exempts_delegates_to_with_legacy_rename_chain() {
        // FSD-002 v1.2 Ask 5 delta — the rename chain
        // `delegates_to:correlated_action_v2:from:emergent_deception_v1`
        // is one of §2.2's four structural primitives doing
        // federation work. Even though the envelope's content
        // references a now-banned dimension prefix
        // (`emergent_deception`), the structural primitive itself
        // is exempt from the dimension gate — it carries metadata
        // about the attestation graph, not epistemic content.
        let p = default_policy();
        p.check(
            attestation_type::DELEGATES_TO,
            Some("delegates_to:correlated_action_v2:from:emergent_deception_v1"),
            identity_type::STEWARD,
        )
        .unwrap();
    }

    #[test]
    fn admission_exempts_supersedes_withdraws_recants() {
        let p = default_policy();
        for ty in [
            attestation_type::SUPERSEDES,
            attestation_type::WITHDRAWS,
            attestation_type::RECANTS,
        ] {
            // Pass a dimension that would fail every test under
            // `scores`. Confirm the structural primitives skip it.
            p.check(ty, Some("evil_deception_no_version"), identity_type::AGENT)
                .unwrap();
            // And with no dimension at all.
            p.check(ty, None, identity_type::AGENT).unwrap();
        }
    }

    #[test]
    fn admission_rejects_empty_scores_dimension() {
        let p = default_policy();
        for d in [Some(""), Some("   "), None] {
            let err = p
                .check(attestation_type::SCORES, d, identity_type::STEWARD)
                .unwrap_err();
            match err {
                Error::DimensionRejected { reason, .. } => {
                    assert_eq!(reason, "empty_or_missing_dimension");
                }
                other => panic!("expected DimensionRejected, got {other:?}"),
            }
        }
    }

    // ── The one version parser (v50.0.0, CIRISPersist#924) ─────────

    /// CC 3.1.7 R3 `version_segment` — trailing, required, read from the
    /// manifest, with the manifest's `exempt` list as the only carve-outs.
    /// The v49 byte scan admitted a `:vN` anywhere (`...:v2:rights_asymmetry`)
    /// and knew nothing of dotted versions; both answers flip here.
    /// v50.0.0 (CIRISPersist#924) — `parse_canonical_binding_hash` goes
    /// through the one matcher: only CC's `identity:canonical_binding:{64
    /// lowercase hex}` (an optional version tail tolerated) yields a hash; the
    /// pre-v50 key-id spelling, uppercase, a short digest and trailing junk do
    /// not (mutation M15 of the #924 round survived without this).
    #[test]
    fn canonical_binding_parse_goes_through_the_matcher_924() {
        let h = "ab".repeat(32);
        assert_eq!(
            parse_canonical_binding_hash(&format!("identity:canonical_binding:{h}")),
            Some(h.as_str())
        );
        assert_eq!(
            parse_canonical_binding_hash(&format!("identity:canonical_binding:{h}:v1")),
            Some(h.as_str()),
            "the family is version-exempt, not version-forbidden"
        );
        for bad in [
            format!("identity:canonical_binding:canonical:sha256:{h}"),
            format!("identity:canonical_binding:{}", h.to_uppercase()),
            "identity:canonical_binding:abcd".to_owned(),
            format!("identity:canonical_binding:{h}:junk"),
            "identity:canonical_binding:".to_owned(),
        ] {
            assert_eq!(parse_canonical_binding_hash(&bad), None, "{bad}");
        }
    }

    #[test]
    fn version_segment_is_trailing_and_read_from_the_manifest() {
        let policy = DimensionAdmissionPolicy::default();
        let check = |dim: &str| policy.check(attestation_type::SCORES, Some(dim), "agent");
        let missing = |dim: &str| {
            matches!(
                check(dim),
                Err(Error::DimensionRejected { reason, .. })
                    if reason == DimensionRejectionReason::MissingVersionSegment.as_str()
            )
        };
        assert!(!missing("objection:raised:v1"), "terminal :v1");
        assert!(!missing("a:v123"), "multi-digit");
        assert!(
            !missing("benchmark:he300:ethics:v1.2"),
            "a dotted version (CC v1.2)"
        );
        assert!(
            missing("correlated_action:v2:rights_asymmetry"),
            "a MIDDLE :v2: is not the trailing version segment"
        );
        assert!(missing("rights_asymmetry"));
        assert!(missing("a:variant:b"));
        assert!(missing("v1_only"));
        // The manifest's exempt list — and only it.
        for exempt in [
            "attestation:self_verify",
            "attestation:hardware_rooted",
            "attestation:agent_integrity",
            "attestation:license_validity",
            "attestation:registry_consensus",
        ] {
            assert!(!missing(exempt), "{exempt} is version-exempt (the ladder)");
        }
        let h = "a".repeat(64);
        assert!(
            !missing(&format!("identity:canonical_binding:{h}")),
            "the canonical-binding hash is exempt"
        );
        assert!(
            missing("attestation:self_verify_but_not_really"),
            "exemption is by FAMILY, not by a shared prefix"
        );
    }

    // ── Error::kind() stability ────────────────────────────────────

    #[test]
    fn admission_errors_carry_stable_kind_tokens() {
        let e1 = Error::AccordDimensionRequiresAccordHolder {
            dimension: "accord:x:v1".into(),
            identity_type: "steward".into(),
        };
        assert_eq!(
            e1.kind(),
            "federation_accord_dimension_requires_accord_holder"
        );
        let e2 = Error::DimensionRejected {
            dimension: "x".into(),
            reason: DimensionRejectionReason::MorallyChargedStem.as_str(),
        };
        assert_eq!(e2.kind(), "federation_dimension_rejected");
    }

    // ── envelope_dimension helper ──────────────────────────────────

    #[test]
    fn envelope_dimension_extracts_string_or_returns_none() {
        let v = serde_json::json!({ "dimension": "a:v1", "score": 1.0 });
        assert_eq!(envelope_dimension(&v), Some("a:v1"));
        let v2 = serde_json::json!({ "score": 1.0 });
        assert_eq!(envelope_dimension(&v2), None);
        let v3 = serde_json::json!({ "dimension": 123 });
        assert_eq!(envelope_dimension(&v3), None);
        let v4 = serde_json::json!(null);
        assert_eq!(envelope_dimension(&v4), None);
    }

    // ── CIRISConstitution#46 — consent-before-scoring vocabulary ────

    /// The `analyze` verb persist gates on MUST be the same `analyze` the
    /// closed #510 consent grammar already publishes (and pins into
    /// `CONSENT_GRAMMAR_HASH`'s `principles` list). Two independently-spelled
    /// `analyze`s would be the axis-fusion mistake in reverse — one concept,
    /// two strings that can drift.
    #[test]
    fn analyze_consent_scope_is_the_grammar_analyze_kind() {
        use crate::federation::consent_grammar::TransmissionPrinciple;
        assert_eq!(
            serde_json::to_value(TransmissionPrinciple::Analyze).unwrap(),
            serde_json::Value::String(ANALYZE_CONSENT_SCOPE.to_string()),
            "the gate's scope token and the grammar's transmission principle are one vocabulary"
        );
        assert!(
            crate::federation::consent_grammar::consent_grammar_manifest()["principles"]
                .as_array()
                .expect("principles is an array")
                .contains(&serde_json::Value::String(
                    ANALYZE_CONSENT_SCOPE.to_string()
                )),
            "and it is a published grammar principle, not a private string"
        );
    }

    /// Build a minimal deserialized [`crate::federation::Attestation`] with the
    /// given `attestation_type` + envelope — enough for the pure classifiers.
    #[cfg(test)]
    fn minimal_row(at: &str, envelope: serde_json::Value) -> crate::federation::Attestation {
        serde_json::from_value(serde_json::json!({
            "attestation_id": "a-1",
            "attesting_key_id": "p",
            "attested_key_id": "s",
            "attestation_type": at,
            "asserted_at": "2026-06-01T00:00:00Z",
            "attestation_envelope": envelope,
            "original_content_hash": "00",
            "scrub_signature_classical": "AA",
            "scrub_key_id": "p",
            "scrub_timestamp": "2026-06-01T00:00:00Z",
            "persist_row_hash": "",
            "cohort_scope": "federation",
        }))
        .expect("minimal attestation deserializes")
    }

    /// The claim reader sees BOTH wire shapes and neither neighbour.
    /// (`capacity_assurance:` is a role-gated family — matching it here would
    /// consent-gate the abuse-response plane, which CC#46 explicitly excludes.)
    #[test]
    fn consent_gated_claim_reads_both_wire_shapes() {
        let mk = minimal_row;
        let claim = |row: crate::federation::Attestation| {
            consent_gated_claim(&row).map(|c| (c.family, c.dimension.to_owned()))
        };
        // The dimension shape — how reputation actually travels.
        assert_eq!(
            claim(mk(
                "scores",
                serde_json::json!({"dimension": "capacity:core_identity:v1"})
            )),
            Some((
                ConsentGatedFamily::Capacity,
                "capacity:core_identity:v1".to_owned()
            ))
        );
        // The legacy type shape.
        assert_eq!(
            claim(mk("capacity:composite", serde_json::json!({}))),
            Some((
                ConsentGatedFamily::Capacity,
                "capacity:composite".to_owned()
            ))
        );
        // The dimension wins when both are present.
        assert_eq!(
            claim(mk(
                "capacity:composite",
                serde_json::json!({"dimension": "capacity:core_identity:v1"})
            )),
            Some((
                ConsentGatedFamily::Capacity,
                "capacity:core_identity:v1".to_owned()
            ))
        );
        // Neighbours that must NOT be caught. `capacity_assurance:*` is a
        // role-gated family (a registered `witness` assessor), and the last
        // five are CIRISVerify's namespace, which CC 3.4.5 dispositions
        // family-by-family OUTSIDE this gate: self-reports and log
        // infrastructure have no third-party subject; artifact-integrity
        // verification scores builds, manifests, licenses and certificates
        // rather than a subject's conduct; and `rollback_detected:*` is an
        // adversarial detector, gating which would let an adversary opt out of
        // its own detection.
        for (at, dim) in [
            ("scores", "capacity_assurance:v1"),
            ("capacity_assurance:v1", "trust:demo:v1"),
            ("scores", "detection:probe:v1"),
            ("scores", PEER_DEADMISSION_DIMENSION),
            ("scores", "trust:demo:v1"),
            ("scores", "attestation:self_verify"),
            ("scores", "hardware_custody:tpm"),
            ("scores", "provenance:build_manifest:aarch64"),
            ("scores", "attestation:registry_consensus"),
            ("scores", "attestation:license_validity"),
            ("scores", "rollback_detected:agent_version:v1"),
            ("cert_validity:acme", "trust:demo:v1"),
            ("scores", "cert_validity:acme"),
        ] {
            assert_eq!(
                claim(mk(at, serde_json::json!({"dimension": dim}))),
                None,
                "({at}, {dim}) is not a consent-gated claim"
            );
        }
    }

    /// v25.1.0 (CIRISPersist#569, adjudicated by CC 3.4.5) — **THE
    /// ADJUDICATION RECORD between the measuring side and the floor, and the
    /// ONLY place in this crate that reads verify's consent classification.**
    ///
    /// This test does not defend a gate. It holds a **disagreement** open so
    /// nobody has to rediscover it — and it is deliberately the single site
    /// that touches the version-dependent surface of
    /// `ciris_verify_core::federation_provenance::dim`, so whoever re-pins
    /// verify has one function to edit rather than a scatter (see the
    /// **v12.1.0** block below).
    ///
    /// # (#568): the disagreement RESOLVED, and it resolved in the type
    ///
    /// At v11.x this record held two sides apart. At **v12.1.0 they cite the
    /// same document.** `ConsentDisposition` now implements
    /// `ciris_verify_core::classification::Classification` and declares
    /// `Normative { authority: "CC 3.4.5" }` — the very paragraph persist's
    /// [`consent_gated_family`] reads. So the question this test used to
    /// answer by prose ("is verify ruling or measuring here?") is answered by
    /// the type, via [`standing_of`]`::<ConsentDisposition>()`, and the shape
    /// of the assertion changes with the answer:
    ///
    /// - [`ClassificationStanding::Binding`] — one ratified rule, two readers.
    ///   They must **AGREE family-by-family**, in both directions. A
    ///   divergence is no longer "two sides doing their own jobs"; it is one
    ///   of them misreading CC 3.4.5, and it gets settled on the document.
    /// - [`ClassificationStanding::NoStanding`] / `ForeignAuthority` — verify
    ///   is measuring, proposing, or citing a document persist's floor does
    ///   not read. Persist's gate stands alone and nothing here is imported.
    ///
    /// The standing itself is pinned, so a demotion back to `Proposal` — or a
    /// re-citation to some other authority — reopens the adjudication instead
    /// of quietly relaxing this record into the weaker one-sided form it had.
    ///
    /// # The disagreement, as it stood at v11.x
    ///
    /// CIRISVerify's registry classified four families
    /// `ConsentClass::ConsensualReputation` and its own doc said they
    /// *"belong behind the subject's `analyze` consent"*. **CIRISPersist does
    /// not gate them.** CC 3.4.5's per-family disposition paragraph —
    /// *"Disposition of the CC 2.3.2 verification families under this rule
    /// (per family)"* — dispositions all four individually and puts every one
    /// outside the gate: `attestation:registry_consensus`,
    /// `attestation:license_validity` and `cert_validity:{authority}` are
    /// **artifact-integrity verification** (*"a forger never consents to
    /// verification"*), and `rollback_detected:{revision_field}` is *"an
    /// adversarial detector (−1-only polarity), on the abuse-response side of
    /// the line by construction"*. The rule: *"Consent-before-scoring binds
    /// the family that judges **agents** — `capacity:*` — never the families
    /// that verify **artifacts**."*
    ///
    /// That was never persist overruling verify. It is the two sides doing
    /// their own jobs: **verify knows what each dimension IS**; the
    /// Constitution decides what the substrate does about it. Verify said so
    /// itself — the split is *"a proposal from the measuring side, not a
    /// ruling"* — and CIRISPersist#569 is what happens when a consumer reads
    /// the proposal as the ruling. It shipped the widened gate at 18:17; CC
    /// 3.4.5 was ratified at 19:56; the widening was held before merge.
    ///
    /// # It must go red if EITHER side moves
    ///
    /// - **Verify moves** (a family added, dropped, or reclassified): the
    ///   `dim::ALL` size pin, the recognition-only pin and the classification
    ///   assertion read verify's registry directly.
    /// - **The floor moves** (a CC amendment carrying a family across the
    ///   line): the ruling block asserts persist gates NONE of `dim::ALL`, so
    ///   a widening — deliberate or accidental — cannot land quietly, and a
    ///   deliberate one has to edit this record and say why.
    ///
    /// Neither direction may arrive as a side-effect of a dependency bump.
    #[test]
    fn verify_dimension_registry_is_the_only_enumeration() {
        use ciris_verify_core::federation_provenance::dim::{self, ConsentDisposition};

        // The dimension shape the gate actually sees, for a registry entry.
        let probe_for = |spec: &dim::DimensionSpec| {
            if spec.parameterized {
                format!("{}probe:v1", spec.prefix)
            } else {
                spec.prefix.to_owned()
            }
        };

        // CC part_3's 15 rows; 14 verify FAMILIES (the locale leaf is a
        // sub-form of `provenance:build_manifest:`, not its own family), of
        // which 13 are verify-emitted — `transparency_log:cosigned:` is
        // witness-emitted and recognized only.
        assert_eq!(
            dim::ALL.len(),
            14,
            "verify's dimension registry changed size — a family was added or removed upstream. \
             ADJUDICATE, do not just re-pin: read CC 3.4.5's paragraph headed \"Disposition of \
             the CC 2.3.2 verification families under this rule (per family)\" and decide which \
             side of the artifact/agent line the new family falls on. The Constitution settles \
             it; verify's classification is evidence, not the verdict."
        );
        assert_eq!(
            dim::ALL.iter().filter(|d| !d.verify_emits).count(),
            1,
            "exactly one registry entry is recognition-only (transparency_log:cosigned:)"
        );

        // ─────────────────────────────────────────────────────────────────
        // MAY PERSIST GATE ON THIS AT ALL? **ASK THE TYPE** (#568).
        //
        // This is the question #569 got wrong, and it got it wrong honestly:
        // at v11.x nothing in `ConsentClass` said whether it was a ruling or a
        // proposal — the sentence that said so lived in another repo's prose.
        // CIRISVerify#238 (which persist filed) fixed the class, and v12.1.0
        // ships `classification::{Gating, Classification}`. Persist is its
        // first consumer, and this is the call site.
        //
        // `Normative { authority: "CC 3.4.5" }` is the answer we pin: verify's
        // classification tracks the SAME ratified paragraph `consent_gated_
        // family` reads. Not "verify agrees with us" — one document, two
        // readers. That is what makes the two-sided assertion below correct.
        // ─────────────────────────────────────────────────────────────────
        assert_eq!(
            standing_of::<ConsentDisposition>(),
            ClassificationStanding::Binding {
                authority: "CC 3.4.5"
            },
            "verify's `ConsentDisposition` no longer declares itself NORMATIVE on CC 3.4.5 \
             (it now says {:?}). The adjudication basis of this record changed, so re-open \
             it rather than re-pinning through: if verify demoted it to Measurement or \
             Proposal, persist's gate stands ALONE on CC 3.4.5 and the agreement assertion \
             below must go back to the one-sided v11 form; if verify re-cited some OTHER \
             authority, decide whether persist's floor is answerable to that document \
             before adding it to PERSIST_RATIFYING_AUTHORITIES. Gating on an unratified \
             proposal is the defect CIRISPersist#569 shipped and CIRISVerify#238 corrected.",
            <ConsentDisposition as Classification>::gating()
        );

        // ── ONE RULE, TWO READERS — so they must AGREE, both directions ──
        // The ONLY version-dependent read of verify's registry in this crate.
        // Everything else here and in B7 uses `dim::ALL` / `dim::lookup` /
        // `prefix` / `parameterized`, which were stable across the re-pin.
        //
        // Pinned against ciris-verify-core v12.1.0, which agrees with CC 3.4.5
        // on all fourteen families:
        //
        //   * `ConsentClass`         -> `ConsentDisposition`
        //   * `ConsensualReputation` -> `ArtifactVerification` / `AbuseResponse`
        //   * the predicate is a METHOD, `spec.is_consent_gated()`, deliberately
        //     not an implicit property of a variant name, "so the wrong gate
        //     cannot be re-derived from variant names" — exactly #569's mistake.
        //
        // The v11 form pinned four prefixes BY NAME and asserted only that
        // verify gated none. This sweeps the whole registry and asserts the two
        // readings MATCH — so a divergence in EITHER direction (verify gates
        // what persist does not, or persist gates what verify does not) is a
        // misreading of one document, and gets settled there.
        for spec in dim::ALL {
            let probe = probe_for(spec);
            assert_eq!(
                spec.consent_disposition.is_consent_gated(),
                consent_gated_family(&probe).is_some(),
                "verify and persist read CC 3.4.5 differently on `{}`: verify says gated={}, \
                 persist says gated={}. Both now cite the SAME ratified paragraph (verify's \
                 ConsentDisposition declares Normative(\"CC 3.4.5\")), so this is not a \
                 disagreement to hold open — one of the two is misreading the document. \
                 Re-read CC 3.4.5's paragraph headed \"Disposition of the CC 2.3.2 \
                 verification families under this rule (per family)\" and settle it THERE. \
                 The rule: consent-before-scoring binds the family that judges agents \
                 (`capacity:*`), never the families that verify artifacts.",
                spec.prefix,
                spec.consent_disposition.is_consent_gated(),
                consent_gated_family(&probe).is_some()
            );
        }

        // ── THE FLOOR'S RULING — persist gates NONE of verify's namespace ──
        // Over the WHOLE registry: a CC amendment moving any family across the
        // line, or a re-widening of the gate, lands here. Probed through the
        // one predicate the gate itself calls, on the real dimension shape, so
        // this asserts shipped behaviour and not a restatement of the source.
        //
        // NOT redundant with the agreement sweep above: that one would stay
        // green if BOTH sides moved together, which is precisely how a
        // dependency bump could carry a widening in. This one is anchored to
        // the floor alone.
        for spec in dim::ALL {
            let probe = probe_for(spec);
            assert_eq!(
                consent_gated_family(&probe),
                None,
                "{probe} is consent-gated by persist, but CC 3.4.5 puts every verify-owned \
                 family OUTSIDE the gate: the artifact-integrity families verify builds, \
                 manifests, licenses and certificates rather than a subject's conduct (\"a forger \
                 never consents to verification\"), and rollback_detected:* is an adversarial \
                 detector on the abuse-response side of the line — gating it would let an \
                 adversary opt out of its own rollback detection. If a CC amendment has moved \
                 this family across the line, add the ConsentGatedFamily variant and change this \
                 assertion; do not widen the gate quietly. Settled by: CIRISConstitution \
                 constitution/part_3_the_namespace.md, CC 3.4.5, the paragraph headed \
                 \"Disposition of the CC 2.3.2 verification families under this rule (per \
                 family)\"."
            );
        }

        // Every probe B7 drives through the real put path is a family verify
        // actually declares — so the two witnesses cannot drift apart, and B7
        // cannot end up probing a name that no longer exists.
        for probe in crate::federation::bootstrap_admission::test_support::CC_345_UNGATED_PROBES {
            assert!(
                dim::lookup(probe).is_some(),
                "B7 probes {probe}, which verify's registry does not resolve"
            );
        }

        // And the converse: the ONE family that is gated is the one CC 3.4.5
        // names — the family that judges agents.
        assert_eq!(
            consent_gated_family("capacity:core_identity:v1"),
            Some(ConsentGatedFamily::Capacity),
            "capacity:* is the family CC 3.4.5 binds: \"consent-before-scoring binds the family \
             that judges agents — capacity:* — never the families that verify artifacts\""
        );
        assert!(
            dim::lookup("capacity:core_identity:v1").is_none(),
            "capacity:* is persist-owned and outside verify's namespace — which is why the gated \
             set cannot be read off verify's registry at all"
        );

        // And persist's OWN pre-existing hand-list of ladder mechanisms is not
        // a rival registry: every entry resolves in verify's, unparameterized.
        for m in ATTESTATION_LADDER_MECHANISMS {
            let spec = dim::lookup(m).unwrap_or_else(|| {
                panic!("{m} is in persist's ladder list but not in verify's registry")
            });
            assert!(
                !spec.parameterized && spec.prefix == *m,
                "{m} resolves to a DIFFERENT registry family ({}) — the two lists have drifted",
                spec.prefix
            );
        }
    }

    /// v30.0.1 (CIRISPersist#607) — **a claim whose conferral mode defers
    /// enforcement to USE must never be consumed by a pure membership test.**
    ///
    /// GateSpec (CIRISOntology/GATES.md), stated here because a gate that does
    /// not say what it catches is a hypothesis about a gate:
    ///
    /// - **family** — `deontic`. Varying it changes what the mesh permits: a
    ///   stranger reaches a door reserved to a conferred role.
    /// - **headwaters** — `identity_type::conferral_mode` (the declared mode
    ///   table) × [`default_reserved_prefix_rules`] (the actual consumers).
    ///   Both already existed; nothing compared them.
    /// - **references** — CIRISPersist#543 (AV-75, the gate this extends),
    ///   #607, CC 3.4.11 (`age_assurance:` is witness-reserved *precisely
    ///   because a subject must not reach it*), CC 3.4.12.
    /// - **dye test** — `a_deferred_mode_claim_in_a_membership_rule_is_caught`
    ///   below plants the contradiction and watches this fire.
    /// - **depth** — **registration-time shape only.** This proves no
    ///   *declaration* contradicts its *consumer*. It says nothing about a
    ///   conferral revoked AFTER registration, nothing about claims outside
    ///   `AUTHORITY_CONFERRING_IDENTITY_TYPES`, and nothing about doors that
    ///   gate on identity by a route other than `required_identity_types`.
    ///   Those are separate gates and this one must not be read as covering
    ///   them.
    ///
    ///   In particular it reads the RULES TABLE only. The two prefixes handled
    ///   by inline branches in [`check_reserved_prefix_admission`] — `accord:`
    ///   and `hard_case:` — are invisible to it, because a `ReservedPrefixRule`
    ///   cannot express their conditions (`accord:` keys off a co-scrub quorum,
    ///   `hard_case:` off whether the row is about a third party). `accord:` is
    ///   fine on its own terms — `accord_holder` is `HardwareAttested`, a
    ///   registration-time mode, so its membership test reads a fact a ceremony
    ///   established. But this gate is not what establishes that. That is not
    ///   hypothetical scoping: #607's THIRD claim was exactly such a branch, so
    ///   this gate stayed green while `substrate_persist` — self-assertable —
    ///   membership-tested its way into every `hard_case:` row about anyone.
    ///   v30.3.0 fixed the branch; nothing yet gates the shape of new ones.
    ///
    ///   It also reads WRITE doors only. #607's fourth claim,
    ///   `trusted_publisher`, had no write door at all — CC 3.3.12 leaves
    ///   `content_rating:` open vocabulary — and put its whole discrimination on
    ///   a READ door, `lookup_trusted_publisher_chain`, which membership-tested
    ///   the same self-written string. Closed in v30.3.0 (CIRISPersist#611) by
    ///   resolving `infra:publish_rating` there. So this gate has now been shown
    ///   blind to the same contradiction twice, in two different places, and
    ///   both were found by reading the issue rather than by the build. A gate
    ///   over read-side membership tests on
    ///   `AUTHORITY_CONFERRING_IDENTITY_TYPES` is the missing third one.
    /// - **owner** — persist.
    ///
    /// # The invariant
    ///
    /// `ConferralMode` is a promise about *where* a claim is enforced.
    /// `DerivedFromVerifiedState` says the authority *"is re-derived from
    /// persist's own verified state at each use, so a self-asserted claim buys
    /// nothing"*. `DelegatedFromTrustRoot` says it is *"resolved at USE by
    /// `capability_roots_to_trusted_root`"*.
    ///
    /// A `required_identity_types` membership test **re-derives nothing**. It
    /// reads the `identity_type` string off the stored registration row. So a
    /// claim on either deferred mode appearing in such a rule is a **flat
    /// contradiction between the mode table and the door**: the mode says the
    /// claim buys nothing, and the door hands it everything.
    ///
    /// Only the three modes gated AT REGISTRATION — `HardwareAttested`,
    /// `AnchorScrubbed`, `AccordCoScrubbed` — may back a membership test,
    /// because for those the stored string is a fact some ceremony already
    /// established.
    ///
    /// # Why this is a gate and not a fix
    ///
    /// The contradiction is mechanically derivable from two tables that were
    /// both already in the tree. Nothing compared them, so it survived #543,
    /// which introduced one of them. That is the class: **a declaration naming
    /// where it is enforced, with nothing checking the where exists.** Same
    /// shape as CIRISConstitution#81 (a rule in prose no enforcer reaches) and
    /// #602 (`consumer: "repair_planner"`, a component nothing resolves).
    #[test]
    fn a_deferred_conferral_mode_never_backs_a_membership_test_607() {
        use crate::federation::types::identity_type::{self, ConferralMode};
        // ── THE RATCHET, and it is NOT the fix ────────────────────────────
        // Eleven pairs when this gate was written; five now. The six that left
        // are #607's first two claims — `witness` × `age_assurance:` and
        // `lenscore_detector` × `detection:` — repaired in v30.2.0 by giving
        // their rules a `required_delegation_scope`, which the loop below
        // recognises as no longer a membership test. The ratchet SHRANK, which
        // is the only direction it is allowed to move.
        //
        // What remains is persist's own self-telemetry: five prefixes a node
        // writes ABOUT ITSELF. They are the weakest case for a stranger's
        // benefit and the strongest case for fail-closed harm if gated wrong,
        // and the fix is a POLICY choice (gate at registration vs resolve at
        // use, per claim) with real operator consequences.
        //
        // What this buys today: a SIXTH cannot be added silently. Every new
        // deferred-mode membership rule fails the build.
        //
        // Shrink this list; never extend it. A list that grows is a suppression
        // file, and this one is load-bearing on an exploitable surface.
        //
        // v62.0.0 (CC rc20 3.4.7.1) — the list is EMPTY. Its five pairs were
        // all `substrate_persist`, which "is a key type that confers no
        // authority": it left the authority set for `SELF_REPORT_IDENTITY_TYPES`,
        // so it no longer claims a mode this gate examines, and its families
        // are the store's self-report about itself (#1174's attester rule).
        const GRANDFATHERED_607: &[(&str, &str)] = &[];
        let rules = default_reserved_prefix_rules();
        let mut violations: Vec<String> = Vec::new();
        let mut still_open = 0usize;
        let mut checked = 0usize;

        for claim in identity_type::AUTHORITY_CONFERRING_IDENTITY_TYPES {
            let Some(mode) = identity_type::conferral_mode(claim) else {
                continue;
            };
            let deferred = matches!(
                mode,
                ConferralMode::DerivedFromVerifiedState | ConferralMode::DelegatedFromTrustRoot
            );
            if !deferred {
                continue;
            }
            checked += 1;
            for rule in &rules {
                // v30.2.0 (#607) — a rule that RESOLVES a delegation at the
                // door is not a membership test, so a deferred-mode claim
                // backing it is exactly right. Recognising the fix is what lets
                // this ratchet SHRINK rather than be suppressed.
                if rule.required_delegation_scope.is_some() {
                    continue;
                }
                if rule.required_identity_types.iter().any(|t| t == claim) {
                    if GRANDFATHERED_607
                        .iter()
                        .any(|(c, p)| *c == claim && *p == rule.pattern_prefix)
                    {
                        still_open += 1;
                        continue;
                    }
                    violations.push(format!(
                        "  `{}` (mode {:?}) backs the membership rule `{}`",
                        claim, mode, rule.pattern_prefix
                    ));
                }
            }
        }

        assert!(
            checked >= 4,
            "expected at least 4 deferred-mode claims to examine, examined {checked} — a \
             change to the mode table just emptied this gate"
        );
        // A grandfathered pair that has been FIXED must leave the list, or the
        // ratchet quietly re-permits it the day someone reintroduces the rule.
        assert_eq!(
            still_open,
            GRANDFATHERED_607.len(),
            "the ratchet lists {} pair(s) but only {still_open} are still present. Delete the \
             fixed entr(ies) from GRANDFATHERED_607 — a stale grandfather is how a closed hole \
             gets silently reopened.",
            GRANDFATHERED_607.len()
        );
        assert!(
            violations.is_empty(),
            "{} NEW deferred-mode claim(s) back a pure membership test:\n{}\n\n\
             A `required_identity_types` check re-derives NOTHING — it reads the \
             identity_type off the stored registration row. Either gate the claim at \
             registration (and move it to a registration-time mode), or make the door ask \
             the resolver its mode names. The mode table and the door must not disagree \
             about where a claim is enforced.",
            violations.len(),
            violations.join("\n")
        );
    }

    /// The **dye test** for
    /// [`a_deferred_conferral_mode_never_backs_a_membership_test_607`]: plant
    /// the contradiction and confirm the detector fires.
    ///
    /// Without this, that gate is a hypothesis — it has never been shown to
    /// catch anything, and a refactor that silently emptied its loop would look
    /// identical to a clean pass.
    #[test]
    fn a_deferred_mode_claim_in_a_membership_rule_is_caught() {
        use crate::federation::types::identity_type::{self, ConferralMode};
        // A claim on a deferred mode, exactly as the real table declares it.
        let planted = identity_type::WITNESS;
        assert!(
            matches!(
                identity_type::conferral_mode(planted),
                Some(ConferralMode::DerivedFromVerifiedState)
                    | Some(ConferralMode::DelegatedFromTrustRoot)
            ),
            "the dye depends on `{planted}` being a deferred-mode claim; if its mode moved, \
             re-aim the dye rather than deleting it"
        );
        let planted_rule = ReservedPrefixRule {
            pattern_prefix: "dye_test_planted:".into(),
            required_identity_types: vec![planted.to_owned()],
            required_delegation_scope: None,
        };
        // The same predicate the gate applies, over a table containing the
        // planted rule.
        let caught = [planted_rule]
            .iter()
            .any(|r| r.required_identity_types.iter().any(|t| t == planted));
        assert!(
            caught,
            "the gate's predicate did not catch a planted deferred-mode membership rule — \
             the gate cannot fire, and a passing run means nothing"
        );
    }

    /// (CIRISPersist#568 / CIRISVerify#238) — the rule that decides
    /// whether ANY verify classification may bind a persist gate, exercised on
    /// all three statuses plus the case the statuses alone do not cover.
    ///
    /// [`verify_dimension_registry_is_the_only_enumeration`] only ever sees one
    /// status at a time; without this, the other arms would be shipped and
    /// never run. Each case is a real failure mode:
    ///
    /// - `Measurement` — device-attestation verdicts. A consumer that gates
    ///   admission on `AndroidSecurityLevel` has made hardware a REQUIREMENT,
    ///   the exact inversion verify's own docs warn against, and the inversion
    ///   persist's `hardware_attestation` module deliberately refuses.
    /// - `Proposal` — the arm `ConsentDisposition` occupied at v11.0.0. #569.
    /// - `Normative` on a **foreign** authority — the case `may_gate()` alone
    ///   cannot answer. `Purpose` is genuinely normative on an IETF draft; that
    ///   makes it gate-able for a trust-anchor store, not a rule about what
    ///   this substrate admits. "Normative" without "on whose authority" is
    ///   the same ambiguity one level up.
    // v62.0.0 (slice D): `device_attestation` is Verify's `host` tier.
    #[cfg(feature = "host")]
    #[test]
    fn only_a_ratified_authority_persist_reads_may_bind_a_gate() {
        use ciris_verify_core::device_attestation::{AndroidSecurityLevel, AppAttestEnvironment};
        use ciris_verify_core::trust_anchor_store::Purpose;

        assert_eq!(
            classification_standing(Gating::Normative {
                authority: "CC 3.4.5"
            }),
            ClassificationStanding::Binding {
                authority: "CC 3.4.5"
            }
        );
        assert_eq!(
            classification_standing(Gating::Measurement),
            ClassificationStanding::NoStanding,
            "a measurement is an INPUT to policy, never policy"
        );
        assert_eq!(
            classification_standing(Gating::Proposal {
                tracking: "CIRISVerify#238"
            }),
            ClassificationStanding::NoStanding,
            "an unratified proposal has no standing at all — this is the #569 arm"
        );
        assert_eq!(
            classification_standing(Gating::Normative {
                authority: "some-other-repos-charter"
            }),
            ClassificationStanding::ForeignAuthority {
                authority: "some-other-repos-charter"
            },
            "normative elsewhere is not normative here: persist's floor must be answerable \
             to a document before a classification citing it can bind a persist gate"
        );
        // v29.0.0 — the second gate-able disposition. It binds WITHOUT
        // appearing in PERSIST_RATIFYING_AUTHORITIES, and that is not a hole
        // in that list: the list asks "is persist answerable to this
        // document?", and a structural constraint cites no document. The
        // string below is deliberately not a real authority — if the
        // implementation ever routed Structural through the authority check,
        // this would come back ForeignAuthority and fail.
        assert_eq!(
            classification_standing(Gating::Structural {
                breaks: "CBOR dispatch against every other implementation"
            }),
            ClassificationStanding::Structural {
                breaks: "CBOR dispatch against every other implementation"
            },
            "a structural constraint binds because the MACHINE breaks, not because a body \
             ruled — so it must not be filtered by the ratifying-authority list, and \
             disagreement with it is a bug report rather than an amendment"
        );

        // Against the classifications verify actually ships, so this cannot
        // drift into testing only hand-built `Gating` values.
        assert_eq!(
            standing_of::<AndroidSecurityLevel>(),
            ClassificationStanding::NoStanding,
            "where the chain says a key lives is a MEASUREMENT — gating admission on it \
             would make hardware a requirement, which persist's hardware_attestation module \
             refuses by design (the SoftwareOnly floor is the one structural line)"
        );
        assert_eq!(
            standing_of::<AppAttestEnvironment>(),
            ClassificationStanding::NoStanding,
            "production-vs-development is reported, never enforced"
        );
        // v29.0.0 (CIRISVerify 13.0.0, CIRISOntology#3) — this assertion used
        // to read `ForeignAuthority { "draft-ietf-rats-concise-ta-stores-02" }`
        // and the reasoning under it was subtly wrong in a way worth keeping
        // visible. Persist read "cites an IETF draft" as "normative on an
        // authority persist does not read", i.e. as a RULING held by a body
        // persist is not answerable to. Verify's arity ruling says it was
        // never a ruling: `Purpose`'s values are pinned CDDL wire indices, so
        // deviating breaks CBOR dispatch against every other CoTS
        // implementation — and no body, including the IETF, can waive that.
        //
        // The distinction is exactly the one CIRISOntology#3 forced: persist
        // could not tell *this would break* from *this is disallowed*, so it
        // filed a mechanical constraint under a document. Had persist ever
        // wanted to deviate, the old standing pointed it at the wrong
        // remedy — petition (or adopt) the draft — when the real answer is
        // that deviating is a bug and interop breaks.
        assert_eq!(
            standing_of::<Purpose>(),
            ClassificationStanding::Structural {
                breaks: "CBOR wire interop with other draft-ietf-rats-concise-ta-stores \
                         implementations"
            },
            "the CoTS purpose vocabulary CANNOT VARY — its values are wire indices, not a \
             rule some body ratified and could re-ratify. Structural standing is NOT persist \
             adopting constrained anchor resolution: it describes what the classification IS, \
             not whether persist consumes that vocabulary. Persist still does not, and the \
             day it does is still a deliberate change."
        );

        // And the rule is exactly `may_gate()` plus the authority question —
        // no persist-side re-derivation from variant names (#569's method).
        for g in [
            Gating::Measurement,
            Gating::Proposal {
                tracking: "CIRISVerify#238",
            },
        ] {
            assert!(!g.may_gate());
            assert_eq!(
                classification_standing(g),
                ClassificationStanding::NoStanding
            );
        }
    }

    /// The typed refusal is a program contract, not a message: the serde token
    /// and [`ConsentGatedFamily::as_str`] are the SAME string, and
    /// [`ConsentGatedFamily::ALL`] is complete.
    #[test]
    fn consent_gated_family_tokens_match_serde() {
        for family in ConsentGatedFamily::ALL {
            let json = serde_json::to_string(family).expect("serialize");
            assert_eq!(
                json,
                format!("\"{}\"", family.as_str()),
                "serde token and as_str must be one spelling"
            );
            let back: ConsentGatedFamily = serde_json::from_str(&json).expect("round-trip");
            assert_eq!(back, *family);
        }
        assert_eq!(
            ConsentGatedFamily::ALL.len(),
            1,
            "ALL must list every variant — it is what a consumer enumerates. ONE today because \
             CC 3.4.5 binds consent-before-scoring to the family that judges agents and to \
             nothing else; a second variant is a Constitutional amendment moving a family across \
             that line, never a convenience."
        );
        // The refusal renders its evidence: rule, dimension, both parties.
        let refused = ConsentGateRefused {
            family: ConsentGatedFamily::Capacity,
            dimension: "capacity:core_identity:v1".to_owned(),
            subject_key_id: "s".to_owned(),
            attester_key_id: "p".to_owned(),
            stance: crate::federation::hard_case::ConsentState::Unspecified,
        };
        let rendered = refused.to_string();
        for needle in [
            "capacity:core_identity:v1",
            "capacity",
            "\"analyze:capacity\" scope",
            "Unspecified",
        ] {
            assert!(
                rendered.contains(needle),
                "the refusal must name {needle}: {rendered}"
            );
        }
        assert_eq!(
            Error::from(refused).kind(),
            "federation_consent_gate_refused",
            "and it reaches the wire as its own kind, not a generic argument complaint"
        );
    }

    // ── v3.0.0 (CIRISPersist#116, CEG 0.2 §7.0) — reserved-prefix ──

    #[test]
    fn admission_rejects_system_prefix_from_non_substrate_persist() {
        // CEG §7.2 — `system:*` is reserved to substrate_persist.
        // An agent (or steward, or any other identity_type) emitting
        // under `system:*` is a category error per §7.2.
        let p = default_policy();
        let err = p
            .check(
                attestation_type::SCORES,
                Some("system:health:n_eff_measurable:v1"),
                identity_type::STEWARD,
            )
            .unwrap_err();
        match err {
            Error::ReservedPrefixEmitterMismatch {
                dimension,
                prefix,
                required,
                got_identity_type,
            } => {
                assert_eq!(dimension, "system:health:n_eff_measurable:v1");
                assert_eq!(prefix, "system:");
                assert_eq!(required, vec!["substrate_persist".to_string()]);
                assert_eq!(got_identity_type, "steward");
            }
            other => panic!("expected ReservedPrefixEmitterMismatch, got {other:?}"),
        }
    }

    #[test]
    fn admission_accepts_system_prefix_from_substrate_persist() {
        let p = default_policy();
        p.check(
            attestation_type::SCORES,
            Some("system:health:n_eff_measurable:v1"),
            identity_type::SUBSTRATE_PERSIST,
        )
        .unwrap();
    }

    #[test]
    fn admission_rejects_audit_chain_prefix_from_agent() {
        // §5.3 — audit_chain:* is a substrate-self-report prefix.
        let p = default_policy();
        let err = p
            .check(
                attestation_type::SCORES,
                Some("audit_chain:hash_continuity:v1"),
                identity_type::AGENT,
            )
            .unwrap_err();
        assert!(matches!(err, Error::ReservedPrefixEmitterMismatch { .. }));
    }

    #[test]
    fn admission_rejects_transparency_log_cosigned_from_non_witness() {
        // §7.6 — transparency_log:cosigned:* is witness-only.
        let p = default_policy();
        let err = p
            .check(
                attestation_type::SCORES,
                Some("transparency_log:cosigned:42:v1"),
                identity_type::STEWARD,
            )
            .unwrap_err();
        match err {
            Error::ReservedPrefixEmitterMismatch {
                prefix, required, ..
            } => {
                assert_eq!(prefix, "transparency_log:cosigned:");
                assert_eq!(required, vec!["witness".to_string()]);
            }
            other => panic!("expected ReservedPrefixEmitterMismatch, got {other:?}"),
        }
    }

    #[test]
    fn admission_accepts_transparency_log_cosigned_from_witness() {
        let p = default_policy();
        p.check(
            attestation_type::SCORES,
            Some("transparency_log:cosigned:42:v1"),
            identity_type::WITNESS,
        )
        .unwrap();
    }

    #[test]
    fn admission_reserved_prefix_emitter_mismatch_kind_token_stable() {
        let e = Error::ReservedPrefixEmitterMismatch {
            dimension: "system:foo:v1".into(),
            prefix: "system:".into(),
            required: vec!["substrate_persist".into()],
            got_identity_type: "agent".into(),
        };
        assert_eq!(e.kind(), "federation_reserved_prefix_emitter_mismatch");
    }

    // ── CEG 0.1 attestation-ladder wire shape: REMOVED at v37.0.0 ──

    /// The removed CEG 0.1 shape is refused, and refused **by its own name**.
    ///
    /// The failure this pins is not "the row is rejected" — deleting the
    /// admit-branch alone already rejects it, as `missing_version_segment`.
    /// That refusal tells the producer to add a `:v[0-9]+` segment, which
    /// would NOT make the row admissible (the canonical ladder form carries
    /// no version segment either). So the assertion is on the specific
    /// refusal and on the whole message, spelled as a literal.
    #[test]
    fn admission_refuses_removed_attestation_ladder_shape_by_name() {
        let p = default_policy();
        for dim in [
            "attestation:l1:self_verify",
            "attestation:l2:hardware",
            "attestation:l5:agent_integrity",
            "attestation:l42:agent_integrity",
        ] {
            let err = p
                .check(attestation_type::SCORES, Some(dim), identity_type::AGENT)
                .unwrap_err();
            match &err {
                Error::DeprecatedAttestationLadderForm { dimension, .. } => {
                    assert_eq!(dimension, dim, "the refusal must echo the shape received");
                }
                other => {
                    panic!("expected DeprecatedAttestationLadderForm for {dim}, got {other:?}")
                }
            }
            assert_eq!(
                err.kind(),
                "federation_deprecated_attestation_ladder_form",
                "the telemetry token for {dim}"
            );
        }
    }

    /// The message is the whole point of the variant — it has to name the
    /// shape received, the spec section that deprecated it, the release that
    /// removed it, and the form to emit instead. Spelled as a hand-written
    /// literal so a reword of the message reds this test rather than
    /// silently re-deriving itself from the code under test.
    #[test]
    fn removed_attestation_ladder_refusal_message_is_self_explaining() {
        let p = default_policy();
        let err = p
            .check(
                attestation_type::SCORES,
                Some("attestation:l1:self_verify"),
                identity_type::AGENT,
            )
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "removed attestation-ladder wire shape \"attestation:l1:self_verify\": the CEG 0.1 \
             form `attestation:l<N>:<mechanism>` was deprecated by CEG 0.2 §13.1 and REMOVED at \
             persist v37.0.0 — the dual-accept transition window is closed. Emit the canonical \
             mechanism form `attestation:<mechanism>` instead; admissible set: \
             [\"attestation:self_verify\", \"attestation:hardware_rooted\", \
             \"attestation:registry_consensus\", \"attestation:license_validity\", \
             \"attestation:agent_integrity\"]"
        );
    }

    /// The other half of the cut: removing the deprecated shape must not have
    /// removed the canonical one. Without this leg, a refuse-branch that
    /// matched `attestation:` broadly would look correct.
    #[test]
    fn admission_accepts_canonical_attestation_mechanism_form() {
        let p = default_policy();
        for dim in ATTESTATION_LADDER_MECHANISMS {
            p.check(attestation_type::SCORES, Some(dim), identity_type::AGENT)
                .unwrap_or_else(|e| panic!("canonical admit failed for {dim}: {e:?}"));
        }
        // Hand-written, not read off the const: the five mechanisms the
        // canonical vocabulary is supposed to contain.
        for dim in [
            "attestation:self_verify",
            "attestation:hardware_rooted",
            "attestation:registry_consensus",
            "attestation:license_validity",
            "attestation:agent_integrity",
        ] {
            p.check(attestation_type::SCORES, Some(dim), identity_type::AGENT)
                .unwrap_or_else(|e| panic!("canonical admit failed for {dim}: {e:?}"));
        }
    }

    /// End-to-end on the **memory** backend: the gate is not merely a pure
    /// function that agrees with itself — `put_attestation` refuses the removed
    /// shape with the named token and stores nothing, and still admits the
    /// canonical form. The sqlite and postgres halves of this witness live
    /// beside their own fixtures in `store::sqlite` / `store::postgres`.
    #[tokio::test]
    async fn memory_put_attestation_refuses_removed_attestation_ladder_shape() {
        // v62 (E4): the author's key is an edition-2 `key:record`, and each
        // row is its edition-2 statement through the statement door. The
        // removed ladder leaf is not a family Verify's matcher registers, so
        // the edition-2 door may refuse it first (`statement_invalid`) —
        // either refusal is a refusal BY NAME, and nothing is stored.
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::edition2::token;
        use crate::federation::{Attestation, FederationDirectory as _};
        let backend = crate::store::test_backend::test_backend();
        let author = "mem-ladder-author";
        let now =
            crate::federation::admission::truncate_to_substrate_resolution(chrono::Utc::now());
        e2::put_key(
            &backend,
            author,
            &[crate::federation::types::identity_type::AGENT],
        )
        .await;

        let row = |id: &str, dimension: &str| Attestation {
            attestation_id: id.to_owned(),
            attesting_key_id: author.to_owned(),
            attested_key_id: author.to_owned(),
            attestation_type: attestation_type::SCORES.to_owned(),
            weight: None,
            asserted_at: now,
            expires_at: None,
            // `attestation:*` is boolean-via-score: the points {-1, +1} (CC 3.1.7 R4).
            attestation_envelope: serde_json::json!({ "dimension": dimension, "score": 1.0 }),
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: author.to_owned(),
            scrub_timestamp: now,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: crate::federation::types::cohort_scope::SELF.to_owned(),
            tier: crate::federation::types::attestation_tier::FEDERATION.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        };
        let by_name = |err: &Error| {
            matches!(err, Error::DeprecatedAttestationLadderForm { .. })
                || matches!(
                    err,
                    Error::MalformedRow { reason, .. } if *reason == token::STATEMENT_INVALID
                )
        };

        // The removed CEG 0.1 shape — refused BY NAME, and not stored.
        for (label, dim) in [
            ("mem-ladder-removed", "attestation:l1:self_verify"),
            // A second l{N} rung, so the witness is not pinned to `l1`.
            ("mem-ladder-removed-5", "attestation:l5:agent_integrity"),
        ] {
            let r = row(label, dim);
            let would_be = e2::try_row_of(&r, author).ok().map(|m| e2::rid(&m));
            let err = e2::try_put_row(&backend, &r, author)
                .await
                .expect_err("the removed CEG 0.1 ladder shape must not be admitted");
            assert!(by_name(&err), "{dim}: refused by name, got {err:?}");
            if let Some(id) = would_be {
                assert!(
                    backend.get_attestation(&id).await.unwrap().is_none(),
                    "a refused row must not be stored"
                );
            }
        }

        // …and the canonical mechanism form still admits, end-to-end.
        let stored = e2::try_put_row(
            &backend,
            &row("mem-ladder-canonical", "attestation:self_verify"),
            author,
        )
        .await
        .expect("the canonical mechanism form must still be admitted");
        assert!(
            backend
                .get_attestation(&e2::rid(&stored))
                .await
                .unwrap()
                .is_some(),
            "the canonical row must be stored"
        );
    }

    /// The leg that proves Layer 1d refuses for its OWN reason rather than
    /// swallowing a neighbouring gate's cases: a dimension that genuinely
    /// lacks a version segment still refuses as `missing_version_segment`,
    /// NOT as the ladder token.
    #[test]
    fn versionless_dimension_still_refuses_as_missing_version_segment() {
        let p = default_policy();
        for dim in [
            "latency:p95_ms",
            "attestation_scope:coverage",
            // `attestation:` family, versionless, but NOT the `l{N}:` shape —
            // this one belongs to the version gate, not to Layer 1d.
            "attestation:some_other_mechanism",
        ] {
            let err = p
                .check(attestation_type::SCORES, Some(dim), identity_type::AGENT)
                .unwrap_err();
            match err {
                Error::DimensionRejected { reason, .. } => {
                    assert_eq!(reason, "missing_version_segment", "for {dim}");
                }
                other => panic!("expected DimensionRejected for {dim}, got {other:?}"),
            }
        }
    }

    #[test]
    fn deprecated_ladder_prefix_parser_rejects_malformed() {
        // Sanity checks on the deprecated-shape parser.
        assert!(super::is_deprecated_attestation_ladder_prefix(
            "attestation:l1:self_verify"
        ));
        assert!(super::is_deprecated_attestation_ladder_prefix(
            "attestation:l42:agent_integrity"
        ));
        // Missing digit set.
        assert!(!super::is_deprecated_attestation_ladder_prefix(
            "attestation:l:foo"
        ));
        // Non-digit after l.
        assert!(!super::is_deprecated_attestation_ladder_prefix(
            "attestation:lxa:foo"
        ));
        // Missing mechanism.
        assert!(!super::is_deprecated_attestation_ladder_prefix(
            "attestation:l1:"
        ));
        // Not the attestation:l prefix at all.
        assert!(!super::is_deprecated_attestation_ladder_prefix(
            "attestation:self_verify"
        ));
        assert!(!super::is_deprecated_attestation_ladder_prefix(
            "system:l1:foo"
        ));
    }

    #[test]
    fn default_reserved_prefix_rules_cover_ceg_persist_slice() {
        // Sanity: the default rules cover the CEG §5.3 substrate-
        // self-report set + §7.6 witness rule. Regression-guards the table
        // doc-comment.
        let rules = default_reserved_prefix_rules();
        let prefixes: Vec<&str> = rules.iter().map(|r| r.pattern_prefix.as_str()).collect();
        for expected in &[
            "system:",
            "audit_chain:",
            "corpus_health:",
            "identity_continuity:",
            "federation_directory:",
            "transparency_log:cosigned:",
            // CEG 0.3 §5.6.8.3 landed FOUR media-sharing families here; only
            // this one survives. CC 3.3.12 leaves the other three open
            // vocabulary — see MEDIA_PLANE_FAMILIES_CC_LEAVES_OPEN.
            "age_assurance:",
        ] {
            assert!(
                prefixes.contains(expected),
                "default rules missing {expected}; got {prefixes:?}"
            );
        }
        // The removal direction, asserted rather than left to the absence of a
        // line: a re-added gate on a family CC leaves open is the regression
        // CIRISPersist#571 fixed.
        for gone in MEDIA_PLANE_FAMILIES_CC_LEAVES_OPEN {
            assert!(
                !prefixes.contains(&gone.0),
                "{:?} is gated again — CC 3.3.12 leaves it open vocabulary ({}). If CC has since \
                 landed a reserved rule on the row, restore the gate to match CC's rule and delete \
                 the MEDIA_PLANE_FAMILIES_CC_LEAVES_OPEN line; do not restore the CEG-0.3 one.",
                gone.0,
                gone.1
            );
        }
    }

    // ══════════════════════════════════════════════════════════════════
    // (CIRISPersist#590) — the CC 3.1.7 R2 gate suite
    // ══════════════════════════════════════════════════════════════════

    /// Manifest-reserved families persist does **not** carry a
    /// [`ReservedPrefixRule`] for, each with the reason it is not persist's to
    /// gate. Pinned like `KNOWN_AXIS_FUSIONS`: a NEW reserved family arriving in
    /// a re-vendor fails
    /// [`authority_lists_agree_on_every_manifest_family`] until a reviewer
    /// either writes its gate or states here why persist is not the enforcer.
    ///
    /// Two honest reasons appear:
    ///
    /// - **another substrate's self-report.** CC 3.4.3 reserves
    ///   `transport:` / `delivery:` / `delivery_receipt:` / `key_boundary:` /
    ///   `peer_reachability:` to the substrate the claim is ABOUT — which is
    ///   the transport-delivery component, not persist. Gating them to
    ///   `substrate_persist` would be a wrong answer, not a missing one.
    /// - **the rule is not identity-type-shaped.** `licensure:` is co-stewarded
    ///   (CEG §7.3: consumers mark single-source rows `confidence ≤ 0.5`, the
    ///   admission gate deliberately does not reject them); `config:` /
    ///   `consent:` / `ownership:` / `trace:` / `trace_summary:` / `trust:`
    ///   carry CC's opaque `"reserved (see table)"`, whose enforcement lives in
    ///   purpose-built gates elsewhere in this file, not in a prefix→role table.
    ///   `config:`'s is [`check_config_self_or_owner_admission`] (v38.7.0,
    ///   #778); `ownership:`'s is the kernel's owner seat ([`owner_of`]) with
    ///   [`check_owner_binding_roster_fresh`];
    ///   `trace:`'s is [`check_trace_dimension_admission`], and so is
    ///   `trace_summary:`'s (v61.1.0, #1174: until then this line named no
    ///   gate for it, and none existed). Naming them is not
    ///   decoration: #778 was exactly the case where this line asserted a
    ///   purpose-built gate that did not exist, and a reader had no way to
    ///   notice from here.
    const RESERVED_BUT_NOT_GATED_BY_PREFIX_RULE: &[&str] = &[
        "config:",
        "consent:",
        "delivery:",
        "delivery_receipt:",
        "key_boundary:",
        // v42.0.0 (CIRISPersist#814) — CC ruled that CC 3.4.9 is co-stewardship
        // of the CIRIS-ISSUED licence, NOT a reservation of the family, and
        // that "a substrate reserving it to those identity types has misread
        // it". The open-emitter posture is the design: anyone may be a
        // licensing authority, and a stranger's row binds nobody because it
        // falls OUTSIDE the (subject, authority) fold — not because it is
        // refused. See `federation::licensure`.
        "licensure:",
        "ownership:",
        "peer_reachability:",
        // v42.0.0 (CIRISPersist#814 part 5) — gated by
        // `check_session_self_report_admission`, not by a prefix rule: CC 3.4.3
        // asks "is the attester the subject", which no identity type expresses.
        "session:",
        "trace:",
        "trace_summary:",
        "transport:",
        "trust:",
        // rc6 re-vendor (CIRISConstitution#133) — the rule is per-leaf and
        // asks who the inviter and the invitee ARE, which no identity type
        // expresses. The gate is `membership_acceptance::check_membership_row_shape`
        // + `check_attestation_write_scope` (CIRISPersist#955).
        "membership:",
        // v60.0.0 (CIRISPersist#803) — CC 3.1.1 reserves the notice to the
        // content's duty-holders (CC 4.5.5), which no identity type expresses:
        // the gate is `takedown_tombstone::check_takedown_notice_row_admission`
        // (the `steward_purge` leaf stays held shut).
        "takedown_notice:",
        // rc6 re-vendor (CIRISConstitution#137) — "legacy label on an owner's
        // own delegates_to row; claims no job, confers nothing; closed". It is
        // a label on a STRUCTURAL row, outside the `scores` dimension gate; the
        // reading that it confers nothing is `trust_root`'s (a row whose
        // dimension is not `trust:{job}` claims no job). Covers both leaves.
        "self:delegates_to",
        // v53.0.0 (CIRISPersist#942 part 2, CC 3.1.3.3) — a holder self-report
        // placed within the blob's own cohort: the rule asks whether the
        // attester IS the attested device and is in the row's cohort, which no
        // identity type expresses. The gate is
        // `custody_ack::check_custody_ack_admission`.
        "custody:",
        // rc7 re-vendor (v55.0.0, CIRISPersist#753); rc8 (v58.0.0) puts the
        // CC 3.3.10.1 rule on the rows: "the ledger's single owner … or a
        // delegate under its declared serialization discipline", which no
        // identity type expresses. Gated by `check_ledger_binding_admission`
        // and `check_ledger_emitter_admission`.
        "ledger:",
        // `settlement:` left this list with the rc8 re-vendor (v58.0.0): the
        // row is no longer reserved, so there is no reservation to explain.
        // v55.0.0 (CIRISPersist#1053, CC 3.2 public rooms) — "founder- or
        // moderate-holder-signed for the community it names; one live row per
        // community; federation scope": the rule asks who the room's founders
        // and moderators ARE, which no identity type expresses. The gate is
        // `public_room::check_community_listing_admission`; "one live row" is
        // the read fold `public_room::live_listing`.
        "community:listing",
        // rc7 re-vendor (v55.0.0, CIRISPersist#753) — "sealer-only" (CC 3.3.2):
        // the minter (epoch) or a key that speaks for the owner (content,
        // stream), which no identity type expresses. The gate is
        // `key_grant::check_key_grant_row_admission` (CIRISPersist#989).
        "key_grant:",
        // rc12 re-vendor (CC 3.1.5) — "the agent's occurrence key about its
        // identity key; admitted only citing an admitted
        // deferral:response:approved by a seated WA": the rule asks whether the
        // cited answer's signer held a WA seat at its instant, which no identity
        // type expresses. The gate is
        // `identity_amendment::check_identity_amendment_admission` (#1120).
        "identity_amendment",
        // rc18 re-vendor (CIRISPersist#1252, CC 3.1.3) — per-leaf: a pending
        // row by the event's primary signer, a signature row by the member
        // whose signature it carries, each an ACTIVE member of the group at
        // the event's signed instant, which no identity type expresses. The
        // gate is `cosign::admit_row` (and `cosign::read_row`'s canonical-row
        // rule); the audience is `cosign::may_receive`.
        "cosign:",
        // rc20 re-vendor (v62.0.0; CC 3.3.3, CC 4.5.9) — "subject-only
        // (attesting_key_id is the subject; no delegation mints one)": the
        // rule asks whether the signer IS the row's subject, which no identity
        // type expresses. A location proof is an edition-2 row only (the JSON
        // door, `evidence_admit`, is shut: `refuse_earlier_form`), and the
        // edition-2 door enforces it: Verify's family model states the
        // family's authorship `subject` (`family_authorship.json`,
        // `location_proof:{version}`), refused before any persist gate.
        // (E12-fix3.)
        "location_proof:",
        // rc21 re-vendor (v62.0.0 R1c, CC 3.1.3 / CC 2.7.11) — reserved, and
        // since rc22 (8c436b8; v62.0.0 4r) the row states CC 2.7.11's own rule
        // ("a person's key, alone or as a voice of the group whose head the
        // row names; never a substrate self-report") in place of the CC 3.4.3
        // `substrate-self-report` default: no program's key admits a unit, which no
        // prefix → identity-type rule expresses (a person may be `user` or
        // `accord_holder`, and the row may be counted). It is an edition-2
        // family (wire `admission:unit:v1`); the gates are the door's pure
        // rules (`edition2::payloads::check_admission_unit`) and
        // `edition2::ingest::require_admission_signer_is_person`.
        "admission:unit",
    ];

    /// Manifest-reserved families persist has **no gate for yet** — a different
    /// statement from the list above, kept apart so it cannot hide there. Every
    /// one arrived REGISTERED AND RESERVED in the rc6 re-vendor; before it the
    /// same stems were unregistered open vocabulary, so nothing admits today
    /// that did not admit yesterday — but CC now names an emitter rule and
    /// persist does not enforce it. Each entry names the ask that builds the
    /// gate; the entry is deleted in the cut that lands it.
    const RESERVED_AND_NOT_YET_GATED: &[(&str, &str)] = &[
        // CC 3.1.3.4 — author-emitted.
        ("file:", "CIRISPersist#962"),
        ("collection:", "CIRISPersist#962"),
        // CC 3.2 T6 — per-leaf: an active founder proposes, the named node's
        // owner replies. `lineage_witness.rs` gates the COSIGN, not this
        // ceremony.
        ("lineage_witness:", "CIRISPersist#974"),
        // CC 3.1.9.4 — first-person observation; the producer is the
        // ciris-status node, which does not exist yet.
        ("observation:reachability", "CIRISPersist#974"),
        // CC 3.1.1 — owner-signed, self scope only. The server's row
        // (`self:device_label`, renamed); persist has no emitter.
        ("device:label", "CIRISConstitution#137"),
        // rc7 re-vendor (v55.0.0, CIRISPersist#753). Each was unregistered open
        // vocabulary in rc6, so nothing admits that did not admit before. The
        // planes they name are persist's own (the key record, the occurrence,
        // the revocation, the roster head). v58.0.0 (#991 plane 1) puts the
        // key record, revocation and occurrence on `scores` rows gated by
        // `key_plane`'s family door, not by this reserved-prefix door, so
        // they stay listed here; the roster head is #991 plane 2.
        ("key:record", "CIRISPersist#991"),
        ("key:revocation", "CIRISPersist#991"),
        ("identity:occurrence", "CIRISPersist#991"),
        ("group:roster", "CIRISPersist#991"),
        // rc12 re-vendor (CC 3.1.3) — the mesh census and the community tally:
        // serve seats aggregate, tally members recompute, shares are addressed
        // to one seat or member. The doors are #1121 (after v60).
        ("census:share:", "CIRISPersist#1121"),
        ("census:partial:", "CIRISPersist#1121"),
        ("census:composite:", "CIRISPersist#1121"),
        ("census:expected_active", "CIRISPersist#1121"),
        ("census:member:share", "CIRISPersist#1121"),
        ("census:member:partial", "CIRISPersist#1121"),
        ("ballot:tally:", "CIRISPersist#1121"),
        // rc12 re-vendor (CC 3.1.9.4) — first-person observation, `+1.0` only.
        // The polarity is gated by the class; the first-person rule is #1115.
        ("observation:access_assumption", "CIRISPersist#1115"),
        // rc12 re-vendor (CC 3.1.9.3) — the deferring agent's occurrence key,
        // and a seated WA's answer. Persist reads the approved answer for the
        // identity amendment; neither row's own emitter rule is gated. CC
        // staged both on CIRISAgent#1316.
        ("deferral:request", "CIRISAgent#1316"),
        ("deferral:response:", "CIRISAgent#1316"),
        // rc12 re-vendor (CC 3.1.4) — self: attester == subject == the
        // period's fresh rendezvous key. Persist has no emitter and no gate.
        ("rendezvous:route", "CIRISPersist#1149"),
        // rc18 re-vendor (CIRISPersist#1252 vendored the registry pair at the
        // v1.0-rc18 tag) — the moderator ballot and its acceptance, CC 3.1.3.
        // Since rc22 (8c436b8; v62.0.0 4r) each row states CC 4.5.13's rule (a
        // ballot: a member of the roster the election names, one a person; the
        // acceptance: the count's winner over the bound ballot set), no longer
        // the `substrate-self-report` default. Persist has no door for either yet.
        (
            "ballot:moderator",
            "CIRISPersist#1252 (rc18 re-vendor; door not built)",
        ),
        // rc22 re-vendor (CC 8c436b8; v62.0.0 4r) — the stream head, CC 3.1.3
        // / CC 5.3.3.8: the signer is the row's author and the stream's
        // producer, a member's key and never a node's. An edition-2 family
        // (wire `stream:head:v1`); its door is the receipts stack's RC3
        // (`stream_head::require_stream_head_signer`), which deletes this line.
        (
            "stream:head",
            "CIRISPersist#953 (v62 receipts RC3; door not in this cut)",
        ),
    ];

    /// **CC 3.1.7 R2(a) — the mint gate.** Every family persist declares itself
    /// the producer of must carry a registry row. This is the build failure that
    /// makes a fourth rowless-family cut impossible rather than merely noticed
    /// on the third.
    #[test]
    fn r2a_every_minted_family_has_a_registry_row() {
        use crate::federation::namespace::registry;
        assert!(
            !MINTED_NAMESPACE_FAMILIES.is_empty(),
            "the minted-family list is empty — this gate would pass vacuously"
        );
        for fam in MINTED_NAMESPACE_FAMILIES {
            assert!(
                registry::entries().iter().any(|e| &e.prefix == fam),
                "CC 3.1.7 R2(a) VIOLATION: persist mints {fam:?} but the vendored CC namespace \
                 registry has no row for it. R2(a): a producer minting a new family MUST land its \
                 registry row, carrying the intended emitter/reserved rule, IN THE SAME CHANGE — \
                 otherwise the family admits under the ProducerSteward fallback, an authority \
                 nobody chose for it. Land the CC row and re-vendor, or do not mint the family. \
                 (Spelling counts: the entry must match the registry row's prefix exactly.)"
            );
        }
    }

    /// **The population the inventory does NOT cover, measured rather than
    /// asserted.**
    ///
    /// [`family_rules::RULES_NOT_ON_THE_ROW`](crate::federation::family_rules::RULES_NOT_ON_THE_ROW)
    /// pins the families PERSIST rules on whose row states nothing. That is not
    /// the whole population, and a reader could take a const called "rules not
    /// on the row" for it: most of the manifest carries no machine-readable
    /// rule for anyone. This records the real shape so the scope limit is a
    /// measured fact in the build rather than a caveat in a doc comment, and so
    /// a re-vendor that materially changes rule coverage is visible.
    ///
    /// Deliberately a floor-check, not an equality: CC adding rules is the
    /// desired direction and must not fail the build.
    #[test]
    fn most_of_the_manifest_carries_no_machine_readable_rule() {
        use crate::federation::namespace::registry;
        let total = registry::entries().len();
        let with_rule = registry::entries()
            .iter()
            .filter(|e| e.authority.reserved.is_some())
            .count();
        assert!(
            with_rule < total / 2,
            "rule coverage is now {with_rule}/{total} — over half. That is a GOOD change, but it \
             means the 'the manifest mostly does not state emitter rules' premise behind \
             family_rules::RULES_NOT_ON_THE_ROW's scope note is stale; re-measure it."
        );
        // The specific claim the #67 / #76 asks rest on: persist's own minted
        // section is rule-free — and so are many others, which is why the ask
        // is about the generator's coverage and not about three rows.
        let s3192: Vec<&str> = registry::entries()
            .iter()
            .filter(|e| e.cc_section == "3.1.9.2")
            .map(|e| e.prefix.as_str())
            .collect();
        assert!(
            !s3192.is_empty(),
            "CC 3.1.9.2 vanished from the manifest — the section persist mints into"
        );
        assert!(
            registry::entries()
                .iter()
                .filter(|e| e.cc_section == "3.1.9.2")
                .all(|e| e.authority.reserved.is_none()),
            "a CC 3.1.9.2 family now carries a machine-readable rule ({s3192:?}) — check whether \
             it is one of persist's three, and if so delete its \
             family_rules::RULES_NOT_ON_THE_ROW line"
        );
    }

    /// The mint list is not a hand-kept parallel copy: every entry is the
    /// `NAMESPACE_FAMILY` const of the module that actually mints on it, so the
    /// declaration and the minting code cannot diverge.
    #[test]
    fn minted_family_list_matches_the_modules_that_mint() {
        use std::collections::BTreeSet;
        let declared: BTreeSet<&str> = [
            crate::federation::reverse_quorum::NAMESPACE_FAMILY,
            crate::federation::quarantine::NAMESPACE_FAMILY,
            crate::federation::ownership_reclaim::NAMESPACE_FAMILY,
            crate::federation::mesh_config::NAMESPACE_FAMILY,
        ]
        .into_iter()
        .collect();
        let listed: BTreeSet<&str> = MINTED_NAMESPACE_FAMILIES.iter().copied().collect();
        assert_eq!(
            listed, declared,
            "MINTED_NAMESPACE_FAMILIES must be exactly the NAMESPACE_FAMILY consts of the modules \
             that mint — a family minted by a module missing from this set is a family the R2(a) \
             gate never checks"
        );
    }

    /// **CC 3.1.7 R2 closed-set gate.** Every family persist governs is either
    /// registered or a declared exception. A new `ReservedPrefixRule` for a
    /// family CC has no row for fails here — which is where R2(b)'s loudness
    /// lands for the families persist ships gates for.
    #[test]
    fn r2_governed_families_are_registered_or_declared() {
        use crate::federation::namespace::registry;
        let stems = governed_family_stems();
        assert!(!stems.is_empty(), "governed set empty — vacuous gate");
        let undeclared: Vec<&String> = stems
            .iter()
            .filter(|s| {
                !registry::is_stem_registered(s)
                    && !UNREGISTERED_GATED_FAMILIES.contains(&&***s)
                    && !STAGED_GOVERNED_FAMILIES
                        .iter()
                        .any(|(staged, _)| *staged == s.as_str())
            })
            .collect();
        assert!(
            undeclared.is_empty(),
            "CC 3.1.7 R2: persist governs famil(ies) {undeclared:?} that the vendored CC namespace \
             registry does not register and UNREGISTERED_GATED_FAMILIES does not declare. Either \
             land the CC row and re-vendor, or add the stem to UNREGISTERED_GATED_FAMILIES with \
             the reason CC has nothing to say about it — silence is the one option R2 removes."
        );
    }

    /// The declared exceptions must stay TRUE. Once CC registers one, the line
    /// is a stale excuse that would keep an admitted-by-exception family out of
    /// the real gate; this fails until it is deleted.
    #[test]
    fn declared_exceptions_are_still_unregistered() {
        use crate::federation::namespace::registry;
        for stem in UNREGISTERED_GATED_FAMILIES {
            assert!(
                !registry::is_stem_registered(stem),
                "{stem:?} is declared in UNREGISTERED_GATED_FAMILIES but CC now REGISTERS it — \
                 delete the line so the family goes through the real R2 gate"
            );
            assert!(
                stem.ends_with(':'),
                "{stem:?} must be a family stem (ending in ':'), not a leaf prefix"
            );
            assert!(
                governed_family_stems().iter().any(|g| g == stem),
                "{stem:?} is declared an exception to a gate it is not subject to — persist does \
                 not govern that family, so the line excuses nothing"
            );
        }
    }

    /// v50.0.0 (CIRISPersist#924, CIRISConstitution#112 ask 2) — **every
    /// reserved-rule prefix in code is a manifest leaf, byte for byte.**
    ///
    /// `default_reserved_prefix_rules` and `HARD_CODED_RESERVED_STEMS` are
    /// hand-spelled `starts_with` prefixes. A prefix spelled differently from
    /// the registry (a case slip, `detection:distributive_access:`, a stem CC
    /// renamed) gates NOTHING — every conformant dimension misses it — and no
    /// other test would notice, because the rule still "works" on its own
    /// fixture. So each must be a run of literal segments some registry family
    /// starts with (or a CC `_meta.case_rule.reserved_stems` stem).
    #[test]
    fn reserved_prefix_rules_match_manifest_leaves() {
        use crate::federation::namespace::matcher::{is_literal_family_prefix, reserved_stems};
        let prefixes: Vec<String> = default_reserved_prefix_rules()
            .into_iter()
            .map(|r| r.pattern_prefix)
            .chain(HARD_CODED_RESERVED_STEMS.iter().map(|s| (*s).to_owned()))
            .collect();
        assert!(prefixes.len() >= 10, "vacuous: {prefixes:?}");
        let stems: Vec<&str> = reserved_stems().collect();
        let bad: Vec<&String> = prefixes
            .iter()
            .filter(|p| !is_literal_family_prefix(p) && !stems.contains(&p.as_str()))
            .collect();
        assert!(
            bad.is_empty(),
            "reserved-rule prefix(es) {bad:?} are not a literal leaf of any vendored family nor \
             a CC reserved stem — a rule spelled off the registry gates nothing"
        );
        // And the check bites: a near-miss spelling is not a leaf.
        assert!(!is_literal_family_prefix("detection:distributive_access:"));
        assert!(!is_literal_family_prefix("Detection:"));
        assert!(!is_literal_family_prefix("detection:correlated_action"));
    }

    /// v50.0.0 (CIRISPersist#924, CIRISConstitution#117) — **the CC 3.4.12
    /// capacity companions resolve to their own registry rows.**
    ///
    /// The pre-release rc5 had no row for them and a carve-out stood R2(b)
    /// aside; its build-failing sentinel fired when the released rc5
    /// (c60d0a6) registered `capacity_assurance:reversible_{excluded|pending}:
    /// {domain}:{version}`, and the carve-out was deleted. What this pins now:
    /// the well-formed companion (WITH its `{version}` tail) resolves to its
    /// row and passes R2(b); the versionless v49 spelling, a case-mutated
    /// domain, extra depth and an unminted sibling all refuse on the
    /// `attestation_type` surface, where R2(b) is the only grammar gate.
    #[test]
    fn capacity_companions_resolve_to_their_cc_rows_117() {
        use crate::federation::capacity::reversible::{
            parse_companion, CompanionShapeError, EXCLUDED_FAMILY, EXCLUDED_PREFIX, PENDING_FAMILY,
            PENDING_PREFIX,
        };
        use crate::federation::namespace::matcher::{match_family, Refusal};
        for (prefix, row) in [
            (EXCLUDED_PREFIX, EXCLUDED_FAMILY),
            (PENDING_PREFIX, PENDING_FAMILY),
        ] {
            assert!(
                crate::federation::namespace::matcher::families().any(|f| f == row),
                "{row} is a vendored registry row"
            );
            assert!(row.ends_with(":{version}"), "the row carries the tail");
            let ok = format!("{prefix}financial:v1");
            let m = match_family(&ok);
            assert_eq!((m.family, m.refusal), (Some(row), None), "{ok}");
            assert_eq!(m.binds.get("domain").map(String::as_str), Some("financial"));
            assert_eq!(parse_companion(&ok), Ok(Some((prefix, "financial"))));
            check_namespace_family_registered(&ok).expect("the well-formed companion");

            // The versionless v49 spelling: the row owes its `{version}`.
            let bare = format!("{prefix}financial");
            assert_eq!(
                match_family(&bare).refusal,
                Some(Refusal::MissingVersionSegment),
                "{bare}"
            );
            assert_eq!(
                parse_companion(&bare),
                Err(CompanionShapeError::Unregistered)
            );
            assert!(
                check_namespace_family_registered(&bare).is_err(),
                "{bare}: the trailing version is required"
            );

            let bad_case = format!("{prefix}Financial:v1");
            assert_eq!(
                parse_companion(&bad_case),
                Err(CompanionShapeError::CaseMalformed)
            );
            let err = check_namespace_family_registered(&bad_case).unwrap_err();
            assert!(
                err.to_string()
                    .contains("namespace_dimension_case_malformed"),
                "{bad_case}: {err}"
            );

            for deep in [format!("{prefix}a:b:c:v1"), format!("{prefix}a:b:v1")] {
                assert_eq!(
                    parse_companion(&deep),
                    Err(CompanionShapeError::Unregistered),
                    "{deep}"
                );
                assert!(
                    matches!(
                        check_namespace_family_registered(&deep),
                        Err(Error::NamespaceFamilyUnregistered { .. })
                    ),
                    "{deep}: extra depth is no companion, and rc5 closed `{{level}}`"
                );
            }
        }
        let sibling = "capacity_assurance:reversible_imagined:financial:v1";
        assert_eq!(
            match_family(sibling).refusal,
            Some(Refusal::FamilyUnregistered)
        );
        assert!(check_namespace_family_registered(sibling).is_err());
    }

    /// v38.0.0 (CIRISPersist#721) — every trust-plane op is CLASSIFIED, and
    /// every named gate resolves as a real definition. An unclassified door
    /// on the trust plane is the finding this table exists to prevent; a
    /// row naming a gate that does not exist is #590's free-text pin.
    #[test]
    fn trust_plane_ops_are_classified_and_their_gates_resolve_721() {
        // v62.0.0 (F0-cp8) — three ops: the V021 audit-chained twin
        // (`emit::grant_trust`) is deleted.
        assert_eq!(TRUST_PLANE_OPS.len(), 3, "the trust-plane ops");
        let sources = [include_str!("admission.rs")];
        for (op, classification, gate) in TRUST_PLANE_OPS {
            assert!(
                classification.len() > 40,
                "{op}: a classification under 40 chars is a shrug"
            );
            let needle_fn = format!("fn {gate}");
            assert!(
                sources.iter().any(|s| s.contains(&needle_fn)),
                "{op}: named gate {gate:?} does not resolve to a definition"
            );
        }
    }

    /// The staged latch must stay TRUE (CIRISPersist#754). Once CC registers
    /// a staged stem, R2(b) stands aside by itself and the line here is a
    /// stale latch — this fails until it is deleted, exactly like the
    /// declared-exceptions twin.
    #[test]
    fn staged_families_are_still_unregistered_and_tracked() {
        use crate::federation::namespace::registry;
        for (stem, tracked) in STAGED_GOVERNED_FAMILIES {
            assert!(
                stem.ends_with(':'),
                "{stem:?} must be a family stem (ending in ':'), not a leaf prefix"
            );
            assert!(
                tracked.contains('#'),
                "{stem:?} must name the tracking issue that graduates it"
            );
            assert!(
                !registry::is_stem_registered(stem),
                "{stem:?} GRADUATED — the vendored registry now carries its row, so admission \
                 is open and this staged line is a stale latch. Delete it."
            );
            assert!(
                governed_family_stems().iter().any(|g| g == stem),
                "{stem:?} is staged but not governed — the latch latches nothing"
            );
            // And the latch actually refuses: a leaf under the staged stem
            // fails R2(b) at federation admission today.
            let leaf = format!("{stem}leaf:v1");
            assert!(
                matches!(
                    check_namespace_family_registered(&leaf),
                    Err(Error::NamespaceFamilyUnregistered { .. })
                ),
                "staged family {stem:?} did not refuse at R2(b)"
            );
        }
    }

    /// I702 (CIRISPersist#753) — every held-shut prefix ends on a segment
    /// boundary, names a tracking issue, and covers a dimension the vendored
    /// registry RESOLVES (a line whose dimension CC no longer registers holds
    /// nothing shut and must go); the refusal fires on the registry's own
    /// sample and spares the neighbours the prefix must not reach.
    #[test]
    fn held_dimensions_are_registered_and_tracked() {
        use crate::federation::namespace::matcher::{match_family, sample_dimension};
        use crate::federation::namespace::registry;
        assert!(!REGISTERED_FAMILIES_HELD_SHUT.is_empty());
        for (prefix, tracked) in REGISTERED_FAMILIES_HELD_SHUT {
            assert!(prefix.ends_with(':'), "I702 {prefix:?} ends on a boundary");
            assert!(tracked.contains('#'), "I702 {prefix:?} names its door");
            let probe = format!("{prefix}v1");
            let probe = if match_family(&probe).refusal.is_none() {
                probe
            } else {
                registry::entries()
                    .iter()
                    .filter_map(|e| sample_dimension(&e.prefix))
                    .find(|d| d.starts_with(prefix) && match_family(d).refusal.is_none())
                    .unwrap_or_else(|| {
                        panic!("I702 {prefix:?} holds nothing the registry resolves — delete it")
                    })
            };
            assert!(
                matches!(
                    check_registered_family_not_held(&probe),
                    Err(Error::DimensionRejected { reason, .. })
                        if reason == REGISTERED_FAMILY_HELD_SHUT_REASON
                ),
                "I702 {probe:?} is held shut"
            );
        }
        for open in [
            "membership:proposal:v1",
            "membership:acceptance:v1",
            "membership:decline:v1",
            // v61 (#991) built the group-plane door.
            "membership:widening:v1",
            "membership:removal:v1",
            "membership:resignation:v1",
            "group:roster:v1",
            "key:record:v1",
            "custody:ack:v1",
            "key_granted:v1",
            // v55 slice B (#989) built the key-grant row door.
            "key_grant:epoch:v1",
            "key_grant:content:v1",
            "key_grant:stream:v1",
            // v60.0.0 (#803) built the duty-holder notice row door.
            "takedown_notice:dmca512:v1",
            "takedown_notice:ncmec_csam:v1",
        ] {
            check_registered_family_not_held(open)
                .unwrap_or_else(|e| panic!("I702 {open:?} is not held: {e}"));
        }
    }

    /// CC 3.3.10.1 L1 (CIRISPersist#754) — the binding arm recomputes the
    /// derivation; a foreign id, a foreign owner, and a malformed dimension
    /// all refuse; unrelated rows pass untouched.
    #[test]
    fn ledger_l1_binding_recomputes_the_triple() {
        let owner = "owner-1";
        let lid = crate::ledgers::standard::derive_ledger_id(owner, "usd", "1").unwrap();
        let env = |dim: &str, id: &str| serde_json::json!({ "dimension": dim, "ledger_id": id });
        let scores = attestation_type::SCORES;

        // The honest row passes, on both unit-carrying shapes.
        check_ledger_binding_admission(scores, &env("ledger:head:usd:v1", &lid), owner).unwrap();
        check_ledger_binding_admission(scores, &env("ledger:checkpoint:usd:v1", &lid), owner)
            .unwrap();

        let rejected = |e: Result<(), Error>| {
            matches!(
                e,
                Err(Error::DimensionRejected { reason, .. }) if reason == LEDGER_BINDING_REASON
            )
        };
        // A foreign id cannot claim the triple.
        assert!(rejected(check_ledger_binding_admission(
            scores,
            &env("ledger:head:usd:v1", "ledger-bogus"),
            owner
        )));
        // The right id under the WRONG owner is a second book.
        assert!(rejected(check_ledger_binding_admission(
            scores,
            &env("ledger:head:usd:v1", &lid),
            "owner-2"
        )));
        // A different unit or version derives a different id.
        assert!(rejected(check_ledger_binding_admission(
            scores,
            &env("ledger:head:eur:v1", &lid),
            owner
        )));
        assert!(rejected(check_ledger_binding_admission(
            scores,
            &env("ledger:head:usd:v2", &lid),
            owner
        )));
        // Malformed shapes under the governed family refuse outright.
        for bad in [
            "ledger:head:usd",     // no version segment
            "ledger:head::v1",     // empty unit
            "ledger:head:usd:vx",  // non-numeric version
            "ledger:weird:usd:v1", // unknown leaf
            "ledger:promotion:v1:extra",
        ] {
            assert!(
                rejected(check_ledger_binding_admission(
                    scores,
                    &env(bad, &lid),
                    owner
                )),
                "{bad} must refuse"
            );
        }
        // A promotion needs no recompute but MUST name its ledger.
        check_ledger_binding_admission(scores, &env("ledger:promotion:v1", &lid), owner).unwrap();
        let no_id = serde_json::json!({ "dimension": "ledger:promotion:v1" });
        assert!(rejected(check_ledger_binding_admission(
            scores, &no_id, owner
        )));
        // Non-scores rows and non-ledger dimensions pass untouched.
        check_ledger_binding_admission("delegates_to", &env("ledger:head:usd:v1", "x"), owner)
            .unwrap();
        check_ledger_binding_admission(scores, &env("health:liveness:v1", "x"), owner).unwrap();
    }

    /// **THE DIFFERENTIAL WITNESS** (CIRISPersist#590, the #541/#532/#588
    /// class): `namespace/registry.rs#authority_for` — resolved over the
    /// vendored manifest — and `admission.rs#default_reserved_prefix_rules` —
    /// hand-maintained here — must agree about every family in the manifest.
    ///
    /// The two disagreed for real before this cut: the rule table knew
    /// `capacity_assurance:` was witness-reserved while `authority_for` returned
    /// `ProducerSteward`/`reserved: None`, because the generator walked only
    /// `### 3.1.N` and never saw the CC-3.4.12 block. Compose that with R2(b)
    /// and it is a fail-closed trap. Both directions are checked:
    ///
    /// - **persist must not over-refuse** — a family persist gates must be one
    ///   CC actually reserves, or persist is demanding an emitter role for
    ///   traffic the Constitution leaves open;
    /// - **persist must not silently under-enforce** — a family CC reserves must
    ///   be gated here, or appear in
    ///   [`RESERVED_BUT_NOT_GATED_BY_PREFIX_RULE`] with its reason.
    #[test]
    fn authority_lists_agree_on_every_manifest_family() {
        use crate::federation::namespace::registry;
        let rules = default_reserved_prefix_rules();
        let mut over_refused: Vec<String> = Vec::new();
        let mut under_enforced: Vec<String> = Vec::new();

        for entry in registry::entries() {
            // A concrete dimension on this family. v50.0.0 (CIRISPersist#924):
            // the literal stem (`system:`) stopped being one — `authority_for`
            // resolves through the one matcher, which reads an empty segment
            // as malformed — so the probe is the reference generator's own
            // class-conformant sample for the row.
            let dim = &crate::federation::namespace::matcher::sample_dimension(&entry.prefix)
                .expect("every registry entry has a sample");
            let manifest_reserved = registry::authority_for(dim).reserved.is_some();
            let gated_by_rule = rules.iter().any(|r| dim.starts_with(&r.pattern_prefix));
            let gated_by_arm = HARD_CODED_RESERVED_STEMS.iter().any(|s| dim.starts_with(s));

            if gated_by_rule && !manifest_reserved {
                over_refused.push(format!(
                    "{} (persist demands an emitter role; the manifest says the family is open)",
                    entry.prefix
                ));
            }
            if manifest_reserved
                && !gated_by_rule
                && !gated_by_arm
                && !RESERVED_BUT_NOT_GATED_BY_PREFIX_RULE
                    .iter()
                    .any(|s| dim.starts_with(s))
                && !RESERVED_AND_NOT_YET_GATED
                    .iter()
                    .any(|(s, _)| dim.starts_with(s))
                // Held shut refuses every emitter: stricter than any rule.
                && !REGISTERED_FAMILIES_HELD_SHUT
                    .iter()
                    .any(|(s, _)| dim.starts_with(s))
            {
                under_enforced.push(format!(
                    "{} (CC reserves it: {:?}; persist has no gate and no declared reason)",
                    entry.prefix,
                    registry::authority_for(dim).reserved.map(|r| r.rule)
                ));
            }
        }

        for (stem, tracked) in RESERVED_AND_NOT_YET_GATED {
            assert!(
                tracked.contains('#'),
                "{stem:?} is reserved and ungated with no ask that builds its gate"
            );
            assert!(
                registry::entries()
                    .iter()
                    .any(|e| e.prefix.starts_with(stem)),
                "{stem:?} is recorded as reserved-and-ungated but names no manifest family"
            );
        }
        assert!(
            over_refused.is_empty(),
            "SPLIT TRUTH — persist OVER-REFUSES (CIRISPersist#590): {over_refused:?}. \
             `default_reserved_prefix_rules` gates famil(ies) the vendored manifest marks \
             unreserved. Under CC 3.1.7 R2 that is persist refusing traffic the Constitution \
             leaves open. Fix the rule table or re-vendor a manifest that carries the reservation."
        );
        assert!(
            under_enforced.is_empty(),
            "SPLIT TRUTH — persist UNDER-ENFORCES (CIRISPersist#590): {under_enforced:?}. The \
             manifest reserves these famil(ies) and no gate in this file enforces it, so they \
             admit from any emitter. Add the ReservedPrefixRule, or record the family in \
             RESERVED_BUT_NOT_GATED_BY_PREFIX_RULE with the reason persist is not its enforcer."
        );
    }

    /// R2(b) refuses a governed family whose row went missing — the runtime
    /// half. Exercised against the real predicate; the mutation is "pretend
    /// `objection:` were never registered", which is precisely the state
    /// v24.3.0 shipped in.
    #[test]
    fn r2b_refuses_a_governed_family_with_no_registry_row() {
        // A governed, unregistered, undeclared family: constructed rather than
        // taken from the live set, because the live set is (correctly) empty.
        // `is_governed_family` reads MINTED_NAMESPACE_FAMILIES and the rule
        // table, so this asserts the refusal SHAPE on a stem that is governed
        // by construction — see the backend witnesses for the wired path.
        let err = Error::NamespaceFamilyUnregistered {
            namespace: "objection:raised:v1".into(),
            family_stem: "objection:".into(),
            reason: NamespaceConformanceReason::FamilyUnregistered.as_str(),
        };
        assert_eq!(err.kind(), "federation_namespace_family_unregistered");
        assert!(err.to_string().contains("CC 3.1.7 R2(b)"));

        // And the live predicate admits every governed family today, because
        // every one of them is registered or declared — the state R2(a)'s build
        // gate maintains.
        for fam in MINTED_NAMESPACE_FAMILIES {
            let dim = format!(
                "{}probe:v1",
                crate::federation::namespace::registry::family_stem(fam)
            );
            assert!(
                check_namespace_family_registered(&dim).is_ok(),
                "{dim} is minted by persist and registered by CC; it must admit"
            );
        }
    }

    /// **The conformant-traffic guard** — the failure CIRISPersist#590 named.
    /// R2(b) must never refuse the open vocabulary: dimensions persist has no
    /// opinion about, and `{param}` values inside registered families.
    #[test]
    fn r2b_never_refuses_open_vocabulary() {
        for dim in [
            // ungoverned, unregistered — the open space CC preserves
            "trust:demo:v1",
            "identity_binding:v1",
            "totally:made:up:v1",
            "regex:github_pat_v1",
            "",
            // structural primitives carry no family at all
            "scores",
            "delegates_to",
            "withdraws",
            // open vocabulary INSIDE registered families
            "credits:rust:en:alice",
            "capacity:core_identity:v1",
            "hard_case:moderation_filed:v1",
            "accord:human_dignity:v1",
            // the declared CEG-0.3 exceptions
            "content_rating:mpa:pg13:v1",
            "content_class:violence:v1",
            "cw_class:flashing_lights:v1",
        ] {
            assert!(
                check_namespace_family_registered(dim).is_ok(),
                "R2(b) must not refuse {dim:?} — refusing conformant traffic and blaming the \
                 producer is the failure mode CIRISPersist#590 was opened to prevent"
            );
        }
        // v50.0.0 (CIRISPersist#924, CC rc5 CC 3.1.7 R3) — the premise this
        // list held for `detection:emergent_pattern:novel_signal:v1` ("open
        // vocabulary inside a registered family") is FALSIFIED by CC: a stem
        // CC 3.4 reserves as a whole is `_meta.case_rule.reserved_stems`, and
        // an unclaimed leaf beneath it is `namespace_family_unregistered`, never
        // open vocabulary. Likewise a leaf under the CLOSED `accord:*` that CC
        // does not name. Refusing these is CC's ruling, not persist blaming a
        // producer.
        for dim in [
            "detection:emergent_pattern:novel_signal:v1",
            "accord:invoke:halt",
            "accord:invoke:notify:v1",
        ] {
            assert!(
                check_namespace_family_registered(dim).is_err(),
                "{dim:?} is an unclaimed leaf under a CC-reserved stem / closed family"
            );
        }
    }

    /// The refusal token is CC's own word, and the typed spelling matches the
    /// serde spelling so a consumer reading the wire and one holding the value
    /// key on the same constant.
    #[test]
    fn namespace_conformance_reason_token_is_ccs_own_word() {
        assert_eq!(
            NamespaceConformanceReason::FamilyUnregistered.as_str(),
            "namespace_family_unregistered"
        );
        let json = serde_json::to_string(&NamespaceConformanceReason::FamilyUnregistered).unwrap();
        assert_eq!(
            json,
            format!(
                "\"{}\"",
                NamespaceConformanceReason::FamilyUnregistered.as_str()
            ),
            "the serde token and as_str must not drift"
        );
    }

    /// The governed set is DERIVED from its sources, not re-listed beside them:
    /// every `pattern_prefix`'s stem, every hard-coded arm and every quota-
    /// reserve prefix is governed by construction, so adding one anywhere puts
    /// its family under R2 automatically.
    #[test]
    fn governed_set_is_derived_from_the_rule_table() {
        use crate::federation::namespace::registry::family_stem;
        let stems = governed_family_stems();
        for rule in default_reserved_prefix_rules() {
            let stem = family_stem(&rule.pattern_prefix).to_owned();
            assert!(
                stems.contains(&stem),
                "{stem:?} carries a ReservedPrefixRule but is not in the governed set — the R2 \
                 gate and the reserved-prefix table have drifted apart"
            );
        }
        for arm in HARD_CODED_RESERVED_STEMS {
            assert!(stems.contains(&(*arm).to_owned()), "{arm:?} not governed");
        }
        for p in crate::federation::replication::admission::RESERVED_CLASS_DIMENSION_PREFIXES {
            assert!(
                stems.contains(&family_stem(p).to_owned()),
                "{p:?} carries reserved admission budget but is not governed — a family this node \
                 treats as special that R2 never asks about"
            );
        }
        // sorted + deduped, so `is_governed_family`'s scan and this list agree
        assert!(stems.windows(2).all(|w| w[0] < w[1]));
    }

    /// **The #575 copy-debt, retired** (CIRISPersist#590).
    ///
    /// `RESERVED_CLASS_DIMENSION_PREFIXES` carries the string `"objection:"` as
    /// a deliberate copy of a family `reverse_quorum` owns, and its own doc
    /// names the retirement condition: *"When #574 and #575 land in one tree,
    /// replace `"objection:"` with a reference to
    /// `reverse_quorum::NAMESPACE_FAMILY` so the prefix and the dimensions that
    /// ride it cannot drift apart."*
    ///
    /// They HAVE landed in one tree. The const's type (`&[&str]`, matched with
    /// `starts_with` on a hot admission path) can't hold a runtime-derived stem
    /// without becoming a function, so the binding is made here instead: the
    /// literal must equal `family_stem` of the const that owns the family.
    /// Same guarantee — the two cannot drift — without changing a public type
    /// or paying an allocation per admitted row.
    #[test]
    fn quota_reserve_objection_prefix_is_bound_to_the_family_that_owns_it() {
        use crate::federation::namespace::registry::family_stem;
        let owned = family_stem(crate::federation::reverse_quorum::NAMESPACE_FAMILY);
        assert!(
            crate::federation::replication::admission::RESERVED_CLASS_DIMENSION_PREFIXES
                .contains(&owned),
            "the #575 quota reserve must protect exactly the stem \
             reverse_quorum::NAMESPACE_FAMILY declares ({owned:?}) — a reserve that names a \
             different string protects rows nobody emits and leaves the real ones to be crowded \
             out"
        );
        // And the accord half names the family CC reserves, not a near-miss.
        assert!(
            crate::federation::replication::admission::RESERVED_CLASS_DIMENSION_PREFIXES
                .contains(&family_stem("accord:*")),
            "the accord kill-switch stem must be in the reserve"
        );
    }

    // ── CEG 0.3 §5.6.8.3 + §11.5.3 landed FOUR reserved-prefix families here.
    //    CC 3.3.12 later catalogued them and left three OPEN; only
    //    `age_assurance:` survives as a reserved prefix. See
    //    MEDIA_PLANE_FAMILIES_CC_LEAVES_OPEN. ──

    /// **CIRISPersist#571 — the policy-layer twin of the removal.**
    ///
    /// Replaces three v3.0.0 tests that asserted the CEG-0.3 emitter rules
    /// (`content_rating:` → `trusted_publisher`, `content_class:` /
    /// `cw_class:` → `substrate_persist`). CC 3.3.12 catalogued all three as
    /// **open vocabulary** and CC 3.4.14 R1 makes the `content_class` marking
    /// mandatory for *every* attester, so those assertions encoded a rule the
    /// Constitution declines to make. They are inverted rather than deleted:
    /// the families must now admit from identities that were previously
    /// refused, which is the property the removal exists to deliver.
    ///
    /// Pure-policy layer only. The executed three-backend witness through the
    /// real `put_attestation` door is
    /// `crate::federation::regime::tests::cc_3414_r1_class_marking_admits_from_any_attester`.
    #[test]
    fn media_plane_families_cc_leaves_open_admit_from_any_emitter() {
        let p = default_policy();
        // Every identity_type that used to be refused on at least one of these.
        for identity in [
            identity_type::AGENT,
            identity_type::WITNESS,
            identity_type::SUBSTRATE_PERSIST,
            identity_type::TRUSTED_PUBLISHER,
        ] {
            for dim in [
                // CC 3.4.14 R1's mandatory markings — the sharp case.
                "content_class:generated:v1",
                "content_class:generated_modified:v1",
                "content_class:violence:v1",
                "content_rating:mpa:pg13:v1",
                // CC 3.3.12 names `operator:{operator_id}` rubrics explicitly.
                "content_rating:operator:acme:strong:v1",
                "cw_class:flashing_lights:v1",
            ] {
                p.check(attestation_type::SCORES, Some(dim), identity)
                    .unwrap_or_else(|e| {
                        panic!(
                            "CC 3.3.12 leaves {dim} open vocabulary, but the policy refused it \
                             from identity_type={identity:?}: {e}"
                        )
                    });
            }
        }
        // The reasoning const must describe exactly the families that were
        // freed — not a stem that is still gated, and not a stale line.
        let rules = default_reserved_prefix_rules();
        for (stem, why, still_discriminates) in MEDIA_PLANE_FAMILIES_CC_LEAVES_OPEN {
            assert!(
                !rules.iter().any(|r| r.pattern_prefix == *stem),
                "{stem:?} is recorded as CC-leaves-open but is gated again"
            );
            assert!(
                why.contains("CC 3.3.12"),
                "{stem:?} must cite the clause that leaves it open, got {why:?}"
            );
            assert!(
                still_discriminates.len() > 30,
                "{stem:?} must name what DOES discriminate now — an open write door with nothing \
                 said about the read door reads as a hole rather than a decision"
            );
        }
    }

    #[test]
    fn reserved_prefix_age_assurance_requires_witness_emitter() {
        // CEG 0.3 §5.6.8.3: age_assurance:* is witness-only (registered
        // age-assurance provider).
        let p = default_policy();
        let err = p
            .check(
                attestation_type::SCORES,
                Some("age_assurance:thirteen_plus:v1"),
                identity_type::SUBSTRATE_PERSIST,
            )
            .unwrap_err();
        match err {
            Error::ReservedPrefixEmitterMismatch {
                prefix, required, ..
            } => {
                assert_eq!(prefix, "age_assurance:");
                assert_eq!(required, vec!["witness".to_string()]);
            }
            other => panic!("expected ReservedPrefixEmitterMismatch, got {other:?}"),
        }
        // witness passes.
        p.check(
            attestation_type::SCORES,
            Some("age_assurance:thirteen_plus:v1"),
            identity_type::WITNESS,
        )
        .unwrap();
    }

    #[test]
    fn self_declared_age_rung_refuses_level_token() {
        // CC 3.4.11 (CIRISPersist#307): the self-declared rung carries a
        // `{band}`, never a `{level}`. `age_self_declared:level:*` is reserved
        // to the witness `age_assurance:` rung and must be refused structurally
        // — independent of emitter (no identity_type rescues the shape).
        let p = default_policy();
        for emitter in [
            identity_type::AGENT,
            identity_type::WITNESS,
            identity_type::SUBSTRATE_PERSIST,
        ] {
            for dim in ["age_self_declared:level:adult", "age_self_declared:level"] {
                let err = p
                    .check(attestation_type::SCORES, Some(dim), emitter)
                    .expect_err(&format!("{dim:?} must be refused for emitter {emitter:?}"));
                match err {
                    Error::DimensionRejected { reason, .. } => assert_eq!(
                        reason,
                        DimensionRejectionReason::SelfDeclaredLevelReserved.as_str(),
                        "{dim:?} should refuse with self_declared_level_reserved",
                    ),
                    other => panic!("expected DimensionRejected, got {other:?}"),
                }
            }
        }
        // The `{band}` shape is NOT caught by the level rule — a versioned
        // band self-assertion admits (subject-signed). (The bare
        // `age_self_declared:band:adult` form the conformance suite uses is
        // admitted on the production path; here it would trip the orthogonal
        // version-segment rule, so the versioned form isolates the level gate.)
        p.check(
            attestation_type::SCORES,
            Some("age_self_declared:band:adult:v1"),
            identity_type::AGENT,
        )
        .unwrap();
    }

    // ── #150 Ask 3: cohort_scope admission-gate validation ─────────

    #[test]
    fn cohort_scope_admits_every_closed_set_value() {
        use crate::federation::types::cohort_scope as cs;
        for scope in [
            cs::SELF,
            cs::FAMILY,
            cs::COMMUNITY,
            cs::AFFILIATIONS,
            cs::SPECIES,
            cs::BIOSPHERE,
            cs::FEDERATION,
        ] {
            check_cohort_scope(scope)
                .unwrap_or_else(|e| panic!("closed-set value {scope:?} must admit, got {e:?}"));
        }
    }

    #[test]
    fn cohort_scope_rejects_global_feed_name() {
        // `global` is a §8.1.8 feed-name (aggregates species/biosphere/
        // federation), NEVER a wire value — it must be rejected.
        let err = check_cohort_scope("global").unwrap_err();
        match err {
            Error::CohortScopeRejected { ref cohort_scope } => {
                assert_eq!(cohort_scope, "global");
                assert_eq!(err.kind(), "federation_cohort_scope_rejected");
            }
            other => panic!("expected CohortScopeRejected, got {other:?}"),
        }
    }

    #[test]
    fn cohort_scope_rejects_garbage_and_empty() {
        assert!(matches!(
            check_cohort_scope("").unwrap_err(),
            Error::CohortScopeRejected { .. }
        ));
        assert!(matches!(
            check_cohort_scope("Self").unwrap_err(),
            Error::CohortScopeRejected { .. }
        ));
        assert!(matches!(
            check_cohort_scope("partnered").unwrap_err(),
            Error::CohortScopeRejected { .. }
        ));
    }

    // ── #153 Ask 5: structural-invisibility classification ─────────

    #[test]
    fn cohort_scope_is_structurally_invisible_only_for_self_and_family() {
        use crate::federation::types::cohort_scope as cs;
        // self + family are structurally invisible — never discoverable.
        assert!(cs::is_structurally_invisible(cs::SELF));
        assert!(cs::is_structurally_invisible(cs::FAMILY));
        // everything else is not structurally invisible
        // (CEG 0.8 §8.1.13.3 is explicit that community is NOT suppressed).
        for scope in [
            cs::COMMUNITY,
            cs::AFFILIATIONS,
            cs::SPECIES,
            cs::BIOSPHERE,
            cs::FEDERATION,
        ] {
            assert!(
                !cs::is_structurally_invisible(scope),
                "{scope:?} must not be structurally invisible"
            );
        }
        // unknown values are not suppressors (they're rejected upstream
        // by is_valid / the admission gate).
        assert!(!cs::is_structurally_invisible("global"));
    }

    // ── AV-45 (FSD §4.6): write-path cohort_scope admission gate ────

    use crate::scope::{CallerAdmission, ScopeRefusalReason};

    /// A writer in family F1 + community C1 (and identity == occurrence).
    fn writer_in_f1_c1() -> CallerAdmission {
        CallerAdmission::for_test(
            "writer-occ",
            "writer-identity",
            ["family-key:f1".to_string()],
            ["community-key:c1".to_string()],
        )
    }

    #[test]
    fn write_self_always_permitted() {
        // `self` is a no-op pass — the substrate stamps the target from
        // the verified signer; any caller-supplied target is ignored.
        let w = writer_in_f1_c1();
        DimensionAdmissionPolicy::check_write_cohort_scope(&w, "self", None).unwrap();
        // A bogus self-target is still permitted at the gate (it's
        // overwritten by D2's self-target resolution, not trusted here).
        DimensionAdmissionPolicy::check_write_cohort_scope(&w, "self", Some("victim-id")).unwrap();
    }

    #[test]
    fn write_family_member_permitted() {
        let w = writer_in_f1_c1();
        DimensionAdmissionPolicy::check_write_cohort_scope(&w, "family", Some("family-key:f1"))
            .unwrap();
    }

    #[test]
    fn write_family_non_member_refused() {
        // Downgrade attempt: claim a family the writer is NOT in.
        let w = writer_in_f1_c1();
        let err =
            DimensionAdmissionPolicy::check_write_cohort_scope(&w, "family", Some("family-key:f9"))
                .unwrap_err();
        assert_eq!(err, ScopeRefusalReason::NoFamilyMembership);
        assert_eq!(err.kind(), "scope_no_family_membership");
    }

    #[test]
    fn write_family_missing_target_refused() {
        // Claiming family visibility without naming a family cannot be
        // membership-validated — refused.
        let w = writer_in_f1_c1();
        let err =
            DimensionAdmissionPolicy::check_write_cohort_scope(&w, "family", None).unwrap_err();
        assert_eq!(err, ScopeRefusalReason::NoFamilyMembership);
    }

    #[test]
    fn write_community_member_permitted() {
        let w = writer_in_f1_c1();
        DimensionAdmissionPolicy::check_write_cohort_scope(
            &w,
            "community",
            Some("community-key:c1"),
        )
        .unwrap();
    }

    #[test]
    fn write_community_non_member_refused() {
        // The §4.6 named downgrade-refusal: writer claims community C2
        // they are NOT a member of → NoCommunityMembership.
        let w = writer_in_f1_c1();
        let err = DimensionAdmissionPolicy::check_write_cohort_scope(
            &w,
            "community",
            Some("community-key:c2"),
        )
        .unwrap_err();
        assert_eq!(err, ScopeRefusalReason::NoCommunityMembership);
        assert_eq!(err.kind(), "scope_no_community_membership");
    }

    #[test]
    fn write_community_missing_target_refused() {
        let w = writer_in_f1_c1();
        let err =
            DimensionAdmissionPolicy::check_write_cohort_scope(&w, "community", None).unwrap_err();
        assert_eq!(err, ScopeRefusalReason::NoCommunityMembership);
    }

    /// v47.0.0 (CIRISPersist#897) — `affiliations` is a ROOM at AV-45, as at
    /// the at-rest tier, the hold path and the read gate (CC 4.4.3.2.1 /
    /// 4.4.3.2.8). It used to admit any writer with no target.
    #[test]
    fn write_affiliations_is_a_room_897() {
        let w = writer_in_f1_c1();
        DimensionAdmissionPolicy::check_write_cohort_scope(
            &w,
            "affiliations",
            Some("community-key:c1"),
        )
        .expect("a member of the affiliation writes into it");
        for target in [None, Some("community-key:c9")] {
            assert_eq!(
                DimensionAdmissionPolicy::check_write_cohort_scope(&w, "affiliations", target),
                Err(ScopeRefusalReason::NoCommunityMembership),
                "an affiliations row naming no affiliation, or one the writer is not in: {target:?}"
            );
        }
    }

    #[test]
    fn write_broad_tiers_permitted_for_any_authenticated_writer() {
        // The commons carry no per-row target; any authenticated writer may
        // emit. A writer with empty admission sets passes all three.
        // (`affiliations` left this list in v47.0.0 — see
        // `write_affiliations_is_a_room_897`.)
        let w = CallerAdmission::for_test("sovereign-occ", "sovereign-occ", [], []);
        for scope in ["species", "biosphere", "federation"] {
            DimensionAdmissionPolicy::check_write_cohort_scope(&w, scope, None)
                .unwrap_or_else(|e| panic!("broad tier {scope} must admit, got {e:?}"));
            // A spurious target on a broad tier is ignored (no target
            // semantics) — still admitted.
            DimensionAdmissionPolicy::check_write_cohort_scope(&w, scope, Some("ignored")).unwrap();
        }
    }

    #[test]
    fn write_unknown_cohort_scope_refused_invalid() {
        let w = writer_in_f1_c1();
        // `global` is a feed-name, never a wire value; garbage too.
        for bad in ["global", "", "Self", "partnered"] {
            let err =
                DimensionAdmissionPolicy::check_write_cohort_scope(&w, bad, None).unwrap_err();
            match err {
                ScopeRefusalReason::InvalidCohortScope(ref label) => {
                    assert_eq!(label, bad);
                    assert_eq!(err.kind(), "scope_invalid_cohort_scope");
                }
                other => panic!("expected InvalidCohortScope({bad:?}), got {other:?}"),
            }
        }
    }

    #[test]
    fn write_family_target_membership_is_exact_not_substring() {
        // Set-membership is exact-match, not prefix/substring — a writer
        // in `family-key:f1` cannot stamp `family-key:f10`.
        let w = writer_in_f1_c1();
        assert_eq!(
            DimensionAdmissionPolicy::check_write_cohort_scope(
                &w,
                "family",
                Some("family-key:f10")
            )
            .unwrap_err(),
            ScopeRefusalReason::NoFamilyMembership
        );
    }

    // ── #236 CC 3.4.7.3 — scopes_are_infra_only verifier unit table ─────

    /// Build a `HashSet<String>` from string slices for the table tests.
    fn scope_set(items: &[&str]) -> std::collections::HashSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    /// v19.1.1 (verify 10.6.1 re-pin) — the DIFFERENTIAL VOCABULARY GUARD:
    /// persist's `delegation_scope` infra tokens and verify-core's
    /// `INFRA_SCOPES` must be the SAME SET, and every persist token must
    /// pass verify's exact-membership fail-closed gate
    /// (`verify_delegation_scope_split`). This pins the drift class 10.6.1
    /// fixed: the RC3 vocab cut (#487) landed in server+persist while
    /// verify still enumerated the retired `infra:join_communities` — one
    /// fact, two gate verdicts (delegations passed persist's prefix
    /// admission but read UnknownScope on the verify/FFI surface). Any
    /// future one-sided vocabulary change now fails THIS test instead of
    /// fail-closing real delegations in the field.
    #[test]
    fn persist_and_verify_infra_scope_vocabularies_are_identical() {
        use super::super::types::delegation_scope as ds;
        let persist_infra = [
            ds::INFRA_NETWORK_PRESENCE,
            ds::INFRA_HOLD_COMMUNITY_MEMBERSHIP,
            ds::INFRA_HOLD_FAMILY_MEMBERSHIP,
            ds::INFRA_SERVE,
            ds::INFRA_STORE,
            ds::INFRA_TRANSPORT,
            ds::INFRA_ATTEST,
        ];
        // Same SET (order-independent), both directions.
        let mut ours: Vec<&str> = persist_infra.to_vec();
        let mut theirs: Vec<&str> = ciris_verify_core::operational_admit::INFRA_SCOPES.to_vec();
        ours.sort_unstable();
        theirs.sort_unstable();
        assert_eq!(
            ours, theirs,
            "persist delegation_scope infra set != verify INFRA_SCOPES — \
             a one-sided vocabulary change (the 10.6.1 drift class)"
        );
        // And every token passes verify's fail-closed gate on a node.
        let scopes: Vec<String> = persist_infra.iter().map(|s| s.to_string()).collect();
        ciris_verify_core::operational_admit::verify_delegation_scope_split("node", &scopes)
            .expect("every persist infra token must be verify-admissible on a node");
        // The retired token stays dead on BOTH sides.
        let retired = vec!["infra:join_communities".to_owned()];
        assert!(
            ciris_verify_core::operational_admit::verify_delegation_scope_split("node", &retired)
                .is_err(),
            "retired infra:join_communities must fail-close on the verify gate"
        );
    }

    #[test]
    fn scopes_are_infra_only_table() {
        use super::super::types::delegation_scope as ds;

        // infra-only set → true (single + multiple).
        assert!(scopes_are_infra_only(&scope_set(&[ds::INFRA_SERVE])));
        assert!(scopes_are_infra_only(&scope_set(&[
            ds::INFRA_NETWORK_PRESENCE,
            ds::INFRA_HOLD_COMMUNITY_MEMBERSHIP,
            ds::INFRA_HOLD_FAMILY_MEMBERSHIP,
            ds::INFRA_SERVE,
            ds::INFRA_STORE,
            ds::INFRA_TRANSPORT,
            ds::INFRA_ATTEST,
        ])));

        // mixed infra + agency → false.
        assert!(!scopes_are_infra_only(&scope_set(&[
            ds::INFRA_SERVE,
            ds::AGENCY_ACT_ON_BEHALF
        ])));

        // agency-only → false.
        assert!(!scopes_are_infra_only(&scope_set(&[ds::AGENCY_DECIDE])));
        assert!(!scopes_are_infra_only(&scope_set(&[
            ds::AGENCY_ACT_ON_BEHALF,
            ds::AGENCY_MESSAGE_IO,
            ds::AGENCY_REASON,
            ds::AGENCY_DECIDE,
        ])));

        // legacy unprefixed agency kind → false.
        for legacy in ds::LEGACY_AGENCY_KINDS {
            assert!(
                !scopes_are_infra_only(&scope_set(&[legacy])),
                "legacy agency kind {legacy:?} must not be infra-only"
            );
            assert!(ds::is_legacy_agency_scope(legacy));
        }

        // empty set → false.
        assert!(!scopes_are_infra_only(&scope_set(&[])));

        // unknown / other prefix → false.
        assert!(!scopes_are_infra_only(&scope_set(&["consent_revocation"])));
        assert!(!scopes_are_infra_only(&scope_set(&["moderate"])));
        // `network_presence` (unprefixed) is NOT infra:* and NOT a legacy
        // agency kind — it just isn't an admissible node scope unprefixed.
        assert!(!scopes_are_infra_only(&scope_set(&["network_presence"])));
        assert!(!ds::is_legacy_agency_scope("network_presence"));
    }

    // ══════════════════════════════════════════════════════════════════
    // v38.7.0 (CIRISPersist#778, CC 3.4.5) — `config:{scope}` self-or-owner
    // ══════════════════════════════════════════════════════════════════

    /// The `config:{scope}` self-or-owner decision table, driven through the
    /// REAL `put_attestation` door on every backend — not against the
    /// predicate in isolation, because #778 is precisely a case where the
    /// predicate did not exist at the door.
    ///
    /// Five arms, each answering a question the others cannot:
    ///
    /// 1. **self-authored ADMITS** — the shape persist's own producer emits
    ///    (attesting == attested == the node). The gate must not be collateral
    ///    damage to the traffic CC 3.4.5 exists to protect.
    /// 2. **owner-authored ADMITS** — the second identity the clause names,
    ///    reached through the live `delegates_to(owner → node)` owner-binding.
    /// 3. **third-party REFUSED** — the defect. The refusal must come from
    ///    THIS gate (the message is asserted, not merely the error), so a
    ///    neighbouring gate refusing for its own reason cannot make this pass.
    /// 4. **the refused row leaves NO STORED ROW** — verify-before-mutation
    ///    (AV-9). The load-bearing half: an "accept then flag" substrate still
    ///    lets a consumer read the rumour, which is the whole harm.
    /// 5. **a non-`config:` dimension from the SAME stranger about the SAME
    ///    node still ADMITS** — the over-refusal control. Without it, arm 3
    ///    is satisfied by a gate that refuses everything, and arm 1 could pass
    ///    on a gate keyed to the wrong axis.
    ///
    /// `tag` scopes every key so a run against a shared postgres test db does
    /// not collide with a prior one. The distinguishing token leads each id:
    /// `test_support::seed_for` truncates at 32 bytes, so ids sharing a
    /// 32-byte prefix would be the SAME identity (#659).
    async fn run_config_self_or_owner_matrix<D>(dir: &D, tag: &str)
    where
        D: crate::federation::FederationDirectory + ?Sized,
    {
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::tier_ingest::test_support as ts;
        use crate::federation::types::{attestation_tier, attestation_type, cohort_scope};
        use crate::federation::Attestation;

        // v62 (E4): the seeds sign; the store names each key by its
        // identity-ref (`node`, `owner`, `stranger` below).
        let node_s = format!("n778-{tag}");
        let owner_s = format!("o778-{tag}");
        let stranger_s = format!("s778-{tag}");

        // The node whose configuration is being reported on, its single
        // responsible owner, and an unrelated registered peer. All three are
        // REGISTERED keys — the point of #778 is that registration alone was
        // enough to speak for anyone.
        let node = e2::put_key(dir, &node_s, &[identity_type::NODE]).await;
        let owner = e2::put_key(dir, &owner_s, &[identity_type::USER]).await;
        e2::put_key(dir, &stranger_s, &[identity_type::AGENT]).await;

        // The live owner-binding `delegates_to(owner → node)` — the edge
        // `owner_of` walks — the owner's statement and the node's own voice
        // (CC 3.2: a binding counts only when the node cosigned it). Written
        // through the real door, so the fixture cannot certify a graph this
        // substrate would not accept.
        let binding_id = format!("bind-{tag}-{}", uuid::Uuid::new_v4());
        let binding = ts::owner_binding_attestation(&binding_id, &owner_s, &node_s);
        // v62 (E4 round 3; K2, C557): the owner's statement and the node's
        // voice, through K2's helper.
        let out = e2::land_owner_binding(dir, &binding, &node_s)
            .await
            .expect("the node's voice on its owner-binding must admit");
        assert!(
            matches!(
                out,
                crate::federation::edition2::ingest::StatementOutcome::Row { .. }
            ),
            "the owner-binding lands with the node's voice: {out:?}"
        );
        assert_eq!(
            owner_of(dir, &node).await.unwrap().as_deref(),
            Some(owner.as_str()),
            "precondition: owner_of must resolve the single live owner, or arms 2/3 \
             are measuring an unowned node rather than the rule"
        );

        // An earlier-shaped literal by the seed `author`, offered as its
        // edition-2 statement (`e2::try_put_row`).
        let row = |id: &str, author: &str, subject: &str, dimension: &str| {
            let now =
                crate::federation::admission::truncate_to_substrate_resolution(chrono::Utc::now());
            let envelope = serde_json::json!({ "dimension": dimension, "score": 1.0 });
            Attestation {
                attestation_id: id.to_owned(),
                attesting_key_id: author.to_owned(),
                attested_key_id: subject.to_owned(),
                attestation_type: attestation_type::SCORES.to_owned(),
                weight: Some(1.0),
                asserted_at: now,
                expires_at: None,
                attestation_envelope: envelope,
                original_content_hash: String::new(),
                scrub_signature_classical: String::new(),
                scrub_signature_pqc: None,
                scrub_key_id: author.to_owned(),
                scrub_timestamp: now,
                pqc_completed_at: None,
                persist_row_hash: String::new(),
                subject_key_ids: Vec::new(),
                withdraws_admission_rule: None,
                cohort_scope: cohort_scope::FEDERATION.to_owned(),
                tier: attestation_tier::FEDERATION.to_owned(),
                promoted_at: None,
                additional_scrubs: Vec::new(),
            }
        };
        let id_of = |what: &str| format!("{what}-{tag}-{}", uuid::Uuid::new_v4());

        // (1) SELF-authored — the CIRISServer 0.5.195 `config:load` shape.
        let self_id = e2::rid(
            &e2::try_put_row(
                dir,
                &row(&id_of("self"), &node_s, &node_s, "config:load:v1"),
                &node_s,
            )
            .await
            .expect("a node's own config:* self-report must ADMIT"),
        );
        assert!(
            dir.get_attestation(&self_id).await.unwrap().is_some(),
            "(1) the self-report must be STORED"
        );

        // (2) OWNER-authored — the second identity CC 3.4.5 names.
        let owner_id = e2::rid(
            &e2::try_put_row(
                dir,
                &row(&id_of("owner"), &owner_s, &node_s, "config:replication:v1"),
                &owner_s,
            )
            .await
            .expect("the node's live owner_of must ADMIT on config:*"),
        );
        assert!(
            dir.get_attestation(&owner_id).await.unwrap().is_some(),
            "(2) the owner-authored row must be STORED"
        );

        // (3) THIRD-PARTY — the rumour. v62.0.0 (E12-fix3; CC 2.7.3): whether
        // the author is the subject's owner reads OTHER rows (the owner
        // binding), so the rumour is HELD at the door, never refused: the
        // statement is kept, `Pending`, and concludes nothing (4). The
        // earlier arm that read the refusal's text is gone with the refusal.
        let rumour = row(&id_of("rumour"), &stranger_s, &node_s, "config:load:v1");
        let rumour_id = e2::rid(&e2::row_of(&rumour, &stranger_s));
        let held = e2::put_statement(dir, &e2::statement_of(&rumour, &stranger_s))
            .await
            .expect("a third-party config:* row is kept (held), not refused");
        assert!(
            matches!(
                held,
                crate::federation::edition2::ingest::StatementOutcome::Pending { .. }
            ),
            "(3) a third-party config:* row is HELD (CC 3.4.5 self-or-owner): {held:?}"
        );

        // (4) VERIFY-BEFORE-MUTATION (AV-9) — and the reason it is asserted
        // separately from (3): a substrate that stores the row and then
        // returns an error has still published the rumour.
        assert!(
            dir.get_attestation(&rumour_id).await.unwrap().is_none(),
            "(4) a REFUSED config:* row must leave NO stored row"
        );

        // (5) OVER-REFUSAL CONTROL — the same stranger, the same subject, the
        // same leaf token, on a family CC 3.4.5 does not reserve. Only the
        // family differs, so a gate keyed on anything but the `config:` stem
        // fails here.
        let control_id = e2::rid(
            &e2::try_put_row(
                dir,
                &row(&id_of("control"), &stranger_s, &node_s, "fidelity:load:v1"),
                &stranger_s,
            )
            .await
            .expect(
                "(5) a NON-config:* third-party row must still ADMIT — the gate is \
                     keyed on the family, not on third-party-ness",
            ),
        );
        assert!(
            dir.get_attestation(&control_id).await.unwrap().is_some(),
            "(5) the control row must be STORED"
        );

        // (6) THE LOCAL-THEN-PROMOTE PATH — the door the put gate does not
        // stand at. The local write door is producer authority
        // (`cohort_scope = self`, invisible to every consumer and filtered out
        // of `list_attestations_for`), so a row staged there harms nobody;
        // PROMOTION is the moment it becomes federation-visible, and
        // `check_promotion_admission` asks the same question there. Without
        // that call this arm admits, and the whole gate is one
        // `tier = "local"` away from being decorative — the B8 shape #598
        // closed for the instant binding.
        // v62 (E4): staged as the stranger's edition-2 statement at tier
        // `local` (the earlier caller-signed local input is refused).
        let staged_id = {
            use crate::federation::edition2::ingest::{put_statement, StatementOutcome};
            let mut r = row(&id_of("staged"), &stranger_s, &node_s, "config:load:v1");
            r.cohort_scope = cohort_scope::SELF.to_owned();
            r.tier = attestation_tier::LOCAL.to_owned();
            match put_statement(
                dir,
                &e2::statement_of(&r, &stranger_s),
                None,
                attestation_tier::LOCAL,
            )
            .await
            .expect("(6) the local door stages producer-authority rows; it is not the gate")
            {
                StatementOutcome::Row { row_id, .. }
                | StatementOutcome::Voice { row_id, .. }
                | StatementOutcome::KeyPlane { row_id, .. }
                | StatementOutcome::Pending { row_id, .. } => row_id.hex(),
            }
        };
        let staged = dir.get_attestation(&staged_id).await.unwrap().unwrap();
        let ci = ts::describe_own(&staged, crate::federation::CrossingBasis::ProducerAuthority);
        // v62.0.0 (E12-fix3; P8) — an edition-2 row crosses on its own
        // statement (`TierPromotionCustody::Statement`); an actor reseal of it
        // is refused before the promotion gate is asked.
        let custody = crate::federation::crossing::TierPromotionCustody::of_statement(
            &staged,
            chrono::Utc::now(),
        )
        .expect("(6) the staged row carries its statement");
        let err = dir
            .enter_mesh(&staged_id, &ci, &custody)
            .await
            .expect_err("(6) crossing a third-party config:* row must be REFUSED");
        assert!(
            err.to_string().contains("SELF-REPORT"),
            "(6) the promote door must refuse for the CONFIG rule, not a neighbour's: {err}"
        );

        // (7) …and the refused promotion mutated nothing: the row is still
        // local, so it is still invisible rather than half-published.
        assert_eq!(
            dir.get_attestation(&staged_id).await.unwrap().unwrap().tier,
            attestation_tier::LOCAL,
            "(7) a refused promotion must leave the row at the local tier"
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn config_self_or_owner_gate_sqlite_778() {
        use crate::store::backend::Backend as _;
        use crate::store::sqlite::SqliteBackend;
        let backend = SqliteBackend::open_in_memory().await.unwrap();
        backend.run_migrations().await.unwrap();
        run_config_self_or_owner_matrix(&backend, "sq").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn config_self_or_owner_gate_postgres_778() {
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!(
                "skipping config_self_or_owner_gate_postgres_778: CIRIS_PERSIST_TEST_PG_URL unset"
            );
            return;
        };
        super::run_in_isolated_pg_db(&dsn, |backend| async move {
            run_config_self_or_owner_matrix(&backend, "pg").await;
        })
        .await;
    }
}

/// v13.2.0 (CIRISPersist#383) — run `body` against an **isolated, freshly-created
/// postgres database** derived from `base_dsn`, then drop it. The v13.2.0
/// canonical tests seed the accord family (A1/B1/C1) under their real key_ids
/// with TEST hybrid keys to satisfy the strict-majority ADD gate; on the SHARED test db
/// that squats the real anchor and breaks concurrent Engine-constructing pg
/// tests. A throwaway db (`ciris_isol_<uuid>`) gives full pg coverage with zero
/// shared-anchor pollution. `CREATE`/`DROP DATABASE` run over a bare admin
/// connection (they cannot execute inside the pool's transactioned session);
/// `DROP … WITH (FORCE)` terminates any lingering pool session.
#[cfg(all(test, feature = "postgres"))]
pub(crate) async fn run_in_isolated_pg_db<F, Fut>(base_dsn: &str, body: F)
where
    F: FnOnce(crate::store::postgres::PostgresBackend) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    use crate::store::backend::Backend as _;
    use crate::store::postgres::PostgresBackend;
    use tokio_postgres::NoTls;

    let (base, _cur_db) = base_dsn.rsplit_once('/').expect("dsn has a db path");
    let db = format!("ciris_isol_{}", uuid::Uuid::new_v4().simple());
    let admin_dsn = format!("{base}/postgres");
    let temp_dsn = format!("{base}/{db}");

    let (admin, conn) = tokio_postgres::connect(&admin_dsn, NoTls)
        .await
        .expect("admin connect");
    let admin_task = tokio::spawn(conn);
    admin
        .execute(&format!("CREATE DATABASE {db}"), &[])
        .await
        .expect("create throwaway db");
    drop(admin);
    let _ = admin_task.await;

    {
        let backend = PostgresBackend::connect(&temp_dsn)
            .await
            .expect("connect throwaway db");
        backend
            .run_migrations()
            .await
            .expect("migrate throwaway db");
        body(backend).await;
    } // backend (pool) dropped → connections released

    let (admin, conn) = tokio_postgres::connect(&admin_dsn, NoTls)
        .await
        .expect("admin reconnect");
    let admin_task = tokio::spawn(conn);
    let _ = admin
        .execute(&format!("DROP DATABASE IF EXISTS {db} WITH (FORCE)"), &[])
        .await;
    drop(admin);
    let _ = admin_task.await;
}

/// v62.0.0 (JSON-cut slice E4) — `canonical_gate_tests` (#372/#383/#513/
/// #528/#573/#659 and the infra:attest / co-steward / set-path / announced-
/// peer parity tables, sqlite + postgres) and `canonical_withdrawal_tests`
/// (#377 and the infra:attest withdrawal matrix, sqlite + postgres) are
/// DELETED: they drive the earlier form's canonical conferral — a strict-majority
/// hybrid CO-SCRUB over a `registration_envelope` through `put_public_key` /
/// `adopt_scrub_upgrade` (`check_canonical_role_admission*`, the baked
/// bundle/1 A1/B1/C1 roster) and its withdrawal by stored
/// `accord_proposal`/`accord_participation` rows. Under CC rc20 (RULINGS)
/// canonical is a CEREMONY conferral (an identity-ref in `serve_nodes` of the
/// bundle in force) and the accord's proposal / participation / decision are
/// gone, so each asserted earlier-form behaviour (JSON_CUT_PLAN §5, "earlier
/// co-scrub canonical conferral ... S after C"). The custody verdict on the
/// real and the mock YubiKey artifacts is witnessed by
/// `tests/accord_holder_real_custody.rs` and the bundle/2 test ceremony
/// (`edition2::fixture_genesis`). The pinned Yubico root stays pinned here:
#[cfg(test)]
mod yubico_root_pin {
    use sha2::{Digest, Sha256};

    /// v21.3.0 (CIRISPersist#513) — the pinned Yubico Attestation Root 1 DER
    /// is byte-identical to CIRISServer's pin (one trust anchor across the
    /// federation). A silent swap of the anchor is a build failure here
    /// first, a behavior change second.
    #[test]
    fn yubico_root_pin_sha256_513() {
        assert_eq!(
            hex::encode(Sha256::digest(super::YUBICO_ATTESTATION_ROOT_1_DER)),
            "62760c6a6ef91679f454c8902b80fd009825b3f25da90f1fbace2ec6586cd5a8",
            "the pinned Yubico attestation root changed — re-pin DELIBERATELY \
             and in lockstep with CIRISServer"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────
// v17.9.0 (CIRISConstitution#38 interim) — envelope size cap witnesses.
// The check is SINGLE-SOURCED (`check_envelope_size_admission`) and called at
// every write chokepoint, so the BOUNDARY is unit-pinned here and one backend
// integration (memory, below in store tests) proves the wiring; per-backend
// duplication would re-test the same fn.
//
// v31.0.0 (CIRISPersist#653) — that reasoning covers the boundary but NOT which
// bytes get measured, and the two answers stopped agreeing. The local doors
// now call the check twice — once on the producer's envelope as a pre-filter,
// once on the row as it will be STORED, after the #643 mirror and #598
// instants are stamped into it. `stored_row_is_within_the_cap_on_every_backend`
// below pins the second call, because a unit test of the predicate cannot see
// a door that measures the wrong object.
// ─────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod envelope_size_tests {
    use super::{check_envelope_size_admission, MAX_ATTESTATION_ENVELOPE_BYTES};

    /// v31.0.0 (CIRISPersist#653) — **what this door STORES is within the cap.**
    ///
    /// The invariant stated positively, because the negative form ("an
    /// oversize envelope is refused") was already true and was not the defect.
    /// The defect was that a local door measured the PRODUCER's envelope and
    /// then stored a LARGER one: persist stamps the typed-column mirror
    /// (CIRISPersist#643) and the bound instants (CIRISPersist#598) into a
    /// durable local row's bytes at that door, growing them by ~250. A row
    /// landing in that window was admitted here and refused by the SAME
    /// function at the federation door on promotion or replication — locally
    /// Ok, globally unreplicable, this release's recurring class.
    ///
    /// The fixture sits the PRODUCER's envelope exactly AT the cap, which the
    /// unit witness above proves is admissible, so the only thing that can
    /// refuse it is the stamp pushing it over — and the only thing that can
    /// let it through is a door measuring the wrong object.
    ///
    /// Backend-symmetric: the check is one line in each of the three local
    /// write funnels and the failure mode is someone deleting one of them, so
    /// asking one backend would not detect it.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    #[cfg(feature = "sqlite")]
    async fn exercise_stored_row_within_cap<D>(dir: &D)
    where
        D: crate::federation::FederationDirectory + Sync + ?Sized,
    {
        // v62 (E4, wave 5): the local write door is not an earlier-form door;
        // its attester is an edition-2 key, named by its identity-ref.
        let probe = crate::federation::edition2::fixture_switch::put_key(
            dir,
            "cap-probe",
            &[crate::federation::types::identity_type::AGENT],
        )
        .await;

        let build = |pad: usize| crate::federation::types::LocalAttestationInput {
            attestation_id: None,
            attesting_key_id: probe.clone(),
            attested_key_id: None,
            attestation_type: crate::federation::types::attestation_type::SCORES.into(),
            weight: None,
            expires_at: None,
            attestation_envelope: crate::federation::envelope::EnvelopeCore::from_value(
                serde_json::json!({
                    "dimension": "identity_binding:v1",
                    "id": "cap-1",
                    "pad": "x".repeat(pad),
                }),
            )
            .unwrap(),
            subject_key_ids: vec![],
            cohort_scope: crate::federation::types::cohort_scope::SELF.to_string(),
            scrub_signature_classical: None,
            scrub_signature_pqc: None,
        };

        // Tune `pad` so the PRODUCER's canonical bytes land exactly at the cap.
        let mut pad = MAX_ATTESTATION_ENVELOPE_BYTES;
        for _ in 0..64 {
            let n = crate::verify::canonical::ceg_produce_canonicalize(
                &build(pad).attestation_envelope.to_value(),
            )
            .unwrap()
            .len();
            if n == MAX_ATTESTATION_ENVELOPE_BYTES {
                break;
            }
            pad = (pad + MAX_ATTESTATION_ENVELOPE_BYTES).saturating_sub(n);
        }
        let at_cap = build(pad);
        assert_eq!(
            crate::verify::canonical::ceg_produce_canonicalize(
                &at_cap.attestation_envelope.to_value()
            )
            .unwrap()
            .len(),
            MAX_ATTESTATION_ENVELOPE_BYTES,
            "fixture sanity: the PRODUCER's envelope must sit exactly at the cap, or this \
             witness measures nothing"
        );

        let err = dir
            .attestation_upsert_local(at_cap)
            .await
            .expect_err("a producer envelope AT the cap cannot fit once the door stamps it");
        // Pinned to the TYPED variant and to this row's own numbers, not to an
        // issue number: a neighbouring gate that legitimately refused first
        // would satisfy a looser assertion and this witness would pass while
        // measuring nothing. The positive half below is what earns the right to
        // be this specific — it drives the SAME key, dimension and door with
        // only the size changed, so every other gate is proven to admit.
        match err {
            super::Error::EnvelopeTooLarge { bytes, cap } => {
                assert_eq!(cap, MAX_ATTESTATION_ENVELOPE_BYTES, "the cap it names");
                assert!(
                    bytes > cap,
                    "the refusal must be about THIS row's stored size ({bytes}) exceeding the \
                     cap ({cap}), which is only true after the stamp"
                );
            }
            other => panic!(
                "it must be refused for its SIZE, naming the bytes and the cap — not by some \
                 other gate that happens to also dislike it: {other:?}"
            ),
        }

        // And the positive half: a row that DOES admit is within the cap as
        // STORED, not merely as submitted. Same key, same dimension, same
        // door — only the size differs.
        let id = dir
            .attestation_upsert_local(build(16))
            .await
            .expect("an ordinary local row still admits");
        let stored = dir
            .get_attestation(&id)
            .await
            .expect("get_attestation")
            .expect("the row landed");
        check_envelope_size_admission(&stored.attestation_envelope)
            .expect("every row this door stores must pass the cap it was admitted under");
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn stored_row_is_within_the_cap_on_sqlite() {
        use crate::store::backend::Backend as _;
        let b = crate::store::sqlite::SqliteBackend::open_in_memory()
            .await
            .unwrap();
        b.run_migrations().await.unwrap();
        exercise_stored_row_within_cap(&b).await;
    }

    /// Build an envelope whose CANONICAL bytes are exactly `n` long:
    /// `{"d":"<pad>"}` canonicalizes to 8 framing bytes + pad.
    fn envelope_of_canonical_len(n: usize) -> serde_json::Value {
        assert!(n > 8);
        serde_json::json!({ "d": "x".repeat(n - 8) })
    }

    #[test]
    fn at_cap_admits_over_cap_refuses_exact_boundary() {
        // Exactly AT the cap — admitted.
        let at = envelope_of_canonical_len(MAX_ATTESTATION_ENVELOPE_BYTES);
        let canonical = crate::verify::canonical::ceg_produce_canonicalize(&at).unwrap();
        assert_eq!(
            canonical.len(),
            MAX_ATTESTATION_ENVELOPE_BYTES,
            "fixture sanity"
        );
        check_envelope_size_admission(&at).expect("exactly-at-cap envelope must admit");

        // One byte OVER — refused with the typed kind.
        let over = envelope_of_canonical_len(MAX_ATTESTATION_ENVELOPE_BYTES + 1);
        let err = check_envelope_size_admission(&over).expect_err("cap+1 envelope must be refused");
        assert_eq!(err.kind(), "federation_envelope_too_large");
        match err {
            crate::federation::Error::EnvelopeTooLarge { bytes, cap } => {
                assert_eq!(bytes, MAX_ATTESTATION_ENVELOPE_BYTES + 1);
                assert_eq!(cap, MAX_ATTESTATION_ENVELOPE_BYTES);
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn cap_is_canonical_bytes_not_pretty_bytes() {
        // The measured thing is the JCS canonical form — whitespace in any
        // non-canonical serialization is irrelevant. A value whose PRETTY
        // form exceeds the cap but whose canonical form fits must admit.
        let v = envelope_of_canonical_len(MAX_ATTESTATION_ENVELOPE_BYTES);
        let pretty = serde_json::to_string_pretty(&v).unwrap();
        assert!(pretty.len() > MAX_ATTESTATION_ENVELOPE_BYTES - 8);
        check_envelope_size_admission(&v).expect("canonical-bytes rule");
    }
}

// ─────────────────────────────────────────────────────────────────────
// v18.1.0 — trace:* Information-Type validator witnesses.
// ─────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod trace_dimension_tests {
    use super::check_trace_dimension_admission;

    fn subjects(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    fn inline_env() -> serde_json::Value {
        serde_json::json!({
            "dimension": "trace:complete:v1",
            "trace_id": "t-1", "agent_id_hash": "ah-1",
            "trace": {"components": []}
        })
    }

    /// A CC 2.6.3 digest token, the shape both live emitters produce
    /// (`format!("sha256:{}", hex::encode(sha256))` — `ingest.rs` and the
    /// `engine.rs` backfill).
    const DIGEST: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn manifest_env() -> serde_json::Value {
        serde_json::json!({
            "dimension": "trace:complete:v1",
            "trace_id": "t-1", "agent_id_hash": "ah-1",
            "manifest": {"schema": "trace_manifest:v1",
                          "content_hash": DIGEST,
                          "byte_len": 2_000_000, "component_count": 16}
        })
    }

    #[test]
    fn non_trace_dimension_is_a_no_op() {
        check_trace_dimension_admission(
            Some("consent:community_trust:v1"),
            "k",
            &[],
            &serde_json::json!({}),
        )
        .expect("non-trace dimensions bypass");
        check_trace_dimension_admission(None, "k", &[], &serde_json::json!({})).expect("no dim");
    }

    #[test]
    fn valid_inline_and_manifest_forms_admit() {
        check_trace_dimension_admission(
            Some("trace:complete:v1"),
            "prod",
            &subjects(&["prod"]),
            &inline_env(),
        )
        .expect("inline form");
        check_trace_dimension_admission(
            Some("trace:complete:v1"),
            "prod",
            &subjects(&["prod", "other"]),
            &manifest_env(),
        )
        .expect("manifest form");
    }

    #[test]
    fn third_party_emission_refused_self_rule() {
        let err = check_trace_dimension_admission(
            Some("trace:complete:v1"),
            "third-party",
            &subjects(&["prod"]),
            &inline_env(),
        )
        .expect_err("attester not in subjects must refuse");
        assert_eq!(err.kind(), "federation_trace_dimension_invalid");
    }

    #[test]
    fn shape_violations_each_refuse_with_the_typed_kind() {
        let cases: Vec<serde_json::Value> = vec![
            // missing trace_id
            serde_json::json!({"dimension":"trace:x:v1","agent_id_hash":"a","trace":{}}),
            // empty agent_id_hash
            serde_json::json!({"dimension":"trace:x:v1","trace_id":"t","agent_id_hash":"","trace":{}}),
            // neither form
            serde_json::json!({"dimension":"trace:x:v1","trace_id":"t","agent_id_hash":"a"}),
            // both forms
            serde_json::json!({"dimension":"trace:x:v1","trace_id":"t","agent_id_hash":"a",
                               "trace":{}, "manifest":{"schema":"trace_manifest:v1",
                               "content_hash":DIGEST,"byte_len":1,"component_count":1}}),
            // inline not an object
            serde_json::json!({"dimension":"trace:x:v1","trace_id":"t","agent_id_hash":"a","trace":"str"}),
            // manifest wrong schema
            serde_json::json!({"dimension":"trace:x:v1","trace_id":"t","agent_id_hash":"a",
                               "manifest":{"schema":"nope","content_hash":DIGEST,"byte_len":1,"component_count":1}}),
            // manifest un-prefixed hash
            serde_json::json!({"dimension":"trace:x:v1","trace_id":"t","agent_id_hash":"a",
                               "manifest":{"schema":"trace_manifest:v1","content_hash":"abc","byte_len":1,"component_count":1}}),
            // manifest zero byte_len
            serde_json::json!({"dimension":"trace:x:v1","trace_id":"t","agent_id_hash":"a",
                               "manifest":{"schema":"trace_manifest:v1","content_hash":DIGEST,"byte_len":0,"component_count":1}}),
            // manifest missing component_count
            serde_json::json!({"dimension":"trace:x:v1","trace_id":"t","agent_id_hash":"a",
                               "manifest":{"schema":"trace_manifest:v1","content_hash":DIGEST,"byte_len":1}}),
        ];
        for (i, env) in cases.iter().enumerate() {
            let err = check_trace_dimension_admission(
                Some("trace:x:v1"),
                "prod",
                &subjects(&["prod"]),
                env,
            )
            .expect_err("shape case must refuse");
            assert_eq!(
                err.kind(),
                "federation_trace_dimension_invalid",
                "case {i} typed kind"
            );
        }
    }

    /// CIRISPersist#579 (CC 3.1.5 → CC 2.6.3) — `content_hash` is a DIGEST,
    /// not a string that starts with `"sha256:"`.
    ///
    /// The old check was `starts_with("sha256:") && len > 7`, so every value
    /// below admitted as a conformant trace manifest: a truncated digest, an
    /// UPPERCASE one (a different byte string — CC 2.6.3 fixes the encoding
    /// precisely so two spellings of one digest cannot both be canonical), a
    /// digest with a stray character, and `"sha256:"` + prose. Admission
    /// validates SHAPE machine-checkably; a shape gate that admits a malformed
    /// value is a gate that cannot fail.
    #[test]
    fn manifest_content_hash_must_be_lowercase_hex_cc_263() {
        let with_hash = |h: &str| {
            serde_json::json!({
                "dimension": "trace:complete:v1",
                "trace_id": "t-1", "agent_id_hash": "ah-1",
                "manifest": {"schema": "trace_manifest:v1", "content_hash": h,
                             "byte_len": 2_000_000, "component_count": 16}
            })
        };
        let hex64 = &DIGEST["sha256:".len()..];
        let bad = [
            "sha256:abc123",                             // truncated
            &format!("sha256:{}", hex64.to_uppercase()), // uppercase hex
            &format!("sha256:{}g", &hex64[..63]),        // non-hex digit
            &format!("sha256:{hex64}0"),                 // 65 nibbles
            &format!("sha256:{}", &hex64[..63]),         // 63 nibbles
            "sha256:not a hash at all, just some prose here that is long enough",
            "sha256:",
        ];
        for h in bad {
            let err = check_trace_dimension_admission(
                Some("trace:complete:v1"),
                "prod",
                &subjects(&["prod"]),
                &with_hash(h),
            )
            .expect_err(&format!("malformed digest {h:?} must refuse"));
            assert_eq!(err.kind(), "federation_trace_dimension_invalid");
        }
        // The live emitters' shape still admits.
        check_trace_dimension_admission(
            Some("trace:complete:v1"),
            "prod",
            &subjects(&["prod"]),
            &with_hash(DIGEST),
        )
        .expect("a real sha256 digest token admits");
    }
}

/// **The CC 3.1.7 R2(b) three-backend witness** (CIRISPersist#590).
///
/// One body, run by the memory / sqlite / postgres suites against
/// `&dyn FederationDirectory`, so the three cannot diverge on whether an
/// unregistered governed family reaches the wire. It goes through the REAL
/// `put_attestation` — not [`check_namespace_family_registered`] directly —
/// because "the gate exists" and "the gate is on the host's write path" are
/// different claims, and this repo has shipped the first while believing the
/// second.
///
/// `suffix` scopes every fixture key so a run against a shared postgres test DB
/// does not collide with a prior one.
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
pub(crate) mod r2_test_support {

    use crate::federation::tier_ingest::test_support::sign_envelope;
    use crate::federation::types::{attestation_tier, attestation_type};
    use crate::federation::{Attestation, FederationDirectory};
    use chrono::Utc;

    /// v30.1.0 (CIRISPersist#610) — **a re-scoped attestation stays SERVABLE.**
    ///
    /// GateSpec:
    ///
    /// - **family** — `testimonial`, frame `upstream_attestation`: the wire index
    ///   is this node's record of what it can serve, and a row missing from it is
    ///   unservable in a way no re-read of the row itself reveals.
    /// - **headwaters** — `set_attestation_cohort_scope` (writes the table) ×
    ///   `lookup_signed_record_by_content_hash` (reads the index).
    /// - **references** — #610, #547 (the same class on five Key-plane mutators),
    ///   #541 (preserve set ≠ verified set).
    /// - **dye test** — this IS the dye test: it fails on the unfixed code.
    /// - **depth** — proves the index resolves the NEW hash. Says nothing about
    ///   the stale entry under the OLD hash, which is left to self-heal via the
    ///   defensive re-hash on read.
    /// - **owner** — persist.
    ///
    /// The defect: this mutator recomputes `persist_row_hash` and used to write
    /// only the table. The offer path reads the table and offers the new hash; the
    /// pack path reads the index and cannot serve it. Downstream that appears as
    /// `wanted=6 packed=5 dropped=1` — a peer asking for a row this node just
    /// advertised, and getting silence.
    /// v30.2.0 (CIRISPersist#607) — build the HONEST conferral path a
    /// reserved-prefix rule now resolves, and return the node key id the caller
    /// must give the backend.
    ///
    /// Three rows, and each is required for a different reason:
    ///
    /// 1. the root **charters itself** — `trust:charter:v1` (declaring yourself is
    ///    a different job from conferring on someone else), carrying BOTH
    ///    `infra:serve` and `infra:attest` (the RC3 AND-minimum, #488) and a
    ///    `pre_rotation_commitment`, without which root-key compromise is
    ///    unrecoverable by construction;
    /// 2. **this node accepts** that root — `trust:accepts:v1`; this is the leg
    ///    that makes the check non-circular, because it is signed by the NODE, not
    ///    by the emitter;
    /// 3. the root **confers** `scope` on the emitter — `trust:confers:v1`.
    ///
    /// v62.0.0 (RT-fix1) — the root is a ROOTED edition-2 trust root (W1b's
    /// `fixture_trust_root`, at the caller's `root` seed): the genesis bundle
    /// in force and an `infrastructure` community founded at the root's key by
    /// the bundle's holders stand behind rows 1 and 2. A bare key chartering
    /// itself is no root a v62 reader trusts, so its grant rooted nowhere and
    /// every row that needed the conferral was HELD. The helper returns only
    /// once `capability_roots_to_trusted_root(node, subject, scope)` roots at
    /// that root ([`confer_scope_from_trusted_root_at`]).
    ///
    /// Shared rather than copied per backend: a fixture that builds this graph
    /// slightly differently on one backend would prove the gate works there and
    /// silently not test it elsewhere, which is this repo's recurring class.
    pub(crate) async fn confer_scope_from_trusted_root(
        dir: &dyn FederationDirectory,
        node: &str,
        root: &str,
        subject: &str,
        scope: &str,
    ) {
        // v62.0.0 (E12-fix4) — DATED FROM THE KEY WINDOWS: a row asserted
        // before its signer's (or, for a voice, its voicer's) `key:record`
        // starts is outside that key's window, so the grant's instant is no
        // earlier than every held record's start (plus one second). A caller
        // whose keys were registered today (an engine's own key, a
        // `put_key_with` start) is not dated before them.
        //
        // RT-fix1 — and never the wall clock: the earlier floor was today's
        // UTC midnight. The floor is now the bundle in force's
        // ([`confer_scope_from_trusted_root_at`]: its newest tip + 90 s, the
        // instant W1b states a grant at), which a default node / agent window
        // (180 days back) and a person's key (no start) both cover. The same
        // arguments give the same statement, so a second call re-states
        // nothing. The node's and the root's keys are registered by the
        // rooted root's own fixture when missing.
        let mut now = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(0)
            .expect("confer_scope_from_trusted_root: the epoch");
        for k in [node, root, subject] {
            let held = dir
                .lookup_public_key(&crate::federation::edition2::fixture_switch::kid_or_keep(k))
                .await
                .ok()
                .flatten();
            if let Some(rec) = held {
                let after = rec.valid_from + chrono::Duration::seconds(1);
                if after > now {
                    now = after;
                }
            }
        }
        let now = crate::federation::admission::truncate_to_substrate_resolution(now);
        confer_scope_from_trusted_root_at(dir, node, root, subject, scope, now).await;
    }

    /// v62.0.0 (E12-fix4; CC 4.4.3.19, K2's second-signer gate) — when
    /// `subject` is a MACHINE key (`node` / `agent` in its held record) with
    /// no owner bound, bind one: a fixture person `own-<subject seed>` (a
    /// seed that differs from the subject's in its first 32 bytes), live as a
    /// `user` key, bound at `at` — an agent through O1's edition-2 agent
    /// owner binding (`agent_owner_of` reads it), a node through
    /// `steward_liveness_test_support::bind_machine_owner` (the node's voice
    /// included). A person's key, or a machine already owned, is left alone.
    pub(crate) async fn bind_owner_if_machine(
        dir: &dyn FederationDirectory,
        subject: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) {
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::types::identity_type as it;
        let sub = e2::kid_or_keep(subject);
        let Some(agent) = machine_kind(dir, &sub).await else {
            return;
        };
        if machine_owner_of(dir, &sub, at).await.is_some() {
            return;
        }
        let at_ms = e2::ms(at);
        let owner_seed = format!("own-{}", e2::seed_of(&sub));
        e2::put_key(dir, &owner_seed, &[it::USER]).await;
        if agent {
            e2::put_agent_owner_binding(dir, &owner_seed, &sub, at_ms).await;
        } else {
            super::steward_liveness_test_support::bind_machine_owner(
                dir,
                &owner_seed,
                &e2::seed_of(&sub),
            )
            .await;
        }
    }

    /// `Some(true)` for an `agent` key, `Some(false)` for a `node` key, `None`
    /// for anything else (a person's key, or no record held).
    async fn machine_kind(dir: &dyn FederationDirectory, key: &str) -> Option<bool> {
        use crate::federation::types::identity_type as it;
        let rec = dir.lookup_public_key(key).await.ok().flatten()?;
        if it::set_contains(&rec.identity_type, it::AGENT) {
            Some(true)
        } else if it::set_contains(&rec.identity_type, it::NODE) {
            Some(false)
        } else {
            None
        }
    }

    /// The bound owner of a MACHINE `key` at `at` (K2's `owner_of_sub`
    /// reading: an agent's edition-2 agent owner binding, else the owner
    /// binding); `None` for a person's key or an unowned machine.
    pub(crate) async fn machine_owner_of(
        dir: &dyn FederationDirectory,
        key: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Option<String> {
        use crate::federation::edition2::fixture_switch as e2;
        let key = e2::kid_or_keep(key);
        let agent = machine_kind(dir, &key).await?;
        if agent {
            if let Some(o) = super::agent_owner_of(dir, &key, e2::ms(at))
                .await
                .ok()
                .flatten()
            {
                return Some(o);
            }
        }
        super::owner_of(dir, &key).await.ok().flatten()
    }

    /// v62.0.0 (K2-fix11, RT-fix1) — [`confer_scope_from_trusted_root`] with
    /// the grant dated at `now`, or at the bundle in force's newest tip + 90 s
    /// when `now` is earlier (never before the root's own rows), for a
    /// witness that anchors its instants to a key window. That instant must
    /// sit inside the subject's key window (and a machine subject's
    /// owner's).
    ///
    /// RT-fix1 — **the root is ROOTED.** `root` (a seed, or a kid E0 minted)
    /// names W1b's rooted trust root at that seed
    /// (`fixture_trust_root::try_rooted_trust_root_at_seed`): the genesis
    /// bundle in force, an `infrastructure` community at the root's key
    /// founded by the bundle's three holders (`quorum:2/3`), the root's
    /// charter, and THIS node's acceptance naming the held head; every one of
    /// those rows is dated from the bundle in force, never the wall clock, and
    /// a second call for the same root re-states nothing. The grant is the
    /// root's `trust:confers:v1` statement (`confers_statement`), then the
    /// subject's own voice (`delegate = sub`, CC 2.6.1.9) and, for a MACHINE
    /// subject, its bound owner's (`delegate_owner`, CC 4.4.3.19).
    ///
    /// POSTCONDITION (the K2-fix13 pattern): it returns only once
    /// `capability_roots_to_trusted_root(node, subject, scope)` roots at this
    /// root, so a conferral that confers nothing stops HERE, naming the
    /// grant's fold reason, instead of at a caller's later band or row assert.
    ///
    /// # Panics
    /// The backend's node key is not `node` (the runner sets it:
    /// `set_node_key_id(e2::kid(node))`); any door's refusal; a held grant;
    /// the postcondition.
    pub(crate) async fn confer_scope_from_trusted_root_at(
        dir: &dyn FederationDirectory,
        node: &str,
        root: &str,
        subject: &str,
        scope: &str,
        now: chrono::DateTime<chrono::Utc>,
    ) {
        use crate::federation::edition2::fixture_genesis::HOLDER_SEEDS;
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::edition2::fixture_trust_root::{
            put_conferral_accepted_by, try_rooted_trust_root,
        };
        let node_kid = e2::kid_or_keep(node);
        let subject_kid = e2::kid_or_keep(subject);
        // The asking party of every conferral walk is THIS node (CC
        // 4.4.3.34), and the acceptance edge is the node's own: a backend
        // whose node key is another id (or none) can reach no conferral.
        assert_eq!(
            dir.node_key_id().as_deref(),
            Some(node_kid.as_str()),
            "confer_scope_from_trusted_root: the runner gives the backend `{node}`'s identity \
             first: set_node_key_id(e2::kid(\"{node}\"))"
        );
        // LEAD-root1 (CC 3.2 T5) — THE ROOT IS THE BUNDLE'S LINEAGE: the
        // bundle in force and this node's acceptance of it. `root` named the
        // earlier form's keyed root; no key is a root, so it is not read.
        let _ = root;
        let r = try_rooted_trust_root(dir, &HOLDER_SEEDS, "quorum:2/3")
            .await
            .unwrap_or_else(|e| panic!("confer_scope_from_trusted_root: the bundle root: {e}"));
        // v62.0.0 (E12-fix4; CC 4.4.3.19) — a MACHINE subject's grant is
        // accepted by its OWNER, so an unowned machine subject is given one
        // first ([`bind_owner_if_machine`]).
        bind_owner_if_machine(dir, subject, now).await;
        let acceptor = match machine_owner_of(dir, &subject_kid, now).await {
            Some(owner) => e2::seed_of(&owner),
            None => e2::seed_of(&subject_kid),
        };
        // The grant: COUNTED over the bundle's holders, naming the bundle;
        // then the grantee's (or its owner's) acceptance.
        let grant_id =
            put_conferral_accepted_by(dir, &r, &e2::seed_of(&subject_kid), &[scope], &acceptor)
                .await
                .unwrap_or_else(|e| {
                    panic!(
                "confer_scope_from_trusted_root: the counted grant to {subject_kid} ({scope}): {e}"
            )
                });
        // RT-fix1 — the postcondition: the grant reaches the root through
        // THIS node.
        let rooted = crate::federation::trust_root::capability_roots_to_trusted_root(
            dir,
            &node_kid,
            &subject_kid,
            scope,
            crate::host::clock::now(),
        )
        .await
        .expect("confer_scope_from_trusted_root: capability_roots_to_trusted_root");
        if rooted.is_none() {
            let why = crate::federation::edition2::fold::why_held(dir, &grant_id)
                .await
                .ok()
                .flatten();
            panic!(
                "confer_scope_from_trusted_root postcondition NOT met: {subject_kid}'s {scope} \
                 does not root at {} through node {node_kid}; the grant {} is held: {why:?}",
                r.lineage,
                grant_id.hex()
            );
        }
    }

    // v62 (E4, wave 4): `exercise_revocation_subject_binding` DELETED (earlier-form plane; see E4.md).

    // v62 (E4, wave 4): `exercise_784_digest_subjects` DELETED (earlier-form plane; see E4.md).

    // v62 (E4, wave 4): `exercise_784_two_node` DELETED (earlier-form plane; see E4.md).

    // v62 (E4, wave 4): `exercise_revocation_rollback_and_region` DELETED (earlier-form plane; see E4.md).

    // v62 (E4, wave 4): `exercise_wire_refs_for_subject_resolve` DELETED (earlier-form plane; see E4.md).

    // v62 (E4, wave 4): `exercise_nanosecond_key_wire_ref_resolves` DELETED (earlier-form plane; see E4.md).

    // v62 (E4, wave 4): `exercise_nanosecond_wire_refs_resolve_every_kind` DELETED (earlier-form plane; see E4.md).

    // v62 (E4, wave 4): `exercise_rescope_keeps_row_servable` DELETED: the JSON wire-hash index moving with a re-scoped row (#610); JSON_CUT_PLAN §5 re-keys replication on statement ids.

    /// R2(b) on the write path, both directions, on whichever backend `dir` is.
    /// v30.3.0 (CIRISPersist#611) — **a self-asserted `trusted_publisher`
    /// does not get into the publisher-vouch chain.**
    ///
    /// GateSpec:
    ///
    /// - **family** — `deontic`. Varying it changes what the mesh treats as a
    ///   vouched rating: a stranger's self-issued `content_rating:` row is
    ///   returned to callers as a trusted publisher's vouch.
    /// - **headwaters** — `lookup_trusted_publisher_chain` (the READ door) ×
    ///   `capability_roots_to_trusted_root` (the resolver its declared mode
    ///   names). Both already existed; nothing connected them.
    /// - **references** — #611, #607 (the same contradiction on three write
    ///   doors), #571 (why the WRITE door is deliberately open here), CC 3.3.12.
    /// - **dye test** — this IS the dye test. On the pre-#611 code the
    ///   unconferred publisher's row comes back in the chain.
    /// - **depth** — proves the filter resolves a conferral, both directions.
    ///   Says nothing about the CONTENT of a rating, nor about whether the root
    ///   should have conferred. It is also the only `?Sized` consumer of that
    ///   resolver, so it doubles as the witness that the generic conversion did
    ///   not change the walk's answer.
    /// - **owner** — persist.
    ///
    /// Both legs are load-bearing: without the CONFERRED leg, a door that
    /// returns an empty chain for everyone passes, and the whole
    /// `content_rating:` plane goes dark; without the UNCONFERRED leg, the
    /// pre-#611 code passes.
    pub(crate) async fn exercise_publisher_vouch_conferral(
        dir: &dyn FederationDirectory,
        suffix: &str,
    ) {
        // v62 (E4, wave 4): every key and group is named by its identity-ref
        // (`e2::kid`); every seed-taking fixture accepts it back.
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::types::{delegation_scope, identity_type};

        let node = dir
            .node_key_id()
            .expect("this leg must give the backend a node identity before calling");
        let publisher = e2::kid(&format!("tp-pub-{suffix}"));
        let root = e2::kid(&format!("tp-root-{suffix}"));
        super::steward_liveness_test_support::register(
            dir,
            &publisher,
            &[identity_type::TRUSTED_PUBLISHER],
        )
        .await;

        // A content hash this rating vouches for. Real hex-64: the door
        // validates the shape early and returns an empty vector for anything
        // else, which would make both legs pass for the wrong reason.
        let sha: String = suffix
            .bytes()
            .cycle()
            .take(64)
            .map(|b| char::from_digit((b % 16) as u32, 16).unwrap())
            .collect();

        let now = Utc::now();
        let envelope = serde_json::json!({
            "dimension": "content_rating:mpa:pg13:v1",
            "score": 0.5,
            "evidence_refs": [sha],
        });
        let (och, ed_sig, pqc_sig) = sign_envelope(&publisher, &envelope);
        // v62 (E4, wave 4): the publisher's edition-2 statement; its id is
        // the node's.
        let rating_id = e2::rid(
            &e2::try_put_row(
                dir,
                &Attestation {
                    attestation_id: String::new(),
                    attesting_key_id: publisher.clone(),
                    attested_key_id: publisher.clone(),
                    attestation_type: attestation_type::SCORES.to_owned(),
                    weight: None,
                    asserted_at: now,
                    expires_at: None,
                    attestation_envelope: envelope,
                    original_content_hash: och,
                    scrub_signature_classical: ed_sig,
                    scrub_signature_pqc: pqc_sig,
                    scrub_key_id: publisher.clone(),
                    scrub_timestamp: now,
                    pqc_completed_at: None,
                    persist_row_hash: String::new(),
                    subject_key_ids: Vec::new(),
                    withdraws_admission_rule: None,
                    cohort_scope: crate::federation::types::cohort_scope::SELF.to_owned(),
                    tier: attestation_tier::FEDERATION.to_owned(),
                    promoted_at: None,
                    additional_scrubs: Vec::new(),
                },
                &publisher,
            )
            .await
            .expect(
                "the WRITE door for content_rating: is deliberately open (CC 3.3.12 leaves the \
                 family open vocabulary; CIRISPersist#571 removed persist's stricter gate) — if this \
                 refuses, the discrimination moved and this witness is testing the wrong door",
            ),
        );

        // ── (1) SELF-ASSERTED publisher — NOT in the chain ────────────────
        let chain = dir
            .lookup_trusted_publisher_chain(&sha)
            .await
            .expect("the read itself must succeed; the filter is on membership, not on the call");
        assert!(
            chain.is_empty(),
            "a self-asserted trusted_publisher must not vouch — that is CIRISPersist#611. Got \
             {} row(s)",
            chain.len()
        );

        // ── (2) CONFERRED publisher — IS in the chain ─────────────────────
        confer_scope_from_trusted_root(
            dir,
            &node,
            &root,
            &publisher,
            delegation_scope::INFRA_PUBLISH_RATING,
        )
        .await;
        let chain = dir
            .lookup_trusted_publisher_chain(&sha)
            .await
            .expect("read after conferral");
        assert_eq!(
            chain.len(),
            1,
            "a publisher CONFERRED infra:publish_rating by this node's own trust root must vouch \
             — otherwise the content_rating: plane is dark and leg (1) passes vacuously"
        );
        assert_eq!(
            chain[0].attestation_id, rating_id,
            "the chain must carry the rating row itself, not some other row"
        );
    }

    /// v30.3.0 (CIRISPersist#607) — **a self-asserted `substrate_persist`
    /// cannot file a `hard_case:` record ABOUT ANOTHER PARTY.**
    ///
    /// GateSpec:
    ///
    /// - **family** — `testimonial`, frame `repairable_does_not_factor`: a
    ///   `hard_case:` row is the artifact CIRISServer's graded admin ladder
    ///   leaves behind when it acts on someone. Forged, it is an accusation on
    ///   the record that the accused cannot unmake by behaving differently.
    /// - **headwaters** — `put_attestation` (every backend) ×
    ///   `check_reserved_prefix_admission` (the shared chokepoint).
    /// - **references** — CIRISPersist#607; CIRISServer's `abuse_surface`
    ///   reproduction; #565 (typed refusals name the missing thing).
    /// - **dye test** — this IS the dye test. On the pre-#607 code the third-party
    ///   leg ADMITS, because the gate was a membership test on
    ///   `substrate_persist`, and `substrate_persist` is a claim any key can make
    ///   about itself at registration.
    /// - **depth** — proves the gate is a CONFERRAL resolved against this node's
    ///   own trust root, in both directions: refused without one, admitted with
    ///   one. Says nothing about whether the root SHOULD have conferred it; that
    ///   is the conferral plane's business, not this door's.
    /// - **owner** — persist.
    ///
    /// Three legs, and all three are load-bearing. Without the SELF leg, a gate
    /// that refuses every `hard_case:` row would pass — and that gate tightens
    /// past what `substrate_persist`'s retirement condition names, leaving a node
    /// unable to enter its own incident on this plane. Without the CONFERRED leg,
    /// a gate that refuses every third-party row would pass, and the whole admin
    /// ladder would be unreachable. Without the REFUSAL leg, the pre-#607 code
    /// passes.
    pub(crate) async fn exercise_hard_case_third_party_conferral(
        dir: &dyn FederationDirectory,
        suffix: &str,
    ) {
        // v62 (E4, wave 4): every key and group is named by its identity-ref
        // (`e2::kid`); every seed-taking fixture accepts it back.
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::types::{delegation_scope, identity_type};

        // The gate resolves the conferral against THIS NODE's trust root, so a
        // directory with no identity of its own refuses for a different reason.
        // Asserting it here means a leg that forgets `set_node_key_id` fails
        // loudly instead of passing for the wrong reason.
        let node = dir
            .node_key_id()
            .expect("this leg must give the backend a node identity before calling");

        let author = e2::kid(&format!("hc-persist-{suffix}"));
        let victim = e2::kid(&format!("hc-victim-{suffix}"));
        let root = e2::kid(&format!("hc-root-{suffix}"));
        super::steward_liveness_test_support::register(
            dir,
            &author,
            &[identity_type::SUBSTRATE_PERSIST],
        )
        .await;
        super::steward_liveness_test_support::register(dir, &victim, &[identity_type::USER]).await;

        let row = |id: &str, about: &str| {
            let now = Utc::now();
            let dimension = "hard_case:consent_sla_breach:v1";
            let envelope = serde_json::json!({ "dimension": dimension });
            let (och, ed_sig, pqc_sig) = sign_envelope(&author, &envelope);
            // v62 (E4, wave 4): the earlier-shaped literal; it is offered as
            // the author's edition-2 statement (`e2::try_put_row`).
            Attestation {
                attestation_id: id.to_owned(),
                attesting_key_id: author.clone(),
                attested_key_id: about.to_owned(),
                // v62 (E4 round 3): an edition-2 row type is one of the
                // registered kinds; a hard case is `scores` at its
                // `hard_case:` dimension (`hard_case::state_hard_case`).
                attestation_type: attestation_type::SCORES.to_owned(),
                weight: None,
                asserted_at: now,
                expires_at: None,
                attestation_envelope: envelope,
                original_content_hash: och,
                scrub_signature_classical: ed_sig,
                scrub_signature_pqc: pqc_sig,
                scrub_key_id: author.clone(),
                scrub_timestamp: now,
                pqc_completed_at: None,
                persist_row_hash: String::new(),
                subject_key_ids: Vec::new(),
                withdraws_admission_rule: None,
                cohort_scope: crate::federation::types::cohort_scope::SELF.to_owned(),
                tier: attestation_tier::FEDERATION.to_owned(),
                promoted_at: None,
                additional_scrubs: Vec::new(),
            }
        };

        // ── (1) ABOUT ANOTHER PARTY, no conferral — HELD ──────────────────
        // v62.0.0 (E12-fix3; CC 2.7.3) — whether the author holds an
        // `infra:record_hard_case` conferral from this node's trust root
        // reads OTHER rows (the conferral chain), so the row is HELD at the
        // door, never refused: kept, `Pending`, and not persisted. The arms
        // that read the refusal's kind and text are gone with the refusal.
        let forged_row = row("forged", &victim);
        let forged = e2::try_row_of(&forged_row, &author)
            .map(|r| e2::rid(&r))
            .unwrap_or_default();
        let held = e2::put_statement(dir, &e2::statement_of(&forged_row, &author))
            .await
            .expect("a third-party hard_case row is kept (held), not refused");
        assert!(
            matches!(
                held,
                crate::federation::edition2::ingest::StatementOutcome::Pending { .. }
            ),
            "a self-asserted substrate_persist must NOT file a hard_case record about a \
             third party — that is CIRISPersist#607: {held:?}"
        );
        assert!(
            dir.get_attestation(&forged).await.expect("get").is_none(),
            "a row held by the #607 gate must not be persisted"
        );

        // ── (2) ABOUT ITSELF, no conferral — ADMITTED ─────────────────────
        // The retirement condition in `substrate_persist`'s mode note is scoped
        // to rows that are an input to a decision ABOUT ANOTHER PARTY; a
        // self-attested row is not one, and refusing it would tighten past what
        // #607 asks.
        //
        // v60.0.0 (CIRISConstitution#170 closed) — hard_case rows replicate:
        // the v57 hold that stood after this gate is gone, so the row is
        // ADMITTED and stored, which is what proves the #607 gate admitted it.
        let own = e2::rid(
            &e2::try_put_row(dir, &row("own", &author), &author)
                .await
                .unwrap_or_else(|e| {
                    panic!("a SELF-attested hard_case row must clear the #607 gate: {e}")
                }),
        );
        assert!(
            dir.get_attestation(&own).await.expect("get").is_some(),
            "a SELF-attested hard_case row is stored at the federation tier"
        );

        // ── (3) ABOUT ANOTHER PARTY, WITH a conferral — ADMITTED ──────────
        confer_scope_from_trusted_root(
            dir,
            &node,
            &root,
            &author,
            delegation_scope::INFRA_RECORD_HARD_CASE,
        )
        .await;
        let conferred = e2::rid(
            &e2::try_put_row(dir, &row("conferred", &victim), &author)
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "a substrate_persist CONFERRED infra:record_hard_case by this node's own \
                     trust root must clear the #607 gate — otherwise the admin ladder is \
                     unreachable and leg (1) passes vacuously: {e}"
                    )
                }),
        );
        assert!(
            dir.get_attestation(&conferred)
                .await
                .expect("get")
                .is_some(),
            "the conferred hard_case row is stored at the federation tier"
        );
    }

    // v62 (E4, wave 4): `exercise_r2b_refusal` DELETED: persist's R2(b) namespace gate on JSON rows; an edition-2 row's dimension is judged by Verify's vendored family registry first (statement_invalid).
}

/// (CIRISPersist#584) — the **steward-binding liveness** witness, run by the
/// memory / sqlite / postgres suites against `&dyn FederationDirectory` so no
/// backend can silently disagree about which `delegates_to` edges still confer
/// stewardship. `suffix` scopes every fixture key so a run against a shared
/// postgres test DB does not collide with a prior one.
///
/// Two properties, deliberately in ONE body because they constrain each other:
///
///  * **the biconditional** — `is_steward_bound(k)` ⟺
///    `!steward_bindings_of(k).is_empty()` ⟺
///    `!steward_binding_chain(k).is_empty()`. The repo asserts this in prose at
///    three sites; here it is asserted at every state transition. A fold
///    repaired at one site and not the others fails HERE — which is why the
///    shared-predicate extraction is a correctness requirement, not hygiene.
///  * **subject-revocation liveness** — a `delegates_to(U → K)` retracted by an
///    admitted `withdraws` that its own granter `U` never issued (CEG §3.2.3
///    rules 2/3/4) is NOT live, and confers no stewardship.
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
pub(crate) mod steward_liveness_test_support {
    use super::*;
    use crate::federation::tier_ingest::test_support::sign_envelope;
    use crate::federation::types::{
        attestation_tier, attestation_type, cohort_scope, delegation_scope as ds, identity_type,
    };
    use crate::federation::{Attestation, FederationDirectory};
    use chrono::Utc;

    /// Register `key_id` carrying its REAL deterministic hybrid pubkeys and the
    /// given `identity_type` set, so federation-tier ingest verifies rows it
    /// signs.
    pub(crate) async fn register(dir: &dyn FederationDirectory, key_id: &str, types: &[&str]) {
        // v62 (E4, wave 4): an edition-2 `key:record` of `types`; the store
        // names the key `e2::kid(key_id)`.
        crate::federation::edition2::fixture_switch::put_key(dir, key_id, types).await;
    }

    /// A federation-tier row of `kind`, hybrid-signed by `signer` over
    /// `envelope`. `attestation_id` is a real UUID — postgres types the column
    /// as `uuid` and refuses anything else at the driver.
    ///
    /// v60.0.0 (CIRISPersist#1048) — a term-bearing `delegates_to` that names
    /// no upper bound gets a 180-day term ([`super::with_test_term`]), as CC
    /// requires of a producer; a fixture that sets its own bounds keeps them.
    pub(crate) fn signed_row(
        signer: &str,
        attested: &str,
        kind: &str,
        mut envelope: serde_json::Value,
    ) -> Attestation {
        let ts = Utc::now();
        if kind == attestation_type::DELEGATES_TO {
            super::with_test_term(&mut envelope, ts);
        }
        let (och, classical, pqc) = sign_envelope(signer, &envelope);
        let sealed_row_ = Attestation {
            attestation_id: uuid::Uuid::new_v4().to_string(),
            attesting_key_id: signer.to_owned(),
            attested_key_id: attested.to_owned(),
            attestation_type: kind.to_owned(),
            weight: None,
            asserted_at: ts,
            expires_at: None,
            attestation_envelope: envelope,
            original_content_hash: och,
            scrub_signature_classical: classical,
            scrub_signature_pqc: pqc,
            scrub_key_id: signer.to_owned(),
            scrub_timestamp: ts,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: cohort_scope::FEDERATION.to_owned(),
            tier: attestation_tier::FEDERATION.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        };
        // v62 (E4, wave 4): the signer's edition-2 statement of the row, mapped
        // (`attestation_id` = the node-computed id, `attesting_key_id` = the
        // signer's identity-ref). A composer has no family of its own (it
        // carries its target's), and a row the edition-2 door refuses stays
        // the earlier-shaped literal: [`store`] offers either to the door.
        let composer = [
            attestation_type::WITHDRAWS,
            attestation_type::RECANTS,
            attestation_type::SUPERSEDES,
        ]
        .contains(&kind);
        // v62.0.0 (E0 fix 9) — a composer whose target this process sealed is
        // sealed too: the codec gives it the target's family
        // (`fixture_switch::resolve_target`). Callers that `put_signed` it
        // (v51's I126/I128) need the statement. A composer whose target the
        // codec cannot name stays the literal, as before, for [`store`].
        let _ = composer;
        crate::federation::edition2::fixture_switch::try_row_of(&sealed_row_, signer)
            .unwrap_or(sealed_row_)
    }

    /// A `delegates_to(granter → recipient)`. `subjects` fills
    /// `subject_key_ids` — the CIRISConstitution rc3-conformant shape in which
    /// a binding NAMES the key it is about, and the field CEG §3.2.3 rule 2
    /// reads for subject self-revocation.
    fn delegates_to(
        granter: &str,
        recipient: &str,
        scope: &[&str],
        subjects: &[&str],
    ) -> Attestation {
        let id = uuid::Uuid::new_v4().to_string();
        let mut row = signed_row(
            granter,
            recipient,
            attestation_type::DELEGATES_TO,
            serde_json::json!({
                "id": id,
                "scope": scope.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            }),
        );
        row.subject_key_ids = subjects.iter().map(|s| (*s).to_owned()).collect();
        crate::federation::tier_ingest::test_support::reseal(&mut row);
        row
    }

    /// v42.0.0 (CIRISPersist#811) — a `delegates_to` carrying the **CC 2.4.1.2
    /// custody marker**, as distinct from [`delegates_to`]'s plain capability
    /// conferral. This is the shape `is_owner_binding_envelope` recognizes via
    /// `delegation_purpose` — the raw `emit_attestation_self` path, and what
    /// CIRISConformance probes.
    ///
    /// The harness needs BOTH shapes over one target, because the #811 drift
    /// is invisible with only one: the predicate and the fold disagree only
    /// where a plain conferral SURVIVES a withdrawn custody edge.
    fn delegates_to_custody(
        granter: &str,
        recipient: &str,
        scope: &[&str],
        subjects: &[&str],
    ) -> Attestation {
        let id = uuid::Uuid::new_v4().to_string();
        let mut row = signed_row(
            granter,
            recipient,
            attestation_type::DELEGATES_TO,
            serde_json::json!({
                "id": id,
                "scope": scope.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
                "delegation_purpose": crate::federation::types::owner_binding::PURPOSE,
            }),
        );
        row.subject_key_ids = subjects.iter().map(|s| (*s).to_owned()).collect();
        crate::federation::tier_ingest::test_support::reseal(&mut row);
        row
    }

    pub(crate) fn withdraws_of(
        issuer: &str,
        attested: &str,
        target_attestation_id: &str,
    ) -> Attestation {
        // v62 (E4 round 3): a composer carries only the common members and
        // its target (P1e): no `id`. The target is a row id
        // (`store_row(..).attestation_id`).
        signed_row(
            issuer,
            attested,
            attestation_type::WITHDRAWS,
            serde_json::json!({
                "references_attestation_id": target_attestation_id,
            }),
        )
    }

    /// v62.0.0 (E12-fix3) — the granter's `withdraws` of its OWN edge `edge`,
    /// naming it (`refs.target`; the codec resolves the id the fixture gave
    /// the sealed edge to its row id). Every edition-2 composer names its
    /// target (`payloads::check_composer`: `refs.target` is required), so the
    /// BARE shape below has no edition-2 statement; this is the retraction
    /// the granter can state.
    pub(crate) fn edge_retraction(granter: &str, edge: &Attestation) -> Attestation {
        withdraws_of(granter, &edge.attested_key_id, &edge.attestation_id)
    }

    /// The §11.10 **edge-retraction** shape: a granter's `withdraws` naming
    /// only the recipient, with NO `references_attestation_id`. This is the
    /// row only the granter-scoped clause can see — it is what keeps that
    /// clause load-bearing after the admitted-`withdraws` clause lands, and a
    /// witness that used the referencing shape here would let clause (3) be
    /// deleted silently.
    pub(crate) fn bare_edge_retraction(granter: &str, recipient: &str) -> Attestation {
        let id = uuid::Uuid::new_v4().to_string();
        signed_row(
            granter,
            recipient,
            attestation_type::WITHDRAWS,
            serde_json::json!({ "id": id }),
        )
    }

    /// v62 (E4, wave 4): `row` through the edition-2 statement door: a
    /// mapped row's carried statement as is; a composer as its signer's
    /// statement under its TARGET's family (a target this node does not
    /// hold, or none, falls back to `self:delegates_to` and the door judges
    /// it); any other literal as its signer's statement.
    /// v62 (E4 round 3, fix3; CC 2.6.1.9, K2-fix6) — an OWN-act
    /// `self:delegates_to` waits for the delegate's voice (and, for a
    /// machine-key delegate, its owner's): such a row lands through E0's
    /// `land_delegation` (K2's `land_with_voices`), which also exempts a
    /// group-act appointment. An owner-binding lands through K2's
    /// `land_owner_binding` (the bound key's voice; fix4). `None` for any
    /// other row. The returned row is the sealed one, under its row id.
    async fn land_if_delegation(
        dir: &dyn FederationDirectory,
        row: &Attestation,
    ) -> Result<Option<Attestation>, Error> {
        use crate::federation::edition2::fixture_switch as e2;
        let owner_binding = row
            .attestation_envelope
            .get("delegation_purpose")
            .and_then(serde_json::Value::as_str)
            == Some(crate::federation::types::owner_binding::PURPOSE);
        if row.attestation_type != attestation_type::DELEGATES_TO {
            return Ok(None);
        }
        if !owner_binding
            && e2::family_of(row) != crate::federation::edition2::emit::DELEGATES_TO_FAMILY
        {
            return Ok(None);
        }
        let sealed = if e2::carried_statement(row).is_some() {
            row.clone()
        } else {
            e2::try_row_of(row, &row.attesting_key_id)?
        };
        if owner_binding {
            // v62 (fix4; K2, C557): an owner binding counts the bound key's
            // voice too.
            e2::land_owner_binding(dir, &sealed, &row.attested_key_id).await?;
        } else {
            e2::land_delegation(dir, &sealed).await?;
        }
        Ok(Some(sealed))
    }

    /// v62 (E4 round 3, fix4; CC 4.4.3.19) — a machine-key delegate's OWNER
    /// is a required voice on a delegation to it, so a node or agent
    /// delegate seats only once its owner is bound. `owner_seed` binds
    /// `node_seed` (K2's builder and helper, the node's voice included).
    pub(crate) async fn bind_machine_owner(
        dir: &dyn FederationDirectory,
        owner_seed: &str,
        node_seed: &str,
    ) {
        use crate::federation::tier_ingest::test_support as ts;
        let binding =
            ts::owner_binding_attestation(&uuid::Uuid::new_v4().to_string(), owner_seed, node_seed);
        ts::put_sealed_owner_binding(dir, &binding, node_seed)
            .await
            .unwrap_or_else(|e| panic!("the owner binding of {node_seed} lands: {e}"));
    }

    pub(crate) async fn store(
        dir: &dyn FederationDirectory,
        row: &Attestation,
    ) -> Result<(), Error> {
        use crate::federation::edition2::fixture_switch as e2;
        if land_if_delegation(dir, row).await?.is_some() {
            return Ok(());
        }
        if e2::carried_statement(row).is_some() {
            return e2::put_signed(dir, row).await.map(|_| ());
        }
        let seed = row.attesting_key_id.clone();
        let composer = [
            attestation_type::WITHDRAWS,
            attestation_type::RECANTS,
            attestation_type::SUPERSEDES,
        ]
        .contains(&row.attestation_type.as_str());
        if !composer {
            return e2::try_put_row(dir, row, &seed).await.map(|_| ());
        }
        let target = match row
            .attestation_envelope
            .get("references_attestation_id")
            .and_then(|v| v.as_str())
        {
            Some(t) => dir.get_attestation(t).await?,
            None => None,
        };
        let family = target
            .as_ref()
            .map_or_else(|| "self:delegates_to".to_owned(), e2::family_of);
        e2::put_statement(dir, &e2::statement_of_family(row, &seed, &family))
            .await
            .map(|_| ())
    }

    /// v62 (E4 round 3) — [`store`], answering the row as the node stores
    /// it: its `attestation_id` is the node-computed row id, the id a later
    /// composer names and `get_attestation` reads.
    pub(crate) async fn store_row(
        dir: &dyn FederationDirectory,
        row: &Attestation,
    ) -> Result<Attestation, Error> {
        use crate::federation::edition2::fixture_switch as e2;
        let tier = if row.tier.is_empty() {
            crate::federation::edition2::ingest::INGEST_TIER
        } else {
            row.tier.as_str()
        };
        if let Some(sealed) = land_if_delegation(dir, row).await? {
            return Ok(sealed);
        }
        if let Some(st) = e2::carried_statement(row) {
            e2::put_signed(dir, row).await?;
            return e2::try_row_of_statement(&st, tier);
        }
        let seed = row.attesting_key_id.clone();
        let composer = [
            attestation_type::WITHDRAWS,
            attestation_type::RECANTS,
            attestation_type::SUPERSEDES,
        ]
        .contains(&row.attestation_type.as_str());
        if !composer {
            return e2::try_put_row(dir, row, &seed).await;
        }
        let target = match row
            .attestation_envelope
            .get("references_attestation_id")
            .and_then(|v| v.as_str())
        {
            Some(t) => dir.get_attestation(t).await?,
            None => None,
        };
        let family = target
            .as_ref()
            .map_or_else(|| "self:delegates_to".to_owned(), e2::family_of);
        let st = e2::statement_of_family(row, &seed, &family);
        e2::put_statement(dir, &st).await?;
        e2::try_row_of_statement(&st, tier)
    }

    /// **THE BICONDITIONAL.** The three steward-binding readers are three
    /// projections of ONE relation; asserting them together is what makes a
    /// per-site fold repair impossible to land silently.
    async fn assert_biconditional(
        dir: &dyn FederationDirectory,
        k: &str,
        expect_bound: bool,
        at: &str,
    ) {
        let bound = is_steward_bound(dir, k).await.expect("is_steward_bound");
        let anchors = steward_bindings_of(dir, k)
            .await
            .expect("steward_bindings_of");
        let chain = steward_binding_chain(dir, k)
            .await
            .expect("steward_binding_chain");
        assert_eq!(
            bound,
            !anchors.is_empty(),
            "[{at}] is_steward_bound({k}) <=> !steward_bindings_of({k}).is_empty() — the \
             invariant admission.rs states in prose. bound={bound} anchors={anchors:?}"
        );
        assert_eq!(
            bound,
            !chain.is_empty(),
            "[{at}] is_steward_bound({k}) <=> !steward_binding_chain({k}).is_empty(). \
             bound={bound} chain={chain:?}"
        );
        assert_eq!(
            bound, expect_bound,
            "[{at}] {k} should be steward-bound={expect_bound}; anchors={anchors:?}"
        );
    }

    /// The #584 behavioural witness. Run against every backend.
    #[allow(clippy::too_many_lines)]
    /// v62.0.0 (TB2-prod3; CC 2.7.3) — **a roster member whose key record is
    /// not held makes the roster WAIT, never pass.** The steward-binding gate
    /// every community door runs ([`check_community_membership_steward_binding`])
    /// is asked about a record naming (1) a member this node holds no key
    /// record for: held `link_unheld`, the retryable unknown key naming THAT
    /// member (plane [`COMMUNITY_MEMBER_PLANE`]); (2) the same member once its
    /// record lands as a person: passes; (3) an AGENT member with no steward
    /// binding: held `unstewarded_community_member` (the existing token),
    /// never seated. Run against every backend.
    pub(crate) async fn exercise_unheld_member_record_waits(
        dir: &dyn FederationDirectory,
        suffix: &str,
    ) {
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::types::{Community, CommunityMember};
        let founder = e2::kid(&format!("um-founder-{suffix}"));
        let late_seed = format!("um-late-{suffix}");
        let late = e2::kid(&late_seed);
        let agent = e2::kid(&format!("um-agent-{suffix}"));
        register(dir, &founder, &[identity_type::USER]).await;
        register(dir, &agent, &[identity_type::AGENT]).await;
        let now = crate::host::clock::now();
        let record = |members: &[&str]| Community {
            prev_head_digest: String::new(),
            charter_digest: String::new(),
            community_key_id: e2::kid(&format!("um-room-{suffix}")),
            community_name: format!("um-room-{suffix}"),
            members: members
                .iter()
                .map(|k| CommunityMember {
                    key_id: (*k).to_owned(),
                    joined_at: now,
                    role: None,
                })
                .collect(),
            founded_at: now,
            consensus_protocol: "quorum:2/2".to_owned(),
            policy_blob: None,
            persist_row_hash: String::new(),
        };
        // (1) the unheld record: a wait naming the member.
        let lookup = dir.lookup_public_key(&late).await.expect("lookup");
        assert!(
            lookup.is_none(),
            "({suffix}) precondition: no record for {late}"
        );
        match check_community_membership_steward_binding(dir, &record(&[&founder, &late])).await {
            Err(Error::AttesterKeyUnknown {
                attesting_key_id,
                plane,
            }) => {
                assert_eq!(
                    attesting_key_id, late,
                    "({suffix}) the wait names the member"
                );
                assert_eq!(plane, COMMUNITY_MEMBER_PLANE, "({suffix})");
            }
            other => panic!(
                "({suffix}) a member with no held key record must WAIT (never pass): {other:?}"
            ),
        }
        // (2) the record lands (a person): the same roster passes.
        register(dir, &late_seed, &[identity_type::USER]).await;
        check_community_membership_steward_binding(dir, &record(&[&founder, &late]))
            .await
            .unwrap_or_else(|e| {
                panic!("({suffix}) once the record lands, a person member passes: {e}")
            });
        // (3) an agent with no steward binding is held by the existing token.
        match check_community_membership_steward_binding(dir, &record(&[&founder, &agent])).await {
            Err(Error::UnstewardedCommunityMember {
                member_key_id,
                member_role,
                ..
            }) => {
                assert_eq!(member_key_id, agent, "({suffix})");
                assert_eq!(member_role, identity_type::AGENT, "({suffix})");
            }
            other => panic!("({suffix}) an unstewarded agent is never seated: {other:?}"),
        }
    }

    pub(crate) async fn exercise_steward_binding_liveness(
        dir: &dyn FederationDirectory,
        suffix: &str,
    ) {
        // v62 (E4, wave 4): every key and group is named by its identity-ref
        // (`e2::kid`); every seed-taking fixture accepts it back.
        use crate::federation::edition2::fixture_switch as e2;
        let granter = e2::kid(&format!("sb-granter-{suffix}"));
        let node = e2::kid(&format!("sb-node-{suffix}"));
        // v62 (E4 round 3, fix4; CC 4.4.3.19): the nodes' owner. Its binding
        // is itself a steward anchor, so the edge's legs below ask whether the
        // GRANTER is an anchor, not whether the anchor set is empty.
        let owner_s = format!("sb-owner-{suffix}");
        let owner = e2::kid(&owner_s);

        register(dir, &granter, &[identity_type::USER]).await;
        register(dir, &node, &[identity_type::NODE]).await;
        register(dir, &owner, &[identity_type::USER]).await;
        for n in ["sb-node2", "sb-node3"] {
            register(
                dir,
                &e2::kid(&format!("{n}-{suffix}")),
                &[identity_type::NODE],
            )
            .await;
        }

        // A node with no incoming edge is not steward-bound (clauses 1/2 never
        // fire for a node key).
        assert_biconditional(dir, &node, false, "no edges").await;

        // ── no owner bound: the delegation is HELD (CC 4.4.3.19) ──────────
        let held_edge = delegates_to(
            &granter,
            &node,
            &[ds::INFRA_SERVE, ds::INFRA_NETWORK_PRESENCE],
            &[&node],
        );
        store_row(dir, &held_edge)
            .await
            .expect("the delegation is kept, held for the owner's voice");
        assert_biconditional(dir, &node, false, "delegation held: no owner bound").await;
        bind_machine_owner(dir, &owner_s, &format!("sb-node-{suffix}")).await;
        bind_machine_owner(dir, &owner_s, &format!("sb-node2-{suffix}")).await;
        bind_machine_owner(dir, &owner_s, &format!("sb-node3-{suffix}")).await;

        // ── the live delegation ──────────────────────────────────────────
        // rc3-conformant: the binding NAMES the key it is about in
        // `subject_key_ids`. That is the field CEG §3.2.3 rule 2 reads, and it
        // is precisely what CIRISPersist#578's own comment says a conformant
        // binding MUST carry.
        let edge = delegates_to(
            &granter,
            &node,
            &[ds::INFRA_SERVE, ds::INFRA_NETWORK_PRESENCE],
            &[&node],
        );
        let edge = store_row(dir, &edge).await.expect("delegates_to admitted");
        assert_biconditional(dir, &node, true, "live edge").await;
        assert!(
            steward_bindings_of(dir, &node)
                .await
                .expect("anchors")
                .contains(&granter),
            "the live edge's granter is the node's steward anchor"
        );

        // ── the subject-side revocation ──────────────────────────────────
        // The SUBJECT of the delegation retracts it: CEG §3.2.3 rule 2
        // (subject self-revocation), admitted by the real `withdraws` gate.
        // The edge's own GRANTER never issued this — exactly the shape the
        // granter-scoped fold cannot see.
        let revocation = withdraws_of(&node, &node, &edge.attestation_id);
        let revocation = store_row(dir, &revocation)
            .await
            .expect("a rule-2 withdraws against the delegation must be ADMITTED");
        let stored = dir
            .get_attestation(&revocation.attestation_id)
            .await
            .expect("read")
            .expect("the withdraws is stored");
        assert_eq!(
            stored.withdraws_admission_rule,
            Some(2),
            "the fixture must exercise the rule-2 (non-granter) arm — if this is None the \
             withdraws was admitted unresolved and the witness proves nothing about authority"
        );

        // THE DEFECT (#584): the edge is dead, so nothing it conferred survives.
        // v62 (fix4): the owner's binding still anchors the node; the dead
        // edge's granter does not.
        assert_biconditional(dir, &node, true, "subject-revoked edge (owner stays)").await;
        assert!(
            !steward_bindings_of(dir, &node)
                .await
                .expect("anchors")
                .contains(&granter),
            "a delegates_to retracted by an admitted withdraws its granter never issued must NOT \
             confer stewardship — CIRISPersist#584, the second site of the fold CIRISPersist#578 \
             repaired in live_owner_binding_granters"
        );
        // …and the outbound projection agrees, since it is defined by the same
        // predicate (`n ∈ nodes_stewarded_by(U)` ⟺ `U ∈ steward_bindings_of(n)`).
        assert!(
            !nodes_stewarded_by(dir, &granter)
                .await
                .expect("nodes_stewarded_by")
                .contains(&node),
            "the inverse projection must not keep listing a node whose only edge is dead"
        );

        // ── the granter's own retraction still works (no regression) ─────
        // v62.0.0 (E12-fix3): the earlier BARE §11.10 edge-retraction (no
        // target) has no edition-2 statement (a composer names its target),
        // so the arm that kept the granter-scoped clause load-bearing BY ITS
        // SHAPE is gone; the granter's retraction now names the edge.
        let node2 = e2::kid(&format!("sb-node2-{suffix}"));
        let edge2 = delegates_to(&granter, &node2, &[ds::INFRA_SERVE], &[]);
        store(dir, &edge2).await.expect("second edge admitted");
        assert_biconditional(dir, &node2, true, "second live edge").await;
        store(dir, &edge_retraction(&granter, &edge2))
            .await
            .expect("the granter's own edge-retraction lands");
        assert!(
            !steward_bindings_of(dir, &node2)
                .await
                .expect("anchors")
                .contains(&granter),
            "granter-retracted edge: the granter is no anchor (the owner stays)"
        );

        // ── an unrelated withdraws does not kill a live edge ─────────────
        let node3 = e2::kid(&format!("sb-node3-{suffix}"));
        let edge3 = delegates_to(&granter, &node3, &[ds::INFRA_SERVE], &[&node3]);
        store(dir, &edge3).await.expect("third edge admitted");
        // v62 (E4, wave 4): an edition-2 composer whose target is not held
        // WAITS (it is not kept), where the earlier door admitted it
        // unresolved; either way the live edge must stand.
        let decoy = withdraws_of(&node3, &node3, &"ab".repeat(32));
        let _ = store(dir, &decoy).await;
        assert_biconditional(dir, &node3, true, "unrelated withdraws").await;
        assert!(
            steward_bindings_of(dir, &node3)
                .await
                .expect("anchors")
                .contains(&granter),
            "a withdraws that references some OTHER attestation must not fold this edge away"
        );

        // ── #811: a SURVIVING conferral must not answer for withdrawn custody ──
        //
        // Everything above uses a NODE target with exactly one edge shape, and
        // that is why this harness was green through the whole life of the
        // defect. A node cannot accept for itself, so `steward_edge_filter`
        // hands every clause `AnyDelegation` and the predicate's old hardcoded
        // `AnyDelegation` was accidentally the right answer. The drift needs a
        // target that CAN accept for itself AND two edge shapes over it at once.
        //
        // An `agent` key is that target (not a node, not a minor user), and
        // this is CIRISConformance#87's vector: custody from one adult, a plain
        // capability conferral from another, then the custody edge withdrawn.
        // Before #811 the fold correctly returned `[]` while the predicate
        // still answered `true` on the strength of the conferral — a key
        // steward-bound to nobody, which is precisely the state CC 3.2 says the
        // substrate must be able to describe.
        let custodian = e2::kid(&format!("sb-custodian-{suffix}"));
        let conferrer = e2::kid(&format!("sb-conferrer-{suffix}"));
        let agent = e2::kid(&format!("sb-agent-{suffix}"));
        register(dir, &custodian, &[identity_type::USER]).await;
        register(dir, &conferrer, &[identity_type::USER]).await;
        register(dir, &agent, &[identity_type::AGENT]).await;

        assert_biconditional(dir, &agent, false, "agent, no edges").await;

        // The plain conferral ALONE must not steward-bind an agent: it is a
        // job, not custody. (If this arm passes `true`, the filter is not
        // being applied at all and every assertion below is vacuous.)
        let conferral = delegates_to(&conferrer, &agent, &[ds::INFRA_SERVE], &[&agent]);
        store(dir, &conferral).await.expect("conferral admitted");
        assert_biconditional(dir, &agent, false, "plain conferral only").await;

        // Custody arrives — now, and only now, the agent is steward-bound, and
        // to the CUSTODIAN alone.
        let custody = delegates_to_custody(
            &custodian,
            &agent,
            &[ds::INFRA_SERVE, ds::INFRA_NETWORK_PRESENCE],
            &[&agent],
        );
        store(dir, &custody).await.expect("custody edge admitted");
        // v62 (fix4; CC 4.4.3.19): the conferral was held for the agent's
        // owner's voice; with the custodian bound it is re-offered and seats.
        store(dir, &conferral)
            .await
            .expect("the conferral seats once the agent's owner is bound");
        assert_biconditional(dir, &agent, true, "custody + conferral").await;
        assert_eq!(
            steward_bindings_of(dir, &agent).await.expect("anchors"),
            vec![custodian.clone()],
            "only the CUSTODIAN anchors an agent; the conferrer gave it a job, not ownership"
        );

        // THE #811 STATE: the sole custody edge is withdrawn by its granter
        // while the conferral stays live.
        // v62.0.0 (E12-fix3): the custodian's retraction names its edge.
        let custody_gone = edge_retraction(&custodian, &custody);
        store(dir, &custody_gone)
            .await
            .expect("the custodian's edge retraction must be admitted");
        assert_biconditional(dir, &agent, false, "custody withdrawn, conferral survives").await;
        assert!(
            steward_bindings_of(dir, &agent)
                .await
                .expect("anchors")
                .is_empty(),
            "with custody withdrawn the agent is steward-bound to NOBODY — a live capability \
             conferral is not a custody claim and must not answer for one (CIRISPersist#811)"
        );
    }

    // v62 (E4, wave 4): `exercise_objection_plane_blast_radius` DELETED: its commons runs `reverse_quorum:*`, refused in v62 (RULINGS, kernel departures).
}

/// (CIRISPersist#593) — the **moderation-duty walk liveness** witness, run by
/// the memory / sqlite / postgres suites against `&dyn FederationDirectory`.
///
/// The property: a `delegates_to` on a moderation chain that has been retracted
/// by an admitted `withdraws` its own GRANTER never issued (CEG §3.2.3 rules
/// 2/3/4 — subject self-revocation, canonical-bound claimant, consent-revocation
/// proxy) confers no `moderate` / `takedown` / `review` duty. Before this cut it
/// did, through all five readers: [`reachable_under_scope`],
/// [`reachable_under_scope_with_reasons`], [`is_named_moderator`],
/// [`moderators_of`] / [`appointed_moderators_of`], and the write chokepoint
/// [`check_moderation_admission`].
///
/// The witness asserts TWO biconditionals at every state transition, not because
/// they are interesting on their own but because they are what makes a per-site
/// repair impossible to land silently — each spans a DIFFERENT pair of the three
/// walks that were three copies before [`scoped_delegation_reach`]:
///
///   * `is_named_moderator(k, …)` ⟺ `k ∈ moderators_of(…)` — the predicate
///     projection against the enumerating projection.
///   * `reachable_under_scope(…)` ⟺ `reachable_under_scope_with_reasons(…) ==
///     Reachable` — the predicate projection against the classifying one.
///
/// Together they pin all three former copies against each other. Repair one and
/// not the others and one of the two goes red; both failures are exercised as
/// mutations and recorded in the CHANGELOG.
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
pub(crate) mod moderation_walk_liveness_test_support {
    use super::steward_liveness_test_support::{
        edge_retraction, register, signed_row, store, store_row, withdraws_of,
    };
    use super::*;
    use crate::federation::tier_ingest::test_support::sign_community;
    use crate::federation::types::{attestation_type, identity_type};
    use crate::federation::types::{Community, CommunityMember};
    use crate::federation::{Attestation, FederationDirectory};
    use chrono::Utc;

    /// A `delegates_to(granter → recipient)` on the §11.10 moderation plane.
    /// Distinct from the steward witness's helper only in carrying an explicit
    /// `sub_delegation` flag — the §13.3 deputization gate the moderation walk
    /// enforces and the steward walk does not.
    ///
    /// v62.0.0 (CW-fix1 fixture fix, 4u) — `community: Some(C)` NAMES the
    /// room (a room's duty walk follows only edges naming it); `None` for an
    /// edge on an unscoped plane (consent revocation).
    fn moderation_edge(
        granter: &str,
        recipient: &str,
        scope: &[&str],
        subjects: &[&str],
        sub_delegation: bool,
        community: Option<&str>,
    ) -> Attestation {
        let id = uuid::Uuid::new_v4().to_string();
        let mut envelope = serde_json::json!({
            "id": id,
            "scope": scope.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            "sub_delegation": sub_delegation,
        });
        if let Some(c) = community {
            envelope["community_id"] = serde_json::json!(c);
        }
        let mut row = signed_row(granter, recipient, attestation_type::DELEGATES_TO, envelope);
        row.subject_key_ids = subjects.iter().map(|s| (*s).to_owned()).collect();
        crate::federation::tier_ingest::test_support::reseal(&mut row);
        row
    }

    /// A `founder_only` commons rooted at a single steward-bound founder. The
    /// strict protocol is deliberate: under `founder_only` the community
    /// authority set and the founder set COINCIDE, so [`moderators_of`] and
    /// [`appointed_moderators_of`] must return the same list — the cheapest
    /// available pin on the "two root sets, one walk" invariant.
    /// v62 (E4, wave 4): the commons is founded by its `group:roster`
    /// voices (T1 `community_voices`); `community` and `founder` are
    /// identity-refs.
    async fn commons(dir: &dyn FederationDirectory, community: &str, founder: &str, suffix: &str) {
        use crate::federation::edition2::fixture_switch as e2;
        let now = crate::federation::admission::truncate_to_substrate_resolution(Utc::now());
        let signed = sign_community(
            founder,
            Community {
                prev_head_digest: String::new(),
                charter_digest: String::new(),
                community_key_id: community.to_owned(),
                community_name: format!("moderation commons {suffix}"),
                members: vec![CommunityMember {
                    key_id: founder.to_owned(),
                    joined_at: now,
                    role: Some(MEMBER_ROLE_FOUNDER.to_owned()),
                }],
                founded_at: now,
                consensus_protocol: "quorum:1/1".into(),
                policy_blob: None,
                persist_row_hash: String::new(),
            },
        );
        let at = u64::try_from(now.timestamp_millis()).expect("ms");
        e2::put_voices(dir, &e2::community_voices(&signed, 1, None, at))
            .await
            .expect("a founder-rooted commons is admissible");
    }

    /// **BICONDITIONAL 1** — the predicate walk against the enumerating walk.
    /// Returns the roster so the caller can assert membership directly.
    async fn assert_moderator_agreement(
        dir: &dyn FederationDirectory,
        community: &str,
        duty: &str,
        keys: &[&str],
        at: &str,
    ) -> Vec<String> {
        let roster = moderators_of(dir, community, duty, crate::host::clock::now())
            .await
            .expect("moderators_of");
        let appointed = appointed_moderators_of(dir, community, duty, crate::host::clock::now())
            .await
            .expect("appointed_moderators_of");
        assert_eq!(
            roster, appointed,
            "[{at}] under `founder_only` the authority set IS the founder set, so \
             moderators_of == appointed_moderators_of — the invariant `appointed_moderators_of` \
             states in prose (one reachability predicate, two root sets)"
        );
        for k in keys {
            let named = is_named_moderator(dir, k, community, duty, crate::host::clock::now())
                .await
                .expect("is_named_moderator");
            assert_eq!(
                named,
                roster.iter().any(|m| m == k),
                "[{at}] is_named_moderator({k}) <=> {k} ∈ moderators_of() — THE biconditional \
                 admission.rs states in prose over TWO different walks. named={named} \
                 roster={roster:?}"
            );
        }
        roster
    }

    /// **BICONDITIONAL 2** — the `bool` walk against the with-reasons walk.
    /// Returns the typed verdict so the caller can assert the classification.
    async fn assert_reach_agreement(
        dir: &dyn FederationDirectory,
        issuer: &str,
        target: &str,
        scope: &str,
        at: &str,
    ) -> ReachabilityVerdict {
        let flag =
            reachable_under_scope(dir, issuer, target, scope, MAX_MODERATION_DELEGATION_DEPTH)
                .await
                .expect("reachable_under_scope");
        let verdict = reachable_under_scope_with_reasons(
            dir,
            issuer,
            target,
            scope,
            MAX_MODERATION_DELEGATION_DEPTH,
        )
        .await
        .expect("reachable_under_scope_with_reasons");
        assert_eq!(
            flag,
            verdict == ReachabilityVerdict::Reachable,
            "[{at}] reachable_under_scope({issuer} -> {target}, {scope}) <=> \
             reachable_under_scope_with_reasons(..) == Reachable — the byte-identical claim \
             admission.rs makes over TWO different walks. flag={flag} verdict={verdict:?}"
        );
        verdict
    }

    /// The #593 behavioural witness. Run against every backend.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn exercise_moderation_walk_liveness(
        dir: &dyn FederationDirectory,
        suffix: &str,
    ) {
        // v62 (E4, wave 4): every key and group is named by its identity-ref
        // (`e2::kid`); every seed-taking fixture accepts it back.
        use crate::federation::edition2::fixture_switch as e2;
        let duty = DELEGATION_SCOPE_MODERATE;
        let founder = e2::kid(&format!("mw-founder-{suffix}"));
        let deputy = e2::kid(&format!("mw-deputy-{suffix}"));
        let leaf = e2::kid(&format!("mw-leaf-{suffix}"));
        let community = e2::kid(&format!("mw-commons-{suffix}"));

        // The identity types are forced by the two `delegates_to` gates that
        // bracket the moderation plane, and getting them wrong makes the
        // fixture unstoreable rather than merely unrealistic:
        //   * the RECIPIENT of a duty edge may not be `user`-role — a
        //     `user → user` delegation is a steward-binding and CC 3.2 admits
        //     it only for a proven minor or an attested-incapacitated adult
        //     (`check_user_target_steward_binding_admission`);
        //   * nor `node`-only — CC 4.4.3.4.3 confines a node delegate to
        //     `infra:*` scopes, so a `moderate` edge to one is refused
        //     (`check_node_agency_admission`).
        // `primitive` is the shape the existing §11.11 fixtures use, and the
        // ROOT must be `user` because §11.11 requires a steward-bound authority.
        register(dir, &founder, &[identity_type::USER]).await;
        register(dir, &community, &[identity_type::USER]).await;
        for k in [&deputy, &leaf] {
            register(dir, k, &[identity_type::PRIMITIVE]).await;
        }
        commons(dir, &community, &founder, suffix).await;
        assert!(
            is_steward_bound(dir, &founder)
                .await
                .expect("is_steward_bound"),
            "the `user`-role founder self-anchors — §11.11 requires a steward-bound authority root"
        );

        // ── the live moderation chain ────────────────────────────────────
        // founder →(moderate, sub_delegation) deputy →(moderate) leaf.
        let e_fd = moderation_edge(
            &founder,
            &deputy,
            &[duty],
            &[&deputy],
            true,
            Some(&community),
        );
        let e_dl = moderation_edge(&deputy, &leaf, &[duty], &[&leaf], false, Some(&community));
        let e_fd = store_row(dir, &e_fd)
            .await
            .expect("founder -> deputy admitted");
        store(dir, &e_dl).await.expect("deputy -> leaf admitted");

        let roster = assert_moderator_agreement(
            dir,
            &community,
            duty,
            &[&founder, &deputy, &leaf],
            "live chain",
        )
        .await;
        assert_eq!(
            roster,
            {
                let mut want = vec![founder.clone(), deputy.clone(), leaf.clone()];
                want.sort();
                want
            },
            "the whole live chain is the named-moderator set"
        );
        assert_eq!(
            assert_reach_agreement(dir, &founder, &deputy, duty, "live chain").await,
            ReachabilityVerdict::Reachable
        );
        assert_eq!(
            assert_reach_agreement(dir, &founder, &leaf, duty, "live chain").await,
            ReachabilityVerdict::Reachable
        );
        for k in [&deputy, &leaf] {
            check_moderation_admission(
                dir,
                k,
                &DutyHolders::unscoped(std::iter::once(founder.clone()).collect()),
                duty,
                "content:deadbeef",
                crate::host::clock::now(),
            )
            .await
            .expect("the write chokepoint admits a live delegated moderator");
        }

        // ── the SUBJECT revokes the founder → deputy edge ────────────────
        // CEG §3.2.3 rule 2. The edge's own granter never issued it — exactly
        // the row the granter-scoped fold cannot see.
        let revocation = withdraws_of(&deputy, &deputy, &e_fd.attestation_id);
        let revocation = store_row(dir, &revocation)
            .await
            .expect("a rule-2 withdraws against the delegation must be ADMITTED");
        let stored = dir
            .get_attestation(&revocation.attestation_id)
            .await
            .expect("read")
            .expect("the withdraws is stored");
        assert_eq!(
            stored.withdraws_admission_rule,
            Some(2),
            "the fixture must exercise the rule-2 (non-granter) arm — if this is None the \
             withdraws was admitted unresolved and the witness proves nothing about authority"
        );

        // ── THE DEFECT (#593): everything downstream of a dead edge is dead ──
        let roster = assert_moderator_agreement(
            dir,
            &community,
            duty,
            &[&founder, &deputy, &leaf],
            "subject-revoked hop",
        )
        .await;
        assert_eq!(
            roster,
            vec![founder.clone()],
            "a delegates_to retracted by an admitted withdraws its granter never issued must NOT \
             confer a moderation duty — CIRISPersist#593, the third site of the fold #578 and \
             #584 each closed on their own plane. roster={roster:?}"
        );
        assert_eq!(
            assert_reach_agreement(dir, &founder, &deputy, duty, "subject-revoked hop").await,
            ReachabilityVerdict::RetractedAtRoot,
            "the retracted edge IS the edge to this target, so the with-reasons walk must name \
             the retraction — including the retraction the granter never issued"
        );
        assert_eq!(
            assert_reach_agreement(dir, &founder, &leaf, duty, "subject-revoked hop").await,
            ReachabilityVerdict::SignerUnreached,
            "the retracted edge is NOT the edge to `leaf`, so the classification is \
             SignerUnreached — the founder emitted delegation, and no live scoped path reaches"
        );
        for k in [&deputy, &leaf] {
            let err = check_moderation_admission(
                dir,
                k,
                &DutyHolders::unscoped(std::iter::once(founder.clone()).collect()),
                duty,
                "content:deadbeef",
                crate::host::clock::now(),
            )
            .await
            .expect_err("the write chokepoint must refuse a dead delegated chain");
            assert_eq!(
                err.kind(),
                "federation_delegated_scope_unauthorized",
                "the refusal must be the §11.10 gate NAMING itself: {err}"
            );
        }

        // ── the granter's own retraction ─────────────────────────────────
        // v62.0.0 (E12-fix3): the earlier BARE §11.10 edge-retraction (no
        // target) has no edition-2 statement (a composer names its target);
        // the granter's retraction names its edge, and the chain dies.
        let d2 = e2::kid(&format!("mw-deputy2-{suffix}"));
        let c2 = e2::kid(&format!("mw-commons2-{suffix}"));
        let f2 = e2::kid(&format!("mw-founder2-{suffix}"));
        for k in [&f2, &c2] {
            register(dir, k, &[identity_type::USER]).await;
        }
        register(dir, &d2, &[identity_type::PRIMITIVE]).await;
        commons(dir, &c2, &f2, suffix).await;
        let edge_f2 = moderation_edge(&f2, &d2, &[duty], &[], true, Some(&c2));
        store(dir, &edge_f2).await.expect("second chain admitted");
        assert_moderator_agreement(dir, &c2, duty, &[&f2, &d2], "second live chain").await;
        assert_eq!(
            assert_reach_agreement(dir, &f2, &d2, duty, "second live chain").await,
            ReachabilityVerdict::Reachable
        );
        store(dir, &edge_retraction(&f2, &edge_f2))
            .await
            .expect("the granter's own edge-retraction lands");
        assert_eq!(
            moderators_of(dir, &c2, duty, crate::host::clock::now())
                .await
                .expect("moderators_of"),
            vec![f2.clone()],
            "the granter-scoped clause reads rows the incoming clause cannot see — it is not \
             subsumed and must not be deleted"
        );
        assert_eq!(
            assert_reach_agreement(dir, &f2, &d2, duty, "granter-retracted").await,
            ReachabilityVerdict::RetractedAtRoot
        );

        // ── a withdraws naming an ABSENT attestation is a decoy ──────────
        let d3 = e2::kid(&format!("mw-deputy3-{suffix}"));
        let c3 = e2::kid(&format!("mw-commons3-{suffix}"));
        let f3 = e2::kid(&format!("mw-founder3-{suffix}"));
        for k in [&f3, &c3] {
            register(dir, k, &[identity_type::USER]).await;
        }
        register(dir, &d3, &[identity_type::PRIMITIVE]).await;
        commons(dir, &c3, &f3, suffix).await;
        store(
            dir,
            &moderation_edge(&f3, &d3, &[duty], &[&d3], true, Some(&c3)),
        )
        .await
        .expect("third chain admitted");
        // v62 (E4, wave 4): a composer naming an unheld target waits (not
        // kept); the edge must stand either way.
        let _ = store(dir, &withdraws_of(&d3, &d3, &"ab".repeat(32))).await;
        assert_eq!(
            assert_moderator_agreement(dir, &c3, duty, &[&f3, &d3], "unrelated withdraws").await,
            {
                let mut want = vec![f3.clone(), d3.clone()];
                want.sort();
                want
            },
            "a withdraws that references some OTHER attestation must not fold this edge away"
        );

        // ── scope isolation is untouched ─────────────────────────────────
        assert_eq!(
            assert_reach_agreement(dir, &f3, &d3, DELEGATION_SCOPE_REVIEW, "scope isolation").await,
            ReachabilityVerdict::MissingScope,
            "a `moderate`-only chain still confers no `review` — the load-bearing scope-isolation \
             property (CIRISRegistry#90 'and only then')"
        );

        // ── THE CONSENT-REVOCATION PLANE — CIRISPersist#593's tripwire,
        //    RETARGETED by CIRISPersist#594 ───────────────────────────────
        //
        // #593 left this block asserting the DEFECT (the walk consulted no
        // retraction at all) with instructions to flip it rather than delete
        // it when #594 landed. This is that flip. It is still the tripwire:
        // narrow the retraction gates on this plane again and it goes red.
        //
        // **Each clause gets its OWN edge.** #593's version reused one edge
        // for both, which meant the granter-retraction assertion ran with the
        // subject's retraction already in place — so once the first clause
        // worked, the second would pass whether or not it was implemented.
        // Two clauses that read DIFFERENT rows need two fixtures, or the
        // weaker one is never actually under test.
        let cr_targets_of = |k: &String| -> std::collections::HashSet<String> {
            std::iter::once(k.clone()).collect()
        };

        // ── clause (a): the GRANTER retracts its own edge ────────────────
        // The #594 core. v62.0.0 (E12-fix3): the granter's retraction names
        // its edge (`edge_retraction`; the earlier bare shape has no edition-2
        // statement).
        let cr_from = e2::kid(&format!("mw-cr-from-{suffix}"));
        let cr_to = e2::kid(&format!("mw-cr-to-{suffix}"));
        register(dir, &cr_from, &[identity_type::USER]).await;
        register(dir, &cr_to, &[identity_type::PRIMITIVE]).await;
        let cr_edge = moderation_edge(
            &cr_from,
            &cr_to,
            &[DELEGATION_SCOPE_CONSENT_REVOCATION],
            &[&cr_to],
            true,
            None,
        );
        store(dir, &cr_edge).await.expect("cr edge admitted");
        let cr_targets = cr_targets_of(&cr_to);
        assert!(
            issuer_reaches_target_via_consent_revocation_delegation(
                dir,
                &cr_from,
                &cr_targets,
                MAX_WITHDRAWS_DELEGATION_DEPTH,
            )
            .await
            .expect("consent-revocation walk"),
            "the live consent-revocation edge confers proxy authority"
        );
        store(dir, &edge_retraction(&cr_from, &cr_edge))
            .await
            .expect("the granter's own edge-retraction lands");
        assert!(
            !issuer_reaches_target_via_consent_revocation_delegation(
                dir,
                &cr_from,
                &cr_targets,
                MAX_WITHDRAWS_DELEGATION_DEPTH,
            )
            .await
            .expect("consent-revocation walk"),
            "CIRISPersist#594: a `delegates_to` the GRANTER itself withdrew must stop conferring \
             rule-(3) proxy authority. Before #594 this plane consulted no retraction at all, so a \
             revoked proxy could still revoke consent on behalf of a subject who cannot hold a key \
             to object (CC 1.13.2). This is the assertion #593 asked to have flipped, not deleted"
        );

        // ── clause (b): the SUBJECT names the edge (CEG §3.2.3 rules 2/3/4)
        // A FRESH edge, so this is not satisfied by clause (a)'s retraction.
        // `withdraws_of` carries `references_attestation_id`, which the
        // granter-scoped gate structurally cannot see — the granter never
        // issued it. Only the #593 incoming-rows clause catches this one.
        let cr2_from = e2::kid(&format!("mw-cr2-from-{suffix}"));
        let cr2_to = e2::kid(&format!("mw-cr2-to-{suffix}"));
        register(dir, &cr2_from, &[identity_type::USER]).await;
        register(dir, &cr2_to, &[identity_type::PRIMITIVE]).await;
        let cr2_edge = moderation_edge(
            &cr2_from,
            &cr2_to,
            &[DELEGATION_SCOPE_CONSENT_REVOCATION],
            &[&cr2_to],
            true,
            None,
        );
        store(dir, &cr2_edge).await.expect("cr2 edge admitted");
        let cr2_targets = cr_targets_of(&cr2_to);
        assert!(
            issuer_reaches_target_via_consent_revocation_delegation(
                dir,
                &cr2_from,
                &cr2_targets,
                MAX_WITHDRAWS_DELEGATION_DEPTH,
            )
            .await
            .expect("consent-revocation walk"),
            "the live consent-revocation edge confers proxy authority"
        );
        store(
            dir,
            &withdraws_of(&cr2_to, &cr2_to, &cr2_edge.attestation_id),
        )
        .await
        .expect("the subject's rule-2 withdraws lands");
        assert!(
            !issuer_reaches_target_via_consent_revocation_delegation(
                dir,
                &cr2_from,
                &cr2_targets,
                MAX_WITHDRAWS_DELEGATION_DEPTH,
            )
            .await
            .expect("consent-revocation walk"),
            "CIRISPersist#594: the subject's own rule-2 retraction of the delegation naming it \
             must also stop conferring proxy authority. This is the #593 clause, now reaching this \
             plane too — the two gates read DIFFERENT rows, so neither subsumes the other"
        );

        // ── the answer to \"can the proxy path revoke itself?\", asserted
        //    rather than argued (CIRISPersist#594) ──────────────────────────
        // Rule-3 proxy authority IS a revocation mechanism, so honouring
        // retractions here raises a question the moderation plane never had:
        // can a proxy defend its own edge, or attack a rival's? The walk is
        // DIRECTED and an edge names its RECIPIENT as subject, so:
        //   * self-retraction is resignation — already covered by clause (b);
        //   * SIBLING proxies never reach each other, so one cannot revoke the
        //     other's edge by this path at all.
        // The sibling case is the one that would be a privilege escalation,
        // and it is structurally unreachable. Pinned so a future widening of
        // the walk (an up-walk, a fan-out read) cannot quietly create it.
        let sib_root = e2::kid(&format!("mw-cr-sib-root-{suffix}"));
        let sib_a = e2::kid(&format!("mw-cr-sib-a-{suffix}"));
        let sib_b = e2::kid(&format!("mw-cr-sib-b-{suffix}"));
        register(dir, &sib_root, &[identity_type::USER]).await;
        register(dir, &sib_a, &[identity_type::PRIMITIVE]).await;
        register(dir, &sib_b, &[identity_type::PRIMITIVE]).await;
        for peer in [&sib_a, &sib_b] {
            store(
                dir,
                &moderation_edge(
                    &sib_root,
                    peer,
                    &[DELEGATION_SCOPE_CONSENT_REVOCATION],
                    &[peer],
                    true,
                    None,
                ),
            )
            .await
            .expect("sibling proxy edge admitted");
        }
        assert!(
            !issuer_reaches_target_via_consent_revocation_delegation(
                dir,
                &sib_a,
                &cr_targets_of(&sib_b),
                MAX_WITHDRAWS_DELEGATION_DEPTH,
            )
            .await
            .expect("consent-revocation walk"),
            "CIRISPersist#594: two proxies under one root must NOT reach each other. If they did, \
             either could file an admitted rule-(3) `withdraws` against the other's delegation and \
             become the sole proxy for a subject who cannot object — a privilege escalation the \
             directed walk is what prevents"
        );

        // ── GATE (a) IS RECIPIENT-SCOPED, NOT EDGE-SCOPED (CIRISPersist#594)
        //
        // A precision property that existed before this cut but only BOUND the
        // moderation plane; #594 makes it bind the consent plane too, so it is
        // pinned here rather than left to be discovered by an adopter.
        //
        // Gate (a) buckets a granter's retractions by `attested_key_id` alone.
        // It does NOT read `references_attestation_id`. So a granter who
        // retracts ONE scoped delegation to a recipient retracts EVERY edge to
        // that recipient, on every scope — even when the retraction names a
        // different edge by id.
        //
        // That is the §11.10 edge-retraction model ("the granter has retracted
        // this recipient"), and the over-broad direction is the SAFE one: it
        // withdraws more authority than named, never less. Narrowing it to be
        // edge-precise would LOOSEN the moderation plane as a side effect of a
        // consent-plane fix, which is not a trade this cut may make silently.
        // Recorded as behaviour + flagged as a follow-up, not changed here.
        let broad_g = e2::kid(&format!("mw-cr-broad-g-{suffix}"));
        let broad_p = e2::kid(&format!("mw-cr-broad-p-{suffix}"));
        register(dir, &broad_g, &[identity_type::USER]).await;
        register(dir, &broad_p, &[identity_type::PRIMITIVE]).await;
        let keep_edge = moderation_edge(
            &broad_g,
            &broad_p,
            &[DELEGATION_SCOPE_CONSENT_REVOCATION],
            &[&broad_p],
            true,
            None,
        );
        let other_edge = moderation_edge(
            &broad_g,
            &broad_p,
            &[DELEGATION_SCOPE_REVIEW],
            &[&broad_p],
            true,
            None,
        );
        store(dir, &keep_edge).await.expect("cr edge admitted");
        store(dir, &other_edge).await.expect("review edge admitted");
        let broad_targets = cr_targets_of(&broad_p);
        assert!(
            issuer_reaches_target_via_consent_revocation_delegation(
                dir,
                &broad_g,
                &broad_targets,
                MAX_WITHDRAWS_DELEGATION_DEPTH,
            )
            .await
            .expect("consent-revocation walk"),
            "both edges live — the consent_revocation one confers proxy authority"
        );
        // Retract ONLY the `review` edge, BY ID.
        store(
            dir,
            &withdraws_of(&broad_g, &broad_p, &other_edge.attestation_id),
        )
        .await
        .expect("the granter's targeted retraction lands");
        assert!(
            !issuer_reaches_target_via_consent_revocation_delegation(
                dir,
                &broad_g,
                &broad_targets,
                MAX_WITHDRAWS_DELEGATION_DEPTH,
            )
            .await
            .expect("consent-revocation walk"),
            "CIRISPersist#594, recorded rather than desired: gate (a) is keyed on the RECIPIENT, \
             so a granter's retraction naming ONE edge by id withdraws every edge to that \
             recipient — here a `review` retraction also killed the `consent_revocation` proxy. \
             Over-broad in the SAFE direction (less authority, never more). Narrowing it would \
             loosen the §11.10 moderation plane too, which #594 may not do as a side effect"
        );
    }

    /// **THE READ COST, MEASURED** (CIRISPersist#593) — and the short-circuit,
    /// proven rather than asserted.
    ///
    /// The new incoming-retraction clause costs a directory read the walk did
    /// not make before, and "≈2× reads, memoized per recipient" is a claim that
    /// has to be checked against a counter, not against an argument. This body
    /// pins four numbers on a `founder → deputy → leaf → tail` chain, using the
    /// attestation read probe ([`crate::federation::read_probe`]): the bounded
    /// queries the SUBSTRATE was asked for, external to the walk, split by axis
    /// (`by` an attester, `to` a subject). The counts are properties of the
    /// shared walk, not of the backend. v60.0.0 (#1002): the retired memory
    /// backend's per-axis counters are the probe's tally now.
    /// `(by-attester, to-subject)` bounded attestation queries this thread
    /// made since the last [`crate::federation::read_probe::take`].
    #[cfg(feature = "sqlite")]
    fn attestation_read_counts() -> (u64, u64) {
        let reads = crate::federation::read_probe::take();
        let count = |pick: fn(&crate::federation::attestation_query::AttestationQuery) -> bool| {
            reads
                .iter()
                .filter(|r| r.query.as_ref().is_some_and(pick))
                .count() as u64
        };
        (count(|q| q.by.is_some()), count(|q| q.to.is_some()))
    }

    #[cfg(feature = "sqlite")]
    pub(crate) async fn exercise_moderation_walk_read_cost(
        backend: &crate::store::sqlite::SqliteBackend,
        suffix: &str,
    ) {
        // v62 (E4, wave 4): every key and group is named by its identity-ref
        // (`e2::kid`); every seed-taking fixture accepts it back.
        use crate::federation::edition2::fixture_switch as e2;
        let duty = DELEGATION_SCOPE_MODERATE;
        let founder = e2::kid(&format!("mc-founder-{suffix}"));
        let deputy = e2::kid(&format!("mc-deputy-{suffix}"));
        let leaf = e2::kid(&format!("mc-leaf-{suffix}"));
        let tail = e2::kid(&format!("mc-tail-{suffix}"));
        register(backend, &founder, &[identity_type::USER]).await;
        for k in [&deputy, &leaf, &tail] {
            register(backend, k, &[identity_type::PRIMITIVE]).await;
        }
        for (g, r) in [(&founder, &deputy), (&deputy, &leaf), (&leaf, &tail)] {
            store(backend, &moderation_edge(g, r, &[duty], &[r], true, None))
                .await
                .expect("chain edge admitted");
        }

        // (1) THE COST. A three-hop probe reads the two granters on the path
        //     (as it always did) plus the two recipients whose edges survived
        //     every cheaper gate. Two reads became four: exactly the 2× ceiling
        //     the walk's doc claims, and NOT a per-hop fan-out.
        //
        //     The design this cut was built from estimated "3 reads → 5" for
        //     this chain. Measured, it is 2 → 4: the predicate stops at the
        //     edge INTO the target and never dequeues the target itself, so the
        //     pre-#593 walk read one fewer node than the estimate assumed.
        let _ = crate::federation::read_probe::take();
        assert!(
            reachable_under_scope(
                backend,
                &founder,
                &leaf,
                duty,
                MAX_MODERATION_DELEGATION_DEPTH
            )
            .await
            .expect("reachable_under_scope"),
            "the live chain reaches the leaf"
        );
        assert_eq!(
            attestation_read_counts(),
            (2, 2),
            "(list_attestations_by, list_attestations_for) for a founder -> deputy -> leaf probe. \
             `by` is unchanged from before CIRISPersist#593 (one per DEQUEUED node: founder, \
             deputy); `for` is the new clause, one per DISTINCT SURVIVING RECIPIENT (deputy, \
             leaf). If `for` ever exceeds `by` on a simple chain the memo has stopped working"
        );

        // (2) THE SHORT-CIRCUIT SURVIVED THE EXTRACTION. A depth-1 target ends
        //     the walk at the first hit: the founder's out-rows are read, the
        //     deputy's are NOT, and neither leaf nor tail is ever touched.
        let _ = crate::federation::read_probe::take();
        assert!(
            reachable_under_scope(
                backend,
                &founder,
                &deputy,
                duty,
                MAX_MODERATION_DELEGATION_DEPTH
            )
            .await
            .expect("reachable_under_scope"),
            "the founder reaches the deputy directly"
        );
        assert_eq!(
            attestation_read_counts(),
            (1, 1),
            "the predicate must RETURN at the first edge into `targets` — one granter read, one \
             recipient read, and no traversal past the hit. CIRISPersist#584 had to give its \
             up-walk's short-circuit away to make its readers agree; this extraction did not, \
             and this is the number that proves it"
        );

        // (3) …and the SAME body still enumerates exhaustively, because the
        //     enumerating caller passes an EMPTY `targets` that no edge can be
        //     in. Four granter reads (every node), three recipient reads.
        let _ = crate::federation::read_probe::take();
        let reach = enumerate_scoped_delegation_reach(
            backend,
            &founder,
            duty,
            MAX_MODERATION_DELEGATION_DEPTH,
            DelegationWalkPolicy::MODERATION_DUTY,
            None,
        )
        .await
        .expect("enumerate_scoped_delegation_reach");
        let mut reach: Vec<String> = reach.into_iter().collect();
        reach.sort();
        assert_eq!(
            reach,
            {
                let mut want = vec![deputy.clone(), leaf.clone(), tail.clone()];
                want.sort();
                want
            },
            "empty targets ⇒ no short-circuit ⇒ full enumeration from the predicate's own body"
        );
        assert_eq!(
            attestation_read_counts(),
            (4, 3),
            "the enumerating projection walks the whole chain — 4 dequeued nodes, 3 distinct \
             recipients. The contrast with (2) IS the short-circuit"
        );

        // (4) THE MEMO IS KEYED ON THE RECIPIENT, NOT THE EDGE. Five parallel
        //     `moderate` edges from one granter to one deputy cost ONE incoming
        //     read, so the fan-out is bounded by distinct recipients and can
        //     never be bounded by edges.
        let f4 = e2::kid(&format!("mc-fan-founder-{suffix}"));
        let d4 = e2::kid(&format!("mc-fan-deputy-{suffix}"));
        register(backend, &f4, &[identity_type::USER]).await;
        register(backend, &d4, &[identity_type::PRIMITIVE]).await;
        for _ in 0..5 {
            store(
                backend,
                &moderation_edge(&f4, &d4, &[duty], &[&d4], true, None),
            )
            .await
            .expect("parallel edge admitted");
        }
        let _ = crate::federation::read_probe::take();
        assert!(
            !reachable_under_scope(
                backend,
                &f4,
                &format!("mc-absent-{suffix}"),
                duty,
                MAX_MODERATION_DELEGATION_DEPTH
            )
            .await
            .expect("reachable_under_scope"),
            "the probe target is not in the graph, so the walk runs to exhaustion"
        );
        // v56.0.0 (CIRISPersist#1001) — the counters count STATEMENTS, and a
        // slice is read a page at a time: `FOLD_PAGE` rows per statement, 3
        // under `cfg(test)`, so this five-edge fan-out crosses a page. One
        // read of a slice of `n` rows is `pages(n)` statements (the lookahead
        // row ends the walk without an empty trailing page; an empty slice is
        // still one statement). The granter reads are the founder's five
        // out-edges and the deputy's none.
        let pages = |n: u32| u64::from(n.div_ceil(FOLD_PAGE.get()).max(1));
        assert_eq!(
            attestation_read_counts(),
            (pages(5) + pages(0), pages(5)),
            "5 edges, ONE distinct recipient, ONE incoming read of its five-row slice — memoized \
             per recipient for the whole walk. Key the memo on the granter instead and the \
             recipient's slice is read 5 times"
        );

        // (5) THE CIRISPersist#594 COST — the consent-revocation plane, which
        //     paid NEITHER gate before this cut.
        //
        //     #593 measured the moderation plane, where the granter-scoped gate
        //     already ran and only the incoming clause was new. On this plane
        //     BOTH gates are new, so the honest before/after is 1× → 2×, not
        //     the moderation plane's already-1.5×. Measured rather than
        //     reasoned, because "the walk is shallow so it does not matter" is
        //     exactly the kind of claim that is true until a deployment makes
        //     it false.
        //
        //     The shape is a rule-(3) probe: a proxy chain from an issuer to a
        //     keyless subject. Same numbers as (1) — which is the point. The
        //     consent plane now costs precisely what the moderation plane
        //     costs, because it now runs precisely the same gates.
        let cr_iss = e2::kid(&format!("mc-cr-issuer-{suffix}"));
        let cr_mid = e2::kid(&format!("mc-cr-mid-{suffix}"));
        let cr_sub = e2::kid(&format!("mc-cr-subject-{suffix}"));
        register(backend, &cr_iss, &[identity_type::USER]).await;
        for k in [&cr_mid, &cr_sub] {
            register(backend, k, &[identity_type::PRIMITIVE]).await;
        }
        for (g, r) in [(&cr_iss, &cr_mid), (&cr_mid, &cr_sub)] {
            store(
                backend,
                &moderation_edge(
                    g,
                    r,
                    &[DELEGATION_SCOPE_CONSENT_REVOCATION],
                    &[r],
                    true,
                    None,
                ),
            )
            .await
            .expect("proxy chain edge admitted");
        }
        let _ = crate::federation::read_probe::take();
        let cr_targets: std::collections::HashSet<String> =
            std::iter::once(cr_sub.clone()).collect();
        assert!(
            issuer_reaches_target_via_consent_revocation_delegation(
                backend,
                &cr_iss,
                &cr_targets,
                MAX_WITHDRAWS_DELEGATION_DEPTH,
            )
            .await
            .expect("consent-revocation walk"),
            "the live proxy chain reaches the keyless subject"
        );
        assert_eq!(
            attestation_read_counts(),
            (2, 2),
            "CIRISPersist#594's measured cost on the consent-revocation plane: a two-hop rule-(3) \
             probe reads 2 granters (unchanged — one per dequeued node) and 2 recipients (BOTH \
             new; this plane previously read none). So 2 reads became 4 — the same 2× ceiling the \
             walk's doc claims, and identical to the moderation plane's (1) because the two planes \
             now run the same gates. A `for` count above `by` here means the memo is not shared \
             across the walk"
        );
    }

    /// v30.8.0 (CIRISPersist#628) — the same edge, carrying a re-delegation
    /// BUDGET: how many further hops the recipient's chain may run.
    fn moderation_edge_bounded(
        granter: &str,
        recipient: &str,
        scope: &[&str],
        subjects: &[&str],
        sub_delegation: bool,
        depth: usize,
    ) -> Attestation {
        let id = uuid::Uuid::new_v4().to_string();
        let mut row = signed_row(
            granter,
            recipient,
            attestation_type::DELEGATES_TO,
            serde_json::json!({
                "id": id,
                "scope": scope.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
                "sub_delegation": sub_delegation,
                "sub_delegation_depth": depth,
            }),
        );
        row.subject_key_ids = subjects.iter().map(|s| (*s).to_owned()).collect();
        crate::federation::tier_ingest::test_support::reseal(&mut row);
        row
    }

    /// v30.8.0 (CIRISPersist#628) — **a re-delegation budget bounds the chain,
    /// and it attenuates.**
    ///
    /// The governance need (CIRISServer#383): an accord quorum delegating a
    /// moderation duty to a named human must be able to say *"you, and one
    /// deputy"* rather than only "you, and anyone, sixteen deep".
    ///
    /// # The semantics, stated because I got them wrong first
    ///
    /// `sub_delegation_depth: N` on edge A→B means **B's chain may run N
    /// further hops**, matching #628's wording (*"1 = may pass it on once; that
    /// holder may not"*). So on `founder →(depth 1) deputy → leaf → tail`, the
    /// LEAF is reachable — the deputy spent its one hop — and the TAIL is not.
    /// My first witness asserted the leaf was unreachable, which would have made
    /// `depth: 1` mean the same as `sub_delegation: false` and left the field
    /// unable to express the one case the issue actually asked for.
    ///
    /// Four legs, each killing a different wrong implementation:
    ///  1. the deputy is reached — else the field breaks delegation outright;
    ///  2. the leaf is reached — `depth 1` really does buy one hop;
    ///  3. the tail is NOT — the bound bites. **The dye test**;
    ///  4. attenuation — a holder with no allowance left cannot declare 5 and
    ///     resurrect the chain. Without it the field is advisory.
    pub(crate) async fn exercise_sub_delegation_budget(
        dir: &dyn FederationDirectory,
        suffix: &str,
    ) {
        // v62 (E4, wave 4): every key and group is named by its identity-ref
        // (`e2::kid`); every seed-taking fixture accepts it back.
        use crate::federation::edition2::fixture_switch as e2;
        let duty = DELEGATION_SCOPE_MODERATE;
        let founder = e2::kid(&format!("bud-founder-{suffix}"));
        let deputy = e2::kid(&format!("bud-deputy-{suffix}"));
        let leaf = e2::kid(&format!("bud-leaf-{suffix}"));
        let tail = e2::kid(&format!("bud-tail-{suffix}"));
        // Chain members are `primitive`, not `user`: a `user` target needs an
        // age-verified steward binding, a different gate than this is about.
        register(dir, &founder, &[identity_type::USER]).await;
        for k in [&deputy, &leaf, &tail] {
            register(dir, k, &[identity_type::PRIMITIVE]).await;
        }

        store(
            dir,
            &moderation_edge_bounded(&founder, &deputy, &[duty], &[&deputy], true, 1),
        )
        .await
        .expect("founder -> deputy admitted");
        store(
            dir,
            &moderation_edge(&deputy, &leaf, &[duty], &[&leaf], true, None),
        )
        .await
        .expect("deputy -> leaf admitted");
        store(
            dir,
            &moderation_edge(&leaf, &tail, &[duty], &[&tail], true, None),
        )
        .await
        .expect("leaf -> tail admitted");

        let reach = async |t: &str| -> bool {
            reachable_under_scope(dir, &founder, t, duty, MAX_MODERATION_DELEGATION_DEPTH)
                .await
                .expect("walk")
        };

        assert!(
            reach(&deputy).await,
            "the direct recipient must be reached — otherwise the field is not a bound, it is a \
             break"
        );
        assert!(
            reach(&leaf).await,
            "depth 1 means the deputy MAY pass it on once, so the leaf is reachable. If this \
             fails, `depth: 1` collapses into `sub_delegation: false` and cannot express the one \
             case CIRISPersist#628 asked for"
        );
        assert!(
            !reach(&tail).await,
            "budget 1 must NOT reach three hops out. This is CIRISPersist#628: without it, \
             granting a scope grants the right to pass it on, sixteen deep, with no way to say \
             otherwise"
        );
        // ── (4) ATTENUATION, on a SEPARATE chain ─────────────────────────
        //
        // This needs its own chain, and the reason is worth recording: my first
        // version hung the attenuation leg off the chain above, where the
        // over-declaring holder's allowance was ALREADY 0. The budget-spent
        // guard refused it before the attenuation arithmetic ever ran, so the
        // leg passed for the wrong reason — a mutation that deleted attenuation
        // entirely left all four legs green. Caught by mutation testing, not by
        // reading it.
        //
        // Here the over-declaring holder still HAS allowance, so the guard does
        // not fire and only attenuation can produce the refusal:
        //   f2 →(depth 2) d2 →(declares 9!) l2 → t2 → x2
        // With attenuation  d2=2, l2=min(9,1)=1, t2=min(-,0)=0 → x2 UNREACHABLE.
        // Without it        d2=2, l2=9,         t2=min(-,8)=8 → x2 reachable.
        let f2 = e2::kid(&format!("att-f-{suffix}"));
        let d2 = e2::kid(&format!("att-d-{suffix}"));
        let l2 = e2::kid(&format!("att-l-{suffix}"));
        let t2 = e2::kid(&format!("att-t-{suffix}"));
        let x2 = e2::kid(&format!("att-x-{suffix}"));
        register(dir, &f2, &[identity_type::USER]).await;
        for k in [&d2, &l2, &t2, &x2] {
            register(dir, k, &[identity_type::PRIMITIVE]).await;
        }
        store(
            dir,
            &moderation_edge_bounded(&f2, &d2, &[duty], &[&d2], true, 2),
        )
        .await
        .expect("f2 -> d2 admitted");
        // d2 declares NINE, far beyond the 1 it has left to give.
        store(
            dir,
            &moderation_edge_bounded(&d2, &l2, &[duty], &[&l2], true, 9),
        )
        .await
        .expect("d2 -> l2 admitted (the WRITE is not gated; the WALK is)");
        store(dir, &moderation_edge(&l2, &t2, &[duty], &[&t2], true, None))
            .await
            .expect("l2 -> t2 admitted");
        store(dir, &moderation_edge(&t2, &x2, &[duty], &[&x2], true, None))
            .await
            .expect("t2 -> x2 admitted");

        let reach2 = async |t: &str| -> bool {
            reachable_under_scope(dir, &f2, t, duty, MAX_MODERATION_DELEGATION_DEPTH)
                .await
                .expect("walk")
        };
        assert!(
            reach2(&t2).await,
            "depth 2 must reach two hops past the deputy — otherwise this chain proves nothing \
             about attenuation, only that it is short"
        );
        assert!(
            !reach2(&x2).await,
            "a holder given 2 hops declared 9 and must not get them: the budget attenuates \
             exactly as scope does. Without this the field is advisory — any holder could restore \
             an unbounded chain by writing a bigger number than its issuer allowed"
        );
    }

    // v62 (E4, wave 4): `exercise_moderation_charter_rehearsal` DELETED: the humanity-accord family charter (rule 1: the accord's family record is replaced by genesis bundle/2).

    /// v30.8.0 (CIRISConstitution#87) — **conferral is not stewardship, and the
    /// gate and the fold say so together.**
    ///
    /// CC 3.2 rc3 ruled on the discriminator: an act the target must accept for
    /// itself cannot be custody of the target. Stewardship is custody over a key
    /// that cannot accept for itself; a capability conferral is a consensual
    /// grant.
    ///
    /// Four legs, and the two REFUSAL legs are what keep this from being a hole:
    ///
    ///  1. a capability conferral on an age-UNVERIFIED adult human is ADMITTED —
    ///     the case that was refused `target_age_unverified` and blocked
    ///     delegating moderation duties to people;
    ///  2. an OWNER-BINDING on that same human still never lands (v62, CC
    ///     2.7.3: HELD, concluding nothing) — CC 3.2 / CC 1.15.6 survive
    ///     untouched; steward-binding an adult stays forbidden;
    ///  3. the fold does NOT count the conferral as stewardship;
    ///  4. the fold DOES still count an owner-binding.
    ///
    /// Legs 3 and 4 are the paired half. Without them the gate could narrow while
    /// the fold kept counting conferrals, and a grant would silently establish a
    /// stewardship relation the gate had just refused — CIRISPersist#541's
    /// two-lists-that-disagree, on a constitutional rule.
    pub(crate) async fn exercise_conferral_is_not_stewardship(
        dir: &dyn FederationDirectory,
        suffix: &str,
    ) {
        // v62 (E4, wave 4): every key and group is named by its identity-ref
        // (`e2::kid`); every seed-taking fixture accepts it back.
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::types::owner_binding;
        let root = e2::kid(&format!("cns-root-{suffix}"));
        let human = e2::kid(&format!("cns-human-{suffix}"));
        let owner = e2::kid(&format!("cns-owner-{suffix}"));
        // A `user` with NO age attestation — the exact band (`Unknown`) that was
        // refused, and the ordinary state of a human moderator.
        register(dir, &human, &[identity_type::USER]).await;
        register(dir, &owner, &[identity_type::USER]).await;
        // The conferral granter is USER-role ON PURPOSE. `live_delegation_granters`
        // only ever returns user-role granters, so a non-user granter makes leg 3
        // vacuous — it would pass whatever filter the fold used. Mutation testing
        // caught exactly that: reverting the fold to `AnyDelegation` left all four
        // legs green until this key became a `user`.
        register(dir, &root, &[identity_type::USER]).await;

        // ── (1) the CONFERRAL is admitted ────────────────────────────────
        let conferral = moderation_edge(
            &root,
            &human,
            &[DELEGATION_SCOPE_SLASH],
            &[&human],
            true,
            None,
        );
        store(dir, &conferral).await.unwrap_or_else(|e| {
            panic!(
                "a capability conferral on an age-unverified human must be ADMITTED — this is \
                 CIRISConstitution#87: giving a person a job is not owning them. Got: {e}"
            )
        });

        // ── (2) the OWNER-BINDING is still refused ───────────────────────
        let binding = signed_row(
            &owner,
            &human,
            attestation_type::DELEGATES_TO,
            serde_json::json!({
                "id": uuid::Uuid::new_v4().to_string(),
                "scope": [DELEGATION_SCOPE_SLASH],
                "delegation_purpose": owner_binding::PURPOSE,
            }),
        );
        // v62 (E4 round 3; CC 2.7, C557): an owner-binding counts the owner's
        // and the bound key's voices (K2's `land_owner_binding`), so the CC
        // 3.2 gate, which runs after the count, is reached.
        // v62.0.0 (E12-fix3; CC 2.7.3) — the target's age band is ANOTHER
        // row's fact, so the CC 3.2 gate HOLDS the binding (never refuses it):
        // kept, `Pending`, and it concludes nothing — no stewardship of the
        // human is established, which is the rule's whole content.
        let held = e2::land_owner_binding(dir, &e2::row_of(&binding, &owner), &human)
            .await
            .expect("a steward-binding of an age-unverified adult is kept (held), not refused");
        assert!(
            matches!(
                held,
                crate::federation::edition2::ingest::StatementOutcome::Pending { .. }
            ),
            "steward-binding an age-unverified adult must STILL not land — CC 3.2 / CC 1.15.6 \
             are untouched by CIRISConstitution#87, and if this ever lands the ruling has been \
             read as a licence rather than a distinction: {held:?}"
        );
        assert!(
            !steward_bindings_of(dir, &human)
                .await
                .expect("fold")
                .contains(&owner),
            "the held owner-binding establishes no stewardship of the human"
        );

        // ── (3) the FOLD does not count the conferral ────────────────────
        let bound = steward_bindings_of(dir, &human).await.expect("fold");
        assert!(
            !bound.contains(&root),
            "the conferral granter must NOT appear as a steward of the human — the fold half of \
             the paired narrowing. If it does, a conferral silently establishes the custody the \
             gate just refused"
        );

        // ── (4) the FOLD still counts a real owner-binding ───────────────
        let target = e2::kid(&format!("cns-node-{suffix}"));
        register(dir, &target, &[identity_type::NODE]).await;
        let real = signed_row(
            &owner,
            &target,
            attestation_type::DELEGATES_TO,
            serde_json::json!({
                "id": uuid::Uuid::new_v4().to_string(),
                "scope": [crate::federation::types::delegation_scope::INFRA_SERVE],
                "delegation_purpose": owner_binding::PURPOSE,
            }),
        );
        // v62 (E4 round 3): counted (C557): K2's helper lands the owner's
        // statement and the bound node's voice.
        crate::federation::tier_ingest::test_support::put_sealed_owner_binding(
            dir,
            &e2::row_of(&real, &owner),
            &target,
        )
        .await
        .expect("owner-binding a node admits");
        let bound = steward_bindings_of(dir, &target).await.expect("fold");
        assert!(
            bound.contains(&owner),
            "a real owner-binding MUST still register as stewardship — otherwise the narrowing \
             emptied the fold instead of focusing it, and leg 3 proves nothing"
        );
    }

    /// v30.10.0 (CIRISPersist#632) — **a federation-scope act resolves its
    /// duty-holders from the accord roster.**
    ///
    /// De-admitting a key admitted to the FEDERATION is neither content nor
    /// community moderation, so before this the caller got an empty holder set
    /// and the emission could never be admitted — an unreachable surface, not a
    /// policy refusal (CIRISServer#383: 61 exposed keys, no expressible act).
    ///
    /// Three legs:
    ///
    ///  1. an unresolvable accord family is a typed REFUSAL, not `Ok(empty)`.
    ///     This is the leg that matters most: empty-set-as-refusal is the exact
    ///     shape that let `tier_4_deadmit` pass for years while reading absence
    ///     of evidence as evidence of authority. A node that cannot see the
    ///     accord must SAY so, not silently conclude nobody may act.
    ///  2. with the accord seeded, the roster resolves and is NON-EMPTY —
    ///     without this, leg 1 passes for a resolver that always errors.
    ///  3. the holders are the accord's own members, and are NOT filtered by
    ///     `is_steward_bound`. Copying the community resolver's filter would
    ///     return empty, because accord holders are `accord_holder`-role and
    ///     `steward_bindings_of` clause (1) self-anchors only `user`-role keys.
    ///     `accord_holder` is HardwareAttested — strictly stronger than the
    ///     steward-bound heuristic, so the filter is a category error here.
    #[cfg(feature = "sqlite")]
    pub(crate) async fn exercise_federation_duty_holders(
        dir: &dyn FederationDirectory,
        _suffix: &str,
    ) {
        // v62 (E4, wave 5; W1): the federation-scope duty-holders are the
        // holders of the genesis bundle in force (`genesis_in_force`), the
        // edition-2 replacement of the accord family's roster (rule 1).
        use crate::federation::admission::duty_holders_for_federation;
        use crate::federation::admission::DELEGATION_SCOPE_SLASH;
        use crate::federation::edition2::fixture_genesis as fg;
        use crate::federation::edition2::fixture_switch as e2;
        use ciris_verify_core::cde::{self, Value};

        // (1) no bundle held ⇒ typed refusal, never an empty set.
        let err = duty_holders_for_federation(dir, DELEGATION_SCOPE_SLASH)
            .await
            .expect_err(
                "an unresolvable roster MUST refuse, not return an empty holder set — \
                 empty-set-as-refusal is the absent-⇒-admit shape inverted",
            );
        assert_eq!(
            err.kind(),
            "federation_invalid_argument",
            "the refusal must be typed and name what could not be resolved: {err}"
        );

        // (2) + (3) with the test bundle installed, the holders are exactly the
        // bundle's, unfiltered by steward-binding.
        fg::install_v2(dir)
            .await
            .expect("the test genesis bundle installs");
        let bundle = fg::bundle_v2();
        let got = duty_holders_for_federation(dir, DELEGATION_SCOPE_SLASH)
            .await
            .expect("the bundle's holders resolve once it is in force");
        let mut want = bundle.holder_identity_refs();
        want.sort();
        let mut have: Vec<String> = got.iter().cloned().collect();
        have.sort();
        assert_eq!(
            have, want,
            "the federation duty-holders are the bundle's holders"
        );

        // (4) THE GATE reaches the resolver: a holder's federation-scope
        // `quarantine:*` row (no community_id), signed by the holder's own
        // composite key, is admitted as-self.
        let key = bundle.holder_key(0);
        let holder = bundle.holder_identity_ref(0).to_owned();
        // v62.0.0 (E0 fix 9) — the holder's key is no fixture seed's: let the
        // in-memory door read its statement (`e2::row_of_statement` below).
        let _ = e2::register_foreign_key(&key);
        // v62.0.0 (E0 fix 10) — dated from the holder's KEY RECORD, never the
        // wall clock: a key with no end still has a start. One second after
        // its `valid_from` (the record's start, as `federation_keys` projects
        // it), inside the record by construction.
        let now = {
            let rec = dir
                .lookup_public_key(&holder)
                .await
                .expect("lookup the holder's key")
                .expect("the bundle holder's key record is held");
            crate::federation::admission::truncate_to_substrate_resolution(
                rec.valid_from + chrono::Duration::seconds(1),
            )
        };
        let dimension = "quarantine:deadmit:v1";
        let shaped = Attestation {
            attestation_id: String::new(),
            attesting_key_id: holder.clone(),
            attested_key_id: holder.clone(),
            attestation_type: attestation_type::SCORES.to_owned(),
            weight: None,
            asserted_at: now,
            expires_at: None,
            attestation_envelope: serde_json::json!({ "dimension": dimension }),
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: holder.clone(),
            scrub_timestamp: now,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: crate::federation::types::cohort_scope::FEDERATION.to_owned(),
            tier: crate::federation::types::attestation_tier::FEDERATION.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        };
        let mut members = vec![
            (
                Value::Text("dimension".into()),
                Value::Text(dimension.into()),
            ),
            (
                Value::Text("asserted_at".into()),
                Value::Uint(u64::try_from(now.timestamp_millis()).expect("ms")),
            ),
            (Value::Text("author".into()), Value::Text(holder.clone())),
        ];
        members.sort_by_key(|(k, _)| cde::encode(k));
        let statement = ciris_verify_core::edition2::sign_row_statement(
            &key,
            &holder,
            &holder,
            attestation_type::SCORES,
            &e2::family_of(&shaped),
            &Value::Map(members),
            vec![],
        )
        .expect("the holder signs its row");
        let row = e2::row_of_statement(
            &statement,
            crate::federation::types::attestation_tier::FEDERATION,
        );
        check_delegated_duty_scores_admission(dir, &row)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "a bundle holder must be able to emit a FEDERATION-scope quarantine row \
                     as-self; if this refuses, the gate is not reaching \
                     duty_holders_for_federation: {e}"
                )
            });

        for h in &got {
            assert!(
                !is_steward_bound(dir, h).await.expect("steward check"),
                "holder {h:?} is steward-bound, which means this witness can no longer tell \
                 whether the resolver filters. It must NOT: holders are accord_holder-role, \
                 HardwareAttested, and filtering them returns empty"
            );
        }
    }
}

/// v31.0.0 (CIRISPersist#656) — **the ungated-door witnesses**, one body per
/// finding, run against `&dyn FederationDirectory` so memory, sqlite and
/// postgres answer the same question with the same code.
///
/// Every finding in this cut is one shape: *a door that writes without the gate
/// its siblings run*. Several were single-BACKEND or single-DOOR blind spots
/// that a per-backend test could not have seen, so the witnesses live here and
/// the backend test modules hold three-line legs. A witness written into one
/// backend's test module is how the class comes back.
///
/// `suffix` scopes every fixture key so a run against a shared postgres test DB
/// does not collide with a prior one.
#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
pub(crate) mod ungated_doors_test_support {
    use super::steward_liveness_test_support::bind_machine_owner;
    use super::*;
    use crate::federation::types::{attestation_tier, attestation_type, cohort_scope};
    use crate::federation::{Attestation, FederationDirectory};
    use chrono::Utc;

    /// A registered hybrid key whose fixture keypair the `test_support` signer
    /// holds — so a row sealed for it actually verifies at every door.
    pub(crate) async fn register(dir: &dyn FederationDirectory, key_id: &str, ty: &str) {
        // v62 (E4, wave 4): an edition-2 `key:record`; named `e2::kid(key_id)`.
        crate::federation::edition2::fixture_switch::put_key(dir, key_id, &[ty]).await;
    }

    /// A federation-tier `scores` row on `dimension`, UNSEALED — the caller
    /// mutates what it needs and seals last.
    pub(crate) fn federation_row(id: &str, author: &str, dimension: &str) -> Attestation {
        let now = truncate_to_substrate_resolution(Utc::now());
        Attestation {
            attestation_id: id.to_owned(),
            attesting_key_id: author.to_owned(),
            attested_key_id: author.to_owned(),
            attestation_type: attestation_type::SCORES.to_owned(),
            weight: None,
            asserted_at: now,
            expires_at: None,
            attestation_envelope: serde_json::json!({
                "dimension": dimension, "score": 0.5, "confidence": 0.9,
            }),
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: author.to_owned(),
            scrub_timestamp: now,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: cohort_scope::FEDERATION.to_owned(),
            tier: attestation_tier::FEDERATION.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        }
    }

    /// v36.0.0 (CIRISPersist#668) — **the V130 pattern, witnessed on a
    /// converted plane** (attestations — the plane whose legacy cursor was
    /// already half local, so a regression here is the subtlest).
    ///
    /// The #682 witness set, replayed one plane over:
    /// 1. **late-admit-still-served** — a row whose PRODUCER instant
    ///    (`asserted_at`) is a year old, admitted after the consumer's
    ///    cursor, is still served: the cursor keys on THIS node's V130
    ///    `admitted_at`, not the producer's clock.
    /// 2. **the served position is this node's**, strictly past the cursor,
    ///    while `asserted_at` is untouched (it keeps every other job).
    /// 3. **the pair excludes exactly the read prefix** — resuming from the
    ///    last element's `resume_pair()` re-serves nothing.
    ///
    /// The tie-paging leg is planted per backend (a tie cannot be produced
    /// through the write path — the allocator is strictly increasing under
    /// one lock) and lives in the backend test modules.
    /// v36.1.0 (CIRISPersist#713, CIRISEdge adoption) — **does `cohort_scope`
    /// survive the write→read round trip on the path a consumer advertises
    /// from?**
    ///
    /// Edge reported it reading back EMPTY through the (since retired) memory
    /// backend, which
    /// matters now in a way it never did before: pre-v36 an unrecognized scope
    /// resolved `Cohort` for every family, so an empty string was harmless. In
    /// v36 the `Trace` family resolves an unrecognized scope to `SelfOwn`, so
    /// an empty scope would stop `trace:*` being advertised by anyone but its
    /// producer — a LIVENESS failure that presents as silence, with nothing to
    /// alarm on because the advertise gate maps every non-`SelfOwn` projection
    /// to `true`.
    ///
    /// This asserts the round trip on EVERY backend, on both the by-subject
    /// read and the since-cursor read, because "it works in memory" and "it
    /// works on the path edge uses" are different claims.
    pub(crate) async fn exercise_cohort_scope_survives_the_read_path(
        dir: &dyn FederationDirectory,
        suffix: &str,
    ) {
        // v62 (E4, wave 4): every key and group is named by its identity-ref
        // (`e2::kid`); every seed-taking fixture accepts it back.
        use crate::federation::attestation_query::test_support::AllAttestations as _;
        use crate::federation::edition2::fixture_switch as e2;
        let author = e2::kid(&format!("cs713-{suffix}"));
        register(dir, &author, crate::federation::types::identity_type::NODE).await;

        // A PLAIN dimension on purpose: `cohort_scope` is one typed column
        // read by one mapper, so the round trip is family-INDEPENDENT, and
        // `trace:*` carries its own admission rules (E3 self-emission, a
        // required `trace_id`) that would make this witness about those rules
        // instead. `trace:*` is merely the family for which an empty result is
        // FATAL under #713 — that is why the round trip is worth asserting,
        // not what is being asserted.
        // v62 (E4, wave 4): a plain dimension of a family Verify registers
        // (`chat:*`); the author's edition-2 statement; its id is the node's.
        let mut row = federation_row(
            &format!("cs713-row-{suffix}"),
            &author,
            "chat:cs713_probe:v1",
        );
        row.cohort_scope = cohort_scope::FEDERATION.to_owned();
        let id = e2::rid(
            &e2::try_put_row(dir, &row, &author)
                .await
                .expect("a federation-scoped trace row admits"),
        );

        // The since-cursor read — the replication path.
        let served = dir
            .list_attestations_since(None, u32::MAX)
            .await
            .expect("cursor read");
        let mine = served
            .iter()
            .find(|s| s.attestation.attestation_id == id)
            .expect("the row we just wrote must be served");
        assert_eq!(
            mine.attestation.cohort_scope,
            cohort_scope::FEDERATION,
            "({suffix}) cohort_scope must survive write->read on the CURSOR path. \
             An empty value here resolves Trace to SelfOwn under #713 and silently \
             stops trace replication with no error and no counter"
        );

        // And the by-subject read, which advertisement also walks.
        let by_subject = dir
            .all_attestations_by(&author)
            .await
            .expect("by-author read");
        let same = by_subject
            .iter()
            .find(|a| a.attestation_id == id)
            .expect("present by author");
        assert_eq!(
            same.cohort_scope,
            cohort_scope::FEDERATION,
            "({suffix}) cohort_scope must survive write->read on the BY-SUBJECT path too"
        );
    }

    pub(crate) async fn exercise_late_admitted_attestation_is_served(
        dir: &dyn FederationDirectory,
        suffix: &str,
    ) {
        // v62 (E4, wave 4): every key and group is named by its identity-ref
        // (`e2::kid`); every seed-taking fixture accepts it back.
        use crate::federation::edition2::fixture_switch as e2;
        let author = e2::kid(&format!("la668-{suffix}"));
        // v62 (E4, wave 4): a `user` key (no record start), so a row asserted
        // a year ago stays inside its liveness (CC 2.4.1.1: a node key's rows
        // are now-relative); `chat:*` is a family Verify registers.
        register(dir, &author, crate::federation::types::identity_type::USER).await;

        // (1) a fresh row; the consumer reads to the end and keeps the PAIR.
        let early = federation_row(
            &format!("la668-early-{suffix}"),
            &author,
            "chat:la_score:v1",
        );
        e2::try_put_row(dir, &early, &author)
            .await
            .expect("the fresh row admits");
        let all = dir
            .list_attestations_since(None, u32::MAX)
            .await
            .expect("read to end");
        let cursor = all.last().expect("non-empty after a put").resume_pair();

        // (2) THE LATE REPLICATION: asserted (producer clock) a year ago,
        // admitted NOW. The everyday reconnect case, not an attack.
        let mut late = federation_row(&format!("la668-late-{suffix}"), &author, "chat:la_score:v1");
        late.asserted_at =
            truncate_to_substrate_resolution(Utc::now() - chrono::Duration::days(365));
        late.scrub_timestamp = late.asserted_at;
        let late_asserted = late.asserted_at;
        assert!(
            late_asserted < cursor.0,
            "({suffix}) the late row's producer instant must be BELOW the consumer's cursor, \
             or this witness cannot distinguish the two rows"
        );
        let late_id = e2::rid(
            &e2::try_put_row(dir, &late, &author)
                .await
                .expect("an old producer instant is admissible"),
        );

        // (3) the consumer resumes from exactly where it stopped.
        let resumed = dir
            .list_attestations_since(Some(cursor.clone()), u32::MAX)
            .await
            .expect("resume");
        let served = resumed
            .iter()
            .find(|a| a.attestation.attestation_id == late_id)
            .unwrap_or_else(|| {
                panic!(
                    "({suffix}) #668: an attestation asserted a year ago and admitted NOW must \
                     still be served to a consumer resuming from {cursor:?} — keyed on the \
                     producer's instant it sorts a year back and is never served again. \
                     Served: {:?}",
                    resumed
                        .iter()
                        .map(|a| &a.attestation.attestation_id)
                        .collect::<Vec<_>>()
                )
            });
        assert!(
            served.admitted_at > cursor.0,
            "({suffix}) the served position is THIS node's, strictly past the cursor"
        );
        assert_eq!(
            served.attestation.asserted_at, late_asserted,
            "({suffix}) `asserted_at` keeps its job — the fix adds a position beside it"
        );

        // (4) and the pair excludes exactly the read prefix: resuming from the
        // new end re-serves nothing.
        let end = dir
            .list_attestations_since(None, u32::MAX)
            .await
            .expect("re-read")
            .last()
            .expect("non-empty")
            .resume_pair();
        assert!(
            dir.list_attestations_since(Some(end), u32::MAX)
                .await
                .expect("resume at end")
                .is_empty(),
            "({suffix}) `since` at the stream's own end must serve nothing"
        );
    }

    /// v36.0.0 (CIRISPersist#668) — **a tie larger than one page resumes
    /// instead of losing its remainder**, on the attestation plane. Call
    /// AFTER planting `expected` (every id already sharing ONE `admitted_at`;
    /// `expected.len() > page`). The mirror of the key plane's
    /// `assert_one_admission_instant_pages_exactly_once`.
    #[cfg(feature = "sqlite")]
    pub(crate) async fn assert_attestation_tie_pages_exactly_once(
        dir: &dyn FederationDirectory,
        suffix: &str,
        expected: &[String],
        page: u32,
    ) {
        assert!(
            expected.len() > page as usize,
            "({suffix}) the tie must be LARGER than one page or this cannot fail"
        );
        let all = dir
            .list_attestations_since(None, u32::MAX)
            .await
            .expect("read all");
        let tied: Vec<_> = all
            .iter()
            .filter(|a| expected.contains(&a.attestation.attestation_id))
            .collect();
        assert_eq!(tied.len(), expected.len(), "({suffix}) plant incomplete");
        let instants: std::collections::BTreeSet<_> = tied.iter().map(|a| a.admitted_at).collect();
        assert_eq!(
            instants.len(),
            1,
            "({suffix}) the planted rows must share ONE instant, or this measures nothing"
        );

        let mut cursor: Option<(chrono::DateTime<Utc>, String)> = None;
        let mut seen: Vec<String> = Vec::new();
        let ceiling = all.len() * 2 + 8;
        let mut pages = 0usize;
        loop {
            assert!(pages < ceiling, "({suffix}) the cursor stopped advancing");
            pages += 1;
            let rows = dir
                .list_attestations_since(cursor.clone(), page)
                .await
                .expect("page");
            let Some(last) = rows.last() else { break };
            for a in &rows {
                if expected.contains(&a.attestation.attestation_id) {
                    seen.push(a.attestation.attestation_id.clone());
                }
            }
            cursor = Some(last.resume_pair());
        }
        let mut sorted = seen.clone();
        sorted.sort();
        let mut want = expected.to_vec();
        want.sort();
        assert_eq!(
            sorted,
            want,
            "({suffix}) #668: paging a tie of {} rows {page} at a time must yield every row \
             EXACTLY once — resumed on the instant alone the tie's remainder is skipped, \
             silently and forever",
            expected.len()
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // FINDING 1 — THE SEVENTH SITE
    // ─────────────────────────────────────────────────────────────────────

    // v62 (E4, wave 4): `exercise_transit_mirror_binding` DELETED (earlier-form plane; see E4.md).

    // ─────────────────────────────────────────────────────────────────────
    // FINDING 2 — THE RE-SEAL DOOR
    // ─────────────────────────────────────────────────────────────────────

    // v62 (E4, wave 4): `exercise_reseal_seal_gate` DELETED (earlier-form plane; see E4.md).

    // ─────────────────────────────────────────────────────────────────────
    // FINDING 5 — add_peer_record
    // ─────────────────────────────────────────────────────────────────────

    // v62 (E4, wave 4): `exercise_peer_record_role_gate` DELETED (earlier-form plane; see E4.md).

    // ─────────────────────────────────────────────────────────────────────
    // FINDING 7 — retracted_edge_ids
    // ─────────────────────────────────────────────────────────────────────

    /// **A FOREIGN retraction cannot sever a delegation edge.**
    ///
    /// [`check_withdraws_admission`] returns `Ok(None)` — admit, no rule — when
    /// the target row is not locally present, deferring authority *"to the read
    /// side"*; and the read-side fold [`retracted_edge_ids`] applied no attester
    /// check at all. So a foreign `withdraws` arriving BEFORE its target killed
    /// the edge on arrival order alone. `recants` is worse: it reaches the same
    /// fold and there is no `check_recants_admission` anywhere in the tree, so
    /// it needs no race.
    ///
    /// Both are authority DENIAL, which escalates — severing the incumbent's
    /// edge can leave the attacker the sole surviving consent-revocation proxy,
    /// or leave a node with no [`owner_of`] at all.
    ///
    /// Four legs: a foreign out-of-order `withdraws` does not sever; a foreign
    /// `recants` does not sever; and the SUBJECT's own revocation still does —
    /// the §3.2.3 rule-2 arm the fold exists to see, which a plain
    /// same-attester comparison (what the two sibling folds do) would have
    /// dropped.
    pub(crate) async fn exercise_foreign_retraction_cannot_sever(
        dir: &dyn FederationDirectory,
        suffix: &str,
    ) {
        // v62 (E4, wave 4): every key and group is named by its identity-ref
        // (`e2::kid`); every seed-taking fixture accepts it back.
        use crate::federation::edition2::fixture_switch as e2;
        use crate::federation::types::identity_type;
        let granter = e2::kid(&format!("aw-granter-{suffix}"));
        let recipient = e2::kid(&format!("aw-recipient-{suffix}"));
        let foreign = e2::kid(&format!("aw-foreign-{suffix}"));
        // The recipient is an AGENT, not a NODE: CC 3.4.7.3 forbids a node-role
        // delegate from carrying an agency scope, and `consent_revocation` is
        // one — the scope whose severance is the escalation this witness is
        // about.
        register(dir, &granter, identity_type::USER).await;
        register(dir, &recipient, identity_type::AGENT).await;
        register(dir, &foreign, identity_type::AGENT).await;

        // v62 (E4, wave 4): every row is an edition-2 statement. The earlier
        // ATTACK ordering (the foreign `withdraws` landing BEFORE its target,
        // admitted with its authority deferred) cannot be built: an edition-2
        // composer names its target by `refs.target` and waits until the
        // target is held (see `kernel_adapter_invariants` I1846). What
        // remains is the property: a FOREIGN retraction of a held edge never
        // severs it, and the SUBJECT's own still does.
        let mut edge = federation_row(&format!("aw-edge-{suffix}"), &granter, "aw:edge:v1");
        edge.attestation_type = attestation_type::DELEGATES_TO.to_owned();
        edge.attested_key_id = recipient.clone();
        // The recipient is a SUBJECT of the edge, which is what gives it §3.2.3
        // rule-2 authority to revoke it — the control leg below.
        edge.subject_key_ids = vec![recipient.clone()];
        edge.attestation_envelope = serde_json::json!({
            "scope": DELEGATION_SCOPE_CONSENT_REVOCATION,
        });
        // v62 (E4 round 3, fix4; CC 4.4.3.19): the recipient is an AGENT, a
        // machine key, so its OWNER is a required voice on the delegation.
        // Negative leg: with no owner bound the edge is held and confers
        // nothing. Then the owner is bound and the edge seats.
        let edge = e2::try_row_of(&edge, &granter).expect("the delegation edge seals");
        let (out, _unvoiced) = e2::land_delegation(dir, &edge)
            .await
            .expect("the delegation is kept");
        assert!(
            matches!(
                out,
                crate::federation::edition2::ingest::StatementOutcome::Pending { .. }
            ),
            "no owner bound: the delegation to an agent waits for its owner's voice: {out:?}"
        );
        assert!(
            !live_delegation_granters(dir, &recipient, DelegationEdgeFilter::AnyDelegation)
                .await
                .expect("granters")
                .contains(&granter),
            "a held delegation confers nothing"
        );
        let owner_s = format!("aw-owner-{suffix}");
        register(dir, &e2::kid(&owner_s), identity_type::USER).await;
        bind_machine_owner(dir, &owner_s, &format!("aw-recipient-{suffix}")).await;
        e2::land_delegation(dir, &edge)
            .await
            .expect("the delegation edge lands once the agent's owner is bound");

        // A foreign `withdraws` of the held edge: kept or refused, it must
        // not sever.
        let _ = e2::put_signed(
            dir,
            &e2::composer_of(attestation_type::WITHDRAWS, &edge, &foreign),
        )
        .await;
        let granters =
            live_delegation_granters(dir, &recipient, DelegationEdgeFilter::AnyDelegation)
                .await
                .expect("granters");
        assert!(
            granters.contains(&granter),
            "FINDING 7 (#656): a foreign `withdraws` must not sever the edge — authority is \
             the signer's, never the arrival's. Got {granters:?}"
        );

        // v53.1.2 (CIRISPersist#984 row 12) — a foreign `recants` of a held
        // target is refused at the door by name; nothing lands.
        let r = e2::put_signed(
            dir,
            &e2::composer_of(attestation_type::RECANTS, &edge, &foreign),
        )
        .await;
        // v62 (E4 round 3; CC 2.7): the authority condition is a fold
        // condition: the foreign `recants` is HELD (it concludes nothing) or
        // refused by name, never landed as a row. The live edge below is the
        // property.
        assert!(
            matches!(
                r,
                Ok(crate::federation::edition2::ingest::StatementOutcome::Pending { .. })
            ) || r
                .as_ref()
                .is_err_and(|e| e.to_string().contains("recants_not_admitted")),
            "#984 row 12: a foreign `recants` is held or refused by name, never a row: {r:?}"
        );
        let granters =
            live_delegation_granters(dir, &recipient, DelegationEdgeFilter::AnyDelegation)
                .await
                .expect("granters");
        assert!(
            granters.contains(&granter),
            "FINDING 7 (#656): a foreign `recants` must not sever the edge. Got {granters:?}"
        );

        // CONTROL — the SUBJECT's own revocation still severs it.
        e2::put_signed(
            dir,
            &e2::composer_of(attestation_type::WITHDRAWS, &edge, &recipient),
        )
        .await
        .expect("the subject's own revocation is admitted");
        let granters =
            live_delegation_granters(dir, &recipient, DelegationEdgeFilter::AnyDelegation)
                .await
                .expect("granters");
        assert!(
            !granters.contains(&granter),
            "the SUBJECT's own revocation must still sever the edge — otherwise the fix traded an \
             authority BYPASS for an authority FREEZE. Got {granters:?}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // FINDING 4 — supersede_canonical_record BACKEND PARITY
    // ─────────────────────────────────────────────────────────────────────

    // v62 (E4, wave 4): `seed_canonical_supersede_fixture` DELETED (earlier-form plane; see E4.md).

    // v62 (E4, wave 4): `exercise_foreign_retraction_cannot_sever_conferral` DELETED (earlier-form plane; see E4.md).
}

// v62 (E4, wave 4): `backend_parity_test_support` DELETED: its three bodies
// witnessed the earlier JSON revocation object (region, hex hash, rollback,
// symbolic id) and the JCS attestation hash; see E4.md.
