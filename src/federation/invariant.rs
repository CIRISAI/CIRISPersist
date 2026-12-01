//! (CIRISPersist#519 item 3) — the **invariant-registry admission
//! enforcement + consistency witness**.
//!
//! The vendored manifest (`namespace_supersets.json`, see
//! [`super::namespace::supersets`]) carries an `invariant_registry`: 104
//! CC-3.1 families → 571 constitutional invariants, each a
//! `{rule, cc_ref, quote, primitive_constraint}` tuple produced by a
//! constitution-grounded semantic walk. **Most of these invariants are
//! consumer-applied** — scorer aggregation rules (median-not-mean,
//! never-sole-evidence, aggregate-forbidden), witness-diversity math,
//! consumer re-checks. Persist's admission gate never sees a composer's
//! aggregation step, so it cannot enforce those, and this module does not
//! pretend to.
//!
//! This module's job is narrower and two-part:
//!
//! 1. **The typed reader** ([`invariants_for`]) + a heuristic classifier
//!    ([`admission_enforceable`]) that surfaces the CANDIDATE subset of
//!    invariants shaped like something persist's admission gate — not a
//!    downstream composer — could plausibly check: a reserved-identity-type
//!    emitter rule, an attester-must-not-equal-attested self-emission ban, a
//!    closed/exhaustive vocabulary check.
//! 2. **The consistency witness**
//!    ([`tests::manifest_reserved_invariants_match_persist_admission`]) — the
//!    highest-value deliverable here. Persist already hardcodes a
//!    substantial reserved-prefix admission surface
//!    ([`super::admission::default_reserved_prefix_rules`] +
//!    the `accord:`/`hard_case:` special cases inside
//!    [`super::admission::check_reserved_prefix_admission`]). This witness
//!    *executes* that real gate against every family the manifest declares
//!    reserved-to-an-identity-type and asserts the code enforces the SAME
//!    reservation — so the vendored governance record and the hardcoded
//!    admission code cannot silently drift apart, in EITHER direction (a
//!    manifest reservation with no matching code, or code that reserves a
//!    family the manifest says is open, both fail the build).
//!
//! # What this cut newly enforces (honest accounting)
//!
//! Cross-referencing all 104 families against persist's existing admission
//! surface found that **every identity-type-reserved family the manifest
//! declares is already enforced** — `accord:*` (accord_holder), the four
//! `substrate-self-report` families (`audit_chain:` / `corpus_health:` /
//! `identity_continuity:` / `federation_directory:` → substrate_persist),
//! `hard_case:{kind}` (substrate_persist), `capacity_assurance:*` and
//! `transparency_log:cosigned:*` (witness), and all six
//! `detection:*` leaves (lenscore_detector) — see
//! [`tests::manifest_reserved_invariants_match_persist_admission`] for the
//! executed proof. **That witness is this cut's primary value**: no new
//! identity-type gate was invented, because none was missing.
//!
//! One genuine, narrowly-scoped gap DID surface: the manifest's own
//! `health:liveness:{version}` family walk names an unenforced self-emission
//! ban — *"witness_relation MUST be external - a service never attests its
//! own liveness under this family"* (CC 3.1.9.4 / CC 3.4.3) — and its
//! `placement_fields_required` entry literally proposes the fix: *"admission.rs
//! #check_reserved_prefix_admission - add a health:liveness: arm rejecting
//! attester==attested (mirrors existing capacity/age arms; absent today)"*.
//! [`enforce_admission_invariants`] adds exactly that one arm, mirroring
//! [`super::admission::Error::CapacitySelfEmissionRejected`] /
//! [`super::admission::Error::AgeAssuranceSelfEmissionRejected`]'s existing
//! attester==attested shape (reusing [`super::admission::Error::DimensionRejected`]
//! with a new reason token rather than a new `Error` variant — the
//! `pyo3.rs` FFI boundary matches `Error::DimensionRejected { .. }` by
//! shape, so a new *reason* token needs no FFI-side change; a new `Error`
//! variant would).
//!
//! # Explicitly consumer-owned (documented, NOT built here)
//!
//! - **`testimonial_witness:{kind}`'s "never sole evidence for slashing"** —
//!   the exemplar CIRISPersist#519 item 3 names as consumer-side: persist's
//!   admission gate stores one row at a time and never sees the aggregation
//!   step a `slashing:*` composer runs across many attestations, so it
//!   cannot enforce a NEVER-ALONE property. Same reasoning excludes
//!   `ratchet:flag:*` / `hard_case:*`'s "never sole input to slashing"
//!   invariants, and every median-vs-mean / aggregate-forbidden /
//!   aggregate-required composition rule across the 104 families.
//! - **Witness-diversity / corroboration math** (`witness_diversity:*`,
//!   `moderation_track_record:*`) — a fold over MULTIPLE rows a composer
//!   reads back, not a single-row admission predicate.
//! - **`capacity_assurance:*`'s panel-M-of-N / reversible-exclusion /
//!   apophatic-floor / auto-lapse invariants** — real admission-shaped rules,
//!   but already substrate-enforced by a DIFFERENT, pre-existing gate
//!   ([`super::admission::check_adult_incapacity_binding`]'s
//!   `attester_conflicted` / `capacity_reversible_not_excluded` checks), not
//!   this module — see the consistency witness for how the identity-type
//!   HALF of that family's reservation (witness-only emission) cross-checks
//!   against [`super::admission::default_reserved_prefix_rules`].
//! - **`delivery:{class}` / `peer_reachability:{network}`** — the manifest
//!   marks these `identity_type=substrate_edge`-reserved, but `substrate_edge`
//!   is not a registered [`super::types::identity_type`] constant anywhere in
//!   persist (these are CIRISEdge-owned families per the manifest's
//!   `owning_repo`, and the manifest's own text flags the gate as
//!   "currently UNIMPLEMENTED... verified" / "gate absent in code" — a
//!   known, already-declared gap, not something this cut invents a fake
//!   enforcement for).
//! - **`system:*` / `content_rating:*` / `content_class:*` / `cw_class:*` /
//!   `age_assurance:*`** — persist DOES reserve these (CEG 0.2/0.3 §7.x,
//!   [`super::admission::default_reserved_prefix_rules`]), but they are
//!   CEG-defined, not CC-Constitution-defined, so they are absent from this
//!   CC-grounded `invariant_registry` entirely (confirmed: neither the 104
//!   `invariant_registry` families nor the 95
//!   [`super::namespace::registry`] families name them). Nothing to
//!   cross-check — the manifest is silent about them by construction, not by
//!   omission.

use super::namespace::supersets;
use super::Error;
use serde::Deserialize;

/// One family's invariant entry — the typed mirror of an
/// `invariant_registry[family][i]` element.
#[derive(Debug, Clone, Deserialize)]
pub struct FamilyInvariant {
    /// The constitutional rule, in prose.
    pub rule: String,
    /// The CC section(s) grounding the rule (e.g. `"CC 3.4.1 / CC 4.2.1.3"`).
    pub cc_ref: String,
    /// A verbatim quote from the Constitution, when the walk recorded one.
    /// Empty string when absent (the manifest omits the key entirely for
    /// many entries; `#[serde(default)]` normalizes that to `""`).
    #[serde(default)]
    pub quote: String,
    /// The machine-checkable shape the rule reduces to — the field this
    /// module's classifier and the consistency witness both read.
    pub primitive_constraint: String,
}

/// The [`FamilyInvariant`]s the manifest records for `family_prefix` (the
/// literal `invariant_registry` key, e.g. `"accord:*"`,
/// `"capacity:composite"`, `"health:liveness:{version}"`) — an exact-key
/// lookup into [`supersets::invariant_registry`]. Returns `[]` for a family
/// not in the vendored cut (unknown family, or a typo — the same "absent
/// means empty, not an error" convention
/// [`supersets::field_processor_matrix`] readers use).
pub fn invariants_for(family_prefix: &str) -> Vec<FamilyInvariant> {
    supersets::invariant_registry()
        .get(family_prefix)
        .and_then(|v| serde_json::from_value::<Vec<FamilyInvariant>>(v.clone()).ok())
        .unwrap_or_default()
}

/// Keyword vocabulary [`admission_enforceable`] scans `primitive_constraint`
/// for, case-insensitively. Chosen because each keyword is how the manifest's
/// semantic walk phrases an admission-SHAPED constraint: `"reserved"` /
/// `"identity_type"` (a reserved-prefix emitter rule), `"attester"` / `"self"`
/// (an attester==attested self-emission ban), `"closed"` / `"exhaustive"` (a
/// closed-vocabulary / exhaustive-match structural check).
const ADMISSION_ENFORCEABLE_KEYWORDS: &[&str] = &[
    "reserved",
    "identity_type",
    "attester",
    "self",
    "closed",
    "exhaustive",
];

/// Does `inv`'s `primitive_constraint` look admission-time
/// persist-enforceable?
///
/// **This is a deliberately OVER-INCLUSIVE candidate heuristic, not a final
/// enforcement decision.** A plain keyword OR-match cannot tell
/// *"self-emission FORBIDDEN"* (an admission-time ban) apart from
/// *"self-emission ALLOWED; never apply attesting!=attested enforcement"*
/// (an explicit DO-NOT-ENFORCE signal that also contains "self") — both hit
/// the `"self"` keyword. Real families in the vendored manifest exhibit both
/// phrasings (contrast `capacity:core_identity`'s "FORBIDDEN self-attestation"
/// with `conscience:coherence`'s "self-emission ALLOWED/expected; never
/// apply attesting!=attested enforcement" — the classifier flags BOTH as
/// candidates). Turning a candidate flag into an actual admission gate
/// requires reading the invariant's prose and cross-checking persist's
/// existing gates by hand — exactly what the module doc's "what this cut
/// newly enforces" section and the consistency witness below do for the
/// families that turned out to matter. Use this function to FIND invariants
/// worth that manual read, never to auto-wire enforcement from the boolean
/// alone.
pub fn admission_enforceable(inv: &FamilyInvariant) -> bool {
    let pc = inv.primitive_constraint.to_ascii_lowercase();
    ADMISSION_ENFORCEABLE_KEYWORDS
        .iter()
        .any(|kw| pc.contains(kw))
}

/// Family-prefixes whose `invariant_registry` entry demands an
/// attester-must-not-equal-attested admission rule that, as of this cut, NO
/// EXISTING persist gate enforces (verified by direct read of
/// [`super::admission::check_reserved_prefix_admission`] /
/// [`super::admission::default_reserved_prefix_rules`] — see the module doc's
/// "what this cut newly enforces"). Each entry is a literal `attestation_type`
/// prefix (matched via `starts_with`, mirroring
/// [`super::admission::ReservedPrefixRule::pattern_prefix`]'s match
/// semantics).
///
/// Exactly one entry today: `health:liveness:{version}`'s "witness_relation
/// MUST be external - a service never attests its own liveness under this
/// family" (CC 3.1.9.4 / CC 3.4.3), which the manifest's own
/// `placement_fields_required` names as the proposed fix for a documented,
/// currently-unenforced gap. Extending this list is a deliberate per-family
/// decision (add the prefix here, add a fail-closed witness in
/// [`tests`] mirroring [`tests::health_liveness_self_emission_rejected`]) —
/// never something [`admission_enforceable`]'s heuristic drives
/// automatically.
/// `pub` since v26 (#519): [`crate::federation::family_rules`] derives the
/// family-rule inventory from this list at ITS source, so a family whose
/// self-emission ban lives only here cannot be invisible to the inventory.
pub const NEWLY_ENFORCED_SELF_EMISSION_PREFIXES: &[&str] = &["health:liveness:"];

/// The reason token [`enforce_admission_invariants`] rejects under, carried
/// on [`Error::DimensionRejected`]'s `reason` field. Not a
/// [`super::admission::DimensionRejectionReason`] variant — that enum's
/// `as_str()` values are for gate-shape rejections `DimensionAdmissionPolicy`
/// itself defines; this is a distinct, invariant-registry-attributed reason
/// so a caller inspecting the string can tell the two provenances apart.
pub const INVARIANT_SELF_EMISSION_REASON: &str = "invariant_registry_self_emission_forbidden";

/// The admission-time enforcement half of this cut: apply the
/// [`NEWLY_ENFORCED_SELF_EMISSION_PREFIXES`] self-emission ban(s) for the
/// row's family. Called from
/// [`super::admission::check_reserved_prefix_admission`] — the SAME
/// chokepoint every backend's `put_attestation` already runs
/// (`check_reserved_prefix_admission` is backend-symmetric across memory /
/// sqlite / postgres), so this rides that existing wiring rather than adding
/// a second call site.
///
/// `dimension` is the row's FAMILY token,
/// [`row_type::claim_token`](super::row_type::claim_token): the envelope
/// `dimension` of a `scores` row, else its `attestation_type`. v61.1.0
/// (CIRISPersist#1174 item 1) — it was the `attestation_type` alone, so a
/// `scores` row on `health:liveness:v1` signed by its own subject met no ban.
/// `identity_types` is reserved for a FUTURE
/// identity-type-based invariant enforced at this same call site; today's
/// one newly-enforced invariant is a pure attester==attested check and does
/// not consult it (no directory lookup is spent — the "cheapest-most-
/// specific-rejection-first" discipline the sibling capacity/age arms in
/// `check_reserved_prefix_admission` already follow).
pub fn enforce_admission_invariants(
    dimension: &str,
    attesting_key_id: &str,
    attested_key_id: &str,
    _identity_types: &str,
) -> Result<(), Error> {
    for prefix in NEWLY_ENFORCED_SELF_EMISSION_PREFIXES {
        if dimension.starts_with(prefix) && attesting_key_id == attested_key_id {
            return Err(Error::DimensionRejected {
                dimension: dimension.to_owned(),
                reason: INVARIANT_SELF_EMISSION_REASON,
            });
        }
    }
    Ok(())
}
