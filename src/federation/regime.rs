//! **CIRISPersist#571 — `regime:*`, the experimental-regime research
//! artifacts: the admission finding and the replication decision.**
//!
//! CIRISAgent's manifest-driven experimental regimes (FSD
//! `RESEARCH_PROMPT_OVERRIDES.md` §13) emit four signed CEG artifacts —
//! [`REGIME_DIMENSIONS`] — so a reviewer holding a result can walk back to the
//! exact composed prompt and verify the signature over it. #571 asked persist
//! for two things: **registry rows** for the four families, and an **explicit
//! replication decision** for the prefix.
//!
//! Exactly one of those was persist's to give.
//!
//! # The registry half LANDED — and it did not carry the rule
//!
//! Persist does not author namespace rows. [`registry`](super::namespace::registry)
//! is GENERATED from CC Part 3 by the Constitution's own
//! `tools/build_cc_namespace.py` and vendored here byte-for-byte, pinned by
//! [`VENDORED_SOURCE_SHA256`](super::namespace::registry::VENDORED_SOURCE_SHA256).
//! At v27.0.0 CC carried no `regime:` family and this module said so, with a
//! self-deleting pin. **CIRISConstitution#81 landed the row**, the rc3
//! re-vendor (109 → 114 families) brought it in, the pin failed by name as
//! designed, and #571's registry half is closed.
//!
//! **What arrived is narrower than the row's prose, and the difference is the
//! whole remaining story.** The catalogue row reads:
//!
//! > `regime:{artifact}:{version}` — … **reserved — substrate-steward-emitted**,
//! > the emitter rule pinned at mint per R2(a); registered to end the
//! > ProducerSteward default.
//!
//! The GENERATED row that prose produces is `"reserved": false` with **no
//! `reserved_rule` key at all**. So:
//!
//! - [`is_family_registered`](super::namespace::registry::is_family_registered)
//!   flips to `true` — real, and it is what unblocks R2(b);
//! - [`authority_for`](super::namespace::registry::authority_for) returns
//!   `ProducerSteward` / `reserved: None` — **byte-identical to what it returned
//!   before the row existed.** The "ProducerSteward default" the row says it
//!   ends is not ended by the artifact the row generates.
//!
//! This is not a CC drafting slip so much as a generator reach limit, and it is
//! structural rather than incidental: `build_cc_namespace.py` cross-references
//! reserved rules from CC **3.4** onto families, plus a `Reserved?` table column
//! where one exists. The `regime:` row sits in CC **3.1.9.2**, whose table has
//! three columns and no `Reserved?`, and its rule is stated in prose that names
//! no CC 3.4 clause. Persist already measured exactly this and pinned it:
//! `admission::tests::most_of_the_manifest_carries_no_machine_readable_rule`
//! asserts that **every** CC 3.1.9.2 family resolves `reserved.is_none()`. The
//! `regime:` row landed in the one section of the Part that cannot currently
//! carry a machine-readable emitter rule.
//!
//! **So persist does not gate the family, and the reason has changed.** It is no
//! longer "R2(b) would refuse it" (there is a row now — that reason is dead and
//! [`tests::governing_regime_would_now_admit_but_the_row_states_no_rule`] proves
//! it dead rather than quietly dropping it). It is that there is **no rule on
//! the row to enforce**, and enforcing the prose instead would be persist
//! re-deriving an emitter rule from CC's sentences — the generated-vs-hand-
//! maintained split truth CC 3.1.7 R2 exists to end, and the exact defect
//! `admission::tests::authority_lists_agree_on_every_manifest_family` fails the
//! build for. That gate would refuse a hand-written `regime:` rule immediately,
//! by construction. `substrate-steward-emitted` also names no
//! `identity_type` persist has: there is no `substrate_steward`.
//!
//! **The ask on CC**, which is the last thing standing between this module and
//! deletion: land the rule where the generator can reach it — a `Reserved?`
//! column on the CC 3.1.9.2 row, or a `regime:` predicate in
//! `build_cc_namespace.py`'s `RESERVED_RULES` naming the CC 3.4 clause that
//! rules it. [`tests::the_regime_row_still_states_no_machine_readable_rule`]
//! fails the day that lands, which is the day persist writes the gate.
//!
//! The same defect shipped on four other rc3 rows and persist is not
//! speculating about that either: `content_rating:` / `content_class:` /
//! `cw_class:` arrived in the same re-vendor with their emitter rules deferred
//! to CC 3.3.12 prose, and `mesh_config:{key}` says "trust-root-emitted" with
//! `reserved: false`. For the media three the resolution went the other way —
//! CC 3.3.12 turned out to *declare them open*, so the fix was to delete
//! persist's CEG-era gates
//! ([`MEDIA_PLANE_FAMILIES_CC_LEAVES_OPEN`](super::admission::MEDIA_PLANE_FAMILIES_CC_LEAVES_OPEN)).
//! `regime:`'s prose says the opposite, which is why it waits for a rule rather
//! than being declared open.
//!
//! **The exception pin does not fit this family and was deliberately not used.**
//! [`UNREGISTERED_GATED_FAMILIES`](super::admission::UNREGISTERED_GATED_FAMILIES)
//! grandfathers families persist *already gates* that CC has *not* catalogued —
//! enforcement predating R2, named in source rather than implied by silence.
//! `regime:` is the exact opposite on both axes: catalogued by CC, gated by
//! nobody. Putting it there would convert a named residual into a
//! general-purpose bypass — the mechanism for "we govern this and CC hasn't
//! caught up" becoming the mechanism for "CC hasn't ruled, so we ruled."
//!
//! As of this cut the list is **empty**: it held exactly the three CEG-0.3
//! families, CC catalogued all three, and the lines were deleted rather than the
//! gate suppressed. So the pin has now been exercised end to end, which is worth
//! more than the three lines were.
//!
//! # Why not the Private Use range?
//!
//! R2 now reserves `x_private:{anything}` as the legitimate unregistered range
//! (RFC 6648's lesson: with nowhere legitimate to put an unregistered family,
//! people mint squatted prefixes and those calcify). An "experimental" artifact
//! class is exactly the shape that range is for, so the question is fair — and
//! the answer is no, on the clause's own terms.
//!
//! Private Use carries two hard properties: private-use families **MUST NOT
//! admit at federation tier under any authority**, and **MUST NOT be promoted
//! to a registered family without minting a fresh name**. The first forecloses
//! the only thing #571 asks for. CIRISAgent already HAS a signed local-tier
//! path — the issue says so in as many words — and states that this ask "gates
//! the *federation* of regime evidence"; the reviewability property is a
//! reviewer on ANOTHER node walking back to the composed prompt. Shipping
//! `x_private:regime:*` would deliver what already exists and make the thing
//! that was asked for constitutionally unreachable.
//!
//! The second property is a **one-way door worth naming**: adopting the range
//! now guarantees a rename later — for the producer, for every artifact already
//! emitted, and for any reviewer's stored corpus, none of which can be
//! re-pointed by a registry row. It converts "waiting for a CC row" into
//! "shipping a name we have already committed to abandoning."
//!
//! And "experimental" here describes the artifacts' CONTENT (ablation and
//! replacement studies), not the family's lifecycle. The TORQUE series runs
//! across releases and the FSD calls the federation ask the longest-lead item
//! of the whole design — a family the mesh is expected to converge on, which is
//! the case Private Use explicitly is not for.
//!
//! What DID come out of that clause is a defect: the federation-tier ban was
//! unenforced here, so an `x_private:*` row promoted cleanly on every backend.
//! [`check_private_use_not_federatable`](super::admission::check_private_use_not_federatable)
//! closes it. (v62.0.0: its JSON-door witness is retired; an edition-2
//! statement cannot name an unregistered dimension at all.)
//!
//! # The replication half — the decision
//!
//! **`regime:*` replicates: as ordinary consented egress, with no persist-side
//! carve-out, and never by default.** Five clauses, each mechanical:
//!
//! 1. **There is no allowlist to be added to.** #571 records that "the default
//!    replication grant covers `["capacity:","trace:"]`" — that is a fact about
//!    a *deployment's* grant payload, not about persist. Persist ships no
//!    family allowlist for egress at all: what a node replicates is entirely a
//!    function of its own live, self-signed `consent:replication:v1` grants,
//!    whose `attestation_prefixes` are free-form strings matched by
//!    [`consent_grammar::covers`](super::consent_grammar::covers). Naming
//!    [`REGIME_FAMILY_STEM`] in that grant is sufficient, and it is the whole
//!    mechanism — witnessed end to end in
//!    [`tests::a_consent_grant_naming_regime_federates_a_regime_row`].
//!
//! 2. **Opt-in per deployment; the default stays local.** The default grant set
//!    is empty, so the default posture is local-only — and that is the right
//!    default here rather than an accident worth fixing. `regime:composition:v1`
//!    carries the composed prompt per arm × locale and `regime:onwire:v1`
//!    carries a wire-divergence report; those are the two artifacts most likely
//!    to carry deployment-specific or user-derived text. A research campaign
//!    starting is not consent for them to leave the node.
//!
//! 3. **"Replicates" always means "to a named cohort".** The covering grant's
//!    `audience` is carried by the promotion primitive itself, and both
//!    [`Engine::attestation_promote`](crate::engine::Engine::attestation_promote)
//!    and [`check_promotion_admission`](super::admission::check_promotion_admission)
//!    refuse the `(federation, self)` placement. There is no path on which a
//!    `regime:*` row becomes federation-visible without a placement someone
//!    signed for.
//!
//! 4. **Authority is still `ProducerSteward` — self-attested and un-reserved,
//!    now WITH a registry row rather than for lack of one.** Before the
//!    re-vendor this was
//!    [`authority_for`](super::namespace::registry::authority_for)'s fallback
//!    for an uncatalogued family. After it, the family is catalogued and the
//!    answer is unchanged — because the row states no rule. The reading is the
//!    honest one either way: a `regime:gate:v1` from peer X is evidence about
//!    X's own run, signed by X, and persist confers no warrant on it. What
//!    changed is that "un-reserved" is now a fact *about a row someone wrote*
//!    instead of an artifact of silence, and
//!    [`tests::regime_authority_is_unreserved_producer_steward`] asserts both
//!    halves together so the pair cannot drift apart unnoticed.
//!
//! 5. **Not gating it is still the decision — for a different reason than in
//!    v27.0.0.** The old reason was mechanical and is now DEAD: adding `regime:`
//!    to any source [`governed_family_stems`](super::admission::governed_family_stems)
//!    reads used to make CC 3.1.7 R2(b) refuse the family outright, because
//!    there was no row to satisfy R2(b) with, taking out the local-tier path
//!    CIRISAgent depends on. There is a row now, so R2(b) is satisfied and
//!    governing the family would no longer refuse it.
//!
//!    The reason persist still does not gate it is the one in the header: the
//!    row carries no machine-readable rule, so there is nothing to enforce, and
//!    a hand-written rule would be refused by persist's own split-truth gate.
//!    [`tests::governing_regime_would_now_admit_but_the_row_states_no_rule`]
//!    retires the old claim by EXECUTING its falsification — it asserts the
//!    R2(b) refusal no longer reaches `regime:*`, on the same predicate that
//!    still refuses the governed-and-unregistered probe.
//!
//! # What is NOT here, on purpose
//!
//! No shape validator. `check_trace_dimension_admission` is the tempting
//! precedent — persist shipped a machine-checkable interim for `trace:*` before
//! CC ratified it, and CC then adopted persist's framing nearly verbatim. It
//! does not transfer. The `trace:complete:v1` shape was settled and shipping;
//! the regime artifacts' shapes are still moving in an unmerged CIRISAgent FSD
//! branch ("the block table per arm × locale, including annotator ids, κ, and
//! the adjudication log"), and the producing path has since moved to detached
//! object signatures that never enter the graph at all. A gate written against
//! a spec that is not merged is a gate written against a fixture — it certifies
//! nothing and it refuses real traffic the moment the spec moves.

/// The four leaves CIRISAgent's regime campaign emits (FSD
/// `RESEARCH_PROMPT_OVERRIDES.md` §13), spelled exactly as #571 asked for them.
///
/// Exported so a consumer composing the `consent:replication:v1` grant that
/// carries them, or a reviewer filtering a corpus for them, has ONE spelling to
/// key on rather than four string literals per repo. Persist attaches **no**
/// admission meaning to membership in this list — that is the whole finding
/// above, and [`tests::the_four_leaves_all_sit_on_one_family_stem`] pins that
/// the list is a naming aid and not a second, local registry.
pub const REGIME_DIMENSIONS: [&str; 4] = [
    "regime:manifest:v1",
    "regime:composition:v1",
    "regime:gate:v1",
    "regime:onwire:v1",
];

/// The family stem the four [`REGIME_DIMENSIONS`] share — the granularity CC
/// 3.1.7 R2 speaks at, and the string a `consent:replication:v1` grant names to
/// cover all four at once.
pub const REGIME_FAMILY_STEM: &str = "regime:";
