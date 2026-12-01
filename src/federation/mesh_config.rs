//! v28.3.0 (CIRISPersist#570 **ask 1**) — **the `mesh_config:{key}` plane.**
//!
//! A trust root turns a knob on the nodes that subscribe to it, and the
//! Constitution bounds what a knob can do. From CIRISServer's
//! `FSD/MESH_CONFIG_AND_ADMIN_OPS.md`: twenty copies to ten while a mesh is
//! congested, anti-entropy rounds stretched, a feature quiesced — the graded
//! response set's *relief* tier, as opposed to the halt.
//!
//! Ask 1 was filed with asks 2–5 and was the only one **not** built in v25.1.0.
//! It was held deliberately, on the issue's own strongest argument: *"shipping
//! the plane before the authority is named means the authority gets retrofitted
//! from whatever the code did."* CIRISConstitution#57 ratified the authority,
//! so this module is written against text rather than against itself.
//!
//! # What CC 4.2.1 actually says, and where it contradicts the issue
//!
//! The issue asked for rows *"authored by an accord holder or quorum"*. **CC
//! says the opposite, in terms**, and CC wins:
//!
//! > *"This enumeration's silence confers no authority; the mesh-config author
//! > is **the trust root, acting on the CC 3.2 delegation plane**
//! > (`trust:confers:v1`), **never the accord's ceremony plane** — this scope
//! > isolation stands verbatim, and the trust edge is the subscription,
//! > inheriting the T3 one-row un-trust lever."*
//!
//! That is not a detail. Widening `HUMANITY_ACCORD` signature scope past
//! `EmergencyShutdown` was the thing #57 was opened to avoid, and the halt's
//! isolation is what makes the halt trustworthy. So **no accord-holder check
//! appears anywhere in this module**, and [`MeshConfigRefusalReason`] has no
//! variant for one. Authority is a trust-root question, re-derived from this
//! node's own stored edges ([`trust_root`](super::trust_root)).
//!
//! Four rules bind, all four from CC 4.2.1:
//!
//! 1. **relieve-never-expand** — a `mesh_config` action MAY relieve or restrict
//!    and MUST NOT expand what flows; no key may cause a node to share more
//!    than its owner consented to.
//! 2. **most-restrictive-across-roots** — *forced, not preferred*. Restrictions
//!    compose safely under plural authority; grants do not.
//! 3. **Closed key registry** — a key naming no consumer processor MUST be
//!    refused at admission.
//! 4. **Emergency relief is TTL-bounded** — TTL ≤ 72 h, not renewable
//!    back-to-back by the same holder; durable settings need the root's own
//!    quorum ratifying the emergency's `payload_sha256`.
//!
//! # One axis carries both of the load-bearing rules
//!
//! Rules 1 and 2 look like two rules and are one question asked twice: **does
//! this value mean MORE flows, or less?** [`FlowPolarity`] answers it per key,
//! and every comparison in this module goes through
//! [`MeshConfigKey::more_restrictive_of`] and
//! [`MeshConfigKey::expands_beyond`], which are the same predicate read in two
//! directions. Writing "take the min" would have been correct for nine of the
//! twelve keys and silently inverted for three — `antientropy.round_secs`
//! LARGER is less traffic, `backpressure.summary_only` TRUE is less traffic. A
//! fold that minimises is not most-restrictive; it is most-restrictive on the
//! keys where the two coincide, which is the kind of bug that ships.
//!
//! # A MARKER, not a command (the #570 design wall, inherited)
//!
//! A mesh-config row is a `scores` attestation, exactly like #574's objection
//! and #570 ask 5's quarantine marker. Nothing is changed by its arrival;
//! `put_attestation` stores one row and touches nothing else. The effect is
//! entirely a read-time fold ([`fold_mesh_config`]) that a reader may honour.
//! Usenet shipped `cancel` and got the cancel wars; every durable system
//! re-derives NoCeM.
//!
//! # Why the fold clamps as well as the door refusing
//!
//! [`record_mesh_config_row`] refuses an expanding value at the door
//! ([`MeshConfigRefusalReason::ExpandsBeyondConsent`]) — and
//! [`fold_mesh_config`] clamps it anyway, unconditionally, at read time. That
//! is not belt-and-braces for its own sake:
//!
//! - the door is reachable only for rows that come through it. A row that
//!   arrives on the **replication plane** never sees it;
//! - and CC's guarantee is about what a NODE does, not about what a node
//!   accepted. A row already on disk from before a baseline changed, or one
//!   admitted by a node running an older cut, must still not expand this
//!   node's behaviour.
//!
//! So the fold is the load-bearing enforcement and the door is the loud one.
//! The property [`fold_mesh_config`] guarantees is total: **for every key, over
//! any row set from any roots, `effective` never means more flow than
//! `baseline`.** That is what makes trust-edge-as-subscription safe — the worst
//! a hostile root does to a subscriber through this plane is slow it down.
//!
//! # Evidence, not verdict
//!
//! [`MeshConfigSetting::per_root`] carries **every** root's own answer, not
//! only the winner, so the disagreeing-roots case is auditable rather than
//! merely resolved; [`MeshConfigSetting::clamped_roots`] names every root whose
//! value was refused for expanding. Persist never says a root was wrong. It
//! says *these roots asked for these values, this one bound, and here are the
//! rows.*
//!
//! # What persist does NOT claim here
//!
//! **Persist consumes none of these keys itself.** The registry names each
//! key's consumer processor ([`MeshConfigKey::consumer`]) and every one of them
//! is a downstream loop — the anti-entropy scheduler, the repair planner, the
//! offer filter — living in CIRISServer or CIRISEdge, reached through
//! [`Engine::resolve_mesh_config`](crate::Engine::resolve_mesh_config) and its
//! `_json` FFI twin. Persist owns the plane, the registry, the authority
//! derivation and the fold; it does not own the loops.
//!
//! That is stated rather than implied because #333's lesson cuts both ways: a
//! conferral nothing gates on is decoration, and so is a claim that a substrate
//! "supports" a knob it never reads. What persist can honestly guarantee is
//! that the fold is correct and reachable, and
//! [`tests::every_registered_key_is_reachable_through_the_public_fold`] holds
//! that.

use chrono::{DateTime, Utc};

use super::types::Attestation;
use super::{Error, FederationDirectory};

// ─────────────────────────────────────────────────────────────────────────
//  The family + the wire
// ─────────────────────────────────────────────────────────────────────────

/// The CC 3.1 namespace family this plane lives on. **Registered** — CC
/// 1.0-rc3 catalogues `mesh_config:{key}` at CC 3.1.9.2 (owning component
/// `node`), landed by CIRISConstitution#57 and carried in by the v28.3.0
/// re-vendor. It is on the CC 3.1.7 R2(a) mint gate
/// ([`MINTED_NAMESPACE_FAMILIES`](super::admission::MINTED_NAMESPACE_FAMILIES)).
///
/// **The row registers the family, NOT the emitter rule** — the same shape
/// `quarantine::NAMESPACE_FAMILY` documents on its own row. CC's row says
/// *"trust-root-emitted on the delegation plane"* in `description` prose, and
/// its machine-readable `reserved_rule` is **absent** with `reserved: false`,
/// so [`authority_for`](super::namespace::registry::authority_for)`("mesh_config:…")`
/// returns `ProducerSteward` / `reserved: None`.
///
/// **This module therefore does not consult `authority_for` at all**, and that
/// is deliberate rather than an oversight: the authority it would report is
/// weaker than the one CC 4.2.1 states in text, and reading prose as a
/// registered rule is how two validators come to share a predicate that exists
/// in neither of their sources. [`root_authorizes_author`] re-derives authority
/// from this node's own trust-edge and conferral rows instead. The
/// field/prose divergence is pinned by
/// [`tests::the_mesh_config_row_states_its_rule_in_prose_only`]; the generator
/// ask (CC 3.1.9.2's table carries neither a `Reserved?` column nor CC-3.4
/// cross-references, so `build_cc_namespace.py` cannot emit a rule for ANY row
/// in that section) rides CIRISConstitution#67.
pub const NAMESPACE_FAMILY: &str = "mesh_config:{key}";

/// The dimension stem every row on this plane carries:
/// `mesh_config:{key}:v1`. Matched by
/// [`MESH_CONFIG_DIMENSION_PREFIX`](super::admission::MESH_CONFIG_DIMENSION_PREFIX).
pub const DIMENSION_PREFIX: &str = "mesh_config:";

/// The version suffix persist's house style puts on a minted dimension
/// (`consent:replication:v1`, `objection:raised:v1`, `quarantine:withheld:v1`).
pub const DIMENSION_SUFFIX: &str = ":v1";

/// **CC 4.2.1 rule 3** — the maximum life of an emergency relief row. *"TTL ≤
/// 72 h, not renewable back-to-back by the same holder."*
///
/// The asymmetry with the halt is deliberate and CC states it: *"relief expires
/// because it is unilateral; the halt carries no TTL because its exit is the
/// named resumption."* A single holder may buy the mesh three days; making that
/// permanent takes the root's own quorum.
pub const EMERGENCY_MAX_TTL_HOURS: i64 = 72;

/// Envelope field names, shared by the producer side and persist's fold so the
/// two cannot disagree about where a value lives.
pub mod field {
    /// The registered key this row sets, spelled as
    /// [`MeshConfigKey::wire_name`] spells it (`"antientropy.round_secs"`).
    pub const KEY: &str = "mesh_config_key";
    /// The value, as a JSON integer. **Integers only** — the band-not-float
    /// discipline every other number in this substrate follows (FSD-005 App C).
    /// A ratio key carries centi-units; see
    /// [`MeshConfigKey::unit`](super::MeshConfigKey::unit).
    pub const VALUE: &str = "value";
    /// The trust root this row is issued UNDER — a `federation_keys.key_id` or
    /// a constitutional family id. Also the row's `attested_key_id`, so one
    /// existing read
    /// ([`list_attestations_for`](crate::federation::attestation_query::AttestationQuery::to))
    /// finds every row a root has issued.
    pub const ROOT_REF: &str = "root_ref";
    /// `"emergency"` or `"durable"` — see
    /// [`MeshConfigForm`](super::MeshConfigForm).
    pub const FORM: &str = "form";
    /// RFC 3339. The TTL. **Mandatory on the emergency form**; a row whose
    /// `valid_until` has passed is dropped by the fold at READ time, so an
    /// expired relief needs no revocation and no reachable author.
    ///
    /// The same field name the capacity-binding plane uses
    /// ([`capacity::binding_field::VALID_UNTIL`](crate::federation::capacity::binding_field::VALID_UNTIL))
    /// — one spelling of "this row stops counting then" across the crate.
    pub const VALID_UNTIL: &str = crate::federation::capacity::binding_field::VALID_UNTIL;
    /// The `delegates_to` attestation id the author acted UNDER. Required at
    /// admission, per #570 ask 3's rule applied to this plane: an act that does
    /// not carry its own authority is indistinguishable from an unauthorized
    /// one once the actor is gone.
    pub const DELEGATION_ID: &str = "delegation_id";
    /// On a [`Durable`](super::MeshConfigForm::Durable) row: the
    /// `attestation_id` of the emergency row this makes permanent. CC 4.2.1
    /// rule 3 — *"durable settings require the root's own quorum ratifying the
    /// emergency's `payload_sha256`."*
    pub const RATIFIES: &str = "ratifies_row_id";
    /// Free text: WHY. Recorded, never interpreted.
    pub const GROUNDS: &str = "grounds";
}

// ─────────────────────────────────────────────────────────────────────────
//  The axis both ratified rules are computed on
// ─────────────────────────────────────────────────────────────────────────

/// **Which direction of a key's value means MORE flows.** The single axis
/// [`relieve-never-expand`](MeshConfigKey::expands_beyond) and
/// [`most-restrictive-across-roots`](MeshConfigKey::more_restrictive_of) are
/// both computed on.
///
/// "What flows" is CC 4.2.1's own phrasing — *"MUST NOT expand what flows"*,
/// *"no key may cause a node to share more than its owner consented to"*. It
/// unifies the clause's two permitted directions: *relieving* a constraint (do
/// less work) and *restricting* (share less) both reduce flow, and only
/// expansion is forbidden. So there is one order per key, not two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowPolarity {
    /// A LARGER value means more flows. `redundancy.k_repair_symbols` (more
    /// copies pushed), `antientropy.page_limit` (bigger pages),
    /// `admission.rate_per_key` (more rows admitted), `load.ceiling` (more
    /// background work carried at once — *"do less work"* is the clause's own
    /// first permitted direction, so work is on this axis exactly as traffic
    /// is).
    HigherMeansMoreFlow,
    /// A SMALLER value means more flows. `antientropy.round_secs` (rounds more
    /// often), `backpressure.summary_only` (0 = full rows, not summaries),
    /// `descent.pressure_multiplier` (less descent pressure).
    ///
    /// **Three of the twelve keys are on this arm**, which is why the fold
    /// cannot be a `min()`.
    LowerMeansMoreFlow,
}

impl FlowPolarity {
    /// The stable program token — identical to the serde token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HigherMeansMoreFlow => "higher_means_more_flow",
            Self::LowerMeansMoreFlow => "lower_means_more_flow",
        }
    }
}

/// The unit a key's integer value is expressed in. Carried so a consumer
/// rendering the value, and a producer composing one, cannot disagree about
/// scale — the `descent.pressure_multiplier` centi-unit is exactly the kind of
/// fact that lives in a comment and then does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshConfigUnit {
    /// A plain count of things with no redundancy axis — rows, pages,
    /// admissions, concurrent background tasks. **No longer "copies, rows,
    /// symbols"**: that gloss is what
    /// let [`MeshConfigKey`] carry a symbol quantity and a holder quantity
    /// under one unit, so the manifest could not express the difference
    /// (CIRISPersist#602, the same gap #532 closed with `ci_axis`).
    Count,
    /// v30.0.0 (CIRISPersist#602) — a count of **fountain symbols**: source or
    /// repair blocks of one content. Distinct from [`Holders`](Self::Holders)
    /// because a holder does not hold exactly one symbol, so the two are not
    /// interconvertible and a knob typed for one silently misconfigures the
    /// other.
    Symbols,
    /// v30.0.0 (CIRISPersist#602) — a count of **distinct peers** holding
    /// symbols for one content. Edge's `target_holders` (`H`) is this axis; its
    /// repair planner counts peers, not blocks.
    Holders,
    /// Whole seconds.
    Seconds,
    /// A boolean, carried as `0` / `1`. **Not a JSON bool**: one integer domain
    /// for every key is what lets [`FlowPolarity`] be a total order over all of
    /// them, and a two-valued integer orders exactly as well as a bool.
    Flag,
    /// A ratio in **centi-units**: `100` = 1.00×, `250` = 2.50×. Integer, per
    /// the band-not-float discipline.
    CentiRatio,
}

impl MeshConfigUnit {
    /// The stable program token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::Symbols => "symbols",
            Self::Holders => "holders",
            Self::Seconds => "seconds",
            Self::Flag => "flag",
            Self::CentiRatio => "centi_ratio",
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
//  The CLOSED key registry (CC 4.2.1 rule 2)
// ─────────────────────────────────────────────────────────────────────────

/// **The closed key registry.** CC 4.2.1 rule 2: *"a config key naming no
/// consumer processor MUST be refused at admission."*
///
/// Closed **by construction**, not by a string list: an unregistered key cannot
/// be named because there is no variant to name it with, and a wire row
/// carrying an unknown key resolves to `None` from [`Self::from_wire`] and is
/// refused with [`MeshConfigRefusalReason::UnknownKey`]. That is the #333
/// lesson — a conferral nothing gates on is decoration — enforced by the type
/// system rather than by a lookup someone can forget to call.
///
/// #570's own initial registry, verbatim, plus the two axes CIRISPersist#602
/// split out of its fused redundancy pair and CIRISPersist#777's load ceiling.
/// Each carries the four facts the plane needs and nothing else: its wire
/// spelling, its [`FlowPolarity`], its domain, and its consumer processor.
///
/// # About `consumer`
///
/// Every consumer is a **downstream loop**, and none of them is in persist —
/// see the module doc. The rule CC states is that a key must name one, not that
/// the substrate must run it; a mesh-config plane whose keys could only address
/// the substrate's own knobs would be able to express almost nothing the
/// taxonomy asks for. What persist owes, and
/// [`tests::every_registered_key_names_a_distinct_consumer_knob`] enforces, is
/// that the naming is real: every key names a consumer AND a knob, and no two
/// keys name the same `(consumer, knob)` pair — two keys driving one knob is a
/// disagreement waiting to be resolved by whichever fold ran last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize)]
#[serde(into = "String")]
pub enum MeshConfigKey {
    /// Target repair-symbol count the repair planner aims for. #570's headline:
    /// *"20 copies → 10"*. Higher = more copies pushed = more flow.
    RedundancyKRepairSymbols,
    /// v30.0.0 (CIRISPersist#602) — the symbol floor below which content is
    /// unreconstructable. Edge's `min_viable_symbols` (`N/4`).
    RedundancyMinViableSymbols,
    /// v30.0.0 (CIRISPersist#602) — the target number of distinct PEERS holding
    /// symbols. Edge's `target_holders` (`H`) — a different axis from
    /// [`RedundancyKRepairSymbols`](Self::RedundancyKRepairSymbols).
    RedundancyTargetHolders,
    /// v30.0.0 (CIRISPersist#602) — the holder floor below which the converger
    /// emits `RepairNeeded`. Edge's `min_viable`.
    RedundancyMinViableHolders,
    /// Floor below which a corpus is not considered viable. Higher = more
    /// copies must be held and served = more flow.

    /// Seconds between anti-entropy rounds. **Higher = rounds less often = LESS
    /// flow.**
    AntientropyRoundSecs,
    /// Rows per anti-entropy page. Higher = bigger pages = more flow.
    AntientropyPageLimit,
    /// Serve trace summaries instead of full rows. **1 = summaries only = LESS
    /// flow.**
    BackpressureSummaryOnly,
    /// Whether AV stream replication runs at all. 1 = on = more flow.
    FeatureAvStreams,
    /// Whether trace rows replicate. 1 = on = more flow.
    FeatureTraceReplication,
    /// Descent pressure multiplier (CC 6.1.2), in centi-units. **Higher = more
    /// descent = LESS flow.**
    DescentPressureMultiplier,
    /// Admission rate ceiling per attesting key, rows per burst window. Higher
    /// = more admitted = more flow.
    AdmissionRatePerKey,
    /// CIRISPersist#777 — the upper bound on the **concurrent background
    /// work** a node carries: reconcile rounds, scorer passes, holonomic
    /// publish. Higher = the node does more at once = more flow.
    ///
    /// # A ceiling, not a switch
    ///
    /// CIRISServer#501 was a 2-vCPU canonical that measured its own CPU stall,
    /// raised `resource.cpu_stall` correctly, and went dark anyway — detection
    /// with no consequence. What relieves that node is *less of its own
    /// housekeeping at once*, and that is a QUANTITY. A flag could only take
    /// the work to zero, and a node that never reconciles never converges: it
    /// would stop being a mesh member rather than be relieved as one. So the
    /// domain floors at `1` — a ceiling of `0` is a halt, and the halt is a
    /// different plane with different authority and no TTL (CC 4.2.1 rule 4's
    /// asymmetry, which this module quotes on
    /// [`MeshConfigForm::Emergency`]). Relief that can reach zero is not the
    /// relief tier.
    ///
    /// # It can only ever LOWER what the node does
    ///
    /// `owner_default` is the consent CEILING, so
    /// [`MeshConfigKey::expands_beyond`] refuses a bigger number at the door
    /// and [`fold_mesh_config`] clamps one that arrives by any other route.
    /// The worst a subscribed root can do to a node through this key is make
    /// it slower — never busier — which is what lets it compose under PLURAL
    /// roots with no coordination between them: two roots asking 24 and 6 fold
    /// to **6** through [`MeshConfigKey::more_restrictive_of`], on every node,
    /// in any order. Restrictions compose; grants do not, and a key that could
    /// raise the ceiling would need the roots to agree before it was safe.
    ///
    /// # Why a node cannot author it
    ///
    /// The node DETECTS, the owner RELIEVES, the node CONSUMES. Self-measured
    /// stall needs no authority — it declares nothing, is invisible to peers
    /// and binds nobody — but a *value the node then runs under* is a
    /// governance act, and CIRISServer#503 tried the node-local form and was
    /// withdrawn on the constitution rather than on engineering: CC 4.2.1 puts
    /// the mesh-config author on the CC 3.2 delegation plane, and a node holds
    /// no delegation to itself.
    ///
    /// That refusal needs no new vocabulary, which is the point.
    /// [`trusted_roots_of`](super::trust_root::trusted_roots_of) excludes
    /// self-edges by construction (`attested_key_id != node_key_id`), so a
    /// node naming itself as its own root is refused
    /// [`RootNotTrusted`](MeshConfigRefusalReason::RootNotTrusted) even when it
    /// charters ITSELF as one, and a node signing under a root that never
    /// conferred on it is refused
    /// [`AuthorNotRootAuthorized`](MeshConfigRefusalReason::AuthorNotRootAuthorized).
    /// Both are witnessed on every backend by
    /// [`tests::a_node_cannot_author_its_own_load_ceiling_memory`] and its
    /// siblings. The TTL that makes unilateral relief safe attaches to a root
    /// HOLDER's standing (rule 3); a node has none, so there would be nothing
    /// for a TTL to bound.
    LoadCeiling,
}

/// One registered key's full specification. Returned by
/// [`MeshConfigKey::spec`] so a consumer reads one struct instead of calling
/// five accessors and hoping they agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshConfigKeySpec {
    /// The wire spelling.
    pub wire_name: &'static str,
    /// Which direction means more flow.
    pub polarity: FlowPolarity,
    /// The unit the integer is in.
    pub unit: MeshConfigUnit,
    /// Inclusive lower bound of the admissible domain.
    pub min: i64,
    /// Inclusive upper bound of the admissible domain.
    pub max: i64,
    /// The value a node runs when no root has spoken and the host supplies no
    /// baseline of its own — *"what its owner consented to"* by default.
    pub owner_default: i64,
    /// The processor that reads this key.
    pub consumer: &'static str,
    /// The specific knob within that processor.
    pub knob: &'static str,
}

/// v30.0.0 (CIRISPersist#602) — **the consumer's own pinned values, recorded
/// once so a ceiling below them fails the build.**
///
/// `MeshConfigKeySpec::owner_default` is a **consent CEILING**: roots may only
/// tighten beneath it ([`FlowPolarity`], CC 4.2.1 rule 1). So a ceiling ABOVE
/// the consumer's operating value merely permits, while a ceiling BELOW it makes
/// the knob **unsatisfiable** — no root can ever configure the consumer to a
/// value the consumer itself considers viable. `redundancy.min_viable_floor`
/// shipped that way: ceiling 3 against a consumer floor of 5.
///
/// **This table is a placeholder for a vendored manifest, and is the weakest
/// thing in this module.** These numbers are hand-recorded from CIRISEdge's
/// `pub const`s, which is the same transcription that produced the defect —
/// `redundancy.k_repair_target` carried `n_source`'s 20 under `k_repair`'s
/// name, and nothing could notice. Recording them *as a gate input* is
/// different from using them *as values*: the gate's only job is to fail when
/// our ceiling sinks below them. It cannot detect edge moving a floor UP, which
/// is exactly what the manifest is for.
///
/// The right shape is `namespace_registry.json`'s: generated upstream, vendored,
/// gated, failing in EITHER direction. Filed on edge; until it lands this is a
/// ratchet, not a reconciliation.
///
/// `(wire_name, consumer's pinned value, where it lives)`
/// Test-only: this table's whole job is to fail a gate, so it is not compiled
/// into the shipped library. It is deliberately NOT `pub` — a consumer reading
/// these numbers from persist would be taking the transcription as authority,
/// which is the defect, not the fix.
#[cfg(test)]
const CONSUMER_FLOORS: &[(&str, i64, &str)] = &[
    (
        "redundancy.k_repair_symbols",
        6,
        "CIRISEdge DEFAULT_K_REPAIR (knee pinned by repair_headroom_knee_at_k_6)",
    ),
    (
        "redundancy.min_viable_symbols",
        5,
        "CIRISEdge DEFAULT_MIN_VIABLE_SYMBOLS (N/4)",
    ),
    (
        "redundancy.target_holders",
        30,
        "CIRISEdge DEFAULT_TARGET_HOLDERS (H = max(26,7,10) x 1.15)",
    ),
    (
        "redundancy.min_viable_holders",
        5,
        "CIRISEdge DEFAULT_MIN_VIABLE",
    ),
];

impl MeshConfigKey {
    /// Every registered key, in declaration order. **The closed set.**
    pub const ALL: &'static [Self] = &[
        Self::RedundancyKRepairSymbols,
        Self::RedundancyMinViableSymbols,
        Self::RedundancyTargetHolders,
        Self::RedundancyMinViableHolders,
        Self::AntientropyRoundSecs,
        Self::AntientropyPageLimit,
        Self::BackpressureSummaryOnly,
        Self::FeatureAvStreams,
        Self::FeatureTraceReplication,
        Self::DescentPressureMultiplier,
        Self::AdmissionRatePerKey,
        Self::LoadCeiling,
    ];

    /// This key's full specification — the ONE place its five facts live.
    #[must_use]
    pub const fn spec(self) -> MeshConfigKeySpec {
        use FlowPolarity::{HigherMeansMoreFlow, LowerMeansMoreFlow};
        use MeshConfigUnit::{CentiRatio, Count, Flag, Holders, Seconds, Symbols};
        match self {
            Self::RedundancyKRepairSymbols => MeshConfigKeySpec {
                wire_name: "redundancy.k_repair_symbols",
                polarity: HigherMeansMoreFlow,
                unit: Symbols,
                min: 0,
                max: 4096,
                // A CEILING, not a recommendation. Roots may only tighten
                // beneath it, so a generous ceiling merely permits; a tight one
                // makes the consumer's own operating value unreachable. See
                // CONSUMER_FLOORS.
                owner_default: 20,
                consumer: "repair_planner",
                knob: "k_repair",
            },
            Self::RedundancyMinViableSymbols => MeshConfigKeySpec {
                wire_name: "redundancy.min_viable_symbols",
                polarity: HigherMeansMoreFlow,
                unit: Symbols,
                min: 1,
                max: 4096,
                // RAISED from 3 (CIRISPersist#602). The old ceiling sat BELOW
                // the consumer's own viability floor, so no root could ever
                // configure the planner to a value it considers viable — an
                // unsatisfiable knob, not merely a mismatched one.
                owner_default: 20,
                consumer: "repair_planner",
                knob: "min_viable_symbols",
            },
            Self::RedundancyTargetHolders => MeshConfigKeySpec {
                wire_name: "redundancy.target_holders",
                polarity: HigherMeansMoreFlow,
                unit: Holders,
                min: 1,
                max: 4096,
                owner_default: 64,
                consumer: "repair_planner",
                knob: "target_holders",
            },
            Self::RedundancyMinViableHolders => MeshConfigKeySpec {
                wire_name: "redundancy.min_viable_holders",
                polarity: HigherMeansMoreFlow,
                unit: Holders,
                min: 1,
                max: 4096,
                owner_default: 64,
                consumer: "repair_planner",
                knob: "min_viable",
            },
            Self::AntientropyRoundSecs => MeshConfigKeySpec {
                wire_name: "antientropy.round_secs",
                // Longer between rounds is LESS gossip.
                polarity: LowerMeansMoreFlow,
                unit: Seconds,
                min: 1,
                max: 86_400,
                owner_default: 60,
                consumer: "antientropy_scheduler",
                knob: "round_interval",
            },
            Self::AntientropyPageLimit => MeshConfigKeySpec {
                wire_name: "antientropy.page_limit",
                polarity: HigherMeansMoreFlow,
                unit: Count,
                min: 1,
                max: 10_000,
                owner_default: 500,
                consumer: "antientropy_scheduler",
                knob: "page_limit",
            },
            Self::BackpressureSummaryOnly => MeshConfigKeySpec {
                wire_name: "backpressure.summary_only",
                // 1 = summaries instead of rows = LESS out.
                polarity: LowerMeansMoreFlow,
                unit: Flag,
                min: 0,
                max: 1,
                owner_default: 0,
                consumer: "serve_path",
                knob: "summary_only",
            },
            Self::FeatureAvStreams => MeshConfigKeySpec {
                wire_name: "feature.av_streams",
                polarity: HigherMeansMoreFlow,
                unit: Flag,
                min: 0,
                max: 1,
                owner_default: 1,
                consumer: "stream_replicator",
                knob: "av_streams_enabled",
            },
            Self::FeatureTraceReplication => MeshConfigKeySpec {
                wire_name: "feature.trace_replication",
                polarity: HigherMeansMoreFlow,
                unit: Flag,
                min: 0,
                max: 1,
                owner_default: 1,
                consumer: "trace_replicator",
                knob: "trace_replication_enabled",
            },
            Self::DescentPressureMultiplier => MeshConfigKeySpec {
                wire_name: "descent.pressure_multiplier",
                // More descent pressure = the node does LESS.
                polarity: LowerMeansMoreFlow,
                unit: CentiRatio,
                min: 100,
                max: 10_000,
                owner_default: 100,
                consumer: "descent_controller",
                knob: "pressure_multiplier",
            },
            Self::AdmissionRatePerKey => MeshConfigKeySpec {
                wire_name: "admission.rate_per_key",
                polarity: HigherMeansMoreFlow,
                unit: Count,
                min: 0,
                max: 1_000_000,
                owner_default: 600,
                consumer: "peer_write_quota",
                knob: "per_key_rows_per_window",
            },
            Self::LoadCeiling => MeshConfigKeySpec {
                wire_name: "load.ceiling",
                // More work carried at once is more flow. CC 4.2.1's "what
                // flows" covers work as well as traffic — *"relieving a
                // constraint (do less work)"* is the clause's own first
                // permitted direction.
                polarity: HigherMeansMoreFlow,
                unit: Count,
                // FLOORED AT 1, not 0. Relief that reaches zero is a halt, and
                // the halt is the other tier of the graded response — different
                // authority, no TTL. A node held at 1 still converges, slowly,
                // and recovers on its own when the relief expires; a node at 0
                // converges never and would sit there until a TTL nobody is
                // watching runs out.
                min: 1,
                max: 4096,
                // A CEILING, not a recommendation — the same reading every
                // other key's default carries. Deliberately generous: roots may
                // only tighten beneath it, so a high ceiling merely permits,
                // while one below the consumer's own operating concurrency
                // would make the knob unsatisfiable by any root (#602, and the
                // reason CONSUMER_FLOORS exists). No entry there for this key
                // yet: the consumer is being filed against CIRISServer as the
                // key lands, and a floor transcribed before it exists would be
                // a number invented here and then gated against.
                owner_default: 64,
                consumer: "background_scheduler",
                knob: "max_concurrent_tasks",
            },
        }
    }

    /// The wire spelling.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        self.spec().wire_name
    }

    /// Which direction means more flow.
    #[must_use]
    pub const fn polarity(self) -> FlowPolarity {
        self.spec().polarity
    }

    /// The unit the value is in.
    #[must_use]
    pub const fn unit(self) -> MeshConfigUnit {
        self.spec().unit
    }

    /// The processor that reads this key.
    #[must_use]
    pub const fn consumer(self) -> &'static str {
        self.spec().consumer
    }

    /// The default owner-consented value.
    #[must_use]
    pub const fn owner_default(self) -> i64 {
        self.spec().owner_default
    }

    /// Resolve a wire key name to its registered key. `None` for anything
    /// outside the closed set — the whole of CC 4.2.1 rule 2 in one function.
    #[must_use]
    pub fn from_wire(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.wire_name() == name)
    }

    /// The full `scores` dimension for this key: `mesh_config:{key}:v1`.
    #[must_use]
    pub fn dimension(self) -> String {
        format!("{DIMENSION_PREFIX}{}{DIMENSION_SUFFIX}", self.wire_name())
    }

    /// Resolve a wire dimension back to its key, or `None`.
    #[must_use]
    pub fn from_dimension(dimension: &str) -> Option<Self> {
        let rest = dimension.strip_prefix(DIMENSION_PREFIX)?;
        let name = rest.strip_suffix(DIMENSION_SUFFIX)?;
        Self::from_wire(name)
    }

    /// Is `value` inside this key's declared domain?
    #[must_use]
    pub const fn in_domain(self, value: i64) -> bool {
        let s = self.spec();
        value >= s.min && value <= s.max
    }

    /// **`most-restrictive-across-roots`, as a binary operator.** The one of
    /// `a` / `b` that means LESS flow, per this key's [`FlowPolarity`].
    ///
    /// Commutative, associative and idempotent — a min or a max over a total
    /// order — which is precisely why a fold built from it cannot depend on
    /// root ORDER. CC calls most-restrictive *forced, not preferred*; an
    /// order-sensitive combiner would make it preferred, and
    /// [`tests::the_fold_is_invariant_under_every_permutation_of_the_roots`]
    /// is the executed proof it is not.
    #[must_use]
    pub const fn more_restrictive_of(self, a: i64, b: i64) -> i64 {
        match self.polarity() {
            // Less flow = smaller.
            FlowPolarity::HigherMeansMoreFlow => {
                if a <= b {
                    a
                } else {
                    b
                }
            }
            // Less flow = larger.
            FlowPolarity::LowerMeansMoreFlow => {
                if a >= b {
                    a
                } else {
                    b
                }
            }
        }
    }

    /// **`relieve-never-expand`, as a predicate.** Does `candidate` mean MORE
    /// flow than `baseline`?
    ///
    /// The exact complement of [`Self::more_restrictive_of`]: `candidate`
    /// expands iff the more-restrictive of the two is `baseline` and they
    /// differ. Written that way rather than as a second comparison so the two
    /// ratified rules cannot come to disagree about which way a key points —
    /// rule #9, one predicate one implementation.
    #[must_use]
    pub const fn expands_beyond(self, candidate: i64, baseline: i64) -> bool {
        candidate != baseline && self.more_restrictive_of(candidate, baseline) == baseline
    }

    /// `candidate` clamped so it never expands past `baseline`. The fold's
    /// enforcement of rule 1.
    #[must_use]
    pub const fn clamp_to_consent(self, candidate: i64, baseline: i64) -> i64 {
        if self.expands_beyond(candidate, baseline) {
            baseline
        } else {
            candidate
        }
    }
}

impl std::fmt::Display for MeshConfigKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.wire_name())
    }
}

impl From<MeshConfigKey> for String {
    fn from(k: MeshConfigKey) -> Self {
        k.wire_name().to_owned()
    }
}

impl<'de> serde::Deserialize<'de> for MeshConfigKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::from_wire(&s).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "{s:?} is not a registered mesh_config key (CC 4.2.1 rule 2: the registry is \
                 closed — a key naming no consumer processor is refused)"
            ))
        })
    }
}

/// **What the node's owner consented to**, per key. The ceiling
/// `relieve-never-expand` is measured against.
///
/// Node config is SELF (#324) — so the baseline is the node's OWN value,
/// supplied by the host, never carried on an incoming row. A baseline read off
/// the row being judged would let the row authorise itself, which is the
/// caller-supplied-decision-bool class this repo closed in #377.
///
/// Sparse: any key the host does not pin falls back to
/// [`MeshConfigKey::owner_default`].
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MeshConfigBaseline {
    /// `(key, owner-consented value)`, sparse.
    pub pinned: Vec<(MeshConfigKey, i64)>,
}

impl MeshConfigBaseline {
    /// The node's default posture: every key at its `owner_default`.
    #[must_use]
    pub fn owner_defaults() -> Self {
        Self { pinned: Vec::new() }
    }

    /// Pin one key. Out-of-domain values are clamped into the key's domain
    /// rather than rejected — this is the OWNER's own number, and a host that
    /// asks for something unrepresentable should get the nearest representable
    /// thing, not a plane that silently stops folding.
    #[must_use]
    pub fn with(mut self, key: MeshConfigKey, value: i64) -> Self {
        let s = key.spec();
        let clamped = value.clamp(s.min, s.max);
        self.pinned.retain(|(k, _)| *k != key);
        self.pinned.push((key, clamped));
        self
    }

    /// The consented value for `key`.
    #[must_use]
    pub fn get(&self, key: MeshConfigKey) -> i64 {
        self.pinned
            .iter()
            .find(|(k, _)| *k == key)
            .map_or_else(|| key.owner_default(), |(_, v)| *v)
    }
}

// ─────────────────────────────────────────────────────────────────────────
//  Form (CC 4.2.1 rule 3)
// ─────────────────────────────────────────────────────────────────────────

/// Emergency relief or a durable setting. CC 4.2.1 rule 3 gives them different
/// authority and different lifetimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshConfigForm {
    /// **Threshold-1.** One holder, acting alone, may relieve — and it expires:
    /// [`field::VALID_UNTIL`] is mandatory and bounded by
    /// [`EMERGENCY_MAX_TTL_HOURS`], and the same holder may not chain one
    /// window straight onto the last
    /// ([`MeshConfigRefusalReason::BackToBackRenewal`]).
    ///
    /// The bound is the whole safety argument: *"the emergency path must not
    /// become the government"* (#570's fourth design wall). Single-holder
    /// changes expire **by construction**, so the government is a thing you
    /// have to keep being, not a thing you become by acting once.
    Emergency,
    /// Permanent until superseded, and correspondingly harder to get. CC:
    /// *"durable settings require **the root's own quorum** ratifying the
    /// emergency's `payload_sha256`."*
    ///
    /// **Two doors, and which two is a reading of an ambiguous clause.** Both
    /// are pinned by
    /// [`tests::cc_421_rule_3_is_read_as_unilateral_not_unexercised`], which
    /// quotes the sentence, so if CC disambiguates in either direction it fails
    /// loudly rather than sitting here looking settled:
    ///
    /// 1. **Conversion.** The row names the emergency it makes durable
    ///    ([`field::RATIFIES`]); that emergency must be one this node holds, on
    ///    the same key and root, agreeing about the value.
    /// 2. **Cold durable, under the root's own quorum.** No prior emergency —
    ///    admitted iff the act is not UNILATERAL. For a
    ///    [`RootKind::Family`](super::trust_root::RootKind::Family) root that
    ///    means ≥m distinct seated holders scrubbed this row, counted by the
    ///    same [`family_quorum_over`](super::trust_root::family_quorum_over)
    ///    that charters roots. For a
    ///    [`RootKind::Key`](super::trust_root::RootKind::Key) root it means the
    ///    root ITSELF signed — *"1-of-1 is a legitimate quorum for a root you
    ///    alone own"*, which is
    ///    [`trust_root`](super::trust_root)'s own doctrine, not a hole opened
    ///    here. A CONFERRED delegate is refused on both arms: a delegation is
    ///    not a quorum, and that is where this door actually bites.
    ///
    /// # The reading, and the one it replaced
    ///
    /// This module first shipped the STRICT reading — cold durable refused
    /// outright, so a setting became durable only by having been *exercised*.
    /// It was overturned on **CC 4.2.1 rule (4)**, which states the reason the
    /// TTL exists: *"relief expires because it is **unilateral**; the halt
    /// carries no TTL because its exit is the named resumption."* The bound
    /// attaches to `threshold-1`, not to emergency-ness — so what earns
    /// durability is **quorum**, not history. Under the strict reading a full
    /// quorum act was still barred from durability unless it happened to
    /// ratify some prior *unilateral* one, which makes quorum weaker than rule
    /// (4)'s own logic and makes a single holder the agenda-setter for every
    /// durable setting the mesh can hold.
    ///
    /// Two consequences settled it. Strict made a durable restriction that was
    /// never an emergency **unreachable forever** — a fresh mesh could hold no
    /// durable `mesh_config` until someone fired a 72-hour emergency to
    /// bootstrap one, which is the circular-at-genesis class. And it forced
    /// *every* durable change through the emergency channel, which is the most
    /// direct available route to "the emergency path becomes the government" —
    /// the property it was meant to protect. Compare CC 3.4.14 R4 on another
    /// plane: *"marking everything is the same failure as marking nothing."*
    ///
    /// The honest counter, kept because it is not nothing: *"**the**
    /// emergency's `payload_sha256`"* is a definite article and does
    /// presuppose an emergency. But rule 3 is titled *"Emergency relief is
    /// TTL-bounded"* — its subject is the emergency path, so it specifies the
    /// CONVERSION case rather than enumerating every door to durability, and
    /// reading its silence as prohibition is the fail-closed-and-wrong trade
    /// CIRISPersist#590 exists to prevent.
    ///
    /// What makes this safe either way is rule 1: a cold durable row can only
    /// ever RESTRICT, because [`fold_mesh_config`] clamps it. The dangerous
    /// direction was already closed by construction, so "must have been
    /// exercised" bought little and cost reachability.
    ///
    /// Argued out with CIRISPersist#571's agent; the reasoning above is
    /// substantially theirs.
    Durable,
}

impl MeshConfigForm {
    /// The stable program token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Emergency => "emergency",
            Self::Durable => "durable",
        }
    }

    /// Parse the wire token.
    #[must_use]
    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "emergency" => Some(Self::Emergency),
            "durable" => Some(Self::Durable),
            _ => None,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
//  Typed refusals (#565 style)
// ─────────────────────────────────────────────────────────────────────────

/// **WHICH branch refused** a mesh-config row.
///
/// Closed, snake_case serde tokens, [`Self::as_str`] returning the SAME token,
/// no `Other`/`Unspecified` catch-all — the
/// [`KeyRefusalReason`](super::register::KeyRefusalReason) discipline #565
/// shipped and #570 asks 2–5 already ship to this consumer. **The token set is
/// the downstream contract and this mapping is APPEND-ONLY.**
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshConfigRefusalReason {
    /// The envelope `dimension` is not `mesh_config:{key}:v1`. Wrong door.
    DimensionMismatch,
    /// **CC 4.2.1 rule 2, the closed registry.** The row names a key outside
    /// [`MeshConfigKey::ALL`], or its dimension and its [`field::KEY`]
    /// disagree about which key it sets. A key naming no consumer processor
    /// cannot be set — and a row whose two self-descriptions disagree is
    /// refused rather than resolved toward either, the same call
    /// `trust_root::job_dimension_admits` makes.
    UnknownKey,
    /// A field the fold needs is missing or the wrong JSON type —
    /// [`field::VALUE`] not an integer, [`field::ROOT_REF`] absent,
    /// [`field::FORM`] not one of the two tokens, [`field::VALID_UNTIL`]
    /// unparseable.
    MalformedEnvelope,
    /// The value is outside the key's declared `[min, max]`.
    ValueOutOfDomain,
    /// No [`field::DELEGATION_ID`]. #570 ask 3's rule: an act that does not
    /// carry its own authority is indistinguishable from an unauthorized one
    /// once the actor is gone.
    Unattributed,
    /// v30.0.0 (CIRISPersist#601) — [`field::DELEGATION_ID`] is present, but it
    /// does **not** name any of the live `trust:confers:v1` edges by which the
    /// root authorises this author.
    ///
    /// [`Unattributed`](Self::Unattributed) catches an act that names NO
    /// authority. This catches one that names a **different** authority than
    /// the one it actually has — which is worse, because it reads as attributed
    /// and gets stored in a signed row that anything downstream will report as
    /// verified provenance.
    DelegationIdNotConferring,
    /// The row is not filed against the root it names, so the fold's
    /// `list_attestations_for(root)` read would never see it. A row stored and
    /// permanently uncounted is the preserve-set ≠ verified-set class (#541).
    NotFiledAgainstRoot,
    /// This node holds no live `trust:accepts:v1` edge to the named root. **The
    /// subscription is the trust edge** (CC 4.2.1), so a root this node has not
    /// subscribed to has nothing to say to it — and un-trusting is one row,
    /// which is the T3 lever CC names.
    RootNotTrusted,
    /// The author is neither the root itself nor a key the root has conferred
    /// to by a live `trust:confers:v1` `delegates_to`. CC 4.2.1 puts the
    /// authority *on the delegation plane*; this is that sentence as a gate.
    AuthorNotRootAuthorized,
    /// The author's own scrub signature did not verify against pubkeys resolved
    /// from THIS node's directory (#377 — never pubkeys carried on the row).
    UnverifiableSignature,
    /// **CC 4.2.1 rule 3.** An [`Emergency`](MeshConfigForm::Emergency) row
    /// carries no [`field::VALID_UNTIL`]. Relief that does not expire is not
    /// relief, it is government.
    TtlMissing,
    /// **CC 4.2.1 rule 3.** The emergency window exceeds
    /// [`EMERGENCY_MAX_TTL_HOURS`], or ends before it starts.
    TtlTooLong,
    /// **CC 4.2.1 rule 3.** *"not renewable back-to-back by the same holder"* —
    /// this author already holds an emergency row on this `(root, key)` whose
    /// window has not closed before the new one opens. Chaining 72-hour
    /// windows is how a unilateral lever becomes a permanent one.
    BackToBackRenewal,
    /// A [`Durable`](MeshConfigForm::Durable) row NAMES a
    /// [`field::RATIFIES`] that does not resolve to an emergency this node
    /// holds on the same root and key with the same value. Ratification of
    /// nothing is not ratification.
    ///
    /// Note what this is NOT: a durable row naming no emergency at all is the
    /// cold-durable door, judged by
    /// [`DurableWithoutRootQuorum`](Self::DurableWithoutRootQuorum).
    DurableUnratified,
    /// A **cold** [`Durable`](MeshConfigForm::Durable) row — one naming no
    /// prior emergency — that did not reach **the root's own quorum**.
    ///
    /// CC 4.2.1 rule 3 gives durability to quorum, and rule 4 says why:
    /// *"relief expires because it is unilateral."* So a durable setting with
    /// no emergency behind it must not be a unilateral act. A conferred
    /// delegate is refused here on both root arms — a delegation is not a
    /// quorum — as is a family-root row that fewer than m distinct seated
    /// holders scrubbed.
    ///
    /// The one act this does NOT refuse is a single-key root signing for
    /// itself: 1-of-1 is that root's whole quorum, which is
    /// [`trust_root`](super::trust_root)'s own doctrine and not a carve-out
    /// invented here.
    DurableWithoutRootQuorum,
    /// **CC 4.2.1 rule 1, at the door.** The value means MORE flow than this
    /// node's own baseline. *"No key may cause a node to share more than its
    /// owner consented to."*
    ///
    /// Refusing here is the LOUD half; [`fold_mesh_config`] clamps
    /// unconditionally at read time, which is the half that holds for rows this
    /// door never saw.
    ExpandsBeyondConsent,
}

impl MeshConfigRefusalReason {
    /// The stable program token — identical to the serde token.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::DimensionMismatch => "dimension_mismatch",
            Self::UnknownKey => "unknown_key",
            Self::MalformedEnvelope => "malformed_envelope",
            Self::ValueOutOfDomain => "value_out_of_domain",
            Self::Unattributed => "unattributed",
            Self::DelegationIdNotConferring => "delegation_id_not_conferring",
            Self::NotFiledAgainstRoot => "not_filed_against_root",
            Self::RootNotTrusted => "root_not_trusted",
            Self::AuthorNotRootAuthorized => "author_not_root_authorized",
            Self::UnverifiableSignature => "unverifiable_signature",
            Self::TtlMissing => "ttl_missing",
            Self::TtlTooLong => "ttl_too_long",
            Self::BackToBackRenewal => "back_to_back_renewal",
            Self::DurableUnratified => "durable_unratified",
            Self::DurableWithoutRootQuorum => "durable_without_root_quorum",
            Self::ExpandsBeyondConsent => "expands_beyond_consent",
        }
    }

    /// Every variant, in declaration order — the closed set.
    pub const ALL: &'static [Self] = &[
        Self::DimensionMismatch,
        Self::UnknownKey,
        Self::MalformedEnvelope,
        Self::ValueOutOfDomain,
        Self::Unattributed,
        Self::DelegationIdNotConferring,
        Self::NotFiledAgainstRoot,
        Self::RootNotTrusted,
        Self::AuthorNotRootAuthorized,
        Self::UnverifiableSignature,
        Self::TtlMissing,
        Self::TtlTooLong,
        Self::BackToBackRenewal,
        Self::DurableUnratified,
        Self::DurableWithoutRootQuorum,
        Self::ExpandsBeyondConsent,
    ];
}

impl std::fmt::Display for MeshConfigRefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of a mesh-config admission attempt. `Refused` is a **policy**
/// outcome, not an error: rows arrive unsolicited on a replication plane, so
/// every gate failure resolves deterministically and safe-to-re-offer rather
/// than aborting a loop. Backend/IO failures still surface as `Err`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshConfigOutcome {
    /// Admitted and stored.
    Admitted,
    /// v62.0.0 (wave GC7; CC rc21 item 14, CC 2.7.3) — **kept and
    /// concluding nothing**: the row is stored, and the fold
    /// ([`fold_mesh_config`]) does not count it, for the reason named. It is
    /// not a refusal: the same row set folds the same way whichever row
    /// arrived first.
    Kept {
        /// Why it concludes nothing (a [`MeshConfigRefusalReason`] token).
        reason: MeshConfigRefusalReason,
    },
    /// Not admitted; nothing was written.
    Refused {
        /// WHICH policy branch refused.
        reason: MeshConfigRefusalReason,
    },
}

impl MeshConfigOutcome {
    /// The refusal reason, if this is a refusal.
    #[must_use]
    pub const fn refusal(&self) -> Option<MeshConfigRefusalReason> {
        match self {
            Self::Admitted | Self::Kept { .. } => None,
            Self::Refused { reason } => Some(*reason),
        }
    }

    /// v62.0.0 (wave GC7) — the reason a kept row concludes nothing, if it
    /// was kept so.
    #[must_use]
    pub const fn kept_reason(&self) -> Option<MeshConfigRefusalReason> {
        match self {
            Self::Kept { reason } => Some(*reason),
            Self::Admitted | Self::Refused { .. } => None,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
//  Envelope builder
// ─────────────────────────────────────────────────────────────────────────

/// Build the canonical envelope of a mesh-config row. Defined here so a
/// producer and this node's fold agree byte-for-byte about where each value
/// lives.
///
/// `valid_until` is `Option` because only [`MeshConfigForm::Emergency`]
/// requires it — but a durable row MAY still carry one, and the fold honours it
/// either way. `ratifies` is `Option` for the mirror reason.
///
/// Eight positional arguments, and a builder struct would be nicer. It is
/// deliberately NOT one: every argument here is a field the fold and the
/// admission door both read by name, and the whole value of this function is
/// that there is exactly one place the envelope's shape is written. A builder
/// with defaults would let a producer omit `root_ref` or `delegation_id` and
/// get a row that parses, stores, and is then refused or silently uncounted —
/// which is the failure this function exists to make impossible at the call
/// site.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn mesh_config_envelope(
    key: MeshConfigKey,
    value: i64,
    root_ref: &str,
    form: MeshConfigForm,
    valid_until: Option<DateTime<Utc>>,
    delegation_id: &str,
    ratifies: Option<&str>,
    grounds: &str,
) -> serde_json::Value {
    let mut env = serde_json::json!({
        "dimension": key.dimension(),
        field::KEY: key.wire_name(),
        field::VALUE: value,
        field::ROOT_REF: root_ref,
        field::FORM: form.as_str(),
        field::DELEGATION_ID: delegation_id,
        field::GROUNDS: grounds,
    });
    if let Some(vu) = valid_until {
        // CC 2.6.2: a signed instant is `.sssZ` (v61 S3).
        env[field::VALID_UNTIL] =
            serde_json::Value::String(crate::federation::admission::render_signed_instant(vu));
    }
    if let Some(r) = ratifies {
        env[field::RATIFIES] = serde_json::Value::String(r.to_owned());
    }
    env
}

// ─────────────────────────────────────────────────────────────────────────
//  Envelope readers
// ─────────────────────────────────────────────────────────────────────────

fn env_str<'a>(row: &'a Attestation, key: &str) -> Option<&'a str> {
    row.attestation_envelope.get(key)?.as_str()
}

fn env_nonempty<'a>(row: &'a Attestation, key: &str) -> Option<&'a str> {
    env_str(row, key).filter(|s| !s.is_empty())
}

fn env_i64(row: &Attestation, key: &str) -> Option<i64> {
    row.attestation_envelope.get(key)?.as_i64()
}

fn env_time(row: &Attestation, key: &str) -> Option<DateTime<Utc>> {
    env_str(row, key)?.parse::<DateTime<Utc>>().ok()
}

/// Is `dimension` on this plane at all?
#[must_use]
pub fn is_mesh_config_dimension(dimension: &str) -> bool {
    MeshConfigKey::from_dimension(dimension).is_some()
}

/// **One row, parsed into the four facts the fold needs**, or `None` if it is
/// not a well-formed mesh-config row.
///
/// Deliberately the SAME parse the admission door runs, so a row cannot be
/// admitted under one reading and folded under another. Note in particular that
/// the `dimension` and the [`field::KEY`] must AGREE — a row claiming
/// `mesh_config:feature.av_streams:v1` while setting
/// `admission.rate_per_key` is refused rather than resolved toward either.
#[must_use]
fn parse_row(row: &Attestation) -> Option<ParsedRow> {
    let dimension = env_str(row, "dimension")?;
    let key = MeshConfigKey::from_dimension(dimension)?;
    if env_str(row, field::KEY)? != key.wire_name() {
        return None;
    }
    let value = env_i64(row, field::VALUE)?;
    if !key.in_domain(value) {
        return None;
    }
    let root_ref = env_nonempty(row, field::ROOT_REF)?.to_owned();
    let form = MeshConfigForm::from_wire(env_str(row, field::FORM)?)?;
    // Present-but-unparseable is a REFUSAL, not "no TTL": treating a garbled
    // expiry as absent would make a malformed emergency row immortal.
    let valid_until = match row.attestation_envelope.get(field::VALID_UNTIL) {
        None => None,
        Some(serde_json::Value::Null) => None,
        Some(_) => Some(env_time(row, field::VALID_UNTIL)?),
    };
    Some(ParsedRow {
        key,
        value,
        root_ref,
        form,
        valid_until,
    })
}

/// v62.0.0 (wave GC7; CC rc21 item 14) — **CC 4.2.1 rule (3) as a fold.**
/// "A holder's relief on a key whose own earlier relief there was in force
/// at the new one's `asserted_at` concludes nothing." Of `rows` (one key and
/// root's held rows, parsed), the ids of the emergency reliefs that conclude
/// nothing for that reason.
///
/// "In force" is read as *concluding*: the reliefs are walked in
/// `(asserted_at, attestation_id)` order, and a relief is back-to-back when
/// an EARLIER relief of the same holder that itself concluded was in force
/// at its `asserted_at`. So a relief that concludes nothing never makes a
/// later one back-to-back, and a fresh window after the last concluding one
/// closed is not a renewal. Strictly earlier: two reliefs at one instant are
/// neither's renewal. A function of the row set, never of arrival order.
fn back_to_back_reliefs(rows: &[(&Attestation, ParsedRow)]) -> std::collections::BTreeSet<String> {
    let mut reliefs: Vec<&(&Attestation, ParsedRow)> = rows
        .iter()
        .filter(|(_, p)| p.form == MeshConfigForm::Emergency)
        .collect();
    reliefs.sort_by(|(a, _), (b, _)| {
        a.asserted_at
            .cmp(&b.asserted_at)
            .then_with(|| a.attestation_id.cmp(&b.attestation_id))
    });
    let mut concluding: Vec<&(&Attestation, ParsedRow)> = Vec::new();
    let mut out = std::collections::BTreeSet::new();
    for relief in reliefs {
        let (r, p) = relief;
        let chained = concluding.iter().any(|(q, pq)| {
            pq.key == p.key
                && pq.root_ref == p.root_ref
                && q.attesting_key_id == r.attesting_key_id
                && q.asserted_at < r.asserted_at
                && pq.valid_until.is_none_or(|vu| vu > r.asserted_at)
        });
        if chained {
            out.insert(r.attestation_id.clone());
        } else {
            concluding.push(relief);
        }
    }
    out
}

/// The parsed shape of one mesh-config row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedRow {
    key: MeshConfigKey,
    value: i64,
    root_ref: String,
    form: MeshConfigForm,
    valid_until: Option<DateTime<Utc>>,
}

// ─────────────────────────────────────────────────────────────────────────
//  The fold
// ─────────────────────────────────────────────────────────────────────────

/// One root's own answer for one key — carried whether it won or not, so the
/// disagreement between roots is auditable rather than merely resolved.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RootValue {
    /// The root that said it.
    pub root_ref: String,
    /// What that root's newest live row asks for, **before** the
    /// relieve-never-expand clamp. Reported raw on purpose: a reader auditing a
    /// hostile root needs to see what it ASKED for, not only what it got.
    pub asked: i64,
    /// The same value after clamping to the node's baseline — what this root
    /// actually contributes to the cross-root fold.
    pub effective: i64,
    /// `true` iff the clamp bit: this root tried to expand past consent.
    pub clamped: bool,
    /// The governing row's `attestation_id`.
    pub row_id: String,
    /// Emergency or durable.
    pub form: MeshConfigForm,
    /// The governing row's TTL, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// The resolved setting for one key: what the node runs, and every root's
/// answer that produced it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MeshConfigSetting {
    /// The registered key.
    pub key: MeshConfigKey,
    /// Which direction means more flow — carried so a consumer can check the
    /// fold's arithmetic without re-deriving the registry.
    pub polarity: FlowPolarity,
    /// The unit `baseline` and `effective` are in.
    pub unit: MeshConfigUnit,
    /// What the node's owner consented to.
    pub baseline: i64,
    /// **What the node runs.** Never means more flow than `baseline`.
    pub effective: i64,
    /// `true` iff some root moved this key off the baseline.
    pub relieved: bool,
    /// The root whose value bound, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by_root: Option<String>,
    /// That root's governing row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_id: Option<String>,
    /// Its author — WHO turned the knob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// The `delegates_to` id they acted under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_id: Option<String>,
    /// Emergency or durable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<MeshConfigForm>,
    /// When the binding value stops applying.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// The grounds recorded. Never interpreted by persist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grounds: Option<String>,
    /// **Every** root's answer, sorted by `root_ref` — including the ones that
    /// lost and the ones that were clamped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_root: Vec<RootValue>,
    /// Roots whose value was clamped for expanding past consent, sorted. The
    /// enumeration a compromised-root review reads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clamped_roots: Vec<String>,
}

/// What this node's held mesh-config rows say, right now.
///
/// A derived STATE, not a sentence — a pure function of held rows and the
/// node's own baseline, recomputed at read time, converging on every node
/// without coordination once the rows have travelled.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MeshConfigFold {
    /// The node the fold is about.
    pub node_key_id: String,
    /// Every trust root folded, sorted. A node with two roots folds both and
    /// takes the tightest per key.
    pub roots: Vec<String>,
    /// One entry per registered key — **all twelve, always**, even when no root
    /// has spoken about it. A consumer reading a config plane should never have
    /// to distinguish "not set" from "not returned"; an absent key is exactly
    /// how a knob silently keeps a stale value.
    pub settings: Vec<MeshConfigSetting>,
    /// v30.0.0 (CIRISPersist#601) — roots this node is subscribed to whose rows
    /// **could not be read**, sorted. Empty on every backend that can answer.
    ///
    /// **The field above states the rule this one was breaking.** `settings`
    /// returns all twelve keys always, because *"a consumer should never have to
    /// distinguish 'not set' from 'not returned'"*. [`resolve_mesh_config`] then
    /// swallowed `Error::Unsupported` per root, so **"this backend cannot answer
    /// for root R" and "root R said nothing" were the same answer** — the
    /// identical defect one level up, for roots instead of keys.
    ///
    /// The direction matters on this plane specifically. `mesh_config` only ever
    /// *restricts*, so a root that silently contributes nothing renders as a
    /// node under **fewer** restrictions than it consented to. A broken backend
    /// read as an unconstrained node is the wrong way to fail here.
    ///
    /// Reported by CIRISServer, who worked around it by gathering per-root and
    /// reporting `unreadable_roots` separately — the same shape, one layer out,
    /// which is where it belongs but not where it should have been necessary.
    /// They record it as the fifth independent instance of this class in the
    /// project (`ScoreOutcome`, `RetentionOutcome`, edge's withhold ledger,
    /// their operator surface, and this).
    ///
    /// **NOT COVERED BY AN AUTOMATED WITNESS, stated rather than implied.** All
    /// three shipped backends implement `list_attestations_for`, so none of
    /// them can produce `Unsupported` and no test in this repo reaches the arm
    /// that fills this field. Exercising it needs a `FederationDirectory`
    /// double, and that trait has **78 required methods** — disproportionate to
    /// build for one arm, and the second time this cycle a testing gap has come
    /// from the trait's size. A composable test-support directory is filed
    /// separately. Until it exists, treat this field as reasoned-correct and
    /// unwitnessed; the consumer that reported the defect is the one exercising
    /// it, through their own directory implementation.
    ///
    /// v62.0.0 (PX-fix3) — ALWAYS EMPTY now: a root whose read cannot be
    /// answered (`Unsupported`) fails `resolve_mesh_config` instead of being
    /// folded as fewer restrictions and reported here (I2190). The field
    /// stays for the wire shape adopters read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable_roots: Vec<String>,
}

impl MeshConfigFold {
    /// The effective value for `key`. Infallible: every key is always present.
    #[must_use]
    pub fn effective(&self, key: MeshConfigKey) -> i64 {
        self.settings
            .iter()
            .find(|s| s.key == key)
            .map_or_else(|| key.owner_default(), |s| s.effective)
    }

    /// The resolved setting for `key`.
    #[must_use]
    pub fn setting(&self, key: MeshConfigKey) -> Option<&MeshConfigSetting> {
        self.settings.iter().find(|s| s.key == key)
    }

    /// A flag key as a bool. `Flag` keys carry `0`/`1`; this is the ONE place
    /// that mapping happens, so a consumer cannot invent a second one.
    #[must_use]
    pub fn flag(&self, key: MeshConfigKey) -> bool {
        self.effective(key) != 0
    }
}

/// **The pure fold** — a function of `(node_key_id, baseline, rows, now)` and
/// nothing else.
///
/// # Per root, then across roots
///
/// 1. **Drop what does not count.** A row counts for `(root, key)` iff it
///    parses ([`parse_row`]), its `root_ref` is that root, the root is in
///    `roots`, `asserted_at <= now`, and its `valid_until` (if any) is strictly
///    after `now`. **TTL-expired rows drop at read time** — #570's own wording,
///    and the reason an expired relief needs no revocation and no reachable
///    author.
/// 2. **Newest wins within a root**, ordered by
///    `(asserted_at, more-restrictive, attestation_id)`.
///    - `asserted_at` alone is not a total order, and two rows at one instant
///      is exactly what an author constructs to let each node pick its own
///      answer;
///    - **at a tie, the MORE RESTRICTIVE value wins** — the only safe
///      direction, and the same call `quarantine::fold_quarantine` makes when
///      it lets withhold beat release at equal timestamps. A relaxation lost to
///      a tie-break is recoverable by another row; a relaxation WON by a
///      tie-break is not recoverable by anything;
///    - `attestation_id` breaks the remainder, so the fold is a function of the
///      row set and never of arrival order.
/// 3. **Clamp to consent** (CC 4.2.1 rule 1). Each root's winning value is
///    clamped so it cannot mean more flow than `baseline`. A root that tried to
///    expand contributes exactly `baseline` and is named in `clamped_roots`.
/// 4. **Most restrictive across roots** (CC 4.2.1 rule 2), by
///    [`MeshConfigKey::more_restrictive_of`] — a min-or-max over a total order,
///    so the result cannot depend on the order the roots are visited.
///
/// Step 3 before step 4 is load-bearing. Clamping AFTER the cross-root fold
/// would let an expanding root's value participate in the comparison, where it
/// can only ever lose (it means more flow than the baseline every other root is
/// bounded by) — so the two orders agree on the effective VALUE. What they do
/// not agree on is attribution: fold-then-clamp would let a hostile root's
/// number appear in `per_root[].effective` as though the node had considered
/// running it. Clamping first means every number this fold reports as effective
/// is one the node would actually run.
#[must_use]
pub fn fold_mesh_config(
    node_key_id: &str,
    baseline: &MeshConfigBaseline,
    roots: &[String],
    rows: &[Attestation],
    now: DateTime<Utc>,
) -> MeshConfigFold {
    let mut sorted_roots: Vec<String> = roots.to_vec();
    sorted_roots.sort();
    sorted_roots.dedup();

    let mut settings: Vec<MeshConfigSetting> = Vec::with_capacity(MeshConfigKey::ALL.len());

    for &key in MeshConfigKey::ALL {
        let base = baseline.get(key);
        let mut per_root: Vec<RootValue> = Vec::new();

        for root in &sorted_roots {
            // Step 1 — the counting rules.
            let on_key: Vec<(&Attestation, ParsedRow)> = rows
                .iter()
                .filter_map(|r| parse_row(r).map(|p| (r, p)))
                .filter(|(_, p)| p.key == key && &p.root_ref == root)
                .collect();
            // v62.0.0 (wave GC7; CC rc21 item 14) — a back-to-back relief is
            // kept and concludes nothing.
            let back_to_back = back_to_back_reliefs(&on_key);
            let mut live: Vec<(&Attestation, ParsedRow)> = on_key
                .iter()
                .filter(|(r, p)| {
                    r.asserted_at <= now
                        && p.valid_until.is_none_or(|vu| vu > now)
                        && !back_to_back.contains(&r.attestation_id)
                })
                .cloned()
                .collect();
            if live.is_empty() {
                continue;
            }
            // Step 2 — newest wins; at a tie, restriction wins. Sorts
            // ASCENDING and the LAST element governs, so the comparator ranks
            // the more-restrictive value HIGHER.
            live.sort_by(|(ra, pa), (rb, pb)| {
                ra.asserted_at
                    .cmp(&rb.asserted_at)
                    .then_with(|| {
                        let winner = key.more_restrictive_of(pa.value, pb.value);
                        if pa.value == pb.value {
                            std::cmp::Ordering::Equal
                        } else if winner == pa.value {
                            // `a` is tighter — it must sort LAST.
                            std::cmp::Ordering::Greater
                        } else {
                            std::cmp::Ordering::Less
                        }
                    })
                    .then_with(|| ra.attestation_id.cmp(&rb.attestation_id))
            });
            let (row, parsed) = &live[live.len() - 1];
            // Step 3 — clamp to consent.
            let effective = key.clamp_to_consent(parsed.value, base);
            per_root.push(RootValue {
                root_ref: root.clone(),
                asked: parsed.value,
                effective,
                clamped: effective != parsed.value,
                row_id: row.attestation_id.clone(),
                form: parsed.form,
                expires_at: parsed.valid_until,
            });
        }

        // Step 4 — most restrictive across roots.
        let mut effective = base;
        for rv in &per_root {
            effective = key.more_restrictive_of(effective, rv.effective);
        }

        // Attribution: the tightest root that actually moved the value. Ties
        // resolve to the lowest `root_ref` (per_root is already root-sorted),
        // so a two-root tie names a root deterministically on every node.
        let winner = per_root
            .iter()
            .find(|rv| rv.effective == effective && effective != base);
        let clamped_roots: Vec<String> = per_root
            .iter()
            .filter(|rv| rv.clamped)
            .map(|rv| rv.root_ref.clone())
            .collect();
        let winning_row = winner.and_then(|w| rows.iter().find(|r| r.attestation_id == w.row_id));

        settings.push(MeshConfigSetting {
            key,
            polarity: key.polarity(),
            unit: key.unit(),
            baseline: base,
            effective,
            relieved: effective != base,
            decided_by_root: winner.map(|w| w.root_ref.clone()),
            row_id: winner.map(|w| w.row_id.clone()),
            decided_by: winning_row.map(|r| r.attesting_key_id.clone()),
            delegation_id: winning_row
                .and_then(|r| env_nonempty(r, field::DELEGATION_ID))
                .map(str::to_owned),
            form: winner.map(|w| w.form),
            expires_at: winner.and_then(|w| w.expires_at),
            grounds: winning_row
                .and_then(|r| env_nonempty(r, field::GROUNDS))
                .map(str::to_owned),
            per_root,
            clamped_roots,
        });
    }

    MeshConfigFold {
        node_key_id: node_key_id.to_owned(),
        roots: sorted_roots,
        settings,
        // The pure fold reads rows; it cannot know a root was unreadable,
        // because an unreadable root contributes no row to observe.
        // [`resolve_mesh_config`] fills this after the read.
        unreadable_roots: Vec::new(),
    }
}

// ─────────────────────────────────────────────────────────────────────────
//  Authority — re-derived from this node's own verified state (#377)
// ─────────────────────────────────────────────────────────────────────────

/// v30.0.0 (CIRISPersist#601) — **what authorises this author, and by which
/// edge.**
///
/// [`root_authorizes_author`] used to return `bool`, which threw away the one
/// thing the envelope's [`field::DELEGATION_ID`] needed in order to mean
/// anything. The door required that field to be non-empty
/// ([`Unattributed`](MeshConfigRefusalReason::Unattributed)) and never checked
/// that the id named **the conferral it had just verified** — so a
/// syntactically valid but entirely unrelated id landed in a stored, signed
/// row and was then reported as provenance by anything reading it. **The
/// attribution read as verified and was not.**
///
/// Found by CIRISServer, who noted that `check_admin_action_attribution` is
/// **stricter on a lower-stakes plane** — and who declined to re-implement this
/// predicate on their side, correctly, because a second copy of an authority
/// rule is the drift shape this module exists to avoid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AuthorAuthority {
    /// The author IS the root. There is no delegation, because none is needed:
    /// *"1-of-1 is a legitimate quorum for a root you alone own"*. Nothing to
    /// bind [`field::DELEGATION_ID`] to, so the door keeps requiring it
    /// non-empty and treats it as a self-attribution label rather than
    /// inventing a wire contract for a delegation that does not exist.
    Inherent,
    /// One or more live `trust:confers:v1` edges confer on this author. The
    /// declared `delegation_id` MUST be one of these — sorted, so the refusal
    /// message is stable.
    Conferred(Vec<String>),
    /// Nothing authorises this author.
    None,
}

// ─────────────────────────────────────────────────────────────────────────
//  The admission door
// ─────────────────────────────────────────────────────────────────────────

/// **The config door.** Admit and store one mesh-config row.
///
/// Verify-before-mutation (AV-9): every gate below runs BEFORE any row is
/// written, and a refusal writes nothing.
///
/// v62.0.0 (WD-fix6) — a HOLD is not a refusal: when the final put's
/// statement door HOLDS the row (a fold condition not yet met; WD-fix4 routes
/// a statement-carrying row through the statement funnel), the answer is the
/// gate's error, as before, but the statement is KEPT and concludes when what
/// it waits for arrives. Told apart structurally by
/// [`kept_waiting`](super::attestation_admit::kept_waiting) (the fold's held
/// state, `fold::why_held`), never by the error's text; a re-offer is a no-op
/// on the statement id.
///
/// `node_key_id` is the node whose subscription and consent are being judged —
/// its live trust edges decide [`RootNotTrusted`](MeshConfigRefusalReason::RootNotTrusted),
/// and its `baseline` decides
/// [`ExpandsBeyondConsent`](MeshConfigRefusalReason::ExpandsBeyondConsent).
///
/// A row that clears every gate is stored through the ordinary
/// `put_attestation` path, which re-runs the shared namespace/reserved-prefix
/// admission. A row that arrives on the **replication plane** instead never
/// reaches this door at all — which is exactly why [`fold_mesh_config`] clamps
/// unconditionally rather than trusting that this ran.
pub async fn record_mesh_config_row<F>(
    _directory: &F,
    _node_key_id: &str,
    _baseline: &MeshConfigBaseline,
    _row: &Attestation,
    _now: DateTime<Utc>,
) -> Result<MeshConfigOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "record_mesh_config_row",
    })
}

// ─────────────────────────────────────────────────────────────────────────
//  The read-time answer
// ─────────────────────────────────────────────────────────────────────────
