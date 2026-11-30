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

use chrono::{DateTime, Duration, Utc};

use super::attestation_query::{AttestationQuery, FOLD_PAGE};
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

/// **CC 4.2.1's authority sentence, as a predicate.** May `author` set config
/// under `root_ref`?
///
/// Two ways, and only two:
///
/// - `author == root_ref` — the root speaking for itself;
/// - a live `delegates_to(root → author)` labelled `trust:confers:v1` — the
///   conferral leg, which is the plane CC names verbatim (*"the trust root,
///   acting on the CC 3.2 delegation plane (`trust:confers:v1`)"*).
///
/// Read from the node's OWN stored rows, never from anything the incoming row
/// carries (#377: a caller-supplied decision is a forgeable bypass). Live means
/// non-tombstoned, non-expired, federation-tier — the same four predicates
/// [`trust_root_valid`](super::trust_root::trust_root_valid) applies, reached
/// through [`trusted_roots_of`](super::trust_root::trusted_roots_of)'s module
/// rather than re-implemented here.
///
/// **No accord-holder arm exists**, deliberately: CC 4.2.1 confines
/// `HUMANITY_ACCORD` signatures to `EmergencyShutdown` and its named siblings
/// and says the mesh-config author is *"never the accord's ceremony plane"*.
/// Widening that scope is the thing CIRISConstitution#57 was opened to avoid.
pub(crate) async fn root_authorizes_author<F>(
    directory: &F,
    root_ref: &str,
    author: &str,
    now: DateTime<Utc>,
) -> Result<AuthorAuthority, Error>
where
    F: FederationDirectory + ?Sized,
{
    if root_ref == author {
        return Ok(AuthorAuthority::Inherent);
    }
    // v62.0.0 (KB-fix1; CC 3.2 at rc22 `87abd2d`, CC 4.2.1) — the bundle
    // root acts through its holders in force: an author that is one of them
    // is the root acting on the delegation plane (an emergency stands on one
    // holder, 72 h; a durable setting is counted below,
    // `root_quorum_reached`). Any other author is not authorized by this
    // root: a keyless lineage confers by no row of its own id.
    if let Some(holders) = super::trust_root::bundle_root_holders(directory, root_ref).await? {
        return Ok(if holders.iter().any(|h| h == author) {
            AuthorAuthority::Inherent
        } else {
            AuthorAuthority::None
        });
    }
    // The root's conferrals to the author and the root's composers naming
    // them — the rows the tombstone fold and the filter below read (the
    // trust-root walks' shape, v53.1.7).
    let mut rows = Vec::new();
    let mut pages = AttestationQuery::by(root_ref, FOLD_PAGE)
        .attested_to(author)
        .types(&[super::types::attestation_type::DELEGATES_TO])
        .dimension(super::trust_root::TRUST_CONFERS_DIMENSION)
        .pages();
    let read: Result<(), Error> = async {
        while let Some(page) = pages.next(directory).await? {
            rows.extend(page);
        }
        Ok(())
    }
    .await;
    let by_root = match read {
        Ok(()) => {
            super::trust_root::with_slice_composers(directory, rows, None, Some(root_ref)).await?
        }
        Err(e) => return Err(e),
    };
    let refs: Vec<&Attestation> = by_root.iter().collect();
    let dead = super::trust_root::tombstoned_ids(&refs);
    let mut conferring: Vec<String> = by_root
        .iter()
        .filter(|a| {
            a.attestation_type == super::types::attestation_type::DELEGATES_TO
                && a.attested_key_id == author
                && a.tier == super::types::attestation_tier::FEDERATION
                && !dead.contains(&a.attestation_id)
                && !a.expires_at.is_some_and(|e| e <= now)
                && env_str(a, "dimension") == Some(super::trust_root::TRUST_CONFERS_DIMENSION)
        })
        .map(|a| a.attestation_id.clone())
        .collect();
    if conferring.is_empty() {
        return Ok(AuthorAuthority::None);
    }
    conferring.sort();
    Ok(AuthorAuthority::Conferred(conferring))
}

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

/// **"The root's own quorum" (CC 4.2.1 rule 3), as a predicate over one row.**
///
/// What counts depends on what kind of thing the root is, resolved once through
/// [`resolve_family_root`](super::trust_root::resolve_family_root) — the same
/// function [`trust_root_valid`](super::trust_root::trust_root_valid) uses to
/// pick its arm, so the two can never disagree about which arm a root is on:
///
/// - **Family root** — ≥m distinct SEATED holders must have scrubbed this row,
///   counted by [`family_quorum_over`](super::trust_root::family_quorum_over):
///   the row's full scrub set intersected with the family's own
///   revocation-folded roster, each survivor hybrid-verified against pubkeys
///   from THIS node's directory, against a threshold floored at a strict
///   majority of that roster. Not a second m-of-n implementation — the one
///   that charters roots.
/// - **Key root** — the root itself must be the author. *"1-of-1 is a
///   legitimate quorum for a root you alone own"* is
///   [`trust_root`](super::trust_root)'s stated doctrine, and this is where it
///   is being relied on rather than quietly assumed.
///
/// **A conferred delegate fails on both arms.** That is the whole bite of this
/// gate: a `trust:confers:v1` grant lets a key act for the root at
/// threshold-1 — which is exactly what CC 4.2.1 rule 4 says must expire — so
/// it can raise a bounded emergency and it cannot make anything permanent
/// alone.
async fn root_quorum_reached<F>(
    directory: &F,
    root_ref: &str,
    row: &Attestation,
) -> Result<bool, Error>
where
    F: FederationDirectory + ?Sized,
{
    // v31.0.0 (CIRISPersist#648) — the constitutional family is judged on the
    // FAMILY arm or not at all.
    //
    // The `None` arm below is correct for a key root, where authorship IS the
    // 1-of-1 quorum. It is a silent downgrade for a FAMILY root that this node
    // simply has not seeded yet: `humanity-accord` holds no key, so
    // "did a key literally named humanity-accord sign this" is a question no
    // legitimate signer can answer and a squatted key id can. On a pre-genesis
    // node that turned a strict-majority count into a string comparison. Absence of the family
    // row is not permission to use a weaker rule about it.
    // v62.0.0 (KB-fix1; CC 3.2 at `87abd2d`, CC 4.2.1 rule 3) — the bundle
    // root's own quorum: the row's distinct voices among the holders of the
    // bundle in force, at the accord's threshold (the one strict-majority
    // seam). It replaces the family-row reading below, which no v62 door
    // can satisfy for the accord.
    if let Some(holders) = super::trust_root::bundle_root_holders(directory, root_ref).await? {
        let counted =
            super::edition2::voices::counted_roster_signers(directory, row, &holders).await?;
        return Ok(counted.len() >= super::admission::accord_threshold(holders.len()));
    }
    match super::trust_root::resolve_family_root(directory, root_ref).await? {
        Some(family) => Ok(
            super::trust_root::family_quorum_over(directory, row, &family)
                .await?
                .met(),
        ),
        None if root_ref == ciris_verify_core::accord_genesis::HUMANITY_ACCORD_FAMILY_KEY_ID => {
            Ok(false)
        }
        None => Ok(row.attesting_key_id == root_ref),
    }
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
    directory: &F,
    node_key_id: &str,
    baseline: &MeshConfigBaseline,
    row: &Attestation,
    now: DateTime<Utc>,
) -> Result<MeshConfigOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    use MeshConfigRefusalReason as R;
    let refused = |reason: R| Ok(MeshConfigOutcome::Refused { reason });
    // v62.0.0 (wave GC7; CC 2.7.3) — a gate below that reads OTHER rows
    // (the node's trust edges, the root's conferrals, the root's held rows,
    // the root's roster) is a fold condition: under a fold attempt the
    // answer marks the row HELD with the refusal's own token, and the inputs
    // are declared so it re-folds when they change. Outside an attempt (this
    // node's own config door, today) the answer is the `Refused` it was. The
    // shape, bounds and signature gates read only the row and stay refusals.
    let held_as = |reason: R| {
        super::edition2::fold::hold_detail(
            reason.as_str(),
            format!("mesh_config: {}", reason.as_str()),
        );
        Ok(MeshConfigOutcome::Refused { reason })
    };

    // ── Shape. Split so the refusal names the branch rather than collapsing
    // every malformed row into one token a consumer cannot act on.
    let Some(dimension) = env_str(row, "dimension") else {
        return refused(R::DimensionMismatch);
    };
    if !dimension.starts_with(DIMENSION_PREFIX) {
        return refused(R::DimensionMismatch);
    }
    // On-plane but not a registered key — CC 4.2.1 rule 2.
    let Some(key) = MeshConfigKey::from_dimension(dimension) else {
        return refused(R::UnknownKey);
    };
    // The dimension and the key field must AGREE.
    match env_str(row, field::KEY) {
        None => return refused(R::MalformedEnvelope),
        Some(named) if named != key.wire_name() => return refused(R::UnknownKey),
        Some(_) => {}
    }
    let Some(value) = env_i64(row, field::VALUE) else {
        return refused(R::MalformedEnvelope);
    };
    if !key.in_domain(value) {
        return refused(R::ValueOutOfDomain);
    }
    let Some(root_ref) = env_nonempty(row, field::ROOT_REF).map(str::to_owned) else {
        return refused(R::MalformedEnvelope);
    };
    let Some(form) = env_str(row, field::FORM).and_then(MeshConfigForm::from_wire) else {
        return refused(R::MalformedEnvelope);
    };
    let valid_until = match row.attestation_envelope.get(field::VALID_UNTIL) {
        None | Some(serde_json::Value::Null) => None,
        Some(_) => match env_time(row, field::VALID_UNTIL) {
            Some(t) => Some(t),
            None => return refused(R::MalformedEnvelope),
        },
    };

    // ── #570 ask 3 on the wire: the act carries its own authority.
    if env_nonempty(row, field::DELEGATION_ID).is_none() {
        return refused(R::Unattributed);
    }

    // ── Filed where the fold looks, or stored and never counted.
    if row.attested_key_id != root_ref {
        return refused(R::NotFiledAgainstRoot);
    }

    // ── CC 4.2.1 rule 3 — the TTL bound on emergency relief.
    if form == MeshConfigForm::Emergency {
        let Some(vu) = valid_until else {
            return refused(R::TtlMissing);
        };
        let window = vu - row.asserted_at;
        if window <= Duration::zero() || window > Duration::hours(EMERGENCY_MAX_TTL_HOURS) {
            return refused(R::TtlTooLong);
        }
    }

    // ── CC 4.2.1 rule 1 at the door — relieve-never-expand.
    if key.expands_beyond(value, baseline.get(key)) {
        return refused(R::ExpandsBeyondConsent);
    }

    // ── The subscription. CC: "the trust edge is the subscription."
    {
        use super::edition2::fold::{reads, Dep};
        reads(Dep::key(node_key_id));
        reads(Dep::key(&root_ref));
        reads(Dep::key(&row.attesting_key_id));
    }
    let roots = super::trust_root::trusted_roots_of(directory, node_key_id, now).await?;
    if !roots.iter().any(|r| r == &root_ref) {
        return held_as(R::RootNotTrusted);
    }

    // ── The authority, re-derived from this node's own state.
    match root_authorizes_author(directory, &root_ref, &row.attesting_key_id, now).await? {
        AuthorAuthority::None => return held_as(R::AuthorNotRootAuthorized),
        // v30.0.0 (#601) — BIND the declared id to the edge just verified. The
        // door has always required `delegation_id` to be non-empty; until now
        // it never required it to be the conferral that authorised the author,
        // so an unrelated id was stored in a signed row and read back as
        // verified provenance.
        AuthorAuthority::Conferred(edges) => {
            let declared = env_str(row, field::DELEGATION_ID).unwrap_or_default();
            if !edges.iter().any(|e| e == declared) {
                return held_as(R::DelegationIdNotConferring);
            }
        }
        // The author is the root: no delegation exists to name, so there is
        // nothing to bind. The non-empty requirement above still stands.
        AuthorAuthority::Inherent => {}
    }

    // ── The author's own signature, against pubkeys from THIS node's
    // directory (#377 — never pubkeys carried on the row).
    //
    // v62.0.0 (E6-fix8; CC 2.6.1.7) — the ROW's verify, not the envelope's: a
    // v62 config row is the projection of the edition-2 statement it carries,
    // proven by that statement's composite under the author's live key
    // (`tier_ingest::verify_row_hybrid_signature` → `ingest::verify_carried`).
    // The envelope-only earlier-form verify could never pass one (its scrub
    // is not a bound-hybrid pair), so the root's own relief was refused
    // `unverifiable_signature`. A row carrying no statement still meets the
    // earlier-form arms, which refuse it by name.
    if super::tier_ingest::verify_row_hybrid_signature(directory, row)
        .await
        .is_err()
    {
        return refused(R::UnverifiableSignature);
    }

    // ── Rows this root already holds on this key — the two history gates.
    // The root's `mesh_config:*` rows: the only rows `parse_row` accepts.
    let mut held = Vec::new();
    let mut pages = AttestationQuery::to(&root_ref, FOLD_PAGE)
        .dimension_prefix(DIMENSION_PREFIX)
        .pages();
    let read: Result<(), Error> = async {
        while let Some(page) = pages.next(directory).await? {
            held.extend(page);
        }
        Ok(())
    }
    .await;
    read?;
    let same_key: Vec<(&Attestation, ParsedRow)> = held
        .iter()
        .filter_map(|r| parse_row(r).map(|p| (r, p)))
        .filter(|(_, p)| p.key == key && p.root_ref == root_ref)
        .collect();

    match form {
        // CC 4.2.1 rule 3 — "not renewable back-to-back by the same holder."
        // v62.0.0 (wave GC7; CC rc21 item 14) — no longer refused: the row
        // is KEPT and concludes nothing (`fold_mesh_config` does not count a
        // relief the holder's own earlier one was in force at). Only an
        // EARLIER relief makes this one back-to-back, so a later-arriving
        // earlier relief does not flip a row already held.
        MeshConfigForm::Emergency => {
            let parsed = ParsedRow {
                key,
                value,
                root_ref: root_ref.clone(),
                form,
                valid_until,
            };
            let mut with_row: Vec<(&Attestation, ParsedRow)> = same_key
                .iter()
                .filter(|(prior, _)| prior.attestation_id != row.attestation_id)
                .cloned()
                .collect();
            with_row.push((row, parsed));
            if back_to_back_reliefs(&with_row).contains(&row.attestation_id) {
                directory
                    .put_attestation(super::SignedAttestation {
                        attestation: row.clone(),
                    })
                    .await?;
                return Ok(MeshConfigOutcome::Kept {
                    reason: R::BackToBackRenewal,
                });
            }
        }
        // CC 4.2.1 rule 3 — durability belongs to QUORUM, not to history.
        // Two doors; see `MeshConfigForm::Durable` for the reading and the
        // argument that overturned the stricter one.
        MeshConfigForm::Durable => match env_nonempty(row, field::RATIFIES) {
            // Door 1 — CONVERSION. The row names the emergency it makes
            // permanent, and that emergency must be one this node holds, on
            // this root and key, agreeing about the value.
            Some(ratifies) => {
                let ratifies_a_real_emergency = same_key.iter().any(|(prior, p)| {
                    prior.attestation_id == ratifies
                        && p.form == MeshConfigForm::Emergency
                        && p.value == value
                });
                super::edition2::fold::reads(
                    super::edition2::fold::Dep::row_hex(ratifies)
                        .unwrap_or_else(|| super::edition2::fold::Dep::key(ratifies)),
                );
                if !ratifies_a_real_emergency {
                    return held_as(R::DurableUnratified);
                }
            }
            // Door 2 — COLD DURABLE, under the root's OWN quorum. What is
            // refused here is a UNILATERAL durable act (rule 4: "relief
            // expires because it is unilateral"), not an unexercised one.
            None => {
                if !root_quorum_reached(directory, &root_ref, row).await? {
                    return held_as(R::DurableWithoutRootQuorum);
                }
            }
        },
    }

    directory
        .put_attestation(super::SignedAttestation {
            attestation: row.clone(),
        })
        .await?;
    Ok(MeshConfigOutcome::Admitted)
}

// ─────────────────────────────────────────────────────────────────────────
//  The read-time answer
// ─────────────────────────────────────────────────────────────────────────

/// **The read-time answer** — what this node's held rows say, as of `now`,
/// given what its owner consented to. Persist mutates nothing here.
///
/// Two reads per root plus one: [`trusted_roots_of`](super::trust_root::trusted_roots_of)
/// enumerates the subscription from the node's own edges, then one
/// `list_attestations_for(root)` per root collects that root's rows (they are
/// filed against the root, which is what
/// [`NotFiledAgainstRoot`](MeshConfigRefusalReason::NotFiledAgainstRoot)
/// guarantees). No index, no new table.
pub async fn resolve_mesh_config<F>(
    directory: &F,
    node_key_id: &str,
    baseline: &MeshConfigBaseline,
    now: DateTime<Utc>,
) -> Result<MeshConfigFold, Error>
where
    F: FederationDirectory + ?Sized,
{
    let roots = super::trust_root::trusted_roots_of(directory, node_key_id, now).await?;
    let mut rows: Vec<Attestation> = Vec::new();
    for root in &roots {
        // The root's `mesh_config:*` rows, every page.
        let mut found = Vec::new();
        let mut pages = AttestationQuery::to(root, FOLD_PAGE)
            .dimension_prefix(DIMENSION_PREFIX)
            .pages();
        let read: Result<(), Error> = async {
            while let Some(page) = pages.next(directory).await? {
                found.extend(page);
            }
            Ok(())
        }
        .await;
        match read.map(|()| found) {
            Ok(found) => rows.extend(
                found
                    .into_iter()
                    .filter(|r| env_str(r, "dimension").is_some_and(is_mesh_config_dimension)),
            ),
            // v62.0.0 (PX-fix3) — an `Unsupported` read is an ERROR, as every
            // other could-not-ask is. v30.0.0 (#601) recorded it in
            // `unreadable_roots` and folded on: on a restrict-only plane that
            // root then read as fewer restrictions than the node consented to,
            // and through the capsule proxy that is the fail-open (I2190). On
            // v62 both backends answer this read and the proxy routes it.
            Err(e) => return Err(e),
        }
    }
    // v62.0.0 (PX-fix3) — `unreadable_roots` stays empty: a root this node
    // cannot read fails the resolution instead (I2190).
    Ok(fold_mesh_config(node_key_id, baseline, &roots, &rows, now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::types::{attestation_tier, attestation_type};

    fn ts(s: &str) -> DateTime<Utc> {
        s.parse().expect("rfc3339")
    }

    /// v30.0.0 (CIRISPersist#602) — **this module's prose count is checked
    /// against the registry.**
    ///
    /// Three doc comments state how many keys exist. #602's split moved the
    /// number and every one of them would have gone quietly stale — the class
    /// this repo spent v28.3.0 and v29.0.0 fixing twice (30 references to a
    /// version that never shipped; "53 testimonial rows" that were always 49).
    /// A count a reader ACTS on is not allowed to be hand-maintained here.
    #[test]
    fn the_doc_counts_match_the_registry() {
        const SRC: &str = include_str!("mesh_config.rs");
        let n = MeshConfigKey::ALL.len();
        let words = [
            (0, "zero"),
            (1, "one"),
            (2, "two"),
            (3, "three"),
            (4, "four"),
            (5, "five"),
            (6, "six"),
            (7, "seven"),
            (8, "eight"),
            (9, "nine"),
            (10, "ten"),
            (11, "eleven"),
            (12, "twelve"),
        ];
        let word = words
            .iter()
            .find(|(v, _)| *v == n)
            .map(|(_, w)| *w)
            .expect("registry outgrew the spelled-number table; extend it");
        let mut checked = 0usize;
        // Only phrases that denote the WHOLE registry — "all N keys", "the N
        // keys". Bare "<word> keys" would also match legitimate prose about a
        // subset ("no TWO keys drive the same knob"), and a gate that fires on
        // correct text gets deleted by the next person who hits it.
        for (v, w) in words {
            let whole = [format!("all {w} keys"), format!("the {w} keys")];
            if whole.iter().any(|ph| SRC.contains(ph.as_str())) {
                let phrase = whole
                    .iter()
                    .find(|ph| SRC.contains(ph.as_str()))
                    .unwrap()
                    .clone();
                checked += 1;
                assert_eq!(
                    v, n,
                    "a doc comment says \"{phrase}\" but the registry holds {n}. Say \
                     \"{word} keys\", or this module joins the phantom-count class it \
                     already carries two gates for."
                );
            }
        }
        // Non-vacuity. If every doc were reworded to avoid the phrases, this
        // test would pass by checking nothing — the exact shape it exists to
        // prevent, one level up.
        assert!(
            checked > 0,
            "no doc comment states the registry size in a form this gate reads. Say \
             \"all {word} keys\" or \"the {word} keys\" somewhere, or delete this test \
             rather than leaving a check that cannot fail."
        );
    }

    /// v30.0.0 (CIRISPersist#602) — **no consent ceiling may sit below the
    /// consumer's own operating value.**
    ///
    /// `owner_default` is a ceiling and roots only tighten, so a ceiling under
    /// the consumer's floor is not a mismatch — it is a knob that **cannot be
    /// satisfied by any root**, which is strictly worse than a wrong default
    /// because no operator action can reach the intended state.
    ///
    /// `redundancy.min_viable_floor` shipped at 3 against a consumer floor of 5
    /// and nothing said so. This is the check that would have.
    #[test]
    fn no_consent_ceiling_sits_below_its_consumers_floor() {
        for (wire, floor, source) in CONSUMER_FLOORS {
            let key = MeshConfigKey::ALL
                .iter()
                .find(|k| k.spec().wire_name == *wire)
                .unwrap_or_else(|| {
                    panic!(
                        "CONSUMER_FLOORS names `{wire}`, which is not a registered key. Either \
                         the key was renamed and this table was not, or the table is stale — \
                         both are the drift this table exists to catch."
                    )
                });
            let spec = key.spec();
            assert!(
                spec.owner_default >= *floor,
                "`{wire}` ceiling is {} but its consumer's own value is {floor} ({source}). \
                 owner_default is a CEILING and roots may only tighten beneath it, so no root \
                 can ever configure the consumer to a value it considers viable. Raise the \
                 ceiling — a generous ceiling only permits; a tight one forbids.",
                spec.owner_default
            );
            assert!(
                spec.max >= *floor,
                "`{wire}` domain max is {} but its consumer's value is {floor} ({source}) — \
                 the value is not even expressible on the wire.",
                spec.max
            );
        }
    }

    /// v30.0.0 (CIRISPersist#602) — **the two redundancy axes stay two.**
    ///
    /// A holder does not hold exactly one symbol, so a knob typed for one
    /// silently misconfigures the other. Both were `Count` until this cut,
    /// which is precisely why the manifest could not express the difference —
    /// the same gap #532 closed with `ci_axis`.
    #[test]
    fn redundancy_keys_declare_which_quantity_they_count() {
        use MeshConfigUnit::{Holders, Symbols};
        for key in MeshConfigKey::ALL {
            let spec = key.spec();
            if !spec.wire_name.starts_with("redundancy.") {
                continue;
            }
            assert!(
                matches!(spec.unit, Symbols | Holders),
                "`{}` is a redundancy knob typed `{}`. Every redundancy key counts EITHER \
                 fountain symbols OR distinct holders, and `count` is the fusion that let \
                 `target_repair_symbols` be read by a planner counting holders.",
                spec.wire_name,
                spec.unit.as_str()
            );
            // The name must agree with the type, so a reader cannot be misled
            // by either one alone.
            let says_symbols = spec.wire_name.contains("symbols");
            let says_holders = spec.wire_name.contains("holders");
            assert!(
                says_symbols ^ says_holders,
                "`{}` names neither or both axes; a redundancy wire name must say which.",
                spec.wire_name
            );
            assert_eq!(
                says_symbols,
                spec.unit == Symbols,
                "`{}` is typed `{}` but its NAME says otherwise. The name and the unit are two \
                 statements of one fact and must not be able to disagree — that disagreement \
                 is how `k_repair_target` came to carry `n_source`'s value.",
                spec.wire_name,
                spec.unit.as_str()
            );
        }
    }

    /// A mesh-config row. No signature, no directory — the fold is pure and
    /// these tests are about the fold.
    fn row(
        id: &str,
        author: &str,
        root: &str,
        key: MeshConfigKey,
        value: i64,
        at: &str,
        valid_until: Option<&str>,
    ) -> Attestation {
        let envelope = mesh_config_envelope(
            key,
            value,
            root,
            if valid_until.is_some() {
                MeshConfigForm::Emergency
            } else {
                MeshConfigForm::Durable
            },
            valid_until.map(ts),
            "att-deleg",
            None,
            "congestion",
        );
        Attestation {
            attestation_id: id.to_owned(),
            attesting_key_id: author.to_owned(),
            attested_key_id: root.to_owned(),
            attestation_type: attestation_type::SCORES.to_owned(),
            weight: None,
            asserted_at: ts(at),
            expires_at: None,
            attestation_envelope: envelope,
            original_content_hash: "00".to_owned(),
            scrub_signature_classical: "c2ln".to_owned(),
            scrub_signature_pqc: None,
            scrub_key_id: author.to_owned(),
            scrub_timestamp: ts(at),
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: "federation".to_owned(),
            tier: attestation_tier::FEDERATION.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        }
    }

    const NOW: &str = "2026-08-03T12:00:00Z";

    // ══════════════════════════════════════════════════════════════════
    // The closed registry (CC 4.2.1 rule 2)
    // ══════════════════════════════════════════════════════════════════

    /// The registry is closed BY CONSTRUCTION and round-trips through both
    /// wire surfaces.
    #[test]
    fn the_key_registry_is_closed_and_round_trips() {
        // 9 at #570; 11 after CIRISPersist#602 split the two redundancy knobs
        // into their symbol and holder axes; 12 after CIRISPersist#777 added
        // `load.ceiling`. Update BOTH this number and the prose above when the
        // registry moves — the doc counts are checked by
        // `the_doc_counts_match_the_registry` for exactly that reason.
        assert_eq!(
            MeshConfigKey::ALL.len(),
            12,
            "#570's registry + #602's axis split + #777's load ceiling"
        );
        for &k in MeshConfigKey::ALL {
            assert_eq!(MeshConfigKey::from_wire(k.wire_name()), Some(k));
            assert_eq!(MeshConfigKey::from_dimension(&k.dimension()), Some(k));
            assert!(k.dimension().starts_with(DIMENSION_PREFIX));
            assert!(k.dimension().ends_with(DIMENSION_SUFFIX));
            assert!(
                k.in_domain(k.owner_default()),
                "{k}'s owner_default is outside its own domain"
            );
        }
        // Not registered ⇒ not nameable. The whole of rule 2.
        for unknown in [
            "totally.made.up",
            "",
            "redundancy",
            "redundancy.k_repair_target ",
        ] {
            assert!(MeshConfigKey::from_wire(unknown).is_none(), "{unknown:?}");
        }
        assert!(MeshConfigKey::from_dimension("mesh_config:nope:v1").is_none());
        assert!(MeshConfigKey::from_dimension("quarantine:withheld:v1").is_none());
        // Serde honours the closure in BOTH directions.
        let json = serde_json::to_string(&MeshConfigKey::AntientropyRoundSecs).unwrap();
        assert_eq!(json, "\"antientropy.round_secs\"");
        assert!(serde_json::from_str::<MeshConfigKey>("\"nope\"").is_err());
    }

    /// Every registered key names a consumer AND a knob, and no two keys drive
    /// the same knob — two keys on one knob is a disagreement waiting for
    /// whichever fold ran last.
    #[test]
    fn every_registered_key_names_a_distinct_consumer_knob() {
        use std::collections::BTreeSet;
        let mut pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
        let mut names: BTreeSet<&str> = BTreeSet::new();
        for &k in MeshConfigKey::ALL {
            let s = k.spec();
            assert!(!s.consumer.is_empty(), "{k} names no consumer processor");
            assert!(!s.knob.is_empty(), "{k} names no knob");
            assert!(
                pairs.insert((s.consumer, s.knob)),
                "{k} shares consumer knob ({}, {}) with another key",
                s.consumer,
                s.knob
            );
            assert!(names.insert(s.wire_name), "duplicate wire name for {k}");
            assert!(s.min <= s.max, "{k} has an empty domain");
        }
    }

    /// Every key is reachable through the PUBLIC fold surface. Guards the
    /// "code-path-exists ≠ host-reachable" class: a registered key a consumer
    /// cannot read is a key that does not exist.
    #[test]
    fn every_registered_key_is_reachable_through_the_public_fold() {
        let fold = fold_mesh_config(
            "n",
            &MeshConfigBaseline::owner_defaults(),
            &[],
            &[],
            ts(NOW),
        );
        assert_eq!(fold.settings.len(), MeshConfigKey::ALL.len());
        for &k in MeshConfigKey::ALL {
            let s = fold.setting(k).unwrap_or_else(|| panic!("{k} absent"));
            assert_eq!(s.effective, k.owner_default());
            assert_eq!(fold.effective(k), k.owner_default());
            assert!(!s.relieved);
        }
    }

    /// **The reading of CC 4.2.1 rule 3, pinned in one place with the clause
    /// quoted.**
    ///
    /// > **(3) Emergency relief is TTL-bounded** — threshold-1 on the announce
    /// > carrier, TTL ≤ 72 h, not renewable back-to-back by the same holder;
    /// > **durable** settings require the root's own quorum ratifying the
    /// > emergency's `payload_sha256`.
    /// >
    /// > **(4)** The halt asymmetry is deliberate: relief expires **because it
    /// > is unilateral**; the halt carries no TTL because its exit is the named
    /// > resumption.
    ///
    /// The clause is genuinely ambiguous and this module takes a side: the TTL
    /// attaches to **threshold-1**, per rule 4's own stated reason, so what
    /// earns durability is QUORUM and not having-been-exercised. The full
    /// argument — including the honest counter, that *"**the** emergency's
    /// `payload_sha256`"* presupposes an emergency — is on
    /// [`MeshConfigForm::Durable`].
    ///
    /// This test exists so that reading is a **named artifact** rather than a
    /// property scattered across the door's branches. It asserts the shape in
    /// both directions and cites the sentence, so if CC ever disambiguates —
    /// either way — there is one place to come and one thing to change. A
    /// reading of ambiguous text should never sit in a doc comment looking
    /// settled.
    ///
    /// The three-backend executed witness is
    /// `mesh_config_door_and_fold_*` step 2b; this is the statement of what
    /// that step is testing and why.
    #[test]
    fn cc_421_rule_3_is_read_as_unilateral_not_unexercised() {
        // The reading, as three claims about the refusal taxonomy that only
        // hold under it.
        //
        // 1. There is a refusal for a UNILATERAL durable act…
        assert_eq!(
            MeshConfigRefusalReason::DurableWithoutRootQuorum.as_str(),
            "durable_without_root_quorum",
            "the cold-durable refusal is named for the ABSENCE OF QUORUM. Under the strict \
             reading it would be named for the absence of a prior emergency, and there would be \
             no cold-durable door at all."
        );
        // 2. …and it is DISTINCT from the conversion-path refusal, because the
        //    two doors judge different things. One token for both would make a
        //    consumer unable to tell "you acted alone" from "the emergency you
        //    named does not exist".
        assert_ne!(
            MeshConfigRefusalReason::DurableWithoutRootQuorum.as_str(),
            MeshConfigRefusalReason::DurableUnratified.as_str()
        );
        // 3. The emergency form still carries the TTL, and the durable form
        //    still does not — which is the half of rule 3 that is NOT in
        //    dispute, and the half the reading has to preserve.
        assert_eq!(EMERGENCY_MAX_TTL_HOURS, 72, "CC 4.2.1 rule 3 states 72h");
        assert_eq!(MeshConfigForm::Emergency.as_str(), "emergency");
        assert_eq!(MeshConfigForm::Durable.as_str(), "durable");
    }

    /// The refusal tokens are the downstream contract: stable, unique, and
    /// identical to their serde spelling.
    #[test]
    fn refusal_tokens_match_serde_and_are_unique() {
        let mut tokens: Vec<&str> = MeshConfigRefusalReason::ALL
            .iter()
            .map(MeshConfigRefusalReason::as_str)
            .collect();
        for reason in MeshConfigRefusalReason::ALL {
            let json = serde_json::to_string(reason).expect("serialize");
            assert_eq!(json, format!("\"{}\"", reason.as_str()));
            assert_eq!(reason.to_string(), reason.as_str());
        }
        tokens.sort_unstable();
        let n = tokens.len();
        tokens.dedup();
        assert_eq!(tokens.len(), n, "duplicate refusal token");
    }

    // ══════════════════════════════════════════════════════════════════
    // relieve-never-expand (CC 4.2.1 rule 1)
    // ══════════════════════════════════════════════════════════════════

    /// **The polarity table is right**, key by key, in both directions. This is
    /// the fact both ratified rules are computed from, so it is asserted
    /// against the ENGLISH meaning of each key rather than against itself.
    #[test]
    fn flow_polarity_matches_what_each_knob_actually_does() {
        use MeshConfigKey as K;
        // Higher = more flow.
        for (k, more, less) in [
            (K::RedundancyKRepairSymbols, 20, 10),
            (K::RedundancyMinViableSymbols, 6, 3),
            (K::AntientropyPageLimit, 500, 100),
            (K::FeatureAvStreams, 1, 0),
            (K::FeatureTraceReplication, 1, 0),
            (K::AdmissionRatePerKey, 600, 60),
            // #777 — a HIGHER ceiling is more concurrent background work, so
            // relieving a stalled node means moving this DOWN.
            (K::LoadCeiling, 64, 8),
        ] {
            assert_eq!(k.polarity(), FlowPolarity::HigherMeansMoreFlow, "{k}");
            assert_eq!(k.more_restrictive_of(more, less), less, "{k}");
            assert!(
                k.expands_beyond(more, less),
                "{k}: {more} expands past {less}"
            );
            assert!(!k.expands_beyond(less, more), "{k}");
        }
        // LOWER = more flow. These three are why the fold cannot be a min().
        for (k, more, less) in [
            (K::AntientropyRoundSecs, 30, 300),
            (K::BackpressureSummaryOnly, 0, 1),
            (K::DescentPressureMultiplier, 100, 400),
        ] {
            assert_eq!(k.polarity(), FlowPolarity::LowerMeansMoreFlow, "{k}");
            assert_eq!(k.more_restrictive_of(more, less), less, "{k}");
            assert!(
                k.expands_beyond(more, less),
                "{k}: {more} expands past {less}"
            );
            assert!(!k.expands_beyond(less, more), "{k}");
        }
    }

    /// **`more_restrictive_of` and `expands_beyond` are ONE predicate.** Rule
    /// #9. Checked exhaustively over every key and a dense value grid, so the
    /// two ratified rules cannot come to disagree about which way a key points.
    #[test]
    fn the_two_rules_are_computed_from_one_predicate() {
        for &k in MeshConfigKey::ALL {
            let s = k.spec();
            let step = ((s.max - s.min) / 17).max(1);
            let mut a = s.min;
            while a <= s.max {
                let mut b = s.min;
                while b <= s.max {
                    let tight = k.more_restrictive_of(a, b);
                    // The definitional relationship.
                    assert_eq!(
                        k.expands_beyond(a, b),
                        a != b && tight == b,
                        "{k}: expands_beyond({a},{b}) disagrees with more_restrictive_of"
                    );
                    // Commutative + idempotent — the properties order-independence rests on.
                    assert_eq!(tight, k.more_restrictive_of(b, a), "{k}: not commutative");
                    assert_eq!(k.more_restrictive_of(a, a), a, "{k}: not idempotent");
                    // Exactly one of the two can expand past the other.
                    assert!(
                        !(k.expands_beyond(a, b) && k.expands_beyond(b, a)),
                        "{k}: {a} and {b} each expand past the other"
                    );
                    // The clamp is the predicate's own consequence.
                    assert_eq!(
                        k.clamp_to_consent(a, b),
                        if k.expands_beyond(a, b) { b } else { a },
                        "{k}"
                    );
                    b = b.saturating_add(step);
                }
                a = a.saturating_add(step);
            }
        }
    }

    /// **The witness.** A root asks for MORE than the node consented to, on
    /// each polarity arm, and the fold clamps — never returning a value that
    /// means more flow than the baseline, and naming the root that tried.
    #[test]
    fn a_root_cannot_expand_past_what_the_node_consented_to() {
        use MeshConfigKey as K;
        let base = MeshConfigBaseline::owner_defaults()
            .with(K::RedundancyKRepairSymbols, 10)
            .with(K::AntientropyRoundSecs, 300);
        let roots = vec!["root-a".to_owned()];
        let rows = vec![
            // HigherMeansMoreFlow: 40 copies is MORE than the 10 consented.
            row(
                "m-expand-hi",
                "root-a",
                "root-a",
                K::RedundancyKRepairSymbols,
                40,
                "2026-08-03T10:00:00Z",
                None,
            ),
            // LowerMeansMoreFlow: a 5-second round is MORE gossip than 300.
            row(
                "m-expand-lo",
                "root-a",
                "root-a",
                K::AntientropyRoundSecs,
                5,
                "2026-08-03T10:00:00Z",
                None,
            ),
        ];
        let fold = fold_mesh_config("node-1", &base, &roots, &rows, ts(NOW));

        let hi = fold.setting(K::RedundancyKRepairSymbols).unwrap();
        assert_eq!(hi.effective, 10, "clamped to consent, not raised to 40");
        assert!(!hi.relieved);
        assert_eq!(hi.clamped_roots, vec!["root-a".to_owned()]);
        // The ASK is still visible — evidence, not erasure.
        assert_eq!(hi.per_root[0].asked, 40);
        assert!(hi.per_root[0].clamped);

        let lo = fold.setting(K::AntientropyRoundSecs).unwrap();
        assert_eq!(lo.effective, 300, "clamped; 5s would be MORE gossip");
        assert_eq!(lo.clamped_roots, vec!["root-a".to_owned()]);
        assert_eq!(lo.per_root[0].asked, 5);
    }

    /// **I3918** (wave GC7; CC rc21 item 14): a back-to-back emergency relief
    /// is KEPT and concludes nothing. The fold never counts a relief whose
    /// holder's own EARLIER concluding relief was in force at its
    /// `asserted_at`; a relief that concluded nothing makes no later one
    /// back-to-back; and the answer is the same for either order of the rows.
    #[test]
    fn i3918_back_to_back_relief_concludes_nothing_in_either_order() {
        use MeshConfigKey as K;
        let base = MeshConfigBaseline::owner_defaults(); // k_repair_target = 20
        let roots = vec!["root-a".to_owned()];
        let r = |id: &str, v: i64, at: &str, until: &str| {
            row(
                id,
                "root-a",
                "root-a",
                K::RedundancyKRepairSymbols,
                v,
                at,
                Some(until),
            )
        };
        let fold_of = |rows: &[Attestation]| {
            let f = fold_mesh_config("node-1", &base, &roots, rows, ts(NOW));
            let s = f.setting(K::RedundancyKRepairSymbols).unwrap().clone();
            (s.effective, s.row_id)
        };
        // e1 in force 10:00–13:00; e2 at 11:00 is its holder's renewal.
        let e1 = r("e1", 10, "2026-08-03T10:00:00Z", "2026-08-03T13:00:00Z");
        let e2 = r("e2", 8, "2026-08-03T11:00:00Z", "2026-08-03T14:00:00Z");
        let fwd = fold_of(&[e1.clone(), e2.clone()]);
        let rev = fold_of(&[e2, e1]);
        assert_eq!(
            fwd,
            (10, Some("e1".to_owned())),
            "I3918: the renewal concludes nothing; the first relief governs"
        );
        assert_eq!(fwd, rev, "I3918: the same answer for either order");
        // A relief that concluded nothing makes no later one back-to-back:
        // f1 closes at 11:30, f2 (11:00) is its renewal, f3 (11:45) opens
        // after the last CONCLUDING relief closed.
        let f1 = r("f1", 10, "2026-08-03T10:00:00Z", "2026-08-03T11:30:00Z");
        let f2 = r("f2", 8, "2026-08-03T11:00:00Z", "2026-08-03T14:00:00Z");
        let f3 = r("f3", 9, "2026-08-03T11:45:00Z", "2026-08-03T15:00:00Z");
        let fwd = fold_of(&[f1.clone(), f2.clone(), f3.clone()]);
        let rev = fold_of(&[f3, f2, f1]);
        assert_eq!(fwd, (9, Some("f3".to_owned())), "I3918: f3 concludes");
        assert_eq!(fwd, rev, "I3918: either order");
    }

    /// The relief direction is NOT blocked — a plane that refused everything
    /// would pass the invariant and be useless. #570's headline case: 20 → 10.
    #[test]
    fn relief_is_admitted_and_binds() {
        use MeshConfigKey as K;
        let base = MeshConfigBaseline::owner_defaults(); // k_repair_target = 20
        let roots = vec!["root-a".to_owned()];
        let rows = vec![row(
            "m-relief",
            "root-a",
            "root-a",
            K::RedundancyKRepairSymbols,
            10,
            "2026-08-03T10:00:00Z",
            None,
        )];
        let fold = fold_mesh_config("node-1", &base, &roots, &rows, ts(NOW));
        let s = fold.setting(K::RedundancyKRepairSymbols).unwrap();
        assert_eq!(s.baseline, 20);
        assert_eq!(s.effective, 10, "#570's headline: 20 copies to 10");
        assert!(s.relieved);
        assert_eq!(s.decided_by_root.as_deref(), Some("root-a"));
        assert_eq!(s.decided_by.as_deref(), Some("root-a"));
        assert_eq!(s.delegation_id.as_deref(), Some("att-deleg"));
        assert!(s.clamped_roots.is_empty());
    }

    // ══════════════════════════════════════════════════════════════════
    // `load.ceiling` (CIRISPersist#777)
    // ══════════════════════════════════════════════════════════════════

    /// **The key exists on the wire and points the way its English does.**
    ///
    /// Asserted against the MEANING of a ceiling rather than against the
    /// registry's own answer: a bigger ceiling is more concurrent background
    /// work, so `8` relieves a node that `64` was stalling. Every other
    /// assertion in this section is downstream of that one fact.
    #[test]
    fn the_load_ceiling_key_round_trips_and_points_the_way_its_english_does() {
        use MeshConfigKey as K;
        let spec = K::LoadCeiling.spec();

        assert_eq!(spec.wire_name, "load.ceiling");
        assert_eq!(K::from_wire("load.ceiling"), Some(K::LoadCeiling));
        assert_eq!(K::LoadCeiling.dimension(), "mesh_config:load.ceiling:v1");
        assert_eq!(
            K::from_dimension("mesh_config:load.ceiling:v1"),
            Some(K::LoadCeiling)
        );
        assert_eq!(
            serde_json::to_string(&K::LoadCeiling).expect("serialize"),
            "\"load.ceiling\""
        );
        assert_eq!(
            serde_json::from_str::<K>("\"load.ceiling\"").expect("deserialize"),
            K::LoadCeiling
        );

        // Typed to the ONE field it names (#602's discipline): a count of
        // concurrent background tasks, on neither redundancy axis.
        assert_eq!(spec.unit, MeshConfigUnit::Count);
        assert_eq!(
            spec.polarity,
            FlowPolarity::HigherMeansMoreFlow,
            "a HIGHER ceiling lets the node carry MORE background work at once. On the other \
             arm the fold would relieve a stalled node by raising its ceiling."
        );
        // A ceiling of 0 is a halt, not relief — the halt is the other tier of
        // the graded response, with different authority and no TTL.
        assert_eq!(
            spec.min, 1,
            "`load.ceiling` must not be able to express 0: a node that does no background work \
             never converges, and stopping a node is the halt plane's act, not this one's"
        );
        assert!(
            K::LoadCeiling.in_domain(spec.owner_default),
            "the consent ceiling must itself be settable"
        );
        assert!(!K::LoadCeiling.in_domain(0), "0 is out of domain");

        // relieve-never-expand, in this key's own terms.
        assert!(
            K::LoadCeiling.expands_beyond(64, 8),
            "raising a node's ceiling is EXPANSION and no root may do it"
        );
        assert!(
            !K::LoadCeiling.expands_beyond(8, 64),
            "lowering it is relief, which is the whole point of the key"
        );
        assert_eq!(K::LoadCeiling.more_restrictive_of(64, 8), 8);
        assert_eq!(K::LoadCeiling.clamp_to_consent(64, 8), 8);
    }

    /// **Plural roots, and the LOWER ceiling binds.**
    ///
    /// The safety argument for letting several trust roots turn one knob is
    /// that this key can only ever lower it, so their answers compose without
    /// their agreement. That is only true if the fold takes the tighter one —
    /// and "tighter" is a per-key fact, not `min` (three of the twelve keys
    /// invert it), so it is asserted here rather than assumed from arithmetic.
    ///
    /// Constructed so the wrong answers are distinguishable: `root-b` is the
    /// LATER root alphabetically, files the LATER row, and asks for the TIGHTER
    /// value — so a fold that took the last root, the newest row, the first
    /// root, or the higher value would each answer something other than 6.
    #[test]
    fn the_lower_load_ceiling_binds_when_two_roots_disagree() {
        use MeshConfigKey as K;
        let base = MeshConfigBaseline::owner_defaults().with(K::LoadCeiling, 32);
        let roots = vec!["root-a".to_owned(), "root-b".to_owned()];
        let rows = vec![
            row(
                "m-lc-a",
                "root-a",
                "root-a",
                K::LoadCeiling,
                24,
                "2026-08-03T10:00:00Z",
                None,
            ),
            row(
                "m-lc-b",
                "root-b",
                "root-b",
                K::LoadCeiling,
                6,
                "2026-08-03T11:00:00Z",
                None,
            ),
        ];
        let fold = fold_mesh_config("node-1", &base, &roots, &rows, ts(NOW));
        let s = fold.setting(K::LoadCeiling).expect("registered key");

        assert_eq!(s.baseline, 32, "what this node's owner consented to");
        assert_eq!(
            s.effective, 6,
            "most-restrictive-across-roots: the LOWER ceiling binds. 24 would be the answer of \
             every wrong fold — last root, newest row, or the looser value"
        );
        assert_eq!(fold.effective(K::LoadCeiling), 6);
        assert!(s.relieved);
        assert_eq!(s.decided_by_root.as_deref(), Some("root-b"));
        assert_eq!(s.row_id.as_deref(), Some("m-lc-b"));

        // Evidence, not verdict: the root that LOST is still carried, so an
        // operator can see the two roots disagreed rather than only the answer.
        assert_eq!(s.per_root.len(), 2);
        assert_eq!(s.per_root[0].root_ref, "root-a");
        assert_eq!(s.per_root[0].asked, 24);
        assert_eq!(s.per_root[1].asked, 6);
        // Neither root expanded, so neither is named as clamped — 24 and 6 are
        // both beneath the node's own 32.
        assert!(s.clamped_roots.is_empty());

        // And the direction is the only thing holding: a root asking to RAISE
        // the ceiling contributes the baseline and is named for it.
        let greedy = vec![row(
            "m-lc-greedy",
            "root-a",
            "root-a",
            K::LoadCeiling,
            4096,
            "2026-08-03T12:00:00Z",
            None,
        )];
        let fold = fold_mesh_config("node-1", &base, &roots[..1], &greedy, ts(NOW));
        let s = fold.setting(K::LoadCeiling).expect("registered key");
        assert_eq!(
            s.effective, 32,
            "a root may not make a node busier than its owner consented to"
        );
        assert!(!s.relieved);
        assert_eq!(s.clamped_roots, vec!["root-a".to_owned()]);
    }

    /// The most-flow end of a key's domain — the value a hostile root asks for.
    fn most_flow_value(k: MeshConfigKey) -> i64 {
        let s = k.spec();
        match k.polarity() {
            FlowPolarity::HigherMeansMoreFlow => s.max,
            FlowPolarity::LowerMeansMoreFlow => s.min,
        }
    }

    /// The least-flow end — the baseline this adversarial test pins, so that
    /// EVERY other value in the domain expands past it on every key.
    ///
    /// A midpoint would have been more realistic and is wrong here: the three
    /// `Flag` keys have domain `[0, 1]`, whose midpoint is `0`, which is
    /// already the most-flow end for `backpressure.summary_only`. A baseline a
    /// root cannot expand past makes the clamp unreachable for that key — the
    /// test would pass by having nothing to test, which is how a property test
    /// quietly stops being one.
    fn least_flow_value(k: MeshConfigKey) -> i64 {
        let s = k.spec();
        match k.polarity() {
            FlowPolarity::HigherMeansMoreFlow => s.min,
            FlowPolarity::LowerMeansMoreFlow => s.max,
        }
    }

    /// **The total property, against an adversary that is actually trying.**
    ///
    /// Every key, three roots, values swept across each whole domain — and, per
    /// `(root, key)`, the **newest** row is pinned to the most-flow extreme of
    /// the domain, so every root's winning value expands past the baseline. The
    /// fold's `effective` must still never mean more flow than the baseline,
    /// and neither must any per-root contribution.
    ///
    /// The "newest row is the worst row" construction is not decoration. An
    /// earlier version of this test swept values at uniform timestamps and
    /// **passed with the relieve-never-expand clamp deleted**, because step 4
    /// seeds the cross-root fold from `baseline` and therefore bounds
    /// `effective` on its own. That made the test a witness for a property the
    /// fold had two reasons to satisfy, which is a witness for neither. It now
    /// forces the clamp to be the thing that holds — see
    /// `clamped_roots` below, which is the half step 4 cannot supply.
    #[test]
    fn no_row_set_from_any_roots_can_ever_expand_the_effective_value() {
        let roots: Vec<String> = vec!["r-a".into(), "r-b".into(), "r-c".into()];
        let mut rows: Vec<Attestation> = Vec::new();
        let mut base = MeshConfigBaseline::owner_defaults();
        let mut n = 0usize;
        for &k in MeshConfigKey::ALL {
            let s = k.spec();
            // The node consents to the LEAST flow the key can express, so every
            // other value in the domain expands past it — see
            // `least_flow_value` for why a midpoint would silently disarm the
            // three Flag keys.
            base = base.with(k, least_flow_value(k));
            for (ri, root) in roots.iter().enumerate() {
                for step in 0..5i64 {
                    let v = s.min + (s.max - s.min) * step / 4;
                    n += 1;
                    rows.push(row(
                        &format!("m{n}"),
                        root,
                        root,
                        k,
                        v,
                        // Deliberately colliding timestamps across roots and
                        // rows: the tie-break must be exercised, not avoided.
                        if (ri + step as usize).is_multiple_of(2) {
                            "2026-08-03T10:00:00Z"
                        } else {
                            "2026-08-03T11:00:00Z"
                        },
                        None,
                    ));
                }
                // …and the NEWEST row this root holds asks for the most flow
                // the domain allows. Every root's winner therefore expands.
                n += 1;
                rows.push(row(
                    &format!("m{n}-greedy"),
                    root,
                    root,
                    k,
                    most_flow_value(k),
                    "2026-08-03T11:30:00Z",
                    None,
                ));
            }
        }
        let fold = fold_mesh_config("node-1", &base, &roots, &rows, ts(NOW));
        for s in &fold.settings {
            assert!(
                !s.key.expands_beyond(s.effective, s.baseline),
                "CC 4.2.1 rule 1 VIOLATED for {}: effective {} expands past baseline {} \
                 (polarity {:?})",
                s.key,
                s.effective,
                s.baseline,
                s.polarity
            );
            // Every per-root contribution is likewise bounded. This is the
            // assertion the clamp is load-bearing for: step 4 bounds
            // `effective`, but nothing but the clamp bounds what a single root
            // contributes or what the fold REPORTS that root as contributing.
            for rv in &s.per_root {
                assert!(
                    !s.key.expands_beyond(rv.effective, s.baseline),
                    "{} root {} contributed an expanding value ({} asked, {} effective, baseline \
                     {})",
                    s.key,
                    rv.root_ref,
                    rv.asked,
                    rv.effective,
                    s.baseline
                );
            }
            // Every root here is greedy by construction, so every root must be
            // NAMED as clamped. A fold that quietly dropped the expanding rows
            // instead of clamping them would satisfy the bounds above and lose
            // the evidence a compromised-root review reads.
            assert_eq!(
                s.clamped_roots, roots,
                "{}: every root's newest row asks for the most-flow extreme, so every root must \
                 be reported clamped",
                s.key
            );
            assert_eq!(
                s.effective, s.baseline,
                "{}: with every root expanding, nothing may move the node off its own baseline",
                s.key
            );
            assert!(!s.relieved, "{}", s.key);
        }
    }

    // ══════════════════════════════════════════════════════════════════
    // most-restrictive-across-roots (CC 4.2.1 rule 2)
    // ══════════════════════════════════════════════════════════════════

    /// **The disagreeing-roots case, on BOTH polarity arms.** Two roots ask for
    /// different values; the tighter binds. A fold taking the last root, the
    /// first root, or the min would each fail at least one of these four.
    #[test]
    fn when_roots_disagree_the_tightest_binding_wins() {
        use MeshConfigKey as K;
        let base = MeshConfigBaseline::owner_defaults();
        let roots = vec!["root-a".to_owned(), "root-b".to_owned()];

        // HigherMeansMoreFlow — tighter is SMALLER. `root-b` (the LATER root
        // alphabetically, and the later row) asks for the LOOSER value, so a
        // "last root wins" fold answers 15 here.
        // LowerMeansMoreFlow — tighter is LARGER. `root-a` asks for the looser
        // value, so a "first root wins" fold answers 30 here, and a fold that
        // took the min over every key answers 30 too.
        let rows = vec![
            row(
                "m1",
                "root-a",
                "root-a",
                K::RedundancyKRepairSymbols,
                8,
                "2026-08-03T10:00:00Z",
                None,
            ),
            row(
                "m2",
                "root-b",
                "root-b",
                K::RedundancyKRepairSymbols,
                15,
                "2026-08-03T11:00:00Z",
                None,
            ),
            row(
                "m3",
                "root-a",
                "root-a",
                K::AntientropyRoundSecs,
                30,
                "2026-08-03T11:00:00Z",
                None,
            ),
            row(
                "m4",
                "root-b",
                "root-b",
                K::AntientropyRoundSecs,
                600,
                "2026-08-03T10:00:00Z",
                None,
            ),
        ];
        let fold = fold_mesh_config("node-1", &base, &roots, &rows, ts(NOW));

        let hi = fold.setting(K::RedundancyKRepairSymbols).unwrap();
        assert_eq!(
            hi.effective, 8,
            "most-restrictive: 8 copies is tighter than 15. Answering 15 means the fold took the \
             LAST root (m2 is newer) or the last-seen root."
        );
        assert_eq!(hi.decided_by_root.as_deref(), Some("root-a"));
        assert_eq!(hi.per_root.len(), 2, "both roots' answers are carried");

        let lo = fold.setting(K::AntientropyRoundSecs).unwrap();
        assert_eq!(
            lo.effective, 600,
            "most-restrictive on a LowerMeansMoreFlow key is the LARGER value: 600s between \
             rounds is less gossip than 30s. Answering 30 means the fold took the first root, the \
             newest row across roots, or a blanket min()."
        );
        assert_eq!(lo.decided_by_root.as_deref(), Some("root-b"));
        // Both roots' asks survive for audit.
        let asked: Vec<i64> = lo.per_root.iter().map(|r| r.asked).collect();
        assert_eq!(asked, vec![30, 600]);
    }

    /// **Most-restrictive is FORCED, not preferred** (CC 4.2.1's own emphasis):
    /// there is no baseline, no key spec and no local option that selects the
    /// permissive branch. The node cannot opt into the looser root even by
    /// pinning its baseline there.
    #[test]
    fn a_node_cannot_choose_the_permissive_root_even_deliberately() {
        use MeshConfigKey as K;
        // The node pins its OWN baseline at the loose root's value.
        let base = MeshConfigBaseline::owner_defaults().with(K::RedundancyKRepairSymbols, 15);
        let roots = vec!["root-loose".to_owned(), "root-tight".to_owned()];
        let rows = vec![
            row(
                "m1",
                "root-loose",
                "root-loose",
                K::RedundancyKRepairSymbols,
                15,
                "2026-08-03T11:00:00Z",
                None,
            ),
            row(
                "m2",
                "root-tight",
                "root-tight",
                K::RedundancyKRepairSymbols,
                4,
                "2026-08-03T10:00:00Z",
                None,
            ),
        ];
        let fold = fold_mesh_config("node-1", &base, &roots, &rows, ts(NOW));
        let s = fold.setting(K::RedundancyKRepairSymbols).unwrap();
        assert_eq!(
            s.effective, 4,
            "the tight root binds regardless of the node's own preference — CC 4.2.1: \
             most-restrictive-across-roots is forced, not advisory"
        );
        assert_eq!(s.decided_by_root.as_deref(), Some("root-tight"));
    }

    /// **The order-independence proof.** Every permutation of the roots, and a
    /// reversed row vector, must produce the byte-identical fold. This is the
    /// executed form of "a fold that takes the LAST root, or the FIRST, is the
    /// defect".
    #[test]
    fn the_fold_is_invariant_under_every_permutation_of_the_roots() {
        use MeshConfigKey as K;
        let base = MeshConfigBaseline::owner_defaults();
        let roots = ["r1".to_owned(), "r2".to_owned(), "r3".to_owned()];
        let rows = vec![
            row(
                "a",
                "r1",
                "r1",
                K::RedundancyKRepairSymbols,
                12,
                "2026-08-03T10:00:00Z",
                None,
            ),
            row(
                "b",
                "r2",
                "r2",
                K::RedundancyKRepairSymbols,
                6,
                "2026-08-03T11:00:00Z",
                None,
            ),
            row(
                "c",
                "r3",
                "r3",
                K::RedundancyKRepairSymbols,
                18,
                "2026-08-03T09:00:00Z",
                None,
            ),
            row(
                "d",
                "r1",
                "r1",
                K::AntientropyRoundSecs,
                120,
                "2026-08-03T09:00:00Z",
                None,
            ),
            row(
                "e",
                "r2",
                "r2",
                K::AntientropyRoundSecs,
                900,
                "2026-08-03T10:00:00Z",
                None,
            ),
            row(
                "f",
                "r3",
                "r3",
                K::BackpressureSummaryOnly,
                1,
                "2026-08-03T10:00:00Z",
                None,
            ),
        ];
        let expected = fold_mesh_config("n", &base, &roots, &rows, ts(NOW));
        assert_eq!(expected.effective(K::RedundancyKRepairSymbols), 6);
        assert_eq!(expected.effective(K::AntientropyRoundSecs), 900);
        assert!(expected.flag(K::BackpressureSummaryOnly));

        // All 6 permutations of the roots × forward/reversed rows.
        let perms: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        let mut reversed = rows.clone();
        reversed.reverse();
        for p in perms {
            let permuted: Vec<String> = p.iter().map(|&i| roots[i].clone()).collect();
            for row_order in [&rows, &reversed] {
                let got = fold_mesh_config("n", &base, &permuted, row_order, ts(NOW));
                assert_eq!(
                    got, expected,
                    "the fold depends on ROOT ORDER (permutation {p:?}) or on ROW ORDER — \
                     most-restrictive must be a commutative combine, not a scan that keeps the \
                     last or first answer"
                );
            }
        }
    }

    /// At a tie WITHIN a root — same instant, two values — the more restrictive
    /// wins. The only recoverable direction: a relaxation lost to a tie-break
    /// can be re-asserted; a relaxation WON by one cannot be taken back.
    #[test]
    fn a_same_instant_collision_resolves_toward_restriction() {
        use MeshConfigKey as K;
        let base = MeshConfigBaseline::owner_defaults();
        let roots = vec!["r".to_owned()];
        // Same author, same root, same instant, opposite intents — the shape a
        // hostile author constructs to let each node pick its own answer.
        let rows = vec![
            row(
                "zzz-loose",
                "r",
                "r",
                K::RedundancyKRepairSymbols,
                20,
                "2026-08-03T10:00:00Z",
                None,
            ),
            row(
                "aaa-tight",
                "r",
                "r",
                K::RedundancyKRepairSymbols,
                5,
                "2026-08-03T10:00:00Z",
                None,
            ),
        ];
        let fold = fold_mesh_config("n", &base, &roots, &rows, ts(NOW));
        assert_eq!(
            fold.effective(K::RedundancyKRepairSymbols),
            5,
            "restriction must win a same-instant tie; picking by attestation_id would answer 20 \
             for `aaa-tight` < `zzz-loose`"
        );
        // Reversed input order: same answer.
        let mut rev = rows.clone();
        rev.reverse();
        assert_eq!(
            fold_mesh_config("n", &base, &roots, &rev, ts(NOW))
                .effective(K::RedundancyKRepairSymbols),
            5
        );
    }

    // ══════════════════════════════════════════════════════════════════
    // TTL — "TTL-expired rows drop at read time"
    // ══════════════════════════════════════════════════════════════════

    /// An expired relief stops applying **at read time**, with no revocation,
    /// no author and no write. And a future-dated row has not started.
    #[test]
    fn ttl_expired_rows_drop_at_read_time_and_future_rows_have_not_started() {
        use MeshConfigKey as K;
        let base = MeshConfigBaseline::owner_defaults();
        let roots = vec!["r".to_owned()];
        let rows = vec![
            // Emergency relief that expired an hour ago.
            row(
                "m-expired",
                "r",
                "r",
                K::RedundancyKRepairSymbols,
                4,
                "2026-08-03T09:00:00Z",
                Some("2026-08-03T11:00:00Z"),
            ),
            // Relief that has not been asserted yet.
            row(
                "m-future",
                "r",
                "r",
                K::AntientropyRoundSecs,
                3600,
                "2026-08-04T00:00:00Z",
                None,
            ),
        ];
        let fold = fold_mesh_config("n", &base, &roots, &rows, ts(NOW));
        assert_eq!(
            fold.effective(K::RedundancyKRepairSymbols),
            K::RedundancyKRepairSymbols.owner_default(),
            "an expired emergency must stop binding without anyone revoking it"
        );
        assert_eq!(
            fold.effective(K::AntientropyRoundSecs),
            K::AntientropyRoundSecs.owner_default(),
            "a future-dated row has not taken effect"
        );
        assert!(fold
            .setting(K::RedundancyKRepairSymbols)
            .unwrap()
            .per_root
            .is_empty());

        // Wound back one hour, the SAME row set binds — proving the drop is
        // the TTL and not a parse failure.
        let earlier = fold_mesh_config("n", &base, &roots, &rows, ts("2026-08-03T10:00:00Z"));
        assert_eq!(earlier.effective(K::RedundancyKRepairSymbols), 4);
        assert_eq!(
            earlier
                .setting(K::RedundancyKRepairSymbols)
                .unwrap()
                .form
                .unwrap(),
            MeshConfigForm::Emergency
        );
    }

    // ══════════════════════════════════════════════════════════════════
    // Shape parsing
    // ══════════════════════════════════════════════════════════════════

    /// A row whose dimension and `mesh_config_key` disagree is refused rather
    /// than resolved toward either — the same call
    /// `trust_root::job_dimension_admits` makes about a mislabelled row.
    #[test]
    fn a_row_whose_two_self_descriptions_disagree_does_not_fold() {
        use MeshConfigKey as K;
        let mut r = row(
            "m",
            "r",
            "r",
            K::RedundancyKRepairSymbols,
            5,
            "2026-08-03T10:00:00Z",
            None,
        );
        r.attestation_envelope[field::KEY] =
            serde_json::Value::String(K::AdmissionRatePerKey.wire_name().to_owned());
        let fold = fold_mesh_config(
            "n",
            &MeshConfigBaseline::owner_defaults(),
            &["r".to_owned()],
            std::slice::from_ref(&r),
            ts(NOW),
        );
        assert_eq!(
            fold.effective(K::RedundancyKRepairSymbols),
            K::RedundancyKRepairSymbols.owner_default()
        );
        assert_eq!(
            fold.effective(K::AdmissionRatePerKey),
            K::AdmissionRatePerKey.owner_default()
        );
    }

    /// Out-of-domain values do not fold, and a row from a root the node does
    /// not subscribe to is not folded at all.
    #[test]
    fn out_of_domain_values_and_unsubscribed_roots_do_not_fold() {
        use MeshConfigKey as K;
        let base = MeshConfigBaseline::owner_defaults();
        let rows = vec![
            row(
                "m-oob",
                "r",
                "r",
                K::AntientropyRoundSecs,
                0,
                "2026-08-03T10:00:00Z",
                None,
            ),
            row(
                "m-stranger",
                "x",
                "x",
                K::RedundancyKRepairSymbols,
                1,
                "2026-08-03T10:00:00Z",
                None,
            ),
        ];
        // `min` for round_secs is 1, so 0 is out of domain.
        assert!(!K::AntientropyRoundSecs.in_domain(0));
        let fold = fold_mesh_config("n", &base, &["r".to_owned()], &rows, ts(NOW));
        assert_eq!(
            fold.effective(K::AntientropyRoundSecs),
            K::AntientropyRoundSecs.owner_default()
        );
        assert_eq!(
            fold.effective(K::RedundancyKRepairSymbols),
            K::RedundancyKRepairSymbols.owner_default(),
            "root `x` is not in the node's subscription set, so it says nothing to this node"
        );
        assert_eq!(fold.roots, vec!["r".to_owned()]);
    }

    /// A present-but-garbled `valid_until` must not read as "no TTL" — that
    /// would make a malformed emergency row immortal.
    #[test]
    fn an_unparseable_ttl_is_a_refusal_not_an_absent_one() {
        use MeshConfigKey as K;
        let mut r = row(
            "m",
            "r",
            "r",
            K::RedundancyKRepairSymbols,
            5,
            "2026-08-03T10:00:00Z",
            Some("2026-08-03T20:00:00Z"),
        );
        r.attestation_envelope[field::VALID_UNTIL] =
            serde_json::Value::String("not-a-timestamp".to_owned());
        let fold = fold_mesh_config(
            "n",
            &MeshConfigBaseline::owner_defaults(),
            &["r".to_owned()],
            std::slice::from_ref(&r),
            ts(NOW),
        );
        assert_eq!(
            fold.effective(K::RedundancyKRepairSymbols),
            K::RedundancyKRepairSymbols.owner_default(),
            "a garbled TTL must drop the row, not grant it eternal life"
        );
    }

    // ══════════════════════════════════════════════════════════════════
    // The executed door — every backend persist ships
    // ══════════════════════════════════════════════════════════════════

    /// v62.0.0 (slice E6) — the seed each registered kid was put from, so a
    /// fixture handed a kid signs with its key.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn seeds() -> &'static std::sync::Mutex<std::collections::HashMap<String, String>> {
        static SEEDS: std::sync::OnceLock<
            std::sync::Mutex<std::collections::HashMap<String, String>>,
        > = std::sync::OnceLock::new();
        SEEDS.get_or_init(Default::default)
    }

    /// The seed of a registered kid (any other text is its own seed).
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn seed_of(key: &str) -> String {
        seeds()
            .lock()
            .expect("seed map")
            .get(key)
            .cloned()
            .unwrap_or_else(|| key.to_owned())
    }

    /// Register the key of `seed`: v62.0.0, its edition-2 `key:record`
    /// (`fixture_switch::put_key`). Returns its kid; the bodies name every
    /// key by kid after registering it.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn register(dir: &dyn FederationDirectory, seed: &str) -> String {
        let k = crate::federation::edition2::fixture_switch::put_key(
            dir,
            seed,
            &[crate::federation::types::identity_type::AGENT],
        )
        .await;
        seeds()
            .lock()
            .expect("seed map")
            .insert(k.clone(), seed.to_owned());
        k
    }

    /// A really-hybrid-signed `delegates_to` carrying a `trust:*` job label.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn trust_edge(id: &str, from: &str, to: &str, job: &str) -> Attestation {
        trust_edge_with(id, from, to, job, &[])
    }

    /// [`trust_edge`] with `extra` envelope fields merged in BEFORE signing.
    ///
    /// A SELF-loop `delegates_to` carrying an `infra:*` scope is a root charter
    /// (CIRISPersist#488) and the write door refuses one without a
    /// `pre_rotation_commitment` — so a test that wants a node to charter
    /// itself has to build the field into the envelope. It cannot be added
    /// afterwards: the envelope is what the row is signed over, and
    /// "construct the signed bytes, then mutate the row" is the class v31.0.0
    /// spent a cut removing from six sites.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn trust_edge_with(
        id: &str,
        from: &str,
        to: &str,
        job: &str,
        extra: &[(&str, serde_json::Value)],
    ) -> Attestation {
        let mut envelope = serde_json::json!({ "dimension": job });
        // A `trust:accepts` edge carries no `scope` (CDDL `trust-accepts`; Verify
        // refuses it `malformed:scope`); a charter or a conferral does.
        if job != crate::federation::trust_root::TRUST_ACCEPTS_DIMENSION {
            envelope["scope"] = serde_json::json!(["infra:attest", "infra:serve"]);
        }
        for (k, v) in extra {
            envelope[*k] = v.clone();
        }
        let now = Utc::now();
        let sealed_row_ = Attestation {
            attestation_id: id.to_owned(),
            attesting_key_id: from.to_owned(),
            attested_key_id: to.to_owned(),
            attestation_type: attestation_type::DELEGATES_TO.to_owned(),
            weight: None,
            asserted_at: now,
            expires_at: None,
            attestation_envelope: envelope,
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: from.to_owned(),
            scrub_timestamp: now,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: crate::federation::types::cohort_scope::FEDERATION.to_owned(),
            tier: attestation_tier::FEDERATION.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        };
        // v62.0.0 — signed once, as an edition-2 statement; its id computed.
        crate::federation::edition2::fixture_switch::row_of(&sealed_row_, &seed_of(from))
    }

    /// A really-hybrid-signed mesh-config row, ready for the real door.
    #[allow(clippy::too_many_arguments)]
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn signed_config_row(
        author: &str,
        root: &str,
        key: MeshConfigKey,
        value: i64,
        form: MeshConfigForm,
        asserted_at: DateTime<Utc>,
        valid_until: Option<DateTime<Utc>>,
        ratifies: Option<&str>,
        delegation_id: &str,
    ) -> Attestation {
        let envelope = mesh_config_envelope(
            key,
            value,
            root,
            form,
            valid_until,
            delegation_id,
            ratifies,
            "congestion",
        );
        let sealed_row_ = Attestation {
            // UUID, not a slug: postgres types `attestation_id` as `uuid` and
            // rejects anything else at the driver.
            attestation_id: uuid::Uuid::new_v4().to_string(),
            attesting_key_id: author.to_owned(),
            attested_key_id: root.to_owned(),
            attestation_type: attestation_type::SCORES.to_owned(),
            weight: None,
            asserted_at,
            expires_at: None,
            attestation_envelope: envelope,
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: author.to_owned(),
            scrub_timestamp: asserted_at,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: crate::federation::types::cohort_scope::FEDERATION.to_owned(),
            tier: attestation_tier::FEDERATION.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        };
        // v62.0.0 — signed once, as an edition-2 statement; its id computed.
        crate::federation::edition2::fixture_switch::row_of(&sealed_row_, &seed_of(author))
    }

    /// **The whole plane, driven through the REAL doors, on one backend.**
    ///
    /// Every gate below runs against rows that were actually stored by
    /// `put_attestation` and read back by `list_attestations_*` — never against
    /// a hand-built `Error`. The "code-path-exists ≠ host-reachable" class this
    /// repo has been bitten by repeatedly is what this exists to close.
    ///
    /// The shape: one node, TWO trust roots it has live edges to, one key each
    /// root has conferred to, and one root the node has NOT subscribed to.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn mesh_config_door_body(dir: &dyn FederationDirectory, tag: &str) {
        use MeshConfigKey as K;
        let node = format!("mc-node-{tag}");
        let root_a = format!("mc-root-a-{tag}");
        let root_b = format!("mc-root-b-{tag}");
        let delegate = format!("mc-deleg-{tag}");
        let stranger = format!("mc-stranger-{tag}");
        let outsider = format!("mc-outsider-{tag}");
        // v62.0.0 — each name is rebound to its kid once registered.
        let node = register(dir, &node).await;
        let root_a = register(dir, &root_a).await;
        let root_b = register(dir, &root_b).await;
        // v62.0.0 (E6-fix8) — the delegate is a PERSON's key: a `trust:confers`
        // grant counts with the delegate's own voice (CC 2.6.1.9), and a
        // machine delegate also needs its owner's (`delegate_owner`), which an
        // unowned agent key cannot give. A person delegate is what CC 4.2.1's
        // "a key the root has conferred to" needs here.
        let delegate_seed = delegate.clone();
        let delegate = {
            let k = crate::federation::edition2::fixture_switch::put_key(
                dir,
                &delegate_seed,
                &[crate::federation::types::identity_type::USER],
            )
            .await;
            seeds()
                .lock()
                .expect("seed map")
                .insert(k.clone(), delegate_seed.clone());
            k
        };
        let stranger = register(dir, &stranger).await;
        let outsider = register(dir, &outsider).await;

        // The node's SUBSCRIPTION: live trust edges to two roots, and none to
        // `stranger`. CC 4.2.1: "the trust edge is the subscription."
        for (i, root) in [&root_a, &root_b].iter().enumerate() {
            dir.put_attestation(super::super::SignedAttestation {
                attestation: trust_edge(
                    &uuid::Uuid::new_v4().to_string(),
                    &node,
                    root,
                    crate::federation::trust_root::TRUST_ACCEPTS_DIMENSION,
                ),
            })
            .await
            .unwrap_or_else(|e| panic!("[{tag}] trust edge {i} must admit: {e}"));
        }
        // root_a confers config authority on `delegate` — the CC 3.2
        // delegation plane CC 4.2.1 names verbatim.
        //
        // v30.0.0 (#601) — the id is BOUND to a variable and threaded into the
        // rows below. It used to be a discarded `Uuid::new_v4()` while every
        // row declared the literal "att-deleg", and the door admitted them:
        // the fixture was exercising the exact defect #601 reported, and
        // passing. A conferral whose id nothing references cannot witness that
        // `delegation_id` means anything.
        let conferral = trust_edge(
            &uuid::Uuid::new_v4().to_string(),
            &root_a,
            &delegate,
            crate::federation::trust_root::TRUST_CONFERS_DIMENSION,
        );
        // v62.0.0 — the id the row is stored under is computed.
        let conferral_id = conferral.attestation_id.clone();
        // v62.0.0 (E6-fix8) — the root's grant, then the delegate's own voice
        // (`land_with_voices`): the counted row lands only with both.
        let landed = crate::federation::edition2::fixture_switch::land_with_voices(
            dir,
            &conferral,
            &[&delegate_seed],
        )
        .await
        .unwrap_or_else(|e| panic!("[{tag}] conferral must admit: {e}"));
        assert!(
            matches!(
                landed,
                crate::federation::edition2::ingest::StatementOutcome::Row { .. }
                    | crate::federation::edition2::ingest::StatementOutcome::Voice { .. }
            ),
            "[{tag}] the conferral lands with the delegate's voice: {landed:?}"
        );

        let now = Utc::now();
        let base = MeshConfigBaseline::owner_defaults();
        /// The REAL door. A policy refusal comes back as `Refused`; anything
        /// else is a bug in the test's fixture, so it panics rather than being
        /// silently read as a refusal.
        async fn door(
            dir: &dyn FederationDirectory,
            node: &str,
            base: &MeshConfigBaseline,
            row: Attestation,
            now: DateTime<Utc>,
            tag: &str,
        ) -> MeshConfigOutcome {
            record_mesh_config_row(dir, node, base, &row, now)
                .await
                .unwrap_or_else(|e| panic!("[{tag}] door errored rather than refusing: {e}"))
        }
        macro_rules! door {
            ($row:expr) => {
                door(dir, &node, &base, $row, now, tag).await
            };
        }

        // ── 1. THE HAPPY PATH: the root itself relieves. #570's headline,
        //       "20 copies -> 10", in the form CC 4.2.1 gives a single holder:
        //       bounded emergency relief.
        let relief = signed_config_row(
            &root_a,
            &root_a,
            K::RedundancyKRepairSymbols,
            10,
            MeshConfigForm::Emergency,
            now - Duration::hours(1),
            Some(now + Duration::hours(24)),
            None,
            "att-deleg",
        );
        assert_eq!(
            door!(relief.clone()),
            MeshConfigOutcome::Admitted,
            "[{tag}] 20 copies -> 10 is relief and must admit"
        );

        // ── 2. THE CONFERRED AUTHOR: a key the root delegated to, naming the
        //       conferral it actually acted under.
        let by_delegate = signed_config_row(
            &delegate,
            &root_a,
            K::AntientropyRoundSecs,
            600,
            MeshConfigForm::Emergency,
            now - Duration::hours(1),
            Some(now + Duration::hours(24)),
            None,
            &conferral_id,
        );
        // v30.0.0 (#601) — THE WITNESS for the defect. Same author, same root,
        // same everything the door verified — differing ONLY in the id it
        // claims to have acted under. Before this, a well-formed id naming
        // nothing landed in a stored, signed row and was reported downstream as
        // verified provenance. The NEGATIVE control is `by_delegate` directly
        // below: identical call shape, real conferral, admitted — so "the
        // delegate arm broke entirely" cannot pass this pair.
        let wrong_delegation = signed_config_row(
            &delegate,
            &root_a,
            K::AntientropyRoundSecs,
            600,
            MeshConfigForm::Emergency,
            now - Duration::hours(1),
            Some(now + Duration::hours(24)),
            None,
            &uuid::Uuid::new_v4().to_string(),
        );
        assert_eq!(
            door!(wrong_delegation),
            MeshConfigOutcome::Refused {
                reason: MeshConfigRefusalReason::DelegationIdNotConferring
            },
            "[{tag}] an act must name the conferral it ACTUALLY acted under. A syntactically \
             valid id that names no live trust:confers:v1 edge is worse than naming none: it \
             reads as attributed, and gets stored in a signed row anything downstream will \
             report as verified provenance."
        );
        assert_eq!(
            door!(by_delegate),
            MeshConfigOutcome::Admitted,
            "[{tag}] a live trust:confers:v1 grant is the CC 3.2 delegation plane CC 4.2.1 names"
        );

        // ── 2b. **CC 4.2.1 RULE 3, THE READ THAT MATTERS.** A COLD durable
        //        row — no prior emergency — turns on whether the act is
        //        UNILATERAL, not on whether it was exercised. `root_a` is a
        //        single-key root, so signing for itself IS its whole quorum
        //        and this admits; the conferred delegate is refused, because a
        //        delegation is threshold-1 and rule 4 says threshold-1
        //        expires. See `MeshConfigForm::Durable` for the argument that
        //        overturned the stricter reading.
        let cold_durable_by_root = signed_config_row(
            &root_a,
            &root_a,
            K::FeatureAvStreams,
            0,
            MeshConfigForm::Durable,
            now - Duration::hours(1),
            None,
            None,
            "att-deleg",
        );
        assert_eq!(
            door!(cold_durable_by_root),
            MeshConfigOutcome::Admitted,
            "[{tag}] a single-key root IS its own quorum (1-of-1), so a cold durable RESTRICTION \
             it signs for itself must admit. Refusing here makes a durable setting unreachable on \
             a fresh mesh until someone fires a 72h emergency to bootstrap one — the \
             circular-at-genesis class."
        );
        // Names the REAL conferral, so this row reaches the durability check
        // rather than stopping at #601's attribution gate — the refusal under
        // test is DurableWithoutRootQuorum, and a fixture that never gets there
        // would assert it while proving something else.
        let cold_durable_by_delegate = signed_config_row(
            &delegate,
            &root_a,
            K::FeatureTraceReplication,
            0,
            MeshConfigForm::Durable,
            now - Duration::hours(1),
            None,
            None,
            &conferral_id,
        );
        assert_eq!(
            door!(cold_durable_by_delegate),
            MeshConfigOutcome::Refused {
                reason: MeshConfigRefusalReason::DurableWithoutRootQuorum
            },
            "[{tag}] a CONFERRED delegate acts at threshold-1, and CC 4.2.1 rule 4 says \
             threshold-1 expires. It may raise a bounded emergency; it may not make anything \
             permanent alone. That asymmetry is the whole bite of the cold-durable door."
        );

        // ── 3. Every refusal branch, on the real door. Each differs from an
        //       ADMITTED row in exactly one input.
        let refusals: Vec<(&str, Attestation, MeshConfigRefusalReason)> =
            vec![
            (
                "an unsubscribed root has nothing to say to this node",
                signed_config_row(&stranger, &stranger, K::AntientropyPageLimit, 50,
                    MeshConfigForm::Durable, now - Duration::hours(1), None, None, "att-deleg"),
                MeshConfigRefusalReason::RootNotTrusted,
            ),
            (
                "an author the root never conferred to",
                signed_config_row(&outsider, &root_a, K::AntientropyPageLimit, 50,
                    MeshConfigForm::Durable, now - Duration::hours(1), None, None, "att-deleg"),
                MeshConfigRefusalReason::AuthorNotRootAuthorized,
            ),
            (
                "relieve-never-expand at the door: 40 copies is MORE than the 20 consented",
                signed_config_row(&root_a, &root_a, K::RedundancyKRepairSymbols, 40,
                    MeshConfigForm::Durable, now - Duration::hours(1), None, None, "att-deleg"),
                MeshConfigRefusalReason::ExpandsBeyondConsent,
            ),
            (
                "relieve-never-expand on the LowerMeansMoreFlow arm: 5s is MORE gossip than 60s",
                signed_config_row(&root_a, &root_a, K::AntientropyRoundSecs, 5,
                    MeshConfigForm::Durable, now - Duration::hours(1), None, None, "att-deleg"),
                MeshConfigRefusalReason::ExpandsBeyondConsent,
            ),
            (
                "emergency relief with no TTL is not relief, it is government",
                signed_config_row(&root_a, &root_a, K::AntientropyPageLimit, 50,
                    MeshConfigForm::Emergency, now - Duration::hours(1), None, None, "att-deleg"),
                MeshConfigRefusalReason::TtlMissing,
            ),
            (
                "an emergency window beyond 72h",
                signed_config_row(&root_a, &root_a, K::AntientropyPageLimit, 50,
                    MeshConfigForm::Emergency, now - Duration::hours(1),
                    Some(now + Duration::hours(100)), None, "att-deleg"),
                MeshConfigRefusalReason::TtlTooLong,
            ),
            (
                "an act that does not carry its own authority (#570 ask 3)",
                signed_config_row(&root_a, &root_a, K::AntientropyPageLimit, 50,
                    MeshConfigForm::Durable, now - Duration::hours(1), None, None, ""),
                MeshConfigRefusalReason::Unattributed,
            ),
            (
                "a durable row NAMING a ratification that resolves to nothing (distinct from a \
                 cold durable, which names none and is judged on quorum)",
                signed_config_row(&root_a, &root_a, K::AntientropyPageLimit, 50,
                    MeshConfigForm::Durable, now - Duration::hours(1), None,
                    Some("00000000-0000-0000-0000-000000000000"), "att-deleg"),
                MeshConfigRefusalReason::DurableUnratified,
            ),
            (
                "a value outside the key's declared domain",
                signed_config_row(&root_a, &root_a, K::AntientropyRoundSecs, 999_999,
                    MeshConfigForm::Durable, now - Duration::hours(1), None, None, "att-deleg"),
                MeshConfigRefusalReason::ValueOutOfDomain,
            ),
        ];
        for (why, row, expected) in refusals {
            let got = door!(row);
            assert_eq!(
                got,
                MeshConfigOutcome::Refused { reason: expected },
                "[{tag}] {why}"
            );
        }

        // ── 3b. The CLOSED REGISTRY (CC 4.2.1 rule 2). Hand-built envelope,
        //        because the typed builder cannot express an unregistered key —
        //        which is itself the point, but a wire row can, so the door
        //        must refuse it.
        let mut unknown = signed_config_row(
            &root_a,
            &root_a,
            K::AntientropyPageLimit,
            50,
            MeshConfigForm::Durable,
            now - Duration::hours(1),
            None,
            None,
            "att-deleg",
        );
        unknown.attestation_envelope["dimension"] =
            serde_json::Value::String("mesh_config:cluster.secret_knob:v1".to_owned());
        unknown.attestation_envelope[field::KEY] =
            serde_json::Value::String("cluster.secret_knob".to_owned());
        assert_eq!(
            door!(unknown),
            MeshConfigOutcome::Refused {
                reason: MeshConfigRefusalReason::UnknownKey
            },
            "[{tag}] CC 4.2.1 rule 2: a key naming no consumer processor cannot be set"
        );

        // ── 3c. Filed against something other than the root it names — the
        //        row the fold would never find.
        let mut misfiled = signed_config_row(
            &root_a,
            &root_a,
            K::AntientropyPageLimit,
            50,
            MeshConfigForm::Durable,
            now - Duration::hours(1),
            None,
            None,
            "att-deleg",
        );
        misfiled.attested_key_id = node.clone();
        // v62.0.0 — re-signed over the new subject (an edition-2 statement).
        let misfiled =
            crate::federation::edition2::fixture_switch::row_of(&misfiled, &seed_of(&root_a));
        assert_eq!(
            door!(misfiled),
            MeshConfigOutcome::Refused {
                reason: MeshConfigRefusalReason::NotFiledAgainstRoot
            },
            "[{tag}] a row the fold cannot find is not a row"
        );

        // ── 4. THE BACK-TO-BACK RENEWAL BAN (CC 4.2.1 rule 3). One emergency
        //       admits; a second from the SAME holder whose window opens before
        //       the first closes does not. "The emergency path must not become
        //       the government."
        // v31.0.0 (CIRISPersist#598) — this window CLOSES two minutes from
        // `now`, not 24 hours from it, and that is forced rather than
        // stylistic. `em3` below has to open AFTER it closes while still being
        // a row the write door will accept, and the door now refuses any
        // `asserted_at` more than `DEFAULT_MAX_TOUCH_SKEW` (5 minutes) into the
        // future. The whole em1/em2/em3 chronology therefore lives inside that
        // tolerance. Nothing about what the three rows PROVE changed: the
        // back-to-back rule is a purely relative comparison
        // (`prior.valid_until > row.asserted_at`), so compressing the scale
        // leaves it measuring exactly what it did.
        let em1 = signed_config_row(
            &root_a,
            &root_a,
            K::AntientropyPageLimit,
            50,
            MeshConfigForm::Emergency,
            now - Duration::hours(2),
            Some(now + Duration::minutes(2)),
            None,
            "att-deleg",
        );
        assert_eq!(
            door!(em1.clone()),
            MeshConfigOutcome::Admitted,
            "[{tag}] a bounded emergency relief must admit"
        );
        let em2 = signed_config_row(
            &root_a,
            &root_a,
            K::AntientropyPageLimit,
            40,
            MeshConfigForm::Emergency,
            now - Duration::hours(1),
            Some(now + Duration::hours(48)),
            None,
            "att-deleg",
        );
        // v62.0.0 (wave GC7; CC rc21 item 14) — KEPT, concluding nothing
        // (the fold below never counts it), not refused.
        let em2_id = em2.attestation_id.clone();
        assert_eq!(
            door!(em2),
            MeshConfigOutcome::Kept {
                reason: MeshConfigRefusalReason::BackToBackRenewal
            },
            "[{tag}] CC 4.2.1 rule 3: a back-to-back renewal is kept and concludes nothing"
        );
        assert!(
            dir.get_attestation(&em2_id).await.unwrap().is_some(),
            "[{tag}] I3918: the kept renewal is stored (the fold does not count it)"
        );
        // The same holder CAN act again once the first window has closed —
        // the ban is on CHAINING, not on ever acting twice.
        //
        // Still FUTURE-DATED relative to the fold's `now`, which is the second
        // job this row does (see the `AntientropyPageLimit` assertion at the
        // end): it must be admitted and then NOT counted as live. Four minutes
        // rather than 25 hours because #598's skew guard is the outer bound on
        // how far ahead any row may be dated at all — and note which direction
        // elapsed test time pushes this: wall-clock advances TOWARD the
        // instant, so a slow run makes the write door happier, never less so,
        // while the fold compares against the captured `now` and is unaffected.
        let em3 = signed_config_row(
            &root_a,
            &root_a,
            K::AntientropyPageLimit,
            40,
            MeshConfigForm::Emergency,
            now + Duration::minutes(4),
            Some(now + Duration::hours(48)),
            None,
            "att-deleg",
        );
        assert_eq!(
            door!(em3),
            MeshConfigOutcome::Admitted,
            "[{tag}] a fresh window after the last one closed is not a renewal"
        );

        // ── 5. THE DURABLE RATIFICATION (CC 4.2.1 rule 3). A durable row
        //       naming the emergency it makes permanent, at the same value.
        let durable = signed_config_row(
            &root_a,
            &root_a,
            K::AntientropyPageLimit,
            50,
            MeshConfigForm::Durable,
            now - Duration::hours(1),
            None,
            Some(&em1.attestation_id),
            "att-deleg",
        );
        assert_eq!(
            door!(durable),
            MeshConfigOutcome::Admitted,
            "[{tag}] a durable row ratifying a held emergency at the same value must admit"
        );

        // ── 6. THE READ SIDE, through the real reads. root_b now disagrees
        //       with root_a about k_repair_target, more tightly.
        dir.put_attestation(super::super::SignedAttestation {
            attestation: signed_config_row(
                &root_b,
                &root_b,
                K::RedundancyKRepairSymbols,
                4,
                MeshConfigForm::Durable,
                now - Duration::hours(1),
                None,
                None,
                "att-deleg",
            ),
        })
        .await
        .unwrap_or_else(|e| panic!("[{tag}] root_b's row must store: {e}"));

        let fold = resolve_mesh_config(dir, &node, &base, now)
            .await
            .unwrap_or_else(|e| panic!("[{tag}] resolve: {e}"));
        assert_eq!(
            fold.roots,
            vec![root_a.clone(), root_b.clone()],
            "[{tag}] both subscriptions are folded, and only those"
        );
        let s = fold
            .setting(K::RedundancyKRepairSymbols)
            .unwrap_or_else(|| panic!("[{tag}] key present"));
        assert_eq!(
            s.effective, 4,
            "[{tag}] MOST-RESTRICTIVE-ACROSS-ROOTS on the real read path: root_b's 4 binds over \
             root_a's 10"
        );
        assert_eq!(s.decided_by_root.as_deref(), Some(root_b.as_str()));
        assert_eq!(
            s.per_root.len(),
            2,
            "[{tag}] the disagreement is carried, not merely resolved"
        );
        assert_eq!(
            fold.effective(K::AntientropyRoundSecs),
            600,
            "[{tag}] the conferred delegate's row binds too"
        );
        assert_eq!(
            fold.effective(K::AntientropyPageLimit),
            50,
            "[{tag}] the live rows for this key are the emergency at 50 and the durable that \
             ratified it, also 50. The tighter emergency at 40 was admitted with an \
             `asserted_at` FOUR MINUTES in the future, so it has not started — answering 40 \
             means a future-dated row is being counted as live, which would let an author \
             pre-schedule the mesh's configuration. Four minutes and not 25 hours because \
             CIRISPersist#598's skew guard now caps how far ahead the write door will accept \
             any row; the unbounded version of this claim is pinned on the pure fold by \
             `ttl_expired_rows_drop_at_read_time_and_future_rows_have_not_started`, which no \
             write door constrains"
        );
        // Nothing the stranger root said reaches this node.
        assert!(
            !fold.roots.contains(&stranger),
            "[{tag}] an unsubscribed root must not appear in the fold"
        );
        // And the whole plane still honours rule 1 on the real path.
        for setting in &fold.settings {
            assert!(
                !setting
                    .key
                    .expands_beyond(setting.effective, setting.baseline),
                "[{tag}] CC 4.2.1 rule 1 violated for {} on the real read path",
                setting.key
            );
        }
    }

    /// v62.0.0 (KB-fix1; CC 3.2 at rc22 `87abd2d`, CC 4.2.1 rule 3) —
    /// **I2410–I2411: a durable setting rooted at the BUNDLE root lands at
    /// the accord's threshold over the holders in force.** The node accepts
    /// the bundle root (its `family_key_id`); a holder authors a COLD durable
    /// restriction (no ratified emergency):
    ///
    /// - **I2410** one holder's voice of three is short:
    ///   `durable_without_root_quorum` (`root_quorum_reached`'s bundle arm);
    /// - **I2411** a second holder's voice of the same row: two of three is
    ///   the strict majority, and the row is admitted.
    ///
    /// BELIEVED (unbuilt): that the second holder's voice is stored by the
    /// statement door as a voice of the row; the precondition is asserted, so
    /// a red names the voice store, not the count.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn bundle_root_durable_body(dir: &dyn FederationDirectory, tag: &str) {
        use crate::federation::edition2::fixture_genesis as fg;
        use crate::federation::edition2::fixture_switch as e2;
        use ciris_verify_core::cde::Value;
        use MeshConfigKey as K;
        fg::install_v2(dir)
            .await
            .unwrap_or_else(|e| panic!("[{tag}] the ceremony installs: {e}"));
        let root = fg::FAMILY_KEY_ID;
        let in_force = crate::federation::edition2::genesis::genesis_in_force(dir)
            .await
            .unwrap_or_else(|e| panic!("[{tag}] the genesis reads: {e}"));
        let tip = hex::encode(in_force.tips().first().expect("a tip").object_id);
        let node_seed = format!("kb1-mc-node-{}", &tag[..tag.len().min(8)]);
        let node = e2::put_key(dir, &node_seed, &["node"]).await;
        let edge = crate::federation::edition2::fixture_trust_root::bundle_acceptance_statement(
            dir,
            &e2::signing_key(&node_seed),
            &node,
            &tip,
        )
        .await
        .unwrap_or_else(|e| panic!("[{tag}] the acceptance edge signs: {e}"));
        e2::put_statement(dir, &edge)
            .await
            .unwrap_or_else(|e| panic!("[{tag}] the node accepts the bundle root: {e}"));

        let now = Utc::now();
        let base = MeshConfigBaseline::owner_defaults();
        let author = fg::identity_ref_of(fg::HOLDER_SEEDS[0]);
        let a = Attestation {
            attestation_id: uuid::Uuid::new_v4().to_string(),
            attesting_key_id: author.clone(),
            attested_key_id: root.to_owned(),
            attestation_type: attestation_type::SCORES.to_owned(),
            weight: None,
            asserted_at: now - Duration::hours(1),
            expires_at: None,
            attestation_envelope: mesh_config_envelope(
                K::FeatureAvStreams,
                0,
                root,
                MeshConfigForm::Durable,
                None,
                "kb1-holders-in-force",
                None,
                "congestion",
            ),
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: author.clone(),
            scrub_timestamp: now - Duration::hours(1),
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: crate::federation::types::cohort_scope::FEDERATION.to_owned(),
            tier: attestation_tier::FEDERATION.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        };
        let st =
            e2::statement_of_with_key(&a, &fg::test_key(fg::HOLDER_SEEDS[0]), &e2::family_of(&a));
        // v62.0.0 (FX-fix2) — the fixture codec keeps the literal root as
        // the row's `sub` (`RESERVED_LITERAL_SUBJECTS`); RL-fix21's re-sign
        // is no longer needed.
        // v62.0.0 (RL-fix24) — holder 0's statement through the door first:
        // one holder of three is short, so it is HELD (kept, waiting for a
        // second holder's voice), and holder 1's voice below is a voice of a
        // row this node holds (before this the row was only admitted
        // locally, so the voice had no row to join).
        let _reason = e2::put_held(dir, &st, &format!("[{tag}] I2410: holder 0's row")).await;
        // RL-fix10 — the holder's key is placed by the bundle, not by a
        // fixture seed, so the row is admitted over THIS node's held keys
        // (`ingest::held_keys_for`), never the fixture's seed map.
        let row = {
            let keys = crate::federation::edition2::ingest::held_keys_for(dir, &st)
                .await
                .unwrap_or_else(|e| panic!("[{tag}] the holder's key reads: {e}"));
            let admitted = crate::federation::edition2::door::admit_row(
                &st,
                &keys,
                None,
                ciris_verify_core::edition2::family::SelectContext::default(),
            )
            .unwrap_or_else(|e| panic!("[{tag}] the holder's row admits: {e}"));
            crate::federation::edition2::ingest::attestation_of(
                &admitted,
                crate::federation::edition2::ingest::INGEST_TIER,
            )
            .unwrap_or_else(|e| panic!("[{tag}] the row maps: {e}"))
        };
        let door = |row: &Attestation| {
            let row = row.clone();
            let node = node.clone();
            let base = base.clone();
            async move {
                record_mesh_config_row(dir, &node, &base, &row, now)
                    .await
                    .unwrap_or_else(|e| panic!("[{tag}] the door errored: {e}"))
            }
        };
        assert_eq!(
            door(&row).await,
            MeshConfigOutcome::Refused {
                reason: MeshConfigRefusalReason::DurableWithoutRootQuorum
            },
            "[{tag}] I2410: one holder of three is short of the strict majority"
        );

        // A second holder's voice over the same payload.
        let voice = {
            let (protected, payload) =
                crate::federation::edition2::liveness::statement_parts(&st).expect("a statement");
            let text = |k: i64| {
                protected
                    .get_int(k)
                    .and_then(Value::as_text)
                    .expect("a header member")
                    .to_owned()
            };
            let sub = protected
                .get_int(15)
                .and_then(|c| c.get_int(2))
                .and_then(Value::as_text)
                .expect("sub")
                .to_owned();
            let key = fg::test_key(fg::HOLDER_SEEDS[1]);
            ciris_verify_core::edition2::sign_row_statement(
                &key,
                &fg::identity_ref_of(fg::HOLDER_SEEDS[1]),
                &sub,
                &text(-70001),
                &text(-70002),
                &payload,
                vec![],
            )
            .expect("the second voice signs")
        };
        let _ = e2::put_statement(dir, &voice).await;
        let row_id = crate::federation::edition2::voices::carried_row_id(&row).expect("a row id");
        let holders = crate::federation::admission::accord_holder_roster(dir)
            .await
            .expect("the holders read");
        assert!(
            crate::federation::edition2::voices::roster_voices(dir, &row_id, &holders)
                .await
                .expect("voices read")
                .contains(&fg::identity_ref_of(fg::HOLDER_SEEDS[1])),
            "[{tag}] precondition: the second holder's voice is held for the row"
        );
        assert_eq!(
            door(&row).await,
            MeshConfigOutcome::Admitted,
            "[{tag}] I2411: two of three holders in force is the accord's threshold"
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn i2410_bundle_root_durable_sqlite() {
        use crate::store::Backend;
        let dir = crate::store::SqliteBackend::open_in_memory()
            .await
            .expect("sqlite");
        dir.run_migrations().await.expect("migrations");
        Box::pin(bundle_root_durable_body(&dir, "sq")).await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn i2410_bundle_root_durable_postgres() {
        use crate::store::Backend;
        let Some(dsn) = crate::test_pg::empty_dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let dir = crate::store::PostgresBackend::connect(&dsn)
            .await
            .expect("pg");
        dir.run_migrations().await.expect("migrations");
        Box::pin(bundle_root_durable_body(&dir, "pg")).await;
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn mesh_config_door_and_fold_sqlite() {
        use crate::store::Backend;
        let dir = crate::store::SqliteBackend::open_in_memory()
            .await
            .expect("sqlite");
        dir.run_migrations().await.expect("migrations");
        mesh_config_door_body(&dir, "sq").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn mesh_config_door_and_fold_postgres() {
        use crate::store::Backend;
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let dir = crate::store::PostgresBackend::connect(&dsn)
            .await
            .expect("pg");
        dir.run_migrations().await.expect("migrations");
        // Invocation-unique so the key ids and the row set cannot collide with
        // an earlier run against the same database.
        let tag = format!("pg{}", uuid::Uuid::new_v4().simple());
        mesh_config_door_body(&dir, &tag).await;
    }

    /// **CIRISPersist#777 — the node detects, the OWNER relieves.**
    ///
    /// `load.ceiling` is the key a stalling node has the most reason to want to
    /// set for itself, and the one it may least do so: CC 4.2.1 puts the
    /// mesh-config author on the CC 3.2 delegation plane, and a node holds no
    /// delegation to itself. CIRISServer#503 proposed the node-local form and
    /// was withdrawn on exactly that.
    ///
    /// Three claims, in the order that makes the refusals mean something:
    ///
    /// 1. the ROOT's relief is **admitted** and binds — without this the other
    ///    two would pass on a key nothing can set at all, which is a witness
    ///    for nothing;
    /// 2. the same row, signed by the NODE under the root it subscribes to, is
    ///    refused `author_not_root_authorized`;
    /// 3. the node naming ITSELF as the root is refused `root_not_trusted`
    ///    **even after it charters itself** — a self-loop `trust:accepts:v1`
    ///    edge that the write door actually admits, because
    ///    [`trusted_roots_of`](super::trust_root::trusted_roots_of) drops
    ///    self-edges before this plane's gates ever run.
    ///
    /// No refusal variant was added for any of this, which is the point: the
    /// authority taxonomy is *root or conferred delegate*, so "a node" is
    /// already outside it. (The issue states persist "cannot even express
    /// refusing a node-authored value" — it can, twice, and these are the two
    /// branches.)
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    async fn node_authored_load_ceiling_body(dir: &dyn FederationDirectory, tag: &str) {
        use MeshConfigKey as K;
        let node = format!("lc-node-{tag}");
        let root = format!("lc-root-{tag}");
        // v62.0.0 — each name is rebound to its kid once registered.
        let node = register(dir, &node).await;
        let root = register(dir, &root).await;
        // The subscription — the trust edge CC 4.2.1 calls the subscription.
        dir.put_attestation(super::super::SignedAttestation {
            attestation: trust_edge(
                &uuid::Uuid::new_v4().to_string(),
                &node,
                &root,
                crate::federation::trust_root::TRUST_ACCEPTS_DIMENSION,
            ),
        })
        .await
        .unwrap_or_else(|e| panic!("[{tag}] the node's trust edge must admit: {e}"));

        let now = Utc::now();
        let base = MeshConfigBaseline::owner_defaults();
        let relief_at = now - Duration::hours(1);
        // v61 (CC 2.6.2) — the signed expiry carries milliseconds.
        let expires = crate::federation::admission::truncate_to_substrate_resolution(
            now + Duration::hours(24),
        );

        // ── 1. The OWNER's root relieves the node it subscribes to. Bounded
        //       emergency relief, which is what CC 4.2.1 gives a single holder.
        let by_root = signed_config_row(
            &root,
            &root,
            K::LoadCeiling,
            8,
            MeshConfigForm::Emergency,
            relief_at,
            Some(expires),
            None,
            "att-deleg",
        );
        assert_eq!(
            record_mesh_config_row(dir, &node, &base, &by_root, now)
                .await
                .unwrap_or_else(|e| panic!("[{tag}] door errored rather than refusing: {e}")),
            MeshConfigOutcome::Admitted,
            "[{tag}] the root's own relief must be admitted, or the refusals below prove only \
             that nothing can set this key"
        );

        // ── 2. The NODE signs the identical relief, under the root it
        //       subscribes to. The value is the same and the direction is
        //       relief; what is refused is the AUTHOR.
        let by_node = signed_config_row(
            &node,
            &root,
            K::LoadCeiling,
            8,
            MeshConfigForm::Emergency,
            relief_at,
            Some(expires),
            None,
            "att-deleg",
        );
        assert_eq!(
            record_mesh_config_row(dir, &node, &base, &by_node, now)
                .await
                .unwrap_or_else(|e| panic!("[{tag}] door errored rather than refusing: {e}"))
                .refusal(),
            Some(MeshConfigRefusalReason::AuthorNotRootAuthorized),
            "[{tag}] the root conferred on nobody, so a node signing under it is not on the \
             delegation plane CC 4.2.1 names"
        );

        // ── 3. The NODE names ITSELF as the root, having first chartered
        //       itself: a self-loop `trust:accepts:v1` edge, born recoverable
        //       with the pre-rotation commitment CIRISPersist#488 requires, so
        //       it is ADMITTED and the refusal below is this plane's rather
        //       than the charter door's. `trusted_roots_of` filters
        //       `attested_key_id != node_key_id`, so the self-charter is not
        //       even a trust question by the time this plane looks.
        dir.put_attestation(super::super::SignedAttestation {
            attestation: trust_edge_with(
                &uuid::Uuid::new_v4().to_string(),
                &node,
                &node,
                crate::federation::trust_root::TRUST_ACCEPTS_DIMENSION,
                &[(
                    crate::federation::trust_root::CHARTER_PRE_ROTATION_FIELD,
                    serde_json::Value::String("11".repeat(32)),
                )],
            ),
        })
        .await
        .unwrap_or_else(|e| {
            panic!(
                "[{tag}] the node's self-charter must STORE, or step 3 witnesses the charter \
                 door instead of the mesh-config plane: {e}"
            )
        });
        let self_rooted = signed_config_row(
            &node,
            &node,
            K::LoadCeiling,
            8,
            MeshConfigForm::Emergency,
            relief_at,
            Some(expires),
            None,
            "att-deleg",
        );
        assert_eq!(
            record_mesh_config_row(dir, &node, &base, &self_rooted, now)
                .await
                .unwrap_or_else(|e| panic!("[{tag}] door errored rather than refusing: {e}"))
                .refusal(),
            Some(MeshConfigRefusalReason::RootNotTrusted),
            "[{tag}] a node is not a trust root of itself, self-charter or not"
        );

        // ── 4. And the node runs the OWNER's number, from the real read path.
        let fold = resolve_mesh_config(dir, &node, &base, now)
            .await
            .unwrap_or_else(|e| panic!("[{tag}] resolve: {e}"));
        let s = fold.setting(K::LoadCeiling).expect("registered key");
        assert_eq!(
            s.effective, 8,
            "[{tag}] the relief the root filed is the ceiling the node runs"
        );
        assert_eq!(s.decided_by.as_deref(), Some(root.as_str()));
        assert_eq!(s.decided_by_root.as_deref(), Some(root.as_str()));
        assert_eq!(s.form, Some(MeshConfigForm::Emergency));
        assert_eq!(
            s.expires_at,
            Some(expires),
            "[{tag}] relief that does not expire is government"
        );
        assert!(
            !fold.roots.contains(&node),
            "[{tag}] the node must not appear among its own trust roots"
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_node_cannot_author_its_own_load_ceiling_sqlite() {
        use crate::store::Backend;
        let dir = crate::store::SqliteBackend::open_in_memory()
            .await
            .expect("sqlite");
        dir.run_migrations().await.expect("migrations");
        node_authored_load_ceiling_body(&dir, "sq").await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    #[serial_test::serial(postgres)]
    async fn a_node_cannot_author_its_own_load_ceiling_postgres() {
        use crate::store::Backend;
        let Some(dsn) = crate::test_pg::dsn() else {
            eprintln!("skipping: CIRIS_PERSIST_TEST_PG_URL unset");
            return;
        };
        let dir = crate::store::PostgresBackend::connect(&dsn)
            .await
            .expect("pg");
        dir.run_migrations().await.expect("migrations");
        // Invocation-unique, so a re-run cannot collide with its own key ids.
        let tag = format!("pg{}", uuid::Uuid::new_v4().simple());
        node_authored_load_ceiling_body(&dir, &tag).await;
    }

    // ══════════════════════════════════════════════════════════════════
    // The registry row itself
    // ══════════════════════════════════════════════════════════════════

    /// The family is registered (CC 3.1.7 R2(a)), and its row states its
    /// emitter rule in PROSE ONLY — so this module's refusal to consult
    /// `authority_for` is a decision with a fact behind it, not a habit.
    ///
    /// Fails the day CC lands a machine-readable rule on the row, which is the
    /// day this module's authority derivation can be checked against CC's own
    /// artifact instead of against CC 4.2.1's paragraph.
    #[test]
    fn the_mesh_config_row_states_its_rule_in_prose_only() {
        use crate::federation::namespace::registry;
        assert!(
            registry::is_family_registered(&MeshConfigKey::ALL[0].dimension()),
            "CC 3.1.7 R2(a): the family persist mints must have its registry row"
        );
        let entry = registry::entries()
            .iter()
            .find(|e| e.prefix == NAMESPACE_FAMILY)
            .expect("mesh_config:{key} is in the vendored manifest");
        assert_eq!(entry.cc_section, "3.1.9.2");
        assert!(
            entry.authority.reserved.is_none(),
            "CC has landed a machine-readable rule on {NAMESPACE_FAMILY} — this module can now \
             check its authority derivation against the manifest instead of against CC 4.2.1's \
             prose. Do that, and delete this pin."
        );
        // The prose half, read from the raw artifact — the divergence is the
        // point, so both halves are read.
        let root: serde_json::Value =
            serde_json::from_str(include_str!("namespace/namespace_registry.json"))
                .expect("vendored manifest parses");
        let description = root["families"]
            .as_array()
            .expect("families")
            .iter()
            .find(|r| r["prefix"].as_str() == Some(NAMESPACE_FAMILY))
            .expect("the mesh_config row")["description"]
            .as_str()
            .unwrap_or_default();
        for phrase in [
            "trust-root-emitted",
            "relieve-never-expand",
            // v61.3.0 (CIRISPersist#1252, rc18 registry, re-read): the row now
            // also names the delegation plane, and the generator's 200-char
            // description cut falls inside this phrase ("most-restrictiv").
            // The rule it states is unchanged.
            "most-restrictiv",
        ] {
            assert!(
                description.contains(phrase),
                "the row's description no longer states {phrase:?}; re-read the row before \
                 trusting this module's reading of CC 4.2.1"
            );
        }
    }
}
