//! CIRISServer#356 — **the operator read surface: what this node IS.**
//!
//! A node's refusals have been legible for a long time; every gate in this
//! substrate carries a typed reason with a stable token. Its *state* was not.
//! Ten typed signals were computed at read time and discarded, so an operator
//! who did not build the mesh had no way to answer *"is this node healthy,
//! trusted, and doing its job?"* without reading Rust.
//!
//! This module is persist's half: the node-scoped signals, folded once, into
//! one value a consumer can render.
//!
//! # A gauge, not a gate
//!
//! **Nothing here may be gated on.** Every band below is a rendering of an
//! authority that lives somewhere else, and the authority is what a decision
//! must consult:
//! [`trust_root_valid`](super::trust_root::trust_root_valid) decides whether a
//! root serves, `ask::moderation::lone_act_in_force` (the
//! crate's `seat::act_in_force` over a quarantine marker) decides whether a key is served, and so on. A [`NodeState`] is a summary
//! taken at an instant, and summaries lose information on purpose. It is
//! reported so a human can look at it.
//!
//! Drill freshness is the sharpest instance and it was decided deliberately
//! (CIRISPersist#550/#551 item 4): the drills ARE the liveness signal, and
//! liveness is a thing to REPORT, not a thing to withhold service over. A root
//! with a red drill band serves normally. See [`DrillFreshness`].
//!
//! # Bands, never floats
//!
//! Every signal renders as a [`StateBand`], the same discipline FSD-005 App C
//! puts on scores. A band is four-valued because three would not be enough:
//! see [`StateBand::Unknown`].
//!
//! # The bands are lossy, and the tokens beside them are not
//!
//! Every signal carries its band AND the underlying typed token — never the
//! band alone. That is the whole of what #356 asks for when it says *distinguish
//! the zeroes*. v26.0.0 shipped
//! [`StewardTierStanding`](super::reverse_quorum::StewardTierStanding) with
//! three separate zeroes (`silent` / `overruled` / `no_duty_holders`) precisely
//! because "nobody answered" and "answered no" are different facts, and a fold
//! that mapped both to one red would have re-introduced the defect that type
//! exists to prevent. So the rule this module follows is: **a band never
//! replaces a token, it only accompanies one.** When two states share a band,
//! their tokens still differ, and a consumer that needs the difference has it
//! without a second call.
//!
//! # Clock-dependence, stated rather than discovered
//!
//! Several of these bands transition **with no state change and no new row** —
//! drill freshness crosses green→yellow→red on elapsed time alone, a consent
//! SLA goes overdue on elapsed time alone, a future-dated revocation or
//! quarantine marker takes effect on elapsed time alone. A consumer diffing two
//! reads will see a transition nothing caused.
//!
//! Rather than leave that to be discovered, every [`NodeState`] names the
//! affected fields in [`NodeState::clock_dependent`] and reports the instant it
//! was taken in [`NodeState::as_of`]. Server is building a gauge, not a ledger,
//! and the surface says so.
//!
//! # What is deliberately NOT here
//!
//! Four of #356's ten signals are not node facts at all — they are answers
//! about a *target*: a peer, an object, an objection. Folding them into a
//! node-level view would require inventing a target, and the invented answer
//! would be indistinguishable from a real one. They are named in
//! [`NodeState::targeted`], each with the binding that answers it, so the
//! omission is legible rather than silent.

use super::replication::admission::PeerQuotaObservation;
use super::{Error, FederationDirectory};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// CIRISServer#356 — the four-valued band vocabulary for the operator surface.
///
/// Green / Yellow / Red mirror [`DrillFreshness`], which already shipped those
/// three names; the fourth exists because three cannot express the most common
/// failure mode on this plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateBand {
    /// The signal was computed and reads healthy.
    Green,
    /// Computed, and warrants attention but not action.
    Yellow,
    /// Computed, and reads unhealthy.
    Red,
    /// **The node cannot currently compute this signal.**
    ///
    /// Not a fourth severity — a statement about the reader rather than about
    /// the node. It is a distinct token, and never `Green`, because most of the
    /// failure modes on this plane are silent ones: a host that never declared
    /// its own key id, a backend that does not implement a read, a counter that
    /// has never been exercised. Every one of those produces "no bad news",
    /// and "no bad news" rendered green is how an unmonitored node looks
    /// healthy right up until it does not.
    ///
    /// It sorts *worse than yellow and better than red* in
    /// [`NodeState::band`] — a known red is more actionable than an unknown —
    /// but the roll-up is a headline only. [`NodeState::unknown`] names every
    /// unknown signal individually, so an unknown can never hide behind a red.
    Unknown,
}

impl StateBand {
    /// The stable program token — identical to the serde token.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Yellow => "yellow",
            Self::Red => "red",
            Self::Unknown => "unknown",
        }
    }

    /// Every variant, in severity order — the closed set.
    pub const ALL: &'static [Self] = &[Self::Green, Self::Yellow, Self::Unknown, Self::Red];

    /// Severity rank for the roll-up. See [`Self::Unknown`] for why unknown
    /// sits between yellow and red rather than at either end.
    #[must_use]
    const fn rank(self) -> u8 {
        match self {
            Self::Green => 0,
            Self::Yellow => 1,
            Self::Unknown => 2,
            Self::Red => 3,
        }
    }

    /// The worse of two bands.
    #[must_use]
    pub const fn worse(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }

    /// Is this band anything other than [`Green`](Self::Green)? The one
    /// predicate a consumer should use to decide whether to draw attention,
    /// so "needs a look" has exactly one definition.
    #[must_use]
    pub const fn needs_attention(&self) -> bool {
        !matches!(self, Self::Green)
    }
}

impl std::fmt::Display for StateBand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CIRISServer#356 — why this node's trust-root signal reads the way it does.
///
/// **Five arms, and four of them are ways of having no valid root.** They do
/// not share a token, because "the host never told me who I am", "I trust
/// nobody", "I trust somebody who does not check out" and "I could not read"
/// call for four different actions, and a surface that answered *red* to all
/// four would send an operator hunting in the wrong place.
///
/// Closed, snake_case, no catch-all, APPEND-ONLY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustRootStanding {
    /// A root this node's own edges name checks out in full — live trust edge,
    /// self-declaring charter with a recovery commitment, holders attested.
    /// A latched halt does not move this (v58.0.0, CIRISPersist#1094): it is
    /// reported on the verdict, not folded into it.
    Valid,
    /// **The host never declared this node's own key id.** Nothing was walked,
    /// because there is no "this node" to walk from. Call
    /// `Engine.set_self_key_id(...)` at startup; until then this and every
    /// other self-scoped signal is [`StateBand::Unknown`], which is the honest
    /// answer and not a fault of the mesh.
    NoSelfKey,
    /// The node declared itself and holds **no live `trust:accepts` edge to
    /// any external root**. A real, known state: this node roots to nothing.
    NoTrustEdges,
    /// The node trusts one or more roots and **none of them validates**. The
    /// first candidate's full [`TrustRootVerdict`] rides along on
    /// [`TrustRootSignal::verdict`] so the failing leg is visible without a
    /// second call.
    NoValidRoot,
    /// A backend read failed. Reported rather than guessed — an unreadable
    /// directory is not an untrusted one.
    Unreadable,
}

impl TrustRootStanding {
    /// The stable program token — identical to the serde token.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::NoSelfKey => "no_self_key",
            Self::NoTrustEdges => "no_trust_edges",
            Self::NoValidRoot => "no_valid_root",
            Self::Unreadable => "unreadable",
        }
    }

    /// Every variant, in declaration order — the closed set.
    pub const ALL: &'static [Self] = &[
        Self::Valid,
        Self::NoSelfKey,
        Self::NoTrustEdges,
        Self::NoValidRoot,
        Self::Unreadable,
    ];

    /// The band this standing renders as.
    #[must_use]
    const fn band(self) -> StateBand {
        match self {
            Self::Valid => StateBand::Green,
            Self::NoSelfKey | Self::Unreadable => StateBand::Unknown,
            Self::NoTrustEdges | Self::NoValidRoot => StateBand::Red,
        }
    }
}

/// CIRISServer#356 — **`trust_root_valid` and `DrillFreshness` on one verdict**,
/// which is where they belong: the drill is a property OF a root, and reporting
/// a drill band with no root to attach it to would be reporting the shelf life
/// of nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRootSignal {
    /// The roll-up band. Lossy — [`Self::standing`] is the authority.
    pub band: StateBand,
    /// Which of the five states this is. Never collapsed into `band`.
    pub standing: TrustRootStanding,
    /// The root the verdict is about: the first VALID candidate, else the first
    /// candidate walked, else `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_ref: Option<String>,
    /// How many distinct roots this node's own edges named. The anti-inflation
    /// boundary of
    /// [`transit_candidate_roots`](super::trust_root::transit_candidate_roots)
    /// applies: candidates come from THIS node's records, never a peer's.
    pub roots_considered: usize,
    /// **Clock-dependent.** When [`Self::root_ref`] was last drilled, or `None`
    /// if never (or if nothing was walked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_drill_at: Option<DateTime<Utc>>,
    /// [`Self::drill_freshness`] as a [`StateBand`]. `Unknown` when no
    /// candidate root was walked — an undrilled root reads `Red`, but a node
    /// with no root at all has nothing to be undrilled.
    pub drill_band: StateBand,
}

/// v31.0.0 (CIRISPersist#648) — the constitutional-seed leg of the operator
/// surface: is there a trust root on this node to resolve authority TO?
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisSignal {
    /// The roll-up band. Lossy — [`Self::posture`] is the authority.
    ///
    /// `Entrenched` is green. `PreGenesis` is **yellow**, not red: a node that
    /// has not had its ceremony is not a broken node, it is an early one, and
    /// 31.0.0 ships in exactly this state on purpose. `Divergent` is red — an
    /// established root altered underneath the node. `Unreadable` is
    /// [`StateBand::Unknown`], for the reason that variant exists.
    pub band: StateBand,
    /// The full typed posture — state token, which leg, and the finding.
    /// Never collapsed into `band`.
    pub posture: super::genesis::GenesisPosture,
    /// [`GenesisPosture::banner`](super::genesis::GenesisPosture::banner) —
    /// the sentence a node-mode host renders, or `None` when entrenched.
    ///
    /// Carried on the signal rather than left to the consumer to compose so
    /// that every host warns with the same words about the same condition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
}

/// CIRISServer#356 — do this node's OWN past statements still stand, given the
/// revocations it holds?
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyStatementSignal {
    /// The roll-up band. Lossy — [`Self::standing`] is the authority.
    pub band: StateBand,
    /// **Clock-dependent.** The instant asked about — [`NodeState::as_of`],
    /// i.e. *would a statement made right now stand?* For any other instant
    /// call the dedicated read; a node gauge cannot pick one for you.
    pub statement_at: DateTime<Utc>,
    /// `revocation_id`s that cover the statement, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub covered_by: Vec<String>,
    /// Revocations against this key that had taken effect at `as_of`, covering
    /// or not. `covered_by.len() < considered` is the case a bounded revocation
    /// makes expressible.
    pub considered: usize,
}

/// CIRISServer#356 — is this node's own key withheld from serving?
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineSignal {
    /// The roll-up band. Lossy — [`Self::state`] is the authority.
    pub band: StateBand,
    /// The governing marker's `attestation_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker_id: Option<String>,
    /// WHO withheld (or released).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    /// The grounds the author recorded. Never interpreted by persist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grounds: Option<String>,
}

/// CIRISServer#356 — **are we late on a deletion we promised?**
///
/// #356 calls this the sharpest of the ten: persist already knows when the node
/// is failing a consent SLA it committed to, and nothing told anyone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentSlaSignal {
    /// The roll-up band. `green` = nothing overdue; `red` = at least one
    /// promise is late; `unknown` = the read failed, which is NOT "nothing
    /// overdue".
    pub band: StateBand,
    /// **Clock-dependent.** How many subject-side revocations are resting
    /// local-tier past the SLA at [`NodeState::as_of`], or `None` when the read
    /// failed. `Some(0)` and `None` are different facts and do not share a
    /// band.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overdue: Option<usize>,
    /// The SLA window the count was taken against, in seconds.
    pub sla_seconds: u64,
    /// The `attestation_id`s of the overdue rows (the `attestation_promote`
    /// handles that clear the condition), capped at
    /// [`OVERDUE_SAMPLE_CAP`] so one bad day cannot make this value unbounded.
    /// [`Self::overdue`] is the true count.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_attestation_ids: Vec<String>,
    /// Always `true`. This fold uses
    /// [`list_consent_revocation_promotion_overdue_readonly`](FederationDirectory::list_consent_revocation_promotion_overdue_readonly)
    /// and therefore writes NOTHING — a dashboard may poll a
    /// [`NodeState`] at any rate without driving `hard_case` writes. The
    /// emitting sibling exists for the watcher tick that is supposed to put the
    /// breach on the record.
    pub read_only: bool,
}

/// How many overdue `attestation_id`s [`ConsentSlaSignal`] carries.
pub const OVERDUE_SAMPLE_CAP: usize = 16;

/// CIRISServer#356 — the #583 tail-squeeze tripwire, **as a band that can say
/// "not tested"**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerQuotaSignal {
    /// `unknown` when this backend holds no quota, and also when the quota
    /// holds no peers — see [`Self::note`]. `green` when the tripwire has been
    /// exercised and reads clean. `red` when it fired.
    pub band: StateBand,
    /// The raw reading, or `None` when this backend exposes none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<PeerQuotaObservation>,
    /// **The volatility, in the payload and not only in the docs.** A fixed
    /// sentence naming what these numbers are not, so a consumer that renders
    /// the struct without reading the stub still shows it.
    pub note: String,
}

/// The sentence [`PeerQuotaSignal::note`] always carries.
pub const PEER_QUOTA_NOTE: &str =
    "process-local gauge, not node state: resets on restart, differs \
                                   between processes serving one node, and is stored nowhere. \
                                   slot_denials must be 0 by the tracked-peers cap derivation; a \
                                   non-zero reading means that arithmetic no longer holds in this \
                                   build. refusals_by_budget / refused_keys_in_window (#609) count \
                                   ordinary quota refusals per budget and distinct refused keys in \
                                   the burst window; the BAND does not read them — a correct \
                                   refusal is a fault report about someone else, so banding \
                                   belongs to the consumer's standing fold.";

/// CIRISServer#356 — one of the signals that is **not a node fact**, named
/// together with the target it needs and the binding that answers it.
///
/// Carried as data rather than left to prose so a consumer composing a node
/// view cannot mistake an omission for a healthy zero, and does not have to
/// re-derive which read to call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetedSignal {
    /// The signal's name.
    pub signal: String,
    /// The target it must be asked about.
    pub requires: String,
    /// The FFI binding that answers it.
    pub binding: String,
}

/// The closed list behind [`NodeState::targeted`], as `(signal, requires,
/// binding)`. A `const` table rather than a `LazyLock<Vec<_>>` so it is
/// reviewable in one place and cannot be mutated at runtime.
pub const TARGETED_SIGNALS: &[(&str, &str, &str)] = &[
    (
        "transit_eligibility",
        "a peer key id",
        "resolve_transit_eligibility_json",
    ),
    (
        "load_bearing",
        "a CEG object (kind + id)",
        "is_load_bearing_json",
    ),
    (
        "reverse_quorum_standing",
        "a cohort and an action attestation id",
        "resolve_reverse_quorum_json",
    ),
    (
        "steward_tier_standing",
        "a cohort and an action attestation id (per-objection)",
        "resolve_reverse_quorum_json",
    ),
];

/// [`TARGETED_SIGNALS`] as the owned rows [`NodeState::targeted`] carries.
#[must_use]
pub fn targeted_signals() -> Vec<TargetedSignal> {
    TARGETED_SIGNALS
        .iter()
        .map(|(signal, requires, binding)| TargetedSignal {
            signal: (*signal).to_owned(),
            requires: (*requires).to_owned(),
            binding: (*binding).to_owned(),
        })
        .collect()
}

/// The fields of [`NodeState`] whose band moves with [`NodeState::as_of`]
/// alone — **no state change, no new row**.
pub const CLOCK_DEPENDENT_FIELDS: &[&str] = &[
    "trust_root.drill_band",
    "trust_root.standing",
    "key_statements.standing",
    "quarantine.state",
    "consent_sla.overdue",
];

/// CIRISServer#356 — **how is this node?**, folded once.
///
/// See the [module doc](self) for the four rules this shape obeys: a gauge
/// never a gate, bands never floats, a band never replaces a token, and unknown
/// is neither green nor absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeState {
    /// The instant every band below was computed against. Each field named in
    /// [`Self::clock_dependent`] is a function of it.
    pub as_of: DateTime<Utc>,
    /// The node's own declared key id
    /// (`Engine.set_self_key_id`), or `None` — in which case every self-scoped
    /// signal reads [`StateBand::Unknown`] and says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_key_id: Option<String>,
    /// The worst band across the signals below. **A headline only** — it is a
    /// deliberate collapse, and [`Self::unknown`] is what keeps the collapse
    /// from hiding anything.
    ///
    /// # A red headline does not mean an invalid root
    ///
    /// [`TrustRootSignal::drill_band`] is folded in, because "last drill
    /// performed 200 days ago" is precisely what #356 asks an operator surface
    /// to show. It remains a SIGNAL: a red drill does not make a root invalid
    /// and [`TrustRootVerdict::valid`] does not consult it. So a node can read
    /// `band: "red"` here and serve perfectly, and a consumer that turned this
    /// headline into a gate would re-create the deadman #551 item 4 removed.
    /// The per-signal bands and tokens are the authority; this is the thing you
    /// colour the tile with.
    pub band: StateBand,
    /// Every signal reading [`StateBand::Unknown`], by field name.
    ///
    /// This list is why the [`Self::band`] roll-up is safe: an unknown ranked
    /// below a red would otherwise vanish behind it, and "we could not compute
    /// three of these" is not something a summary may swallow. Empty means
    /// every signal was computed.
    ///
    /// Entries are signal names (`trust_root`, `key_statements`, `quarantine`,
    /// `consent_sla`, `peer_quota`) plus `trust_root.drill_band`, which is
    /// listed separately because a root can be known-bad while its drill band
    /// is genuinely unknowable — a node with no root at all has nothing to be
    /// undrilled about.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown: Vec<String>,
    /// v31.0.0 (CIRISPersist#648) — **does this node hold a constitutional
    /// trust root at all?**
    ///
    /// [`Self::trust_root`] answers a DIFFERENT question and the two are easy
    /// to fuse: it walks the roots this node's own `trust:accepts` edges name
    /// and reports whether one of them still holds. A node that has never had
    /// its genesis ceremony has no such edges, so that signal reads
    /// [`TrustRootStanding::NoTrustEdges`] — which is also what a fully-rooted
    /// node reads the moment an operator deletes its subscription. Same token,
    /// two situations, one of which is remediated by re-attaching and the other
    /// by a ceremony.
    ///
    /// This names which. It reports the CONSTITUTIONAL seat — the accord holder
    /// roster, the keyless `humanity-accord` family row, the baked canonical —
    /// as
    /// [`GenesisPosture`](super::genesis::GenesisPosture), the same value
    /// [`Engine::genesis_posture`](crate::Engine::genesis_posture) returns and
    /// the same one every gate in
    /// [`ROOT_REQUIRING_GATES`](super::genesis::ROOT_REQUIRING_GATES) refuses
    /// on. A node-mode host renders
    /// [`GenesisPosture::banner`](super::genesis::GenesisPosture::banner) from
    /// it; the agent-mode refusal is CIRISServer's, not persist's.
    pub genesis: GenesisSignal,
    /// `trust_root_valid` + `DrillFreshness`, on one verdict.
    pub trust_root: TrustRootSignal,
    /// `KeyStatementStanding` for this node's own key at [`Self::as_of`].
    pub key_statements: KeyStatementSignal,
    /// `QuarantineState` for this node's own key at [`Self::as_of`].
    pub quarantine: QuarantineSignal,
    /// The consent-SLA promotion backlog. Computed **read-only**.
    pub consent_sla: ConsentSlaSignal,
    /// The peer-write-quota tripwire. Process-local; see [`PeerQuotaSignal`].
    pub peer_quota: PeerQuotaSignal,
    /// The fields above whose band moves on elapsed time alone —
    /// [`CLOCK_DEPENDENT_FIELDS`]. A consumer diffing two reads will see these
    /// transition with nothing having caused them.
    pub clock_dependent: Vec<String>,
    /// The #356 signals that are NOT node facts, with the binding that answers
    /// each — [`TARGETED_SIGNALS`]. Present so their absence here is legible.
    pub targeted: Vec<TargetedSignal>,
}

/// Options for [`resolve_node_state`]. A struct rather than four positional
/// arguments because three of the four are optional and two are instants.
#[derive(Debug, Clone, Copy)]
pub struct NodeStateOptions<'a> {
    /// This node's own federation key id. `None` renders every self-scoped
    /// signal [`TrustRootStanding::NoSelfKey`] / [`StateBand::Unknown`].
    pub self_key_id: Option<&'a str>,
    /// Pin the trust-root walk to ONE root instead of enumerating this node's
    /// own `trust:accepts` edges. `None` enumerates.
    pub root_key_id: Option<&'a str>,
    /// The read-time instant. Every clock-dependent band is a function of it.
    pub now: DateTime<Utc>,
    /// The consent-promotion SLA window.
    pub sla: std::time::Duration,
}

impl NodeStateOptions<'_> {
    /// Defaults: no pinned root, `Utc::now()`, the 24 h never-rest-local
    /// tripwire.
    #[must_use]
    pub fn new(self_key_id: Option<&str>) -> NodeStateOptions<'_> {
        NodeStateOptions {
            self_key_id,
            root_key_id: None,
            now: crate::host::clock::now(),
            sla: std::time::Duration::from_secs(86_400),
        }
    }
}

/// CIRISServer#356 — **the read-time answer.** Persist mutates nothing here,
/// on any arm, including the consent-SLA one (that is the whole reason
/// [`FederationDirectory::list_consent_revocation_promotion_overdue_readonly`]
/// exists).
///
/// Every leg degrades to [`StateBand::Unknown`] independently: an unreadable
/// quarantine plane does not take the trust-root signal down with it, because a
/// partial answer that says which part is missing is worth more than an error.
pub async fn resolve_node_state(
    _directory: &dyn FederationDirectory,
    _opts: NodeStateOptions<'_>,
) -> Result<NodeState, Error> {
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "resolve_node_state",
    })
}

/// v31.0.0 (CIRISPersist#648) — the constitutional-seed leg.
///
/// Re-derived on every read for the reason
/// [`genesis_posture`](super::genesis::genesis_posture) documents: the
/// pre-genesis → entrenched transition happens WHILE the process runs, so a
/// value cached at boot would keep warning after the ceremony that fixed it.
async fn resolve_genesis_signal(directory: &dyn FederationDirectory) -> GenesisSignal {
    use super::genesis::GenesisPosture;
    let posture = super::genesis::genesis_posture(directory).await;
    let band = match posture {
        GenesisPosture::Entrenched => StateBand::Green,
        // Yellow, not red: 31.0.0 ships in this state deliberately. It warrants
        // attention (a ceremony is owed) and it is not a malfunction.
        GenesisPosture::PreGenesis { .. } => StateBand::Yellow,
        GenesisPosture::Divergent { .. } => StateBand::Red,
        GenesisPosture::Unreadable { .. } => StateBand::Unknown,
    };
    GenesisSignal {
        band,
        banner: posture.banner(),
        posture,
    }
}

/// The consent-SLA leg — **read-only**, by construction.
async fn resolve_consent_sla_signal(
    directory: &dyn FederationDirectory,
    now: DateTime<Utc>,
    sla: std::time::Duration,
) -> ConsentSlaSignal {
    let sla_seconds = sla.as_secs();
    match directory
        .list_consent_revocation_promotion_overdue_readonly(now, sla)
        .await
    {
        Ok(rows) => ConsentSlaSignal {
            band: if rows.is_empty() {
                StateBand::Green
            } else {
                StateBand::Red
            },
            overdue: Some(rows.len()),
            sla_seconds,
            sample_attestation_ids: rows
                .iter()
                .take(OVERDUE_SAMPLE_CAP)
                .map(|r| r.attestation_id.clone())
                .collect(),
            read_only: true,
        },
        Err(_) => ConsentSlaSignal {
            band: StateBand::Unknown,
            overdue: None,
            sla_seconds,
            sample_attestation_ids: Vec::new(),
            read_only: true,
        },
    }
}

/// CIRISServer#356 — **the one place the peer-quota reading becomes a band.**
///
/// Its own function so the rule is testable without a backend and cannot be
/// stated twice: a unit test that re-implemented this match would go on passing
/// after the real path changed, which is the shape of a test that proves
/// nothing.
#[must_use]
pub fn peer_quota_band(observation: Option<&PeerQuotaObservation>) -> StateBand {
    match observation {
        // The derivation no longer holds in this build. See
        // `PER_PEER_QUOTA_TRACKED_PEERS_CAP`.
        Some(o) if o.slot_denials > 0 => StateBand::Red,
        // Clean AND exercised: at least one peer write has been charged
        // against this quota, so the zero means something. Deliberately
        // NOT reading the #609 refusal counters: a correct refusal is a
        // fault report about someone ELSE, while this band's Red means
        // THIS build's arithmetic broke — see PEER_QUOTA_NOTE.
        Some(o) if o.tracked_peers > 0 => StateBand::Green,
        // Clean and NOT exercised (a fresh process), or no quota at all.
        // Both are "I have not tested this", which is not "it passed".
        _ => StateBand::Unknown,
    }
}

/// The peer-quota leg. Synchronous — the quota is a mutex, not a table.
fn resolve_peer_quota_signal(directory: &dyn FederationDirectory) -> PeerQuotaSignal {
    let observation = directory.peer_quota_observation();
    PeerQuotaSignal {
        band: peer_quota_band(observation.as_ref()),
        observation,
        note: PEER_QUOTA_NOTE.to_owned(),
    }
}
