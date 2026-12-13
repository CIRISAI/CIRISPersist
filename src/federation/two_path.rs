//! v59.0.0 (CIRISPersist#1099; CC 3.3.6.3, CIRISConstitution#178;
//! `CLM-self-roster-two-paths`) — **the two-path decision**: one actor's
//! proposal, a window, and the standing set deciding whether it stands.
//!
//! A proposal **lands** by either path (CC 3.3.6.3, `formal/self_roster`
//! `SelfRoster.tla` `Lands(p)` in its `combined` mode):
//!
//! | path | lands when |
//! |---|---|
//! | quorum | a strict majority of the live roster approves, proposer counted — at once |
//! | lone | the window has elapsed on THIS node's clock, no strict majority of the *other* members objects, and (where the door asks it) the target was silent all window |
//!
//! ```text
//! QuorumLands(p) == Majority(LiveVotes(p.approvers) \cup {p.by}, |member|)
//! LoneLands(p)   == p.age >= Window
//!                /\ ~Majority(LiveVotes(p.objectors), |member \ {p.by}|)
//!                /\ (p.kind = "add" \/ ~p.spoke)
//! ```
//!
//! `member` is the live roster at the DECISION instant, as the model's is at
//! `Execute`: `combined4_mixed` lands its second eviction by two votes of a
//! roster the first eviction shrank to three, which a roster frozen at the
//! proposal's instant (four) would refuse. A vote from a key no longer on that
//! roster is void (`LiveVotes`). Every threshold is
//! [`strict_majority`](ciris_verify_core::accord_genesis::strict_majority);
//! nothing here spells a number.
//!
//! **Pure and backend-free.** [`decide`] and [`decide_all`] read no clock, no
//! directory and no row: a door gathers the inputs (the roster fold, the
//! held votes, the target's acts, the node's clock read once) and executes
//! what the decision says. The self-roster door
//! ([`super::self_roster`]) is its first consumer; the fold survey of its
//! relatives is in the v59.0.0 CHANGELOG.
//!
//! **The window runs on the node's clock.** A proposal's age is
//! `now - received_at`, where `received_at` is the instant THIS node first
//! held it — never the signer's `asserted_at`, which the proposer chooses: a
//! backdated proposal would otherwise have closed its own window on arrival
//! (the purge-dwell precedent, [`super::steward_purge::purge_clock`]). The
//! target's silence is read from its acts' signed instants: the target is the
//! party the rule protects, and it can only move its own acts.
//!
//! **One open proposal per proposer, never a global cap.** A global cap let
//! the model's thief fill every slot so the owner could never propose
//! (`formal/self_roster` README, finding 5). [`decide_all`] orders a self's
//! proposals by `(asserted_at, id)` — a proposer orders only its own — and
//! refuses a proposer's second while its first is open.

use std::collections::BTreeSet;

use crate::federation::admission::strict_majority;
use chrono::{DateTime, Duration, Utc};

/// What a proposal does to the roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalKind {
    /// Admit `target` to the roster.
    Add,
    /// Remove `target` from the roster.
    Evict,
}

impl ProposalKind {
    /// The stable token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Evict => "evict",
        }
    }
}

/// Which proposals the lone path asks the target's silence of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SilenceRule {
    /// An eviction lands by the lone path only if the target signed nothing
    /// since the proposal arrived (CC 3.3.6.3: "for an eviction the target was
    /// silent all window"). An addition's target is not on the roster.
    EvictOnly,
    /// No silence condition.
    Never,
}

/// How a fraction threshold compares (`PolicyCorridor.lean` reads ENACT
/// strictly and CANCEL / FLOOR at least).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cmp {
    /// `votes · den > num · n`: `⌊num·n/den⌋ + 1` votes.
    MoreThan,
    /// `votes · den ≥ num · n`: `⌈num·n/den⌉` votes.
    AtLeast,
}

/// A threshold, resolved over a count's base `n` ([`Self::votes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Threshold {
    /// A strict majority: verify-core's
    /// [`strict_majority`](ciris_verify_core::accord_genesis::strict_majority).
    StrictMajority,
    /// `num/den` of the base, compared as `cmp` says.
    Fraction {
        /// Numerator.
        num: u32,
        /// Denominator (non-zero; a zero is read as one).
        den: u32,
        /// The comparison.
        cmp: Cmp,
    },
}

impl Threshold {
    /// The raw votes this threshold needs over a base of `n` (no count
    /// minimum: the corridor reads the fraction alone).
    #[must_use]
    pub fn votes(self, n: usize) -> usize {
        match self {
            Self::StrictMajority => strict_majority(n),
            Self::Fraction { num, den, cmp } => {
                let (num, den) = (num as usize, (den as usize).max(1));
                match cmp {
                    Cmp::MoreThan => num * n / den + 1,
                    Cmp::AtLeast => (num * n).div_ceil(den),
                }
            }
        }
    }
}

/// Which side of a proposal a count is taken on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Approvals (the proposer counted): ENACT and FLOOR.
    Forward,
    /// Objections: CANCEL.
    Reverse,
}

/// What a policy's thresholds are taken over (CIRISPersist#1100,
/// CIRISConstitution#180). Only the standing roster is built; a future
/// expected-active base is the steward's to define (#180 item 2), and adding
/// it is data: every count goes through [`Self::count`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    /// The live (standing) roster at the decision instant.
    StandingRoster,
}

impl Base {
    /// The count `side`'s threshold resolves over. `exclude_proposer` takes
    /// the proposer out of the reverse side (a proposer does not object to
    /// itself: the self roster's "strict majority of the OTHER members").
    #[must_use]
    pub fn count(
        self,
        roster: &BTreeSet<String>,
        proposer: &str,
        side: Side,
        exclude_proposer: bool,
    ) -> usize {
        match self {
            Self::StandingRoster => match side {
                Side::Forward => roster.len(),
                Side::Reverse => {
                    roster.len() - usize::from(exclude_proposer && roster.contains(proposer))
                }
            },
        }
    }
}

/// Who the voters are (CC rc9 `fdabfe4`, CIRISConstitution#180).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorClass {
    /// Distinct people: CANCEL and FLOOR never resolve below two voices (the
    /// table's `min_count` 2), and a floor below two voters is the chaos pole
    /// the corridor refuses (`zero_floor_is_chaos`).
    Voters,
    /// Every voter is a key of ONE person (the self roster, CC 3.3.6.3):
    /// `min_count` 1, and a floor of one key is that person's own act.
    SameIdentity,
}

impl FloorClass {
    /// The count minimum CANCEL and FLOOR are lifted to
    /// (`governance_policy.json` `min_count`).
    #[must_use]
    pub const fn min_count(self) -> usize {
        match self {
            Self::Voters => 2,
            Self::SameIdentity => 1,
        }
    }
}

/// What CANCEL's fraction runs over (CC rc9 `2643ff1`, `governance_policy.json`
/// pin `b7d2370d`, every row).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOver {
    /// The same base as ENACT, proposer counted: every community row, and the
    /// halt's majority confirm over the standing holders.
    Base,
    /// The base without the proposer, `|member \ {proposer}|`: the self
    /// roster's "strict majority of the OTHER members" (`self_roster_add` /
    /// `self_roster_evict`).
    Others,
}

/// What the window's close does to a proposal below ENACT that the reverse
/// path does not land. Per family (CC rc9 `2643ff1`): `Cancel` for every
/// community row, `StayOpen` for the self roster. The halt's `lapsed` and
/// moderation's `tallied` outcomes are not variants here: neither door is in
/// v59 and no vector exercises them; the cosigned custodian row has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtWindow {
    /// It is cancelled ([`TwoPathDecision::Cancelled`]) — CC `formal/two_path`
    /// `TwoPath.tla` `WindowCloses`, the `governance_policy` decider.
    Cancel,
    /// It stays open for the forward path — CC `formal/self_roster`
    /// `SelfRoster.tla`, where a proposal leaves `pending` only by `Execute` —
    /// until its proposer withdraws it (the door, `super::self_roster`).
    StayOpen,
}

/// A door's policy on the two paths: three thresholds over one base, a
/// window, irreversibility, and the per-door conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TwoPathPolicy {
    /// What the thresholds resolve over.
    pub base: Base,
    /// The forward threshold over approvals (proposer counted): lands at once.
    pub enact: Threshold,
    /// The reverse threshold over objections: reached by the window's close,
    /// the proposal is cancelled (or, [`AtWindow::StayOpen`], kept from the
    /// reverse path). `None`: nothing cancels.
    pub cancel: Option<Threshold>,
    /// What CANCEL's count runs over.
    pub cancel_over: CancelOver,
    /// The approval floor of the reverse path (proposer counted), consulted
    /// only at the window: silence alone never lands a proposal below it.
    pub floor: Option<Threshold>,
    /// Who the voters are.
    pub floor_class: FloorClass,
    /// The door has a reverse path at all (a forward-only door cancels at
    /// its window whatever the floor says).
    pub reverse_path: bool,
    /// What the window's close does to a proposal the reverse path does not land.
    pub at_window: AtWindow,
    /// No instant landing: even a full ENACT quorum waits out the window, and
    /// a CANCEL quorum reached by then stops it (secrets destroyed, a hard
    /// delete, a key destroyed).
    pub irreversible: bool,
    /// The window, on the node's clock, in seconds.
    pub window_secs: i64,
    /// The target-silence condition.
    pub silence: SilenceRule,
    /// A proposer holds at most one open proposal.
    pub one_open_per_proposer: bool,
    /// At most one open proposal of a kind names a target (the model's
    /// `~\E p \in pending : p.kind = kind /\ p.target = target`).
    pub one_open_per_target: bool,
}

/// A policy's thresholds resolved over one roster ([`TwoPathPolicy::resolve`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved {
    /// ENACT's votes.
    pub enact: usize,
    /// CANCEL's votes, lifted to the count minimum.
    pub cancel: Option<usize>,
    /// FLOOR's votes, lifted to the count minimum.
    pub floor: Option<usize>,
}

/// One proposal's answers as counts (the vectors' shape).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// Approvals, the proposer counted.
    pub approvals: usize,
    /// Objections.
    pub objections: usize,
    /// The target signed something since the proposal arrived (asked only
    /// where the policy's silence rule applies).
    pub target_spoke: bool,
    /// v62.0.0 (CC rc20, 4.5.13 `target_voice`) — the target's own yes naming
    /// the act is held AND the row's `target_voice` cell is `yes`
    /// ([`PolicyRow::target_voice`](crate::federation::governance_policy::PolicyRow::target_voice);
    /// `community_invite` only at rc20). It is one voice toward the count
    /// minimum and the FLOOR, never toward ENACT's fraction, and the target
    /// is never a member of the count set.
    pub target_voice: bool,
    /// The window has closed on the node's clock.
    pub window_closed: bool,
}

impl TwoPathPolicy {
    /// The thresholds over `roster` for `proposer`'s proposal: ENACT by the
    /// table's own rule, CANCEL and FLOOR lifted to the count minimum
    /// (`max(min_count, …)`).
    #[must_use]
    pub fn resolve(&self, roster: &BTreeSet<String>, proposer: &str) -> Resolved {
        let fwd = self.base.count(roster, proposer, Side::Forward, false);
        let rev = self.base.count(
            roster,
            proposer,
            Side::Reverse,
            self.cancel_over == CancelOver::Others,
        );
        self.resolve_over(fwd, rev)
    }

    /// [`Self::resolve`] over explicit forward / reverse counts.
    #[must_use]
    pub fn resolve_over(&self, forward: usize, reverse: usize) -> Resolved {
        let mc = self.floor_class.min_count();
        Resolved {
            enact: self.enact.votes(forward),
            cancel: self.cancel.map(|c| c.votes(reverse).max(mc)),
            floor: self.floor.map(|f| f.votes(forward).max(mc)),
        }
    }

    /// **THE decision over counts** — the `governance_policy` decider
    /// (`tools/build_governance_policy.py` `decide`, TwoPath.tla's landing
    /// rule), with the self roster's [`AtWindow::StayOpen`]:
    ///
    /// `voices` = approvals + 1 when [`Counts::target_voice`]; ENACT is met
    /// when approvals ≥ ENACT **and** voices ≥ the count minimum (CC rc20
    /// 4.5.13: "one voice never decides who is in a room").
    ///
    /// 1. ENACT met and reversible → lands (forward, at once);
    /// 2. the window open → pending;
    /// 3. objections ≥ CANCEL → cancelled (`cancel_reached`);
    /// 4. ENACT met → lands (forward: the irreversible waited);
    /// 5. a reverse path, a silent target, voices ≥ FLOOR → lands (reverse);
    /// 6. else cancelled (`no_reverse_path` / `target_spoke` / `below_floor`).
    ///
    /// Under [`AtWindow::StayOpen`] steps 3 and 6 leave it pending instead.
    /// The floor is consulted only at the window: before it only ENACT lands.
    #[must_use]
    pub fn decide_counts(
        &self,
        r: Resolved,
        c: Counts,
        opens_at: DateTime<Utc>,
    ) -> TwoPathDecision {
        let min_count = self.floor_class.min_count();
        let voices = c.approvals + usize::from(c.target_voice);
        let enact_met = c.approvals >= r.enact && voices >= min_count;
        if enact_met && !self.irreversible {
            return TwoPathDecision::Lands {
                path: LandingPath::Quorum,
            };
        }
        let cancel_reached = r.cancel.is_some_and(|v| c.objections >= v);
        let lone_open = self.reverse_path && !cancel_reached && !c.target_spoke;
        let pending = TwoPathDecision::Pending {
            earliest_lone_at: lone_open.then_some(opens_at),
            needs: r
                .enact
                .saturating_sub(c.approvals)
                .max(min_count.saturating_sub(voices)),
        };
        let cancelled = |reason| match self.at_window {
            AtWindow::Cancel => TwoPathDecision::Cancelled { reason },
            AtWindow::StayOpen => pending,
        };
        if !c.window_closed {
            return pending;
        }
        if cancel_reached {
            return cancelled(CancelReason::CancelReached);
        }
        if enact_met {
            return TwoPathDecision::Lands {
                path: LandingPath::Quorum,
            };
        }
        if !self.reverse_path {
            return cancelled(CancelReason::NoReversePath);
        }
        if c.target_spoke {
            return cancelled(CancelReason::TargetSpoke);
        }
        if r.floor.is_some_and(|f| voices >= f) {
            return TwoPathDecision::Lands {
                path: LandingPath::Lone,
            };
        }
        cancelled(CancelReason::BelowFloor)
    }

    /// **The corridor** (CC rc9 `formal/two_path/PolicyCorridor.lean`
    /// `inCorridor`; CIRISPersist#1100, CIRISConstitution#180): is this policy,
    /// over a base of `base_n` voters and the family's window floor of
    /// `family_floor_secs`, between the rigidity pole and the chaos pole?
    /// Every threshold is the RAW fraction over `base_n` (the count minimum
    /// does not lift a policy into the corridor); an absent CANCEL or FLOOR
    /// reads as ENACT. Clauses, in the order asked: enact not reachable by one
    /// voter; cancel not needing everyone; cancel ≤ enact; enact ≥ a strict
    /// majority; floor ≤ enact; cancel needing more than one voter; enact not
    /// needing everyone (the four pole clauses waived at `base_n = 1`, the
    /// unilateral one-key case); a floor of at least two voters unless
    /// [`FloorClass::SameIdentity`]; the window at least `family_floor_secs`.
    ///
    /// # Errors
    ///
    /// The first clause that fails, as a [`CorridorRefusal`].
    pub fn check_corridor(
        &self,
        base_n: usize,
        family_floor_secs: i64,
    ) -> Result<(), CorridorRefusal> {
        let e = self.enact.votes(base_n);
        let c = self.cancel.unwrap_or(self.enact).votes(base_n);
        let f = self.floor.unwrap_or(self.enact).votes(base_n);
        let refuse = |r| Err(r);
        let many = base_n > 1;
        // The poles first, each by its own token (a later clause implies
        // them, which would hide which pole a policy sits on).
        if many && e <= 1 {
            return refuse(CorridorRefusal::EnactBySingleVoter);
        }
        if many && c >= base_n {
            return refuse(CorridorRefusal::CancelNeedsEveryone);
        }
        if c > e {
            return refuse(CorridorRefusal::CancelAboveEnact);
        }
        if e < strict_majority(base_n) {
            return refuse(CorridorRefusal::EnactBelowStrictMajority);
        }
        if f > e {
            return refuse(CorridorRefusal::FloorAboveEnact);
        }
        if many && c <= 1 {
            return refuse(CorridorRefusal::CancelBySingleVoter);
        }
        if many && e >= base_n {
            return refuse(CorridorRefusal::EnactNeedsEveryone);
        }
        if f < 2 && self.floor_class != FloorClass::SameIdentity {
            return refuse(CorridorRefusal::FloorBelowTwoVoters);
        }
        if self.window_secs < family_floor_secs {
            return refuse(CorridorRefusal::WindowBelowFloor);
        }
        Ok(())
    }
}

/// Why the window's close cancelled a proposal. Stable snake_case tokens;
/// APPEND-ONLY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    /// Objections reached CANCEL.
    CancelReached,
    /// Approvals stayed below the floor: silence alone never admits.
    BelowFloor,
    /// The door has no reverse path and ENACT was not reached.
    NoReversePath,
    /// The target of an eviction spoke (the silence rule).
    TargetSpoke,
}

impl CancelReason {
    /// Every reason, in declaration order.
    pub const ALL: [Self; 4] = [
        Self::CancelReached,
        Self::BelowFloor,
        Self::NoReversePath,
        Self::TargetSpoke,
    ];

    /// The stable program token, identical to the serde spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CancelReached => "cancel_reached",
            Self::BelowFloor => "below_floor",
            Self::NoReversePath => "no_reverse_path",
            Self::TargetSpoke => "target_spoke",
        }
    }
}

/// Why a policy is outside the corridor ([`TwoPathPolicy::check_corridor`]).
/// Stable snake_case tokens ([`Self::as_str`]); APPEND-ONLY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorridorRefusal {
    /// Cancelling takes more votes than enacting.
    CancelAboveEnact,
    /// Enacting takes less than a strict majority.
    EnactBelowStrictMajority,
    /// The reverse path's floor is above enact (it switches the reverse path off).
    FloorAboveEnact,
    /// One voter cancels (the rigidity pole: the single veto).
    CancelBySingleVoter,
    /// Enacting needs every voter (the rigidity pole: unanimity).
    EnactNeedsEveryone,
    /// One voter enacts (the chaos pole).
    EnactBySingleVoter,
    /// Cancelling needs every voter (the chaos pole: nothing stops a change).
    CancelNeedsEveryone,
    /// The reverse path lands on fewer than two voices (`zero_floor_is_chaos`),
    /// and the policy is not [`FloorClass::SameIdentity`].
    FloorBelowTwoVoters,
    /// The window is below the family's floor.
    WindowBelowFloor,
}

impl CorridorRefusal {
    /// Every refusal, in declaration order.
    pub const ALL: [Self; 9] = [
        Self::CancelAboveEnact,
        Self::EnactBelowStrictMajority,
        Self::FloorAboveEnact,
        Self::CancelBySingleVoter,
        Self::EnactNeedsEveryone,
        Self::EnactBySingleVoter,
        Self::CancelNeedsEveryone,
        Self::FloorBelowTwoVoters,
        Self::WindowBelowFloor,
    ];

    /// The stable program token, identical to the serde spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CancelAboveEnact => "cancel_above_enact",
            Self::EnactBelowStrictMajority => "enact_below_strict_majority",
            Self::FloorAboveEnact => "floor_above_enact",
            Self::CancelBySingleVoter => "cancel_by_single_voter",
            Self::EnactNeedsEveryone => "enact_needs_everyone",
            Self::EnactBySingleVoter => "enact_by_single_voter",
            Self::CancelNeedsEveryone => "cancel_needs_everyone",
            Self::FloorBelowTwoVoters => "floor_below_two_voters",
            Self::WindowBelowFloor => "window_below_floor",
        }
    }
}

/// One proposal, as a door read it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Proposal {
    /// The proposal's id (its row's `attestation_id`).
    pub id: String,
    /// Add or evict.
    pub kind: ProposalKind,
    /// The roster key that signed it.
    pub proposer: String,
    /// The key it adds or evicts.
    pub target: String,
    /// The proposer's signed instant (orders a proposer's own proposals; never
    /// the window).
    pub asserted_at: DateTime<Utc>,
    /// When THIS node first held it (the window's start).
    pub received_at: DateTime<Utc>,
}

/// The answers a proposal has, as held rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answers {
    /// The keys whose assent rows on the proposal are held.
    pub approvers: BTreeSet<String>,
    /// The keys whose objection rows on the proposal are held. A key that both
    /// assented and objected counts as an objector only.
    pub objectors: BTreeSet<String>,
    /// The signed instants of the target's acts (any row it signed).
    pub target_acts: Vec<DateTime<Utc>>,
}

/// Which path landed a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandingPath {
    /// A strict majority of the live roster approved, proposer counted.
    Quorum,
    /// The window elapsed with no strict majority of the others objecting.
    Lone,
}

/// Why a proposal cannot land as it stands. Stable snake_case tokens
/// ([`Self::as_str`]); APPEND-ONLY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TwoPathRefusal {
    /// The proposer is not a live roster key at the decision instant (never
    /// was, or was evicted: its proposals go with it).
    ProposerNotOnRoster,
    /// An addition names a key already on the roster.
    TargetAlreadyOnRoster,
    /// An eviction names a key not on the roster.
    TargetNotOnRoster,
    /// An eviction names its own proposer.
    ProposerIsTarget,
    /// The proposer already holds an earlier open proposal.
    ProposerHasOpenProposal,
    /// An earlier open proposal of the same kind names the same target.
    TargetHasOpenProposal,
}

impl TwoPathRefusal {
    /// Every refusal, in declaration order.
    pub const ALL: [Self; 6] = [
        Self::ProposerNotOnRoster,
        Self::TargetAlreadyOnRoster,
        Self::TargetNotOnRoster,
        Self::ProposerIsTarget,
        Self::ProposerHasOpenProposal,
        Self::TargetHasOpenProposal,
    ];

    /// The stable program token, identical to the serde spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProposerNotOnRoster => "proposer_not_on_roster",
            Self::TargetAlreadyOnRoster => "target_already_on_roster",
            Self::TargetNotOnRoster => "target_not_on_roster",
            Self::ProposerIsTarget => "proposer_is_target",
            Self::ProposerHasOpenProposal => "proposer_has_open_proposal",
            Self::TargetHasOpenProposal => "target_has_open_proposal",
        }
    }
}

/// The decision on one proposal at one instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TwoPathDecision {
    /// It lands now, by `path`.
    Lands {
        /// The path.
        path: LandingPath,
    },
    /// It stands open.
    Pending {
        /// When the lone path opens on this node's clock; `None` when it is
        /// closed (a strict majority of the others objects, or the target of
        /// an eviction has spoken) and only the quorum path remains.
        earliest_lone_at: Option<DateTime<Utc>>,
        /// Approvals the quorum path still needs.
        needs: usize,
    },
    /// It cannot land as it stands.
    Refused {
        /// Why.
        reason: TwoPathRefusal,
    },
    /// Its window closed below ENACT and the reverse path did not land it,
    /// under [`AtWindow::Cancel`]: void, for good. Distinct from a refusal,
    /// which is about the proposal's shape, not its answers.
    Cancelled {
        /// Why.
        reason: CancelReason,
    },
}

impl TwoPathDecision {
    /// The stable token: `lands`, `pending`, or the refusal's.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Lands { .. } => "lands",
            Self::Pending { .. } => "pending",
            Self::Refused { reason } => reason.as_str(),
            Self::Cancelled { .. } => "cancelled",
        }
    }

    /// Does it land?
    #[must_use]
    pub const fn lands(&self) -> bool {
        matches!(self, Self::Lands { .. })
    }
}

/// The open proposals ahead of this one, as [`decide_all`] computed them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenAhead {
    /// The proposer holds an earlier open proposal.
    pub by_proposer: bool,
    /// An earlier open proposal of the same kind names the same target.
    pub on_target: bool,
}

/// **THE two-path decision** for one proposal at `now` over the live
/// `roster`. Pure. See the module doc for the predicate.
#[must_use]
pub fn decide(
    roster: &BTreeSet<String>,
    proposal: &Proposal,
    answers: &Answers,
    ahead: OpenAhead,
    now: DateTime<Utc>,
    policy: &TwoPathPolicy,
) -> TwoPathDecision {
    let refused = |reason| TwoPathDecision::Refused { reason };
    if !roster.contains(&proposal.proposer) {
        return refused(TwoPathRefusal::ProposerNotOnRoster);
    }
    match proposal.kind {
        ProposalKind::Add if roster.contains(&proposal.target) => {
            return refused(TwoPathRefusal::TargetAlreadyOnRoster);
        }
        ProposalKind::Evict if proposal.target == proposal.proposer => {
            return refused(TwoPathRefusal::ProposerIsTarget);
        }
        ProposalKind::Evict if !roster.contains(&proposal.target) => {
            return refused(TwoPathRefusal::TargetNotOnRoster);
        }
        _ => {}
    }
    if policy.one_open_per_proposer && ahead.by_proposer {
        return refused(TwoPathRefusal::ProposerHasOpenProposal);
    }
    if policy.one_open_per_target && ahead.on_target {
        return refused(TwoPathRefusal::TargetHasOpenProposal);
    }

    // LiveVotes: a vote from a key off the roster is void; the proposer's own
    // answers are not votes (it is counted once, as the proposer).
    let live = |keys: &BTreeSet<String>| -> BTreeSet<String> {
        keys.iter()
            .filter(|k| roster.contains(*k) && **k != proposal.proposer)
            .cloned()
            .collect()
    };
    let objectors = live(&answers.objectors);
    let approvers: BTreeSet<String> = live(&answers.approvers)
        .into_iter()
        .filter(|k| !objectors.contains(k))
        .collect();

    let silence_asked = match policy.silence {
        SilenceRule::EvictOnly => proposal.kind == ProposalKind::Evict,
        SilenceRule::Never => false,
    };
    let opens_at = proposal.received_at + Duration::seconds(policy.window_secs);
    policy.decide_counts(
        policy.resolve(roster, &proposal.proposer),
        Counts {
            approvals: approvers.len() + 1,
            objections: objectors.len(),
            target_spoke: silence_asked
                && answers
                    .target_acts
                    .iter()
                    .any(|at| *at >= proposal.received_at),
            // A self roster's rows carry `target_voice: no` (CC rc20 4.5.13).
            target_voice: false,
            window_closed: now >= opens_at,
        },
        opens_at,
    )
}

/// [`decide`] over every proposal a self holds, in `(asserted_at, id)` order:
/// a proposal that is open (pending, or landing but not yet executed) blocks
/// a later one by the same proposer and a later one of the same kind on the
/// same target. Refused proposals block nothing. Returns the decisions in the
/// sorted order, each beside its proposal.
///
/// A door executes the FIRST proposal that lands, re-reads the roster, and
/// decides again: one execution changes the roster every later decision reads
/// (the model's `Execute` drops the proposals by an evicted key and those on
/// an executed target, which the re-decision refuses as
/// [`TwoPathRefusal::ProposerNotOnRoster`] / `Target*OnRoster`).
#[must_use]
pub fn decide_all<'p>(
    roster: &BTreeSet<String>,
    proposals: &[(&'p Proposal, &'p Answers)],
    now: DateTime<Utc>,
    policy: &TwoPathPolicy,
) -> Vec<(&'p Proposal, TwoPathDecision)> {
    let mut sorted: Vec<(&Proposal, &Answers)> = proposals.to_vec();
    sorted.sort_by(|a, b| {
        (a.0.asserted_at, a.0.id.as_str()).cmp(&(b.0.asserted_at, b.0.id.as_str()))
    });
    let mut open: Vec<&Proposal> = Vec::new();
    let mut out = Vec::with_capacity(sorted.len());
    for (p, answers) in sorted {
        let ahead = OpenAhead {
            by_proposer: open.iter().any(|q| q.proposer == p.proposer),
            on_target: open
                .iter()
                .any(|q| q.kind == p.kind && q.target == p.target),
        };
        let d = decide(roster, p, answers, ahead, now, policy);
        if !matches!(
            d,
            TwoPathDecision::Refused { .. } | TwoPathDecision::Cancelled { .. }
        ) {
            open.push(p);
        }
        out.push((p, d));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secs: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_800_000_000 + secs, 0).expect("instant")
    }

    const W: i64 = 86_400;

    /// The self roster's policy: the CC table's rows (v60.0.0 S6v; the v59
    /// constructor is gone), whose window is `W`.
    fn policy() -> TwoPathPolicy {
        let p = crate::federation::governance_policy::table()
            .expect("the vendored table")
            .self_roster()
            .expect("the self rows are in their corridor");
        assert_eq!(p.window_secs, W);
        p
    }

    fn keys(n: usize) -> Vec<String> {
        (1..=n).map(|i| format!("d{i}")).collect()
    }

    fn roster(n: usize) -> BTreeSet<String> {
        keys(n).into_iter().collect()
    }

    fn set(ks: &[&str]) -> BTreeSet<String> {
        ks.iter().map(|k| (*k).to_owned()).collect()
    }

    fn prop(kind: ProposalKind, by: &str, target: &str, at: i64) -> Proposal {
        Proposal {
            id: format!("{}-{by}-{target}-{at}", kind.as_str()),
            kind,
            proposer: by.to_owned(),
            target: target.to_owned(),
            asserted_at: t(at),
            received_at: t(at),
        }
    }

    fn answers(approvers: &[&str], objectors: &[&str], target_acts: &[i64]) -> Answers {
        Answers {
            approvers: set(approvers),
            objectors: set(objectors),
            target_acts: target_acts.iter().map(|s| t(*s)).collect(),
        }
    }

    fn decide1(r: &BTreeSet<String>, p: &Proposal, a: &Answers, now: i64) -> TwoPathDecision {
        decide(r, p, a, OpenAhead::default(), t(now), &policy())
    }

    fn more(num: u32, den: u32) -> Threshold {
        Threshold::Fraction {
            num,
            den,
            cmp: Cmp::MoreThan,
        }
    }

    fn least(num: u32, den: u32) -> Threshold {
        Threshold::Fraction {
            num,
            den,
            cmp: Cmp::AtLeast,
        }
    }

    fn community(at_window: AtWindow) -> TwoPathPolicy {
        // CIRISConstitution#180's named example (data for #1100, not a default
        // of this crate): enact 2/3, cancel 1/3, floor 1/3, 72 h.
        TwoPathPolicy {
            base: Base::StandingRoster,
            enact: more(2, 3),
            cancel: Some(least(1, 3)),
            cancel_over: CancelOver::Base,
            floor: Some(least(1, 3)),
            floor_class: FloorClass::Voters,
            reverse_path: true,
            at_window,
            irreversible: false,
            window_secs: 3 * W,
            silence: SilenceRule::Never,
            one_open_per_proposer: true,
            one_open_per_target: true,
        }
    }

    /// **Irreversible**: a full ENACT quorum stays pending until the window
    /// closes, then lands; a CANCEL quorum inside the window stops it, and the
    /// window's close cancels it.
    #[test]
    fn irreversible_waits_out_the_window_and_a_cancel_quorum_stops_it() {
        let mut p = community(AtWindow::Cancel);
        p.irreversible = true;
        let r = roster(6);
        let prop1 = prop(ProposalKind::Add, "d1", "spare", 0);
        let all = answers(&["d2", "d3", "d4", "d5", "d6"], &[], &[]);
        let d = |a: &Answers, now| decide(&r, &prop1, a, OpenAhead::default(), t(now), &p);
        assert_eq!(
            d(&all, 0),
            TwoPathDecision::Pending {
                earliest_lone_at: Some(t(3 * W)),
                needs: 0
            },
            "a full quorum does not land an irreversible change at once"
        );
        assert!(!d(&all, 3 * W - 1).lands());
        assert_eq!(
            d(&all, 3 * W),
            TwoPathDecision::Lands {
                path: LandingPath::Quorum
            }
        );
        let five_two = Answers {
            approvers: set(&["d2", "d3", "d4", "d5"]),
            objectors: set(&["d6"]),
            target_acts: Vec::new(),
        };
        // 5 yes (proposer counted) ≥ enact 5; 1 objection < cancel 2: lands at the window.
        assert!(d(&five_two, 3 * W).lands());
        let blocked = Answers {
            approvers: set(&["d2", "d3", "d4"]),
            objectors: set(&["d5", "d6"]),
            target_acts: Vec::new(),
        };
        assert!(!d(&blocked, 0).lands());
        assert_eq!(
            d(&blocked, 3 * W),
            TwoPathDecision::Cancelled {
                reason: CancelReason::CancelReached
            }
        );
        // Reversible, the same full quorum lands at once.
        let reversible = community(AtWindow::Cancel);
        assert!(decide(&r, &prop1, &all, OpenAhead::default(), t(0), &reversible).lands());
    }

    // ─────────────────────────────────────────────────────────────────────
    //  The six CC traces (`tests/fixtures/self_roster`), replayed as doors.
    // ─────────────────────────────────────────────────────────────────────

    mod trace_replay {
        use super::*;

        /// Half a window: the model's `Window = 2` ticks is `W_self`.
        const TICK: i64 = W / 2;

        fn load(name: &str) -> serde_json::Value {
            let text = match name {
                "unilateral3_stolen" => {
                    include_str!("../../tests/fixtures/self_roster/unilateral3_stolen.json")
                }
                "combined1_stolen" => {
                    include_str!("../../tests/fixtures/self_roster/combined1_stolen.json")
                }
                "combined2_stolen" => {
                    include_str!("../../tests/fixtures/self_roster/combined2_stolen.json")
                }
                "combined3_stolen" => {
                    include_str!("../../tests/fixtures/self_roster/combined3_stolen.json")
                }
                "combined3_lost" => {
                    include_str!("../../tests/fixtures/self_roster/combined3_lost.json")
                }
                "combined4_mixed" => {
                    include_str!("../../tests/fixtures/self_roster/combined4_mixed.json")
                }
                other => panic!("no trace {other}"),
            };
            serde_json::from_str(text).expect("trace json")
        }

        fn strs(v: &serde_json::Value) -> BTreeSet<String> {
            v.as_array()
                .expect("array")
                .iter()
                .map(|x| x.as_str().expect("string").to_owned())
                .collect()
        }

        /// One replayed state: the roster, the clock, and every open proposal
        /// as the door reads it.
        struct Replayed {
            step: String,
            member: BTreeSet<String>,
            now: DateTime<Utc>,
            open: Vec<(Proposal, Answers)>,
        }

        /// Walk a trace's states, keeping a node clock (`Tick` advances it by
        /// half a window) and each proposal's arrival instant; a proposal's
        /// answers are its `approvers` / `objectors`, and `spoke` is one act by
        /// the target at its arrival.
        fn replay(name: &str) -> (serde_json::Value, Vec<Replayed>) {
            let trace = load(name);
            let mut clock = 0;
            let mut arrived: std::collections::BTreeMap<(String, String, String), i64> =
                std::collections::BTreeMap::new();
            let mut out = Vec::new();
            for s in trace["states"].as_array().expect("states") {
                let step = s["step"].as_str().expect("step").to_owned();
                if step == "Tick" {
                    clock += TICK;
                }
                let mut open = Vec::new();
                for p in s["pending"].as_array().expect("pending") {
                    let kind = match p["kind"].as_str().expect("kind") {
                        "add" => ProposalKind::Add,
                        _ => ProposalKind::Evict,
                    };
                    let by = p["by"].as_str().expect("by").to_owned();
                    let target = p["target"].as_str().expect("target").to_owned();
                    let at = *arrived
                        .entry((kind.as_str().to_owned(), by.clone(), target.clone()))
                        .or_insert(clock);
                    let proposal = Proposal {
                        id: format!("{}-{by}-{target}", kind.as_str()),
                        kind,
                        proposer: by,
                        target,
                        asserted_at: t(at),
                        received_at: t(at),
                    };
                    let answers = Answers {
                        approvers: strs(&p["approvers"]),
                        objectors: strs(&p["objectors"]),
                        target_acts: if p["spoke"].as_bool().expect("spoke") {
                            vec![t(at)]
                        } else {
                            Vec::new()
                        },
                    };
                    open.push((proposal, answers));
                }
                out.push(Replayed {
                    step,
                    member: strs(&s["member"]),
                    now: t(clock),
                    open,
                });
            }
            (trace, out)
        }

        fn decisions(r: &Replayed) -> Vec<(Proposal, TwoPathDecision)> {
            let refs: Vec<(&Proposal, &Answers)> = r.open.iter().map(|(p, a)| (p, a)).collect();
            decide_all(&r.member, &refs, r.now, &policy())
                .into_iter()
                .map(|(p, d)| (p.clone(), d))
                .collect()
        }

        /// Every `Execute(kind target)` step, decided over the state BEFORE it
        /// at that state's clock, with the executed proposal's decision.
        fn executions(states: &[Replayed]) -> Vec<(String, TwoPathDecision)> {
            let mut out = Vec::new();
            for w in states.windows(2) {
                let (before, after) = (&w[0], &w[1]);
                let Some(rest) = after.step.strip_prefix("Execute(") else {
                    continue;
                };
                let rest = rest.trim_end_matches(')');
                let (kind, target) = rest.split_once(' ').expect("Execute(kind target)");
                let kind = if kind == "add" {
                    ProposalKind::Add
                } else {
                    ProposalKind::Evict
                };
                let ds = decisions(before);
                let (_, d) = ds
                    .iter()
                    .find(|(p, _)| p.kind == kind && p.target == target)
                    .unwrap_or_else(|| panic!("{}: no open proposal for it", after.step));
                out.push((after.step.clone(), *d));
            }
            out
        }

        fn assert_every_execute_lands(name: &str, paths: &[LandingPath]) {
            let (trace, states) = replay(name);
            assert_eq!(trace["kind"], "land");
            let ex = executions(&states);
            assert_eq!(ex.len(), paths.len(), "{name}: {ex:?}");
            for ((step, d), path) in ex.iter().zip(paths) {
                assert_eq!(
                    *d,
                    TwoPathDecision::Lands { path: *path },
                    "{name}: {step} must land by {path:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod corridor_witnesses {
    use super::*;

    fn policy(
        enact: Threshold,
        cancel: Option<Threshold>,
        floor: Option<Threshold>,
        floor_class: FloorClass,
    ) -> TwoPathPolicy {
        TwoPathPolicy {
            base: Base::StandingRoster,
            enact,
            cancel,
            cancel_over: CancelOver::Base,
            floor,
            floor_class,
            reverse_path: true,
            at_window: AtWindow::Cancel,
            irreversible: false,
            window_secs: 86_400,
            silence: SilenceRule::EvictOnly,
            one_open_per_proposer: false,
            one_open_per_target: false,
        }
    }

    fn frac(num: u32, den: u32, cmp: Cmp) -> Threshold {
        Threshold::Fraction { num, den, cmp }
    }

    #[test]
    fn a_lone_key_is_the_unilateral_case_and_the_four_poles_wait_for_a_second_voter() {
        let lone = policy(
            frac(2, 3, Cmp::MoreThan),
            None,
            None,
            FloorClass::SameIdentity,
        );
        assert_eq!(
            lone.check_corridor(1, 86_400),
            Ok(()),
            "one key decides alone"
        );
        let voters = policy(frac(2, 3, Cmp::MoreThan), None, None, FloorClass::Voters);
        assert_eq!(
            voters.check_corridor(1, 86_400),
            Err(CorridorRefusal::FloorBelowTwoVoters),
            "a count minimum of two is not met by one key"
        );
        // Over two keys the poles bind: one voter enacting is refused.
        let one = policy(
            frac(1, 3, Cmp::AtLeast),
            None,
            None,
            FloorClass::SameIdentity,
        );
        assert_eq!(
            one.check_corridor(2, 86_400),
            Err(CorridorRefusal::EnactBySingleVoter)
        );
    }

    #[test]
    fn a_floor_equal_to_enact_is_inside_the_corridor_and_one_above_it_is_not() {
        let equal = policy(
            frac(2, 3, Cmp::MoreThan),
            Some(frac(1, 3, Cmp::AtLeast)),
            None,
            FloorClass::Voters,
        );
        assert_eq!(
            equal.check_corridor(6, 86_400),
            Ok(()),
            "floor defaults to enact"
        );
        let explicit = policy(
            frac(2, 3, Cmp::MoreThan),
            Some(frac(1, 3, Cmp::AtLeast)),
            Some(frac(2, 3, Cmp::MoreThan)),
            FloorClass::Voters,
        );
        assert_eq!(explicit.check_corridor(6, 86_400), Ok(()));
        let above = policy(
            frac(2, 3, Cmp::MoreThan),
            Some(frac(1, 3, Cmp::AtLeast)),
            Some(frac(6, 6, Cmp::AtLeast)),
            FloorClass::Voters,
        );
        assert_eq!(
            above.check_corridor(6, 86_400),
            Err(CorridorRefusal::FloorAboveEnact)
        );
    }
}
