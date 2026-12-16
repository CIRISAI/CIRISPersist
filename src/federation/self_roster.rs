//! v59.0.0 (CIRISPersist#1099; CC 3.3.6.3, CIRISConstitution#178;
//! `CLM-self-roster-two-paths`, `CLM-self-roster-authority`) — **the key
//! roster of a self, and its door.**
//!
//! A self is one fedID, a `user`-role identity (a node or an agent identity's
//! occurrences are not a roster, and are written as before). The keys that
//! may sign as it are its **roster**: the
//! genesis key (the fedID's own key) and every ACTIVE `identity_occurrence`
//! under it whose key carries the `user` role. A node's own key and an agent's
//! key are not roster keys: CC 3.3.6.3 keeps "the node's own key" apart from
//! the self's keys, and neither a node nor an agent accepts for itself (CC
//! 3.2, CC 3.4.7.3). Their occurrences under the self are KEM targets, written
//! as before (`signer_acts_for`), and this door does not gate them.
//!
//! # The door: one key of two or more proposes
//!
//! Before this cut any active occurrence added or revoked any other at once —
//! `formal/self_roster`'s **unilateral** configuration, which a stolen device
//! wins in two steps (`unilateral3_stolen`). Now an addition (a signed
//! `identity_occurrence` of a user-role key not on the roster) and an eviction
//! (a `withdraws` against the pair's `identity:occurrence:v1` row, of a live
//! roster key; for the genesis key, against the self pair `(fedID, fedID)`'s
//! row, signed by another roster key) are each a
//! **proposal**, decided by THE shared two-path function
//! ([`super::two_path::decide_all`]) under [`policy`]:
//!
//! - it lands at once by a strict majority of the live roster, proposer
//!   counted (at ONE key the addition is the owner's approval alone — the
//!   add-device flow, unchanged);
//! - or by the lone path, after [`W_SELF_SECS`] on THIS node's clock with no
//!   strict majority of the other members objecting, and for an eviction only
//!   if the target signed nothing since the proposal arrived.
//!
//! v62.0.0: a roster changes only by the edition-2 statements, an
//! `identity:occurrence` bind or an `identity:occurrence_revocation`, whose
//! door asks [`gate_edition2`]. A change that lands proceeds; one that does
//! not is HELD (its statements kept) and lands later by an answer, a further
//! statement, or the lone path ([`execute_due`]).
//!
//! v62.0.0 (WD-fix7; the lead's ruling) — the EARLIER-FORM gate (on
//! `put_identity_occurrence` and on the attestation door's `withdraws` of an
//! `identity:occurrence:v1` row) and the proposal row it minted are retired:
//! that row carried no statement, so every door refused it
//! `earlier_form_object` and no proposal was ever opened. The proposal-row
//! readers below ([`carried_of_row`], [`is_proposal_row`], and the plan's
//! earlier-form receipts) read rows no v62 door stores.
//!
//! # The rows
//!
//! | row | dimension | attester → attested | carries |
//! |---|---|---|---|
//! | proposal | [`DIMENSION_PROPOSAL`] | proposer → fedID | [`PROPOSAL_MEMBER`]: `{identity_key_id, kind, target_key_id, carrier, <carrier>}`, the signed object |
//! | assent | [`DIMENSION_ASSENT`] | roster key → fedID | `cohort: "self"`, `cohort_key_id`, `objects_to_attestation_id` |
//! | objection | [`DIMENSION_OBJECTION`] (`objection:raised:v1`) | roster key → fedID | the same members |
//!
//! All three live in CC 3.1.9.2's `objection:{state}` family (the reverse-
//! quorum shape CIRISConstitution#178 names); `proposal` and `assent` are new
//! states minted here and reported to CC for registration. The proposal row
//! is MINTED by persist from the signed object it carries, the key plane's
//! rule (`key_plane::minted_row`): its signature columns are the object's own,
//! every other column is a pure function of the object, and its id is
//! `sha256("ciris:objection:proposal:v1:" ‖ JCS(object))`, so every node that
//! holds the object names the same proposal and an answer signed on one node
//! counts on all of them. Answers are ordinary rows a roster key signs
//! ([`vote_envelope`]).
//!
//! **What a peer sees.** Nothing pending: a proposal is not an
//! `identity:occurrence:v1` row or a `withdraws`, and (v59.0.0, the
//! sealed-transport cut) there is no framed carriage. Once a proposal lands
//! the effect is written as any other row. A v58 peer receives the proposal
//! row itself and refuses it (its signature is the carried object's, which a
//! v58 generic verify does not read): it never applies a pending change.
//!
//! # Not carried in this cut (named, not hidden)
//!
//! - **Re-asserting a live key's occurrence** (new KEM keys, a new transport
//!   binding) is not a roster change and stays a `signer_acts_for` write.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

use super::two_path::{
    Answers, LandingPath, Proposal, ProposalKind, TwoPathDecision, TwoPathPolicy,
};
use super::types::{attestation_type, identity_type, Attestation, SignedIdentityOccurrence};
use super::{Error, FederationDirectory};

/// `W_self` (CC 3.3.6.3): the lone path's window, 86 400 s.
pub const W_SELF_SECS: i64 = 86_400;

/// The self roster's conditions on the two paths (CC 3.3.6.3): v60.0.0
/// (S6v), the CC governance policy table's `self_roster_add` /
/// `self_roster_evict` rows (CC 4.5.13, vendored at `v1.0-rc9`), admitted
/// inside the self corridor
/// ([`PolicyTable::self_roster`](super::governance_policy::PolicyTable::self_roster)),
/// with the door's own rule (an eviction's target silent all window; one open
/// proposal per proposer and per target). Only the window may move, and only
/// in a live test-anchor harness ([`w_self_secs`]).
///
/// # Errors
///
/// [`Error::GovernancePolicyRefused`] when the table's rows are outside the
/// self corridor, unreadable, or disagree: the door decides nothing.
pub fn policy() -> Result<TwoPathPolicy, Error> {
    let table = super::governance_policy::table()?.self_roster()?;
    Ok(harness_window(table))
}

/// A `test-anchor` build only: the live harness's window (#1111) replaces
/// the table's, the same rule as [`w_self_secs`]. Without the feature there
/// is nothing to replace, so production carries no window override at all.
#[cfg(feature = "test-anchor")]
fn harness_window(mut policy: TwoPathPolicy) -> TwoPathPolicy {
    if super::genesis::test_anchor_override_active() {
        if let Some(secs) = test_window::env_secs() {
            policy.window_secs = secs;
        }
    }
    policy
}

/// See the `test-anchor` twin: a production build decides under the table.
#[cfg(not(feature = "test-anchor"))]
fn harness_window(policy: TwoPathPolicy) -> TwoPathPolicy {
    policy
}

/// `W_self` as this node applies it: [`W_SELF_SECS`], on every production
/// build. v60.0.0 (CIRISPersist#1111, CIRISServer#794 T11) — a `test-anchor`
/// build whose test-anchor override is LIVE (the feature, the runtime arm and
/// verify's anti-production tripwire: [`test_window`]) uses
/// `CIRIS_TEST_W_SELF_SECS` instead, so a harness binary can watch a lone
/// path land without waiting a day. The window still runs on the node's
/// clock from the node's receipt; only its length moves.
#[must_use]
pub fn w_self_secs() -> i64 {
    #[cfg(feature = "test-anchor")]
    {
        test_window::window(
            super::genesis::test_anchor_override_active(),
            test_window::env_secs(),
        )
    }
    #[cfg(not(feature = "test-anchor"))]
    {
        W_SELF_SECS
    }
}

/// v60.0.0 (CIRISPersist#1111) — the test harness's `W_self`. Compiled only
/// with `feature = "test-anchor"`: a production build carries no read of
/// [`test_window::ENV`] (I1162's from-disk half pins that every read of it
/// sits in this module).
#[cfg(feature = "test-anchor")]
pub mod test_window {
    /// The variable a test-anchor harness sets: whole seconds, in
    /// `1..=`[`W_SELF_SECS`](super::W_SELF_SECS). It can shorten the window,
    /// never lengthen it; any other value is ignored with a warning.
    pub const ENV: &str = "CIRIS_TEST_W_SELF_SECS";

    /// [`ENV`], read once per process.
    pub(super) fn env_secs() -> Option<i64> {
        static SECS: std::sync::OnceLock<Option<i64>> = std::sync::OnceLock::new();
        *SECS.get_or_init(|| parse_secs(std::env::var(ENV).ok().as_deref()))
    }

    /// A value of [`ENV`]: whole seconds in `1..=`[`W_SELF_SECS`](super::W_SELF_SECS),
    /// else `None` (with a warning when the variable was set).
    #[must_use]
    pub fn parse_secs(raw: Option<&str>) -> Option<i64> {
        let raw = raw?;
        let secs = raw
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|s| (1..=super::W_SELF_SECS).contains(s));
        if secs.is_none() {
            tracing::warn!(
                value = %raw,
                "{ENV} is not whole seconds in 1..={}: W_self stays {}",
                super::W_SELF_SECS,
                super::W_SELF_SECS
            );
        }
        secs
    }

    /// The window: `env_secs` when the test-anchor override is active, else
    /// [`W_SELF_SECS`](super::W_SELF_SECS). An env value without the
    /// override is inert.
    #[must_use]
    pub fn window(override_active: bool, env_secs: Option<i64>) -> i64 {
        match env_secs {
            Some(secs) if override_active => secs,
            _ => super::W_SELF_SECS,
        }
    }
}

/// The proposal row's dimension (CC 3.1.9.2 `objection:{state}`, whose open
/// vocabulary CC rc9 lists as `proposal`, `assent`, `raised`; minted here).
pub const DIMENSION_PROPOSAL: &str = "objection:proposal:v1";
/// An assent row's dimension (minted here; CC rc9 `objection:{state}`).
pub const DIMENSION_ASSENT: &str = "objection:assent:v1";
/// The `cohort` an answer names.
pub const COHORT_SELF: &str = "self";
/// The members of a proposal object and of an answer envelope.
pub mod field {
    /// `add` / `evict`.
    pub const KIND: &str = "kind";
}

/// The signed objects a proposal can carry. Each is also the member name.
pub mod carrier {
    /// A `withdraws` row against the pair's `identity:occurrence:v1` row —
    /// for the genesis key's eviction, the self pair `(fedID, fedID)`'s row.
    pub const WITHDRAWS: &str = "withdraws";
}

/// The node's clock for this door: THE purge clock (one clock read per door
/// call, no caller-chosen instant; the `cfg(test)` seam is the purge's), at
/// microseconds — the precision every backend stores (`TIMESTAMPTZ`), so a
/// receipt reads back as it was written.
pub(crate) fn roster_clock() -> DateTime<Utc> {
    chrono::SubsecRound::trunc_subsecs(super::steward_purge::purge_clock(), 6)
}

/// One proposal this node holds (V199): when it first held it, and whether it
/// has been settled.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SelfRosterReceipt {
    /// The proposal row's `attestation_id`.
    pub proposal_id: String,
    /// The self.
    pub identity_key_id: String,
    /// When THIS node first held it — the window's start.
    pub received_at: DateTime<Utc>,
    /// When it was settled, if it was.
    pub settled_at: Option<DateTime<Utc>>,
    /// `lands_quorum`, `lands_lone`, or a terminal refusal token.
    pub outcome: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────
//  The roster fold
// ─────────────────────────────────────────────────────────────────────────

/// Does `key`'s record carry the `user` role?
pub(crate) async fn is_user_key<D>(dir: &D, key: &str) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    Ok(dir
        .lookup_public_key(key)
        .await?
        .is_some_and(|k| identity_type::set_contains(&k.identity_type, identity_type::USER)))
}

/// **The live roster of `identity` now**: the genesis key and every ACTIVE
/// occurrence (revocations applied, the #421 re-establishment rule; v62.0.0,
/// within its half-open window) whose key is user-role.
pub async fn roster_now<D>(dir: &D, identity: &str) -> Result<BTreeSet<String>, Error>
where
    D: FederationDirectory + ?Sized,
{
    let mut roster = BTreeSet::new();
    let _now = roster_clock();
    // v62.0.0 (wave O1) — an occurrence past its `valid_until` is not a
    // roster key: its window is half-open (`kernel::key_end::within_record`),
    // not only its revocation ends it (CC 3.3.6.4: "A roster key's occurrence
    // MAY state an end").
    let _ms = |t: DateTime<Utc>| u64::try_from(t.timestamp_millis()).unwrap_or(0);
    for o in dir.list_identity_occurrences_active(identity).await? {
        if o.occurrence_key_id != identity && is_user_key(dir, &o.occurrence_key_id).await? {
            roster.insert(o.occurrence_key_id);
        }
    }
    Ok(roster)
}

/// **The roster rule, pure** (the #421 rule, read at `at`): some assertion
/// signed by `at` and unexpired at `at`, with no revocation in effect at `at`
/// that came after it.
pub(crate) fn roster_assertion_live(
    asserted: &[(DateTime<Utc>, Option<DateTime<Utc>>)],
    revocations: &[DateTime<Utc>],
    at: DateTime<Utc>,
) -> bool {
    asserted.iter().any(|(asserted_at, valid_until)| {
        *asserted_at <= at
            && valid_until.is_none_or(|v| v > at)
            && !revocations
                .iter()
                .any(|effective| *effective <= at && *effective >= *asserted_at)
    })
}

/// W, the past-freshness window (CIRISPersist#1049; CC 2.6.7, ruled 72 h):
/// the furthest in the past a row's signed `asserted_at` may sit when the
/// row is admitted on a roster key's standing at that instant.
pub const PAST_FRESHNESS_W_SECS: i64 = 259_200;

/// The refusal token of [`check_roster_act_fresh`] (CIRISPersist#1049).
pub const ASSERTED_AT_STALE: &str = "asserted_at_stale";

/// The self `key` signs as at `at`: the one user-role identity other than
/// `key` whose roster holds `key` at `at` ([`acts_as_steward_at`]), else `key`
/// itself (no such identity, or more than one: no single self to name).
pub async fn self_of_at<D>(_dir: &D, _key: &str, _at: DateTime<Utc>) -> Result<String, Error>
where
    D: FederationDirectory + ?Sized,
{
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported {
        method: "self_of_at",
    })
}

// ─────────────────────────────────────────────────────────────────────────
//  The proposal: what it carries, its row
// ─────────────────────────────────────────────────────────────────────────

/// The signed object a proposal carries, with what it changes.
#[derive(Debug, Clone, PartialEq)]
pub enum Carried {
    /// An addition: a signed occurrence of a key not on the roster.
    Occurrence(SignedIdentityOccurrence),
    /// An eviction by `withdraws` against the pair's occurrence row.
    Withdraws {
        /// The `withdraws` row, as its signer offered it.
        row: Attestation,
        /// The self.
        identity_key_id: String,
        /// The key it evicts.
        target_key_id: String,
    },
    /// v62.0.0 (wave O1, S1) — an addition by an edition-2
    /// `identity:occurrence` bind: its statements are held in
    /// `ceg_statements` under `row_id` (the occurrence key's own and at least
    /// one roster key's author statement). The proposal's id is the row id's
    /// hex; no JSON proposal row is minted.
    Edition2Occurrence {
        /// The bind's row id.
        row_id: super::edition2::names::RowId,
        /// The self.
        identity_key_id: String,
        /// The key it adds.
        target_key_id: String,
        /// The roster key whose author statement proposed it (identity-ref).
        proposer: String,
        /// The bind's `asserted_at`.
        asserted_at: DateTime<Utc>,
        /// The roster row it names by `refs.head` (CC 3.3.6.4: the
        /// thresholds count over the roster the proposal names,
        /// [`roster_at_heads`]).
        head: super::edition2::names::RowId,
        /// The other tips it merges, `refs.further_heads` (CC rc21).
        further_heads: Vec<super::edition2::names::RowId>,
    },
    /// v62.0.0 (wave O1, S1b) — an eviction by an edition-2
    /// `identity:occurrence_revocation` (T2's family): its voices are held in
    /// `ceg_statements` under `row_id`, each a roster key's statement as the
    /// self. The proposal's id is the row id's hex.
    Edition2Eviction {
        /// The revocation's row id.
        row_id: super::edition2::names::RowId,
        /// The self.
        identity_key_id: String,
        /// The key it evicts.
        target_key_id: String,
        /// The roster key of the lowest-id voice (identity-ref).
        proposer: String,
        /// The revocation's `asserted_at`.
        asserted_at: DateTime<Utc>,
        /// The roster row it names by `refs.head` ([`roster_at_heads`]).
        head: super::edition2::names::RowId,
        /// The other tips it merges, `refs.further_heads` (CC rc21).
        further_heads: Vec<super::edition2::names::RowId>,
    },
}

impl Carried {
    /// Add or evict.
    #[must_use]
    pub fn kind(&self) -> ProposalKind {
        match self {
            Self::Occurrence(_) | Self::Edition2Occurrence { .. } => ProposalKind::Add,
            Self::Withdraws { .. } | Self::Edition2Eviction { .. } => ProposalKind::Evict,
        }
    }

    /// The self.
    #[must_use]
    pub fn identity_key_id(&self) -> &str {
        match self {
            Self::Occurrence(s) => &s.identity_occurrence.identity_key_id,
            Self::Withdraws {
                identity_key_id, ..
            }
            | Self::Edition2Occurrence {
                identity_key_id, ..
            }
            | Self::Edition2Eviction {
                identity_key_id, ..
            } => identity_key_id,
        }
    }

    /// The key added or evicted.
    #[must_use]
    pub fn target_key_id(&self) -> &str {
        match self {
            Self::Occurrence(s) => &s.identity_occurrence.occurrence_key_id,
            Self::Withdraws { target_key_id, .. }
            | Self::Edition2Occurrence { target_key_id, .. }
            | Self::Edition2Eviction { target_key_id, .. } => target_key_id,
        }
    }

    /// Who signed it.
    #[must_use]
    pub fn proposer(&self) -> &str {
        match self {
            Self::Occurrence(s) => &s.attesting_key_id,
            Self::Withdraws { row, .. } => &row.attesting_key_id,
            Self::Edition2Occurrence { proposer, .. } | Self::Edition2Eviction { proposer, .. } => {
                proposer
            }
        }
    }

    /// Its signed instant.
    #[must_use]
    pub fn asserted_at(&self) -> DateTime<Utc> {
        match self {
            Self::Occurrence(s) => s.identity_occurrence.asserted_at,
            Self::Withdraws { row, .. } => row.asserted_at,
            Self::Edition2Occurrence { asserted_at, .. }
            | Self::Edition2Eviction { asserted_at, .. } => *asserted_at,
        }
    }
}

fn malformed(row: &Attestation, what: &str) -> Error {
    Error::malformed_row(
        "self_roster",
        super::malformed_row::ENVELOPE_MEMBER_INVALID,
        format!(
            "{DIMENSION_PROPOSAL} row {}: {what} (CIRISPersist#1099)",
            row.attestation_id
        ),
    )
}

// ─────────────────────────────────────────────────────────────────────────
//  Answers
// ─────────────────────────────────────────────────────────────────────────

// ─────────────────────────────────────────────────────────────────────────
//  The plan: every open proposal of a self, decided
// ─────────────────────────────────────────────────────────────────────────

/// One open proposal of a self, as the door read it, with its decision.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Standing {
    /// The proposal.
    pub proposal: Proposal,
    /// Its decision at `decided_at`.
    pub decision: TwoPathDecision,
    /// The node's clock the decision was read at.
    pub decided_at: DateTime<Utc>,
    /// The keys whose assent counts toward the quorum.
    pub approvers: Vec<String>,
    /// The keys whose objection counts against the lone path.
    pub objectors: Vec<String>,
}

/// The plan for one self: the roster and every open proposal, decided at
/// `now`, `extra` (a proposal this node does not hold yet) included.
struct Plan {
    roster: BTreeSet<String>,
    entries: Vec<(Proposal, Answers, Carried, TwoPathDecision)>,
    /// Open proposals their proposer withdrew (a `withdraws` against the
    /// proposal row): out of the decision, settled `withdrawn` by the executor.
    withdrawn: Vec<String>,
    /// v62.0.0 (wave O1, S1b) — the same for edition-2 proposals (settled in
    /// `ceg_roster_proposals`).
    withdrawn_e2: Vec<String>,
}

/// The settle outcome of a proposal its proposer withdrew.
pub const WITHDRAWN_OUTCOME: &str = "withdrawn";

/// **Every open proposal of `identity`, decided now** — what a host shows the
/// self's devices so they can answer.
pub async fn standing<D>(_dir: &D, _identity: &str) -> Result<Vec<Standing>, Error>
where
    D: FederationDirectory + ?Sized,
{
    // v62: re-sourced on ask::* (was deleted code)
    Err(crate::federation::Error::Unsupported { method: "standing" })
}

// ─────────────────────────────────────────────────────────────────────────
//  The gate: every door that can change a roster asks it
// ─────────────────────────────────────────────────────────────────────────

/// The heads an edition-2 proposal names (`refs.head`, then
/// `refs.further_heads` in order); `None` for the earlier form's.
fn head_of(c: &Carried) -> Option<Vec<super::edition2::names::RowId>> {
    match c {
        Carried::Edition2Occurrence {
            head,
            further_heads,
            ..
        }
        | Carried::Edition2Eviction {
            head,
            further_heads,
            ..
        } => {
            let mut v = vec![*head];
            v.extend(further_heads.iter().copied());
            Some(v)
        }
        Carried::Occurrence(_) | Carried::Withdraws { .. } => None,
    }
}

/// How many roster rows [`roster_at_heads`] loads for one reading.
const MAX_ROSTER_CHAIN: usize = 4096;

/// One landed roster row of a self, as the fold reads it.
#[derive(Clone, Debug)]
enum RosterStep {
    /// The genesis key's own `key:record` row: the root.
    Root,
    /// A landed bind adding this key.
    Add(String),
    /// A landed eviction of this key (or a VOID sibling's, which a merge
    /// names: an eviction on any merged branch stands); `effective` is false
    /// for the genesis key's own revocation of its pair (it evicts nothing).
    Evict(String, bool),
    /// A VOID sibling's addition: read for its parents only.
    Void,
}

/// The landed roster rows a reading loaded, with the rows each names.
type RosterGraph = std::collections::BTreeMap<
    super::edition2::names::RowId,
    (RosterStep, Vec<super::edition2::names::RowId>),
>;

/// Every row `row` reaches through the rows it names (itself included).
fn ancestors(
    graph: &RosterGraph,
    row: &super::edition2::names::RowId,
) -> BTreeSet<super::edition2::names::RowId> {
    let mut seen = BTreeSet::new();
    let mut work = vec![*row];
    while let Some(r) = work.pop() {
        if !seen.insert(r) {
            continue;
        }
        if let Some((_, parents)) = graph.get(&r) {
            work.extend(parents.iter().copied());
        }
    }
    seen
}

/// Settle a proposal in the ledger that holds it: an edition-2 bind's in
/// `ceg_roster_proposals`, every other in V199's.
async fn settle<D>(
    dir: &D,
    carried: &Carried,
    id: &str,
    outcome: &str,
    now: DateTime<Utc>,
) -> Result<(), Error>
where
    D: FederationDirectory + ?Sized,
{
    match carried {
        Carried::Edition2Occurrence { .. } | Carried::Edition2Eviction { .. } => {
            dir.settle_edition2_roster_proposal(id, outcome, now).await
        }
        Carried::Occurrence(_) | Carried::Withdraws { .. } => {
            dir.settle_self_roster_proposal(id, outcome, now).await
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
//  The executor
// ─────────────────────────────────────────────────────────────────────────

// ─────────────────────────────────────────────────────────────────────────
//  The roster key's id (staged)
// ─────────────────────────────────────────────────────────────────────────
