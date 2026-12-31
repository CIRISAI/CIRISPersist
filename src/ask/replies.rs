//! (CIRISPersist#1331, CIRISKernel#121; CC 2.7.7 rules 2 and 6) —
//! **how a room invitation stands, and the signer's duty over a widening.**
//!
//! An invitation (`membership:proposal:v1`) is answered by its invitee with
//! `membership:acceptance:v1` or `membership:decline:v1`, each naming the
//! proposal under `refs.answers`. Persist admits both replies (the door
//! judges no pair), and a held widening that cites the acceptance seats the
//! person: the Kernel's seat law judges the ROW from its own causal past.
//! What persist adds is not a verdict on a row:
//!
//! - [`proposal_reading`]: a read that says WHY a proposal stands as it does
//!   (open, accepted, declined, contested, withdrawn, expired), over the
//!   replies THIS node holds, so a client can tell a person why they were not
//!   seated;
//! - [`widening_duty`]: the duty of a member's node. It does not draft or
//!   cosign a widening on a proposal while it holds an unwithdrawn decline by
//!   the invitee to that proposal, or both replies. A reply withdrawn by its
//!   own signer stops counting: with the decline withdrawn the acceptance
//!   counts; with the acceptance withdrawn the decline stands and the
//!   proposal is ended. The refusal carries the CC's tokens
//!   `membership_declined` / `membership_reply_conflict`.
//!
//! A reply counts only if a key of the invitee signed it (the invitee key
//! itself, or a key the seat lane reads as the person's). Reads are indexed
//! (`rows_naming_role`, row loads); no scan.

use crate::ask::person::PersonError;
use crate::ask::produce::{self, Change, Pen};
use crate::ask::rows::{self, Loaded};
use crate::ask::seats::{self, AskError};
use crate::ask::withdrawals;
use crate::federation::edition2::emit::Draft;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::{Key, PRow};
use std::collections::{BTreeMap, BTreeSet};

/// The CC's token: the invitee declined the proposal.
pub const MEMBERSHIP_DECLINED: &str = "membership_declined";
/// The CC's token: the invitee both accepted and declined the proposal.
pub const MEMBERSHIP_REPLY_CONFLICT: &str = "membership_reply_conflict";
/// The CC's token (3.1.3.2, Kernel 0.6.24): the acceptance the widening names
/// is withdrawn by its key, and no decline stands. Terminal.
pub const MEMBERSHIP_ACCEPTANCE_WITHDRAWN: &str = "membership_acceptance_withdrawn";

/// The Kernel's token (0.12): the proposal states no valid end.
pub const MEMBERSHIP_PROPOSAL_EXPIRY_INVALID: &str = "membership_proposal_expiry_invalid";

const PROPOSAL: &str = "membership:proposal:v1";
const ACCEPTANCE: &str = "membership:acceptance:v1";
const DECLINE: &str = "membership:decline:v1";
const WIDENING: &str = "membership:widening:v1";

/// How a proposal stands over the rows held.
///
/// Precedence: contested, declined; then withdrawn and expired OUTRANK
/// accepted, unless a held widening cites the acceptance (then it reads
/// accepted: a growth already admitted is never re-judged; CC 3.1.3.2 "P was
/// neither declined nor withdrawn", "a withdrawn proposal counts as expired").
/// A decline withdrawn by its signer reads open, or accepted where an
/// acceptance stands (the Constitution session's ruling; the Kernel's attest
/// may still count it, noted on CIRISKernel#121). An acceptance alone,
/// withdrawn, reads open. WHO may withdraw a reply is the Kernel's general
/// withdrawal rule ([`crate::ask::withdrawals`]); the duty invents no
/// narrower one, so a third party's withdrawal of the invitee's decline
/// changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalState {
    /// No reply stands, and the proposal is neither withdrawn nor expired.
    Open,
    /// An acceptance by the invitee stands, and no decline.
    Accepted,
    /// A decline by the invitee stands, and no acceptance.
    Declined,
    /// Both replies stand: neither counts while they differ.
    Contested,
    /// The proposer withdrew the proposal (and no reply stands).
    Withdrawn,
    /// The proposal's `expires_at` passed (and no reply stands).
    Expired,
    /// v63.6.0 (CC 3.1.3.2): the proposal states no valid end: none, one not
    /// after its `asserted_at`, or one more than 30 days later. Nothing rests on
    /// it, whoever answered: send a new one.
    Invalid,
}

/// Does a proposal state a valid end (CC 3.1.3.2: "after its `asserted_at` and at
/// most 30 days later")? The Kernel's bound (`seat::PROPOSAL_MAX_DAYS`).
#[must_use]
pub fn proposal_end_is_valid(asserted_at_ms: u64, expires_at_ms: Option<u64>) -> bool {
    let most = u64::try_from(crate::present::k5::seat::PROPOSAL_MAX_DAYS).unwrap_or(0) * 86_400_000;
    expires_at_ms
        .and_then(|e| e.checked_sub(asserted_at_ms))
        .is_some_and(|d| d > 0 && d <= most)
}

/// A proposal's reading: its state and the rows it rests on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalReading {
    /// The proposal.
    pub proposal: RowId,
    /// The invitee (the proposal's `sub`); empty while the proposal is not held.
    pub invitee: Key,
    /// How it stands.
    pub state: ProposalState,
    /// Acceptances by the invitee that stand (not withdrawn by their signer).
    pub acceptances: Vec<RowId>,
    /// Declines by the invitee that stand.
    pub declines: Vec<RowId>,
    /// Replies by the invitee their own signer withdrew: they no longer count.
    pub withdrawn_replies: Vec<RowId>,
    /// Rows the reading waited on. Never a state read as settled while a row
    /// it needs is missing.
    pub waiting: Vec<RowId>,
}

fn dimension(r: &PRow) -> Option<&str> {
    r.payload
        .as_ref()
        .and_then(|p| p.get_text("dimension"))
        .and_then(ciris_verify_core::cde::Value::as_text)
}

/// **How `proposal` stands**, over the rows this node holds, at the clock's now.
///
/// # Errors
/// [`PersonError`] for a failed read.
pub async fn proposal_reading<D>(dir: &D, proposal: &RowId) -> Result<ProposalReading, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let now_ms = u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap_or(0);
    rows::held(dir, Box::pin(reading(dir, proposal, now_ms))).await
}

/// Is `r` (the row `id`) a reply signed by the invitee, **as the duty reads
/// "the person's key for this proposal"**: ANY proven voice of the row is the
/// invitee's own key, or a key that is the invitee's DEVICE (the seat law reads
/// it so at the row, or an `identity:occurrence` held with the invitee's
/// voice and the key's own adds it), AND no end of that key is stated at or
/// before the PROPOSAL's `asserted_at` (`anchor_ms`): the key's revocation,
/// the self roster's void, the unvoided rotation (every end
/// [`seats::key_ends_of`] knows), or a concluded EVICTION of the key from the
/// invitee's self roster ([`evicted_by`]: the Kernel does not count it among a
/// key's own ends). An owner's unbinding of a NODE is not read (a node is not a
/// person's device): believed, not witnessed. The anchor is the proposal's instant and the
/// end's own instant (its `revoked_after`, else its row's `asserted_at`), both
/// signed by parties other than the replying device: the reply's own
/// `asserted_at` is never read for this, so a back-dated reply of a device
/// ended before the proposal does not count. A device ended AFTER the
/// proposal keeps its held statements standing (CC 2.7.7); a device that
/// joined after the proposal may answer it (that is what the invitation-seal
/// duty is for). K's other keys can withdraw an ex-device's reply (the
/// Kernel's withdrawal rule). A voice that cannot be read to belong to the
/// invitee does not count and never stalls the proposal; but a key lane that
/// WAITS is pushed to `waiting`: a hidden decline must not let the duty pass.
async fn invitee_signed<D>(
    dir: &D,
    (invitee, room): (&Key, Option<&str>),
    id: &RowId,
    r: &PRow,
    anchor_ms: i64,
    waiting: &mut Vec<RowId>,
) -> Result<bool, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let mut history: Option<Vec<seats::Device>> = None;
    for v in &r.voices {
        if v.key == *invitee {
            return Ok(true);
        }
        let mut theirs = matches!(
            seats::key_of_voice_in(dir, &v.key, invitee, id, room).await,
            Ok(true)
        );
        if !theirs {
            if history.is_none() {
                history = Some(
                    match seats::devices_of_read_in(dir, invitee, true, room).await {
                        Ok(read) => {
                            waiting.extend(read.lacks());
                            read.devices
                        }
                        Err(AskError::Waiting { lacks, .. }) => {
                            waiting.extend(lacks);
                            Vec::new()
                        }
                        Err(_) => Vec::new(),
                    },
                );
            }
            for d in history.iter().flatten().filter(|d| d.key == v.key) {
                let Some(occ) = d.occurrence_row else {
                    continue;
                };
                // Held with BOTH voices (not concluded now: a device ended
                // since leaves its earlier statements standing).
                if let Ok(Loaded::Row(o)) = rows::load_row(dir, &occ).await {
                    if o.voices.iter().any(|x| x.key == *invitee)
                        && o.voices.iter().any(|x| x.key == v.key)
                    {
                        theirs = true;
                        break;
                    }
                }
            }
        }
        if !theirs {
            continue;
        }
        // An eviction from the person's SELF ROSTER is not among the key's own
        // ends (the Kernel: it ends the key as a key of that person, read by
        // the person map, which a proposal's causal past does not hold). It
        // is read here from the eviction rows about the key: one that
        // concluded, for this invitee, effective at or before the proposal.
        if evicted_by(dir, invitee, &v.key, anchor_ms, waiting).await? {
            continue;
        }
        match seats::key_ends_of(dir, &v.key).await {
            Ok(ends) => {
                let mut ended_before = false;
                for e in ends {
                    let at = match e.bound {
                        Some(t) => t,
                        None => match rows::load_row(dir, &e.row).await {
                            Ok(Loaded::Row(er)) => er.asserted_at_ms,
                            _ => continue,
                        },
                    };
                    if at <= anchor_ms {
                        ended_before = true;
                        break;
                    }
                }
                if !ended_before {
                    return Ok(true);
                }
            }
            Err(AskError::Waiting { lacks, .. }) => waiting.extend(lacks),
            Err(_) => {}
        }
    }
    Ok(false)
}

/// Did the invitee's self roster evict `key` (a concluded
/// `identity:occurrence_revocation` about it, for this invitee) effective at or
/// before `anchor_ms`? Whether it concluded is `seats::row_concluded`'s (the
/// roster's strict majority, by the Kernel's law), never a count here. While
/// the rows that decision needs are missing the answer is "yes, not counted"
/// and the lacking rows are pushed to `waiting`: an evicted phone's reply does
/// not count until they land. A candidate stating no `effective_at` is not an
/// eviction. A directory error propagates. The owner's unbinding of a NODE is
/// not read (a node is not a person's device): believed, not witnessed.
async fn evicted_by<D>(
    dir: &D,
    invitee: &Key,
    key: &Key,
    anchor_ms: i64,
    waiting: &mut Vec<RowId>,
) -> Result<bool, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let family = ciris_verify_core::namespace_match::family_id("identity:occurrence_revocation");
    let ids = match rows::rows_about_in_family(dir, &family, key).await {
        Ok(ids) => ids,
        Err(e @ rows::Error::Directory(_)) => return Err(e.into()),
        Err(_) => return Ok(false),
    };
    let mut unknown = false;
    for id in ids {
        let Ok(Loaded::Row(e)) = rows::load_row(dir, &id).await else {
            continue;
        };
        let text = |m: &str| {
            e.payload
                .as_ref()
                .and_then(|p| p.get_text(m))
                .and_then(ciris_verify_core::cde::Value::as_text)
        };
        let effective = e
            .payload
            .as_ref()
            .and_then(|p| p.get_text("effective_at"))
            .and_then(ciris_verify_core::cde::Value::as_u64)
            .and_then(|t| i64::try_from(t).ok());
        if text("identity_key_id") != Some(invitee.as_str())
            || !effective.is_some_and(|t| t <= anchor_ms)
        {
            continue;
        }
        match seats::row_concluded(dir, &id).await {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(AskError::Waiting { lacks, .. }) => {
                waiting.extend(lacks);
                unknown = true;
            }
            Err(_) => {}
        }
    }
    Ok(unknown)
}

/// A widening that cites `acceptance` is held: the growth was admitted.
async fn widened_on<D>(dir: &D, acceptance: &RowId) -> Result<bool, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    for id in rows::rows_naming_role(dir, acceptance, "also:cites").await? {
        if let Ok(Loaded::Row(r)) = rows::load_row(dir, &id).await {
            if dimension(&r) == Some(WIDENING) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

async fn reading<D>(dir: &D, proposal: &RowId, now_ms: u64) -> Result<ProposalReading, PersonError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = ProposalReading {
        proposal: *proposal,
        invitee: String::new(),
        state: ProposalState::Open,
        acceptances: Vec::new(),
        declines: Vec::new(),
        withdrawn_replies: Vec::new(),
        waiting: Vec::new(),
    };
    let Loaded::Row(p) = rows::load_row(dir, proposal).await? else {
        out.waiting.push(*proposal);
        return Ok(out);
    };
    if dimension(&p) != Some(PROPOSAL) {
        out.waiting.push(*proposal);
        return Ok(out);
    }
    out.invitee = p.sub.clone();
    // The cheap reads first: the payload's `expires_at`, then the one index
    // read of the rows answering. The invitee's keys are read only for a row
    // that answers.
    let ends = p
        .payload
        .as_ref()
        .and_then(|x| x.get_text("expires_at"))
        .and_then(ciris_verify_core::cde::Value::as_u64);
    if !proposal_end_is_valid(u64::try_from(p.asserted_at_ms).unwrap_or(0), ends) {
        out.state = ProposalState::Invalid;
        return Ok(out);
    }
    let expired = ends.is_some_and(|e| e < now_ms);
    let mut replies: Vec<(RowId, PRow, &'static str)> = Vec::new();
    for id in rows::rows_naming_role(dir, proposal, "answers").await? {
        let r = match rows::load_row(dir, &id).await {
            Ok(Loaded::Row(r)) => *r,
            Ok(_) | Err(rows::Error::Undecodable { .. }) => continue,
            Err(e) => return Err(e.into()),
        };
        let kind = match dimension(&r) {
            Some(ACCEPTANCE) => ACCEPTANCE,
            Some(DECLINE) => DECLINE,
            _ => continue,
        };
        replies.push((id, r, kind));
    }
    for (id, r, kind) in &replies {
        let room = seats::room_of_row(&p);
        let invitee = (&p.sub, room.as_deref());
        if !invitee_signed(dir, invitee, id, r, p.asserted_at_ms, &mut out.waiting).await? {
            continue;
        }
        match withdrawals::withdrawn_held(dir, r).await? {
            Ok(Some(_)) => out.withdrawn_replies.push(*id),
            Ok(None) if *kind == ACCEPTANCE => out.acceptances.push(*id),
            Ok(None) => out.declines.push(*id),
            Err(_) => out.waiting.push(*id),
        }
    }
    // An expired proposal nobody answered needs no withdrawal read.
    let proposal_gone = if expired && out.acceptances.is_empty() && out.declines.is_empty() {
        false
    } else {
        matches!(withdrawals::withdrawn_held(dir, &p).await?, Ok(Some(_)))
    };
    let ended = |gone: bool| {
        if gone {
            ProposalState::Withdrawn
        } else {
            ProposalState::Expired
        }
    };
    out.state = match (out.acceptances.is_empty(), out.declines.is_empty()) {
        (false, false) => ProposalState::Contested,
        (true, false) => ProposalState::Declined,
        (false, true) => {
            if (proposal_gone || expired) && !widened_on(dir, &out.acceptances[0]).await? {
                ended(proposal_gone)
            } else {
                ProposalState::Accepted
            }
        }
        (true, true) if proposal_gone || expired => ended(proposal_gone),
        (true, true) => ProposalState::Open,
    };
    out.waiting.sort();
    out.waiting.dedup();
    Ok(out)
}

/// Why a widening was not drafted or cosigned.
#[derive(Debug, thiserror::Error)]
pub enum WideningError {
    /// The node's duty: an unwithdrawn decline (`membership_declined`), or
    /// both replies (`membership_reply_conflict`), by the invitee to the
    /// proposal.
    #[error("{rule}: the invitee's replies to proposal {proposal:?} bar a widening")]
    Refused {
        /// The CC's token.
        rule: &'static str,
        /// The proposal.
        proposal: RowId,
    },
    /// A row the duty needs is not held (or a withdrawal is not readable
    /// yet): retry once it is.
    #[error("waiting on {lacks:?}")]
    Waiting {
        /// The rows it needs.
        lacks: Vec<RowId>,
    },
    /// The statement is not a widening.
    #[error("not a membership widening: {0}")]
    NotAWidening(&'static str),
    /// A read failed.
    #[error(transparent)]
    Read(#[from] PersonError),
    /// The draft could not be built.
    #[error("draft: {0}")]
    Draft(Box<crate::federation::Error>),
}

/// **The signer's duty over `proposal`**: `Ok` unless this node holds an
/// unwithdrawn decline by the invitee to it, or both replies. A duty on the
/// signer, not a verdict on any row.
///
/// # Errors
/// [`WideningError::Refused`] with `membership_declined` or
/// `membership_reply_conflict`; [`WideningError::Waiting`] while a row the
/// duty needs is missing; [`WideningError::Read`].
pub async fn widening_duty<D>(dir: &D, proposal: &RowId) -> Result<(), WideningError>
where
    D: FederationDirectory + ?Sized,
{
    let r = proposal_reading(dir, proposal).await?;
    let rule = match r.state {
        ProposalState::Declined => MEMBERSHIP_DECLINED,
        ProposalState::Contested => MEMBERSHIP_REPLY_CONFLICT,
        ProposalState::Invalid => MEMBERSHIP_PROPOSAL_EXPIRY_INVALID,
        _ => {
            if r.waiting.is_empty() {
                return Ok(());
            }
            return Err(WideningError::Waiting { lacks: r.waiting });
        }
    };
    Err(WideningError::Refused {
        rule,
        proposal: *proposal,
    })
}

/// The proposal a cited row answers: `Ok(None)` for a row that is no
/// `membership:acceptance` (a grant's acceptance, a key record): it is no part
/// of this duty. [`WideningError::Waiting`] where the row is not held.
async fn proposal_of_acceptance<D>(
    dir: &D,
    acceptance: &RowId,
) -> Result<Option<RowId>, WideningError>
where
    D: FederationDirectory + ?Sized,
{
    let loaded = match rows::load_row(dir, acceptance).await {
        Ok(l) => l,
        Err(rows::Error::Undecodable { .. }) => return Ok(None),
        Err(e) => return Err(PersonError::from(e).into()),
    };
    let Loaded::Row(a) = loaded else {
        return Err(WideningError::Waiting {
            lacks: vec![*acceptance],
        });
    };
    if dimension(&a) != Some(ACCEPTANCE) {
        return Ok(None);
    }
    Ok(a.refs.iter().find(|n| n.role == "answers").map(|n| n.row))
}

/// **Draft a widening** (`produce::counted_widening`) after the signer's duty
/// over the proposal the cited acceptance answers.
///
/// # Errors
/// As [`widening_duty`]; [`WideningError::Draft`].
pub async fn draft_widening<D>(
    dir: &D,
    pen: &Pen,
    change: &Change<'_>,
    acceptance: &RowId,
    role: Option<&str>,
    joined_at_ms: u64,
) -> Result<Draft, WideningError>
where
    D: FederationDirectory + ?Sized,
{
    duty_over_cites(dir, &[*acceptance]).await?;
    produce::counted_widening(pen, change, &acceptance.0, role, joined_at_ms)
        .map_err(|e| WideningError::Draft(Box::new(e)))
}

/// **The duty over the rows a widening cites.** A cited row that is no
/// `membership:acceptance` is no part of the duty; an acceptance not held is
/// waited on (`Waiting`); a
/// widening that cites no acceptance (a node's seat in an infrastructure
/// community, a recovery widening) names no proposal: the duty is `Ok`.
///
/// # Errors
/// As [`widening_duty`].
pub async fn duty_over_cites<D>(dir: &D, cites: &[RowId]) -> Result<(), WideningError>
where
    D: FederationDirectory + ?Sized,
{
    let mut proposals: BTreeMap<RowId, Vec<RowId>> = BTreeMap::new();
    for c in cites {
        match proposal_of_acceptance(dir, c).await {
            Ok(Some(p)) => {
                proposals.entry(p).or_default().push(*c);
            }
            Ok(None) => {}
            // A cited acceptance this node does not hold names no proposal it
            // can read: it waits on that row (a guess from the member's other
            // proposals could refuse a legitimate widening).
            Err(e) => return Err(e),
        }
    }
    for (p, cited) in &proposals {
        widening_duty(dir, p).await?;
        // Kernel 0.6.24 (CC 3.1.3.2, #121): an acceptance its key withdrew is
        // no acceptance. A widening that names it, with no decline standing
        // (a standing decline is `membership_declined` above), is
        // `membership_acceptance_withdrawn`, terminal: nothing arrives in a
        // widening's own past.
        let r = proposal_reading(dir, p).await?;
        if cited.iter().any(|c| r.withdrawn_replies.contains(c)) {
            return Err(WideningError::Refused {
                rule: MEMBERSHIP_ACCEPTANCE_WITHDRAWN,
                proposal: *p,
            });
        }
    }
    Ok(())
}

/// **The cosigning duty over a held or offered statement.** `Ok` for any
/// statement that is not a `membership:widening:v1`; for a widening, the duty
/// over the rows it cites ([`duty_over_cites`]).
///
/// # Errors
/// As [`widening_duty`].
pub async fn cosign_duty<D>(dir: &D, statement: &[u8]) -> Result<(), WideningError>
where
    D: FederationDirectory + ?Sized,
{
    let Ok(row) = rows::decode_statement(statement) else {
        return Ok(());
    };
    let text = |m: &str| {
        row.payload
            .get_text(m)
            .and_then(ciris_verify_core::cde::Value::as_text)
            .map(str::to_owned)
    };
    if text("dimension").as_deref() != Some(WIDENING) {
        return Ok(());
    }
    let cites: Vec<RowId> = row
        .names
        .iter()
        .filter(|n| n.role == "also:cites")
        .map(|n| n.row)
        .collect();
    duty_over_cites(dir, &cites).await
}

/// **Cosign a widening** (`produce::further_voice`) after the signer's duty
/// ([`cosign_duty`]).
///
/// # Errors
/// [`WideningError::NotAWidening`] for a statement that is not a
/// `membership:widening:v1`; else as [`widening_duty`].
pub async fn cosign_widening<D>(
    dir: &D,
    pen: &Pen,
    statement: &[u8],
) -> Result<Draft, WideningError>
where
    D: FederationDirectory + ?Sized,
{
    let row = rows::decode_statement(statement)
        .map_err(|_| WideningError::NotAWidening("undecodable statement"))?;
    let dim = row
        .payload
        .get_text("dimension")
        .and_then(ciris_verify_core::cde::Value::as_text);
    if dim != Some(WIDENING) {
        return Err(WideningError::NotAWidening("another dimension"));
    }
    cosign_duty(dir, statement).await?;
    produce::further_voice(statement, pen).map_err(|e| WideningError::Draft(Box::new(e)))
}
