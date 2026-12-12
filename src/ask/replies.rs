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
use std::collections::BTreeSet;

/// The CC's token: the invitee declined the proposal.
pub const MEMBERSHIP_DECLINED: &str = "membership_declined";
/// The CC's token: the invitee both accepted and declined the proposal.
pub const MEMBERSHIP_REPLY_CONFLICT: &str = "membership_reply_conflict";

const PROPOSAL: &str = "membership:proposal:v1";
const ACCEPTANCE: &str = "membership:acceptance:v1";
const DECLINE: &str = "membership:decline:v1";
const WIDENING: &str = "membership:widening:v1";

/// How a proposal stands over the rows held.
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
    let mut keys: BTreeSet<Key> = BTreeSet::new();
    keys.insert(p.sub.clone());
    match seats::person_keys(dir, &p.sub).await {
        Ok(k) => keys.extend(k),
        Err(AskError::Waiting { lacks, .. }) => out.waiting.extend(lacks),
        Err(e) => return Err(e.into()),
    }
    for id in rows::rows_naming_role(dir, proposal, "answers").await? {
        let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let kind = dimension(&r);
        if kind != Some(ACCEPTANCE) && kind != Some(DECLINE) {
            continue;
        }
        // Only the invitee's own keys answer for the invitee.
        if !keys.contains(&r.signer) {
            continue;
        }
        match withdrawals::withdrawn_held(dir, &r).await? {
            Ok(Some(_)) => out.withdrawn_replies.push(id),
            Ok(None) if kind == Some(ACCEPTANCE) => out.acceptances.push(id),
            Ok(None) => out.declines.push(id),
            Err(_) => {
                // Whether its signer withdrew it is not readable yet.
                out.waiting.push(id);
            }
        }
    }
    let proposal_gone = matches!(withdrawals::withdrawn_held(dir, &p).await?, Ok(Some(_)));
    let expired = p
        .payload
        .as_ref()
        .and_then(|x| x.get_text("expires_at"))
        .and_then(ciris_verify_core::cde::Value::as_u64)
        .is_some_and(|e| e < now_ms);
    out.state = match (out.acceptances.is_empty(), out.declines.is_empty()) {
        (false, false) => ProposalState::Contested,
        (true, false) => ProposalState::Declined,
        (false, true) => ProposalState::Accepted,
        (true, true) if proposal_gone => ProposalState::Withdrawn,
        (true, true) if expired => ProposalState::Expired,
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

/// The proposal a held acceptance answers.
async fn proposal_of_acceptance<D>(dir: &D, acceptance: &RowId) -> Result<RowId, WideningError>
where
    D: FederationDirectory + ?Sized,
{
    let Loaded::Row(a) = rows::load_row(dir, acceptance)
        .await
        .map_err(PersonError::from)?
    else {
        return Err(WideningError::Waiting {
            lacks: vec![*acceptance],
        });
    };
    a.refs
        .iter()
        .find(|n| n.role == "answers")
        .map(|n| n.row)
        .ok_or(WideningError::NotAWidening(
            "the acceptance names no proposal",
        ))
}

/// The acceptance a widening cites is not held: this node cannot read which
/// proposal it answers. If it holds an unwithdrawn decline (or both replies)
/// by `member` to ANY proposal of `group`, the duty's own condition is met for
/// all this node can tell, and it refuses with the CC's token; otherwise it
/// waits for the acceptance. (A decline of an older proposal that a later
/// accepted one superseded is refused too, until the acceptance is held and
/// names its proposal: the refusal is a duty on the signer, retried then.)
async fn unheld_acceptance<D>(
    dir: &D,
    group: &str,
    member: &str,
    acceptance: &RowId,
) -> Result<std::convert::Infallible, WideningError>
where
    D: FederationDirectory + ?Sized,
{
    let family = ciris_verify_core::namespace_match::family_id("membership:{stage}");
    let mut declined: Option<RowId> = None;
    for id in rows::rows_about_in_family(dir, &family, member)
        .await
        .map_err(PersonError::from)?
    {
        let Loaded::Row(r) = rows::load_row(dir, &id).await.map_err(PersonError::from)? else {
            continue;
        };
        let in_room = r
            .payload
            .as_ref()
            .and_then(|p| p.get_text("group"))
            .and_then(ciris_verify_core::cde::Value::as_text)
            == Some(group);
        if dimension(&r) != Some(PROPOSAL) || !in_room {
            continue;
        }
        match proposal_reading(dir, &id).await?.state {
            ProposalState::Contested => {
                return Err(WideningError::Refused {
                    rule: MEMBERSHIP_REPLY_CONFLICT,
                    proposal: id,
                })
            }
            ProposalState::Declined => declined = Some(id),
            _ => {}
        }
    }
    match declined {
        Some(proposal) => Err(WideningError::Refused {
            rule: MEMBERSHIP_DECLINED,
            proposal,
        }),
        None => Err(WideningError::Waiting {
            lacks: vec![*acceptance],
        }),
    }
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
    let proposal = match proposal_of_acceptance(dir, acceptance).await {
        Err(WideningError::Waiting { .. }) => {
            let Err(e) = unheld_acceptance(dir, change.group, change.member, acceptance).await;
            return Err(e);
        }
        other => other?,
    };
    widening_duty(dir, &proposal).await?;
    produce::counted_widening(pen, change, &acceptance.0, role, joined_at_ms)
        .map_err(|e| WideningError::Draft(Box::new(e)))
}

/// **The cosigning duty over a held or offered statement.** `Ok` for any
/// statement that is not a `membership:widening:v1`; for a widening, the
/// duty over each proposal its cited acceptances answer (and, for an
/// acceptance not held, over the member's proposals in the room).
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
    let dim = row
        .payload
        .get_text("dimension")
        .and_then(ciris_verify_core::cde::Value::as_text);
    if dim != Some(WIDENING) {
        return Ok(());
    }
    let group = row
        .payload
        .get_text("group")
        .and_then(ciris_verify_core::cde::Value::as_text)
        .unwrap_or_default()
        .to_owned();
    let member = row
        .payload
        .get_text("member")
        .and_then(ciris_verify_core::cde::Value::as_text)
        .unwrap_or_default()
        .to_owned();
    let mut proposals = BTreeSet::new();
    for n in row.names.iter().filter(|n| n.role == "also:cites") {
        // A cite that is not a held acceptance (a key record, say) names no
        // proposal and is skipped; an acceptance not held is read as above.
        match proposal_of_acceptance(dir, &n.row).await {
            Ok(p) => {
                proposals.insert(p);
            }
            Err(WideningError::NotAWidening(_)) => {}
            Err(WideningError::Waiting { .. }) => {
                let Err(e) = unheld_acceptance(dir, &group, &member, &n.row).await;
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }
    for p in &proposals {
        widening_duty(dir, p).await?;
    }
    Ok(())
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
    if !row.names.iter().any(|n| n.role == "also:cites") {
        return Err(WideningError::NotAWidening("it cites no acceptance"));
    }
    cosign_duty(dir, statement).await?;
    produce::further_voice(statement, pen).map_err(|e| WideningError::Draft(Box::new(e)))
}
