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

/// Is `r` (the row `id`) a reply signed by the invitee: ANY proven voice of
/// the row is the invitee's key, or a key of the invitee AS OF THAT REPLY,
/// never as of now (a device later unbound or revoked leaves its statements
/// standing, CC 2.7.7). A key is the invitee's as of the reply where either
/// the seat law reads it so in the reply's own causal past, or an
/// `identity:occurrence` of the invitee, held with the invitee's voice and the
/// key's own, adds it, stated at or before the
/// reply, and no revocation of it ends the key by the reply's instant. A
/// voice that cannot be read to belong to the invitee does not count, and
/// never makes the proposal wait (a stranger's statement over the invitee's
/// payload must not hide the invitee's reply, nor stall it).
async fn invitee_signed<D>(dir: &D, invitee: &Key, id: &RowId, r: &PRow) -> bool
where
    D: FederationDirectory + ?Sized,
{
    let mut history: Option<Vec<seats::Device>> = None;
    for v in &r.voices {
        if v.key == *invitee {
            return true;
        }
        if matches!(
            seats::key_of_voice_at_row(dir, &v.key, invitee, id).await,
            Ok(true)
        ) {
            return true;
        }
        if history.is_none() {
            history = Some(
                seats::devices_of(dir, invitee, true)
                    .await
                    .unwrap_or_default(),
            );
        }
        let at_ms = Some(r.asserted_at_ms);
        for d in history.iter().flatten().filter(|d| d.key == v.key) {
            let Some(occ) = d.occurrence_row else {
                continue;
            };
            // The occurrence is held with BOTH voices: the invitee's own and
            // the device's. (It is not asked to be concluded NOW: a device
            // revoked since leaves its earlier statements standing.)
            let o = match rows::load_row(dir, &occ).await {
                Ok(Loaded::Row(o)) => o,
                _ => continue,
            };
            let voiced = |k: &Key| o.voices.iter().any(|x| x.key == *k);
            if !voiced(invitee) || !voiced(&v.key) || o.asserted_at_ms > r.asserted_at_ms {
                continue;
            }
            if matches!(seats::key_revoked_at(dir, &v.key, at_ms).await, Ok(false)) {
                return true;
            }
        }
    }
    false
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
    let expired = p
        .payload
        .as_ref()
        .and_then(|x| x.get_text("expires_at"))
        .and_then(ciris_verify_core::cde::Value::as_u64)
        .is_some_and(|e| e < now_ms);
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
        if !invitee_signed(dir, &p.sub, id, r).await {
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
    duty_over_cites(dir, change.group, change.member, &[*acceptance]).await?;
    produce::counted_widening(pen, change, &acceptance.0, role, joined_at_ms)
        .map_err(|e| WideningError::Draft(Box::new(e)))
}

/// **The duty over the rows a widening cites.** A cited row that is no
/// `membership:acceptance` is no part of the duty; an acceptance not held is
/// read through the member's proposals in the room ([`unheld_acceptance`]); a
/// widening that cites no acceptance (a node's seat in an infrastructure
/// community, a recovery widening) names no proposal: the duty is `Ok`.
///
/// # Errors
/// As [`widening_duty`].
pub async fn duty_over_cites<D>(
    dir: &D,
    group: &str,
    member: &str,
    cites: &[RowId],
) -> Result<(), WideningError>
where
    D: FederationDirectory + ?Sized,
{
    let mut proposals = BTreeSet::new();
    for c in cites {
        match proposal_of_acceptance(dir, c).await {
            Ok(Some(p)) => {
                proposals.insert(p);
            }
            Ok(None) => {}
            Err(WideningError::Waiting { .. }) => {
                let Err(e) = unheld_acceptance(dir, group, member, c).await;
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
    duty_over_cites(
        dir,
        &text("group").unwrap_or_default(),
        &text("member").unwrap_or_default(),
        &cites,
    )
    .await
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
