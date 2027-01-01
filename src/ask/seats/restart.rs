//! A pending counted membership change drafted again over the newest heads,
//! after a voice's room key was removed (`ask::seats`): the row names the
//! removal and the voices' key list entries, and everyone signs again.

use super::{
    concluded_room, counted_cites, fam, group_text, landed_removals, member, names_of, pending_of,
    roster_heads, text_member, AskError, CountedCites, GroupId32, P_MEMBERSHIP, ROLE_CITES,
};
use crate::ask::produce::{
    counted_removal, counted_widening, Change, GroupKind, Pen, RoomVoice, VoiceEntries,
};
use crate::federation::edition2::emit::Draft;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use ciris_verify_core::cde::Value;

/// Why a pending change could not be drafted again.
#[derive(Debug, thiserror::Error)]
pub enum RestartError {
    /// A read of the room failed.
    #[error("{0}")]
    Ask(#[from] AskError),
    /// The row is not a held pending widening or removal of this room whose
    /// past is all held.
    #[error("{0:?} is not a pending change that can be drafted again")]
    NotPending(RowId),
    /// No landed removal of a voice's room key stands that the row's past
    /// lacks: there is nothing to restart over.
    #[error("no landed removal of a voice's room key stands that the row's past lacks")]
    NoRemovedKey,
    /// The room has several newest heads; a counted row names one.
    #[error("the room has several newest heads: {0:?}")]
    SeveralHeads(Vec<RowId>),
    /// The old row's content could not be read.
    #[error("the pending row's content is unreadable: {0}")]
    Unreadable(&'static str),
    /// The draft was refused.
    #[error("{0}")]
    Draft(Box<crate::federation::Error>),
}

/// What [`restart_pending`] answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restarted {
    /// The change, to be signed by every voice anew, the pen's first.
    pub draft: Draft,
    /// v63.12.0 — what a counted row of the room names, as [`counted_cites`] answers it for any
    /// change. The draft names `cites`. Of `left_out` it names nothing, and its voices are read
    /// without what stands there; until now that was not said.
    pub counted: CountedCites,
}

/// **A PENDING CHANGE, DRAFTED AGAIN.** `old` is a held `membership:widening`
/// or `membership:removal` of `room` that has not concluded. The draft is the
/// same change (same leaf, member and, for a widening, acceptance; the stated
/// instants of the old row), over the room's newest head, naming what a
/// counted row of the room names ([`counted_cites`]: the voices' key list
/// entries and the room's resignations) and every landed removal of a voice's
/// room key that the old row's past lacks. Nothing of the old row's signatures
/// is carried over: every voice signs the new row, `pen` first.
///
/// The old row stays what it was: if it concludes after all it counts as it
/// always did. [`pending_of`] leaves it out only once the new row is held.
///
/// # Errors
/// [`RestartError`]: `NotPending` where `old` is not such a row,
/// `NoRemovedKey` where no removal of a voice's room key stands that the old
/// row lacks, `SeveralHeads` where the room has more than one newest head.
pub async fn restart_pending<D>(
    dir: &D,
    room: &GroupId32,
    old: &RowId,
    pen: &Pen,
    voice: RoomVoice<'_>,
    asserted_at_ms: u64,
) -> Result<Restarted, RestartError>
where
    D: FederationDirectory + ?Sized,
{
    let pending = pending_of(dir, room).await?;
    if !pending
        .iter()
        .any(|p| p.row == *old && p.waiting_on.is_empty())
    {
        return Err(RestartError::NotPending(*old));
    }
    let cr = concluded_room(dir, room).await?;
    let row = cr
        .presented()
        .rows()
        .iter()
        .find(|r| r.id == *old && fam(r, P_MEMBERSHIP))
        .ok_or(RestartError::NotPending(*old))?
        .clone();
    let heads = roster_heads(dir, room).await?.heads;
    let [head] = heads.as_slice() else {
        return Err(RestartError::SeveralHeads(heads.clone()));
    };
    let head = *head;
    let roster = cr.roster().clone();
    // The landed removals of a voice's room key the old row's past lacks.
    let removals: Vec<RowId> = cr.read(|_, c| {
        let Some(o) = c.g.idx(old) else {
            return Vec::new();
        };
        landed_removals(c, &roster)
            .into_iter()
            .filter(|&r| r != o && !c.g.in_past(r, o))
            .map(|r| c.g.row(r).id)
            .collect()
    });
    if removals.is_empty() {
        return Err(RestartError::NoRemovedKey);
    }
    // The removals the old row lacks are voices' key list entries: `counted_cites`
    // answers the newest ones, and a removal is one of them or in the past of
    // one.
    let counted = counted_cites(dir, room, &heads).await?;
    let ids: Vec<[u8; 32]> = counted.cites.iter().map(|r| r.0).collect();
    let kind = match text_member(&row, "group_kind").as_deref() {
        Some("community") => GroupKind::Community,
        Some("family") => GroupKind::Family,
        _ => return Err(RestartError::Unreadable("group_kind")),
    };
    let who = text_member(&row, "member").ok_or(RestartError::Unreadable("member"))?;
    let uint = |name: &'static str| -> Result<u64, RestartError> {
        member(&row, name)
            .and_then(Value::as_u64)
            .ok_or(RestartError::Unreadable(name))
    };
    let drafted = |d: Result<Draft, crate::federation::Error>| {
        d.map_err(|e| RestartError::Draft(Box::new(e)))
    };
    let group = group_text(room);
    let entries = VoiceEntries::Cite(&ids);
    let change = |effective_at_ms: u64| Change {
        voice_entries: entries,
        kind,
        group: &group,
        member: &who,
        head: &head.0,
        further_heads: &[],
        effective_at_ms,
        asserted_at_ms,
        voice,
    };
    let draft = match text_member(&row, "dimension").as_deref() {
        Some("membership:widening:v1") => {
            let acceptance = names_of(&row, &[ROLE_CITES])
                .into_iter()
                .find(|id| {
                    cr.presented().rows().iter().any(|r| {
                        r.id == *id
                            && fam(r, P_MEMBERSHIP)
                            && text_member(r, "dimension").as_deref()
                                == Some("membership:acceptance:v1")
                    })
                })
                .ok_or(RestartError::Unreadable("acceptance"))?;
            let role = text_member(&row, "role");
            drafted(counted_widening(
                pen,
                &change(uint("effective_at")?),
                &acceptance.0,
                role.as_deref(),
                uint("joined_at")?,
            ))
        }
        Some("membership:removal:v1") => {
            let through: Vec<[u8; 32]> = names_of(&row, &["trusted_through"])
                .into_iter()
                .map(|r| r.0)
                .collect();
            let reason = member(&row, "reason").and_then(Value::as_u64);
            drafted(counted_removal(
                pen,
                &change(uint("effective_at")?),
                uint("removed_at")?,
                &through,
                reason,
            ))
        }
        _ => Err(RestartError::Unreadable("dimension")),
    }?;
    Ok(Restarted { draft, counted })
}
