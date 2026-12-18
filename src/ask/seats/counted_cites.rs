//! The places of a private room's voices' room keys a counted room row names
//! (`ask::seats`): a second device's vote on a widening, a removal or a record
//! change counts only where its place on its voice's key list is in the past
//! of the row, so the row names those places before anyone signs it.

use super::{
    concluded_room, fam, text_member, voice_roster_heads, AskError, GroupId32, P_KEY_RECORD,
    P_OCCURRENCE, P_OCCURRENCE_REVOCATION,
};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;

/// What [`counted_cites`] answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CountedCites {
    /// The newest landed entry (or entries) of every member voice's key list,
    /// less any the row's own heads already have in their past, in id order:
    /// what a counted row names under `refs.also.cites`
    /// ([`crate::ask::produce::VoiceEntries::Cite`]).
    pub cites: Vec<RowId>,
    /// Rows of a member voice's key list that are held and cannot be read yet
    /// because their own past is not all held. They are not in `cites`, so the
    /// change can still be drafted; ask the voice's holder for what they name.
    pub left_out: Vec<RowId>,
}

/// **The voices' key list entries a counted row of `room` names**, over the
/// row's own `heads` (`refs.head`).
///
/// A private room's members are voices, each with a list of room keys; the
/// newest entry of each list (several where a list has more than one newest
/// entry) is what the Kernel's `Seats::tips` gives over the voice's roster.
/// Only entries that landed count, never an open request, and no stated time is
/// read. An entry that `heads` already have in their past is left out, as is
/// an entry whose own past is not all held ([`CountedCites::left_out`] lists
/// such rows, whichever of the voice's keys signed them).
///
/// A room that lists persons directly (a community or a household) answers an
/// empty list: a person's own device list is placed at `self` and the other
/// members are not given it, so naming it would make the row wait for them.
///
/// # Errors
/// As [`concluded_room`]; [`AskError::Waiting`] naming a head that is not held.
pub async fn counted_cites<D>(
    dir: &D,
    room: &GroupId32,
    heads: &[RowId],
) -> Result<CountedCites, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let cr = concluded_room(dir, room).await?;
    let private = cr
        .presented()
        .rows()
        .iter()
        .find(|r| r.id == cr.room())
        .is_some_and(|f| text_member(f, "membership").as_deref() == Some("private"));
    if !private {
        return Ok(CountedCites::default());
    }
    let voices: Vec<_> = cr
        .roster()
        .iter()
        .filter(|v| !cr.own.contains(*v))
        .cloned()
        .collect();
    let cites = cr
        .read(|seats, c| {
            let mut at: Vec<usize> = Vec::with_capacity(heads.len());
            for h in heads {
                at.push(c.g.idx(h).ok_or(*h)?);
            }
            let mut out = std::collections::BTreeSet::new();
            for voice in &voices {
                for id in voice_roster_heads(seats, c, voice) {
                    let Some(e) = c.g.idx(&id) else { continue };
                    if at.iter().any(|&h| h == e || c.g.in_past(e, h)) {
                        continue;
                    }
                    out.insert(id);
                }
            }
            Ok::<_, RowId>(out.into_iter().collect::<Vec<_>>())
        })
        .map_err(|lacks| AskError::Waiting {
            lacks: vec![lacks],
            not_presentable: Vec::new(),
        })?;
    // Every live key of every member voice, not only the voice's own name: a
    // row of a voice's second room key is a row of that voice. No producer
    // makes such a stalled row today, so no test reaches it.
    let speaking: std::collections::BTreeSet<_> = voices
        .iter()
        .cloned()
        .chain(cr.keys_of().values().flatten().cloned())
        .collect();
    let left_out = cr
        .presented()
        .stalled
        .iter()
        .filter(|st| {
            speaking.contains(&st.row.signer)
                && (fam(&st.row, P_KEY_RECORD)
                    || fam(&st.row, P_OCCURRENCE)
                    || fam(&st.row, P_OCCURRENCE_REVOCATION))
        })
        .map(|st| st.row.id)
        .collect();
    Ok(CountedCites { cites, left_out })
}
