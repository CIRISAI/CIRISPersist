//! What a counted room row names under `refs.also.cites` (`ask::seats`).
//!
//! - The places of a private room's voices' room keys: a second device's vote
//!   on a widening, a removal or a record change counts only where its place
//!   on its voice's key list is in the past of the row, so the row names those
//!   places before anyone signs it.
//! - The resignations held for the room, in every room (CC 3.3.4): "A
//!   counted widening, removal or roster version names in `refs.also.cites`
//!   every resignation its signers hold. From that row on, the resigner is
//!   out of the members that are counted."

use super::behind::{behind, Walk};
use super::{
    concluded_room, fam, find_room, group_id32, membership_leaf, room_of_row, rows, text_member,
    voice_roster_heads, AskError, GroupId32, Reader, RoomNames, P_KEY_RECORD, P_MEMBERSHIP,
    P_OCCURRENCE, P_OCCURRENCE_REVOCATION,
};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::{Key, PRow};
use std::collections::BTreeSet;

/// What [`counted_cites`] answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CountedCites {
    /// What a counted row names under `refs.also.cites`
    /// ([`crate::ask::produce::VoiceEntries::Cite`]), in id order, less any
    /// row the counted row's own heads already have in their past:
    ///
    /// - in a private room, the newest landed entry (or entries) of every
    ///   member voice's key list;
    /// - in every room, each resignation of the room that concluded (v63.4.0;
    ///   CC 3.3.4).
    pub cites: Vec<RowId>,
    /// Rows that are held and cannot be read yet because their own past is not
    /// all held: of a member voice's key list, and resignations of the room.
    /// They are not in `cites`, so the change can still be drafted; ask the
    /// signer's holder for what they name. Since v63.11.0 also one that can be
    /// read here and stands on a row that the other members are never given,
    /// or that whoever is let in later may not find any more, for it goes
    /// whole when it is withdrawn (a small file, a setting): a row that named
    /// it would wait for them for good. Who left by such a row is counted on,
    /// until the room's count removes them.
    pub left_out: Vec<RowId>,
    /// v63.11.0 — of `cites`, the resignations that stand on the list of
    /// devices of whoever left, or that another device of theirs signed. That
    /// list stays placed at `self`: the members
    /// are owed it, and get it from that person's own nodes alone (CC
    /// 3.3.6.4). A member who has not got it reads the row that names these
    /// once one of those nodes is in reach. Where that does not come, draft
    /// the change without them.
    pub on_a_list: Vec<RowId>,
}

/// Is `row` a `membership:resignation` of `room`?
fn resignation_of(row: &PRow, room: &GroupId32) -> bool {
    fam(row, P_MEMBERSHIP)
        && membership_leaf(row).as_deref() == Some("resignation")
        && text_member(row, "group").and_then(|g| group_id32(&g)) == Some(*room)
}

/// **The rows a counted row of `room` names under `refs.also.cites`**, over
/// the row's own `heads` (`refs.head`).
///
/// **Key list entries.** A private room's members are voices, each with a
/// list of room keys; the newest entry of each list (several where a list has
/// more than one newest entry) is what the Kernel's `Seats::tips` gives over
/// the voice's roster. Only entries that landed count, never an open request,
/// and no stated time is read. An entry whose own past is not all held is
/// left out ([`CountedCites::left_out`] lists such rows, whichever of the
/// voice's keys signed them). A room that lists persons directly (a community
/// or a household) names no key list entry: a person's own device list is
/// placed at `self`, and the other members get it from that person's nodes
/// alone (CC 3.3.6.4).
///
/// **Resignations** (v63.4.0; CC 3.3.4), in every room. A resignation is no
/// head, so no later row has it in its past until a counted row names it;
/// until then its signer is still among the members a count is taken over.
/// Each held resignation of the room that concluded is named. One that
/// concluded nothing ends no stay and is not named; one whose own past is not
/// all held is in [`CountedCites::left_out`].
///
/// A row that `heads` already have in their past is left out, so a
/// resignation is named by the first counted row drafted after it and by no
/// later one.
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
    let private = cr.is_private();
    let voices: Vec<_> = if private {
        cr.roster()
            .iter()
            .filter(|v| !cr.own.contains(*v))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let resignations: Vec<RowId> = cr
        .presented()
        .rows()
        .iter()
        .filter(|r| resignation_of(r, room))
        .map(|r| r.id)
        .collect();
    let cites = cr
        .read(|seats, c| {
            let mut at: Vec<usize> = Vec::with_capacity(heads.len());
            for h in heads {
                at.push(c.g.idx(h).ok_or(*h)?);
            }
            let behind_heads = |e: usize| at.iter().any(|&h| h == e || c.g.in_past(e, h));
            let mut out = std::collections::BTreeSet::new();
            for voice in &voices {
                for id in voice_roster_heads(seats, c, voice) {
                    let Some(e) = c.g.idx(&id) else { continue };
                    if behind_heads(e) {
                        continue;
                    }
                    out.insert(id);
                }
            }
            for id in &resignations {
                let Some(e) = c.g.idx(id) else { continue };
                if c.concluded(e) && !behind_heads(e) {
                    out.insert(*id);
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
            resignation_of(&st.row, room)
                || (private
                    && speaking.contains(&st.row.signer)
                    && (fam(&st.row, P_KEY_RECORD)
                        || fam(&st.row, P_OCCURRENCE)
                        || fam(&st.row, P_OCCURRENCE_REVOCATION)))
        })
        .map(|st| st.row.id);
    let mut left_out: Vec<RowId> = left_out.collect();
    let mut named = given_to_the_room(dir, room, heads, cites, By::ACountedRow).await?;
    left_out.append(&mut named.left_out);
    Ok(CountedCites { left_out, ..named })
}

/// The most rows behind a named one that are looked at.
const BEHIND_A_CITE: usize = 4096;

/// v63.11.0 — **of `ids`, those that every member of `room` is given with all that stands behind
/// them**, and the others: everything there is placed in that room or in the Commons, or on a list
/// of devices that the members are owed, but for what is behind `heads` already. A row that names
/// one of the others waits wherever that is not held. So whoever signs such a row, and hands what it
/// names to one node alone, would have that node stall the room for everybody else.
///
/// A counted row is behind everything that comes after it, for everybody who is ever let in. So it
/// names nothing that stands on a row which goes whole when it is withdrawn.
///
/// # Errors
/// Read failures.
pub(crate) async fn given_to_the_room<D>(
    dir: &D,
    room: &GroupId32,
    heads: &[RowId],
    ids: Vec<RowId>,
    by: By,
) -> Result<CountedCites, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = CountedCites::default();
    if ids.is_empty() {
        return Ok(out);
    }
    let of_the_room = ForTheRoom::of(dir, room, heads, by).await?;
    for id in ids {
        match of_the_room.placed_elsewhere(dir, &id).await? {
            Some(others) if others.is_empty() => {
                // what another device of a person signed is theirs by their list
                if of_the_room.here.open && is_by_another_key(dir, &id).await? {
                    out.on_a_list.push(id);
                }
                out.cites.push(id);
            }
            Some(others) if are_owed(dir, &id, &others).await? => {
                out.cites.push(id);
                out.on_a_list.push(id);
            }
            _ => out.left_out.push(id),
        }
    }
    Ok(out)
}

/// v63.11.0 (CC 2.6.1.11) — whether the row `id` and all that stands behind it is placed in `room` or
/// in the Commons, but for what is behind `heads` already: no member has to ask anybody for it.
///
/// # Errors
/// Read failures.
pub(crate) async fn is_placed_for_the_room<D>(
    dir: &D,
    room: &GroupId32,
    heads: &[RowId],
    id: &RowId,
) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let of_the_room = ForTheRoom::of(dir, room, heads, By::ACountedRow).await?;
    let others = of_the_room.placed_elsewhere(dir, id).await?;
    Ok(others.is_some_and(|o| o.is_empty()))
}

/// What kind of row names another ([`given_to_the_room`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum By {
    /// A counted row, or one that a counted row names.
    ACountedRow,
    /// A report. Nothing waits for it but what is said of it.
    AReport,
}

/// What a member of a room is given with the room.
struct ForTheRoom {
    here: RoomNames,
    by: By,
    /// What is behind the heads that are asked about.
    known: BTreeSet<RowId>,
}

impl ForTheRoom {
    async fn of<D>(dir: &D, room: &GroupId32, heads: &[RowId], by: By) -> Result<Self, AskError>
    where
        D: FederationDirectory + ?Sized,
    {
        let founding = find_room(dir, room).await?;
        let row = match rows::load_row(dir, &founding).await? {
            rows::Loaded::Row(r) => Some(r),
            _ => None,
        };
        let known = behind(dir, heads, &Walk::all(usize::MAX), |_| ()).await?;
        Ok(Self {
            here: RoomNames::of_founding(&founding, row.as_deref()),
            by,
            known: known.map(|k| k.ids()).unwrap_or_default(),
        })
    }

    /// Of `id` and the rows behind it, those that are placed neither in the room nor in the Commons.
    /// `None` where one of them is not here as a row, or has gone, or may go, or they are more than
    /// [`BEHIND_A_CITE`].
    async fn placed_elsewhere<D>(
        &self,
        dir: &D,
        id: &RowId,
    ) -> Result<Option<BTreeSet<RowId>>, AskError>
    where
        D: FederationDirectory + ?Sized,
    {
        let is_given = |r: &PRow| match text_member(r, "cohort_scope").as_deref() {
            Some("federation" | "species" | "biosphere") => true,
            Some("self") => false,
            _ => room_of_row(r).is_some_and(|g| self.here.names.contains(&g)),
        };
        let may_go = |r: &PRow| self.by == By::ACountedRow && crate::ask::takedown::goes_whole(r);
        let walk = Walk {
            less: &|i| self.known.contains(i),
            most: BEHIND_A_CITE,
            to_a_gap: true,
        };
        let behind = behind(dir, &[*id], &walk, PRow::clone).await?;
        let whole = behind.filter(|b| b.lacks.is_empty() && b.gone.is_empty());
        let whole = whole.filter(|b| b.objects.is_empty());
        let whole = whole.filter(|b| !b.rows.values().any(may_go));
        Ok(whole.map(|b| {
            let others = b.rows.iter().filter(|(_, r)| !is_given(r));
            others.map(|(i, _)| *i).collect()
        }))
    }
}

/// Whether the row `id` is signed by another key than the one that its author is named by.
async fn is_by_another_key<D>(dir: &D, id: &RowId) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(match rows::load_row(dir, id).await? {
        rows::Loaded::Row(r) => r.author.as_ref().is_some_and(|a| *a != r.signer),
        _ => false,
    })
}

/// Whether whoever may receive the row `id` is owed every one of `rows`, as rows of the list of
/// devices of the person who signed it (CC 3.3.6.4; the Kernel's `seat::device_list_owed`). That
/// list stays placed at `self`, and the members' nodes ask that person's for it.
async fn are_owed<D>(dir: &D, id: &RowId, rows: &BTreeSet<RowId>) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let rows::Loaded::Row(r) = rows::load_row(dir, id).await? else {
        return Ok(false);
    };
    let Some(person) = r.author else {
        return Ok(false);
    };
    let read = async {
        // the keys that were ever on the list: a removal is read with the key it removed
        let devices = super::devices_of(dir, &person, true, Reader::Everyone).await?;
        let keys: Vec<Key> = devices.into_iter().map(|d| d.key).collect();
        let keys: Vec<Key> = std::iter::once(person.clone()).chain(keys).collect();
        super::device_list_owed(dir, &person, &keys, id).await
    };
    match read.await {
        Ok((owed, _)) => Ok(rows.iter().all(|i| owed.contains(i))),
        Err(e) if crate::ask::key_grants::is_storage_failure(&e) => Err(e),
        // not whole here either
        Err(_) => Ok(false),
    }
}

/// v63.11.0 — **the resignations of `room` that a row made at its newest heads names**, a report
/// as well as a counted one: each that concluded and is not behind those heads, and those that it
/// cannot name ([`counted_cites`]).
///
/// # Errors
/// As [`counted_cites`].
pub(crate) async fn resignations_to_name<D>(
    dir: &D,
    room: &GroupId32,
) -> Result<CountedCites, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let heads = super::roster_heads(dir, room).await?.heads;
    let all = counted_cites(dir, room, &heads).await?;
    let mut theirs = CountedCites::default();
    for (ids, into) in [
        (all.cites, &mut theirs.cites),
        (all.left_out, &mut theirs.left_out),
        (all.on_a_list, &mut theirs.on_a_list),
    ] {
        for id in ids {
            if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? {
                if resignation_of(&r, room) {
                    into.push(id);
                }
            }
        }
    }
    Ok(theirs)
}

/// v63.7.0 (CC 3.1.3.2; CIRISPersist#1381) — **what a row that keeps content of
/// `member` cites beside the end it adds to**
/// ([`crate::ask::produce::Keeps::voice_entries`]): [`counted_cites`], without
/// any resignation of that member. A `membership:keeps` row that cites two ends
/// of its member concludes nothing; other members' ends belong in its past, since
/// whoever has left is no longer counted for it.
///
/// The member is compared as a person: a resignation signed by another key of
/// theirs is theirs.
///
/// # Errors
/// As [`counted_cites`] and [`super::person_keys`].
pub async fn keeps_cites<D>(
    dir: &D,
    room: &GroupId32,
    heads: &[RowId],
    member: &Key,
) -> Result<CountedCites, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut keys = super::person_keys_in(dir, member, Some(&super::group_text(room))).await?;
    keys.insert(member.clone());
    let mut out = counted_cites(dir, room, heads).await?;
    let mut others = Vec::with_capacity(out.cites.len());
    for id in out.cites {
        let theirs = match rows::load_row(dir, &id).await? {
            rows::Loaded::Row(r) => {
                resignation_of(&r, room)
                    && (keys.contains(&r.signer)
                        || text_member(&r, "member").is_some_and(|m| keys.contains(&m)))
            }
            _ => false,
        };
        if !theirs {
            others.push(id);
        }
    }
    out.on_a_list.retain(|i| others.contains(i));
    out.cites = others;
    Ok(out)
}
