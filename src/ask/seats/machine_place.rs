//! v63.11.0 (CC 4.5.4, CC 2.4.1.1; the Constitution's reading of 2026-12-31; Kernel 0.18.0,
//! `seat::machine_seated_in`) -- **a key that a room has seated as a machine's speaks there for
//! itself.**
//!
//! What such a key signs in that room under a person's name is not the person's, though a list of
//! theirs names the key, and whether or not that seat stands any more. In every other room it is
//! read by its place on the list. The Kernel reads this wherever it reads a voice in a room; the
//! author of a room's content it does not read, so the statement door asks here.
//!
//! **It is read from the rows behind the statement** (the names that are its past, CC 2.7.3). Where
//! one of those is not held, a "no" holds for now and is asked again: the row that seated the key
//! can be among them. Nobody but who has the key brings a statement of it to wait: it takes a word
//! that the key signed of itself, and a row that gives it a seat.
//!
//! And it loads no content: of the rows behind an admission only those of the seat law's families,
//! whose voices are proven without asking here. So it cannot come back to the statement it judges,
//! whatever a row of the room names.

use super::{
    fam, founding_candidate, group_id_bytes, is_seat_family, law, membership_leaf, present_all,
    prune_stalled, records_of, rows, say_they_are_persons, seat, text_member, with_concluded,
    AskError, RoomNames, P_MEMBERSHIP, P_ROSTER,
};
use crate::federation::edition2::index_reads::RowSelector;
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::{Key, PRow};
use ciris_verify_core::namespace_match::family_id;
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

/// The most rows behind a statement that are looked at.
const MOST: usize = 1 << 16;

/// What [`is_seated_as_a_machine`] answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MachinePlace {
    /// A row behind the statement seated its key in the room as a machine's.
    Seated,
    /// None did, and all that is behind the statement is held: it stays so.
    No,
    /// None did by what is held, and not all that is behind the statement is.
    NotByWhatIsHeld,
    /// The key says of itself that it is a machine's and a row of the room gives it a seat, and
    /// whether that one is behind the statement cannot be told before these are held.
    Waits(Vec<RowId>),
    /// More than [`MOST`] rows are behind it.
    TooMany,
}

/// Whether the room `group` had seated `key` as a machine's, an agent's or a node's, in the past of
/// a statement. `names`: the rows it names that are its past.
///
/// It has a boxed type of its own, for the rows it reads are proven by the door that asks it.
///
/// # Errors
/// Read failures.
pub(crate) fn is_seated_as_a_machine<'a, D>(
    dir: &'a D,
    group: &'a str,
    names: &'a [RowId],
    key: &'a Key,
) -> Pin<Box<dyn Future<Output = Result<MachinePlace, AskError>> + Send + 'a>>
where
    D: FederationDirectory + ?Sized,
{
    Box::pin(place_of(dir, group, names, key))
}

async fn place_of<D>(
    dir: &D,
    group: &str,
    names: &[RowId],
    key: &Key,
) -> Result<MachinePlace, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(gid) = group_id_bytes(group) else {
        return Ok(MachinePlace::No);
    };
    let behind = rows::select(dir, &RowSelector::Past(names.to_vec())).await?;
    if behind.len() > MOST {
        return Ok(MachinePlace::TooMany);
    }
    let all: Vec<RowId> = behind.iter().copied().collect();
    let held = dir.edition2_row_heads(&all).await?;
    let lacks: Vec<RowId> = all.into_iter().filter(|i| !held.contains_key(i)).collect();
    let none = || {
        if lacks.is_empty() {
            MachinePlace::No
        } else {
            MachinePlace::NotByWhatIsHeld
        }
    };
    if !says_it_is_a_machines(dir, key).await? {
        return Ok(none());
    }
    let gid = declared(dir, gid).await?;
    let seats = rows_that_seat(dir, &gid, key).await?;
    if seats.is_empty() {
        return Ok(none());
    }
    for seat in seats.iter().filter(|s| behind.contains(*s)) {
        if seats_a_machine(dir, &gid, seat, key).await? {
            return Ok(MachinePlace::Seated);
        }
    }
    Ok(if lacks.is_empty() {
        MachinePlace::No
    } else {
        MachinePlace::Waits(lacks)
    })
}

/// Whether `key` has said of itself that it is a machine's, in a record of its own or in an owner
/// binding that it signed. No room seats it as one without that, and of nearly every key there is
/// none. Nobody else can say it.
async fn says_it_is_a_machines<D>(dir: &D, key: &Key) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let word = |k: &super::KeyRec| k.own && super::says_a_machine(k);
    if records_of(dir, key).await?.iter().any(word) {
        return Ok(true);
    }
    let bound = family_id(crate::ask::audience::OWNERSHIP_PREFIX);
    for id in rows::rows_about_in_family(dir, &bound, key).await? {
        if let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? {
            if r.signer == *key || r.voices.iter().any(|v| v.key == *key) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The group id that the founding record declares, where a row calls the room by that record's
/// digest: membership rows are found by what they declare.
async fn declared<D>(dir: &D, gid: RowId) -> Result<RowId, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let named = match rows::load_row(dir, &gid).await? {
        rows::Loaded::Row(r) if fam(&r, P_ROSTER) => text_member(&r, "group"),
        _ => None,
    };
    Ok(named.and_then(|g| group_id_bytes(&g)).unwrap_or(gid))
}

/// The rows of the room that can have seated `key` there: an admission of it, and a roster record
/// that lists it.
async fn rows_that_seat<D>(dir: &D, gid: &RowId, key: &Key) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut seats: Vec<RowId> = Vec::new();
    let about = rows::rows_about_in_family(dir, &family_id(P_MEMBERSHIP), key).await?;
    for id in rows::select(dir, &RowSelector::RoomRoster(gid.0)).await? {
        let rows::Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let admits = about.contains(&id) && membership_leaf(&r).as_deref() == Some("widening");
        if admits || (fam(&r, P_ROSTER) && lists(&r, key)) {
            seats.push(id);
        }
    }
    Ok(seats)
}

/// Whether the roster row `r` lists `key`.
fn lists(r: &PRow, key: &Key) -> bool {
    let mut named = BTreeSet::new();
    if let Some(p) = &r.payload {
        super::named_keys(p, &mut named);
    }
    named.contains(key)
}

/// Whether the row `seat` seats `key` in the room as a machine's: read over that row and the rows of
/// the seat law behind it, and beside them what the room's own reading has beside a row's past. That
/// is what the key says of itself, for an admission that names none of it, and the lists by which a
/// second device votes for its person.
async fn seats_a_machine<D>(dir: &D, gid: &RowId, at: &RowId, key: &Key) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let behind = rows::select(dir, &RowSelector::Past(vec![*at])).await?;
    if behind.len() > MOST {
        return Ok(false);
    }
    let behind: Vec<RowId> = behind.into_iter().collect();
    let heads = dir.edition2_row_heads(&behind).await?;
    // one that is not held leaves out what stands on it, whatever it is
    let of_the_lane = |i: &RowId| heads.get(i).is_none_or(|h| is_seat_family(&h.family));
    let mut lane: BTreeSet<RowId> = behind.iter().copied().filter(of_the_lane).collect();
    let there = rows::RowSet::gather(dir, &lane.iter().copied().collect::<Vec<_>>()).await?;
    let signers = there.rows.values().flat_map(|r| {
        let voices = r.voices.iter().map(|v| v.key.clone());
        voices.chain([r.signer.clone()])
    });
    for k in signers.chain([key.clone()]).collect::<BTreeSet<Key>>() {
        lane.extend(rows::select(dir, &RowSelector::LaneRows(k)).await?);
    }
    let mut set = rows::RowSet::gather(dir, &lane.into_iter().collect::<Vec<_>>()).await?;
    let law = law()?;
    let mut founding = set.rows.iter().filter(|(_, r)| {
        fam(r, P_ROSTER) && text_member(r, "group").and_then(|g| group_id_bytes(&g)) == Some(*gid)
    });
    let here = founding
        .next()
        .map_or_else(|| (*gid, None), |(i, r)| (*i, Some(r)));
    let mut here = RoomNames::of_founding(&here.0, here.1);
    here.persons = say_they_are_persons(&set.rows);
    // as a room's reading does: a signed object that a row names is no row, and is read elsewhere
    let objects = std::mem::take(&mut set.objects);
    for r in set.rows.values_mut() {
        r.names.retain(|n| !objects.contains(n));
        r.refs.retain(|n| !objects.contains(&n.row));
    }
    prune_stalled(&mut set, false);
    let (rows, _) = present_all(&set.rows, law, &BTreeSet::new(), &here)?;
    Ok(with_concluded(&rows, law, |c, spec| {
        let there: Vec<&PRow> = c.cs().iter().map(|&i| c.g.row(i)).collect();
        let founding = there.iter().copied();
        let founding = founding.filter(|r| founding_candidate(r, gid));
        match seat::group_of(founding, gid) {
            Ok(Some(room)) => seat::machine_seated_in(&there, law, spec, &room, key),
            _ => false,
        }
    }))
}
