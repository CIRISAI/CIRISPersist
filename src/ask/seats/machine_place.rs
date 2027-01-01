//! v63.11.0 (CC 4.5.4, CC 2.4.1.1; the Constitution's reading of 2026-12-31; Kernel 0.18.0,
//! `seat::machine_seated_in`) -- **a key that a room has seated as a machine's speaks there for
//! itself.**
//!
//! What such a key signs in that room under a person's name is not the person's, though a list of
//! theirs names the key, and whether or not that seat stands any more. In every other room it is
//! read by its place on the list. The Kernel reads this wherever it reads a voice in a room; the
//! author of a room's content it does not read, so the statement door asks here.
//!
//! **It is read from the rows behind the statement** (the names that are its past, CC 2.7.3). A "no"
//! stays where none of them gives the key a place there and all of them are held, or where the
//! place is a person's by the key's own word. Else it holds for now and is asked again: the row
//! that seats the key can still come, or be decided by a voice that comes. Nobody but who has the
//! key brings a statement of it to wait: it takes a word that the key signed of itself, and a row
//! that gives it a seat.
//!
//! And it loads no content: of the rows behind an admission only those of the seat law's families,
//! whose voices are proven without asking here. So it cannot come back to the statement it judges,
//! whatever a row of the room names.

use super::behind::{all_behind_is_held, behind, Walk};
use super::{
    find_room, group_id_bytes, is_seat_family, keys_of_row, law, membership_leaf, present_all,
    prune_stalled, records_of, room_of_row, rows, say_they_are_persons, seat, strip_build_cites,
    trusted_names, with_concluded, AskError, Obj, RoomNames, P_MEMBERSHIP, P_OBJECTION, P_WINDOW,
};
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
    /// None did, and it stays so.
    No,
    /// None did by what is held, and a row that comes can still say that one did.
    NotByWhatIsHeld,
    /// The key says of itself that it is a machine's and a row of the room gives it a seat, and
    /// whether that one is behind the statement, or counts, cannot be told yet: these are not held,
    /// or not decided.
    Waits(Vec<RowId>),
    /// More than [`MOST`] rows are behind it, and the key is a machine's by its own word.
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
    // A statement calls the room by the id that its founding record declares, or by that record's
    // digest.
    let founding = match find_room(dir, &gid.0).await {
        Ok(f) => f,
        Err(e) if crate::ask::key_grants::is_storage_failure(&e) => return Err(e),
        // it is behind every row of the room, and is not held, or not one
        Err(_) => return Ok(MachinePlace::NotByWhatIsHeld),
    };
    let rows::Loaded::Row(founding) = rows::load_row(dir, &founding).await? else {
        return Ok(MachinePlace::NotByWhatIsHeld);
    };
    let seats = rows_that_may_seat(dir, &founding, key).await?;
    if seats.is_empty() {
        // So it is of nearly every key, and nothing else is read for it.
        let whole = all_behind_is_held(dir, names, MOST).await?;
        return Ok(if whole {
            MachinePlace::No
        } else {
            MachinePlace::NotByWhatIsHeld
        });
    }
    let said = says_it_is_a_machines(dir, key).await?;
    let Some(behind) = behind(dir, names, &Walk::all(MOST), |_| ()).await? else {
        return Ok(if said {
            MachinePlace::TooMany
        } else {
            MachinePlace::NotByWhatIsHeld
        });
    };
    let mut open: Vec<RowId> = behind.lacks.iter().copied().collect();
    let mut for_good = true;
    for seat in seats.iter().filter(|s| behind.has(s)) {
        match place_given_by(dir, &founding, seat, key).await? {
            Given::AMachines => return Ok(MachinePlace::Seated),
            Given::APersons => {}
            Given::NoWordYet => for_good = false,
            Given::NotDecided => open.push(*seat),
        }
    }
    Ok(match (open.is_empty(), said) {
        (true, _) if for_good => MachinePlace::No,
        (false, true) => MachinePlace::Waits(open),
        _ => MachinePlace::NotByWhatIsHeld,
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

/// The rows held that can seat `key` in the room that `founding` founds: an admission of it, and that
/// record where it lists the key. An admission that cannot be read yet can be one of this room.
async fn rows_that_may_seat<D>(dir: &D, founding: &PRow, key: &Key) -> Result<Vec<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let here = RoomNames::of_founding(&founding.id, Some(founding));
    let mut seats: Vec<RowId> = Vec::new();
    for id in rows::rows_about_in_family(dir, &family_id(P_MEMBERSHIP), key).await? {
        let may = match rows::load_row(dir, &id).await? {
            rows::Loaded::Row(r) => {
                let is_here = room_of_row(&r).is_some_and(|g| here.names.contains(&g));
                is_here && membership_leaf(&r).as_deref() == Some("widening")
            }
            _ => true,
        };
        if may {
            seats.push(id);
        }
    }
    if lists(founding, key) {
        seats.push(founding.id);
    }
    Ok(seats)
}

/// Whether the founding record `r` lists `key`.
fn lists(r: &PRow, key: &Key) -> bool {
    let mut named = BTreeSet::new();
    if let Some(p) = &r.payload {
        super::named_keys(p, &mut named);
    }
    named.contains(key)
}

/// The place that one row gives a key ([`place_given_by`]).
enum Given {
    /// A machine's.
    AMachines,
    /// Not a machine's, by a word of the key's own: no later word changes that.
    APersons,
    /// Not a machine's, and nothing that the key says of itself is held: a word that comes can make
    /// it one, where the row names none (`Place::is_an_agents`).
    NoWordYet,
    /// The row counts for nothing here yet.
    NotDecided,
}

/// The place that the row `at` gives `key` in the room: read over that row and the rows of the seat
/// law behind it, and beside them what the room's own reading has beside a row's past. That is what
/// the key says of itself, for an admission that names none of it, and the lists by which a second
/// device votes for its person.
async fn place_given_by<D>(
    dir: &D,
    founding: &PRow,
    at: &RowId,
    key: &Key,
) -> Result<Given, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(mut ids) = of_the_seat_law(dir, vec![*at]).await? else {
        return Ok(Given::NotDecided);
    };
    let there = rows::RowSet::gather(dir, &ids.iter().copied().collect::<Vec<_>>()).await?;
    let mut keys = BTreeSet::from([key.clone()]);
    for r in there.rows.values() {
        keys_of_row(r, &mut keys);
        // whoever signs with a second device alone is named by no key of these rows
        keys.extend(r.voices.iter().map(|v| v.iss.clone()));
    }
    let keys: Vec<Key> = keys.into_iter().collect();
    let mut lists = rows::key_lane(dir, &keys).await?;
    // a change of a list stands by the answers to it and by its landing, and those lie below it
    let steps = BTreeSet::from([family_id(P_WINDOW), family_id(P_OBJECTION)]);
    lists.extend(rows::over_in(dir, &lists, &steps).await?);
    let roots: BTreeSet<RowId> = ids.iter().chain(&lists).copied().collect();
    let Some(lists) = of_the_seat_law(dir, lists.into_iter().collect()).await? else {
        return Ok(Given::NotDecided);
    };
    ids.extend(lists);
    let mut set = rows::RowSet::gather(dir, &ids.into_iter().collect::<Vec<_>>()).await?;
    // none of these holds up a list, as in the room's own reading
    strip_build_cites(&mut set, &roots);
    trusted_names::strip(&mut set);
    trusted_names::leave_out_cited_only(&mut set, &roots, &BTreeSet::from([*at]));
    let law = law()?;
    let mut here = RoomNames::of_founding(&founding.id, Some(founding));
    here.persons = say_they_are_persons(&set.rows);
    // as a room's reading does: a signed object that a row names is no row, and is read elsewhere
    let objects = std::mem::take(&mut set.objects);
    for r in set.rows.values_mut() {
        r.names.retain(|n| !objects.contains(n));
        r.refs.retain(|n| !objects.contains(&n.row));
    }
    prune_stalled(&mut set, false);
    let (rows, _) = present_all(&set.rows, law, &BTreeSet::new(), &here)?;
    let of_a_person = here.persons.contains(key);
    Ok(with_concluded(&rows, law, |c, spec| {
        if !c.concluded_id(at) {
            return Given::NotDecided;
        }
        let there: Vec<&PRow> = c.cs().iter().map(|&i| c.g.row(i)).collect();
        let room = Obj::Row(founding.id);
        if seat::machine_seated_in(&there, law, spec, &room, key) {
            Given::AMachines
        } else if of_a_person {
            Given::APersons
        } else {
            Given::NoWordYet
        }
    }))
}

/// Of the rows behind `ids` those of the seat law's families, and those that are not held: they
/// leave out what stands on them, whatever they are. `None` for more than [`MOST`].
async fn of_the_seat_law<D>(dir: &D, ids: Vec<RowId>) -> Result<Option<BTreeSet<RowId>>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let of_it = |r: &PRow| is_seat_family(&r.family);
    let Some(behind) = behind(dir, &ids, &Walk::all(MOST), of_it).await? else {
        return Ok(None);
    };
    let held = behind.rows.iter().chain(&behind.gone);
    let of_it = held.filter(|(_, of_it)| **of_it).map(|(i, _)| *i);
    Ok(Some(of_it.chain(behind.lacks.iter().copied()).collect()))
}
