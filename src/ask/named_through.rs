//! v63.1.0 (CC 3.3.6.4) -- **THE ROWS A DEVICE'S REMOVAL NAMES in
//! `refs.trusted_through`**: at most 64, in a fixed order, and every row that
//! does not fit is returned in a list of its own, with its kind. Nothing is
//! dropped without being reported.
//!
//! The order of the places:
//!
//! 1. every key record held for the device key: the ones the person issued
//!    first (a record lasts a year and is renewed, so a person's first key has
//!    several), newest first, then the others by instant, then id. Records
//!    count towards the 64 like every other row. Two records never block a
//!    removal;
//! 2. the bindings of agents and nodes the person keeps (the caller passes
//!    them: a lost device keeps them, a stolen one may not);
//! 3. the newest good rows of each room where the person decides alone (the
//!    only founder, or the only holder of the moderate duty), newest room
//!    first;
//! 4. the newest good rows of every other room, newest room first; the rooms
//!    the person is no longer seated in come last.
//!
//! The binding of the removed device's own node is in no list, and choosing
//! it is refused ([`NamedError::OwnNode`]). A row or a room that could not be
//! read does not stop the removal: it is listed in [`NamedThrough::not_read`]
//! with the reason. Which rooms the person decides in
//! alone is asked of the seat and duty readings ([`super::seats::group_view`],
//! [`super::in_force::duty_holders`]); Persist counts nothing. A good row is a
//! row of the device that states the person as its author and is still in
//! force ([`super::sign_again`]); of a room's good rows the tips are named
//! (none has another good row of the room in its past).

use std::collections::{BTreeMap, BTreeSet};

use super::in_force::{duty_holders, text};
use super::rows::{self, Loaded};
use super::seats::{self, AskError};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::{Key, PRow};

/// The most rows a removal names.
pub const NAMED_MAX: usize = crate::federation::edition2::produce::TRUSTED_THROUGH_MAX;

/// What a named (or left-out) row is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamedKind {
    /// The removed device's key record.
    KeyRecord,
    /// A binding of an agent or a node the person keeps.
    Binding,
    /// A good row of a room where the person decides alone (the room's id).
    AloneRoom(String),
    /// A good row of any other room (the room's id).
    Room(String),
}

/// The answer: what to name, and what did not fit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamedThrough {
    /// At most [`NAMED_MAX`] rows, in the order of the places.
    pub to_name: Vec<(RowId, NamedKind)>,
    /// Every row that did not fit, in the same order.
    pub left_out: Vec<(RowId, NamedKind)>,
    /// The device's key record was not held (nothing is named for it).
    pub no_key_record: bool,
    /// What could not be read, with the reason. The removal goes ahead; the
    /// caller sees what is missing.
    pub not_read: Vec<(NotRead, String)>,
}

/// What could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotRead {
    /// A row that is held but not presentable (or not held in full).
    Row(RowId),
    /// A room whose seat or duty reading did not answer (the room's id).
    Room(String),
}

/// Why no answer.
#[derive(Debug, thiserror::Error)]
pub enum NamedError {
    /// The chosen binding is the removed device's own node's, or the device's
    /// own key.
    #[error("row {0:?} is the binding of the removed device's own node: it is never named")]
    OwnNode(RowId),
    /// The row chosen is not the binding of an agent or a node.
    #[error("row {0:?} is not a binding of an agent or a node")]
    NotABinding(RowId),
    /// The chosen binding is not held.
    #[error("row {0:?} is not held")]
    NotHeld(RowId),
    /// A read failed.
    #[error(transparent)]
    Ask(#[from] AskError),
    /// A directory read failed.
    #[error(transparent)]
    Rows(#[from] rows::Error),
}

fn room_text(r: &PRow) -> Option<String> {
    ["community_id", "family_id", "group"]
        .iter()
        .find_map(|k| text(r, k))
}

/// **THE ROWS TO NAME** when `device` is removed (see the module).
/// `kept_bindings` are the bindings of agents and nodes the person keeps;
/// `own_nodes` the nodes the person confirmed as the device's own.
///
/// # Errors
/// [`NamedError`].
pub async fn trusted_through_for_removal<D>(
    dir: &D,
    person: &Key,
    device: &Key,
    own_nodes: &[Key],
    kept_bindings: &[RowId],
    now_ms: i64,
) -> Result<NamedThrough, NamedError>
where
    D: FederationDirectory + ?Sized,
{
    use crate::federation::edition2::index_reads::RowSelector;
    let mut all: Vec<(RowId, NamedKind)> = Vec::new();
    let mut out = NamedThrough::default();

    // 1. the key record.
    let record_ids = rows::rows_about_in_family(
        dir,
        crate::federation::edition2::emit::KEY_RECORD_FAMILY,
        device,
    )
    .await?;
    // (issued by the person, instant, id)
    let mut held: Vec<(bool, i64, RowId)> = Vec::new();
    for id in record_ids {
        match rows::load_row(dir, &id).await? {
            Loaded::Row(r) => held.push((r.author.as_ref() == Some(person), r.asserted_at_ms, id)),
            _ => out.not_read.push((
                NotRead::Row(id),
                "the key record is held but not presentable".into(),
            )),
        }
    }
    out.no_key_record = held.is_empty();
    held.sort_by_key(|(issued, at, id)| (std::cmp::Reverse(*issued), std::cmp::Reverse(*at), *id));
    all.extend(held.into_iter().map(|(_, _, i)| (i, NamedKind::KeyRecord)));

    // 2. the bindings kept.
    let mut kept: Vec<RowId> = kept_bindings.to_vec();
    kept.sort_unstable();
    kept.dedup();
    for id in kept {
        let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            return Err(NamedError::NotHeld(id));
        };
        if !super::sign_again::is_binding_family(&r.family) {
            return Err(NamedError::NotABinding(id));
        }
        if own_nodes.contains(&r.sub) || &r.sub == device {
            return Err(NamedError::OwnNode(id));
        }
        all.push((id, NamedKind::Binding));
    }

    // 3. and 4. the rooms.
    let signed: Vec<RowId> = rows::select(dir, &RowSelector::Signer(device.clone()))
        .await?
        .into_iter()
        .collect();
    let mut by_room: BTreeMap<String, Vec<PRow>> = BTreeMap::new();
    for id in &signed {
        let r = match rows::load_row(dir, id).await? {
            Loaded::Row(r) => r,
            Loaded::Absent => continue,
            _ => {
                out.not_read.push((
                    NotRead::Row(*id),
                    "a row the device signed is held but not presentable".into(),
                ));
                continue;
            }
        };
        if r.author.as_ref() != Some(person)
            || super::sign_again::is_withdrawal_row(&r)
            || super::sign_again::is_binding_family(&r.family)
        {
            continue;
        }
        let Some(room) = room_text(&r) else { continue };
        if super::sign_again::plain_row_in_force(dir, &r, now_ms).await? {
            by_room.entry(room).or_default().push(*r);
        }
    }
    let mut keys = seats::person_keys(dir, person).await?;
    keys.insert(person.clone());
    let mut rooms: Vec<(i64, String, Vec<RowId>, RoomRead)> = Vec::new();
    for (room, rs) in by_room {
        let ids: BTreeSet<RowId> = rs.iter().map(|r| r.id).collect();
        let named: BTreeSet<RowId> = rs.iter().flat_map(|r| r.names.iter().copied()).collect();
        let below = rows::past(dir, &named).await?;
        let mut tips: Vec<&PRow> = rs
            .iter()
            .filter(|r| ids.contains(&r.id) && !below.contains(&r.id))
            .collect();
        tips.sort_by_key(|b| std::cmp::Reverse((b.asserted_at_ms, b.id)));
        let newest = tips.first().map_or(0, |r| r.asserted_at_ms);
        let read = read_room(dir, &room, person, &keys, &mut out.not_read).await;
        rooms.push((newest, room, tips.iter().map(|r| r.id).collect(), read));
    }
    rooms.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for pass in [RoomRead::Alone, RoomRead::Other, RoomRead::GivenUp] {
        for (_, room, ids, read) in &rooms {
            if *read == pass {
                for id in ids {
                    let k = if pass == RoomRead::Alone {
                        NamedKind::AloneRoom(room.clone())
                    } else {
                        NamedKind::Room(room.clone())
                    };
                    all.push((*id, k));
                }
            }
        }
    }

    // never the same row twice; the first place wins.
    let mut seen: BTreeSet<RowId> = BTreeSet::new();
    for (id, k) in all {
        if !seen.insert(id) {
            continue;
        }
        if out.to_name.len() < NAMED_MAX {
            out.to_name.push((id, k));
        } else {
            out.left_out.push((id, k));
        }
    }
    Ok(out)
}

/// What the seat and duty readings say of a room for the person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoomRead {
    /// The person decides alone: the only founder or the only moderator.
    Alone,
    /// Any other room the person is seated in (or one that could not be read).
    Other,
    /// A room whose roster no longer seats the person.
    GivenUp,
}

/// Read a room: alone, other, or given up. A reading that does not answer
/// puts the room under [`RoomRead::Other`] and into `not_read`.
async fn read_room<D>(
    dir: &D,
    room: &str,
    person: &Key,
    person_keys: &BTreeSet<Key>,
    not_read: &mut Vec<(NotRead, String)>,
) -> RoomRead
where
    D: FederationDirectory + ?Sized,
{
    let Some(gid) = seats::group_id32(room) else {
        not_read.push((NotRead::Room(room.to_owned()), "not a group id".into()));
        return RoomRead::Other;
    };
    let only = |s: &BTreeSet<Key>| !s.is_empty() && s.iter().all(|k| person_keys.contains(k));
    let view = match seats::group_view(dir, &gid).await {
        Ok(v) => v,
        Err(e) => {
            not_read.push((NotRead::Room(room.to_owned()), format!("the room: {e}")));
            return RoomRead::Other;
        }
    };
    if !view.roster.contains(person) && !view.roster.iter().any(|k| person_keys.contains(k)) {
        return RoomRead::GivenUp;
    }
    if only(&view.founders) {
        return RoomRead::Alone;
    }
    match duty_holders(dir, room).await {
        Ok(d) if d.get("moderate").is_some_and(only) => RoomRead::Alone,
        Ok(_) => RoomRead::Other,
        Err(e) => {
            not_read.push((
                NotRead::Room(room.to_owned()),
                format!("the duty holders: {e}"),
            ));
            RoomRead::Other
        }
    }
}
