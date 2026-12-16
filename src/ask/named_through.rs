//! v63.1.0 (CC 3.3.6.4) -- **THE ROWS A DEVICE'S REMOVAL NAMES in
//! `refs.trusted_through`**: at most 64, in a fixed order, and every row that
//! does not fit is returned in a list of its own, with its kind. Nothing is
//! dropped without being reported.
//!
//! The order of the places:
//!
//! 1. the removed device's own key record: the one held for the device key
//!    when the request is made (where several are held for the key, the one
//!    the person issued; more than one of those is [`NamedError::TwoRecords`]);
//! 2. the bindings of agents and nodes the person keeps (the caller passes
//!    them: a lost device keeps them, a stolen one may not);
//! 3. the newest good rows of each room where the person decides alone (the
//!    only founder, or the only holder of the moderate duty), newest room
//!    first;
//! 4. the newest good rows of every other room, newest room first.
//!
//! The binding of the removed device's own node is in no list, and choosing
//! it is refused ([`NamedError::OwnNode`]). Which rooms the person decides in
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
    /// More than one key record held for the device key is issued by the
    /// person: the caller chooses.
    #[error("{0:?}: more than one key record issued by the person is held for the device key")]
    TwoRecords(Vec<RowId>),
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
    let mut held: Vec<(RowId, bool)> = Vec::new();
    for id in record_ids {
        if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
            held.push((id, r.author.as_ref() == Some(person)));
        }
    }
    let issued: Vec<RowId> = held.iter().filter(|(_, p)| *p).map(|(i, _)| *i).collect();
    match (held.len(), issued.len()) {
        (0, _) => out.no_key_record = true,
        (_, 0) if held.len() > 1 => {
            // several held, none issued by the person: all are named, in id order.
            let mut ids: Vec<RowId> = held.iter().map(|(i, _)| *i).collect();
            ids.sort_unstable();
            all.extend(ids.into_iter().map(|i| (i, NamedKind::KeyRecord)));
        }
        (_, 0) => all.push((held[0].0, NamedKind::KeyRecord)),
        (_, 1) => all.push((issued[0], NamedKind::KeyRecord)),
        _ => return Err(NamedError::TwoRecords(issued)),
    }

    // 2. the bindings kept.
    let mut kept: Vec<RowId> = kept_bindings.to_vec();
    kept.sort_unstable();
    kept.dedup();
    for id in kept {
        let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            return Err(NamedError::NotABinding(id));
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
        let Loaded::Row(r) = rows::load_row(dir, id).await? else {
            continue;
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
    let mut rooms: Vec<(i64, String, Vec<RowId>, bool)> = Vec::new();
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
        let alone = decides_alone(dir, &room, &keys).await;
        rooms.push((newest, room, tips.iter().map(|r| r.id).collect(), alone));
    }
    rooms.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for pass_alone in [true, false] {
        for (_, room, ids, alone) in &rooms {
            if *alone == pass_alone {
                for id in ids {
                    let k = if *alone {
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

/// Does the person decide alone in the room: the only founder, or the only
/// holder of the moderate duty, as the seat readings say. A room the readings
/// cannot answer is read as a room the person does not decide alone in.
async fn decides_alone<D>(dir: &D, room: &str, person_keys: &BTreeSet<Key>) -> bool
where
    D: FederationDirectory + ?Sized,
{
    let Some(gid) = seats::group_id32(room) else {
        return false;
    };
    let only = |s: &BTreeSet<Key>| !s.is_empty() && s.iter().all(|k| person_keys.contains(k));
    if let Ok(v) = seats::group_view(dir, &gid).await {
        if only(&v.founders) {
            return true;
        }
    }
    if let Ok(d) = duty_holders(dir, room).await {
        if d.get("moderate").is_some_and(only) {
            return true;
        }
    }
    false
}
