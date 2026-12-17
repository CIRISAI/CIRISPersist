//! A change of a device list does not wait for rows it only names as trusted.
//!
//! The rows a removal of a device (`identity:occurrence_revocation`), or a
//! key's end signed by that key itself, names
//! under `refs.trusted_through`, and the rows a window step over that removal
//! cites, are references: the reader that does not hold such a row, or holds it
//! with its past incomplete, does not wait for it. The id stays in the row's
//! `refs`, so the kernel still reads the trusted rows from there; it leaves
//! the row's own `names` (what the reading waits for). Another row that names
//! the id keeps its own name and is judged like any other row.
//!
//! Which rows are list changes is decided in [`is_list_change`], one line.

use super::{
    fam, prune_stalled, PRow, RowId, RowSet, P_KEY_REVOCATION, P_OCCURRENCE,
    P_OCCURRENCE_REVOCATION, P_WINDOW,
};
use std::collections::{BTreeMap, BTreeSet};

const TRUSTED: &str = "trusted_through";
const CITES: &str = "also:cites";

/// A change of a device list: the one place that says which rows these are.
pub(super) fn is_list_change(r: &PRow) -> bool {
    fam(r, P_OCCURRENCE_REVOCATION) || (fam(r, P_KEY_REVOCATION) && ends_itself(r))
}

/// A key's end signed by the key it ends.
fn ends_itself(r: &PRow) -> bool {
    r.voices.iter().any(|v| v.key == r.sub)
}

/// A window step over a list change: it names a list change of the set.
fn is_step_over(set: &RowSet, r: &PRow) -> bool {
    fam(r, P_WINDOW)
        && r.names
            .iter()
            .any(|n| set.rows.get(n).is_some_and(is_list_change))
}

/// The role under which `r` names `id` as a reference only, where it may.
fn reference_role(set: &RowSet, r: &PRow) -> Option<&'static str> {
    if is_list_change(r) {
        Some(TRUSTED)
    } else if is_step_over(set, r) {
        Some(CITES)
    } else {
        None
    }
}

/// Whether the reading must hold `id` before it reads `r`: every id a row
/// names is waited for, except one a change of a device list names only as a
/// reference (and one a window step over it only cites). The one place this
/// is asked.
pub(super) fn must_be_held(set: &RowSet, r: &PRow, id: &RowId) -> bool {
    held_unless(reference_role(set, r), r, id)
}

/// [`must_be_held`] for a row read alone, where no window step over it is in
/// view: only a change of a device list has a reference role.
pub(super) fn must_be_held_alone(r: &PRow, id: &RowId) -> bool {
    held_unless(is_list_change(r).then_some(TRUSTED), r, id)
}

fn held_unless(role: Option<&'static str>, r: &PRow, id: &RowId) -> bool {
    match role {
        None => true,
        Some(role) => {
            !r.refs.iter().any(|m| m.row == *id && m.role == role)
                || r.refs.iter().any(|m| m.row == *id && m.role != role)
        }
    }
}

/// A row of a person's list: an add of a device, a removal of one, or the
/// end of a key (by the key itself, or another's claim of it). One whose past is not all held is left out by itself and
/// reported; it does not hold up the other changes.
pub(super) fn is_list_row(r: &PRow) -> bool {
    fam(r, P_OCCURRENCE) || fam(r, P_OCCURRENCE_REVOCATION) || fam(r, P_KEY_REVOCATION)
}

/// Take out of the `names` of list changes and of the steps over them the ids
/// they name only as references and the reader does not hold, or holds with
/// its past incomplete. The `refs` keep every id. Nothing else is changed.
pub(super) fn strip(set: &mut RowSet) {
    // The candidates: row -> ids it names only under its reference role.
    let mut cand: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
    for (id, r) in &set.rows {
        let Some(role) = reference_role(set, r) else {
            continue;
        };
        let only: BTreeSet<RowId> = r
            .refs
            .iter()
            .filter(|n| n.role == role)
            .map(|n| n.row)
            .filter(|n| !must_be_held(set, r, n))
            .collect();
        if !only.is_empty() {
            cand.insert(*id, only);
        }
    }
    if cand.is_empty() {
        return;
    }
    // Decided per row: a list change that names an id only as trusted gives
    // it up whatever other rows name it; those rows keep their own names and
    // are judged like any other.
    let ids: BTreeSet<RowId> = cand.values().flatten().copied().collect();
    // Which of them the reader cannot read: not held, not presentable, or
    // held with a past that is not all held (read with every reference name
    // taken out, so a removal is not stalled by the rows it trusts).
    let mut probe = set.clone();
    for (rid, c) in &cand {
        if let Some(r) = probe.rows.get_mut(rid) {
            r.names.retain(|n| !(ids.contains(n) && c.contains(n)));
        }
    }
    let stalled: BTreeSet<RowId> = prune_stalled(&mut probe, true)
        .into_iter()
        .map(|s| s.row.id)
        .collect();
    let mut ids = ids;
    let unread = |i: &RowId| {
        set.lacks.contains(i)
            || set.not_presentable.iter().any(|(n, _)| n == i)
            || stalled.contains(i)
    };
    ids.retain(|i| unread(i));
    if ids.is_empty() {
        return;
    }
    for (rid, c) in &cand {
        if let Some(r) = set.rows.get_mut(rid) {
            r.names.retain(|n| !(ids.contains(n) && c.contains(n)));
        }
    }
    // An id nothing names any more is not waited for.
    let named: BTreeSet<RowId> = set
        .rows
        .values()
        .flat_map(|r| r.names.iter().copied())
        .collect();
    set.lacks.retain(|i| !ids.contains(i) || named.contains(i));
    set.not_presentable
        .retain(|(i, _)| !ids.contains(i) || named.contains(i));
}
