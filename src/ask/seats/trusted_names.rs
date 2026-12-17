//! A change of a device list does not wait for rows it only names as trusted.
//!
//! The rows a removal of a device (`identity:occurrence_revocation`), or a
//! key's end signed by that key itself, names
//! under `refs.trusted_through`, and the rows a window step over that removal
//! cites, are references: the reading does not wait for such a row, and the
//! row is not in the change's past, whether it is held or not. The id stays in
//! the row's `refs`, so the kernel still reads the trusted rows from there; it
//! leaves the row's own `names` (what the reading waits for). Another row that
//! names the id keeps its own name and is judged like any other row.
//!
//! Which rows are list changes is decided in [`is_list_change`], one line.

use super::{
    fam, PRow, RowId, RowSet, P_KEY_REVOCATION, P_OCCURRENCE, P_OCCURRENCE_REVOCATION, P_WINDOW,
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
/// they name only as references, held or not. The `refs` keep every id.
/// Nothing else is changed.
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
    // Every such id leaves the row's names, held or not: an id a list change
    // names only as trusted, or a window step over it only cites, is a
    // reference and not in the row's past even when it is held (the crate's
    // `is_parent_of`, which the presented rows answer through
    // `Row::is_parent`). The reading still reads the id from the row's facts.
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

/// Take out of `set` the rows that are there only because a window step over a
/// list change cites them, and their past. A cited row is a reference (which
/// row of the removed device was its newest): the rooms it was written in are
/// no part of the list, and what is not held of them is not waited for. The
/// cited row itself comes back with no past
/// ([`super::life_signs`]). `roots` are the rows the reading was gathered from.
pub(super) fn leave_out_cited_only(
    set: &mut RowSet,
    roots: &BTreeSet<RowId>,
    asked: &BTreeSet<RowId>,
) {
    let cites = |r: &PRow| is_step_over(set, r) && r.refs.iter().any(|m| m.role == CITES);
    if !set.rows.values().any(cites) {
        return;
    }
    let mut reached: BTreeSet<RowId> = BTreeSet::new();
    let mut todo: Vec<RowId> = roots.iter().chain(asked).copied().collect();
    while let Some(id) = todo.pop() {
        if !reached.insert(id) {
            continue;
        }
        let Some(r) = set.rows.get(&id) else { continue };
        let step = is_step_over(set, r);
        todo.extend(r.names.iter().copied());
        todo.extend(
            r.refs
                .iter()
                .filter(|m| !(step && m.role == CITES))
                .map(|m| m.row),
        );
    }
    set.rows.retain(|i, _| reached.contains(i));
    set.lacks.retain(|i| reached.contains(i));
    set.not_presentable.retain(|(i, _)| reached.contains(i));
    set.objects.retain(|i| reached.contains(i));
}
