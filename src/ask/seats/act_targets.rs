//! A gap behind the content an act is about is no gap of the act (CC 2.7.3:
//! "a withdrawal, a flag or a takedown of content concludes though a row that
//! content names is not held").
//!
//! The act waits for the content row itself. What that row names (the message it
//! answers, the head it was written at) is its own past and not the act's: a
//! member let into a room later never holds the message a reply answers, and a
//! report of the reply is read all the same. A row that names the content row
//! for another reason still has its whole past.

use super::{fam, PRow, RowId, RowSet, P_CONTENT_CLASS, P_TAKEDOWN, ROLE_CITES, ROLE_TARGET};
use crate::federation::edition2::room_content::ROOM_CONTENT;
use std::collections::{BTreeMap, BTreeSet};

/// The rows `r` is an act on, where they are content: a flag's item, the target
/// of a takedown or of a withdrawal. Whether each is a content row is its own
/// family's to say ([`is_content`]).
pub(super) fn targets(r: &PRow) -> BTreeSet<RowId> {
    let role = if fam(r, P_CONTENT_CLASS) {
        ROLE_CITES
    } else if fam(r, P_TAKEDOWN) || matches!(r.row_type.as_str(), "withdraws" | "recants") {
        ROLE_TARGET
    } else {
        return BTreeSet::new();
    };
    let under = |role: &str| -> BTreeSet<RowId> {
        r.refs
            .iter()
            .filter(|n| n.role == role)
            .map(|n| n.row)
            .collect()
    };
    let mut out = under(role);
    // One also named for another reason is in the past for that reason.
    out.retain(|id| !r.refs.iter().any(|n| n.row == *id && n.role != role));
    out
}

/// A row of a family whose rows are a room's content.
pub(super) fn is_content(r: &PRow) -> bool {
    ROOM_CONTENT.iter().any(|(prefix, _)| fam(r, prefix))
}

/// Take out of `set` what only lies behind the content its acts are about, and
/// out of those content rows the names of what is taken out. `picked` are the
/// rows the reading starts from, before what lies behind them: a content row
/// among them keeps its whole past.
pub(super) fn leave_out_behind(set: &mut RowSet, picked: &BTreeSet<RowId>) {
    let mut acts: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
    for (id, r) in &set.rows {
        let mut on = targets(r);
        on.retain(|t| set.rows.get(t).is_some_and(is_content));
        if !on.is_empty() {
            acts.insert(*id, on);
        }
    }
    if acts.is_empty() {
        return;
    }
    let mut whole: BTreeSet<RowId> = BTreeSet::new();
    let mut alone: BTreeSet<RowId> = BTreeSet::new();
    let mut todo: Vec<RowId> = picked.iter().copied().collect();
    while let Some(id) = todo.pop() {
        if !whole.insert(id) {
            continue;
        }
        let Some(r) = set.rows.get(&id) else { continue };
        let on = acts.get(&id);
        for n in &r.names {
            if on.is_some_and(|on| on.contains(n)) {
                alone.insert(*n);
            } else {
                todo.push(*n);
            }
        }
    }
    alone.retain(|i| !whole.contains(i));
    let keep = |i: &RowId| whole.contains(i) || alone.contains(i);
    set.rows.retain(|i, _| keep(i));
    set.lacks.retain(keep);
    set.not_presentable.retain(|(i, _)| keep(i));
    set.objects.retain(keep);
    for i in &alone {
        if let Some(r) = set.rows.get_mut(i) {
            r.names.retain(keep);
        }
    }
}
