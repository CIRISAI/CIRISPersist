//! Rows a node dropped whole, in a seat reading (CC 2.7.10).
//!
//! The node that dropped a row keeps its set (its id, the rows it names, the
//! fields a rule reads) and the reading presents that set as the row
//! ([`crate::ask::takedown::stub_row`]). The names of a dropped row are no
//! longer in the store's name index, so what it names is gathered from the
//! kept set here: without those rows the kernel cannot conclude it, nor any
//! row that has it in its past.
//!
//! A node that never held the row has no such set. "Where the whole row drops,
//! a row that names it as anything but its target waits" (CC 2.7.10): the
//! withdrawal names the row as its target, so the withdrawal does not wait for
//! it, and neither does a row that has the withdrawal in its past. The one
//! family whose rows drop whole under a withdrawal is `file` (a file that
//! carries its bytes, CC 3.1.3.4), and a withdrawal states its target's family.

use super::{rows, AskError, PRow, RowId, RowSet, ROLE_TARGET};
use crate::federation::FederationDirectory;
use std::collections::BTreeSet;

/// The past of `ids` and the rows of it, the past of every row presented from
/// its kept set included.
pub(super) async fn gather_past<D>(
    dir: &D,
    ids: &BTreeSet<RowId>,
) -> Result<(BTreeSet<RowId>, RowSet), AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut all = rows::past(dir, ids).await?;
    loop {
        let set = RowSet::gather(dir, &all.iter().copied().collect::<Vec<_>>()).await?;
        let more: BTreeSet<RowId> = set
            .from_kept_set
            .iter()
            .filter_map(|id| set.rows.get(id))
            .flat_map(|r| r.names.iter().copied())
            .filter(|n| !all.contains(n))
            .collect();
        if more.is_empty() {
            return Ok((all, set));
        }
        all.extend(rows::past(dir, &more).await?);
        all.extend(more);
    }
}

/// The target of `r`, where `r` is a withdrawal of a row of a family whose rows
/// drop whole, and names the target under no other role.
pub(super) fn droppable_target(r: &PRow) -> Option<RowId> {
    if !matches!(r.row_type.as_str(), "withdraws" | "recants")
        || crate::present::audience::registry_pattern(&r.family) != "file:{version}"
    {
        return None;
    }
    let target = r.refs.iter().find(|n| n.role == ROLE_TARGET)?.row;
    r.refs
        .iter()
        .all(|n| n.row != target || n.role == ROLE_TARGET)
        .then_some(target)
}

/// Take the target that is not held out of the `names` of each withdrawal it
/// may have been dropped under. The `refs` keep it. One asked for by id
/// (`asked`), or named by another row, is still waited for.
pub(super) fn strip(set: &mut RowSet, asked: &BTreeSet<RowId>) {
    let mut gone: BTreeSet<RowId> = BTreeSet::new();
    let RowSet { rows, lacks, .. } = set;
    for r in rows.values_mut() {
        let Some(t) = droppable_target(r) else {
            continue;
        };
        if lacks.contains(&t) && !asked.contains(&t) {
            r.names.retain(|n| *n != t);
            gone.insert(t);
            crate::ask::verdict_log::verdict(
                "in_room",
                Some(&r.id),
                "does_not_wait",
                "withdrawn_file_not_held",
                &[],
            );
        }
    }
    if gone.is_empty() {
        return;
    }
    let named: BTreeSet<RowId> = rows
        .values()
        .flat_map(|r| r.names.iter().copied())
        .collect();
    lacks.retain(|i| !gone.contains(i) || named.contains(i));
}
