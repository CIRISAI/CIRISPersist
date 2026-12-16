//! A row whose past is not all held does not make the reading wait unless the
//! reading stands behind it.
//!
//! A row waits for what it names; the reading waits for a row only where
//!
//! 1. a key that signed the row holds a live seat in a roster the reading
//!    reads, and the row itself names the missing row;
//! 2. a held end (a key revocation, an occurrence revocation) names the row
//!    under `refs.trusted_through`; or
//! 3. the row was asked for by id, or is the founding row of the room.
//!
//! Every other row whose past reaches a missing, not presentable or signed
//! object row is left out with every row that names it, and the rows only
//! those name that are not held are not waited on.
//!
//! The rosters the reading reads are the room (the founding row), the self or
//! voice rosters of the keys seated in it, and the self rosters of the keys
//! the reading was asked about. A seat is a live seat the kernel's `Seats`
//! gives over the rows whose past is complete; a key's own record seats it
//! over itself alone, never in a roster of the reading.

use super::{
    fam, is_moderation_window, names_of, present_rows, prune_stalled, with_concluded, AskError,
    Key, Obj, PRow, RowId, RowSet, SeatLaw, Seats, Seed, Stalled, P_KEY_RECORD, P_KEY_REVOCATION,
    P_OCCURRENCE_REVOCATION, P_WINDOW, ROLE_TARGET,
};
use std::collections::{BTreeMap, BTreeSet};

/// The rosters a reading reads and the keys that hold a live seat in them.
#[derive(Default)]
pub(super) struct Reading {
    pub rosters: BTreeSet<Obj<RowId, Key>>,
    pub live: BTreeSet<Key>,
}

/// The reading's rosters and live seats, over the rows of `set` whose past is
/// complete (window rows seat nothing and are not presented here).
pub(super) fn reading(
    set: &RowSet,
    seed: &Seed,
    law: &'static SeatLaw,
) -> Result<Reading, AskError> {
    let mut probe = set.clone();
    prune_stalled(&mut probe, true);
    let complete: BTreeMap<RowId, PRow> = probe
        .rows
        .iter()
        .filter(|(_, r)| !fam(r, P_WINDOW) || is_moderation_window(&probe.rows, r))
        .map(|(i, r)| (*i, r.clone()))
        .collect();
    let presented = present_rows(&complete, law)?;
    let recs: Vec<(Key, Obj<RowId, Key>)> = with_concluded(&presented, law, |c, spec| {
        Seats::new(c, law, spec, None)
            .recs()
            .iter()
            .map(|l| (l.k.clone(), l.obj.clone()))
            .collect()
    });
    let mut rosters: BTreeSet<Obj<RowId, Key>> = BTreeSet::new();
    let mut people: BTreeSet<Key> = seed.keys.iter().cloned().collect();
    if let Some(f) = seed.founding {
        rosters.insert(Obj::Row(f));
        people.extend(
            recs.iter()
                .filter(|(_, o)| *o == Obj::Row(f))
                .map(|(k, _)| k.clone()),
        );
    }
    for r in &presented {
        if fam(r, P_KEY_RECORD) && people.contains(&r.sub) && names_of(r, &[ROLE_TARGET]).is_empty()
        {
            rosters.insert(Obj::Row(r.id));
        }
    }
    let live = recs
        .into_iter()
        .filter(|(_, o)| rosters.contains(o))
        .map(|(k, _)| k)
        .collect();
    Ok(Reading { rosters, live })
}

/// Leave out of `set` every row whose past reaches a missing row and that the
/// reading does not stand behind, with every row that names it. Returns them.
pub(super) fn leave_out(
    set: &mut RowSet,
    seed: &Seed,
    asked: &BTreeSet<RowId>,
    reading: &Reading,
) -> Vec<Stalled> {
    let mut probe = set.clone();
    let stalled = prune_stalled(&mut probe, true);
    if stalled.is_empty() {
        return Vec::new();
    }
    let missing: BTreeSet<RowId> = set
        .lacks
        .iter()
        .copied()
        .chain(set.not_presentable.iter().map(|(i, _)| *i))
        .chain(set.objects.iter().copied())
        .collect();
    let trusted: BTreeSet<RowId> = set
        .rows
        .values()
        .filter(|r| fam(r, P_KEY_REVOCATION) || fam(r, P_OCCURRENCE_REVOCATION))
        .flat_map(|r| r.refs.iter())
        .filter(|n| n.role == "trusted_through")
        .map(|n| n.row)
        .collect();
    let mut gone: BTreeSet<RowId> = BTreeSet::new();
    let mut dropped: Vec<Stalled> = Vec::new();
    for s in stalled {
        let id = s.row.id;
        let stands = asked.contains(&id)
            || seed.founding == Some(id)
            || trusted.contains(&id)
            || (s.row.names.iter().any(|n| missing.contains(n))
                && s.row.voices.iter().any(|v| reading.live.contains(&v.key)));
        if !stands {
            gone.insert(id);
            dropped.push(s);
        }
    }
    super::window_rows::leave_out(set, &gone, asked);
    dropped
}
