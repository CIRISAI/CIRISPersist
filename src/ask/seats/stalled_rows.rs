//! **A reading is read over the rows whose past is whole.**
//!
//! A row waits for the rows it names. The reading does not: a row that a selector found and
//! whose past is not all held is left out with every row that names it, whoever signed it, and
//! the rows only those name are not waited for (the Kernel's ruling for a room, v62.0.3, for
//! what adds and for what ends alike; `PERSONS_AND_DEVICES.md` section 6). Anybody can sign a
//! row that names one nobody has: if a reading waited for it, one row would stop a room, or a
//! person's list, at every node and for good.
//!
//! Only the founding row of the room and a row asked for by id make the reading wait. Rows that
//! the caller found ([`Seed::found`](super::Seed)) are left out like any other, but in two
//! readings: whoever extends an MLS group must not pass over a member's Commit that is held
//! already, nor whoever deletes a reported item over a member's vote. There one with a gap is
//! waited for where a key with a live seat signed it (`waits_for_members`).
//!
//! A row left out is told with what it waits for, and with whether a key with a live seat
//! signed it ([`Stalled::seated`](super::Stalled)): a change of the room in `pending_of`, one of
//! a person's list in `person_keys_read`. It is read as soon as the missing row is held.
//!
//! **A row that is whole and that the crate cannot express** (a receipt over several acts, a
//! delegation of several scopes) is read as a row of no kind, whoever signed it, for the same
//! reason. It leaves the reading undecided only where the reading was asked for it, or cannot do
//! without it ([`leaves_undecided`](super::leaves_undecided)). Where a key with a live seat signed
//! it, it is told ([`Presented::unread_about`](super::Presented::unread_about)): nothing that
//! cannot be undone is done on an act such a row names.
//!
//! The rosters the reading reads are the room (the founding row), the self or voice rosters of
//! the keys seated in it, and the self rosters of the keys the reading was asked about. A seat is
//! a live seat the kernel's `Seats` gives over the rows whose past is whole; a key's own record
//! seats it over itself alone, never in a roster of the reading.

use super::{
    fam, fault_of, gaps_in, is_election_window, is_list_window, is_moderation_window, names_of,
    present_all, text_member, AskError, Fault, Key, Obj, PRow, RowId, RowSet, SeatKind, SeatLaw,
    Seats, Seed, Stalled, P_KEY_RECORD, P_KEY_REVOCATION, P_MEMBERSHIP, P_OCCURRENCE,
    P_OCCURRENCE_REVOCATION, P_WINDOW, ROLE_TARGET,
};
use crate::federation::edition2::emit::is_of_target_family;
use std::collections::{BTreeMap, BTreeSet};

/// The rosters a reading reads and the keys that hold a live seat in them.
#[derive(Debug, Default)]
pub(super) struct Reading {
    pub rosters: BTreeSet<Obj<RowId, Key>>,
    pub live: BTreeSet<Key>,
    /// The rows that cannot be presented alone, with why.
    pub defects: BTreeMap<RowId, Fault>,
    /// The keys that each change of a device list adds or takes off (`seat.to`), where a key
    /// with a live seat in that very list signed the change.
    targets: BTreeMap<RowId, Vec<Key>>,
    /// The keys without a live seat that gave theirs up, or lost it by a row of
    /// a live key.
    former: BTreeSet<Key>,
}

impl Reading {
    /// An answer to a change of a device list by a live key, signed by the very
    /// key the change is about, or the withdrawal of that key's own answer: it
    /// reaches the reading although the key holds no live seat yet. One that had
    /// a seat and lost it answers nothing any more.
    pub(super) fn answer_of_target(&self, raw: &BTreeMap<RowId, PRow>, r: &PRow) -> bool {
        let by_target = |x: &PRow| {
            x.refs.iter().filter(|n| n.role == "answers").any(|n| {
                self.targets.get(&n.row).is_some_and(|to| {
                    x.voices
                        .iter()
                        .any(|v| to.contains(&v.key) && !self.former.contains(&v.key))
                })
            })
        };
        by_target(r)
            || (r.row_type == "withdraws"
                && r.refs
                    .iter()
                    .filter(|n| n.role == "target")
                    .filter_map(|n| raw.get(&n.row))
                    .any(|a| {
                        by_target(a)
                            && is_of_target_family(&r.row_type, &r.family, &a.family)
                            && a.voices
                                .iter()
                                .any(|v| r.voices.iter().any(|w| w.key == v.key))
                    }))
    }

    /// Whether a key with a live seat signed `r`.
    pub(super) fn seated(&self, r: &PRow) -> bool {
        r.voices.iter().any(|v| self.live.contains(&v.key))
    }
}

/// The reading's rosters and live seats, over the rows of `set` whose past is
/// whole. Of the window rows, those of a moderation report, of an election
/// and of a key list are read here; any other seats nothing.
///
/// v63.9.0 -- a landing takes a key off its list or puts one on, and it is the
/// head of every change made after it. Read without the list's windows, each of
/// those changes had no head here, was taken for a row that cannot be
/// presented, and stayed a row of no kind in the reading itself.
pub(super) fn reading(
    set: &RowSet,
    seed: &Seed,
    law: &'static SeatLaw,
    here: &super::RoomNames,
) -> Result<Reading, AskError> {
    let gaps = gaps_in(set, true);
    let mut whole: BTreeMap<RowId, PRow> = set
        .rows
        .iter()
        .filter(|(i, _)| !gaps.contains_key(i))
        .map(|(i, r)| (*i, r.clone()))
        .collect();
    let other_windows: Vec<RowId> = whole
        .values()
        .filter(|r| {
            fam(r, P_WINDOW)
                && !is_moderation_window(&whole, r)
                && !is_election_window(&whole, r)
                && !is_list_window(&whole, r)
        })
        .map(|r| r.id)
        .collect();
    for w in &other_windows {
        whole.remove(w);
    }
    let (presented, defects) = present_all(&whole, law, &BTreeSet::new(), here)?;
    let key = super::kept_key(&presented, law);
    let ask = || {
        super::conclude_in_steps_at(&presented, law, None, key, |c, spec| {
            // the same for everyone: which rows wait
            super::seats_of(c, law, spec, super::Reader::Everyone, |seats, _| {
                seats
                    .recs()
                    .iter()
                    .map(|l| (l.k.clone(), l.obj.clone()))
                    .collect::<Vec<(Key, Obj<RowId, Key>)>>()
            })
        })
    };
    let recs = super::kept_reading::answer(key, "live seats", ask).to_vec();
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
    // A self roster whose addition of a key the reading is about carries that
    // key's own verified signature on the same row is read.
    for r in presented.iter().filter(|r| fam(r, P_OCCURRENCE)) {
        let Some(k) = text_member(r, "occurrence_key_id") else {
            continue;
        };
        if seed.keys.contains(&k) && r.voices.iter().any(|v| v.key == k) {
            rosters.extend(r.seat.obj.clone());
        }
    }
    let seats: BTreeSet<(Key, Obj<RowId, Key>)> = recs
        .into_iter()
        .filter(|(_, o)| rosters.contains(o))
        .collect();
    let live: BTreeSet<Key> = seats.iter().map(|(k, _)| k.clone()).collect();
    // A row that takes a seat of `obj` or gives one is a change only by a key of that roster.
    let by_live_of = |r: &PRow| {
        r.seat.obj.as_ref().is_some_and(|o| {
            r.voices
                .iter()
                .any(|v| seats.contains(&(v.key.clone(), o.clone())))
        })
    };
    let targets = presented
        .iter()
        .filter(|r| fam(r, P_OCCURRENCE) || fam(r, P_OCCURRENCE_REVOCATION))
        .filter(|r| !r.seat.to.is_empty() && by_live_of(r))
        .map(|r| (r.id, r.seat.to.clone()))
        .collect();
    let mut former: BTreeSet<Key> = BTreeSet::new();
    for r in &presented {
        // A key that a live one takes the seat from, a member who leaves, and a key that
        // ends itself.
        if r.seat.kind == SeatKind::Unseat && by_live_of(r) {
            former.extend(r.seat.to.iter().cloned());
        }
        if r.seat.resigns {
            former.extend(r.voices.iter().flat_map(|v| [v.key.clone(), v.iss.clone()]));
        }
        if fam(r, P_KEY_REVOCATION) && r.voices.iter().any(|v| v.key == r.sub) {
            former.insert(r.sub.clone());
        }
    }
    former.retain(|k| !live.contains(k));
    Ok(Reading {
        rosters,
        live,
        defects: defects.iter().map(|(i, e)| (*i, fault_of(e))).collect(),
        targets,
        former,
    })
}

/// Leave out of `set` every row whose past is not all held, with every row that names it, but
/// those the reading waits for (the module's rule) and what lies behind them: no row is ever read
/// over a part of its past. Returns the rows left out.
///
/// A row that names a held signed object lacks nothing. One that a live key signed is read
/// without that name, and so is one that a key's end holds good; any other is left out as well.
pub(super) fn leave_out(
    set: &mut RowSet,
    seed: &Seed,
    asked: &BTreeSet<RowId>,
    reading: &Reading,
) -> Vec<Stalled> {
    let gaps = gaps_in(set, false);
    let mut why: BTreeMap<RowId, &'static str> = BTreeMap::new();
    for (id, row) in gaps.keys().filter_map(|i| set.rows.get_key_value(i)) {
        if seed.founding == Some(*id) {
            why.insert(*id, "founding_row");
        } else if fam(row, P_MEMBERSHIP) && seed.prune_stalled {
            // A change of the room that was asked for by id is pending as any other: the caller
            // finds it absent, and `pending_of` names it.
            continue;
        } else if asked.contains(id) {
            why.insert(*id, "asked_by_id");
        } else if seed.waits_for_members && reading.seated(row) && seed.found.contains(id) {
            why.insert(*id, "a_members_row_that_was_found");
        }
    }
    for id in behind(set, why.keys().copied(), &gaps) {
        why.entry(id).or_insert("behind_a_row_that_is_waited_for");
    }
    let mut dropped = Vec::new();
    for (id, lacks) in gaps {
        let Some(row) = set.rows.get(&id) else {
            continue;
        };
        let seated = reading.seated(row);
        if let Some(reason) = why.get(&id) {
            tell(row, true, reason, &lacks);
            continue;
        }
        let reason = if seated {
            "a_members_row_is_pending"
        } else {
            "its_past_is_not_all_held"
        };
        tell(row, false, reason, &lacks);
        dropped.push(Stalled {
            row: row.clone(),
            lacks: lacks.into_iter().collect(),
            seated,
        });
    }
    take_out(set, &dropped, asked);
    let objects = names_an_object(set, seed, asked, reading);
    take_out(set, &objects, asked);
    dropped.extend(objects);
    // What a selector found and what cannot be presented is waited for only where a row that is
    // left names it: an owner binding in one voice, a row whose instant cannot be read.
    let named: BTreeSet<RowId> = set
        .rows
        .values()
        .flat_map(|r| r.names.iter().copied())
        .collect();
    let needed = |i: &RowId| asked.contains(i) || named.contains(i);
    set.lacks.retain(needed);
    set.not_presentable.retain(|(i, _)| needed(i));
    dropped
}

/// The rows of `gaps` in the past of `rows`, those apart.
fn behind(
    set: &RowSet,
    rows: impl Iterator<Item = RowId>,
    gaps: &BTreeMap<RowId, BTreeSet<RowId>>,
) -> BTreeSet<RowId> {
    let mut todo: Vec<RowId> = rows.collect();
    let mut out: BTreeSet<RowId> = BTreeSet::new();
    while let Some(id) = todo.pop() {
        for n in set.rows.get(&id).into_iter().flat_map(|r| &r.names) {
            if gaps.contains_key(n) && out.insert(*n) {
                todo.push(*n);
            }
        }
    }
    out
}

/// The rows of `set` that reach a held signed object and are not read.
fn names_an_object(
    set: &RowSet,
    seed: &Seed,
    asked: &BTreeSet<RowId>,
    reading: &Reading,
) -> Vec<Stalled> {
    if set.objects.is_empty() {
        return Vec::new();
    }
    let waiting = gaps_in(set, false);
    let mut over = gaps_in(set, true);
    over.retain(|id, _| !waiting.contains_key(id));
    let trusted: BTreeSet<RowId> = set
        .rows
        .values()
        .filter(|r| fam(r, P_KEY_REVOCATION))
        .flat_map(|r| r.refs.iter())
        .filter(|n| n.role == "trusted_through")
        .map(|n| n.row)
        .collect();
    let read = |id: &RowId| {
        set.rows.get(id).is_some_and(|row| {
            let is_list = seed.founding.is_none() && super::trusted_names::is_list_row(row);
            let names_it = row.names.iter().any(|n| set.objects.contains(n));
            asked.contains(id)
                || trusted.contains(id)
                || reading.answer_of_target(&set.rows, row)
                || (!is_list && names_it && reading.seated(row))
        })
    };
    let mut kept: BTreeSet<RowId> = over.keys().filter(|id| read(id)).copied().collect();
    let theirs = waiting.keys().chain(&kept).copied().collect::<Vec<_>>();
    kept.extend(behind(set, theirs.into_iter(), &over));
    over.retain(|id, _| !kept.contains(id));
    let mut out = Vec::new();
    for (id, lacks) in over {
        let Some(row) = set.rows.get(&id) else {
            continue;
        };
        tell(row, false, "names_a_signed_object", &lacks);
        out.push(Stalled {
            row: row.clone(),
            lacks: lacks.into_iter().collect(),
            seated: reading.seated(row),
        });
    }
    out
}

fn take_out(set: &mut RowSet, rows: &[Stalled], asked: &BTreeSet<RowId>) {
    let gone: BTreeSet<RowId> = rows.iter().map(|s| s.row.id).collect();
    super::window_rows::leave_out(set, &gone, asked);
}

/// The verdict line of a row with a gap: one fixed word for why it waits or is left out.
fn tell(row: &PRow, waits: bool, reason: &'static str, lacks: &BTreeSet<RowId>) {
    let lacks: Vec<RowId> = lacks.iter().copied().collect();
    crate::ask::verdict_log::verdict_fam(
        "in_room",
        &row.id,
        &row.family,
        if waits { "waits" } else { "left_out" },
        reason,
        &[],
        &lacks,
    );
}
