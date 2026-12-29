//! A row whose past is not all held does not make the reading wait unless the
//! reading stands behind it.
//!
//! A row waits for what it names; the reading waits for a row only where
//!
//! 1. a key that signed the row holds a live seat in a roster the reading
//!    reads, and the row itself names the missing row;
//! 2. a held key revocation names the row under `refs.trusted_through` (a
//!    change of a device list does not: see `trusted_names`); or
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
    class_of, defects, fam, is_election_window, is_list_window, is_moderation_window, names_of,
    present_rows_with, prune_stalled, AskError, Class, Key, Obj, PRow, RowId, RowSet, SeatLaw,
    Seats, Seed, Stalled, P_KEY_RECORD, P_KEY_REVOCATION, P_OCCURRENCE, P_OCCURRENCE_REVOCATION,
    P_WINDOW, ROLE_TARGET,
};
use crate::federation::edition2::emit::is_of_target_family;
use std::collections::{BTreeMap, BTreeSet};

/// The rosters a reading reads and the keys that hold a live seat in them.
#[derive(Default)]
pub(super) struct Reading {
    pub rosters: BTreeSet<Obj<RowId, Key>>,
    pub live: BTreeSet<Key>,
    /// The rows that cannot be presented alone, with their class.
    pub defects: BTreeMap<RowId, Class>,
    /// The keys each presented proposal targets (`seat.to`).
    pub targets: BTreeMap<RowId, Vec<Key>>,
}

impl Reading {
    /// An answer to a proposal, signed by the very key the proposal
    /// targets, or the withdrawal of that key's own answer: it reaches the
    /// reading although the key holds no live seat.
    pub(super) fn answer_of_target(&self, raw: &BTreeMap<RowId, PRow>, r: &PRow) -> bool {
        let by_target = |x: &PRow| {
            x.refs.iter().filter(|n| n.role == "answers").any(|n| {
                self.targets
                    .get(&n.row)
                    .is_some_and(|to| x.voices.iter().any(|v| to.contains(&v.key)))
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
}

/// The reading's rosters and live seats, over the rows of `set` whose past is
/// complete. Of the window rows, those of a moderation report, of an election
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
) -> Result<Reading, AskError> {
    let mut probe = set.clone();
    prune_stalled(&mut probe, true);
    let complete: BTreeMap<RowId, PRow> = probe
        .rows
        .iter()
        .filter(|(_, r)| {
            !fam(r, P_WINDOW)
                || is_moderation_window(&probe.rows, r)
                || is_election_window(&probe.rows, r)
                || is_list_window(&probe.rows, r)
        })
        .map(|(i, r)| (*i, r.clone()))
        .collect();
    let defs = defects(&complete, law);
    let standins: BTreeSet<RowId> = defs.keys().copied().collect();
    let presented = present_rows_with(&complete, law, &standins)?;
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
    let recs_all = recs;
    // A self roster whose addition of a key the reading is about carries that
    // key's own verified signature on the same row is read.
    for r in &presented {
        if !fam(r, P_OCCURRENCE) {
            continue;
        }
        let Some(k) = r
            .payload
            .as_ref()
            .and_then(|p| p.get_text("occurrence_key_id"))
            .and_then(|v| v.as_text().map(str::to_owned))
        else {
            continue;
        };
        if seed.keys.contains(&k) && r.voices.iter().any(|v| v.key == k) {
            if let Some(o) = r.seat.obj.clone() {
                rosters.insert(o);
            }
        }
    }
    let live = recs_all
        .into_iter()
        .filter(|(_, o)| rosters.contains(o))
        .map(|(k, _)| k)
        .collect();
    let defects = defs.iter().map(|(i, e)| (*i, class_of(e))).collect();
    let targets = presented
        .iter()
        .filter(|r| !r.seat.to.is_empty())
        .map(|r| (r.id, r.seat.to.clone()))
        .collect();
    Ok(Reading {
        rosters,
        live,
        defects,
        targets,
    })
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
        .filter(|r| fam(r, P_KEY_REVOCATION))
        .flat_map(|r| r.refs.iter())
        .filter(|n| n.role == "trusted_through")
        .map(|n| n.row)
        .collect();
    let mut gone: BTreeSet<RowId> = BTreeSet::new();
    let mut dropped: Vec<Stalled> = Vec::new();
    for s in stalled {
        let id = s.row.id;
        let withheld = s.row.voices.iter().any(|v| seed.unheld_of.contains(&v.key));
        let is_asked = asked.contains(&id);
        let is_founding = seed.founding == Some(id);
        let is_trusted = trusted.contains(&id);
        let is_answer = reading.answer_of_target(&set.rows, &s.row);
        // A person's own list leaves a row with an unheld past out by itself; a
        // room's member list waits on a live member's incomplete row.
        let is_list = seed.founding.is_none() && super::trusted_names::is_list_row(&s.row);
        let names_missing = s.row.names.iter().any(|n| missing.contains(n));
        let live = s.row.voices.iter().any(|v| reading.live.contains(&v.key));
        let stands = !withheld
            && (is_asked
                || is_founding
                || is_trusted
                || is_answer
                || (!is_list && names_missing && live));
        // The verdict line: one fixed word for why it waits or is left out.
        let reason = if withheld {
            "signer_withheld"
        } else if is_asked {
            "asked_by_id"
        } else if is_founding {
            "founding_row"
        } else if is_trusted {
            "named_by_a_held_end"
        } else if is_answer {
            "answer_of_the_proposal_target"
        } else if stands {
            "live_signer_names_a_missing_row"
        } else if is_list {
            "list_row_left_out_by_itself"
        } else if !names_missing {
            "waits_on_its_past_only"
        } else {
            "no_live_signer"
        };
        crate::ask::verdict_log::verdict_fam(
            "in_room",
            &id,
            &s.row.family,
            if stands { "waits" } else { "left_out" },
            reason,
            &[],
            &s.lacks,
        );
        if !stands {
            gone.insert(id);
            dropped.push(s);
        }
    }
    super::window_rows::leave_out(set, &gone, asked);
    dropped
}

/// A held end of a key that signed `r` has `r` in its causal past or under
/// `refs.trusted_through`.
pub(super) fn end_reaches(set: &RowSet, r: &PRow) -> bool {
    set.rows
        .values()
        .filter(|e| fam(e, P_KEY_REVOCATION) || fam(e, P_OCCURRENCE_REVOCATION))
        .filter(|e| {
            r.voices.iter().any(|v| {
                v.key == e.sub
                    || e.payload
                        .as_ref()
                        .and_then(|p| p.get_text("occurrence_key_id"))
                        .and_then(|k| k.as_text())
                        == Some(v.key.as_str())
            })
        })
        .any(|e| {
            e.refs
                .iter()
                .any(|n| n.role == "trusted_through" && n.row == r.id)
                || super::window_rows::closure(&set.rows, &[e.id])
                    .is_some_and(|c| c.contains(&r.id))
        })
}
