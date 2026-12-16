//! A window row that can conclude nothing is not part of a seat reading.
//!
//! The rows are read over the gathered set, before it is presented. An
//! "opener" is the row a window row names under `refs.target`. Moderation
//! windows (their opener is a `content_class` row) are read as they always
//! were.
//!
//! A window row is left out when:
//!
//! 1. its target is a row that opens no window, or a window over a roster the
//!    reading does not read: the policy row the kernel's
//!    acts table binds the target's act to carries none
//!    (`seat::act_of`, `window::bound_family`, `window::spec_from_policy`);
//! 2. its signer's key is not seated, in the opener's concluder scope, at the
//!    head the opener names (`seat::members_in` over the rows in the past of
//!    that head);
//! 3. it is a `window:held` row and no landing that is kept names it in
//!    `refs.prev`;
//! 4. it is a landing whose `refs.prev` is not a `window:held` row for the
//!    same opener signed by the same key, or a self roster's `window:landed`
//!    stated less than the opener's window length after its held row;
//! 5. it is a self roster's `window:refused` and no `window:landed` of the
//!    same opener is kept;
//! 6. it is the landing of a self roster's eviction of a key T and a row held
//!    that T signed is neither in the held row's past nor has the landing in
//!    its own past.
//!
//! A rule applies only where what it reads is held: an opener that is not
//! held, a head whose whole past is not held, a `refs.prev` that names a row
//! not held, a window row in the past of the head that is not itself left
//! out, a key T ended some other way. Where a rule cannot be read the window
//! row stays, and the reading answers as it does for any window row it does
//! not read.
//!
//! The decision is a fixpoint over the set of rows left out, which only
//! grows: a rule reads the window rows in the past of an opener's head only
//! once each of them is left out, so it is decided on strictly earlier rows,
//! and a pass that leaves out nothing new ends it.

use super::{
    fam, is_moderation_window, present_rows_with, with_concluded, AskError, Key, PRow, RowId,
    RowSet, SeatLaw, POLICY_JSON, P_WINDOW,
};
use crate::federation::edition2::names::single;
use crate::federation::FederationDirectory;
use crate::present::k5::key_end;
use crate::present::k5::seat::{self, Act, CommunityKind, Obj};
use crate::present::k5::window::{bound_family, Active, PolicyRow, PolicyTable, Why, WindowSpec};
use crate::present::tables::{policy_rows, policy_table, window_spec, SpecError};
use crate::present::Ms;
use std::collections::{BTreeMap, BTreeSet};

/// Which step of a window a row is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Held,
    Landed,
    Refused,
}

/// A window row of a roster's window, read off the wire.
struct Win<'a> {
    row: &'a PRow,
    step: Step,
    target: Option<RowId>,
    prev: Option<RowId>,
}

/// What a window row's target is.
enum Opener {
    /// A row that opens no window.
    Nothing,
    /// A row that opens a window.
    Opens(Box<Opens>),
    /// Not read: the target is not held, or what the table says of it is not
    /// stated.
    Unread,
}

struct Opens {
    spec: WindowSpec<Ms>,
    obj: Obj<RowId, Key>,
    heads: Vec<RowId>,
    kind: CommunityKind,
    /// The key an eviction of a self roster removes.
    evicts: Option<Key>,
}

impl Opens {
    fn self_roster(&self) -> bool {
        matches!(self.kind, CommunityKind::SelfRoster | CommunityKind::Voice)
    }
}

fn step_of(r: &PRow) -> Option<Step> {
    let leaf = r.payload.as_ref()?.get_text("dimension")?.as_text()?;
    let mut segs = leaf.split(':');
    if segs.next()? != "window" {
        return None;
    }
    match segs.next()? {
        "held" => Some(Step::Held),
        "landed" => Some(Step::Landed),
        "refused" => Some(Step::Refused),
        _ => None,
    }
}

/// The window rows of `raw` that are read here: every one whose state is
/// stated and that is no moderation window.
fn classify(raw: &BTreeMap<RowId, PRow>) -> BTreeMap<RowId, Win<'_>> {
    raw.iter()
        .filter(|(_, r)| fam(r, P_WINDOW) && !is_moderation_window(raw, r))
        .filter_map(|(id, r)| {
            Some((
                *id,
                Win {
                    row: r,
                    step: step_of(r)?,
                    target: single(&r.refs, "target"),
                    prev: single(&r.refs, "prev"),
                },
            ))
        })
        .collect()
}

/// `from` and every row they name, transitively, where every one is held.
pub(super) fn closure(raw: &BTreeMap<RowId, PRow>, from: &[RowId]) -> Option<BTreeSet<RowId>> {
    let mut seen: BTreeSet<RowId> = BTreeSet::new();
    let mut todo: Vec<RowId> = from.to_vec();
    while let Some(id) = todo.pop() {
        if !seen.insert(id) {
            continue;
        }
        let r = raw.get(&id)?;
        todo.extend(r.names.iter().copied().filter(|n| *n != id));
    }
    Some(seen)
}

fn read_opener(
    target: &RowId,
    raw: &BTreeMap<RowId, PRow>,
    by: &BTreeMap<RowId, &PRow>,
    law: &'static SeatLaw,
    rows: &[PolicyRow],
    table: &PolicyTable,
    rosters: &BTreeSet<Obj<RowId, Key>>,
) -> Opener {
    let Some(held) = raw.get(target) else {
        return Opener::Unread;
    };
    if fam(held, P_WINDOW) {
        return Opener::Nothing;
    }
    let Some(po) = by.get(target).copied() else {
        return Opener::Unread;
    };
    let Some((act, class, kind)) = seat::act_of(law, &|i: &RowId| by.get(i).copied(), po) else {
        return Opener::Nothing;
    };
    let mut o = po.clone();
    o.win.proposes = Some((act, class));
    let Some(family) = bound_family(law, &|i: &RowId| by.get(i).copied(), &o).map(str::to_owned)
    else {
        return Opener::Nothing;
    };
    let (Some(row), Some(obj)) = (
        rows.iter().find(|p| p.family == family),
        po.seat.obj.clone(),
    ) else {
        return Opener::Unread;
    };
    // A window over a roster the reading does not read says nothing in it.
    if !rosters.contains(&obj) {
        return Opener::Nothing;
    }
    let scope = match &obj {
        Obj::Row(g) => by.get(g).and_then(|g| g.seat.scope.clone()),
        Obj::Key(_) => None,
    };
    let active = (row.base == "active" && row.stated_census.is_none()).then_some(Active::WithinK);
    match window_spec(row, table, active, scope.as_deref()) {
        Ok(spec) => {
            let evicts = (act == Act::Remove
                && matches!(kind, CommunityKind::SelfRoster | CommunityKind::Voice)
                && po.seat.to.len() == 1)
                .then(|| po.seat.to[0].clone());
            Opener::Opens(Box::new(Opens {
                spec,
                obj,
                heads: po.seat.head.clone(),
                kind,
                evicts,
            }))
        }
        Err(SpecError::Policy(why)) => {
            if why
                .iter()
                .any(|w| matches!(w.why, Why::NoWindow | Why::NotAWindow | Why::Local))
            {
                Opener::Nothing
            } else {
                Opener::Unread
            }
        }
    }
}

/// The window rows of `raw` that are no part of the reading (the module
/// rules). `asked` are rows a reader asked about by id: they stay.
///
/// # Errors
/// [`AskError::Law`] for a table that does not decode;
/// [`AskError::Directory`] for a failed read of the store's indexes.
pub(super) async fn left_out<D>(
    dir: &D,
    raw: &BTreeMap<RowId, PRow>,
    law: &'static SeatLaw,
    asked: &BTreeSet<RowId>,
    reading: &super::stalled_rows::Reading,
) -> Result<BTreeSet<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let rosters = &reading.rosters;
    let wins = classify(raw);
    // A window row that states no state (a withdrawal or a recantation of a
    // window row) is judged by its signer: read only where a key that signed
    // it holds a live seat in a roster the reading reads.
    let loose: BTreeSet<RowId> = raw
        .iter()
        .filter(|(i, r)| {
            fam(r, P_WINDOW)
                && !is_moderation_window(raw, r)
                && !wins.contains_key(*i)
                && !asked.contains(*i)
                && !reading.answer_of_target(raw, r)
                && !r.voices.iter().any(|v| reading.live.contains(&v.key))
        })
        .map(|(i, _)| *i)
        .collect();
    if wins.is_empty() {
        return Ok(loose);
    }
    // The set the rules read: every row but the window rows. A defective row
    // is read as a row of no kind.
    let base: BTreeMap<RowId, PRow> = raw
        .iter()
        .filter(|(_, r)| !(fam(r, P_WINDOW) && !is_moderation_window(raw, r)))
        .map(|(i, r)| (*i, r.clone()))
        .collect();
    let standins: BTreeSet<RowId> = reading.defects.keys().copied().collect();
    let Ok(presented) = present_rows_with(&base, law, &standins) else {
        return Ok(loose);
    };
    let by: BTreeMap<RowId, &PRow> = presented.iter().map(|r| (r.id, r)).collect();
    let bad = |e: String| AskError::Law(e);
    let rows = policy_rows(POLICY_JSON).map_err(|e| bad(format!("{e:?}")))?;
    let table = policy_table(POLICY_JSON).map_err(|e| bad(format!("{e:?}")))?;
    let mut openers: BTreeMap<RowId, Opener> = BTreeMap::new();
    for t in wins.values().filter_map(|w| w.target) {
        openers
            .entry(t)
            .or_insert_with(|| read_opener(&t, raw, &by, law, &rows, &table, rosters));
    }
    // Rule 6 reads rows the gathered set may not hold: the rows the evicted
    // key signed, and the rows over each landing.
    let mut signed: BTreeMap<Key, BTreeSet<RowId>> = BTreeMap::new();
    let mut over: BTreeMap<RowId, BTreeSet<RowId>> = BTreeMap::new();
    for (id, w) in &wins {
        let Some(Opener::Opens(o)) = w.target.and_then(|t| openers.get(&t)) else {
            continue;
        };
        let Some(t) = &o.evicts else { continue };
        if w.step != Step::Landed {
            continue;
        }
        if !signed.contains_key(t) {
            let ids = crate::ask::rows::rows_by_signer(dir, t).await?;
            signed.insert(t.clone(), ids.into_iter().collect());
        }
        over.insert(
            *id,
            crate::ask::rows::over(dir, &BTreeSet::from([*id])).await?,
        );
    }
    let out = with_concluded(&presented, law, |c, spec| {
        let rows_c: Vec<&PRow> = c.cs().iter().map(|&i| c.g.row(i)).collect();
        let in_past = |a: &RowId, b: &RowId| match (c.g.idx(a), c.g.idx(b)) {
            (Some(a), Some(b)) => c.g.in_past(a, b),
            _ => false,
        };
        // The window rows still standing in the past of `ids` (they are read
        // only once each is left out).
        let standing = |ids: &BTreeSet<RowId>, out: &BTreeSet<RowId>| {
            ids.iter().any(|i| {
                raw.get(i)
                    .is_some_and(|r| fam(r, P_WINDOW) && !is_moderation_window(raw, r))
                    && !out.contains(i)
            })
        };
        // The keys seated at the head the opener names, over the rows in the
        // past of that head.
        let seating = |o: &Opens,
                       out: &BTreeSet<RowId>,
                       cache: &mut BTreeMap<Vec<RowId>, BTreeSet<Key>>|
         -> Option<BTreeSet<Key>> {
            if o.heads.is_empty()
                || o.spec.concluder.is_empty()
                || o.spec.concluder.contains(['+', '-'])
            {
                return None;
            }
            if let Some(m) = cache.get(&o.heads) {
                return Some(m.clone());
            }
            let past = closure(raw, &o.heads)?;
            if standing(&past, out) {
                return None;
            }
            let m = seat::members_in(
                &rows_c,
                &in_past,
                law,
                spec,
                &o.obj,
                &o.heads,
                &o.spec.concluder,
            );
            if m.is_empty() {
                return None;
            }
            cache.insert(o.heads.clone(), m.clone());
            Some(m)
        };
        let ended_otherwise =
            |t: &Key| seat::key_evicted(c, law, spec, t) || key_end::revoked_at(c, t, None);
        let mut out: BTreeSet<RowId> = BTreeSet::new();
        let mut cache: BTreeMap<Vec<RowId>, BTreeSet<Key>> = BTreeMap::new();
        loop {
            let before = out.len();
            // Rules 1, 2 and 4.
            let mut gone: Vec<RowId> = Vec::new();
            for (id, w) in &wins {
                if out.contains(id) || asked.contains(id) {
                    continue;
                }
                let Some(t) = w.target else { continue };
                let Some(op) = openers.get(&t) else { continue };
                if matches!(op, Opener::Nothing) {
                    gone.push(*id);
                    continue;
                }
                if let Opener::Opens(o) = op {
                    // Seats of a device list are keys; seats of a room are
                    // persons, and a device signs for its person (the author
                    // its voice proves).
                    let seated = |m: &BTreeSet<Key>| {
                        m.contains(&w.row.signer)
                            || (!o.self_roster()
                                && w.row.author.as_ref().is_some_and(|a| m.contains(a)))
                    };
                    if seating(o, &out, &mut cache).is_some_and(|m| !seated(&m)) {
                        gone.push(*id);
                        continue;
                    }
                }
                if w.step == Step::Held {
                    continue;
                }
                let Some(p) = w.prev else {
                    gone.push(*id);
                    continue;
                };
                let Some(held) = raw.get(&p) else { continue };
                let is_held = wins
                    .get(&p)
                    .is_some_and(|pw| pw.step == Step::Held && pw.target == w.target)
                    && held.signer == w.row.signer;
                if !is_held {
                    gone.push(*id);
                    continue;
                }
                if let (Step::Landed, Opener::Opens(o)) = (w.step, op) {
                    if o.self_roster() && w.row.asserted_at_ms - held.asserted_at_ms < o.spec.secs {
                        gone.push(*id);
                    }
                }
            }
            out.extend(gone);
            // Rules 3 and 5, over what is left.
            let mut gone: Vec<RowId> = Vec::new();
            for (id, w) in &wins {
                if out.contains(id) || asked.contains(id) {
                    continue;
                }
                match w.step {
                    Step::Held => {
                        let landed = wins.iter().any(|(lid, l)| {
                            l.step != Step::Held && l.prev == Some(*id) && !out.contains(lid)
                        });
                        if !landed {
                            gone.push(*id);
                        }
                    }
                    Step::Refused => {
                        let Some(Opener::Opens(o)) = w.target.and_then(|t| openers.get(&t)) else {
                            continue;
                        };
                        let landed = wins.iter().any(|(lid, l)| {
                            l.step == Step::Landed && l.target == w.target && !out.contains(lid)
                        });
                        if o.self_roster() && !landed {
                            gone.push(*id);
                        }
                    }
                    Step::Landed => {}
                }
            }
            out.extend(gone);
            // Rule 6, over the landings that remain.
            let mut gone: Vec<RowId> = Vec::new();
            for (id, w) in &wins {
                if out.contains(id) || asked.contains(id) || w.step != Step::Landed {
                    continue;
                }
                let Some(Opener::Opens(o)) = w.target.and_then(|t| openers.get(&t)) else {
                    continue;
                };
                let (Some(t), Some(p), Some(t_rows), Some(after)) = (
                    o.evicts.as_ref(),
                    w.prev,
                    o.evicts.as_ref().and_then(|t| signed.get(t)),
                    over.get(id),
                ) else {
                    continue;
                };
                let Some(opener) = w.target else { continue };
                let Some(before_held) = closure(raw, &[p]) else {
                    continue;
                };
                if ended_otherwise(t) {
                    continue;
                }
                let inside = t_rows.iter().any(|r| {
                    *r != opener && *r != *id && !before_held.contains(r) && !after.contains(r)
                });
                if inside {
                    gone.push(*id);
                }
            }
            out.extend(gone);
            if out.len() == before {
                break;
            }
        }
        out
    });
    let mut out = out;
    out.extend(loose);
    Ok(out)
}

/// Take `gone` out of `set`, and with them the rows only they name that are
/// not held: the reading does not wait on those.
pub(super) fn leave_out(set: &mut RowSet, gone: &BTreeSet<RowId>, asked: &BTreeSet<RowId>) {
    if gone.is_empty() {
        return;
    }
    let theirs: BTreeSet<RowId> = gone
        .iter()
        .filter_map(|i| set.rows.get(i))
        .flat_map(|r| r.names.iter().copied())
        .collect();
    for id in gone {
        set.rows.remove(id);
        set.statements.remove(id);
    }
    let named: BTreeSet<RowId> = set
        .rows
        .values()
        .flat_map(|r| r.names.iter().copied())
        .collect();
    for n in theirs {
        if named.contains(&n) || asked.contains(&n) {
            continue;
        }
        set.lacks.remove(&n);
        set.not_presentable.retain(|(i, _)| *i != n);
        set.objects.remove(&n);
    }
}
