//! The table: ONE function decides each held row ONCE, from the keys that
//! could have standing (S), the keys that are live, and what the caller asked.
//! Nothing is removed afterwards.
//!
//! | Row | complete, presentable | incomplete | cannot be presented |
//! |---|---|---|---|
//! | asked by the caller, or the founding row | read | wait | error |
//! | an END by a live key | read | wait | class B: error, class A: stand-in |
//! | an ADD by a live key | read | pending | as an END |
//! | anything else by a live key, over this roster | read | wait | as an END |
//! | any other signer in S | read | left out | stand-in |
//! | a signer outside S, only named | read | stand-in | stand-in |
//! | an END by a signer outside S | left out, complete or not | | |
//!
//! What "incomplete" means. The caller gives each row only its DIRECT gap: the
//! names of it that are not held or cannot be presented (signed objects, build
//! cites and unproven device records are not gaps). `decide` works out the
//! rest. A row's gap rises into a row that names it only through two doors:
//! the named row is a row of a live key that this reading's selectors found; or
//! the naming row is an END or an ADD of a live key, names it in a seat role
//! (`head`, `answers`, `cites`, `under`, `voice`), and it is a seat-family row
//! of a key in S. A gap rises through nothing else, so a stranger's row with
//! an invented name cannot stop a member's reply to it, and a member's widening
//! over an acceptance that is not complete is pending. A row that has a gap has
//! no shape yet: it is judged incomplete before it is judged unpresentable. The
//! act of a takedown, a flag or an author's deletion of content ignores a gap
//! behind its TARGET and nothing else does.
//!
//! A row left out, or pending, that a row read names is read as a stand-in,
//! which keeps the names of held rows. The unheld names a stand-in cuts are
//! `missing_links` for the whole reading and `missing_behind(rows)` for the
//! rows an answer rests on. Both lists, and `unplaced_ends`, are for
//! information: the row's own table decision is what a reading waits on.

use super::{
    fam, membership_leaf, names_of, Class, Key, PRow, RowId, P_DELEGATES, P_KEY_RECORD,
    P_KEY_REVOCATION, P_MEMBERSHIP, P_OBJECTION, P_OCCURRENCE, P_OCCURRENCE_REVOCATION, P_ROSTER,
    ROLE_HEAD,
};
use std::collections::{BTreeMap, BTreeSet};

/// What a row does to a seat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// A removal, resignation, eviction, revocation, withdrawal, objection or
    /// roster version.
    End,
    /// A proposal, acceptance, widening, occurrence, conferral or key record.
    Add,
    /// Anything else.
    Other,
}

/// Whether a held row can be presented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shape {
    Presentable,
    Cannot(Class),
}

/// One held row, as far as the table reads it.
#[derive(Clone, Debug)]
pub(super) struct Item {
    pub id: RowId,
    /// The keys with a verified voice on it.
    pub signers: BTreeSet<Key>,
    pub kind: Kind,
    /// It is over the roster the reading reads.
    pub over_roster: bool,
    /// Its names that are not held or cannot be presented: its direct gap.
    pub lacks: BTreeSet<RowId>,
    pub shape: Shape,
    /// The rows it names that are held.
    pub names: Vec<RowId>,
    /// Of those, the ones it names in a seat role.
    pub seat_names: BTreeSet<RowId>,
    /// It is a row of a seat family.
    pub seat_family: bool,
    /// This reading's own selectors found it.
    pub found: bool,
    /// The identity an own-voiced add speaks for.
    pub own_voice_of: Option<Key>,
    /// The keys it offers a seat.
    pub offers: BTreeSet<Key>,
    /// It is a proposal: it offers no seat before it is accepted.
    pub proposal: bool,
    /// An owner binding held in one voice only.
    pub half_binding: bool,
    /// It is reached only through a row signed outside S.
    pub via_outsider: bool,
    /// The keys it ends.
    pub ends: BTreeSet<Key>,
    /// A takedown, a flag or an author's deletion of content: the target
    /// whose gap it ignores.
    pub act_on: Option<RowId>,
}

/// What the caller asked.
#[derive(Clone, Debug, Default)]
pub(super) struct Ask {
    /// Rows asked for by id.
    pub rows: BTreeSet<RowId>,
    /// The founding row of the room.
    pub founding: Option<RowId>,
    /// The identities the read is about.
    pub about: BTreeSet<Key>,
    /// ENDS that count as a live key's: held good by `trusted_through` of a
    /// key live with that end left out, and the answer of the key a
    /// live-signed proposal targets. Other kinds are not read from here.
    pub as_live: BTreeSet<RowId>,
}

/// What the reading does with one row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Decision {
    Read,
    Wait,
    /// An add not yet in: reported, and no wait.
    Pending,
    /// Left out and reported.
    LeftOut,
    /// Read as a row of no kind, keeping its names.
    StandIn,
    Error(Class),
}

/// The class of a held row, by its family and row type.
pub(super) fn kind_of(r: &PRow) -> Kind {
    let leaf = membership_leaf(r);
    let leaf = leaf.as_deref();
    let version = fam(r, P_ROSTER) && !names_of(r, &[ROLE_HEAD]).is_empty();
    if fam(r, P_KEY_REVOCATION)
        || fam(r, P_OCCURRENCE_REVOCATION)
        || fam(r, P_OBJECTION)
        || r.row_type == "withdraws"
        || version
        || (fam(r, P_MEMBERSHIP) && matches!(leaf, Some("removal" | "resignation")))
    {
        Kind::End
    } else if fam(r, P_OCCURRENCE)
        || fam(r, P_DELEGATES)
        || fam(r, P_KEY_RECORD)
        || (fam(r, P_MEMBERSHIP) && matches!(leaf, Some("proposal" | "acceptance" | "widening")))
    {
        Kind::Add
    } else {
        Kind::Other
    }
}

/// A device's add held in the PERSON's proven voice only.
#[derive(Clone, Debug)]
pub(super) struct HeldAdd {
    pub id: RowId,
    /// A live key of `person` proves it.
    pub proven_by_live: bool,
    pub person: Key,
    pub device: Key,
    /// The add names both the device's key and the person.
    pub names_both: bool,
    /// The device's own voice on it is held.
    pub device_voice_held: bool,
}

/// An END that claims the person (`iss`) and is signed by the device's key.
#[derive(Clone, Debug)]
pub(super) struct DeviceEnd {
    pub id: RowId,
    pub claimed_iss: Key,
    /// Its signature checks under a held record of the device's key.
    pub signature_checks: bool,
    pub over_roster: bool,
    pub ends: BTreeSet<Key>,
}

/// What a reading waits for where a device's END depends on an add held in
/// the person's voice: the device's missing voice, never the END.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DeviceWait {
    /// The key whose voice on the add is missing.
    pub missing_voice_of: Key,
    pub add: RowId,
}

/// A held add that lacks only a proof waits, and is not "not a device", when
/// all of these hold: a live key of the person proves it and it names the
/// device's key and the person; the device's END claims the person and its
/// signature checks under a held record of the device's key; the END is over
/// the roster being read and ends a key of S; no eviction of the device by
/// the person is held.
pub(super) fn device_voice_wait(
    add: &HeldAdd,
    ends: &[DeviceEnd],
    evicted_by_person: bool,
    s: &BTreeSet<Key>,
) -> Option<DeviceWait> {
    let waits = add.proven_by_live
        && add.names_both
        && !add.device_voice_held
        && !evicted_by_person
        && ends.iter().any(|e| {
            e.claimed_iss == add.person
                && e.signature_checks
                && e.over_roster
                && e.ends.iter().any(|k| s.contains(k))
        });
    waits.then(|| DeviceWait {
        missing_voice_of: add.device.clone(),
        add: add.id,
    })
}

/// The table's answer.
#[derive(Clone, Debug, Default)]
pub(super) struct Decided {
    pub rows: BTreeMap<RowId, Decision>,
    /// Ends of a key of S by a key outside S: reported, never waited on.
    pub unplaced_ends: BTreeSet<RowId>,
    /// The unheld names that stand-ins in the past of a row read cut. For
    /// information; an act that depends on rows asks [`Decided::missing_behind`].
    pub missing_links: BTreeSet<RowId>,
    /// Per row read: the unheld names cut by the stand-ins behind it.
    behind: BTreeMap<RowId, BTreeSet<RowId>>,
    /// The rows decided pending, also where a row read names one and it is
    /// read as a stand-in.
    pub pending: BTreeSet<RowId>,
}

impl Decided {
    /// The unheld names cut behind THESE rows: the links the answer that rests
    /// on them is missing. `missing_links` and `unplaced_ends` are for
    /// information: a caller that deletes or hands out keys refuses only
    /// where a held row signed by a live key names the unknown signer, and
    /// only for the key concerned.
    pub(super) fn missing_behind(&self, rows: &BTreeSet<RowId>) -> BTreeSet<RowId> {
        rows.iter()
            .filter_map(|r| self.behind.get(r))
            .flatten()
            .copied()
            .collect()
    }
}

/// A row without an author is counted: its voices are the keys that stand
/// behind it. Only the voices of keys in S (a key, or the person it signs for)
/// are kept, and the signer is the lowest of those. A counted row with no
/// voice left is read as a row of no kind: `None`. An authored row, and the
/// founding record of a room, are returned as they are.
pub(super) fn counted_by(r: &PRow, s: &BTreeSet<Key>) -> Option<PRow> {
    let founding = fam(r, P_ROSTER) && names_of(r, &[ROLE_HEAD]).is_empty();
    if r.author.is_some() || founding {
        return Some(r.clone());
    }
    let mut out = r.clone();
    out.voices
        .retain(|v| s.contains(&v.key) || s.contains(&v.iss));
    out.signer = out.voices.first()?.key.clone();
    Some(out)
}

/// The live keys, and the keys an incomplete counted offer of a live key
/// offers a seat; the keys of a possibly live person are possibly live.
pub(super) fn possibly_live(
    live: &BTreeSet<Key>,
    items: &[Item],
    keys_of: &BTreeMap<Key, BTreeSet<Key>>,
) -> BTreeSet<Key> {
    let mut out = live.clone();
    for i in items.iter().filter(|i| !i.lacks.is_empty() && !i.proposal) {
        if i.signers.iter().any(|k| live.contains(k)) {
            out.extend(i.offers.iter().cloned());
        }
    }
    let devices: Vec<Key> = out
        .iter()
        .flat_map(|k| keys_of.get(k).into_iter().flatten().cloned())
        .collect();
    out.extend(devices);
    out
}

fn live_row(i: &Item, live: &BTreeSet<Key>, ask: &Ask) -> bool {
    i.signers.iter().any(|k| live.contains(k))
        || (i.kind == Kind::End && ask.as_live.contains(&i.id))
}

/// Whether the gap of `n` rises into `from`, which names it.
fn rises(n: &Item, from: &Item, s: &BTreeSet<Key>, live: &BTreeSet<Key>, ask: &Ask) -> bool {
    (live_row(n, live, ask) && n.found)
        || (from.kind != Kind::Other
            && live_row(from, live, ask)
            && from.seat_names.contains(&n.id)
            && n.seat_family
            && n.signers.iter().any(|k| s.contains(k)))
}

/// Which rows have a gap: the direct one, and what rises into them.
fn gaps(items: &[Item], s: &BTreeSet<Key>, live: &BTreeSet<Key>, ask: &Ask) -> BTreeSet<RowId> {
    let by_id: BTreeMap<RowId, &Item> = items.iter().map(|i| (i.id, i)).collect();
    let direct = |i: &Item| i.lacks.iter().any(|l| Some(*l) != i.act_on);
    let mut g: BTreeSet<RowId> = items.iter().filter(|i| direct(i)).map(|i| i.id).collect();
    loop {
        let before = g.len();
        for i in items {
            if g.contains(&i.id) {
                continue;
            }
            let up =
                i.names.iter().filter(|n| Some(**n) != i.act_on).any(|n| {
                    g.contains(n) && by_id.get(n).is_some_and(|m| rises(m, i, s, live, ask))
                });
            if up {
                g.insert(i.id);
            }
        }
        if g.len() == before {
            return g;
        }
    }
}

fn decide_one(i: &Item, gap: bool, s: &BTreeSet<Key>, live: &BTreeSet<Key>, ask: &Ask) -> Decision {
    let cannot = match i.shape {
        Shape::Presentable => None,
        Shape::Cannot(c) => Some(c),
    };
    if ask.rows.contains(&i.id) || ask.founding == Some(i.id) {
        return match (gap, cannot) {
            (true, _) => Decision::Wait,
            (false, Some(_)) => Decision::Error(Class::B),
            (false, None) => Decision::Read,
        };
    }
    if i.half_binding {
        return Decision::Pending;
    }
    if i.via_outsider {
        return Decision::StandIn;
    }
    let by_live = live_row(i, live, ask);
    // A live key's row this reading's selectors did not find stands in where
    // it has a gap: it never stops the reading by itself.
    if by_live && gap && !i.found {
        return Decision::StandIn;
    }
    if by_live && (i.kind != Kind::Other || i.over_roster) {
        return match (gap, cannot, i.kind) {
            (true, _, Kind::Add) => match &i.own_voice_of {
                Some(k) if ask.about.contains(k) => Decision::Wait,
                _ => Decision::Pending,
            },
            (true, _, _) => Decision::Wait,
            (false, Some(Class::A), _) => Decision::StandIn,
            (false, Some(Class::B), _) => Decision::Error(Class::B),
            (false, None, _) => Decision::Read,
        };
    }
    let in_s = by_live || i.signers.iter().any(|k| s.contains(k));
    if !in_s && i.kind == Kind::End {
        return Decision::LeftOut;
    }
    match (gap, cannot) {
        (true, _) if in_s => Decision::LeftOut,
        (true, _) => Decision::StandIn,
        (false, Some(_)) => Decision::StandIn,
        (false, None) => Decision::Read,
    }
}

/// Decide every row once. `live` is the live and possibly live keys.
pub(super) fn decide(
    items: &[Item],
    s: &BTreeSet<Key>,
    live: &BTreeSet<Key>,
    ask: &Ask,
) -> Decided {
    let gap = gaps(items, s, live, ask);
    let mut out: BTreeMap<RowId, Decision> = items
        .iter()
        .map(|i| (i.id, decide_one(i, gap.contains(&i.id), s, live, ask)))
        .collect();
    let pending: BTreeSet<RowId> = out
        .iter()
        .filter(|(_, d)| **d == Decision::Pending)
        .map(|(i, _)| *i)
        .collect();
    // A row left out, or pending, that a row read, or a stand-in, names is
    // read as a stand-in: it keeps its names, so the order among held rows
    // holds. A pending row stays on the pending list.
    let by_id: BTreeMap<RowId, &Item> = items.iter().map(|i| (i.id, i)).collect();
    // Only a row the reading stands behind starts the walk: a row read that
    // a key of S or a live key signed, or that was asked for.
    let mut stack: Vec<RowId> = items
        .iter()
        .filter(|i| out.get(&i.id) == Some(&Decision::Read))
        .filter(|i| {
            live_row(i, live, ask)
                || i.signers.iter().any(|k| s.contains(k))
                || ask.rows.contains(&i.id)
                || ask.founding == Some(i.id)
        })
        .map(|i| i.id)
        .collect();
    let mut seen: BTreeSet<RowId> = stack.iter().copied().collect();
    let mut missing_links: BTreeSet<RowId> = BTreeSet::new();
    while let Some(id) = stack.pop() {
        let Some(i) = by_id.get(&id) else { continue };
        if out.get(&id) == Some(&Decision::StandIn) {
            missing_links.extend(i.lacks.iter().filter(|l| Some(**l) != i.act_on).copied());
        }
        for n in i.names.iter().filter(|n| Some(**n) != i.act_on) {
            if matches!(out.get(n), Some(Decision::LeftOut | Decision::Pending)) {
                out.insert(*n, Decision::StandIn);
            }
            if out.get(n) == Some(&Decision::StandIn) && seen.insert(*n) {
                stack.push(*n);
            }
        }
    }
    let behind: BTreeMap<RowId, BTreeSet<RowId>> = items
        .iter()
        .filter(|i| out.get(&i.id) == Some(&Decision::Read))
        .map(|i| {
            let mut links: BTreeSet<RowId> = BTreeSet::new();
            let mut seen: BTreeSet<RowId> = BTreeSet::new();
            let mut stack: Vec<RowId> = i
                .names
                .iter()
                .filter(|n| Some(**n) != i.act_on)
                .copied()
                .collect();
            while let Some(n) = stack.pop() {
                if out.get(&n) != Some(&Decision::StandIn) || !seen.insert(n) {
                    continue;
                }
                if let Some(m) = by_id.get(&n) {
                    links.extend(m.lacks.iter().filter(|l| Some(**l) != m.act_on).copied());
                    stack.extend(m.names.iter().filter(|x| Some(**x) != m.act_on).copied());
                }
            }
            (i.id, links)
        })
        .collect();
    let unplaced_ends = items
        .iter()
        .filter(|i| i.kind == Kind::End && !i.signers.iter().any(|k| s.contains(k)))
        .filter(|i| i.ends.iter().any(|k| s.contains(k)))
        .map(|i| i.id)
        .collect();
    Decided {
        rows: out,
        unplaced_ends,
        missing_links,
        behind,
        pending,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(n: u8) -> Key {
        format!("key-{n}")
    }
    fn id(n: u8) -> RowId {
        RowId([n; 32])
    }
    /// Key 1 is live, key 2 is in S and not live, key 3 is outside S.
    fn world() -> (BTreeSet<Key>, BTreeSet<Key>) {
        ([k(1), k(2)].into(), [k(1)].into())
    }
    fn item(n: u8, by: u8, kind: Kind) -> Item {
        Item {
            id: id(n),
            signers: [k(by)].into(),
            kind,
            over_roster: true,
            lacks: BTreeSet::new(),
            shape: Shape::Presentable,
            names: Vec::new(),
            seat_names: BTreeSet::new(),
            seat_family: true,
            found: true,
            own_voice_of: None,
            offers: BTreeSet::new(),
            proposal: false,
            half_binding: false,
            via_outsider: false,
            ends: BTreeSet::new(),
            act_on: None,
        }
    }
    /// A direct gap: one name that is not held.
    fn gap(mut i: Item) -> Item {
        i.lacks.insert(id(200));
        i
    }
    fn naming(mut i: Item, n: &[u8]) -> Item {
        i.names = n.iter().map(|x| id(*x)).collect();
        i
    }
    fn cannot(mut i: Item, c: Class) -> Item {
        i.shape = Shape::Cannot(c);
        i
    }
    fn all(items: &[Item], ask: &Ask) -> Decided {
        let (s, live) = world();
        decide(items, &s, &live, ask)
    }
    fn one(i: Item, ask: &Ask) -> Decision {
        let n = i.id;
        all(&[i], ask).rows[&n]
    }
    fn plain(i: Item) -> Decision {
        one(i, &Ask::default())
    }
    fn asking(n: u8) -> Ask {
        Ask {
            rows: [id(n)].into(),
            ..Ask::default()
        }
    }

    // Row 1: asked by the caller, or the founding row.
    #[test]
    fn an_asked_row_is_read_waits_or_errors() {
        let a = asking(1);
        assert_eq!(one(item(1, 3, Kind::Other), &a), Decision::Read);
        assert_eq!(one(gap(item(1, 3, Kind::Other)), &a), Decision::Wait);
        assert_eq!(
            one(cannot(item(1, 3, Kind::Other), Class::A), &a),
            Decision::Error(Class::B)
        );
    }

    #[test]
    fn an_asked_row_with_a_gap_waits_whatever_its_shape() {
        let a = asking(1);
        assert_eq!(
            one(gap(cannot(item(1, 3, Kind::End), Class::A)), &a),
            Decision::Wait
        );
    }

    #[test]
    fn the_founding_row_waits_like_an_asked_row() {
        let a = Ask {
            founding: Some(id(1)),
            ..Ask::default()
        };
        assert_eq!(one(gap(item(1, 3, Kind::Add)), &a), Decision::Wait);
    }

    #[test]
    fn the_same_row_not_asked_by_an_outsider_is_a_stand_in() {
        assert_eq!(plain(gap(item(1, 3, Kind::Other))), Decision::StandIn);
    }

    // Row 2: an END by a live key.
    #[test]
    fn an_end_by_a_live_key_is_read_or_waits() {
        assert_eq!(plain(item(1, 1, Kind::End)), Decision::Read);
        assert_eq!(plain(gap(item(1, 1, Kind::End))), Decision::Wait);
    }

    #[test]
    fn an_end_by_a_live_key_that_cannot_be_presented_errors_or_stands_in_by_class() {
        assert_eq!(
            plain(cannot(item(1, 1, Kind::End), Class::B)),
            Decision::Error(Class::B)
        );
        assert_eq!(
            plain(cannot(item(1, 1, Kind::End), Class::A)),
            Decision::StandIn
        );
    }

    #[test]
    fn an_end_whose_head_is_not_held_waits_though_it_cannot_be_presented_yet() {
        assert_eq!(
            plain(gap(cannot(item(1, 1, Kind::End), Class::A))),
            Decision::Wait
        );
        assert_eq!(
            plain(gap(cannot(item(1, 1, Kind::Add), Class::A))),
            Decision::Pending
        );
        assert_eq!(
            plain(gap(cannot(item(1, 1, Kind::Other), Class::B))),
            Decision::Wait
        );
    }

    #[test]
    fn the_same_end_by_a_key_in_s_that_is_not_live_is_left_out() {
        assert_eq!(plain(gap(item(1, 2, Kind::End))), Decision::LeftOut);
    }

    #[test]
    fn an_end_by_a_key_outside_s_is_left_out_complete_or_not() {
        assert_eq!(plain(item(1, 3, Kind::End)), Decision::LeftOut);
        assert_eq!(plain(gap(item(1, 3, Kind::End))), Decision::LeftOut);
    }

    #[test]
    fn an_end_by_a_member_of_s_is_read_when_complete() {
        assert_eq!(plain(item(1, 2, Kind::End)), Decision::Read);
    }

    #[test]
    fn an_end_by_an_outsider_that_a_row_read_names_is_a_stand_in() {
        let d = all(
            &[naming(item(1, 1, Kind::Other), &[2]), item(2, 3, Kind::End)],
            &Ask::default(),
        );
        assert_eq!(d.rows[&id(2)], Decision::StandIn);
    }

    #[test]
    fn an_end_over_an_add_that_is_pending_waits_for_the_gap_it_inherits() {
        let mut end = naming(item(2, 1, Kind::End), &[1]);
        end.seat_names = [id(1)].into();
        let d = all(&[gap(item(1, 1, Kind::Add)), end], &Ask::default());
        assert_eq!(d.rows[&id(1)], Decision::Pending);
        assert_eq!(d.rows[&id(2)], Decision::Wait);
    }

    // Row 3: an ADD by a live key.
    #[test]
    fn an_add_by_a_live_key_is_read_or_pending() {
        assert_eq!(plain(item(1, 1, Kind::Add)), Decision::Read);
        assert_eq!(plain(gap(item(1, 1, Kind::Add))), Decision::Pending);
    }

    #[test]
    fn an_own_voiced_add_waits_a_read_about_that_identity_only() {
        let mut a = gap(item(1, 1, Kind::Add));
        a.own_voice_of = Some(k(1));
        let about = Ask {
            about: [k(1)].into(),
            ..Ask::default()
        };
        assert_eq!(one(a.clone(), &about), Decision::Wait);
        assert_eq!(plain(a), Decision::Pending);
    }

    #[test]
    fn an_add_by_a_live_key_that_cannot_be_presented_errors_or_stands_in_by_class() {
        assert_eq!(
            plain(cannot(item(1, 1, Kind::Add), Class::B)),
            Decision::Error(Class::B)
        );
        assert_eq!(
            plain(cannot(item(1, 1, Kind::Add), Class::A)),
            Decision::StandIn
        );
    }

    #[test]
    fn the_same_add_by_a_key_in_s_that_is_not_live_is_left_out() {
        assert_eq!(plain(gap(item(1, 2, Kind::Add))), Decision::LeftOut);
    }

    // Row 4: anything else by a live key, over this roster.
    #[test]
    fn another_row_of_a_live_key_over_the_roster_is_read_or_waits() {
        assert_eq!(plain(item(1, 1, Kind::Other)), Decision::Read);
        assert_eq!(plain(gap(item(1, 1, Kind::Other))), Decision::Wait);
    }

    #[test]
    fn another_row_of_a_live_key_that_cannot_be_presented_errors_or_stands_in_by_class() {
        assert_eq!(
            plain(cannot(item(1, 1, Kind::Other), Class::B)),
            Decision::Error(Class::B)
        );
        assert_eq!(
            plain(cannot(item(1, 1, Kind::Other), Class::A)),
            Decision::StandIn
        );
    }

    #[test]
    fn the_same_row_of_a_live_key_over_another_roster_is_left_out() {
        let mut o = gap(item(1, 1, Kind::Other));
        o.over_roster = false;
        assert_eq!(plain(o), Decision::LeftOut);
    }

    // Row 5: any other signer in S.
    #[test]
    fn a_row_of_a_key_in_s_that_is_not_live_is_read_left_out_or_a_stand_in() {
        assert_eq!(plain(item(1, 2, Kind::Other)), Decision::Read);
        assert_eq!(plain(gap(item(1, 2, Kind::Other))), Decision::LeftOut);
        assert_eq!(
            plain(cannot(item(1, 2, Kind::Other), Class::B)),
            Decision::StandIn
        );
    }

    // Row 6: a signer outside S, only named.
    #[test]
    fn a_row_of_a_key_outside_s_is_read_or_a_stand_in() {
        assert_eq!(plain(item(1, 3, Kind::Add)), Decision::Read);
        assert_eq!(plain(gap(item(1, 3, Kind::Add))), Decision::StandIn);
        assert_eq!(
            plain(cannot(item(1, 3, Kind::Add), Class::B)),
            Decision::StandIn
        );
    }

    // Where a gap rises.
    #[test]
    fn a_members_reply_to_a_strangers_row_with_an_invented_name_is_read() {
        let d = all(
            &[
                naming(item(2, 1, Kind::Other), &[1]),
                gap(item(1, 3, Kind::Other)),
            ],
            &Ask::default(),
        );
        assert_eq!(d.rows[&id(2)], Decision::Read);
        assert_eq!(d.rows[&id(1)], Decision::StandIn);
        assert!(d.missing_links.contains(&id(200)));
    }

    #[test]
    fn the_same_reply_to_a_live_keys_row_found_by_the_reading_waits() {
        let mut m = gap(item(1, 1, Kind::Other));
        m.found = true;
        let d = all(
            &[naming(item(2, 1, Kind::Other), &[1]), m.clone()],
            &Ask::default(),
        );
        assert_eq!(d.rows[&id(2)], Decision::Wait);
        m.found = false;
        let d = all(&[naming(item(2, 1, Kind::Other), &[1]), m], &Ask::default());
        assert_eq!(d.rows[&id(2)], Decision::Read);
        assert_eq!(d.rows[&id(1)], Decision::StandIn);
    }

    #[test]
    fn the_links_missing_behind_a_row_are_those_of_the_stand_ins_it_rests_on() {
        // Row 1 (a member's reply) rests on stand-in 3 (cut link 200); row 2
        // rests on nothing. A stranger's row 4, naming row 2, adds nothing.
        let mut stranger = gap(item(3, 3, Kind::Other));
        stranger.lacks = [id(200)].into();
        let d = all(
            &[
                naming(item(1, 1, Kind::Other), &[3]),
                item(2, 1, Kind::Other),
                stranger,
            ],
            &Ask::default(),
        );
        assert_eq!(
            d.missing_behind(&BTreeSet::from([id(1)])),
            BTreeSet::from([id(200)])
        );
        assert!(d.missing_behind(&BTreeSet::from([id(2)])).is_empty());
    }

    #[test]
    fn a_pending_row_that_a_row_read_names_is_a_stand_in_and_stays_pending() {
        let mut half = item(1, 1, Kind::Other);
        half.half_binding = true;
        let d = all(
            &[naming(item(2, 1, Kind::Other), &[1]), half],
            &Ask::default(),
        );
        assert_eq!(d.rows[&id(1)], Decision::StandIn);
        assert!(d.pending.contains(&id(1)));
        assert_eq!(d.rows[&id(2)], Decision::Read);
    }

    #[test]
    fn a_widening_over_an_acceptance_that_is_not_complete_is_pending() {
        let mut w = naming(item(2, 1, Kind::Add), &[1]);
        w.seat_names = [id(1)].into();
        let accept = gap(item(1, 2, Kind::Add));
        let d = all(&[w.clone(), accept], &Ask::default());
        assert_eq!(d.rows[&id(2)], Decision::Pending);
        // The twin: the acceptance is a stranger's, and rises into nothing.
        let d = all(&[w, gap(item(1, 3, Kind::Add))], &Ask::default());
        assert_eq!(d.rows[&id(2)], Decision::Read);
    }

    #[test]
    fn a_takedown_of_content_that_names_an_invented_row_is_read() {
        let mut t = item(1, 1, Kind::Other);
        t.lacks = [id(9)].into();
        t.names = vec![id(9)];
        t.act_on = Some(id(9));
        assert_eq!(plain(t.clone()), Decision::Read);
        // The twin: a withdrawal of a grant has no such target.
        t.act_on = None;
        assert_eq!(plain(t), Decision::Wait);
    }

    #[test]
    fn the_gap_behind_a_target_is_not_a_missing_link() {
        let mut t = naming(item(1, 1, Kind::Other), &[2]);
        t.act_on = Some(id(2));
        let d = all(&[t, gap(item(2, 3, Kind::Other))], &Ask::default());
        assert_eq!(d.rows[&id(1)], Decision::Read);
        assert!(d.missing_links.is_empty());
    }

    // What joins the cells.
    #[test]
    fn a_row_left_out_that_a_row_read_names_is_a_stand_in_and_so_is_what_it_names() {
        let top = naming(item(1, 1, Kind::Other), &[2]);
        let mid = naming(gap(item(2, 2, Kind::Other)), &[3]);
        let low = gap(item(3, 2, Kind::Other));
        let unnamed = gap(item(4, 2, Kind::Other));
        let d = all(&[top, mid, low, unnamed], &Ask::default());
        assert_eq!(d.rows[&id(2)], Decision::StandIn);
        assert_eq!(d.rows[&id(3)], Decision::StandIn);
        assert_eq!(d.rows[&id(4)], Decision::LeftOut);
    }

    #[test]
    fn a_row_reached_only_through_an_outsider_is_a_stand_in_whoever_signed_it() {
        let mut r = item(1, 1, Kind::Other);
        r.via_outsider = true;
        assert_eq!(plain(r.clone()), Decision::StandIn);
        r.via_outsider = false;
        assert_eq!(plain(r), Decision::Read);
    }

    #[test]
    fn an_end_held_good_by_the_caller_counts_as_a_live_keys_row() {
        let i = gap(item(1, 2, Kind::End));
        let ask = Ask {
            as_live: [id(1)].into(),
            ..Ask::default()
        };
        assert_eq!(one(i.clone(), &ask), Decision::Wait);
        assert_eq!(plain(i), Decision::LeftOut);
    }

    #[test]
    fn a_decline_named_as_live_never_waits_the_room() {
        let i = gap(item(1, 2, Kind::Other));
        let ask = Ask {
            as_live: [id(1)].into(),
            ..Ask::default()
        };
        assert_eq!(one(i, &ask), Decision::LeftOut);
    }

    #[test]
    fn a_half_signed_binding_is_pending_and_never_a_wait() {
        let mut b = gap(item(1, 3, Kind::Other));
        b.half_binding = true;
        assert_eq!(plain(b.clone()), Decision::Pending);
        assert_eq!(one(b, &asking(1)), Decision::Wait);
    }

    #[test]
    fn an_end_of_a_key_of_s_by_an_outsider_is_reported_and_never_waited_on() {
        let mut e = gap(item(1, 3, Kind::End));
        e.ends = [k(1)].into();
        let mut twin = gap(item(2, 2, Kind::End));
        twin.ends = [k(1)].into();
        let d = all(&[e, twin], &Ask::default());
        assert!(d.unplaced_ends.contains(&id(1)) && !d.unplaced_ends.contains(&id(2)));
        assert_ne!(d.rows[&id(1)], Decision::Wait);
    }

    // Voices of a counted row.
    fn widening(voices: &[(u8, u8, u8)]) -> PRow {
        use super::super::fixtures::{map, row, text, v};
        let vs: Vec<_> = voices.iter().map(|(a, b, c)| v(*a, *b, *c)).collect();
        row(
            1,
            "membership:{stage}",
            2,
            None,
            map(vec![("dimension", text("membership:widening"))]),
            &vs,
        )
    }
    fn real(n: u8) -> Key {
        super::super::fixtures::key(n)
    }

    #[test]
    fn a_counted_row_keeps_only_the_voices_of_keys_in_s() {
        let r = widening(&[(1, 9, 9), (2, 1, 1), (3, 2, 2)]);
        let s: BTreeSet<Key> = [real(1), real(2)].into();
        let c = counted_by(&r, &s).expect("a voice is left");
        let kept: Vec<Key> = c.voices.iter().map(|v| v.key.clone()).collect();
        assert_eq!(kept, vec![real(1), real(2)]);
        assert_eq!(c.signer, real(1));
    }

    #[test]
    fn the_signer_is_the_lowest_voice_left_not_the_lowest_of_all() {
        // The stranger's statement has the lowest id; the member signs.
        let r = widening(&[(1, 9, 9), (2, 1, 1)]);
        let s: BTreeSet<Key> = [real(1)].into();
        assert_eq!(counted_by(&r, &s).expect("kept").signer, real(1));
    }

    #[test]
    fn a_device_signing_as_a_person_of_s_is_kept() {
        let r = widening(&[(1, 9, 1)]);
        let s: BTreeSet<Key> = [real(1)].into();
        assert!(counted_by(&r, &s).is_some());
    }

    #[test]
    fn a_counted_row_with_no_voice_in_s_is_a_row_of_no_kind() {
        let r = widening(&[(1, 9, 9), (2, 8, 8)]);
        let s: BTreeSet<Key> = [real(1)].into();
        assert!(counted_by(&r, &s).is_none());
    }

    #[test]
    fn an_authored_row_is_returned_as_it_is() {
        use super::super::fixtures::{map, row, v};
        let r = row(1, "key:record", 2, Some(1), map(vec![]), &[v(1, 2, 1)]);
        assert!(counted_by(&r, &BTreeSet::new()).is_some());
    }

    // PENDING ON THE KERNEL'S NEXT RELEASE: a member's own voice on a widening
    // is kept, so a member who adds their voice to the widening that seated K
    // and withdraws it still ends K's seat in the kernel. The expected answer
    // is stated here and nowhere else; it changes with the kernel.
    const MEMBERS_VOICE_ON_A_WIDENING_IS_KEPT: bool = true;

    #[test]
    fn a_members_voice_on_a_widening_is_kept_until_the_kernel_stops_counting_it() {
        let r = widening(&[(1, 1, 1), (2, 2, 2)]);
        let s: BTreeSet<Key> = [real(1), real(2)].into();
        let kept = counted_by(&r, &s).expect("kept").voices.len() == 2;
        assert_eq!(kept, MEMBERS_VOICE_ON_A_WIDENING_IS_KEPT);
    }

    // Possibly live.
    #[test]
    fn a_key_an_incomplete_offer_of_a_live_key_offers_a_seat_is_possibly_live() {
        let mut a = gap(item(1, 1, Kind::Add));
        a.offers = [k(5)].into();
        let mut other = gap(item(2, 2, Kind::Add));
        other.offers = [k(6)].into();
        let (_, live) = world();
        let p = possibly_live(&live, &[a, other], &BTreeMap::new());
        assert!(p.contains(&k(5)) && !p.contains(&k(6)) && p.contains(&k(1)));
    }

    #[test]
    fn a_proposal_offers_no_seat_and_a_possibly_live_persons_devices_are_possibly_live() {
        let mut prop = gap(item(1, 1, Kind::Add));
        prop.offers = [k(5)].into();
        prop.proposal = true;
        let mut widening = gap(item(2, 1, Kind::Add));
        widening.offers = [k(7)].into();
        let (_, live) = world();
        let devices = BTreeMap::from([(k(7), BTreeSet::from([k(8)]))]);
        let p = possibly_live(&live, &[prop, widening], &devices);
        assert!(!p.contains(&k(5)) && p.contains(&k(7)) && p.contains(&k(8)));
    }

    // The class of a held row, read from a presented row.
    #[test]
    fn a_row_is_classed_by_its_family_and_stage() {
        use super::super::fixtures::{map, row, text, v};
        let p = |leaf: &str| map(vec![("dimension", text(&format!("membership:{leaf}")))]);
        let r = |fam: &str, leaf: &str| row(1, fam, 1, None, p(leaf), &[v(1, 1, 1)]);
        assert_eq!(kind_of(&r("membership:{stage}", "removal")), Kind::End);
        assert_eq!(kind_of(&r("membership:{stage}", "widening")), Kind::Add);
        assert_eq!(kind_of(&r("membership:{stage}", "decline")), Kind::Other);
        assert_eq!(kind_of(&r("key:revocation", "x")), Kind::End);
        assert_eq!(kind_of(&r("self:delegates_to", "x")), Kind::Add);
        assert_eq!(kind_of(&r("act:ack", "x")), Kind::Other);
    }

    // Property: rows signed only by strangers change no answer.
    fn lcg(x: &mut u64) -> u64 {
        *x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *x >> 33
    }

    fn random_item(x: &mut u64, n: u8, signers: &[u8], pool: u8) -> Item {
        let kind = [Kind::End, Kind::Add, Kind::Other][(lcg(x) % 3) as usize];
        let mut i = item(n, signers[(lcg(x) as usize) % signers.len()], kind);
        i.over_roster = !lcg(x).is_multiple_of(4);
        i.found = lcg(x).is_multiple_of(2);
        i.seat_family = !lcg(x).is_multiple_of(3);
        if lcg(x).is_multiple_of(3) {
            i.lacks.insert(id(200));
        }
        if lcg(x).is_multiple_of(5) {
            i.shape = Shape::Cannot(if lcg(x).is_multiple_of(2) {
                Class::A
            } else {
                Class::B
            });
        }
        for _ in 0..(lcg(x) % 3) {
            let m = (lcg(x) % u64::from(pool)) as u8 + 1;
            if m != n {
                i.names.push(id(m));
                if lcg(x).is_multiple_of(2) {
                    i.seat_names.insert(id(m));
                }
            }
        }
        i
    }

    #[test]
    fn rows_signed_only_by_strangers_change_no_answer() {
        let mut x = 7u64;
        for _ in 0..300 {
            // Members 1 and 2 sign the original rows 1..=8; strangers 3 and 4
            // sign rows 20.., which only name the original rows.
            let members: Vec<Item> = (1..=8)
                .map(|n| random_item(&mut x, n, &[1, 2], 8))
                .collect();
            let (s, live) = world();
            let ask = Ask::default();
            let before = decide(&members, &s, &live, &ask);
            let mut more = members.clone();
            for n in 20..26 {
                more.push(random_item(&mut x, n, &[3, 4], 8));
            }
            let after = decide(&more, &s, &live, &ask);
            for m in &members {
                assert_eq!(before.rows[&m.id], after.rows[&m.id], "row {:?}", m.id);
            }
            assert_eq!(before.missing_links, after.missing_links);
        }
    }

    // Case b: a device's add held in the person's voice only.
    fn held_add() -> HeldAdd {
        HeldAdd {
            id: id(1),
            proven_by_live: true,
            person: k(1),
            device: k(5),
            names_both: true,
            device_voice_held: false,
        }
    }
    fn device_end() -> DeviceEnd {
        DeviceEnd {
            id: id(2),
            claimed_iss: k(1),
            signature_checks: true,
            over_roster: true,
            ends: [k(2)].into(),
        }
    }
    fn waits(add: &HeldAdd, e: DeviceEnd, evicted: bool) -> Option<DeviceWait> {
        let (s, _) = world();
        device_voice_wait(add, &[e], evicted, &s)
    }

    #[test]
    fn an_add_that_lacks_only_the_devices_voice_waits_for_that_voice() {
        assert_eq!(
            waits(&held_add(), device_end(), false),
            Some(DeviceWait {
                missing_voice_of: k(5),
                add: id(1)
            })
        );
    }

    #[test]
    fn an_add_in_a_strangers_voice_does_not_wait() {
        let mut a = held_add();
        a.proven_by_live = false;
        assert_eq!(waits(&a, device_end(), false), None);
    }

    #[test]
    fn an_end_with_a_bad_signature_does_not_make_the_add_wait() {
        let mut e = device_end();
        e.signature_checks = false;
        assert_eq!(waits(&held_add(), e, false), None);
    }

    #[test]
    fn an_evicted_device_does_not_make_the_add_wait() {
        assert_eq!(waits(&held_add(), device_end(), true), None);
    }

    #[test]
    fn an_end_of_no_key_of_s_or_over_another_roster_does_not_make_the_add_wait() {
        let mut e = device_end();
        e.ends = [k(9)].into();
        assert_eq!(waits(&held_add(), e, false), None);
        let mut e = device_end();
        e.over_roster = false;
        assert_eq!(waits(&held_add(), e, false), None);
        let mut e = device_end();
        e.claimed_iss = k(7);
        assert_eq!(waits(&held_add(), e, false), None);
    }

    #[test]
    fn an_add_that_names_only_one_of_the_two_does_not_wait() {
        let mut a = held_add();
        a.names_both = false;
        assert_eq!(waits(&a, device_end(), false), None);
    }

    // A stranger can hold up nothing: the two cases of the lists.
    #[test]
    fn a_strangers_remove_of_a_member_is_left_out_and_waits_for_nothing() {
        // Key 3 is outside S and "removes" key 2, a key of S. The member's
        // own row is read; the END is left out and only listed.
        let mut end = item(1, 3, Kind::End);
        end.ends = [k(2)].into();
        let member = item(2, 2, Kind::Add);
        let d = all(&[end, member], &Ask::default());
        assert_eq!(d.rows[&id(1)], Decision::LeftOut);
        assert_eq!(d.rows[&id(2)], Decision::Read);
        assert!(d.unplaced_ends.contains(&id(1)));
        assert!(d.rows.values().all(|x| *x != Decision::Wait));
    }

    #[test]
    fn a_members_reply_to_a_strangers_gapped_row_is_read_and_deletes_stay_open() {
        let reply = naming(item(1, 1, Kind::Other), &[2]);
        let theirs = gap(item(2, 3, Kind::Other));
        let d = all(&[reply, theirs], &Ask::default());
        assert_eq!(d.rows[&id(1)], Decision::Read);
        assert_ne!(d.rows[&id(2)], Decision::Wait);
        // The cut link is listed behind the reply, for information only.
        assert!(d
            .missing_behind(&BTreeSet::from([id(1)]))
            .contains(&id(200)));
    }
}
