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
//!
//! "Incomplete" is a gap in the row's whole held past, direct or indirect: an
//! END is judged before the ADD it names is set aside. A row left out that a
//! row read names is read as a stand-in, which keeps its names.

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
    /// Some row of its whole held past is not held or not presentable.
    pub gap: bool,
    pub shape: Shape,
    /// The rows it names that are held.
    pub names: Vec<RowId>,
    /// The identity an own-voiced add speaks for.
    pub own_voice_of: Option<Key>,
    /// The keys it offers a seat.
    pub offers: BTreeSet<Key>,
    /// An owner binding held in one voice only.
    pub half_binding: bool,
    /// It is reached only through a row signed outside S.
    pub via_outsider: bool,
    /// A withdrawal of a founding record.
    pub withdraws_founding: bool,
    /// The keys it ends.
    pub ends: BTreeSet<Key>,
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
    /// Rows that count as a live key's: held good by `trusted_through` of a
    /// key live with that end left out, and the answer of the key a
    /// live-signed proposal targets.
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

/// The live keys, and the keys an incomplete row of a live key offers a seat.
pub(super) fn possibly_live(live: &BTreeSet<Key>, items: &[Item]) -> BTreeSet<Key> {
    let mut out = live.clone();
    for i in items.iter().filter(|i| i.gap) {
        if i.signers.iter().any(|k| live.contains(k)) {
            out.extend(i.offers.iter().cloned());
        }
    }
    out
}

/// A row by a live key, over the roster or an END or an ADD.
fn stands_with_live(i: &Item) -> bool {
    i.kind != Kind::Other || i.over_roster
}

fn decide_one(i: &Item, s: &BTreeSet<Key>, live: &BTreeSet<Key>, ask: &Ask) -> Decision {
    let cannot = match i.shape {
        Shape::Presentable => None,
        Shape::Cannot(c) => Some(c),
    };
    if ask.rows.contains(&i.id) || ask.founding == Some(i.id) {
        return match (cannot, i.gap) {
            (Some(_), _) => Decision::Error(Class::B),
            (None, true) => Decision::Wait,
            (None, false) => Decision::Read,
        };
    }
    if i.half_binding {
        return Decision::Pending;
    }
    if i.via_outsider {
        return Decision::StandIn;
    }
    if i.withdraws_founding && !i.signers.iter().any(|k| s.contains(k)) {
        return Decision::LeftOut;
    }
    let by_live = i.signers.iter().any(|k| live.contains(k)) || ask.as_live.contains(&i.id);
    if by_live && stands_with_live(i) {
        return match (cannot, i.gap, i.kind) {
            (Some(Class::A), _, _) => Decision::StandIn,
            (Some(Class::B), _, _) => Decision::Error(Class::B),
            (None, false, _) => Decision::Read,
            (None, true, Kind::Add) => match &i.own_voice_of {
                Some(k) if ask.about.contains(k) => Decision::Wait,
                _ => Decision::Pending,
            },
            (None, true, _) => Decision::Wait,
        };
    }
    let in_s = i.signers.iter().any(|k| s.contains(k)) || by_live;
    match (cannot, i.gap) {
        (Some(_), _) => Decision::StandIn,
        (None, false) => Decision::Read,
        (None, true) if in_s => Decision::LeftOut,
        (None, true) => Decision::StandIn,
    }
}

/// The table's answer.
#[derive(Clone, Debug, Default)]
pub(super) struct Decided {
    pub rows: BTreeMap<RowId, Decision>,
    /// Ends of a key of S by a key outside S: reported, never waited on.
    pub unplaced_ends: BTreeSet<RowId>,
}

/// The signer of a row without an author: of its voices `(statement id,
/// key)`, the lowest id among keys in S, else the lowest id.
pub(super) fn signer_of(voices: &[([u8; 32], Key)], s: &BTreeSet<Key>) -> Option<Key> {
    let lowest = |only_s: bool| {
        voices
            .iter()
            .filter(|(_, k)| !only_s || s.contains(k))
            .min_by_key(|(i, _)| *i)
            .map(|(_, k)| k.clone())
    };
    lowest(true).or_else(|| lowest(false))
}

/// Decide every row once. `live` is the live and possibly live keys.
pub(super) fn decide(
    items: &[Item],
    s: &BTreeSet<Key>,
    live: &BTreeSet<Key>,
    ask: &Ask,
) -> Decided {
    let mut out: BTreeMap<RowId, Decision> = items
        .iter()
        .map(|i| (i.id, decide_one(i, s, live, ask)))
        .collect();
    // A row left out that a row read, or a stand-in, names is read as a
    // stand-in: it keeps its names, so the order among held rows holds.
    let by_id: BTreeMap<RowId, &Item> = items.iter().map(|i| (i.id, i)).collect();
    let mut stack: Vec<RowId> = out
        .iter()
        .filter(|(_, d)| matches!(d, Decision::Read | Decision::StandIn))
        .map(|(i, _)| *i)
        .collect();
    while let Some(id) = stack.pop() {
        for n in by_id.get(&id).map_or(&[][..], |i| &i.names[..]) {
            if out.get(n) == Some(&Decision::LeftOut) {
                out.insert(*n, Decision::StandIn);
                stack.push(*n);
            }
        }
    }
    let unplaced_ends = items
        .iter()
        .filter(|i| i.kind == Kind::End && !i.signers.iter().any(|k| s.contains(k)))
        .filter(|i| i.ends.iter().any(|k| s.contains(k)))
        .map(|i| i.id)
        .collect();
    Decided {
        rows: out,
        unplaced_ends,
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
            gap: false,
            shape: Shape::Presentable,
            names: Vec::new(),
            own_voice_of: None,
            offers: BTreeSet::new(),
            half_binding: false,
            via_outsider: false,
            withdraws_founding: false,
            ends: BTreeSet::new(),
        }
    }
    fn gap(mut i: Item) -> Item {
        i.gap = true;
        i
    }
    fn cannot(mut i: Item, c: Class) -> Item {
        i.shape = Shape::Cannot(c);
        i
    }
    fn one(i: Item, ask: &Ask) -> Decision {
        let (s, live) = world();
        decide(&[i.clone()], &s, &live, ask).rows[&i.id]
    }
    fn plain(i: Item) -> Decision {
        one(i, &Ask::default())
    }

    // Row 1: asked by the caller, or the founding row.
    #[test]
    fn an_asked_row_is_read_waits_or_errors() {
        let ask = Ask {
            rows: [id(1)].into(),
            ..Ask::default()
        };
        assert_eq!(one(item(1, 3, Kind::Other), &ask), Decision::Read);
        assert_eq!(one(gap(item(1, 3, Kind::Other)), &ask), Decision::Wait);
        assert_eq!(
            one(cannot(item(1, 3, Kind::Other), Class::A), &ask),
            Decision::Error(Class::B)
        );
    }

    #[test]
    fn the_founding_row_waits_like_an_asked_row() {
        let ask = Ask {
            founding: Some(id(1)),
            ..Ask::default()
        };
        assert_eq!(one(gap(item(1, 3, Kind::Add)), &ask), Decision::Wait);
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
    fn the_same_end_by_a_key_in_s_that_is_not_live_is_left_out() {
        assert_eq!(plain(gap(item(1, 2, Kind::End))), Decision::LeftOut);
    }

    #[test]
    fn an_end_over_an_add_that_is_pending_waits_for_the_gap_it_inherits() {
        let (s, live) = world();
        let add = gap(item(1, 1, Kind::Add));
        let mut end = gap(item(2, 1, Kind::End));
        end.names = vec![id(1)];
        let d = decide(&[add, end], &s, &live, &Ask::default()).rows;
        assert_eq!(d[&id(1)], Decision::Pending);
        assert_eq!(d[&id(2)], Decision::Wait);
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
        assert_eq!(plain(item(1, 3, Kind::End)), Decision::Read);
        assert_eq!(plain(gap(item(1, 3, Kind::End))), Decision::StandIn);
        assert_eq!(
            plain(cannot(item(1, 3, Kind::End), Class::B)),
            Decision::StandIn
        );
    }

    // What joins the cells.
    #[test]
    fn a_row_left_out_that_a_row_read_names_is_a_stand_in_and_so_is_what_it_names() {
        let (s, live) = world();
        let mut top = item(1, 1, Kind::Other);
        top.names = vec![id(2)];
        let mut mid = gap(item(2, 2, Kind::Other));
        mid.names = vec![id(3)];
        let low = gap(item(3, 2, Kind::Other));
        let unnamed = gap(item(4, 2, Kind::Other));
        let d = decide(&[top, mid, low, unnamed], &s, &live, &Ask::default()).rows;
        assert_eq!(d[&id(2)], Decision::StandIn);
        assert_eq!(d[&id(3)], Decision::StandIn);
        assert_eq!(d[&id(4)], Decision::LeftOut);
    }

    #[test]
    fn a_row_held_good_by_the_caller_counts_as_a_live_keys_row() {
        let i = gap(item(1, 2, Kind::Add));
        let ask = Ask {
            as_live: [id(1)].into(),
            ..Ask::default()
        };
        assert_eq!(one(i.clone(), &ask), Decision::Pending);
        assert_eq!(plain(i), Decision::LeftOut);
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
    fn a_withdrawal_of_the_founding_record_by_a_key_outside_s_is_left_out() {
        let mut w = item(1, 3, Kind::End);
        w.withdraws_founding = true;
        assert_eq!(plain(w.clone()), Decision::LeftOut);
        w.signers = [k(2)].into();
        assert_eq!(plain(w), Decision::Read);
    }

    #[test]
    fn an_end_of_a_key_of_s_by_an_outsider_is_reported_and_never_waited_on() {
        let (s, live) = world();
        let mut e = gap(item(1, 3, Kind::End));
        e.ends = [k(1)].into();
        let mut twin = gap(item(2, 2, Kind::End));
        twin.ends = [k(1)].into();
        let d = decide(&[e, twin], &s, &live, &Ask::default());
        assert!(d.unplaced_ends.contains(&id(1)) && !d.unplaced_ends.contains(&id(2)));
        assert_ne!(d.rows[&id(1)], Decision::Wait);
    }

    #[test]
    fn the_signer_is_the_lowest_voice_in_s_else_the_lowest() {
        let v = [([1; 32], k(9)), ([2; 32], k(2)), ([3; 32], k(1))];
        let (s, _) = world();
        assert_eq!(signer_of(&v, &s), Some(k(2)));
        assert_eq!(signer_of(&v, &BTreeSet::new()), Some(k(9)));
        assert_eq!(signer_of(&[], &s), None);
    }

    #[test]
    fn a_half_signed_binding_is_pending_and_never_a_wait() {
        let mut b = gap(item(1, 3, Kind::Other));
        b.half_binding = true;
        assert_eq!(plain(b.clone()), Decision::Pending);
        let ask = Ask {
            rows: [id(1)].into(),
            ..Ask::default()
        };
        assert_eq!(one(b, &ask), Decision::Wait);
    }

    #[test]
    fn a_key_an_incomplete_row_of_a_live_key_offers_a_seat_is_possibly_live() {
        let mut a = gap(item(1, 1, Kind::Add));
        a.offers = [k(5)].into();
        let mut other = gap(item(2, 2, Kind::Add));
        other.offers = [k(6)].into();
        let (_, live) = world();
        let p = possibly_live(&live, &[a, other]);
        assert!(p.contains(&k(5)) && !p.contains(&k(6)) && p.contains(&k(1)));
    }
}
