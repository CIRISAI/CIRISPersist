//! The fields of a table [`Item`](super::table::Item) that a held row gives by
//! itself, each a pure function with its own test. The caller builds the rest
//! (`lacks`, `found`, `over_roster`, `shape`, the `signers` and `live`).

use super::standing::Held;
use super::table::{kind_of, Kind};
use super::{
    fam, member, names_of, Key, PRow, RowId, P_CONTENT_CLASS, P_MEMBERSHIP, P_OCCURRENCE,
    P_OWNERSHIP, P_TAKEDOWN, ROLE_TARGET,
};
use crate::federation::edition2::door::AdmittedRow;
use crate::present::k5::seat::Obj;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::identity_ref_thumbprint;
use std::collections::BTreeSet;

fn is_key(k: &str) -> bool {
    identity_ref_thumbprint(k).is_some()
}

fn text_of(r: &PRow, name: &str) -> Option<Key> {
    member(r, name)
        .and_then(Value::as_text)
        .map(str::to_owned)
        .filter(|k| is_key(k))
}

/// It is a proposal: it offers no seat before it is accepted.
pub(super) fn proposal_of(r: &PRow) -> bool {
    fam(r, P_MEMBERSHIP)
        && member(r, "dimension")
            .and_then(Value::as_text)
            .and_then(|d| d.split(':').nth(1))
            == Some("proposal")
}

/// The keys an ADD offers a seat: the keys it names in a seat-giving place, the
/// keys it is `to`, and the key an occurrence adds. Nothing for any other row.
pub(super) fn offers_of(r: &PRow) -> BTreeSet<Key> {
    if kind_of(r) != Kind::Add {
        return BTreeSet::new();
    }
    let mut out = Held::of(r, None).seats;
    out.extend(r.seat.to.iter().filter(|k| is_key(k)).cloned());
    if fam(r, P_OCCURRENCE) {
        out.extend(text_of(r, "occurrence_key_id"));
    }
    out
}

/// The keys an END ends: the key it revokes, its key object, the keys it is
/// `to` or about, and the key an occurrence revocation ends. Nothing for any
/// other row.
pub(super) fn ends_of(r: &PRow) -> BTreeSet<Key> {
    if kind_of(r) != Kind::End {
        return BTreeSet::new();
    }
    let mut out: BTreeSet<Key> = BTreeSet::new();
    out.extend(r.seat.key_revocation.clone());
    if let Some(Obj::Key(k)) = &r.seat.obj {
        out.insert(k.clone());
    }
    out.extend(r.seat.to.iter().cloned());
    out.extend(r.seat.subjects.iter().cloned());
    out.extend(text_of(r, "occurrence_key_id"));
    out.extend(text_of(r, "member"));
    out.retain(|k| is_key(k));
    out
}

/// The target whose gap an act ignores: of a takedown notice, a flag, or an
/// author's deletion of content (a withdrawal whose target `is_content`,
/// the caller's reading of the target's family).
pub(super) fn act_on_of(r: &PRow, is_content: &dyn Fn(&RowId) -> bool) -> Option<RowId> {
    let target = || names_of(r, &[ROLE_TARGET]).first().copied();
    if fam(r, P_TAKEDOWN) || fam(r, P_CONTENT_CLASS) {
        return target();
    }
    if r.row_type == "withdraws" {
        return target().filter(|t| is_content(t));
    }
    None
}

/// The identity an own-voiced occurrence speaks for: its author is the
/// identity it names.
pub(super) fn own_voice_of(r: &PRow) -> Option<Key> {
    if !fam(r, P_OCCURRENCE) {
        return None;
    }
    let author = r.author.as_ref()?;
    (text_of(r, "identity_key_id").as_ref() == Some(author)).then(|| author.clone())
}

/// An owner binding held in one voice only: the node's (`iss` the node) or the
/// owner's (`iss` the author), not both. `vs` are its proven statements.
pub(super) fn half_binding_of(vs: &[AdmittedRow]) -> bool {
    let Some(f) = vs.first() else { return false };
    if f.family != ciris_verify_core::namespace_match::family_id(P_OWNERSHIP) {
        return false;
    }
    let node = vs.iter().any(|v| v.iss == f.sub);
    let owner = f
        .author
        .as_ref()
        .is_some_and(|a| *a != f.sub && vs.iter().any(|v| v.iss == *a));
    node != owner
}

/// The rows reached only through rows signed outside S: each names, in
/// `rows` as (id, signers, names), and no row signed in S names it.
pub(super) fn via_outsider(
    rows: &[(RowId, &BTreeSet<Key>, &[RowId])],
    s: &BTreeSet<Key>,
) -> BTreeSet<RowId> {
    let in_s = |signers: &BTreeSet<Key>| signers.iter().any(|k| s.contains(k));
    let mut named_by_s: BTreeSet<RowId> = BTreeSet::new();
    let mut named_by_outsider: BTreeSet<RowId> = BTreeSet::new();
    for (_, signers, names) in rows {
        let into = if in_s(signers) {
            &mut named_by_s
        } else {
            &mut named_by_outsider
        };
        into.extend(names.iter().copied());
    }
    rows.iter()
        .filter(|(id, signers, _)| {
            !in_s(signers) && named_by_outsider.contains(id) && !named_by_s.contains(id)
        })
        .map(|(id, _, _)| *id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::{admitted, key, map, row, text, v};
    use super::*;

    fn leaf(l: &str) -> Value {
        map(vec![("dimension", text(&format!("membership:{l}")))])
    }

    #[test]
    fn a_proposal_is_a_membership_row_of_that_stage_only() {
        let r = |l: &str| row(1, P_MEMBERSHIP, 1, None, leaf(l), &[v(1, 1, 1)]);
        assert!(proposal_of(&r("proposal")));
        assert!(!proposal_of(&r("acceptance")));
        let other = row(1, "key:record", 1, None, leaf("proposal"), &[v(1, 1, 1)]);
        assert!(!proposal_of(&other));
    }

    #[test]
    fn an_add_offers_the_keys_it_names_and_an_end_offers_nothing() {
        let payload = |l: &str| {
            map(vec![
                ("dimension", text(&format!("membership:{l}"))),
                ("member", text(&key(7))),
            ])
        };
        let add = row(1, P_MEMBERSHIP, 1, None, payload("widening"), &[v(1, 1, 1)]);
        assert_eq!(offers_of(&add), BTreeSet::from([key(7)]));
        let end = row(2, P_MEMBERSHIP, 1, None, payload("removal"), &[v(2, 1, 1)]);
        assert!(offers_of(&end).is_empty());
    }

    #[test]
    fn an_occurrence_offers_its_key_and_a_revocation_ends_it() {
        let p = map(vec![
            ("occurrence_key_id", text(&key(8))),
            ("identity_key_id", text(&key(1))),
        ]);
        let occ = row(1, P_OCCURRENCE, 1, Some(1), p.clone(), &[v(1, 1, 1)]);
        assert!(offers_of(&occ).contains(&key(8)));
        let rev = row(
            2,
            "identity:occurrence_revocation",
            1,
            Some(1),
            p,
            &[v(2, 1, 1)],
        );
        assert_eq!(ends_of(&rev), BTreeSet::from([key(8)]));
        assert!(ends_of(&occ).is_empty());
    }

    #[test]
    fn an_end_ends_the_keys_its_seat_facts_name() {
        let mut r = row(1, P_MEMBERSHIP, 1, None, leaf("removal"), &[v(1, 1, 1)]);
        r.seat.to = vec![key(5)];
        r.seat.obj = Some(Obj::Key(key(6)));
        assert_eq!(ends_of(&r), BTreeSet::from([key(5), key(6)]));
    }

    #[test]
    fn a_takedown_and_a_flag_act_on_their_target_and_a_deletion_only_of_content() {
        use crate::federation::edition2::names::Name;
        let target = RowId([9; 32]);
        let mut notice = row(1, P_TAKEDOWN, 1, None, map(vec![]), &[v(1, 1, 1)]);
        notice.refs = vec![Name {
            role: ROLE_TARGET.to_owned(),
            row: target,
        }];
        let content = |_: &RowId| true;
        let no_content = |_: &RowId| false;
        assert_eq!(act_on_of(&notice, &no_content), Some(target));
        let mut flag = notice.clone();
        flag.family = ciris_verify_core::namespace_match::family_id(P_CONTENT_CLASS);
        assert_eq!(act_on_of(&flag, &no_content), Some(target));
        let mut del = notice.clone();
        del.family = ciris_verify_core::namespace_match::family_id("act:ack");
        del.row_type = "withdraws".to_owned();
        assert_eq!(act_on_of(&del, &content), Some(target));
        assert_eq!(act_on_of(&del, &no_content), None);
        let mut other = del;
        other.row_type = "row".to_owned();
        assert_eq!(act_on_of(&other, &content), None);
    }

    #[test]
    fn an_occurrence_in_the_identitys_own_voice_speaks_for_that_identity() {
        let p = |id: u8| {
            map(vec![
                ("occurrence_key_id", text(&key(8))),
                ("identity_key_id", text(&key(id))),
            ])
        };
        let own = row(1, P_OCCURRENCE, 1, Some(1), p(1), &[v(1, 1, 1)]);
        assert_eq!(own_voice_of(&own), Some(key(1)));
        let about_another = row(2, P_OCCURRENCE, 2, Some(2), p(1), &[v(2, 2, 2)]);
        assert_eq!(own_voice_of(&about_another), None);
    }

    #[test]
    fn a_binding_in_one_voice_is_half_and_in_both_is_whole() {
        // Node 5 bound to owner 6.
        let b = |voices: &[super::super::fixtures::V]| {
            admitted(1, P_OWNERSHIP, 5, Some(6), map(vec![]), voices)
        };
        assert!(half_binding_of(&b(&[v(1, 5, 5)])));
        assert!(half_binding_of(&b(&[v(1, 6, 6)])));
        assert!(!half_binding_of(&b(&[v(1, 5, 5), v(2, 6, 6)])));
        assert!(!half_binding_of(&[]));
    }

    #[test]
    fn a_row_named_only_by_outsiders_is_reached_through_an_outsider() {
        let s = BTreeSet::from([key(1)]);
        let (mine, theirs): (BTreeSet<Key>, BTreeSet<Key>) =
            (BTreeSet::from([key(1)]), BTreeSet::from([key(9)]));
        let id = |n: u8| RowId([n; 32]);
        // Row 2 is named by a stranger's row 1 only; row 4 by a row of S too.
        let (n1, n3) = ([id(2), id(4)], [id(4)]);
        let rows = [
            (id(1), &theirs, &n1[..]),
            (id(2), &theirs, &[][..]),
            (id(3), &mine, &n3[..]),
            (id(4), &theirs, &[][..]),
        ];
        assert_eq!(via_outsider(&rows, &s), BTreeSet::from([id(2)]));
    }
}
