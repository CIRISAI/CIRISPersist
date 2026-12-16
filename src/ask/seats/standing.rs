//! S: the keys that could have standing in what is being read.
//!
//! S filters the selectors a reading gathers by; it adds no rows of its own.
//! Being in S gives no standing and never stops a read by itself: former,
//! invited and pending keys stay in it.
//!
//! S starts from the keys asked about, the reader's own key, the LISTED
//! persons of the room's accepted founding row, the keys a bundle in force
//! seats or names as holder, and, for a row asked for by id, every key that
//! signs or is named in a seat-giving place of that row or its held past.
//! It grows until nothing changes. A key enters when:
//!
//! - a row a key of S signed names it in a seat-giving place (a roster's
//!   members and duty holders, a proposed or added member, an occurrence
//!   key where the device signed it too, the node of an owner binding, a conferral's or grant's grantee). A
//!   verified cosigner enters only where the row also names it there;
//! - it is a key of a person of S (that person's key records, a voice's room
//!   keys);
//! - it is on the other end of a rotation, either way, where the old key
//!   has a verified voice on the rotation;
//! - it owns a node or agent of S, through a binding the node itself signed;
//! - it is the identity an occurrence or eviction row names about a key ASKED
//!   ABOUT, where that identity has a verified voice on the row.
//!
//! Rows count with verified voices only, and an incomplete row counts for
//! growing.

use super::{
    fam, member, names_of, rows, seat_families, text_member, texts, AskError, Key, PRow, RowId,
    RowSet, P_DELEGATES, P_KEY_RECORD, P_MEMBERSHIP, P_OCCURRENCE, P_OCCURRENCE_REVOCATION,
    P_OWNERSHIP, P_ROSTER, ROLE_TARGET,
};
use ciris_verify_core::edition2::identity_ref_thumbprint;
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};

/// Where S starts.
#[derive(Clone, Debug, Default)]
pub(super) struct Start {
    /// The keys the reading is asked about.
    pub asked: BTreeSet<Key>,
    /// The reader's own key, where the caller gives it.
    pub reader: Option<Key>,
    /// The listed persons of the accepted founding row of a room.
    pub listed: BTreeSet<Key>,
    /// Rows asked for by id.
    pub rows: BTreeSet<RowId>,
    /// The keys a bundle in force seats or names as holder.
    pub bundle: BTreeSet<Key>,
}

/// One held row, as far as S reads it.
#[derive(Clone, Debug)]
pub(super) struct Held {
    pub id: RowId,
    /// The rows it names.
    pub names: Vec<RowId>,
    /// The keys with a verified voice on it.
    pub voices: BTreeSet<Key>,
    /// The keys it names in a seat-giving place.
    pub seats: BTreeSet<Key>,
    /// The device key an occurrence adds, where the device signed it too.
    pub device: Option<Key>,
    /// (person, key): a key record of the person's key.
    pub keys_of: Option<(Key, Key)>,
    /// (old, new): a record and the record it renews.
    pub rotation: Option<(Key, Key)>,
    /// (node, owner): an owner binding.
    pub binding: Option<(Key, Key)>,
    /// (key, identity): an occurrence or eviction about a key.
    pub about: Option<(Key, Key)>,
}

fn is_key(t: &str) -> bool {
    identity_ref_thumbprint(t).is_some()
}

/// The keys a row names in a seat-giving place.
fn seats_of(r: &PRow) -> BTreeSet<Key> {
    let mut out: BTreeSet<Key> = BTreeSet::new();
    if let Some(p) = r.payload.as_ref() {
        if fam(r, P_ROSTER) {
            out.extend(crate::present::seat::roster_keys(p));
            if let Some(m) = member(r, "duty_holders").and_then(|v| v.as_map()) {
                out.extend(m.iter().flat_map(|(_, ks)| texts(ks)).map(str::to_owned));
            }
        }
    }
    if fam(r, P_MEMBERSHIP) {
        out.extend(text_member(r, "member"));
        if let Some(v) = member(r, "subject_key_ids") {
            out.extend(texts(v).into_iter().map(str::to_owned));
        }
    }
    if fam(r, P_DELEGATES) || fam(r, P_OWNERSHIP) {
        out.insert(r.sub.clone());
    }
    out.retain(|k| is_key(k));
    out
}

impl Held {
    /// `target_sub`: the key of the record `refs.target` names.
    pub(super) fn of(r: &PRow, target_sub: Option<&Key>) -> Held {
        let record = fam(r, P_KEY_RECORD);
        Held {
            id: r.id,
            names: r.names.clone(),
            voices: r.voices.iter().map(|v| v.key.clone()).collect(),
            seats: seats_of(r),
            device: if fam(r, P_OCCURRENCE) {
                text_member(r, "occurrence_key_id")
                    .filter(|k| is_key(k) && r.voices.iter().any(|v| v.key == *k))
            } else {
                None
            },
            keys_of: if record {
                r.author
                    .clone()
                    .filter(|a| *a != r.sub && is_key(a))
                    .map(|a| (a, r.sub.clone()))
            } else {
                None
            },
            rotation: if record {
                target_sub
                    .filter(|t| **t != r.sub)
                    .map(|t| (t.clone(), r.sub.clone()))
            } else {
                None
            },
            binding: if fam(r, P_OWNERSHIP) {
                r.author
                    .clone()
                    .filter(|a| is_key(a))
                    .map(|a| (r.sub.clone(), a))
            } else {
                None
            },
            about: if fam(r, P_OCCURRENCE) || fam(r, P_OCCURRENCE_REVOCATION) {
                text_member(r, "occurrence_key_id").zip(text_member(r, "identity_key_id"))
            } else {
                None
            },
        }
    }
}

/// How one row lets keys into `s`.
fn enter(h: &Held, s: &mut BTreeSet<Key>, asked: &BTreeSet<Key>) {
    if h.voices.iter().any(|v| s.contains(v)) {
        s.extend(h.seats.iter().cloned());
    }
    if let Some(d) = &h.device {
        if h.voices.iter().any(|v| s.contains(v)) {
            s.insert(d.clone());
        }
    }
    if let Some((person, key)) = &h.keys_of {
        if s.contains(person) {
            s.insert(key.clone());
        }
    }
    if let Some((old, new)) = &h.rotation {
        if h.voices.contains(old) && (s.contains(old) || s.contains(new)) {
            s.insert(old.clone());
            s.insert(new.clone());
        }
    }
    if let Some((node, owner)) = &h.binding {
        if s.contains(node) && h.voices.contains(node) {
            s.insert(owner.clone());
        }
    }
    if let Some((key, identity)) = &h.about {
        if asked.contains(key) && h.voices.contains(identity) {
            s.insert(identity.clone());
        }
    }
}

/// S over the held rows given: [`Start`], grown until nothing changes.
pub(super) fn grow(held: &[Held], start: &Start) -> BTreeSet<Key> {
    let by_id: BTreeMap<RowId, &Held> = held.iter().map(|h| (h.id, h)).collect();
    let mut s: BTreeSet<Key> = start
        .asked
        .iter()
        .chain(&start.listed)
        .chain(&start.bundle)
        .chain(start.reader.iter())
        .cloned()
        .collect();
    let mut seen: BTreeSet<RowId> = BTreeSet::new();
    let mut stack: Vec<RowId> = start.rows.iter().copied().collect();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        if let Some(h) = by_id.get(&id) {
            s.extend(h.voices.iter().chain(&h.seats).cloned());
            stack.extend(h.names.iter().copied());
        }
    }
    loop {
        let before = s.len();
        for h in held {
            enter(h, &mut s, &start.asked);
        }
        if s.len() == before {
            return s;
        }
    }
}

/// Load `ids` as [`Held`] rows into `out`: verified voices only.
async fn load<D>(dir: &D, ids: &[RowId], out: &mut BTreeMap<RowId, Held>) -> Result<(), AskError>
where
    D: crate::federation::FederationDirectory + ?Sized,
{
    let set = RowSet::gather(dir, ids).await?;
    let targets: Vec<RowId> = set
        .rows
        .values()
        .filter(|r| fam(r, P_KEY_RECORD))
        .flat_map(|r| names_of(r, &[ROLE_TARGET]))
        .collect();
    let heads = rows::heads(dir, &targets).await?;
    for (id, r) in &set.rows {
        let target_sub = names_of(r, &[ROLE_TARGET])
            .first()
            .and_then(|t| heads.get(t))
            .map(|h| h.sub.clone());
        out.insert(*id, Held::of(r, target_sub.as_ref()));
    }
    Ok(())
}

/// S over the store, by its indexes: the rows over `rooms` (`OverIn`), the key
/// lane of each key that enters (`LaneRows`), and the owner bindings, filtered
/// by claimed signer on the heads before any row is loaded.
///
/// # Errors
/// [`AskError`] from the store's reads.
pub(super) async fn standing<D>(
    dir: &D,
    start: &Start,
    rooms: &BTreeSet<RowId>,
) -> Result<BTreeSet<Key>, AskError>
where
    D: crate::federation::FederationDirectory + ?Sized,
{
    let mut pool: BTreeSet<RowId> = rows::over_in(dir, rooms, &seat_families()).await?;
    pool.extend(rows::rows_by_family(dir, &family_id(P_OWNERSHIP)).await?);
    let mut loaded: BTreeMap<RowId, Held> = BTreeMap::new();
    let asked_past: Vec<RowId> = rows::past(dir, &start.rows).await?.into_iter().collect();
    load(dir, &asked_past, &mut loaded).await?;
    let record = family_id(P_KEY_RECORD);
    let mut lane_done: BTreeSet<Key> = BTreeSet::new();
    loop {
        let s = grow(&loaded.values().cloned().collect::<Vec<_>>(), start);
        let fresh: Vec<Key> = s.difference(&lane_done).cloned().collect();
        if !fresh.is_empty() {
            pool.extend(rows::key_lane(dir, &fresh).await?);
            lane_done.extend(fresh.iter().cloned());
        }
        let unseen: Vec<RowId> = pool
            .iter()
            .copied()
            .filter(|i| !loaded.contains_key(i))
            .collect();
        let claimed = |k: &String| s.contains(k);
        let pick: Vec<RowId> = rows::heads(dir, &unseen)
            .await?
            .into_iter()
            .filter(|(_, h)| {
                h.keys.iter().any(claimed)
                    || h.author.as_ref().is_some_and(claimed)
                    || (h.family == record && claimed(&h.sub))
                    || h.occurrence_key_id
                        .as_ref()
                        .is_some_and(|k| start.asked.contains(k))
            })
            .map(|(i, _)| i)
            .collect();
        if pick.is_empty() && fresh.is_empty() {
            return Ok(s);
        }
        load(dir, &pick, &mut loaded).await?;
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
    fn row(n: u8, voices: &[u8], seats: &[u8]) -> Held {
        Held {
            id: id(n),
            names: Vec::new(),
            voices: voices.iter().map(|v| k(*v)).collect(),
            seats: seats.iter().map(|v| k(*v)).collect(),
            device: None,
            keys_of: None,
            rotation: None,
            binding: None,
            about: None,
        }
    }
    fn from(keys: &[u8]) -> Start {
        Start {
            asked: keys.iter().map(|v| k(*v)).collect(),
            ..Start::default()
        }
    }
    fn has(s: &BTreeSet<Key>, n: u8) -> bool {
        s.contains(&k(n))
    }

    #[test]
    fn it_starts_from_asked_reader_listed_and_bundle_keys() {
        let st = Start {
            asked: [k(1)].into(),
            reader: Some(k(2)),
            listed: [k(3)].into(),
            bundle: [k(4)].into(),
            ..Start::default()
        };
        let s = grow(&[], &st);
        assert!((1..=4).all(|n| has(&s, n)) && !has(&s, 5));
    }

    #[test]
    fn it_starts_a_row_asked_by_id_from_its_voices_seats_and_held_past() {
        let mut top = row(1, &[10], &[11]);
        top.names = vec![id(2), id(9)];
        let past = row(2, &[12], &[13]);
        let other = row(3, &[14], &[15]);
        let st = Start {
            rows: [id(1)].into(),
            ..Start::default()
        };
        let s = grow(&[top, past, other], &st);
        assert!((10..=13).all(|n| has(&s, n)) && !has(&s, 14) && !has(&s, 15));
    }

    #[test]
    fn a_row_not_asked_for_gives_nothing_to_a_key_outside_s() {
        let s = grow(&[row(1, &[10], &[11])], &Start::default());
        assert!(!has(&s, 10) && !has(&s, 11));
    }

    #[test]
    fn a_key_named_in_a_seat_place_of_a_row_of_s_enters() {
        let s = grow(&[row(1, &[1], &[2])], &from(&[1]));
        assert!(has(&s, 2));
    }

    #[test]
    fn a_key_named_in_a_seat_place_of_a_row_signed_outside_s_stays_out() {
        let s = grow(&[row(1, &[9], &[2])], &from(&[1]));
        assert!(!has(&s, 2) && !has(&s, 9));
    }

    #[test]
    fn it_grows_through_a_chain_to_a_fixpoint_whatever_the_order() {
        let rows = [row(3, &[3], &[4]), row(2, &[2], &[3]), row(1, &[1], &[2])];
        let s = grow(&rows, &from(&[1]));
        assert!((1..=4).all(|n| has(&s, n)));
    }

    #[test]
    fn a_cosigner_named_in_the_seat_place_enters() {
        let s = grow(&[row(1, &[1, 2], &[2])], &from(&[1]));
        assert!(has(&s, 2));
    }

    #[test]
    fn a_cosigner_the_row_does_not_name_stays_out() {
        let s = grow(&[row(1, &[1, 2], &[3])], &from(&[1]));
        assert!(has(&s, 3) && !has(&s, 2));
    }

    #[test]
    fn a_voice_added_to_a_row_of_a_stranger_does_not_enter_the_stranger() {
        let s = grow(&[row(1, &[8, 1], &[])], &from(&[1]));
        assert!(!has(&s, 8));
    }

    #[test]
    fn the_keys_of_a_person_of_s_enter() {
        let mut r = row(1, &[2], &[]);
        r.keys_of = Some((k(1), k(2)));
        assert!(has(&grow(&[r], &from(&[1])), 2));
    }

    #[test]
    fn the_person_of_a_key_of_s_does_not_enter_by_its_key_record() {
        let mut r = row(1, &[2], &[]);
        r.keys_of = Some((k(1), k(2)));
        assert!(!has(&grow(&[r], &from(&[2])), 1));
    }

    #[test]
    fn the_keys_of_a_person_outside_s_stay_out() {
        let mut r = row(1, &[2], &[]);
        r.keys_of = Some((k(7), k(2)));
        assert!(!has(&grow(&[r], &from(&[1])), 2));
    }

    #[test]
    fn a_rotation_is_followed_both_ways() {
        let mut r = row(1, &[1], &[]);
        r.rotation = Some((k(1), k(2)));
        assert!(has(&grow(&[r.clone()], &from(&[1])), 2));
        assert!(has(&grow(&[r], &from(&[2])), 1));
    }

    #[test]
    fn a_rotation_without_the_old_keys_voice_stays_out_either_way() {
        let mut r = row(1, &[2], &[]);
        r.rotation = Some((k(1), k(2)));
        assert!(!has(&grow(&[r.clone()], &from(&[1])), 2));
        assert!(!has(&grow(&[r], &from(&[2])), 1));
    }

    #[test]
    fn an_occurrence_brings_in_its_device_only_where_the_device_signed_it() {
        let mut r = row(1, &[1, 2], &[]);
        r.device = Some(k(2));
        assert!(has(&grow(&[r], &from(&[1])), 2));
        let mut r = row(1, &[1], &[]);
        r.device = None;
        assert!(!has(&grow(&[r], &from(&[1])), 2));
    }

    #[test]
    fn a_device_signed_occurrence_of_an_outsider_stays_out() {
        let mut r = row(1, &[8, 2], &[]);
        r.device = Some(k(2));
        assert!(!has(&grow(&[r], &from(&[1])), 2));
    }

    #[test]
    fn a_cosigner_of_an_outsiders_row_stays_out_though_named() {
        let s = grow(&[row(1, &[8, 2], &[2])], &from(&[1]));
        assert!(!has(&s, 2) && !has(&s, 8));
    }

    #[test]
    fn a_row_of_an_outsider_that_names_no_seat_adds_nothing() {
        let s = grow(&[row(1, &[9], &[])], &from(&[1]));
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn s_holds_the_accord_holders_the_earlier_key_and_the_recovery_key() {
        let roster = row(1, &[1], &[2, 3]);
        let mut rot = row(2, &[4], &[]);
        rot.rotation = Some((k(4), k(1)));
        let st = Start {
            bundle: [k(5)].into(),
            ..from(&[1])
        };
        let s = grow(&[roster, rot], &st);
        assert!((1..=5).all(|n| has(&s, n)));
    }

    #[test]
    fn a_rotation_between_two_keys_outside_s_stays_out() {
        let mut r = row(1, &[], &[]);
        r.rotation = Some((k(7), k(8)));
        let s = grow(&[r], &from(&[1]));
        assert!(!has(&s, 7) && !has(&s, 8));
    }

    #[test]
    fn the_owner_of_a_node_of_s_enters_through_a_binding_the_node_signed() {
        let mut r = row(1, &[1, 5], &[]);
        r.binding = Some((k(1), k(5)));
        assert!(has(&grow(&[r], &from(&[1])), 5));
    }

    #[test]
    fn a_binding_the_node_did_not_sign_gives_no_owner() {
        let mut r = row(1, &[5], &[]);
        r.binding = Some((k(1), k(5)));
        assert!(!has(&grow(&[r], &from(&[1])), 5));
    }

    #[test]
    fn the_owner_of_a_node_outside_s_stays_out() {
        let mut r = row(1, &[7, 5], &[]);
        r.binding = Some((k(7), k(5)));
        assert!(!has(&grow(&[r], &from(&[1])), 5));
    }

    #[test]
    fn the_identity_of_an_occurrence_about_an_asked_key_enters_with_its_voice() {
        let mut r = row(1, &[6], &[]);
        r.about = Some((k(1), k(6)));
        assert!(has(&grow(&[r], &from(&[1])), 6));
    }

    #[test]
    fn the_identity_of_an_occurrence_without_its_voice_stays_out() {
        let mut r = row(1, &[9], &[]);
        r.about = Some((k(1), k(6)));
        assert!(!has(&grow(&[r], &from(&[1])), 6));
    }

    #[test]
    fn the_identity_of_an_occurrence_about_a_key_that_is_in_s_but_not_asked_stays_out() {
        let a = row(1, &[1], &[2]);
        let mut o = row(2, &[6], &[]);
        o.about = Some((k(2), k(6)));
        let s = grow(&[a, o], &from(&[1]));
        assert!(has(&s, 2) && !has(&s, 6));
    }
}
