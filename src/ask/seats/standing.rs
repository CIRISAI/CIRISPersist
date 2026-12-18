//! S: the keys that could have standing in what is being read.
//!
//! S filters the selectors a reading gathers by; it adds no rows of its own.
//! Being in S gives no standing and never stops a read by itself: former,
//! invited and pending keys stay in it.
//!
//! S starts from the keys asked about, the reader's own key, the LISTED
//! persons of the room's accepted founding row, the keys a bundle in force
//! seats or names as holder, and, for a row asked for by id, the keys that
//! sign or are named in a seat-giving place of that row itself, and the
//! listed persons of a founding record in its held past that a listed person
//! signed.
//! It grows until nothing changes. A key enters when:
//!
//! - a row a key of S signed names it in a seat-giving place (a roster's
//!   members and duty holders, a proposed or added member, an occurrence
//!   key where the device signed it too, the node of an owner binding, a conferral's or grant's grantee). A
//!   verified cosigner enters only where the row also names it there;
//! - it is a key of a person of S, by a key record the person has a proven
//!   voice on by another key. (A device's record, and a voice's FURTHER room
//!   key's, is signed by the key itself and only claims the person in `iss`
//!   and `author`: such a key enters through a row of S that names it, an
//!   occurrence both voices signed, a roster or a membership, never through
//!   the record alone. No rule of the door (`federation::edition2::ingest`,
//!   `payloads` types `seat_commitment` only) makes a room key come with
//!   such a row, so a room key that no row of S names is UNKNOWN to S: it is
//!   read as a key outside S, never as a key that belongs to nobody.);
//! - it is on the other end of a rotation, either way, where the old key
//!   has a verified voice on the rotation;
//! - it owns a node or agent of S, through a binding the node itself signed;
//! - it is the identity an occurrence or eviction row names about a key ASKED
//!   ABOUT, where that identity has a verified voice on the row.
//!
//! Rows count with verified voices only, and an incomplete row counts for
//! growing.

use super::selected_over_room;
use super::{
    fam, names_of, rows, texts, AskError, Key, PRow, RowId, RowSet, P_DELEGATES, P_KEY_RECORD,
    P_MEMBERSHIP, P_OCCURRENCE, P_OCCURRENCE_REVOCATION, P_OWNERSHIP, P_ROSTER, ROLE_TARGET,
};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::FederationDirectory;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{identity_ref, identity_ref_thumbprint};
use ciris_verify_core::namespace_match::family_id;
use std::borrow::Borrow;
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
    /// The keys and the persons (`iss`) with a verified voice on it.
    pub signers: BTreeSet<Key>,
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
    /// The listed persons of a founding record that a listed person signed.
    pub founding: Option<BTreeSet<Key>>,
}

fn is_key(t: &str) -> bool {
    identity_ref_thumbprint(t).is_some()
}

/// A held row as far as S reads it: from a presented row, or from the
/// decoded proven statements of a row that cannot be presented.
struct Parts<'a> {
    id: RowId,
    names: Vec<RowId>,
    /// (key, `iss`) of each verified voice.
    voices: Vec<(Key, Key)>,
    family: &'a str,
    sub: &'a str,
    author: Option<&'a str>,
    payload: Option<&'a Value>,
}

fn is_family(family: &str, prefix: &str) -> bool {
    family == family_id(prefix)
}

fn ptext(p: Option<&Value>, name: &str) -> Option<Key> {
    p?.get_text(name)?.as_text().map(str::to_owned)
}

/// The keys a row names in a seat-giving place.
fn seats_in(x: &Parts<'_>) -> BTreeSet<Key> {
    let mut out: BTreeSet<Key> = BTreeSet::new();
    let p = x.payload;
    if is_family(x.family, P_ROSTER) {
        if let Some(p) = p {
            out.extend(crate::present::seat::roster_keys(p));
            if let Some(m) = p.get_text("duty_holders").and_then(|v| v.as_map()) {
                out.extend(m.iter().flat_map(|(_, ks)| texts(ks)).map(str::to_owned));
            }
        }
    }
    if is_family(x.family, P_MEMBERSHIP) {
        out.extend(ptext(p, "member"));
        if let Some(v) = p.and_then(|p| p.get_text("subject_key_ids")) {
            out.extend(texts(v).into_iter().map(str::to_owned));
        }
    }
    if is_family(x.family, P_DELEGATES) || is_family(x.family, P_OWNERSHIP) {
        out.insert(x.sub.to_owned());
    }
    out.retain(|k| is_key(k));
    out
}

/// The listed persons of a founding record that a listed person signed.
fn founding_listed(x: &Parts<'_>) -> Option<BTreeSet<Key>> {
    let p = x.payload?;
    if !is_family(x.family, P_ROSTER)
        || crate::federation::edition2::group_id::check_group_roster_founding(p).is_err()
    {
        return None;
    }
    let listed: BTreeSet<Key> = crate::present::seat::roster_keys(p)
        .into_iter()
        .filter(|k| is_key(k))
        .collect();
    x.voices
        .iter()
        .any(|(k, i)| listed.contains(k) || listed.contains(i))
        .then_some(listed)
}

impl Held {
    /// `target_sub`: the key of the record `refs.target` names.
    pub(super) fn of(r: &PRow, target_sub: Option<&Key>) -> Held {
        Held::from_parts(
            &Parts {
                id: r.id,
                names: r.names.clone(),
                voices: r
                    .voices
                    .iter()
                    .map(|v| (v.key.clone(), v.iss.clone()))
                    .collect(),
                family: &r.family,
                sub: &r.sub,
                author: r.author.as_deref(),
                payload: r.payload.as_ref(),
            },
            target_sub,
        )
    }

    /// A row that cannot be presented as one row, from its PROVEN statements
    /// (the same payload under each): what it names and who signed it count
    /// for S, so no row held in a voice of a key of S is invisible to it.
    pub(super) fn of_statements(vs: &[AdmittedRow]) -> Option<Held> {
        let f = vs.first()?;
        Some(Held::from_parts(
            &Parts {
                id: f.row_id,
                names: vs
                    .iter()
                    .flat_map(|v| v.names.iter().map(|n| n.row))
                    .collect(),
                voices: vs
                    .iter()
                    .map(|v| (identity_ref(&v.kid), v.iss.clone()))
                    .collect(),
                family: &f.family,
                sub: &f.sub,
                author: f.author.as_deref(),
                payload: Some(&f.payload),
            },
            None,
        ))
    }

    fn from_parts(x: &Parts<'_>, target_sub: Option<&Key>) -> Held {
        let record = is_family(x.family, P_KEY_RECORD);
        let occurrence = is_family(x.family, P_OCCURRENCE);
        let own = x.sub.to_owned();
        let author = x.author.map(str::to_owned).filter(|a| is_key(a));
        Held {
            id: x.id,
            names: x.names.clone(),
            voices: x.voices.iter().map(|(k, _)| k.clone()).collect(),
            // A key record's own-key voice carries no person: its `iss` is
            // the key's own statement, not a fact about anyone else.
            signers: x
                .voices
                .iter()
                .flat_map(|(k, i)| {
                    let own_record = record && *k == own;
                    [Some(k.clone()), (!own_record).then(|| i.clone())]
                })
                .flatten()
                .filter(|k| is_key(k))
                .collect(),
            seats: seats_in(x),
            device: if occurrence {
                ptext(x.payload, "occurrence_key_id")
                    .filter(|k| is_key(k) && x.voices.iter().any(|(v, _)| v == k))
            } else {
                None
            },
            // A key record gives a person its key only where the person
            // has a proven voice on the record by ANOTHER key.
            keys_of: if record {
                author
                    .clone()
                    .filter(|a| *a != own)
                    .filter(|a| {
                        x.voices
                            .iter()
                            .any(|(k, i)| *k != own && (k == a || i == a))
                    })
                    .map(|a| (a, own.clone()))
            } else {
                None
            },
            rotation: if record {
                target_sub
                    .filter(|t| **t != own)
                    .map(|t| (t.clone(), own.clone()))
            } else {
                None
            },
            binding: if is_family(x.family, P_OWNERSHIP) {
                author.map(|a| (own, a))
            } else {
                None
            },
            about: if occurrence || is_family(x.family, P_OCCURRENCE_REVOCATION) {
                ptext(x.payload, "occurrence_key_id").zip(ptext(x.payload, "identity_key_id"))
            } else {
                None
            },
            founding: founding_listed(x),
        }
    }
}

/// How one row lets keys into `s`.
fn enter(h: &Held, s: &mut BTreeSet<Key>, asked: &BTreeSet<Key>) {
    let by_s = h.signers.iter().any(|v| s.contains(v));
    if by_s {
        s.extend(h.seats.iter().cloned());
    }
    if let Some(d) = &h.device {
        if by_s {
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
        if s.contains(node) && h.signers.contains(node) {
            s.insert(owner.clone());
        }
    }
    if let Some((key, identity)) = &h.about {
        if asked.contains(key) && h.signers.contains(identity) {
            s.insert(identity.clone());
        }
    }
}

/// S over the held rows given: [`Start`], grown until nothing changes.
pub(super) fn grow<H: Borrow<Held>>(held: &[H], start: &Start) -> BTreeSet<Key> {
    let by_id: BTreeMap<RowId, &Held> = held.iter().map(|h| (h.borrow().id, h.borrow())).collect();
    let mut s: BTreeSet<Key> = start
        .asked
        .iter()
        .chain(&start.listed)
        .chain(&start.bundle)
        .chain(start.reader.iter())
        .cloned()
        .collect();
    // A row asked for by id starts S from its OWN signers and seats; of its
    // held past only a founding record's listed persons, where a listed
    // person signed it, start S. Growth brings in the rest.
    let mut seen: BTreeSet<RowId> = BTreeSet::new();
    let mut stack: Vec<RowId> = Vec::new();
    for id in &start.rows {
        if let Some(h) = by_id.get(id) {
            s.extend(h.signers.iter().chain(&h.seats).cloned());
            stack.extend(h.names.iter().copied());
        }
    }
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        if let Some(h) = by_id.get(&id) {
            s.extend(h.founding.iter().flatten().cloned());
            stack.extend(h.names.iter().copied());
        }
    }
    loop {
        let before = s.len();
        for h in held {
            enter(h.borrow(), &mut s, &start.asked);
        }
        if s.len() == before {
            return s;
        }
    }
}

/// Load `ids` as [`Held`] rows into `out`: verified voices only.
async fn load<D>(
    dir: &D,
    ids: &[RowId],
    out: &mut BTreeMap<RowId, Held>,
) -> Result<BTreeSet<RowId>, AskError>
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
    let state = rows::proof_state(dir).await;
    for (id, _) in &set.not_presentable {
        let mut proven: Vec<AdmittedRow> = Vec::new();
        for bytes in dir.edition2_voices(id).await? {
            let Ok(v) = rows::decode_statement(&bytes) else {
                continue;
            };
            if crate::ask::voice_gate::is_proven(dir, state.as_deref(), &v).await? {
                proven.push(v);
            }
        }
        if let Some(h) = Held::of_statements(&proven) {
            out.insert(*id, h);
        }
    }
    for (id, r) in &set.rows {
        let target_sub = names_of(r, &[ROLE_TARGET])
            .first()
            .and_then(|t| heads.get(t))
            .map(|h| h.sub.clone());
        out.insert(*id, Held::of(r, target_sub.as_ref()));
    }
    Ok(set.unproven)
}

/// What [`standing`] found: S, and the picked rows no statement of which is
/// proven yet (stored, no voice, and claiming a key of S).
#[derive(Clone, Debug, Default)]
pub(super) struct Found {
    pub keys: BTreeSet<Key>,
    pub unproven: BTreeSet<RowId>,
}

/// S over the store, by its indexes: the rows over `rooms` (the room
/// reading's own selector, `selected_over_room`: the rows over the room and the
/// rows that name it only in a payload), the key
/// lane of each key that enters (`LaneRows`), and the owner bindings of each
/// node of S, filtered by claimed signer on the heads before any row is
/// loaded. Each row is looked at once, whatever it loads as.
///
/// # Errors
/// [`AskError`] from the store's reads.
pub(super) async fn standing<D>(
    dir: &D,
    start: &Start,
    rooms: &BTreeSet<RowId>,
) -> Result<Found, AskError>
where
    D: crate::federation::FederationDirectory + ?Sized,
{
    // The rows over each room: the room reading's own selector.
    let mut pool: BTreeSet<RowId> = BTreeSet::new();
    for room in rooms {
        pool.extend(selected_over_room(dir, room).await?);
    }
    let mut loaded: BTreeMap<RowId, Held> = BTreeMap::new();
    let mut looked: BTreeSet<RowId> = BTreeSet::new();
    let mut unproven: BTreeSet<RowId> = BTreeSet::new();
    let asked_past: Vec<RowId> = rows::past(dir, &start.rows).await?.into_iter().collect();
    looked.extend(asked_past.iter().copied());
    load(dir, &asked_past, &mut loaded).await?;
    let record = family_id(P_KEY_RECORD);
    let ownership = family_id(P_OWNERSHIP);
    let mut lane_done: BTreeSet<Key> = BTreeSet::new();
    loop {
        let keys = grow(&loaded.values().collect::<Vec<_>>(), start);
        let fresh: Vec<Key> = keys.difference(&lane_done).cloned().collect();
        if !fresh.is_empty() {
            pool.extend(rows::key_lane(dir, &fresh).await?);
            for k in &fresh {
                pool.extend(rows::rows_about_in_family(dir, &ownership, k).await?);
            }
            lane_done.extend(fresh.iter().cloned());
        }
        let unseen: Vec<RowId> = pool
            .iter()
            .copied()
            .filter(|i| !looked.contains(i))
            .collect();
        let claimed = |k: &String| keys.contains(k);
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
            return Ok(Found { keys, unproven });
        }
        looked.extend(pick.iter().copied());
        unproven.extend(load(dir, &pick, &mut loaded).await?);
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
    fn held_row(n: u8, voices: &[u8], seats: &[u8]) -> Held {
        Held {
            id: id(n),
            names: Vec::new(),
            voices: voices.iter().map(|v| k(*v)).collect(),
            signers: voices.iter().map(|v| k(*v)).collect(),
            seats: seats.iter().map(|v| k(*v)).collect(),
            device: None,
            keys_of: None,
            rotation: None,
            binding: None,
            about: None,
            founding: None,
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
        let s = grow::<Held>(&[], &st);
        assert!((1..=4).all(|n| has(&s, n)) && !has(&s, 5));
    }

    #[test]
    fn it_starts_a_row_asked_by_id_from_its_own_signers_and_seats() {
        let mut top = held_row(1, &[10], &[11]);
        top.names = vec![id(2), id(9)];
        let past = held_row(2, &[12], &[13]);
        let other = held_row(3, &[14], &[15]);
        let st = Start {
            rows: [id(1)].into(),
            ..Start::default()
        };
        let s = grow(&[top, past, other], &st);
        assert!(has(&s, 10) && has(&s, 11));
        assert!(!has(&s, 12) && !has(&s, 13) && !has(&s, 14) && !has(&s, 15));
    }

    #[test]
    fn a_founding_record_in_the_held_past_starts_its_listed_persons() {
        let mut top = held_row(1, &[10], &[]);
        top.names = vec![id(2)];
        let mut founding = held_row(2, &[20], &[]);
        founding.founding = Some([k(20), k(21)].into());
        let st = Start {
            rows: [id(1)].into(),
            ..Start::default()
        };
        let s = grow(&[top, founding], &st);
        assert!(has(&s, 20) && has(&s, 21));
    }

    #[test]
    fn a_row_not_asked_for_gives_nothing_to_a_key_outside_s() {
        let s = grow(&[held_row(1, &[10], &[11])], &Start::default());
        assert!(!has(&s, 10) && !has(&s, 11));
    }

    #[test]
    fn a_key_named_in_a_seat_place_of_a_row_of_s_enters() {
        let s = grow(&[held_row(1, &[1], &[2])], &from(&[1]));
        assert!(has(&s, 2));
    }

    #[test]
    fn a_key_named_in_a_seat_place_of_a_row_signed_outside_s_stays_out() {
        let s = grow(&[held_row(1, &[9], &[2])], &from(&[1]));
        assert!(!has(&s, 2) && !has(&s, 9));
    }

    #[test]
    fn it_grows_through_a_chain_to_a_fixpoint_whatever_the_order() {
        let rows = [
            held_row(3, &[3], &[4]),
            held_row(2, &[2], &[3]),
            held_row(1, &[1], &[2]),
        ];
        let s = grow(&rows, &from(&[1]));
        assert!((1..=4).all(|n| has(&s, n)));
    }

    #[test]
    fn a_cosigner_named_in_the_seat_place_enters() {
        let s = grow(&[held_row(1, &[1, 2], &[2])], &from(&[1]));
        assert!(has(&s, 2));
    }

    #[test]
    fn a_cosigner_the_row_does_not_name_stays_out() {
        let s = grow(&[held_row(1, &[1, 2], &[3])], &from(&[1]));
        assert!(has(&s, 3) && !has(&s, 2));
    }

    #[test]
    fn a_voice_added_to_a_row_of_a_stranger_does_not_enter_the_stranger() {
        let s = grow(&[held_row(1, &[8, 1], &[])], &from(&[1]));
        assert!(!has(&s, 8));
    }

    #[test]
    fn the_keys_of_a_person_of_s_enter() {
        let mut r = held_row(1, &[2], &[]);
        r.keys_of = Some((k(1), k(2)));
        assert!(has(&grow(&[r], &from(&[1])), 2));
    }

    #[test]
    fn the_person_of_a_key_of_s_does_not_enter_by_its_key_record() {
        let mut r = held_row(1, &[2], &[]);
        r.keys_of = Some((k(1), k(2)));
        assert!(!has(&grow(&[r], &from(&[2])), 1));
    }

    #[test]
    fn the_keys_of_a_person_outside_s_stay_out() {
        let mut r = held_row(1, &[2], &[]);
        r.keys_of = Some((k(7), k(2)));
        assert!(!has(&grow(&[r], &from(&[1])), 2));
    }

    #[test]
    fn a_rotation_is_followed_both_ways() {
        let mut r = held_row(1, &[1], &[]);
        r.rotation = Some((k(1), k(2)));
        assert!(has(&grow(&[r.clone()], &from(&[1])), 2));
        assert!(has(&grow(&[r], &from(&[2])), 1));
    }

    #[test]
    fn a_rotation_without_the_old_keys_voice_stays_out_either_way() {
        let mut r = held_row(1, &[2], &[]);
        r.rotation = Some((k(1), k(2)));
        assert!(!has(&grow(&[r.clone()], &from(&[1])), 2));
        assert!(!has(&grow(&[r], &from(&[2])), 1));
    }

    #[test]
    fn an_occurrence_brings_in_its_device_only_where_the_device_signed_it() {
        let mut r = held_row(1, &[1, 2], &[]);
        r.device = Some(k(2));
        assert!(has(&grow(&[r], &from(&[1])), 2));
        let mut r = held_row(1, &[1], &[]);
        r.device = None;
        assert!(!has(&grow(&[r], &from(&[1])), 2));
    }

    #[test]
    fn a_device_signed_occurrence_of_an_outsider_stays_out() {
        let mut r = held_row(1, &[8, 2], &[]);
        r.device = Some(k(2));
        assert!(!has(&grow(&[r], &from(&[1])), 2));
    }

    #[test]
    fn a_cosigner_of_an_outsiders_row_stays_out_though_named() {
        let s = grow(&[held_row(1, &[8, 2], &[2])], &from(&[1]));
        assert!(!has(&s, 2) && !has(&s, 8));
    }

    #[test]
    fn a_row_of_an_outsider_that_names_no_seat_adds_nothing() {
        let s = grow(&[held_row(1, &[9], &[])], &from(&[1]));
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn s_holds_the_accord_holders_the_earlier_key_and_the_recovery_key() {
        let roster = held_row(1, &[1], &[2, 3]);
        let mut rot = held_row(2, &[4], &[]);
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
        let mut r = held_row(1, &[], &[]);
        r.rotation = Some((k(7), k(8)));
        let s = grow(&[r], &from(&[1]));
        assert!(!has(&s, 7) && !has(&s, 8));
    }

    #[test]
    fn the_owner_of_a_node_of_s_enters_through_a_binding_the_node_signed() {
        let mut r = held_row(1, &[1, 5], &[]);
        r.binding = Some((k(1), k(5)));
        assert!(has(&grow(&[r], &from(&[1])), 5));
    }

    #[test]
    fn a_binding_the_node_did_not_sign_gives_no_owner() {
        let mut r = held_row(1, &[5], &[]);
        r.binding = Some((k(1), k(5)));
        assert!(!has(&grow(&[r], &from(&[1])), 5));
    }

    #[test]
    fn the_owner_of_a_node_outside_s_stays_out() {
        let mut r = held_row(1, &[7, 5], &[]);
        r.binding = Some((k(7), k(5)));
        assert!(!has(&grow(&[r], &from(&[1])), 5));
    }

    #[test]
    fn the_identity_of_an_occurrence_about_an_asked_key_enters_with_its_voice() {
        let mut r = held_row(1, &[6], &[]);
        r.about = Some((k(1), k(6)));
        assert!(has(&grow(&[r], &from(&[1])), 6));
    }

    #[test]
    fn the_identity_of_an_occurrence_without_its_voice_stays_out() {
        let mut r = held_row(1, &[9], &[]);
        r.about = Some((k(1), k(6)));
        assert!(!has(&grow(&[r], &from(&[1])), 6));
    }

    #[test]
    fn the_identity_of_an_occurrence_about_a_key_that_is_in_s_but_not_asked_stays_out() {
        let a = held_row(1, &[1], &[2]);
        let mut o = held_row(2, &[6], &[]);
        o.about = Some((k(2), k(6)));
        let s = grow(&[a, o], &from(&[1]));
        assert!(has(&s, 2) && !has(&s, 6));
    }

    // Rows as the loader presents them.
    use super::super::fixtures::{admitted, key, map, row, text, v};
    use ciris_verify_core::cde::Value;

    fn ks(held: &[Held], start: &Start) -> BTreeSet<Key> {
        grow(held, start)
    }
    fn real_asked(n: u8) -> Start {
        Start {
            asked: [key(n)].into(),
            ..Start::default()
        }
    }

    #[test]
    fn a_roster_names_its_members_and_duty_holders_as_seats() {
        let payload = map(vec![
            (
                "members",
                Value::Array(vec![
                    map(vec![("key", text(&key(1)))]),
                    map(vec![("key", text(&key(2)))]),
                ]),
            ),
            (
                "duty_holders",
                map(vec![("moderate", Value::Array(vec![text(&key(3))]))]),
            ),
        ]);
        let r = row(1, "group:roster", 1, None, payload, &[v(1, 1, 1)]);
        let s = ks(&[Held::of(&r, None)], &real_asked(1));
        assert!(s.contains(&key(2)) && s.contains(&key(3)));
        let s = ks(&[Held::of(&r, None)], &real_asked(9));
        assert!(!s.contains(&key(2)));
    }

    #[test]
    fn an_occurrence_names_its_device_only_where_the_device_signed_it() {
        let p = map(vec![("occurrence_key_id", text(&key(2)))]);
        let both = row(
            1,
            "identity:occurrence",
            1,
            None,
            p.clone(),
            &[v(1, 1, 1), v(2, 2, 1)],
        );
        let alone = row(2, "identity:occurrence", 1, None, p, &[v(3, 1, 1)]);
        assert!(ks(&[Held::of(&both, None)], &real_asked(1)).contains(&key(2)));
        assert!(!ks(&[Held::of(&alone, None)], &real_asked(1)).contains(&key(2)));
    }

    #[test]
    fn a_second_device_signing_as_its_person_brings_the_person_in() {
        // D2 signs with its own key and the person's `iss`: the eviction of D
        // is the person's, so the person enters S about D.
        let p = map(vec![
            ("occurrence_key_id", text(&key(4))),
            ("identity_key_id", text(&key(1))),
        ]);
        let r = row(
            1,
            "identity:occurrence_revocation",
            4,
            None,
            p,
            &[v(1, 2, 1)],
        );
        let s = ks(&[Held::of(&r, None)], &real_asked(4));
        assert!(s.contains(&key(1)));
        let stranger = row(
            2,
            "identity:occurrence_revocation",
            4,
            None,
            map(vec![
                ("occurrence_key_id", text(&key(4))),
                ("identity_key_id", text(&key(1))),
            ]),
            &[v(2, 9, 9)],
        );
        assert!(!ks(&[Held::of(&stranger, None)], &real_asked(4)).contains(&key(1)));
    }

    #[test]
    fn a_node_that_signs_with_another_key_still_gives_its_owner() {
        let r = row(
            1,
            "ownership:{relation}:{target_kind}:{version}",
            5,
            Some(6),
            map(vec![]),
            &[v(1, 7, 5), v(2, 8, 6)],
        );
        assert!(ks(&[Held::of(&r, None)], &real_asked(5)).contains(&key(6)));
        // The owner's own binding names the node in a seat-giving place.
        assert!(ks(&[Held::of(&r, None)], &real_asked(6)).contains(&key(5)));
        assert!(!ks(&[Held::of(&r, None)], &real_asked(9)).contains(&key(5)));
    }

    #[test]
    fn a_key_record_gives_a_person_its_device_where_another_key_speaks_for_the_person() {
        let rec = row(
            1,
            "key:record",
            2,
            Some(1),
            map(vec![]),
            &[v(1, 2, 1), v(2, 1, 1)],
        );
        assert!(ks(&[Held::of(&rec, None)], &real_asked(1)).contains(&key(2)));
        let rot = row(2, "key:record", 3, Some(3), map(vec![]), &[v(2, 3, 3)]);
        let old = key(2);
        let with_old = Held::of(&rot, Some(&old));
        assert!(!ks(&[with_old], &real_asked(3)).contains(&old));
    }

    #[test]
    fn a_key_record_the_key_wrote_for_itself_naming_a_person_gives_the_person_nothing() {
        // Key 9 writes its own record, claiming person 1 as author and `iss`.
        let rec = row(1, "key:record", 9, Some(1), map(vec![]), &[v(1, 9, 1)]);
        let h = Held::of(&rec, None);
        assert!(h.keys_of.is_none());
        assert!(!h.signers.contains(&key(1)));
        assert!(!ks(&[h], &real_asked(1)).contains(&key(9)));
    }

    #[test]
    fn a_row_past_of_the_asked_row_gives_its_strangers_nothing() {
        let past = row(2, "key:record", 4, Some(4), map(vec![]), &[v(2, 4, 4)]);
        let mut top = Held::of(
            &row(1, "key:record", 5, Some(5), map(vec![]), &[v(1, 5, 5)]),
            None,
        );
        top.names = vec![past.id];
        let st = Start {
            rows: [top.id].into(),
            ..Start::default()
        };
        let s = grow(&[top, Held::of(&past, None)], &st);
        assert!(s.contains(&key(5)) && !s.contains(&key(4)));
    }

    #[test]
    fn a_row_held_only_in_a_cosigners_voice_still_gives_its_seats_to_that_voice() {
        // An authored add held only in the added device's own voice cannot be
        // presented (no statement by its author); its proven voice counts.
        let vs = admitted(
            1,
            "membership:{stage}",
            2,
            Some(1),
            map(vec![("member", text(&key(3)))]),
            &[v(1, 2, 2)],
        );
        assert!(PRow::from_voices(&vs, &[None]).is_err());
        let h = Held::of_statements(&vs).expect("held");
        assert!(grow(std::slice::from_ref(&h), &real_asked(2)).contains(&key(3)));
        assert!(!grow(&[h], &real_asked(9)).contains(&key(3)));
    }

    #[test]
    fn rows_signed_only_by_strangers_change_nothing_in_s() {
        // Strangers 40.. sign rows that name every kind of seat; S is the
        // same with and without them.
        let members = [held_row(1, &[1], &[2]), held_row(2, &[2], &[3])];
        let before = grow(&members, &from(&[1]));
        let mut more: Vec<Held> = members.to_vec();
        for n in 3..9 {
            let mut r = held_row(n, &[40 + n], &[1, 2, 3, 41 + n]);
            r.keys_of = Some((k(40 + n), k(1)));
            r.rotation = Some((k(1), k(60 + n)));
            r.binding = Some((k(1), k(70 + n)));
            more.push(r);
        }
        assert_eq!(grow(&more, &from(&[1])), before);
    }
}
