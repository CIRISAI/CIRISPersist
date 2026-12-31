//! v62.0.5 (CIRISServer#931) -- **does subject K's consent cover
//! `analyze:capacity`?** The read answers it and returns the rows that decide
//! it, so a capacity row can name them in `refs.also.cites` and its
//! `consent_basis` (CC 3.4.5, as corrected by CC ruling A, 2026-12-04).
//!
//! NO ROW NAMES A SCORER. A consent row is its signer's own (`sub` = signer);
//! `for_key_id` names the machine it is for and `valid_until` is its term. The
//! `scorer` argument is used for ONE thing: anti-self. A key cannot score
//! itself (CC 3.4.5), so `scorer == subject` is refused.
//!
//! THE PARTIES (Kernel `consent::principals`; Constitution C1.1 to C1.8). For
//! an agent or node K there are exactly two:
//!
//! - K itself: the consent rows whose `sub` is K (path `subject`);
//! - K's OWNER, as one IDENTITY (path `delegates_to`: the owner reaches K by
//!   the owner-binding, CC 3.4.7.3): every key that was a roster key of the
//!   owner's identity at any time (`seats::devices_of(owner, history)`, the
//!   evicted ones too) is gathered, and each row is attributed to the person
//!   its signer speaks for AT THAT ROW (Kernel `party_of`, never at the head,
//!   never at the cut). All of a person's keys are ONE party. A row of the
//!   owner side counts toward K only where its `for_key_id` is K.
//!
//! A person subject (a `user` key) is refused as unsupported: its parties
//! (the person and its proxies) have no reading yet.
//!
//! THE SPLIT. Persist gathers and presents; the crate decides, in ONE call
//! (Kernel 0.6.17 `consent_state::consent_read_why`): the party of each row at
//! that row, one fold per party, an unresolved revoke blocks, an expired basis
//! row (`valid_until <= now_ms`) drops, and the parties combine (any standing
//! revoke wins); the scope is segment narrowing (`scope_covers`). A withdrawn
//! grant is its party's revocation; a withdrawn REVOKE and its withdrawal are
//! both presented as Revoked (C1.9). A row's stance is its `dimension` member,
//! as the producer writes it.
//!
//! WHAT A CONSENT ROW NAMES (CC ruling C2; [`consent_refs`] computes it):
//! `refs.head` the owner-binding on an owner's row for K; `refs.also.voice`
//! the signer's roster head; `refs.prev` the party's previous consent row for
//! K; `refs.also.cites` its concurrent standing revocations.
//!
//! The cut is a held row (`at`): only rows in its causal past (and itself) are
//! read. A row whose causal past is not all held (or whose withdrawal cannot
//! yet be judged) is never counted and is reported in `waiting`.

use std::collections::{BTreeMap, BTreeSet};

use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;

use super::claims::{ends, fam, SeatReading, OWNERSHIP};
use super::rows::{self, Loaded};
use super::seats::{self, AskError};
use super::withdrawals;
use crate::federation::consent_by_humans::ConsentPrincipalPath;
use crate::federation::edition2::names::RowId;
use crate::federation::hard_case::ConsentState;
use crate::federation::FederationDirectory;
use crate::present::k5::consent::Reading;
use crate::present::k5::consent_state::{consent_read_why, party_of, NotGranted, Party, Word};
use crate::present::k5::layers::{self, Concluded};
use crate::present::{Key, PRow};

/// The scope a capacity score asks for.
pub const CAPACITY_SCOPE: &str = "analyze:capacity";

const PAST_LIMIT: usize = 4096;

/// One row the answer rests on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentBasisRow {
    /// The party (identity ref) whose consent the row states.
    pub principal: String,
    /// How the party stands behind the subject.
    pub path: ConsentPrincipalPath,
    /// The row (a covering grant, a revocation).
    pub row_id: RowId,
}

/// The answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapacityConsent {
    /// `Granted`: a covering, unexpired grant stands and no party revoked.
    /// `Revoked`: a party's revocation stands (or the subject ended).
    /// `Expired`: the covering grants that stand have all lapsed.
    /// `Unspecified`: otherwise.
    pub stance: ConsentState,
    /// `Granted`: the surviving covering grants (the capacity row's
    /// `refs.also.cites` and `consent_basis`). `Revoked`: the revocations. `Expired`: the lapsed
    /// covering grants. `Unspecified`: empty.
    pub basis: Vec<ConsentBasisRow>,
    /// Consent rows held whose past is not all held: they conclude nothing
    /// and were not counted.
    pub waiting: Vec<RowId>,
}

fn scope_members(r: &PRow) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(v) = r.payload.as_ref().and_then(|p| p.get_text("scope")) {
        if let Some(t) = v.as_text() {
            out.insert(t.to_owned());
        } else if let Some(a) = v.as_array() {
            out.extend(a.iter().filter_map(Value::as_text).map(str::to_owned));
        }
    }
    out
}

/// The stance a state row states: its `dimension` member (what the producer
/// writes: `consent:state:granted:v1` or `consent:state:revoked:v1`).
fn stance_of(r: &PRow) -> Word {
    let d = r
        .payload
        .as_ref()
        .and_then(|p| p.get_text("dimension"))
        .and_then(Value::as_text)
        .unwrap_or("");
    if d.starts_with("consent:state:granted") {
        Word::Granted
    } else if d.starts_with("consent:state:revoked") {
        Word::Revoked
    } else {
        Word::Other
    }
}

fn valid_until(r: &PRow) -> Option<i64> {
    r.payload
        .as_ref()
        .and_then(|p| p.get_text("valid_until"))
        .and_then(Value::as_u64)
        .and_then(|u| i64::try_from(u).ok())
}

fn for_key_of(r: &PRow) -> Option<String> {
    r.payload
        .as_ref()?
        .get_text("for_key_id")?
        .as_text()
        .map(str::to_owned)
}

fn target_of(r: &PRow) -> Option<RowId> {
    r.refs.iter().find(|n| n.role == "target").map(|n| n.row)
}

/// A key record that states a `user` identity: a person, not an agent or node.
fn is_person_record(r: &PRow, subject: &str) -> bool {
    r.sub == subject
        && r.key.record.is_some()
        && r.payload
            .as_ref()
            .and_then(|p| p.get_text("identity_type"))
            .is_some_and(|v| {
                v.as_text() == Some("user")
                    || v.as_array()
                        .is_some_and(|a| a.iter().any(|x| x.as_text() == Some("user")))
            })
}

/// A basis row with the party it belongs to.
type Tagged = (usize, Key, ConsentPrincipalPath);

/// Why a read is not granted (the Kernel's `NotGranted`, rows labelled by party).
enum Why {
    Ended,
    Revoked(Vec<Tagged>),
    Expired(Vec<Tagged>),
    Unspecified,
}

/// THE READING: the Kernel's `consent_read_why`. `principals` are the person
/// ids that are parties. Persist labels each returned row with its party and
/// path only; a row of an unresolved signer is labelled `delegates_to`.
#[allow(clippy::too_many_arguments)]
fn joint_read(
    c: &Concluded<'_, PRow>,
    rows: &[usize],
    principals: &[(Key, ConsentPrincipalPath)],
    rd: &dyn Reading<RowId, Key>,
    expired: impl Fn(usize) -> bool,
    want: &str,
) -> Result<Vec<Tagged>, Why> {
    let who: BTreeSet<Key> = principals.iter().map(|(k, _)| k.clone()).collect();
    let word = |r: &PRow| {
        if ends(r) {
            Word::Revoked
        } else {
            stance_of(r)
        }
    };
    let got = consent_read_why(
        c,
        rows,
        &who,
        rd,
        word,
        |r: &PRow| Some(r.asserted_at_ms),
        scope_members,
        &[],
        expired,
        want,
    );
    let tag = |i: usize| -> Tagged {
        let r = c.g.row(i);
        let p = match party_of(rd, &r.signer, &r.id) {
            Party::Person(p) | Party::Unresolved(p) => p,
        };
        let path = principals
            .iter()
            .find(|(k, _)| *k == p)
            .map_or(ConsentPrincipalPath::DelegatesTo, |(_, path)| *path);
        (i, p, path)
    };
    got.map(|v| v.into_iter().map(tag).collect())
        .map_err(|n| match n {
            NotGranted::Revoked(v) => Why::Revoked(v.into_iter().map(tag).collect()),
            NotGranted::Expired(v) => Why::Expired(v.into_iter().map(tag).collect()),
            NotGranted::Ended => Why::Ended,
            NotGranted::NotCovered | NotGranted::None => Why::Unspecified,
        })
}

/// What a consent row names in its `refs` (CC C2): computed by the substrate,
/// so a caller does not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsentRefs {
    /// `refs.head`: the owner binding, where the signer's person owns the key
    /// the row is for.
    pub head: Option<RowId>,
    /// `refs.also.voice`: the newest roster head seating the signer (a
    /// roster key of a person); `None` for an agent or node signing for itself.
    pub voice: Option<RowId>,
    /// `refs.prev`: the party's latest earlier concluded consent row for the
    /// key (a grant, a revoke, or a withdrawal of one).
    pub prev: Option<RowId>,
    /// `refs.also.cites`: the party's other concurrent standing Revoked rows,
    /// and (v63.1.0) every row of [`Self::voice_cites`].
    pub cites: Vec<RowId>,
    /// v63.1.0 — the answers through which the place `voice` names landed,
    /// where they are not in its past (`seats::voice_landing_cites`). Already
    /// in [`Self::cites`]; a caller that writes another row with this voice
    /// cites them too ([`crate::ask::produce::SignerVoice`]).
    pub voice_cites: Vec<RowId>,
}

/// **THE REFS A CONSENT ROW MUST NAME** (CC C2.1 to C2.4) for `signer`
/// signing consent for `for_key` (the signer's own key for its own series).
/// The party is the person the signer speaks for; its series runs over every
/// key of that identity, evicted ones too.
///
/// # Errors
/// As [`seats::presented_over`]; a read failure.
pub async fn consent_refs<D>(dir: &D, signer: &Key, for_key: &Key) -> Result<ConsentRefs, AskError>
where
    D: FederationDirectory + ?Sized,
{
    refs_of(dir, signer, for_key, false).await
}

/// **THE REFS A `consent:community_trust` GRANT MUST NAME** for `signer`
/// (the node, or a roster key of its owner) granting for `node`: the same
/// reading as [`consent_refs`], over the held rows of the leaf about the
/// node (grants and the withdrawals of them, of every signer). `prev` is the
/// latest of them and `also.cites` the other concurrent withdrawals, so a
/// fresh grant after a withdrawal has it in its causal past and lifts it where
/// the signer's person is the one that withdrew: a withdrawal by the owner is
/// lifted by the owner's grant, not by the node's, and the other way round
/// (see [`community_trust_consent`]). `head` is the live owner binding where
/// the signer's person owns the node (CC 3.3.1, ruling R2: a row about
/// another key names it); the node's own grant has none.
///
/// # Errors
/// As [`seats::presented_over`]; a read failure.
pub async fn community_trust_refs<D>(
    dir: &D,
    signer: &Key,
    node: &Key,
) -> Result<ConsentRefs, AskError>
where
    D: FederationDirectory + ?Sized,
{
    refs_of(dir, signer, node, true).await
}

/// The most rows a voice head's causal past is read over.
const VOICE_PAST_LIMIT: usize = 4096;

/// **The voice head a device row names** (`refs.also.voice`): a live head of
/// the person's self roster that is the signer's own seating row or has it in
/// its causal past, so the Kernel reads the signer as the person at that head.
/// The signer's own seating row is its concluded occurrence row, or, for the
/// person's first key, the key record (`key_record`). Of the qualifying heads
/// the tips stand: a head another qualifying head has in its past is dropped.
/// Stated time, then row id, decides only between heads still tied. The
/// signer's own seating row is always a correct answer, so another device's
/// head whose past is not fully held, or runs past the read limit, is no
/// candidate; only the signer's own seating row must be fully held. With no
/// qualifying head the signer's own seating row is named.
///
/// # Errors
/// [`AskError::Waiting`] where the signer's own seating row's past is not
/// fully held; a read failure.
async fn voice_head<D>(
    dir: &D,
    signer: &Key,
    live: &[seats::Device],
    key_record: Option<RowId>,
) -> Result<Option<RowId>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let own = live
        .iter()
        .find(|d| d.key == *signer && d.row_seats)
        .and_then(|d| d.occurrence_row)
        .or(key_record);
    let Some(own) = own else {
        return Ok(None);
    };
    // The candidates: the signer's own seating row and every live device's
    // concluded occurrence row, each with its stated time and causal past.
    let mut ids: BTreeSet<RowId> = live
        .iter()
        .filter(|d| d.row_seats)
        .filter_map(|d| d.occurrence_row)
        .collect();
    ids.insert(own);
    let mut qualifying: Vec<(i64, RowId, rows::Past)> = Vec::new();
    for id in ids {
        let Loaded::Row(r) = rows::load_row(dir, &id).await? else {
            continue;
        };
        // The signer's own seating row is always a correct answer: another
        // device's row whose past is not fully held, or too long to read, is
        // not a candidate; only the signer's own row must be readable.
        let past = match rows::past_of(dir, &id, VOICE_PAST_LIMIT).await {
            Ok(p) => p,
            Err(e) if id == own => return Err(e.into()),
            Err(rows::Error::PastLimit { .. }) => continue,
            Err(e) => return Err(e.into()),
        };
        if !past.lacks.is_empty() {
            if id == own {
                return Err(AskError::Waiting {
                    lacks: past.lacks.iter().copied().collect(),
                    not_presentable: Vec::new(),
                });
            }
            continue;
        }
        if id == own || past.rows.contains_key(&own) || past.objects.contains(&own) {
            qualifying.push((r.asserted_at_ms, id, past));
        }
    }
    let tips: Vec<(i64, RowId)> = qualifying
        .iter()
        .filter(|(_, h, _)| {
            !qualifying
                .iter()
                .any(|(_, q, p)| q != h && (p.rows.contains_key(h) || p.objects.contains(h)))
        })
        .map(|(at, h, _)| (*at, *h))
        .collect();
    Ok(Some(tips.into_iter().max().map_or(own, |(_, h)| h)))
}

/// `rows` as two lists of ids: those a key of `party` signed, which a reading asks for, and
/// those of anybody else, which it only found.
fn by_party<'a>(
    rows: impl Iterator<Item = &'a PRow>,
    party: &BTreeSet<Key>,
) -> (Vec<RowId>, Vec<RowId>) {
    let (own, others): (Vec<&PRow>, Vec<&PRow>) =
        rows.partition(|r| r.voices.iter().any(|v| party.contains(&v.key)));
    let ids = |rows: Vec<&PRow>| rows.into_iter().map(|r| r.id).collect();
    (ids(own), ids(others))
}

#[allow(clippy::too_many_lines)]
async fn refs_of<D>(
    dir: &D,
    signer: &Key,
    for_key: &Key,
    community_trust: bool,
) -> Result<ConsentRefs, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let granted_f = fam("consent:state:granted:v1")?;
    let revoked_f = fam("consent:state:revoked:v1")?;
    // Kernel 0.7.4: a key whose add is not complete is no one's yet. Its own
    // key record, where a person issued it, still says whose list to read, so
    // the refs wait for that add instead of reading the key as its own person.
    // A room key's lists are asked in its room, whatever the first key of its voice signed since.
    let room = seats::room_of_own_key(dir, signer).await?;
    let room = room.as_deref();
    let person: Key = match seats::person_of_key_in(dir, signer, room)
        .await?
        .filter(|p| p != signer)
    {
        Some(p) => p,
        None => crate::ask::party::record_issuer(dir, signer)
            .await?
            .unwrap_or_else(|| signer.clone()),
    };
    let mut party_keys: BTreeSet<Key> = BTreeSet::new();
    party_keys.insert(person.clone());
    party_keys.insert(signer.clone());
    let everyone = crate::ask::seats::Reader::Everyone;
    let devices = seats::devices_of_in(dir, &person, room, true, everyone).await?;
    party_keys.extend(devices.iter().map(|d| d.key.clone()));
    let live_read = seats::devices_of_read_in(dir, &person, false, room).await?;
    // Only the place of the signer's own key is signed for good: where the row
    // that adds it is not complete yet the refs wait; another device's gap does
    // not hold the consent up.
    if !live_read.devices.iter().any(|d| d.key == *signer) {
        let gap = seats::gap_adding(dir, &live_read, &person, signer).await?;
        if !gap.is_empty() {
            crate::ask::verdict_log::verdict(
                "consent_refs",
                None,
                "waits",
                "the row that adds the signing key is not complete yet",
                &gap,
            );
            return Err(AskError::Waiting {
                lacks: gap,
                not_presentable: Vec::new(),
            });
        }
    }
    let live = live_read.devices;

    let mut out = ConsentRefs::default();

    // The key lane of the signer and the person: the record rows, and whether
    // the signer is a person's key (a roster key) or an agent or node.
    let pk = seats::lanes_in(dir, vec![signer.clone(), person.clone()], room).await?;
    let is_user = pk.rows().iter().any(|r| is_person_record(r, signer));
    if is_user && live.iter().any(|d| d.key == *signer) {
        let key_record = pk
            .rows()
            .iter()
            .find(|r| r.key.record.is_some() && r.sub == person)
            .map(|r| r.id);
        out.voice = voice_head(dir, signer, &live, key_record).await?;
        if let Some(h) = &out.voice {
            out.voice_cites = seats::voice_landing_cites(dir, &person, signer, h, room).await?;
        }
    }

    // The owner binding, where the signer's person owns the key: the binding
    // the crate keeps LIVE (never a withdrawn, re-bound or rival one).
    if signer != for_key {
        let own_ids = rows::rows_about_in_family(dir, &family_id(OWNERSHIP), for_key).await?;
        let o = seats::owner_reading(dir, for_key, &own_ids, crate::ask::seats::Reader::Everyone)
            .await?;
        if o.owner.as_ref() == Some(&person) {
            let mut live: Vec<(i64, RowId)> = Vec::new();
            for id in &o.live {
                if let Loaded::Row(r) = rows::load_row(dir, id).await? {
                    live.push((r.asserted_at_ms, *id));
                }
            }
            out.head = live.into_iter().max().map(|(_, id)| id);
        }
    }

    // The party's series for the key: grants, revokes, and their withdrawals.
    let mut cand: BTreeMap<RowId, PRow> = BTreeMap::new();
    if community_trust {
        let f = fam(COMMUNITY_TRUST_DIMENSION)?;
        for id in rows::rows_about_in_family(dir, &f, for_key).await? {
            if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
                if !ends(&r) {
                    cand.insert(id, *r);
                }
            }
        }
    }
    for k in party_keys.iter().filter(|_| !community_trust) {
        for f in [&granted_f, &revoked_f] {
            for id in rows::rows_about_in_family(dir, f, k).await? {
                if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
                    if ends(&r) || stance_of(&r) == Word::Other {
                        continue;
                    }
                    let mine = if *k == *for_key {
                        true
                    } else {
                        for_key_of(&r).as_deref() == Some(for_key.as_str())
                    };
                    if mine {
                        cand.insert(id, *r);
                    }
                }
            }
        }
    }
    let base: Vec<RowId> = cand.keys().copied().collect();
    for id in &base {
        let Some(target) = cand.get(id).cloned() else {
            continue;
        };
        for w in withdrawals::withdrawals_naming(dir, id).await? {
            // A withdrawal the crate admits is cited, whoever signed it (the
            // owner of a node withdraws the node's grant). One that ends
            // nothing is not waited on; one that cannot be read yet is
            // waited on only where the party's own keys signed it.
            match withdrawals::withdrawn_over(dir, &target, std::slice::from_ref(&w)).await? {
                Ok(Some(_)) => {}
                Ok(None) => continue,
                Err(_) if party_keys.contains(&w.signer) => {}
                Err(_) => continue,
            }
            cand.insert(w.id, w);
        }
    }
    if !cand.is_empty() {
        let mut pkeys = party_keys.clone();
        pkeys.extend(cand.values().map(|r| r.signer.clone()));
        // Anybody can write a consent about the key; the party's own alone is waited for, and
        // of theirs what a key on their list signed: a device that was put off it is anybody.
        let mut mine: BTreeSet<Key> = live.iter().map(|d| d.key.clone()).collect();
        mine.insert(signer.clone());
        let (own, others) = by_party(cand.values(), &mine);
        let p = seats::presented_beside(
            dir,
            own,
            others,
            pkeys.into_iter().collect(),
            BTreeSet::new(),
        )
        .await?;
        let (prev, cites) = p.read(|sc, _| {
            let ix: Vec<usize> = cand.keys().filter_map(|i| sc.g.idx(i)).collect();
            let mut front: Vec<usize> = ix
                .iter()
                .copied()
                .filter(|&i| !ix.iter().any(|&j| j != i && sc.g.in_past(i, j)))
                .collect();
            front.sort_by_key(|&i| {
                let r = sc.g.row(i);
                std::cmp::Reverse((r.asserted_at_ms, r.id))
            });
            let mut it = front.into_iter();
            let prev = it.next().map(|i| sc.g.row(i).id);
            let cites: Vec<RowId> = it
                .map(|i| sc.g.row(i))
                .filter(|r| ends(r) || stance_of(r) == Word::Revoked)
                .map(|r| r.id)
                .collect();
            (prev, cites)
        });
        out.prev = prev;
        out.cites = cites;
    }
    out.cites.extend(out.voice_cites.iter().copied());
    out.cites.sort();
    out.cites.dedup();
    Ok(out)
}

/// What an admitted withdrawal of a consent row was read as.
struct Retracts {
    /// The consent row it withdraws.
    row: RowId,
    /// The person it was admitted for (`withdrawals::read_over`).
    by: Option<Key>,
}

/// The party of each consent row, for the Kernel's fold. The seat lane answers
/// it for every row it concludes. It concludes a withdrawal only where the
/// withdrawn row is its signer's own, so an owner's withdrawal of its node's
/// grant has no party there and would stand as an unresolved key's block, which
/// no later grant of the owner lifts. Such a withdrawal's party is the person
/// the withdrawal itself was admitted for, where that person is one of the
/// `principals`; any other stays unresolved and blocks.
struct PartyReading<'r> {
    seats: &'r dyn Reading<RowId, Key>,
    retracts: &'r BTreeMap<RowId, Retracts>,
    principals: &'r BTreeSet<Key>,
}

impl PartyReading<'_> {
    fn admitted_for(&self, row: &RowId) -> Option<Key> {
        let by = self.retracts.get(row)?.by.as_ref()?;
        self.principals.contains(by).then(|| by.clone())
    }
}

impl Reading<RowId, Key> for PartyReading<'_> {
    fn counts(&self, row: &RowId, key: &Key) -> bool {
        self.seats.counts(row, key)
    }
    fn person(&self, key: &Key, row: &RowId, inclusive: bool) -> Option<Key> {
        let seated = self.seats.person(key, row, inclusive);
        if inclusive {
            seated.or_else(|| self.admitted_for(row))
        } else {
            seated
        }
    }
    fn revoker(&self, key: &Key, row: &RowId) -> Option<Key> {
        self.seats
            .revoker(key, row)
            .or_else(|| self.admitted_for(row))
    }
    fn owner(&self, node: &Key, row: Option<&RowId>, inclusive: bool) -> Option<Key> {
        self.seats.owner(node, row, inclusive)
    }
}

/// The rows of `c` the fold reads: all but a grant that a withdrawal in `c`
/// withdraws. Such a grant is over whoever withdrew it, so it is no evidence
/// once the withdrawing party grants again. It stays in the graph (a later
/// grant may follow a revocation through it), and a withdrawn REVOKE is kept
/// (C1.9).
fn rows_read(
    c: &Concluded<'_, PRow>,
    retracts: &BTreeMap<RowId, Retracts>,
    is_grant: impl Fn(&PRow) -> bool,
) -> Vec<usize> {
    let over: BTreeSet<RowId> = (0..c.g.len())
        .filter_map(|i| retracts.get(&c.g.row(i).id))
        .map(|w| w.row)
        .collect();
    (0..c.g.len())
        .filter(|&i| {
            let r = c.g.row(i);
            !(over.contains(&r.id) && is_grant(r))
        })
        .collect()
}

/// The consent rows read with their withdrawals ([`settle`]).
struct Settled {
    /// The admitted withdrawals.
    withdrawing: BTreeMap<RowId, PRow>,
    /// What each of them was read as.
    retracts: BTreeMap<RowId, Retracts>,
    /// The rows that count.
    counted: BTreeSet<RowId>,
}

/// The admitted withdrawals of the held consent rows, and which rows are
/// COUNTED. A withdrawn grant is its party's revocation; a withdrawn REVOKE
/// still sets its party's boundary (C1.9), and its withdrawal is a Revoked row
/// too. A row whose past is not all held concludes nothing; neither does a row
/// naming one that waits (these join `waiting`).
async fn settle<D>(
    dir: &D,
    held: &BTreeMap<RowId, PRow>,
    waiting: &mut BTreeSet<RowId>,
) -> Result<Settled, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut withdrawing: BTreeMap<RowId, PRow> = BTreeMap::new();
    let mut retracts: BTreeMap<RowId, Retracts> = BTreeMap::new();
    let grant_ids: Vec<RowId> = held.keys().copied().collect();
    for gid in &grant_ids {
        let target = held[gid].clone();
        for w in withdrawals::withdrawals_naming(dir, gid).await? {
            let read = Box::pin(withdrawals::read_over(
                dir,
                &target,
                std::slice::from_ref(&w),
            ));
            match read.await? {
                Ok(Some((_, between))) => {
                    let by = between.by.get(&w.id).cloned();
                    retracts.insert(w.id, Retracts { row: *gid, by });
                    withdrawing.insert(w.id, w);
                }
                Ok(None) => {}
                Err(_) => {
                    waiting.insert(*gid);
                    waiting.insert(w.id);
                }
            }
        }
    }
    for id in held.keys().chain(withdrawing.keys()) {
        match rows::past_of(dir, id, PAST_LIMIT).await {
            Ok(p) => {
                if !p.lacks.is_empty() || !p.not_presentable.is_empty() {
                    waiting.insert(*id);
                }
            }
            Err(rows::Error::PastLimit { .. }) => {
                waiting.insert(*id);
            }
            Err(e) => return Err(e.into()),
        }
    }
    loop {
        let before = waiting.len();
        for (id, r) in held.iter().chain(withdrawing.iter()) {
            if r.names.iter().any(|n| waiting.contains(n)) {
                waiting.insert(*id);
            }
        }
        if waiting.len() == before {
            break;
        }
    }
    let counted: BTreeSet<RowId> = held
        .keys()
        .chain(withdrawing.keys())
        .filter(|i| !waiting.contains(i))
        .copied()
        .collect();
    for id in waiting.iter() {
        crate::ask::verdict_log::verdict(
            "consent",
            Some(id),
            "waits",
            "the row's past or a row it names is not all held",
            &[],
        );
    }
    Ok(Settled {
        withdrawing,
        retracts,
        counted,
    })
}

/// **CAPACITY CONSENT**: does `subject`'s consent cover `analyze:capacity`,
/// read at the held row `at` (`None` reads every held row) and at the
/// caller's instant `now_ms` for a grant's term (`None`: no expiry)?
/// `scorer` is read for anti-self only: a key cannot score itself.
///
/// # Errors
/// [`AskError::SelfScoring`] where `scorer == subject`;
/// [`AskError::Undecided`] for a person subject (unsupported); as
/// [`seats::presented_over`]; a read failure.
#[allow(clippy::too_many_lines)]
pub async fn capacity_consent<D>(
    dir: &D,
    scorer: &str,
    subject: &str,
    at: Option<&RowId>,
    now_ms: Option<i64>,
) -> Result<CapacityConsent, AskError>
where
    D: FederationDirectory + ?Sized,
{
    if scorer == subject {
        return Err(AskError::SelfScoring);
    }
    let granted_f = fam("consent:state:granted:v1")?;
    let revoked_f = fam("consent:state:revoked:v1")?;
    let subject_key: Key = subject.to_owned();

    // 1. Present the subject's ownership rows and key lane: the owner, and
    //    whether the subject is a person.
    // v62.8.0: found by the `sub` index, so a row no statement of which is
    // proven is no voice and is left out (never a wait).
    let (own_ids, in_rooms) = crate::ask::audience::bindings_outside_rooms(dir, subject).await?;
    let own_ids = rows::drop_unproven(dir, own_ids).await?;
    let about = seats::about_node(dir, &subject_key, &own_ids).await?;
    let mut ids1: BTreeSet<RowId> = about.asked.iter().copied().collect();
    ids1.extend(at.copied());
    let mut left1 = about.left_out;
    left1.extend(in_rooms);
    ids1.retain(|i| !left1.contains(i));
    let p1 = seats::presented_beside(
        dir,
        ids1.into_iter().collect(),
        about.found.clone(),
        vec![subject_key.clone()],
        left1.clone(),
    )
    .await?;
    if p1.rows().iter().any(|r| is_person_record(r, subject)) {
        return Err(AskError::Undecided {
            what: "a person subject is not supported yet: its parties (the person and its proxies) have no reading",
        });
    }
    let owner: Option<Key> = p1.read(|sc, spec| {
        let kv = spec.key_view?;
        let rd = SeatReading {
            sc,
            law: p1.law(),
            spec,
            kv,
        };
        rd.owner(&subject_key, at, true)
    });

    // 2. The keys whose consent rows are read: the subject, and every key
    //    that was a roster key of the owner's identity at any time.
    let mut keys: BTreeSet<Key> = BTreeSet::new();
    keys.insert(subject_key.clone());
    let mut live = keys.clone();
    if let Some(o) = &owner {
        keys.insert(o.clone());
        for d in seats::devices_of(dir, o, true, crate::ask::seats::Reader::Everyone).await? {
            keys.insert(d.key);
        }
        live.extend(seats::person_keys(dir, o).await?);
    }

    let mut waiting: BTreeSet<RowId> = BTreeSet::new();
    let mut held: BTreeMap<RowId, PRow> = BTreeMap::new();
    let families: BTreeSet<&String> = [&granted_f, &revoked_f].into_iter().collect();
    for k in &keys {
        for f in &families {
            for id in rows::rows_about_in_family(dir, f, k).await? {
                match rows::load_row(dir, &id).await? {
                    Loaded::Row(r) => {
                        if ends(&r) || stance_of(&r) == Word::Other {
                            continue;
                        }
                        // A row of another key counts toward the subject only
                        // where it names the subject.
                        if *k != subject_key && for_key_of(&r).as_deref() != Some(subject) {
                            continue;
                        }
                        held.insert(id, *r);
                    }
                    // v62.8.0: no statement of it is proven, so it is no voice
                    // and does not make the reading wait.
                    Loaded::Unproven { .. } => {}
                    _ => {
                        waiting.insert(id);
                    }
                }
            }
        }
    }
    let Settled {
        withdrawing,
        retracts,
        counted,
    } = settle(dir, &held, &mut waiting).await?;

    // 3. Present them with the subject's ownership rows, every key lane read,
    //    and the cut.
    let read = held.values().chain(withdrawing.values());
    let (mut ids, mut others) = by_party(read.filter(|r| counted.contains(&r.id)), &live);
    ids.extend(about.asked);
    others.extend(about.found);
    ids.extend(at.copied());
    let mut pkeys: BTreeSet<Key> = keys.clone();
    pkeys.extend(
        held.values()
            .chain(withdrawing.values())
            .filter(|r| counted.contains(&r.id))
            .map(|r| r.signer.clone()),
    );
    let p = seats::presented_beside(dir, ids, others, pkeys.into_iter().collect(), left1).await?;

    p.read(|sc, spec| -> Result<CapacityConsent, AskError> {
        let kv = spec.key_view.ok_or(AskError::Undecided {
            what: "the seat lane concluded with no key view",
        })?;
        let rd = SeatReading {
            sc,
            law: p.law(),
            spec,
            kv,
        };
        // The cut: rows in the past of `at`, and `at` itself.
        let cut: Option<usize> = match at {
            None => None,
            Some(a) => Some(sc.g.idx(a).ok_or(AskError::Undecided {
                what: "the cut row is not presented",
            })?),
        };
        let in_cut = |r: &PRow| -> bool {
            match (cut, sc.g.idx(&r.id)) {
                (None, _) => true,
                (Some(c), Some(i)) => i == c || sc.g.in_past(i, c),
                (Some(_), None) => false,
            }
        };
        let rows_in: Vec<&PRow> = p
            .rows()
            .iter()
            .filter(|r| counted.contains(&r.id) && in_cut(r))
            .collect();
        let c = layers::conclude(rows_in.iter().copied(), |_| true, None);
        let all = rows_read(&c, &retracts, |r| stance_of(r) == Word::Granted);

        // The parties: K, and its owner as one identity.
        let mut principals: Vec<(Key, ConsentPrincipalPath)> =
            vec![(subject_key.clone(), ConsentPrincipalPath::Subject)];
        if let Some(o) = rd.owner(&subject_key, at, true) {
            if o != subject_key {
                principals.push((o, ConsentPrincipalPath::DelegatesTo));
            }
        }
        let expired = |i: usize| -> bool {
            valid_until(c.g.row(i)).is_some_and(|u| now_ms.is_some_and(|n| u <= n))
        };
        let who: BTreeSet<Key> = principals.iter().map(|(k, _)| k.clone()).collect();
        let parties = PartyReading {
            seats: &rd,
            retracts: &retracts,
            principals: &who,
        };
        let j = joint_read(&c, &all, &principals, &parties, expired, CAPACITY_SCOPE);
        let basis_of = |v: &[Tagged]| -> Vec<ConsentBasisRow> {
            v.iter()
                .map(|(i, k, path)| ConsentBasisRow {
                    principal: k.clone(),
                    path: *path,
                    row_id: c.g.row(*i).id,
                })
                .collect()
        };
        let (stance, basis) = match &j {
            Ok(g) => (ConsentState::Granted, basis_of(g)),
            Err(Why::Ended) => (ConsentState::Revoked, Vec::new()),
            Err(Why::Revoked(r)) => (ConsentState::Revoked, basis_of(r)),
            Err(Why::Expired(r)) => (ConsentState::Expired, basis_of(r)),
            Err(Why::Unspecified) => (ConsentState::Unspecified, Vec::new()),
        };
        if crate::ask::verdict_log::enabled() {
            let ids: Vec<RowId> = basis.iter().map(|b| b.row_id).collect();
            crate::ask::verdict_log::verdict_on(
                "consent",
                at,
                match stance {
                    ConsentState::Granted => "counts",
                    ConsentState::Unspecified => "no_effect",
                    _ => "kept",
                },
                "the parties are the subject and its owner as one identity; the answer is the stance over their rows",
                &ids,
                &[],
            );
        }
        Ok(CapacityConsent {
            stance,
            basis,
            waiting: waiting.iter().copied().collect(),
        })
    })
}

/// The consent scope the capture gate asks for: the one scope word of the
/// `consent:community_trust` leaf (CC 3.3.1). The row states no scope member;
/// the leaf IS the scope.
pub const COMMUNITY_TRUST_SCOPE: &str = "consent:community_trust";

/// The dimension the capture grant is stated under.
const COMMUNITY_TRUST_DIMENSION: &str = "consent:community_trust:v1";

/// The answer of [`community_trust_consent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunityTrustConsent {
    /// The grant rows that stand (ascending); empty where none does. A grant
    /// stands when it is the node's own or its owner's, no withdrawal of it
    /// (and no standing revoke of either party) is in force, and its term has
    /// not lapsed. A concurrent frontier names every member.
    pub basis: Vec<RowId>,
    /// Rows held whose past is not all held: they conclude nothing and were
    /// not counted.
    pub waiting: Vec<RowId>,
}

/// **THE CAPTURE GATE'S READING** (CC 3.3.1 `consent:community_trust`): does a
/// grant stand that the sealed traces of `node` may be captured for the
/// community-trust plane?
///
/// The parties are the node and its owner as one IDENTITY, read exactly as
/// [`capacity_consent`] reads them (every roster key of the owner, evicted ones
/// too, speaks for the one person AT ITS ROW). The grants are the held rows of
/// the leaf whose subject is the node. A row of any other key is no party's
/// and is never counted. A `withdraws` / `recants` admitted over a grant is
/// its party's revocation, and a grant counts only where every revocation of
/// its party is in its CAUSAL PAST: a fresh grant stands only after it names
/// (in `refs.prev`) the withdrawal it follows. NO signer-chosen instant orders
/// anything (`asserted_at` is never read); an expired grant (`valid_until <=
/// now_ms`) drops.
///
/// SUBJECTS (CC 3.3.1): a grant counts only where its `subject_key_ids` names
/// BOTH the node and the node's owner (the owner this reading resolves); the
/// agent key stays optional, since no `ask::*` reading answers "is this key
/// the agent of the node". A grant stating fewer (or a node with no resolved
/// owner) is not counted: the read fails closed, whatever door admitted the
/// row. The answer is "no grant held HERE", never "no grant exists".
///
/// # Errors
/// As [`seats::presented_over`]; a read failure.
pub async fn community_trust_consent<D>(
    dir: &D,
    node: &str,
    now_ms: Option<i64>,
) -> Result<CommunityTrustConsent, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let family = fam(COMMUNITY_TRUST_DIMENSION)?;
    let node_key: Key = node.to_owned();

    // 1. The node's owner, from the ownership rows and the node's key lane.
    let (own_ids, in_rooms) = crate::ask::audience::bindings_outside_rooms(dir, node).await?;
    let own_ids = rows::drop_unproven(dir, own_ids).await?;
    let about = seats::about_node(dir, &node_key, &own_ids).await?;
    let mut left1 = about.left_out;
    left1.extend(in_rooms);
    let p1 = seats::presented_beside(
        dir,
        about.asked.clone(),
        about.found.clone(),
        vec![node_key.clone()],
        left1.clone(),
    )
    .await?;
    let owner: Option<Key> = p1.read(|sc, spec| {
        let kv = spec.key_view?;
        let rd = SeatReading {
            sc,
            law: p1.law(),
            spec,
            kv,
        };
        rd.owner(&node_key, None, true)
    });
    let mut keys: BTreeSet<Key> = BTreeSet::new();
    keys.insert(node_key.clone());
    let mut live = keys.clone();
    if let Some(o) = &owner {
        keys.insert(o.clone());
        for d in seats::devices_of(dir, o, true, crate::ask::seats::Reader::Everyone).await? {
            keys.insert(d.key);
        }
        live.extend(seats::person_keys(dir, o).await?);
    }

    // 2. The held grants about the node, and the withdrawals that count.
    let mut waiting: BTreeSet<RowId> = BTreeSet::new();
    let mut held: BTreeMap<RowId, PRow> = BTreeMap::new();
    for id in rows::rows_about_in_family(dir, &family, node).await? {
        match rows::load_row(dir, &id).await? {
            Loaded::Row(r) => {
                if !ends(&r) {
                    held.insert(id, *r);
                }
            }
            Loaded::Unproven { .. } => {}
            _ => {
                waiting.insert(id);
            }
        }
    }
    let Settled {
        withdrawing,
        retracts,
        counted,
    } = settle(dir, &held, &mut waiting).await?;

    // 3. Present them with the node's ownership rows and every key lane read.
    let read = held.values().chain(withdrawing.values());
    let (mut ids, mut others) = by_party(read.filter(|r| counted.contains(&r.id)), &live);
    ids.extend(about.asked);
    others.extend(about.found);
    let mut pkeys: BTreeSet<Key> = keys;
    pkeys.extend(
        held.values()
            .chain(withdrawing.values())
            .filter(|r| counted.contains(&r.id))
            .map(|r| r.signer.clone()),
    );
    let p = seats::presented_beside(dir, ids, others, pkeys.into_iter().collect(), left1).await?;

    p.read(|sc, spec| -> Result<CommunityTrustConsent, AskError> {
        let kv = spec.key_view.ok_or(AskError::Undecided {
            what: "the seat lane concluded with no key view",
        })?;
        let rd = SeatReading {
            sc,
            law: p.law(),
            spec,
            kv,
        };
        let owner_now = rd.owner(&node_key, None, true);
        // A grant counts only where its `subject_key_ids` names BOTH the node
        // and its owner (the agent stays optional); no owner resolved, or a
        // row stating fewer, fails closed (a withdrawal is not a grant).
        let names_both = |r: &PRow| -> bool {
            let Some(o) = owner_now.as_ref() else {
                return false;
            };
            let named: BTreeSet<&str> = r
                .payload
                .as_ref()
                .and_then(|pl| pl.get_text("subject_key_ids"))
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_text).collect())
                .unwrap_or_default();
            named.contains(node_key.as_str()) && named.contains(o.as_str())
        };
        let rows_in: Vec<&PRow> = p
            .rows()
            .iter()
            .filter(|r| counted.contains(&r.id) && (ends(r) || names_both(r)))
            .collect();
        let c = layers::conclude(rows_in.iter().copied(), |_| true, None);
        let all = rows_read(&c, &retracts, |r| !ends(r));
        let mut principals: BTreeSet<Key> = BTreeSet::new();
        principals.insert(node_key.clone());
        if let Some(o) = owner_now.clone() {
            principals.insert(o);
        }
        let word = |r: &PRow| {
            if ends(r) {
                Word::Revoked
            } else {
                Word::Granted
            }
        };
        let expired = |i: usize| -> bool {
            valid_until(c.g.row(i)).is_some_and(|u| now_ms.is_some_and(|n| u <= n))
        };
        let parties = PartyReading {
            seats: &rd,
            retracts: &retracts,
            principals: &principals,
        };
        if crate::ask::verdict_log::enabled() {
            for r in rows_in.iter().filter(|r| ends(r)) {
                let (answer, reason) = match party_of(&parties, &r.signer, &r.id) {
                    Party::Person(_) => (
                        "counts",
                        "the withdrawal is a person's: a later grant of that person that names it lifts it",
                    ),
                    Party::Unresolved(_) => (
                        "kept",
                        "the withdrawal's signer is neither the node nor its owner here: it blocks",
                    ),
                };
                crate::ask::verdict_log::verdict("consent_party", Some(&r.id), answer, reason, &[]);
            }
        }
        // `at` is `None` on every row: the fold orders by causal past alone.
        let got = consent_read_why(
            &c,
            &all,
            &principals,
            &parties,
            word,
            |_: &PRow| None::<i64>,
            |_: &PRow| BTreeSet::from([COMMUNITY_TRUST_SCOPE.to_owned()]),
            &[],
            expired,
            COMMUNITY_TRUST_SCOPE,
        );
        // The rows that decide it: the standing grants, or the rows that block.
        let (answer, reason, rows, stands) = match got {
            Ok(v) => ("counts", "a grant stands and no party's withdrawal blocks", v, true),
            Err(NotGranted::Revoked(v)) => (
                "no_effect",
                "a party's withdrawal blocks: no grant of that party follows it",
                v,
                false,
            ),
            Err(NotGranted::Expired(v)) => {
                ("no_effect", "every standing grant's term is over", v, false)
            }
            Err(NotGranted::Ended | NotGranted::NotCovered | NotGranted::None) => {
                ("no_effect", "no grant of the node or its owner is held", Vec::new(), false)
            }
        };
        let mut decides: Vec<RowId> = rows.into_iter().map(|i| c.g.row(i).id).collect();
        decides.sort();
        crate::ask::verdict_log::verdict_on("consent", None, answer, reason, &decides, &[]);
        let basis = if stands { decides } else { Vec::new() };
        Ok(CommunityTrustConsent {
            basis,
            waiting: waiting.iter().copied().collect(),
        })
    })
}
